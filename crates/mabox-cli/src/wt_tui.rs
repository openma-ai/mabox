//! Lightweight cross-platform local TUI (`mabox wt ui` / `mabox wt watch`).
//!
//! Pure ANSI terminal renderer + raw/line interactive input with zero extra
//! crate dependencies (`#![forbid(unsafe_code)]`, Linux/macOS/Windows).
//! Business logic lives strictly in `mabox-workspace`; the TUI maintains only a
//! pure Sans-I/O view model (`TuiState`) and dispatches actions to
//! [`WorkspaceEngine`].

use std::env;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use mabox_workspace::{
    DiffOptions, MergeStatus, PatchSummary, PublishMode, PublishOptions, WorkspaceControlClient,
    WorkspaceEngine, WorktreeState, WorktreeStatusView,
};
use tokio::sync::mpsc;

use crate::worktree::build_engine;
use crate::{GlobalOpts, take_value, unix_now_ms};

const DEFAULT_WIDTH: usize = 100;
const DEFAULT_HEIGHT: usize = 30;
const MIN_WIDTH: usize = 60;
const MIN_HEIGHT: usize = 12;
const AUTO_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Execution mode selected via CLI flags for `mabox wt ui`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TuiRunMode {
    #[default]
    Interactive,
    Once,
    Help,
}

/// Parsed CLI options for `mabox wt ui` / `mabox wt watch`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TuiCliArgs {
    pub repo: Option<PathBuf>,
    pub run_mode: TuiRunMode,
    pub all_projects: bool,
    pub no_color: bool,
    pub width: Option<usize>,
    pub height: Option<usize>,
}

/// Active focus pane inside the dashboard.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FocusPane {
    #[default]
    WorktreeList,
    DiffPreview,
}

/// Active modal/input mode inside the TUI state machine.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum InputMode {
    #[default]
    Normal,
    ConfirmRemove {
        target: String,
    },
    SelectMergeSource {
        target: String,
        candidates: Vec<String>,
        selected_candidate: usize,
    },
}

/// Parsed terminal key events (Sans-I/O).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuiKey {
    Up,
    Down,
    PageUp,
    PageDown,
    Tab,
    Enter,
    Esc,
    CtrlC,
    Char(char),
}

/// Side-effectful actions emitted by [`TuiState::handle_key`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TuiEffect {
    RefreshList,
    LoadDiff { name: String },
    MergeVerify { target: String, source: String },
    Publish { name: String },
    Rollback { name: String },
    Remove { name: String, force: bool },
    Quit,
}

/// Cached diff preview for the currently selected worktree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffPreview {
    pub worktree: String,
    pub base: String,
    pub summary: PatchSummary,
    pub lines: Vec<String>,
    pub error: Option<String>,
}

/// Pure Sans-I/O view model for the local worktree dashboard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuiState {
    pub repo_label: String,
    pub all_projects: bool,
    pub worktrees: Vec<WorktreeStatusView>,
    pub selected: usize,
    pub focus: FocusPane,
    pub diff: Option<DiffPreview>,
    pub diff_scroll: usize,
    pub mode: InputMode,
    pub status: String,
    pub should_quit: bool,
}

impl TuiState {
    /// Creates an empty dashboard state for `repo_label`.
    #[must_use]
    pub fn new(repo_label: impl Into<String>, all_projects: bool) -> Self {
        Self {
            repo_label: repo_label.into(),
            all_projects,
            worktrees: Vec::new(),
            selected: 0,
            focus: FocusPane::WorktreeList,
            diff: None,
            diff_scroll: 0,
            mode: InputMode::Normal,
            status: "Ready — press r to refresh, d for diff, q to quit".to_owned(),
            should_quit: false,
        }
    }

    /// Returns the currently selected worktree, if any.
    #[must_use]
    pub fn selected_worktree(&self) -> Option<&WorktreeStatusView> {
        self.worktrees.get(self.selected)
    }

    /// Replaces the worktree list while preserving selection by name when possible.
    pub fn set_worktrees(&mut self, worktrees: Vec<WorktreeStatusView>) {
        let prev_name = self.selected_worktree().map(|w| w.name.clone());
        self.worktrees = worktrees;
        if self.worktrees.is_empty() {
            self.selected = 0;
            self.diff = None;
            self.diff_scroll = 0;
            return;
        }
        if let Some(name) = prev_name
            && let Some(pos) = self.worktrees.iter().position(|w| w.name == name)
        {
            self.selected = pos;
        } else if self.selected >= self.worktrees.len() {
            self.selected = self.worktrees.len() - 1;
        }
    }

    /// Updates the diff preview cache and resets scroll if switching worktrees.
    pub fn set_diff_preview(&mut self, preview: DiffPreview) {
        let same_wt = self
            .diff
            .as_ref()
            .is_some_and(|existing| existing.worktree == preview.worktree);
        let max_scroll = preview.lines.len().saturating_sub(1);
        self.diff = Some(preview);
        if same_wt {
            self.diff_scroll = self.diff_scroll.min(max_scroll);
        } else {
            self.diff_scroll = 0;
        }
    }

    fn scroll_diff_down(&mut self, delta: usize) {
        let total = self.diff.as_ref().map_or(0, |d| d.lines.len());
        let max_scroll = total.saturating_sub(1);
        self.diff_scroll = self.diff_scroll.saturating_add(delta).min(max_scroll);
    }

    fn scroll_diff_up(&mut self, delta: usize) {
        self.diff_scroll = self.diff_scroll.saturating_sub(delta);
    }

    /// Pure state transition for a single terminal key press.
    pub fn handle_key(&mut self, key: TuiKey) -> Vec<TuiEffect> {
        if key == TuiKey::CtrlC {
            self.should_quit = true;
            return vec![TuiEffect::Quit];
        }

        match self.mode.clone() {
            InputMode::ConfirmRemove { target } => self.handle_confirm_remove(key, target),
            InputMode::SelectMergeSource {
                target,
                candidates,
                selected_candidate,
            } => self.handle_select_merge(key, target, candidates, selected_candidate),
            InputMode::Normal => self.handle_normal_key(key),
        }
    }

    fn handle_confirm_remove(&mut self, key: TuiKey, target: String) -> Vec<TuiEffect> {
        match key {
            TuiKey::Char('y' | 'Y') | TuiKey::Enter => {
                self.mode = InputMode::Normal;
                self.status = format!("Removing `{target}`...");
                vec![TuiEffect::Remove {
                    name: target,
                    force: false,
                }]
            }
            TuiKey::Char('f' | 'F') => {
                self.mode = InputMode::Normal;
                self.status = format!("Force removing `{target}`...");
                vec![TuiEffect::Remove {
                    name: target,
                    force: true,
                }]
            }
            TuiKey::Char('n' | 'N') | TuiKey::Esc => {
                self.mode = InputMode::Normal;
                self.status = format!("Cancelled removal of `{target}`");
                Vec::new()
            }
            TuiKey::Char('q') => {
                self.should_quit = true;
                vec![TuiEffect::Quit]
            }
            _ => Vec::new(),
        }
    }

    fn handle_select_merge(
        &mut self,
        key: TuiKey,
        target: String,
        candidates: Vec<String>,
        mut selected_candidate: usize,
    ) -> Vec<TuiEffect> {
        match key {
            TuiKey::Down | TuiKey::Char('j') => {
                if selected_candidate + 1 < candidates.len() {
                    selected_candidate += 1;
                }
                self.mode = InputMode::SelectMergeSource {
                    target,
                    candidates,
                    selected_candidate,
                };
                Vec::new()
            }
            TuiKey::Up | TuiKey::Char('k') => {
                selected_candidate = selected_candidate.saturating_sub(1);
                self.mode = InputMode::SelectMergeSource {
                    target,
                    candidates,
                    selected_candidate,
                };
                Vec::new()
            }
            TuiKey::Enter | TuiKey::Char('y' | 'Y' | 'm') => {
                self.mode = InputMode::Normal;
                if let Some(source) = candidates.get(selected_candidate).cloned() {
                    self.status = format!("Merging `{source}` into `{target}` (--verify)...");
                    vec![TuiEffect::MergeVerify { target, source }]
                } else {
                    "No merge source selected".clone_into(&mut self.status);
                    Vec::new()
                }
            }
            TuiKey::Esc | TuiKey::Char('n' | 'N') => {
                self.mode = InputMode::Normal;
                self.status = format!("Cancelled merge into `{target}`");
                Vec::new()
            }
            TuiKey::Char('q') => {
                self.should_quit = true;
                vec![TuiEffect::Quit]
            }
            _ => Vec::new(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle_normal_key(&mut self, key: TuiKey) -> Vec<TuiEffect> {
        match key {
            TuiKey::Char('q') => {
                self.should_quit = true;
                vec![TuiEffect::Quit]
            }
            TuiKey::Tab => {
                self.focus = match self.focus {
                    FocusPane::WorktreeList => FocusPane::DiffPreview,
                    FocusPane::DiffPreview => FocusPane::WorktreeList,
                };
                Vec::new()
            }
            TuiKey::Down | TuiKey::Char('j') => {
                if self.focus == FocusPane::DiffPreview {
                    self.scroll_diff_down(1);
                    return Vec::new();
                }
                if self.selected + 1 < self.worktrees.len() {
                    self.selected += 1;
                    self.diff_scroll = 0;
                    if let Some(wt) = self.selected_worktree() {
                        return vec![TuiEffect::LoadDiff {
                            name: wt.name.clone(),
                        }];
                    }
                }
                Vec::new()
            }
            TuiKey::Up | TuiKey::Char('k') => {
                if self.focus == FocusPane::DiffPreview {
                    self.scroll_diff_up(1);
                    return Vec::new();
                }
                if self.selected > 0 {
                    self.selected -= 1;
                    self.diff_scroll = 0;
                    if let Some(wt) = self.selected_worktree() {
                        return vec![TuiEffect::LoadDiff {
                            name: wt.name.clone(),
                        }];
                    }
                }
                Vec::new()
            }
            TuiKey::Char('J') => {
                self.scroll_diff_down(1);
                Vec::new()
            }
            TuiKey::Char('K') => {
                self.scroll_diff_up(1);
                Vec::new()
            }
            TuiKey::PageDown => {
                self.scroll_diff_down(10);
                Vec::new()
            }
            TuiKey::PageUp => {
                self.scroll_diff_up(10);
                Vec::new()
            }
            TuiKey::Char('r') => {
                "Refreshing worktrees...".clone_into(&mut self.status);
                vec![TuiEffect::RefreshList]
            }
            TuiKey::Char('d') | TuiKey::Enter => {
                if let Some(wt) = self.selected_worktree() {
                    let name = wt.name.clone();
                    self.focus = FocusPane::DiffPreview;
                    self.diff_scroll = 0;
                    self.status = format!("Loading diff for `{name}`...");
                    vec![TuiEffect::LoadDiff { name }]
                } else {
                    "No worktree selected".clone_into(&mut self.status);
                    Vec::new()
                }
            }
            TuiKey::Char('m') => {
                let Some(target) = self.selected_worktree().map(|w| w.name.clone()) else {
                    "No worktree selected to merge into".clone_into(&mut self.status);
                    return Vec::new();
                };
                let candidates: Vec<String> = self
                    .worktrees
                    .iter()
                    .filter(|w| w.name != target)
                    .map(|w| w.name.clone())
                    .collect();
                if candidates.is_empty() {
                    "Merge requires at least two worktrees".clone_into(&mut self.status);
                    return Vec::new();
                }
                self.status = format!("Select source worktree to merge into `{target}` (--verify)");
                self.mode = InputMode::SelectMergeSource {
                    target,
                    candidates,
                    selected_candidate: 0,
                };
                Vec::new()
            }
            TuiKey::Char('p') => {
                if let Some(wt) = self.selected_worktree() {
                    let name = wt.name.clone();
                    self.status = format!("Publishing `{name}` to host branch...");
                    vec![TuiEffect::Publish { name }]
                } else {
                    "No worktree selected to publish".clone_into(&mut self.status);
                    Vec::new()
                }
            }
            TuiKey::Char('u') => {
                if let Some(wt) = self.selected_worktree() {
                    let name = wt.name.clone();
                    self.status = format!("Rolling back `{name}`...");
                    vec![TuiEffect::Rollback { name }]
                } else {
                    "No worktree selected to rollback".clone_into(&mut self.status);
                    Vec::new()
                }
            }
            TuiKey::Char('x') => {
                if let Some(wt) = self.selected_worktree() {
                    let target = wt.name.clone();
                    self.status =
                        format!("Confirm remove `{target}`: [y] safe, [f] force, [n/Esc] cancel");
                    self.mode = InputMode::ConfirmRemove { target };
                } else {
                    "No worktree selected to remove".clone_into(&mut self.status);
                }
                Vec::new()
            }
            TuiKey::Esc => {
                self.focus = FocusPane::WorktreeList;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }
}

/// Parses raw terminal bytes (from raw mode or line-buffered stdin) into
/// logical [`TuiKey`] events (Sans-I/O).
#[must_use]
pub fn parse_keys(bytes: &[u8]) -> Vec<TuiKey> {
    let mut keys = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x03 => {
                keys.push(TuiKey::CtrlC);
                i += 1;
            }
            b'\t' => {
                keys.push(TuiKey::Tab);
                i += 1;
            }
            b'\r' => {
                keys.push(TuiKey::Enter);
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                keys.push(TuiKey::Enter);
                i += 1;
            }
            0x1b => {
                if i + 2 < bytes.len() && (bytes[i + 1] == b'[' || bytes[i + 1] == b'O') {
                    match bytes[i + 2] {
                        b'A' => {
                            keys.push(TuiKey::Up);
                            i += 3;
                        }
                        b'B' => {
                            keys.push(TuiKey::Down);
                            i += 3;
                        }
                        b'5' if i + 3 < bytes.len() && bytes[i + 3] == b'~' => {
                            keys.push(TuiKey::PageUp);
                            i += 4;
                        }
                        b'6' if i + 3 < bytes.len() && bytes[i + 3] == b'~' => {
                            keys.push(TuiKey::PageDown);
                            i += 4;
                        }
                        _ => {
                            i += 3;
                        }
                    }
                } else {
                    keys.push(TuiKey::Esc);
                    i += 1;
                }
            }
            b if b.is_ascii_graphic() || b == b' ' => {
                keys.push(TuiKey::Char(b as char));
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    keys
}

/// Formats a worktree lifecycle state with explicit materialized/dormant badge.
#[must_use]
pub const fn format_state_badge(state: WorktreeState) -> &'static str {
    match state {
        WorktreeState::Running => "running/mat",
        WorktreeState::Staged => "staged/dormant",
        WorktreeState::Paused => "paused/dormant",
        WorktreeState::Orphaned => "orphaned",
    }
}

/// Formats a Unix millisecond timestamp relative to `now_unix_ms`.
#[must_use]
pub fn format_relative_age(updated_unix_ms: u64, now_unix_ms: u64) -> String {
    if updated_unix_ms == 0 {
        return "-".to_owned();
    }
    let elapsed_secs = now_unix_ms.saturating_sub(updated_unix_ms) / 1000;
    if elapsed_secs < 60 {
        format!("{elapsed_secs}s ago")
    } else if elapsed_secs < 3600 {
        format!("{}m ago", elapsed_secs / 60)
    } else if elapsed_secs < 86_400 {
        format!("{}h ago", elapsed_secs / 3600)
    } else {
        format!("{}d ago", elapsed_secs / 86_400)
    }
}

/// Renders the entire worktree TUI frame as a deterministic string (pure Sans-I/O).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_dashboard(
    state: &TuiState,
    width: usize,
    height: usize,
    now_unix_ms: u64,
    use_color: bool,
) -> String {
    let cols = width.max(MIN_WIDTH);
    let rows = height.max(MIN_HEIGHT);

    let (bold, dim, rev, green, red, yellow, cyan, reset) = if use_color {
        (
            "\x1b[1m", "\x1b[2m", "\x1b[7m", "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[36m",
            "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "", "", "")
    };

    let running_count = state
        .worktrees
        .iter()
        .filter(|w| w.state == WorktreeState::Running)
        .count();
    let dormant_count = state
        .worktrees
        .iter()
        .filter(|w| matches!(w.state, WorktreeState::Staged | WorktreeState::Paused))
        .count();

    let mut out = String::with_capacity(cols * rows);

    // 1. Header bar.
    let header_raw = format!(
        " mabox wt ui — {}  ({} total | {} materialized | {} dormant)",
        state.repo_label,
        state.worktrees.len(),
        running_count,
        dormant_count
    );
    let _ = writeln!(
        out,
        "{bold}{cyan}{}{reset}",
        truncate_display(&header_raw, cols)
    );
    let rule = "-".repeat(cols);
    let _ = writeln!(out, "{dim}{rule}{reset}");

    // Allocate vertical budget between worktree list and diff preview pane.
    // Fixed overhead: 2 (header) + 1 (table hdr) + 2 (diff hdr+rule) + 2 (footer) + modal (0 or 2).
    let modal_lines = usize::from(!matches!(state.mode, InputMode::Normal)) * 2;
    let body_rows = rows.saturating_sub(7 + modal_lines).max(4);
    let table_rows = (body_rows / 3)
        .max(3)
        .min(body_rows.saturating_sub(2).max(1));
    let diff_rows = body_rows.saturating_sub(table_rows).max(2);

    // 2. Worktree table.
    let list_focus_tag = if state.focus == FocusPane::WorktreeList {
        "[WORKTREES *]"
    } else {
        "[WORKTREES]"
    };
    let table_header = format!(
        "  {:<16} {:<15} {:<14} {:<5} {:<9} {}",
        list_focus_tag, "STATE", "BASE", "STEPS", "UPDATED", "SANDBOX"
    );
    let _ = writeln!(
        out,
        "{bold}{}{reset}",
        truncate_display(&table_header, cols)
    );

    if state.worktrees.is_empty() {
        let _ = writeln!(
            out,
            "  {dim}(no worktrees — run `mabox wt fork <name>` to create one){reset}"
        );
        for _ in 1..table_rows {
            out.push('\n');
        }
    } else {
        let start_idx = if state.selected >= table_rows {
            state.selected + 1 - table_rows
        } else {
            0
        };
        let mut rendered_rows = 0;
        for (idx, wt) in state
            .worktrees
            .iter()
            .enumerate()
            .skip(start_idx)
            .take(table_rows)
        {
            let is_selected = idx == state.selected;
            let marker = if is_selected { ">" } else { " " };
            let short_commit = &wt.base_commit[..wt.base_commit.len().min(7)];
            let base_col = format!("{short_commit} {}", wt.base_spec);
            let updated_ms = if wt.last_activity_unix_ms > 0 {
                wt.last_activity_unix_ms
            } else {
                wt.created_at_unix_ms
            };
            let updated_str = format_relative_age(updated_ms, now_unix_ms);
            let sandbox_str = wt.sandbox_id.as_deref().unwrap_or("(deferred)");
            let row_text = format!(
                "{marker} {:<16} {:<15} {:<14} {:<5} {:<9} {}",
                truncate_display(&wt.name, 16),
                format_state_badge(wt.state),
                truncate_display(&base_col, 14),
                wt.step_count,
                truncate_display(&updated_str, 9),
                sandbox_str
            );
            let clipped = truncate_display(&row_text, cols);
            if is_selected {
                let _ = writeln!(out, "{rev}{bold}{clipped}{reset}");
            } else {
                let color = match wt.state {
                    WorktreeState::Running => green,
                    WorktreeState::Staged | WorktreeState::Paused => yellow,
                    WorktreeState::Orphaned => red,
                };
                let _ = writeln!(out, "{color}{clipped}{reset}");
            }
            rendered_rows += 1;
        }
        for _ in rendered_rows..table_rows {
            out.push('\n');
        }
    }

    // 3. Diff preview pane.
    let _ = writeln!(out, "{dim}{rule}{reset}");
    let diff_focus_tag = if state.focus == FocusPane::DiffPreview {
        "[DIFF PREVIEW *]"
    } else {
        "[DIFF PREVIEW]"
    };
    let diff_header = match &state.diff {
        Some(diff) if diff.error.is_none() => {
            let total = diff.lines.len();
            let first = if total == 0 { 0 } else { state.diff_scroll + 1 };
            let last = (state.diff_scroll + diff_rows).min(total);
            format!(
                " {diff_focus_tag} {} (base={}) — {} file(s), +{} -{}  [lines {first}-{last}/{total}]",
                diff.worktree,
                truncate_display(&diff.base, 12),
                diff.summary.files_changed,
                diff.summary.insertions,
                diff.summary.deletions,
            )
        }
        Some(diff) => format!(" {diff_focus_tag} {} — error", diff.worktree),
        None => format!(" {diff_focus_tag} (press `d` to inspect diff)"),
    };
    let _ = writeln!(
        out,
        "{bold}{cyan}{}{reset}",
        truncate_display(&diff_header, cols)
    );

    let mut diff_rendered = 0;
    match &state.diff {
        Some(diff) if diff.error.is_some() => {
            let err_msg = diff.error.as_deref().unwrap_or("unknown error");
            let _ = writeln!(
                out,
                " {red}diff failed: {}{reset}",
                truncate_display(err_msg, cols.saturating_sub(14))
            );
            diff_rendered = 1;
        }
        Some(diff) if diff.lines.is_empty() => {
            let _ = writeln!(out, " {dim}(no local source changes){reset}");
            diff_rendered = 1;
        }
        Some(diff) => {
            for line in diff.lines.iter().skip(state.diff_scroll).take(diff_rows) {
                let clipped = truncate_display(line, cols.saturating_sub(1));
                let styled = if line.starts_with("+++")
                    || line.starts_with("---")
                    || line.starts_with("diff --git ")
                {
                    format!(" {bold}{clipped}{reset}")
                } else if line.starts_with('+') {
                    format!(" {green}{clipped}{reset}")
                } else if line.starts_with('-') {
                    format!(" {red}{clipped}{reset}")
                } else if line.starts_with("@@ ") {
                    format!(" {cyan}{clipped}{reset}")
                } else {
                    format!(" {clipped}")
                };
                let _ = writeln!(out, "{styled}");
                diff_rendered += 1;
            }
        }
        None => {
            let _ = writeln!(
                out,
                " {dim}(select a worktree and press `d` to load its validated diff){reset}"
            );
            diff_rendered = 1;
        }
    }
    for _ in diff_rendered..diff_rows {
        out.push('\n');
    }

    // 4. Optional modal confirmation / merge picker banner.
    match &state.mode {
        InputMode::Normal => {}
        InputMode::ConfirmRemove { target } => {
            let _ = writeln!(out, "{dim}{rule}{reset}");
            let prompt = format!(
                " CONFIRM REMOVE `{target}`: [y] safe remove  [f] force remove  [n/Esc] cancel"
            );
            let _ = writeln!(out, "{bold}{red}{}{reset}", truncate_display(&prompt, cols));
        }
        InputMode::SelectMergeSource {
            target,
            candidates,
            selected_candidate,
        } => {
            let _ = writeln!(out, "{dim}{rule}{reset}");
            let chosen = candidates
                .get(*selected_candidate)
                .map_or("-", String::as_str);
            let choices = candidates
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if i == *selected_candidate {
                        format!("[{c}]")
                    } else {
                        c.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join("  ");
            let prompt = format!(
                " MERGE INTO `{target}` (--verify) source={chosen}: {choices}  (j/k:pick Enter:merge Esc:cancel)"
            );
            let _ = writeln!(
                out,
                "{bold}{yellow}{}{reset}",
                truncate_display(&prompt, cols)
            );
        }
    }

    // 5. Status & keybinding footer.
    let _ = writeln!(out, "{dim}{rule}{reset}");
    let _ = writeln!(
        out,
        " {bold}status:{reset} {}",
        truncate_display(&state.status, cols.saturating_sub(9))
    );
    let keybar = " j/k:nav  Tab:pane  r:refresh  d:diff  m:merge+verify  p:publish  u:rollback  x:rm  q:quit";
    let _ = write!(out, "{dim}{}{reset}", truncate_display(keybar, cols));

    out
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

/// Executes one [`TuiEffect`] against [`WorkspaceEngine`] and updates `state`.
#[allow(clippy::too_many_lines)]
pub async fn execute_effect<C: WorkspaceControlClient>(
    engine: &WorkspaceEngine<C>,
    state: &mut TuiState,
    effect: TuiEffect,
) {
    match effect {
        TuiEffect::Quit => {
            state.should_quit = true;
        }
        TuiEffect::RefreshList => match engine.list(state.all_projects).await {
            Ok(list) => {
                let count = list.len();
                state.set_worktrees(list);
                state.status = format!("Loaded {count} worktree(s)");
                if let Some(wt) = state.selected_worktree() {
                    let name = wt.name.clone();
                    load_diff_into_state(engine, state, &name).await;
                }
            }
            Err(err) => {
                state.status = format!("Refresh failed: {err}");
            }
        },
        TuiEffect::LoadDiff { name } => {
            load_diff_into_state(engine, state, &name).await;
        }
        TuiEffect::MergeVerify { target, source } => {
            match engine.merge(&target, &source, true).await {
                Ok(res) => match res.status {
                    MergeStatus::Clean => {
                        let short = res
                            .step_commit
                            .as_deref()
                            .map_or("-", |s| &s[..s.len().min(12)]);
                        state.status =
                            format!("Merged `{source}` -> `{target}` cleanly (step={short})");
                    }
                    MergeStatus::Conflict => {
                        state.status = format!(
                            "Merge conflict `{source}` -> `{target}`: {}",
                            res.conflicts.join(", ")
                        );
                    }
                    MergeStatus::VerifyFailed => {
                        let code = res.verify_exit_code.unwrap_or(1);
                        let detail = res
                            .verify_output
                            .as_deref()
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .unwrap_or("test_cmd failed");
                        state.status = format!(
                            "Merge verify failed (exit={code}, rolled back `{target}`): {detail}"
                        );
                    }
                },
                Err(err) => {
                    state.status = format!("Merge failed: {err}");
                }
            }
            if let Ok(list) = engine.list(state.all_projects).await {
                state.set_worktrees(list);
            }
            if let Some(wt) = state.selected_worktree() {
                let selected_name = wt.name.clone();
                load_diff_into_state(engine, state, &selected_name).await;
            }
        }
        TuiEffect::Publish { name } => match engine.publish(&name, PublishOptions::default()).await
        {
            Ok(res) => match res.mode {
                PublishMode::Branch => {
                    if let Some(b) = &res.branch {
                        let short = &b.commit_sha[..b.commit_sha.len().min(12)];
                        state.status = format!(
                            "Published `{name}` -> branch `{}` ({short}, {} file(s))",
                            b.branch, b.summary.files_changed
                        );
                    } else {
                        state.status = format!("Published `{name}`");
                    }
                }
                PublishMode::WorkingTree => {
                    state.status = format!(
                        "Applied `{name}` to host working tree ({} file(s))",
                        res.summary.files_changed
                    );
                }
                PublishMode::Patch => {
                    state.status = format!(
                        "Exported patch for `{name}` ({} bytes)",
                        res.summary.patch_bytes
                    );
                }
            },
            Err(err) => {
                state.status = format!("Publish failed for `{name}`: {err}");
            }
        },
        TuiEffect::Rollback { name } => match engine.rollback(&name, None, None).await {
            Ok(target) => {
                let short = &target[..target.len().min(12)];
                state.status = format!("Rolled back `{name}` to {short}");
                if let Ok(list) = engine.list(state.all_projects).await {
                    state.set_worktrees(list);
                }
                load_diff_into_state(engine, state, &name).await;
            }
            Err(err) => {
                state.status = format!("Rollback failed for `{name}`: {err}");
            }
        },
        TuiEffect::Remove { name, force } => match engine.remove(&name, force).await {
            Ok(()) => {
                state.status = format!("Removed worktree `{name}`");
                if let Ok(list) = engine.list(state.all_projects).await {
                    state.set_worktrees(list);
                }
                if let Some(wt) = state.selected_worktree() {
                    let next_name = wt.name.clone();
                    load_diff_into_state(engine, state, &next_name).await;
                }
            }
            Err(err) => {
                state.status = format!("Remove `{name}` failed: {err}");
            }
        },
    }
}

async fn load_diff_into_state<C: WorkspaceControlClient>(
    engine: &WorkspaceEngine<C>,
    state: &mut TuiState,
    name: &str,
) {
    match engine.diff(name, DiffOptions::default()).await {
        Ok(diff_res) => {
            let lines = diff_res
                .patch
                .lines()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>();
            let files = diff_res.summary.files_changed;
            state.set_diff_preview(DiffPreview {
                worktree: diff_res.worktree,
                base: diff_res.base,
                summary: diff_res.summary,
                lines,
                error: None,
            });
            if state.status.starts_with("Loading diff") {
                state.status = format!("Loaded diff for `{name}` ({files} file(s))");
            }
        }
        Err(err) => {
            let msg = err.to_string();
            state.set_diff_preview(DiffPreview {
                worktree: name.to_owned(),
                base: "-".to_owned(),
                summary: PatchSummary::default(),
                lines: Vec::new(),
                error: Some(msg.clone()),
            });
            state.status = format!("Diff error for `{name}`: {msg}");
        }
    }
}

/// Parses CLI arguments for `mabox wt ui` / `mabox wt watch`.
///
/// # Errors
///
/// Returns an error string on unrecognized options or invalid numeric flags.
pub fn parse_tui_args(globals: &mut GlobalOpts, args: &[String]) -> Result<TuiCliArgs, String> {
    let mut parsed = TuiCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                parsed.run_mode = TuiRunMode::Help;
                i += 1;
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--repo" | "-C" => {
                parsed.repo = Some(PathBuf::from(take_value(args, &mut i, "--repo")?));
            }
            "--once" => {
                if parsed.run_mode != TuiRunMode::Help {
                    parsed.run_mode = TuiRunMode::Once;
                }
                i += 1;
            }
            "--all-projects" => {
                parsed.all_projects = true;
                i += 1;
            }
            "--no-color" => {
                parsed.no_color = true;
                i += 1;
            }
            "--width" => {
                let raw = take_value(args, &mut i, "--width")?;
                parsed.width = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --width `{raw}`: {e}"))?,
                );
            }
            "--height" => {
                let raw = take_value(args, &mut i, "--height")?;
                parsed.height = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --height `{raw}`: {e}"))?,
                );
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox wt ui`: {other}; run `mabox wt ui --help`"
                ));
            }
        }
    }
    Ok(parsed)
}

fn print_tui_help() {
    println!(
        "mabox wt ui (alias: watch) — Lightweight interactive terminal dashboard for parallel worktrees

USAGE
  mabox wt ui [OPTIONS]
  mabox wt watch [OPTIONS]

OPTIONS
  --repo <PATH>       Explicit Git repository path (default: auto-discover from cwd)
  --once              Render one non-interactive snapshot frame and exit (scripts/tests)
  --all-projects      Show worktrees across all local repositories
  --no-color          Disable ANSI SGR colors (also honors NO_COLOR)
  --width <COLS>      Override viewport width in columns
  --height <ROWS>     Override viewport height in rows
  --endpoint <URL>    Control-plane endpoint
  --token <TOKEN>     Control-plane API token
  --tenant <TENANT>   Tenant namespace
  -h, --help          Show this help message

KEYS
  j / k (or Up/Down)  Navigate worktrees (or scroll diff when focused)
  Tab                 Toggle focus between worktree table and diff preview
  r                   Refresh worktree list and diff
  d / Enter           Inspect validated diff for selected worktree
  m                   Merge another worktree into selected (--verify)
  p                   Publish selected worktree to host Git branch
  u                   Rollback selected worktree to previous step
  x                   Remove selected worktree (with confirmation)
  q / Ctrl-C          Quit"
    );
}

struct TerminalScreenGuard {
    raw_active: bool,
    alt_screen: bool,
}

impl TerminalScreenGuard {
    fn enter() -> Self {
        let raw_active = enable_raw_mode().is_ok();
        let alt_screen = raw_active;
        if alt_screen {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(b"\x1b[?1049h\x1b[?25l");
            let _ = stdout.flush();
        }
        Self {
            raw_active,
            alt_screen,
        }
    }
}

impl Drop for TerminalScreenGuard {
    fn drop(&mut self) {
        if self.alt_screen {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(b"\x1b[?25h\x1b[?1049l");
            let _ = stdout.flush();
        }
        if self.raw_active {
            let _ = disable_raw_mode();
        }
    }
}

fn viewport_size(args: &TuiCliArgs) -> (usize, usize) {
    let (term_cols, term_rows) = terminal::size()
        .map_or((DEFAULT_WIDTH, DEFAULT_HEIGHT), |(c, r)| {
            (usize::from(c), usize::from(r))
        });
    (
        args.width.unwrap_or(term_cols).max(MIN_WIDTH),
        args.height.unwrap_or(term_rows).max(MIN_HEIGHT),
    )
}

fn should_use_color(args: &TuiCliArgs) -> bool {
    !args.no_color && env::var_os("NO_COLOR").is_none()
}

/// Entrypoint for `mabox wt ui` / `mabox wt watch`.
///
/// # Errors
///
/// Returns an error if CLI options are invalid, repository discovery fails, or
/// stdout rendering fails.
pub async fn cmd_wt_tui(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let parsed = parse_tui_args(globals, args)?;
    if parsed.run_mode == TuiRunMode::Help {
        print_tui_help();
        return Ok(ExitCode::SUCCESS);
    }

    let engine = build_engine(globals, parsed.repo.as_ref())?;
    let repo_label = engine.settings().repo_root.file_name().map_or_else(
        || engine.settings().repo_root.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut state = TuiState::new(repo_label, parsed.all_projects);
    let use_color = should_use_color(&parsed);

    execute_effect(&engine, &mut state, TuiEffect::RefreshList).await;

    if parsed.run_mode == TuiRunMode::Once {
        let (cols, rows) = viewport_size(&parsed);
        let frame = render_dashboard(&state, cols, rows, unix_now_ms(), use_color);
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(frame.as_bytes())
            .and_then(|()| stdout.write_all(b"\n"))
            .and_then(|()| stdout.flush())
            .map_err(|err| format!("failed writing TUI snapshot: {err}"))?;
        return Ok(ExitCode::SUCCESS);
    }

    let _screen_guard = TerminalScreenGuard::enter();

    let (input_tx, mut input_rx) = mpsc::channel::<Option<Vec<u8>>>(32);
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0_u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = input_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if input_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    draw_interactive_frame(&state, &parsed, use_color)?;

    let mut tick = tokio::time::interval(AUTO_REFRESH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = tick.tick().await;

    while !state.should_quit {
        tokio::select! {
            maybe_bytes = input_rx.recv() => {
                let Some(Some(bytes)) = maybe_bytes else {
                    break;
                };
                for key in parse_keys(&bytes) {
                    let effects = state.handle_key(key);
                    for effect in effects {
                        execute_effect(&engine, &mut state, effect).await;
                    }
                    if state.should_quit {
                        break;
                    }
                }
                if !state.should_quit {
                    draw_interactive_frame(&state, &parsed, use_color)?;
                }
            }
            _ = tick.tick() => {
                if state.mode == InputMode::Normal
                    && let Ok(list) = engine.list(state.all_projects).await
                {
                    state.set_worktrees(list);
                    draw_interactive_frame(&state, &parsed, use_color)?;
                }
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn draw_interactive_frame(
    state: &TuiState,
    args: &TuiCliArgs,
    use_color: bool,
) -> Result<(), String> {
    let (cols, rows) = viewport_size(args);
    let frame = render_dashboard(state, cols, rows, unix_now_ms(), use_color);
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(b"\x1b[H\x1b[2J")
        .and_then(|()| stdout.write_all(frame.as_bytes()))
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("failed rendering TUI frame: {err}"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use mabox_workspace::{PatchSummary, WorktreeMode, WorktreeState, WorktreeStatusView};

    use super::*;

    fn sample_worktree(
        name: &str,
        state: WorktreeState,
        sandbox_id: Option<&str>,
        steps: usize,
        updated_ms: u64,
    ) -> WorktreeStatusView {
        WorktreeStatusView {
            repo_root: PathBuf::from("/tmp/demo-repo"),
            name: name.to_owned(),
            state,
            mode: WorktreeMode::LocalShadow,
            sandbox_id: sandbox_id.map(ToOwned::to_owned),
            parent_worktree: None,
            base_spec: "working-tree".to_owned(),
            base_commit: "abcdef1234567890abcdef1234567890abcdef12".to_owned(),
            step_count: steps,
            last_checkpoint_id: None,
            last_activity_unix_ms: updated_ms,
            created_at_unix_ms: updated_ms.saturating_sub(60_000),
        }
    }

    fn sample_diff(name: &str, line_count: usize) -> DiffPreview {
        let mut lines = vec![
            "diff --git a/src/lib.rs b/src/lib.rs".to_owned(),
            "--- a/src/lib.rs".to_owned(),
            "+++ b/src/lib.rs".to_owned(),
            "@@ -1,2 +1,3 @@".to_owned(),
        ];
        for idx in 0..line_count {
            lines.push(format!("+line_{idx}"));
        }
        DiffPreview {
            worktree: name.to_owned(),
            base: "refs/mabox/base".to_owned(),
            summary: PatchSummary {
                files_changed: 1,
                modified: vec!["src/lib.rs".to_owned()],
                insertions: line_count,
                deletions: 0,
                patch_bytes: 128,
                ..PatchSummary::default()
            },
            lines,
            error: None,
        }
    }

    #[test]
    fn parse_keys_handles_raw_csi_and_line_input() {
        let keys = parse_keys(b"jk\x1b[A\x1b[B\x1b[5~\x1b[6~\t\r\n\x1b\x03q");
        assert_eq!(
            keys,
            vec![
                TuiKey::Char('j'),
                TuiKey::Char('k'),
                TuiKey::Up,
                TuiKey::Down,
                TuiKey::PageUp,
                TuiKey::PageDown,
                TuiKey::Tab,
                TuiKey::Enter,
                TuiKey::Esc,
                TuiKey::CtrlC,
                TuiKey::Char('q'),
            ]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tui_state_navigation_diff_scroll_and_actions() {
        let mut state = TuiState::new("demo-repo", false);
        state.set_worktrees(vec![
            sample_worktree(
                "feat-api",
                WorktreeState::Running,
                Some("wt-1234-api"),
                3,
                1_000_000,
            ),
            sample_worktree("feat-ui", WorktreeState::Staged, None, 0, 990_000),
        ]);
        state.set_diff_preview(sample_diff("feat-api", 20));

        // Navigate down with `j` -> selects feat-ui and requests diff load.
        let eff = state.handle_key(TuiKey::Char('j'));
        assert_eq!(state.selected, 1);
        assert_eq!(
            eff,
            vec![TuiEffect::LoadDiff {
                name: "feat-ui".to_owned()
            }]
        );

        // Navigate back up with `k` -> selects feat-api.
        let eff = state.handle_key(TuiKey::Char('k'));
        assert_eq!(state.selected, 0);
        assert_eq!(
            eff,
            vec![TuiEffect::LoadDiff {
                name: "feat-api".to_owned()
            }]
        );

        // Press `d` -> focuses diff preview and emits LoadDiff.
        let eff = state.handle_key(TuiKey::Char('d'));
        assert_eq!(state.focus, FocusPane::DiffPreview);
        assert_eq!(
            eff,
            vec![TuiEffect::LoadDiff {
                name: "feat-api".to_owned()
            }]
        );

        // Scroll diff down/up while focused in DiffPreview.
        assert_eq!(state.handle_key(TuiKey::Char('j')), Vec::<TuiEffect>::new());
        assert_eq!(state.diff_scroll, 1);
        assert_eq!(state.handle_key(TuiKey::PageDown), Vec::<TuiEffect>::new());
        assert_eq!(state.diff_scroll, 11);
        assert_eq!(state.handle_key(TuiKey::Char('k')), Vec::<TuiEffect>::new());
        assert_eq!(state.diff_scroll, 10);

        // Switch focus back with Tab.
        assert_eq!(state.handle_key(TuiKey::Tab), Vec::<TuiEffect>::new());
        assert_eq!(state.focus, FocusPane::WorktreeList);

        // Refresh (`r`), publish (`p`), rollback (`u`).
        assert_eq!(
            state.handle_key(TuiKey::Char('r')),
            vec![TuiEffect::RefreshList]
        );
        assert_eq!(
            state.handle_key(TuiKey::Char('p')),
            vec![TuiEffect::Publish {
                name: "feat-api".to_owned()
            }]
        );
        assert_eq!(
            state.handle_key(TuiKey::Char('u')),
            vec![TuiEffect::Rollback {
                name: "feat-api".to_owned()
            }]
        );

        // Merge (`m`) enters picker modal and confirms on Enter.
        assert_eq!(state.handle_key(TuiKey::Char('m')), Vec::<TuiEffect>::new());
        assert_eq!(
            state.mode,
            InputMode::SelectMergeSource {
                target: "feat-api".to_owned(),
                candidates: vec!["feat-ui".to_owned()],
                selected_candidate: 0,
            }
        );
        assert_eq!(
            state.handle_key(TuiKey::Enter),
            vec![TuiEffect::MergeVerify {
                target: "feat-api".to_owned(),
                source: "feat-ui".to_owned(),
            }]
        );
        assert_eq!(state.mode, InputMode::Normal);

        // Remove (`x`) requires confirmation: `n` cancels, `x` then `y` safe removes, `x` then `f` force removes.
        assert_eq!(state.handle_key(TuiKey::Char('x')), Vec::<TuiEffect>::new());
        assert_eq!(
            state.mode,
            InputMode::ConfirmRemove {
                target: "feat-api".to_owned()
            }
        );
        assert_eq!(state.handle_key(TuiKey::Char('n')), Vec::<TuiEffect>::new());
        assert_eq!(state.mode, InputMode::Normal);

        assert_eq!(state.handle_key(TuiKey::Char('x')), Vec::<TuiEffect>::new());
        assert_eq!(
            state.handle_key(TuiKey::Char('y')),
            vec![TuiEffect::Remove {
                name: "feat-api".to_owned(),
                force: false,
            }]
        );

        assert_eq!(state.handle_key(TuiKey::Char('x')), Vec::<TuiEffect>::new());
        assert_eq!(
            state.handle_key(TuiKey::Char('f')),
            vec![TuiEffect::Remove {
                name: "feat-api".to_owned(),
                force: true,
            }]
        );

        // Quit (`q`).
        assert_eq!(state.handle_key(TuiKey::Char('q')), vec![TuiEffect::Quit]);
        assert!(state.should_quit);
    }

    #[test]
    fn render_dashboard_displays_all_columns_diff_scroll_and_color_modes() {
        let now_ms = 1_000_000 + 45_000;
        let mut state = TuiState::new("mabox", false);
        state.set_worktrees(vec![
            sample_worktree(
                "feat-api",
                WorktreeState::Running,
                Some("wt-demo-api-1"),
                4,
                1_000_000,
            ),
            sample_worktree(
                "feat-ui",
                WorktreeState::Staged,
                None,
                0,
                1_000_000 - 120_000,
            ),
        ]);
        state.set_diff_preview(sample_diff("feat-api", 12));

        let plain = render_dashboard(&state, 100, 26, now_ms, false);
        assert!(
            !plain.contains("\x1b["),
            "no ANSI escapes in --no-color mode"
        );
        assert!(plain.contains("mabox wt ui — mabox"));
        assert!(plain.contains("feat-api"));
        assert!(plain.contains("running/mat"));
        assert!(plain.contains("staged/dormant"));
        assert!(plain.contains("abcdef1"));
        assert!(plain.contains("45s ago"));
        assert!(plain.contains("wt-demo-api-1"));
        assert!(plain.contains("(deferred)"));
        assert!(plain.contains("+line_0"));
        assert!(plain.contains("m:merge+verify"));

        // Scrolled diff view advances visible lines.
        state.diff_scroll = 6;
        let scrolled = render_dashboard(&state, 100, 26, now_ms, false);
        assert!(scrolled.contains("+line_5"));
        assert!(!scrolled.contains("diff --git a/src/lib.rs"));

        // Color mode emits ANSI SGR escapes and modal prompt when removing.
        state.mode = InputMode::ConfirmRemove {
            target: "feat-api".to_owned(),
        };
        let colored = render_dashboard(&state, 100, 26, now_ms, true);
        assert!(colored.contains("\x1b["));
        assert!(colored.contains("CONFIRM REMOVE `feat-api`"));
    }

    #[test]
    fn parse_tui_args_supports_once_repo_and_dimensions() {
        let mut globals = GlobalOpts::from_env();
        let args = vec![
            "--once".to_owned(),
            "--no-color".to_owned(),
            "--repo".to_owned(),
            "/tmp/repo".to_owned(),
            "--width".to_owned(),
            "120".to_owned(),
            "--height".to_owned(),
            "40".to_owned(),
        ];
        let parsed = parse_tui_args(&mut globals, &args).expect("parse tui args");
        assert_eq!(parsed.run_mode, TuiRunMode::Once);
        assert!(parsed.no_color);
        assert_eq!(parsed.repo, Some(PathBuf::from("/tmp/repo")));
        assert_eq!(parsed.width, Some(120));
        assert_eq!(parsed.height, Some(40));

        let err = parse_tui_args(&mut globals, &["--invalid".to_owned()]).expect_err("unknown");
        assert!(err.contains("unknown option"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn tui_execute_effect_dispatches_refresh_diff_merge_publish_rollback_and_rm() {
        use std::collections::BTreeMap;

        use mabox_workspace::ForkOptions;

        let tmp = crate::wt_mcp::tests::TestDir::new("tui-effects");
        let (_repo, engine) = crate::wt_mcp::tests::make_test_engine(&tmp);

        let mut opts_a = ForkOptions::new("agent-a");
        opts_a.eager = true;
        engine.fork(opts_a).await.expect("fork agent-a");

        let mut opts_b = ForkOptions::new("agent-b");
        opts_b.eager = true;
        engine.fork(opts_b).await.expect("fork agent-b");

        let edit_a = engine
            .exec(
                "agent-a",
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    "printf 'pub fn val() -> u32 {\\n    10\\n}\\n' > src/lib.rs".to_owned(),
                ],
                None,
                BTreeMap::new(),
                None,
            )
            .await
            .expect("edit agent-a");
        assert_eq!(edit_a.exit_code, 0, "stderr: {}", edit_a.stderr_lossy());
        let _ = engine
            .step("agent-a", "step 1", false)
            .await
            .expect("step agent-a");

        let edit_b = engine
            .exec(
                "agent-b",
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    "printf 'extra\\n' > EXTRA.md".to_owned(),
                ],
                None,
                BTreeMap::new(),
                None,
            )
            .await
            .expect("edit agent-b");
        assert_eq!(edit_b.exit_code, 0, "stderr: {}", edit_b.stderr_lossy());

        let mut state = TuiState::new("repo", false);
        execute_effect(&engine, &mut state, TuiEffect::RefreshList).await;
        assert_eq!(state.worktrees.len(), 2);
        assert!(state.diff.is_some());
        let diff_text = state.diff.as_ref().expect("diff").lines.join("\n");
        assert!(diff_text.contains("+    10"));

        execute_effect(
            &engine,
            &mut state,
            TuiEffect::MergeVerify {
                target: "agent-a".to_owned(),
                source: "agent-b".to_owned(),
            },
        )
        .await;
        assert!(
            state.status.contains("cleanly"),
            "unexpected merge status: {}",
            state.status
        );

        execute_effect(
            &engine,
            &mut state,
            TuiEffect::Publish {
                name: "agent-a".to_owned(),
            },
        )
        .await;
        assert!(
            state.status.contains("Published `agent-a`"),
            "unexpected publish status: {}",
            state.status
        );

        execute_effect(
            &engine,
            &mut state,
            TuiEffect::Rollback {
                name: "agent-a".to_owned(),
            },
        )
        .await;
        assert!(
            state.status.contains("Rolled back `agent-a`"),
            "unexpected rollback status: {}",
            state.status
        );

        execute_effect(
            &engine,
            &mut state,
            TuiEffect::Remove {
                name: "agent-b".to_owned(),
                force: true,
            },
        )
        .await;
        assert_eq!(state.worktrees.len(), 1);
        assert_eq!(state.worktrees[0].name, "agent-a");
    }
}
