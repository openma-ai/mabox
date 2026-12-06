//! Fail-closed host-side Git patch parser, path validator, and glob matcher.
//!
//! Treats every byte exported from an isolated microVM as untrusted input.
//! Before any patch is printed, merged, or published to the host repository,
//! [`validate_patch`] parses all Git diff headers and rejects:
//! - oversized patches (`> max_patch_bytes`),
//! - path traversal (`..`), NUL bytes, absolute paths, or Windows drive letters,
//! - any `.git` / `.git/**` path (checked case-insensitively),
//! - any path matching configured `hide_paths` (`.env`, `.env.*`, `*.pem`, etc.),
//! - any symlink (`mode 120000`) whose target is absolute or escapes the repo root.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::workspace::{
    PatchHunkEffect, PatchHunkError, PatchHunkEvent, PatchHunkFsm, PatchHunkState,
    classify_hunk_line,
};
use serde::{Deserialize, Serialize};

use crate::WorkspaceError;

/// Summary extracted from a validated Git unified/binary patch.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchSummary {
    pub files_changed: usize,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub renamed: Vec<(String, String)>,
    pub insertions: usize,
    pub deletions: usize,
    pub patch_bytes: usize,
}

impl PatchSummary {
    /// Returns true if the patch makes no file changes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files_changed == 0
    }
}

/// Validates a raw Git patch exported from a guest sandbox against strict host
/// security invariants and returns a structured [`PatchSummary`].
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if any size, path, hidden-file, or
/// symlink invariant is violated.
pub fn validate_patch(
    patch_bytes: &[u8],
    hide_paths: &[String],
    max_patch_bytes: usize,
) -> Result<PatchSummary, WorkspaceError> {
    validate_patch_with_existing_symlinks(
        patch_bytes,
        hide_paths,
        max_patch_bytes,
        &BTreeSet::new(),
    )
}

/// Validates a raw Git patch exported from a guest sandbox while also treating
/// every path in `existing_symlinks` as a symlink (`mode 120000`) unless the
/// patch explicitly converts it to a regular file via `new mode 100644/100755`.
///
/// This prevents a guest patch from omitting the optional `index ... 120000`
/// header to silently retarget an already-tracked host symlink to `/etc/passwd`,
/// `.git/hooks/...`, or a hidden path.
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if any size, path, hidden-file, or
/// symlink invariant is violated.
#[allow(clippy::too_many_lines)]
pub fn validate_patch_with_existing_symlinks(
    patch_bytes: &[u8],
    hide_paths: &[String],
    max_patch_bytes: usize,
    existing_symlinks: &BTreeSet<String>,
) -> Result<PatchSummary, WorkspaceError> {
    if patch_bytes.len() > max_patch_bytes {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch size {} bytes exceeds maximum allowed {} bytes",
            patch_bytes.len(),
            max_patch_bytes
        )));
    }
    if patch_bytes.is_empty() {
        return Ok(PatchSummary::default());
    }

    let text = String::from_utf8_lossy(patch_bytes);
    let mut summary = PatchSummary {
        patch_bytes: patch_bytes.len(),
        ..PatchSummary::default()
    };

    let mut current_old: Option<String> = None;
    let mut current_new: Option<String> = None;
    let mut current_is_new = false;
    let mut current_is_deleted = false;
    let mut current_is_symlink = false;
    let mut current_rename_from: Option<String> = None;
    let mut current_rename_to: Option<String> = None;
    let mut saw_plus = false;
    let mut saw_hunk = false;
    let mut hunk_fsm = PatchHunkState::outside();
    let mut seen_files: BTreeSet<String> = BTreeSet::new();

    let flush_file = |summary: &mut PatchSummary,
                      seen_files: &mut BTreeSet<String>,
                      old_p: &mut Option<String>,
                      new_p: &mut Option<String>,
                      is_new: &mut bool,
                      is_del: &mut bool,
                      ren_from: &mut Option<String>,
                      ren_to: &mut Option<String>| {
        if let (Some(from), Some(to)) = (ren_from.take(), ren_to.take()) {
            seen_files.insert(to.clone());
            summary.renamed.push((from, to));
        } else if *is_new {
            if let Some(p) = new_p.as_ref().or(old_p.as_ref()) {
                seen_files.insert(p.clone());
                summary.added.push(p.clone());
            }
        } else if *is_del {
            if let Some(p) = old_p.as_ref().or(new_p.as_ref()) {
                seen_files.insert(p.clone());
                summary.deleted.push(p.clone());
            }
        } else if let Some(p) = new_p.as_ref().or(old_p.as_ref()) {
            seen_files.insert(p.clone());
            summary.modified.push(p.clone());
        }
        *old_p = None;
        *new_p = None;
        *is_new = false;
        *is_del = false;
    };

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if hunk_fsm.in_hunk {
            let ev = classify_hunk_line(line);
            let (next_hunk, effect) = PatchHunkFsm::transition(hunk_fsm, ev).map_err(|err| {
                match err {
                    PatchHunkError::UnexpectedAddedLine => WorkspaceError::UnsafePatch(format!(
                        "unexpected `+` line past declared hunk bounds: `{line}`"
                    )),
                    PatchHunkError::UnexpectedDeletedLine => WorkspaceError::UnsafePatch(format!(
                        "unexpected `-` line past declared hunk bounds: `{line}`"
                    )),
                    PatchHunkError::UnexpectedContextLine => WorkspaceError::UnsafePatch(
                        "unexpected context line past declared hunk bounds".to_owned(),
                    ),
                    PatchHunkError::MalformedLineInHunk { old_rem, new_rem } => {
                        WorkspaceError::UnsafePatch(format!(
                            "malformed line inside unfinished hunk (old_rem={old_rem}, new_rem={new_rem}): `{line}`"
                        ))
                    }
                    other => WorkspaceError::UnsafePatch(format!(
                        "invalid patch hunk transition: {other:?}"
                    )),
                }
            })?;
            mabox_core::invariant!(
                PatchHunkFsm::check_invariants(&next_hunk).is_ok(),
                "patch hunk FSM invariant violated"
            );
            hunk_fsm = next_hunk;
            match effect {
                Some(PatchHunkEffect::RecordInsertion) => {
                    summary.insertions += 1;
                    if current_is_symlink && let Some(added) = line.strip_prefix('+') {
                        let link_path = current_new
                            .as_deref()
                            .or(current_old.as_deref())
                            .unwrap_or("<unknown>");
                        validate_symlink_target_with_hide_paths(link_path, added, hide_paths)?;
                    }
                }
                Some(PatchHunkEffect::RecordDeletion) => {
                    summary.deletions += 1;
                }
                None => {}
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(
                &mut summary,
                &mut seen_files,
                &mut current_old,
                &mut current_new,
                &mut current_is_new,
                &mut current_is_deleted,
                &mut current_rename_from,
                &mut current_rename_to,
            );
            current_is_symlink = false;
            saw_plus = false;
            saw_hunk = false;

            let (a_path, b_path) = parse_diff_git_paths(rest)?;
            validate_repo_relative_path(&a_path, hide_paths)?;
            validate_repo_relative_path(&b_path, hide_paths)?;
            if existing_symlinks.contains(&a_path) || existing_symlinks.contains(&b_path) {
                current_is_symlink = true;
            }
            current_old = Some(a_path);
            current_new = Some(b_path);
            continue;
        }

        if let Some(mode) = line.strip_prefix("new file mode ") {
            current_is_new = true;
            current_is_symlink = parse_git_mode_is_symlink(mode)?;
            continue;
        }
        if let Some(mode) = line.strip_prefix("new mode ") {
            current_is_symlink = parse_git_mode_is_symlink(mode)?;
            continue;
        }
        if let Some(mode) = line.strip_prefix("old mode ") {
            if parse_git_mode_is_symlink(mode)? {
                current_is_symlink = true;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("index ") {
            let mut parts = rest.split_whitespace();
            let _hashes = parts.next();
            if let Some(mode_tok) = parts.next()
                && parse_git_mode_is_symlink(mode_tok)?
            {
                current_is_symlink = true;
            }
            continue;
        }
        if let Some(mode) = line.strip_prefix("deleted file mode ") {
            let _ = parse_git_mode_is_symlink(mode)?;
            current_is_deleted = true;
            continue;
        }
        if let Some(from_raw) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("copy from "))
        {
            let path = unquote_git_path(from_raw.trim())?;
            validate_repo_relative_path(&path, hide_paths)?;
            if existing_symlinks.contains(&path) {
                current_is_symlink = true;
            }
            current_rename_from = Some(path);
            continue;
        }
        if let Some(to_raw) = line
            .strip_prefix("rename to ")
            .or_else(|| line.strip_prefix("copy to "))
        {
            let path = unquote_git_path(to_raw.trim())?;
            validate_repo_relative_path(&path, hide_paths)?;
            if existing_symlinks.contains(&path) {
                current_is_symlink = true;
            }
            current_rename_to = Some(path);
            continue;
        }
        if let Some(old_raw) = line.strip_prefix("--- ") {
            if saw_plus || saw_hunk {
                flush_file(
                    &mut summary,
                    &mut seen_files,
                    &mut current_old,
                    &mut current_new,
                    &mut current_is_new,
                    &mut current_is_deleted,
                    &mut current_rename_from,
                    &mut current_rename_to,
                );
                current_is_symlink = false;
                saw_plus = false;
                saw_hunk = false;
            }
            let cleaned = strip_header_timestamp(old_raw);
            if cleaned == "/dev/null" {
                current_is_new = true;
            } else {
                let path = strip_git_prefix(&unquote_git_path(cleaned)?, 'a');
                validate_repo_relative_path(&path, hide_paths)?;
                if existing_symlinks.contains(&path) {
                    current_is_symlink = true;
                }
                current_old = Some(path);
            }
            continue;
        }
        if let Some(new_raw) = line.strip_prefix("+++ ") {
            let cleaned = strip_header_timestamp(new_raw);
            if cleaned == "/dev/null" {
                current_is_deleted = true;
            } else {
                let path = strip_git_prefix(&unquote_git_path(cleaned)?, 'b');
                validate_repo_relative_path(&path, hide_paths)?;
                if existing_symlinks.contains(&path) {
                    current_is_symlink = true;
                }
                current_new = Some(path);
            }
            saw_plus = true;
            continue;
        }
        if line.starts_with("@@ ") {
            let (old_len, new_len) = parse_hunk_header_counts(line)?;
            let (next_hunk, _) =
                PatchHunkFsm::transition(hunk_fsm, PatchHunkEvent::EnterHunk { old_len, new_len })
                    .map_err(|err| {
                        WorkspaceError::UnsafePatch(format!("invalid hunk header: {err:?}"))
                    })?;
            mabox_core::invariant!(
                PatchHunkFsm::check_invariants(&next_hunk).is_ok(),
                "patch hunk FSM invariant violated on EnterHunk"
            );
            hunk_fsm = next_hunk;
            saw_hunk = true;
            continue;
        }
        if line == "GIT binary patch" {
            if current_is_symlink {
                return Err(WorkspaceError::UnsafePatch(
                    "binary patch for symlink mode 120000 is not permitted".to_owned(),
                ));
            }
            let (next_hunk, _) =
                PatchHunkFsm::transition(hunk_fsm, PatchHunkEvent::ResetForBinaryPatch).map_err(
                    |err| WorkspaceError::UnsafePatch(format!("invalid binary patch: {err:?}")),
                )?;
            hunk_fsm = next_hunk;
        }
    }

    if let Err(PatchHunkError::TruncatedHunk { old_rem, new_rem }) =
        PatchHunkFsm::transition(hunk_fsm, PatchHunkEvent::EndOfPatch)
    {
        return Err(WorkspaceError::UnsafePatch(format!(
            "truncated hunk at end of patch (old_rem={old_rem}, new_rem={new_rem})"
        )));
    }

    flush_file(
        &mut summary,
        &mut seen_files,
        &mut current_old,
        &mut current_new,
        &mut current_is_new,
        &mut current_is_deleted,
        &mut current_rename_from,
        &mut current_rename_to,
    );
    summary.files_changed = seen_files.len();

    Ok(summary)
}

/// Validates a single repository-relative path against traversal, `.git/**`,
/// and `hide_paths` rules.
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if the path is disallowed.
pub fn validate_repo_relative_path(
    path: &str,
    hide_paths: &[String],
) -> Result<(), WorkspaceError> {
    if path.is_empty() {
        return Err(WorkspaceError::UnsafePatch(
            "patch references empty path".to_owned(),
        ));
    }
    if path.contains('\0') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path contains NUL byte: {path:?}"
        )));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path must be repository-relative, got absolute path `{path}`"
        )));
    }
    if path.contains('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path contains backslash `{path}`"
        )));
    }
    if path.len() >= 2 && path.as_bytes()[1] == b':' && path.as_bytes()[0].is_ascii_alphabetic() {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path contains Windows drive prefix `{path}`"
        )));
    }

    let normalized = path.trim_start_matches("./");
    let parts: Vec<&str> = normalized.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        if *part == ".." || *part == "." || part.is_empty() {
            return Err(WorkspaceError::UnsafePatch(format!(
                "patch path contains forbidden segment `{part}`: `{path}`"
            )));
        }
        // Case-insensitive `.git` guard prevents macOS/Windows bypasses like `.GIT/hooks`.
        if part.eq_ignore_ascii_case(".git") {
            return Err(WorkspaceError::UnsafePatch(format!(
                "patch attempts to modify forbidden Git metadata path `{path}`"
            )));
        }
        // Reject `.gitmodules` tampering only if explicitly hidden; `.git` dirs at any depth are rejected.
        let _ = idx;
    }

    if is_path_hidden(normalized, hide_paths) {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch attempts to modify hidden/protected path `{path}`"
        )));
    }

    Ok(())
}

/// Checks whether a repository-relative POSIX path matches any `hide_paths` rule.
#[must_use]
pub fn is_path_hidden(rel_path: &str, hide_paths: &[String]) -> bool {
    let normalized = rel_path.trim_start_matches("./").trim_start_matches('/');
    if normalized.is_empty() {
        return false;
    }
    hide_paths
        .iter()
        .any(|pattern| matches_hide_pattern(normalized, pattern))
}

/// Validates that a symlink at `link_rel_path` pointing to `target` stays
/// strictly inside the repository root.
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if the symlink target is absolute
/// or escapes the repository root.
pub fn validate_symlink_target(link_rel_path: &str, target: &str) -> Result<(), WorkspaceError> {
    validate_symlink_target_with_hide_paths(link_rel_path, target, &[])
}

pub(crate) fn validate_symlink_target_with_hide_paths(
    link_rel_path: &str,
    target: &str,
    hide_paths: &[String],
) -> Result<(), WorkspaceError> {
    if target.is_empty() || target.contains('\0') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` has empty or NUL target"
        )));
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` points to absolute target `{target}`"
        )));
    }
    if target.contains('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` target contains backslash `{target}`"
        )));
    }
    if target.len() >= 2
        && target.as_bytes()[1] == b':'
        && target.as_bytes()[0].is_ascii_alphabetic()
    {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` points to drive-prefixed target `{target}`"
        )));
    }

    let mut stack: Vec<String> = Vec::new();
    if let Some(parent) = Path::new(link_rel_path).parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                stack.push(seg.to_string_lossy().into_owned());
            }
        }
    }

    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(WorkspaceError::UnsafePatch(format!(
                        "symlink `{link_rel_path}` escapes repository root via target `{target}`"
                    )));
                }
            }
            normal => {
                if normal.eq_ignore_ascii_case(".git") {
                    return Err(WorkspaceError::UnsafePatch(format!(
                        "symlink `{link_rel_path}` points into `.git` via `{target}`"
                    )));
                }
                stack.push(normal.to_owned());
            }
        }
    }

    let resolved = stack.join("/");
    if !resolved.is_empty() && is_path_hidden(&resolved, hide_paths) {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` points to hidden/protected path `{resolved}` via `{target}`"
        )));
    }

    Ok(())
}

fn parse_hunk_header_counts(line: &str) -> Result<(usize, usize), WorkspaceError> {
    let rest = line
        .strip_prefix("@@ ")
        .ok_or_else(|| WorkspaceError::UnsafePatch(format!("malformed hunk header: `{line}`")))?;
    let end = rest.find(" @@").ok_or_else(|| {
        WorkspaceError::UnsafePatch(format!("unterminated hunk header: `{line}`"))
    })?;
    let ranges = rest[..end].trim();
    let mut parts = ranges.split_whitespace();
    let old_spec = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| {
            WorkspaceError::UnsafePatch(format!("malformed old hunk range in `{line}`"))
        })?;
    let new_spec = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| {
            WorkspaceError::UnsafePatch(format!("malformed new hunk range in `{line}`"))
        })?;
    if parts.next().is_some() {
        return Err(WorkspaceError::UnsafePatch(format!(
            "unexpected extra tokens in hunk header: `{line}`"
        )));
    }
    let parse_len = |spec: &str| -> Result<usize, WorkspaceError> {
        if let Some((start_str, len_str)) = spec.split_once(',') {
            start_str.parse::<usize>().map_err(|_| {
                WorkspaceError::UnsafePatch(format!("invalid hunk start `{start_str}` in `{line}`"))
            })?;
            len_str.parse::<usize>().map_err(|_| {
                WorkspaceError::UnsafePatch(format!("invalid hunk length `{len_str}` in `{line}`"))
            })
        } else {
            spec.parse::<usize>().map_err(|_| {
                WorkspaceError::UnsafePatch(format!("invalid hunk start `{spec}` in `{line}`"))
            })?;
            Ok(1)
        }
    };
    Ok((parse_len(old_spec)?, parse_len(new_spec)?))
}

fn matches_hide_pattern(path: &str, raw_pattern: &str) -> bool {
    let pattern = raw_pattern
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/');
    if pattern.is_empty() {
        return false;
    }

    // Exact or directory-prefix match (e.g. `.git/hooks` hides `.git/hooks/pre-commit`).
    let candidate = path.to_ascii_lowercase();
    let rule = pattern.to_ascii_lowercase();
    if candidate == rule || candidate.starts_with(&format!("{rule}/")) {
        return true;
    }

    if rule.contains('/') {
        if glob_match(&rule, &candidate) {
            return true;
        }
        // Directory glob prefix match (e.g. `secrets/*` matches `secrets/a/b`).
        return glob_match(&format!("{rule}/**"), &candidate);
    }

    // Basename-style pattern (e.g. `.env`, `.env.*`, `*.pem`) matches any segment.
    candidate
        .split('/')
        .any(|segment| glob_match(&rule, segment))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(pattern: &[char], text: &[char]) -> bool {
    let (mut p_idx, mut t_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut wildcard_text = 0usize;
    let mut star_crosses_slash = false;

    while t_idx < text.len() {
        if p_idx + 1 < pattern.len() && pattern[p_idx] == '*' && pattern[p_idx + 1] == '*' {
            // Consume `**` (and optional trailing `/`).
            let mut next_pi = p_idx + 2;
            if next_pi < pattern.len() && pattern[next_pi] == '/' {
                next_pi += 1;
            }
            if glob_match_slice(&pattern[next_pi..], &text[t_idx..]) {
                return true;
            }
            t_idx += 1;
            continue;
        }
        if p_idx < pattern.len()
            && (pattern[p_idx] == '?' && text[t_idx] != '/' || pattern[p_idx] == text[t_idx])
        {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pattern.len() && pattern[p_idx] == '*' {
            wildcard_pat = Some(p_idx);
            wildcard_text = t_idx;
            star_crosses_slash = false;
            p_idx += 1;
        } else if let Some(sp) = wildcard_pat {
            if !star_crosses_slash && text[wildcard_text] == '/' {
                return false;
            }
            wildcard_text += 1;
            t_idx = wildcard_text;
            p_idx = sp + 1;
        } else {
            return false;
        }
    }

    while p_idx < pattern.len() {
        if p_idx + 1 < pattern.len() && pattern[p_idx] == '*' && pattern[p_idx + 1] == '*' {
            p_idx += 2;
            if p_idx < pattern.len() && pattern[p_idx] == '/' {
                p_idx += 1;
            }
        } else if pattern[p_idx] == '*' {
            p_idx += 1;
        } else {
            break;
        }
    }

    p_idx == pattern.len()
}

/// Parses a Git octal mode token (e.g. `100644`, `0120000`, `120777`) and
/// returns `true` when the file type bits (`mode & 0o170000`) denote a symlink
/// (`0o120000`). Rejects malformed octal or unsupported special file types.
fn parse_git_mode_is_symlink(raw_mode: &str) -> Result<bool, WorkspaceError> {
    let trimmed = raw_mode.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(WorkspaceError::UnsafePatch(format!(
            "invalid octal Git mode `{trimmed}`"
        )));
    }
    let parsed = u32::from_str_radix(trimmed, 8).map_err(|_| {
        WorkspaceError::UnsafePatch(format!("out-of-range octal Git mode `{trimmed}`"))
    })?;
    let file_type = parsed & 0o170_000;
    match file_type {
        0o100_000 | 0o160_000 => Ok(false),
        0o120_000 => Ok(true),
        _ => Err(WorkspaceError::UnsafePatch(format!(
            "unsupported Git mode `{trimmed}` (file type {file_type:#o})"
        ))),
    }
}

fn strip_header_timestamp(raw: &str) -> &str {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return &trimmed[..=idx];
            }
        }
    }
    trimmed.split('\t').next().unwrap_or(trimmed).trim()
}

fn strip_git_prefix(path: &str, prefix: char) -> String {
    let tag = format!("{prefix}/");
    path.strip_prefix(&tag).unwrap_or(path).to_owned()
}

fn parse_diff_git_paths(rest: &str) -> Result<(String, String), WorkspaceError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(WorkspaceError::UnsafePatch(
            "malformed `diff --git` header: missing path".to_owned(),
        ));
    }
    // Quoted first or second token: parse strictly and reject any trailing junk.
    if trimmed.starts_with('"') {
        let (first_token, remainder) = take_quoted_git_token(trimmed)?;
        let rem = remainder.trim_start();
        let (second_token, trailing) = if rem.starts_with('"') {
            take_quoted_git_token(rem)?
        } else {
            (rem, "")
        };
        if second_token.is_empty() || !trailing.trim().is_empty() {
            return Err(WorkspaceError::UnsafePatch(format!(
                "malformed `diff --git` header: `{trimmed}`"
            )));
        }
        let a = strip_git_prefix(&unquote_git_path(first_token)?, 'a');
        let b = strip_git_prefix(&unquote_git_path(second_token)?, 'b');
        return Ok((a, b));
    }

    // Symmetric unquoted `a/<X> b/<X>` (handles arbitrary spaces and literal ` b/` inside `<X>`!).
    if trimmed.len() >= 5 && (trimmed.len() - 1).is_multiple_of(2) {
        let mid = (trimmed.len() - 1) / 2;
        if trimmed.is_char_boundary(mid)
            && trimmed.as_bytes()[mid] == b' '
            && trimmed.starts_with("a/")
            && trimmed[mid + 1..].starts_with("b/")
            && trimmed[2..mid] == trimmed[mid + 3..]
        {
            let path = trimmed[2..mid].to_owned();
            return Ok((path.clone(), path));
        }
    }

    // Unquoted first token followed by quoted second token (`a/<old> "b/<new>"`).
    if let Some(q_pos) = trimmed.find(" \"") {
        let first_token = &trimmed[..q_pos];
        let (second_token, trailing) = take_quoted_git_token(&trimmed[q_pos + 1..])?;
        if !trailing.trim().is_empty() {
            return Err(WorkspaceError::UnsafePatch(format!(
                "unexpected trailing content in `diff --git` header: `{trimmed}`"
            )));
        }
        let a = strip_git_prefix(&unquote_git_path(first_token)?, 'a');
        let b = strip_git_prefix(&unquote_git_path(second_token)?, 'b');
        return Ok((a, b));
    }

    // Asymmetric unquoted `a/<old> b/<new>`: require a unique, unambiguous ` b/` delimiter
    // (or a single space if non-standard prefixes are used).
    let b_splits: Vec<usize> = trimmed.match_indices(" b/").map(|(idx, _)| idx).collect();
    if b_splits.len() == 1 {
        let split_pos = b_splits[0];
        let a = strip_git_prefix(&unquote_git_path(&trimmed[..split_pos])?, 'a');
        let b = strip_git_prefix(&unquote_git_path(&trimmed[split_pos + 1..])?, 'b');
        return Ok((a, b));
    }
    if b_splits.len() > 1 {
        return Err(WorkspaceError::UnsafePatch(format!(
            "ambiguous unquoted `diff --git` header with multiple ` b/` delimiters: `{trimmed}`"
        )));
    }
    let parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        let a = strip_git_prefix(&unquote_git_path(parts[0])?, 'a');
        let b = strip_git_prefix(&unquote_git_path(parts[1])?, 'b');
        return Ok((a, b));
    }
    Err(WorkspaceError::UnsafePatch(format!(
        "malformed `diff --git` header: `{trimmed}`"
    )))
}

fn take_quoted_git_token(input: &str) -> Result<(&str, &str), WorkspaceError> {
    if !input.starts_with('"') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "expected quoted path token in `diff --git` header: `{input}`"
        )));
    }
    let mut escaped = false;
    for (idx, ch) in input.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Ok((&input[..=idx], &input[idx + 1..]));
        }
    }
    Err(WorkspaceError::UnsafePatch(format!(
        "unterminated quoted path in `diff --git` header: `{input}`"
    )))
}

fn unquote_git_path(token: &str) -> Result<String, WorkspaceError> {
    let Some(inner) = token.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Ok(token.to_owned());
    };
    let mut bytes = Vec::with_capacity(inner.len());
    let raw = inner.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' {
            bytes.push(raw[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= raw.len() {
            return Err(WorkspaceError::UnsafePatch(
                "dangling escape in quoted Git path".to_owned(),
            ));
        }
        match raw[i] {
            b'\\' => {
                bytes.push(b'\\');
                i += 1;
            }
            b'"' => {
                bytes.push(b'"');
                i += 1;
            }
            b'n' => {
                bytes.push(b'\n');
                i += 1;
            }
            b'r' => {
                bytes.push(b'\r');
                i += 1;
            }
            b't' => {
                bytes.push(b'\t');
                i += 1;
            }
            b'0'..=b'7' => {
                if i + 2 >= raw.len() {
                    return Err(WorkspaceError::UnsafePatch(
                        "truncated octal escape in quoted Git path".to_owned(),
                    ));
                }
                let oct = std::str::from_utf8(&raw[i..i + 3]).map_err(|_| {
                    WorkspaceError::UnsafePatch("invalid UTF-8 in octal escape".to_owned())
                })?;
                let val = u8::from_str_radix(oct, 8).map_err(|_| {
                    WorkspaceError::UnsafePatch(format!("invalid octal escape `\\{oct}`"))
                })?;
                bytes.push(val);
                i += 3;
            }
            other => {
                bytes.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(bytes).map_err(|_| {
        WorkspaceError::UnsafePatch("quoted Git path contains invalid UTF-8".to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unified_diff_smuggled_after_completed_hunk_without_diff_git() {
        let hides = vec![".env".to_owned(), ".env.*".to_owned(), "*.pem".to_owned()];
        let smuggled_env = concat!(
            "diff --git a/README.md b/README.md\n",
            "--- a/README.md\n",
            "+++ b/README.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
            "--- /dev/null\n",
            "+++ b/.env\n",
            "@@ -0,0 +1,1 @@\n",
            "+SECRET=pwned\n",
        );
        assert!(matches!(
            validate_patch(smuggled_env.as_bytes(), &hides, 65536),
            Err(WorkspaceError::UnsafePatch(_))
        ));

        let smuggled_git_hook = concat!(
            "diff --git a/README.md b/README.md\n",
            "--- a/README.md\n",
            "+++ b/README.md\n",
            "@@ -1 +1 @@\n",
            "-a\n",
            "+b\n",
            "\\ No newline at end of file\n",
            "--- /dev/null\n",
            "+++ b/.git/hooks/post-checkout\n",
            "@@ -0,0 +1 @@\n",
            "+#!/bin/sh\n",
        );
        assert!(matches!(
            validate_patch(smuggled_git_hook.as_bytes(), &hides, 65536),
            Err(WorkspaceError::UnsafePatch(_))
        ));
    }

    #[test]
    fn allows_multi_hunk_diff_and_rejects_hidden_or_backslash_symlinks() {
        let hides = vec![".env".to_owned(), ".env.*".to_owned(), "*.pem".to_owned()];
        let multi_hunk = concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,2 +1,2 @@\n",
            " fn a() {}\n",
            "-fn b() {}\n",
            "+fn b_new() {}\n",
            "@@ -10,1 +10,2 @@\n",
            " fn c() {}\n",
            "+fn d() {}\n",
        );
        let summary = validate_patch(multi_hunk.as_bytes(), &hides, 65536).expect("valid patch");
        assert_eq!(summary.files_changed, 1);
        assert_eq!(summary.insertions, 2);
        assert_eq!(summary.deletions, 1);

        // Symlink pointing to hidden `.env` must be rejected.
        let hidden_symlink = concat!(
            "diff --git a/src/env_link b/src/env_link\n",
            "new file mode 120000\n",
            "--- /dev/null\n",
            "+++ b/src/env_link\n",
            "@@ -0,0 +1 @@\n",
            "+../.env\n",
        );
        assert!(matches!(
            validate_patch(hidden_symlink.as_bytes(), &hides, 65536),
            Err(WorkspaceError::UnsafePatch(_))
        ));

        // Symlink containing backslash separator must be rejected.
        assert!(matches!(
            validate_symlink_target("src/link", "..\\..\\.git\\config"),
            Err(WorkspaceError::UnsafePatch(_))
        ));
    }
}
