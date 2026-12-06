//! Local worktree metadata registry (`~/.mabox/worktrees/<repo-id>/state.json`).
//!
//! Stored strictly outside the host repository so `git status` stays clean.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::WorkspaceError;
use crate::config::repo_id;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_sibling_tmp_path(path: &Path) -> PathBuf {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path.file_name().map_or_else(
        || "state.json".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let tmp_name = format!("{file_name}.tmp.{}.{seq}", std::process::id());
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn atomic_write_bytes(path: &Path, encoded: &[u8]) -> Result<(), WorkspaceError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_sibling_tmp_path(path);
    fs::write(&tmp, encoded)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Current JSON schema version for `state.json`.
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Observed lifecycle state of an isolated worktree.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeState {
    /// Frozen base exists and edits are staged on host; microVM will boot
    /// transparently on first `exec` / `shell` / `preview`.
    Staged,
    /// Underlying microVM sandbox is actively running.
    Running,
    /// Underlying microVM sandbox is paused (and possibly evicted to 0 MiB RAM).
    Paused,
    /// Underlying sandbox was destroyed externally; registry entry is stale.
    Orphaned,
}

/// Backing isolation mode for a worktree.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeMode {
    /// Local `MountKind::Shadow` over a frozen `CoW` lowerdir (`VirtioFS + overlayfs`).
    LocalShadow,
    /// Local `MountKind::Block` backed by an O(1) `CoW`-cloned per-repo `base.ext4`
    /// disk attached natively as `/dev/vdb`.
    LocalBlock,
    /// Cloud or template-backed sandbox (`ADR-011` Golden Snapshot).
    CloudTemplate,
}

/// Persistent metadata describing a repository's shared `base.ext4` block image.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BaseDiskMeta {
    /// Commit currently checked out in `base.ext4`'s working tree.
    pub checked_out_commit: String,
    /// Commits guaranteed to exist inside `base.ext4`'s `.git/objects`.
    #[serde(default)]
    pub synced_commits: Vec<String>,
    /// Effective `hide_paths` stripped when `base.ext4` was built.
    #[serde(default)]
    pub hide_paths: Vec<String>,
    /// Normalized `[runtime].base_exclude` entries skipped when `base.ext4` was built.
    #[serde(default)]
    pub base_exclude: Vec<String>,
    /// `[runtime].base_warmup_cmd` last executed inside `base.ext4` (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warmup_cmd: Option<String>,
    /// Logical disk size in bytes.
    #[serde(default)]
    pub disk_size_bytes: u64,
    #[serde(default)]
    pub updated_at_unix_ms: u64,
}

impl BaseDiskMeta {
    /// Loads `base-meta.json` if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists but cannot be parsed.
    pub fn load(path: &Path) -> Result<Option<Self>, WorkspaceError> {
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let parsed: Self = serde_json::from_str(&raw).map_err(|e| {
            WorkspaceError::Registry(format!(
                "corrupt base disk metadata {}: {e}",
                path.display()
            ))
        })?;
        Ok(Some(parsed))
    }

    /// Saves `base-meta.json` atomically.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails.
    pub fn save(&self, path: &Path) -> Result<(), WorkspaceError> {
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| WorkspaceError::Registry(format!("encode base disk metadata: {e}")))?;
        atomic_write_bytes(path, &encoded)
    }

    /// Returns true if `commit` is already known to be inside `base.ext4`.
    #[must_use]
    pub fn contains_commit(&self, commit: &str) -> bool {
        self.checked_out_commit == commit || self.synced_commits.iter().any(|c| c == commit)
    }

    /// Records `commit` in `synced_commits` if not already tracked.
    pub fn record_commit(&mut self, commit: &str) {
        if !self.synced_commits.iter().any(|c| c == commit) {
            self.synced_commits.push(commit.to_owned());
        }
    }
}

/// Lightweight code savepoint recorded via `mabox wt step`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StepRecord {
    pub step_index: u64,
    pub commit_sha: String,
    pub message: String,
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_checkpoint_id: Option<String>,
}

/// One isolated worktree tracked for a repository.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorktreeRecord {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    pub state: WorktreeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_worktree: Option<String>,
    /// Original `--base` specification (`working-tree`, `HEAD`, `origin/main`, etc.).
    pub base_spec: String,
    /// Host Git commit SHA the worktree branched from.
    pub base_commit: String,
    /// Exact in-VM base commit SHA recorded at `refs/mabox/base` (for
    /// `working-tree` mode, this may include an initial snapshot of host
    /// uncommitted files so `wt diff` isolates strictly agent changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_base_commit: Option<String>,
    pub mount_path: String,
    pub mode: WorktreeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Optional explicit vCPU override persisted from `wt fork --vcpu`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu_count: Option<u8>,
    /// Optional explicit memory override persisted from `wt fork --memory`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_lowerdir: Option<PathBuf>,
    /// Per-worktree `CoW`-cloned `ext4` disk image when `mode == WorktreeMode::LocalBlock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_image: Option<PathBuf>,
    /// Optional host working-tree delta patch captured at fork time when
    /// `mode == WorktreeMode::LocalBlock` and the host had uncommitted edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_delta_patch: Option<PathBuf>,
    /// When `mode == WorktreeMode::LocalBlock` and `base_commit` differs from
    /// `base.ext4`'s checked-out commit, records the commit to reset to on boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_checkout_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_dir: Option<PathBuf>,
    #[serde(default)]
    pub hide_paths: Vec<String>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_ips: bool,
    #[serde(default)]
    pub steps: Vec<StepRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint_id: Option<String>,
    #[serde(default)]
    pub last_activity_unix_ms: u64,
    pub created_at_unix_ms: u64,
}

/// Persistent per-repository worktree catalog.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorktreeRegistry {
    pub schema_version: u32,
    pub repo_root: PathBuf,
    pub endpoint: String,
    pub tenant: String,
    pub worktrees: BTreeMap<String, WorktreeRecord>,
}

impl WorktreeRegistry {
    /// Creates an empty registry bound to `repo_root`, `endpoint`, and `tenant`.
    #[must_use]
    pub fn new(repo_root: PathBuf, endpoint: String, tenant: String) -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            repo_root,
            endpoint,
            tenant,
            worktrees: BTreeMap::new(),
        }
    }

    /// Returns the directory storing this repository's worktree state and
    /// frozen `CoW` base snapshots.
    #[must_use]
    pub fn project_dir(worktrees_root: &Path, repo_root: &Path) -> PathBuf {
        worktrees_root.join(repo_id(repo_root))
    }

    /// Returns the `state.json` path for a repository.
    #[must_use]
    pub fn state_path(worktrees_root: &Path, repo_root: &Path) -> PathBuf {
        Self::project_dir(worktrees_root, repo_root).join("state.json")
    }

    /// Loads the registry for `repo_root` if it exists, or returns a fresh one.
    ///
    /// # Errors
    ///
    /// Returns an error if `state.json` exists but cannot be read or decoded.
    pub fn load(
        worktrees_root: &Path,
        repo_root: &Path,
        endpoint: &str,
        tenant: &str,
    ) -> Result<Self, WorkspaceError> {
        let path = Self::state_path(worktrees_root, repo_root);
        if !path.exists() {
            return Ok(Self::new(
                repo_root.to_path_buf(),
                endpoint.to_owned(),
                tenant.to_owned(),
            ));
        }
        let raw = fs::read_to_string(&path)?;
        let mut parsed: Self = serde_json::from_str(&raw).map_err(|error| {
            WorkspaceError::Registry(format!(
                "corrupt worktree registry {}: {error}",
                path.display()
            ))
        })?;
        endpoint.clone_into(&mut parsed.endpoint);
        tenant.clone_into(&mut parsed.tenant);
        Ok(parsed)
    }

    /// Persists the registry atomically via sibling temp file + rename.
    ///
    /// # Errors
    ///
    /// Returns an error if directories cannot be created or writing fails.
    pub fn save(&self, worktrees_root: &Path) -> Result<PathBuf, WorkspaceError> {
        let path = Self::state_path(worktrees_root, &self.repo_root);
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|error| WorkspaceError::Registry(format!("encode registry: {error}")))?;
        atomic_write_bytes(&path, &encoded)?;
        Ok(path)
    }

    /// Scans `worktrees_root` and loads every project registry on disk.
    ///
    /// # Errors
    ///
    /// Returns an error if `worktrees_root` exists and cannot be read.
    pub fn list_all(worktrees_root: &Path) -> Result<Vec<Self>, WorkspaceError> {
        if !worktrees_root.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(worktrees_root)? {
            let entry = entry?;
            let state_path = entry.path().join("state.json");
            if !state_path.is_file() {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&state_path) else {
                continue;
            };
            if let Ok(parsed) = serde_json::from_str::<Self>(&raw) {
                out.push(parsed);
            }
        }
        out.sort_by(|a, b| a.repo_root.cmp(&b.repo_root));
        Ok(out)
    }
}

/// Validates a user-chosen worktree name (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`).
///
/// # Errors
///
/// Returns [`WorkspaceError::InvalidInput`] if the name contains path
/// separators, whitespace, `..`, or disallowed characters.
pub fn validate_worktree_name(name: &str) -> Result<(), WorkspaceError> {
    if name.is_empty() || name.len() > 64 {
        return Err(WorkspaceError::InvalidInput(format!(
            "worktree name must be 1..=64 characters, got `{name}`"
        )));
    }
    if name == "." || name == ".." || name.contains("..") {
        return Err(WorkspaceError::InvalidInput(format!(
            "worktree name cannot contain `..`: `{name}`"
        )));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_alphanumeric() {
        return Err(WorkspaceError::InvalidInput(format!(
            "worktree name must start with an ASCII letter or digit: `{name}`"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(WorkspaceError::InvalidInput(format!(
            "worktree name may only contain ASCII letters, digits, `-`, `_`, `.`: `{name}`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_sibling_tmp_paths_never_collide_and_concurrent_saves_stay_valid() {
        let base = std::env::temp_dir().join(format!(
            "mabox-ws-registry-concurrent-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        let meta_path = base.join("base-meta.json");

        assert_ne!(
            unique_sibling_tmp_path(&meta_path),
            unique_sibling_tmp_path(&meta_path)
        );

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let p = meta_path.clone();
                std::thread::spawn(move || {
                    for j in 0..10 {
                        let meta = BaseDiskMeta {
                            checked_out_commit: format!("commit-{i}-{j}"),
                            ..BaseDiskMeta::default()
                        };
                        meta.save(&p).expect("concurrent save");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("join thread");
        }

        let loaded = BaseDiskMeta::load(&meta_path)
            .expect("load valid json")
            .expect("meta exists");
        assert!(loaded.checked_out_commit.starts_with("commit-"));
        let _ = fs::remove_dir_all(&base);
    }
}
