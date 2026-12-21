//! Local worktree metadata registry (`~/.mabox/worktrees/<repo-id>/state.json`).
//!
//! Stored strictly outside the host repository so `git status` stays clean.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::client::WorkspaceMountSpec;

use crate::WorkspaceError;
use crate::config::repo_id;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);
static LOCK_SEQ: AtomicU64 = AtomicU64::new(1);

const STATE_LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const STATE_LOCK_STALE_AFTER: Duration = Duration::from_secs(30);

pub(crate) fn unique_sibling_tmp_path(path: &Path) -> PathBuf {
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

pub(crate) fn atomic_rename_replace(src: &Path, dst: &Path) -> Result<(), WorkspaceError> {
    #[cfg(windows)]
    {
        for attempt in 0..8u32 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    ) && attempt < 7 =>
                {
                    std::thread::sleep(Duration::from_millis(5 * u64::from(attempt + 1)));
                }
                Err(err) => return Err(WorkspaceError::Io(err)),
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)?;
        Ok(())
    }
}

pub(crate) fn atomic_write_bytes(path: &Path, encoded: &[u8]) -> Result<(), WorkspaceError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_sibling_tmp_path(path);
    if let Err(err) = fs::write(&tmp, encoded) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Err(err) = atomic_rename_replace(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Cross-process exclusive OS file lock guard (`File::try_lock`: `flock(2)` on
/// Unix, `LockFileEx` on Windows).
///
/// The OS kernel automatically releases the lock on process crash, `SIGKILL`,
/// or when the held [`File`] descriptor is dropped, eliminating dead-PID
/// deadlocks without unsafe `mtime`-based lock stealing. The lockfile is
/// intentionally kept on disk on drop to avoid the classic POSIX
/// open-unlink-recreate inode split-brain race.
#[derive(Debug)]
pub(crate) struct FileLockGuard {
    file: File,
}

// Explicit `flock(LOCK_UN)` / `UnlockFileEx` on drop is essential in a
// multi-threaded process spawning subprocesses (`git`, `mke2fs`): on Linux, an
// unrelated thread's `fork()` temporarily duplicates even `O_CLOEXEC` fds until
// `execve()`, keeping `struct file->f_count > 1` so `close(fd)` alone leaves
// `flock(2)` held until the child execs. Calling `unlock()` releases the open
// file description's lock synchronously; skipped from mutation because this
// race only manifests under concurrent multi-threaded `fork()`/`execve()`.
impl Drop for FileLockGuard {
    #[cfg_attr(mutants, mutants::skip)]
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(unix)]
fn locked_file_matches_path(file: &File, lock_path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(fd_meta) = file.metadata() else {
        return false;
    };
    let Ok(path_meta) = fs::metadata(lock_path) else {
        return false;
    };
    fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino()
}

// Windows-only fallback branch (not compiled on Linux mutation runners;
// compiled and unit-tested by the Windows x86_64 CI job).
#[cfg(not(unix))]
#[cfg_attr(mutants, mutants::skip)]
fn locked_file_matches_path(_file: &File, lock_path: &Path) -> bool {
    lock_path.exists()
}

// OS-level transient open retry for concurrent parent-directory removal
// (`NotFound`) and Windows sharing violations (`PermissionDenied`, not compiled
// on Linux runners); covered by Windows CI + `base_disk_lifecycle.ilvm`.
#[cfg_attr(mutants, mutants::skip)]
fn open_lockfile_with_retry<F>(
    lock_path: &Path,
    deadline: Instant,
    timeout_err: &mut Option<F>,
) -> Result<File, WorkspaceError>
where
    F: FnOnce(&Path) -> WorkspaceError,
{
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
        {
            Ok(file) => return Ok(file),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if Instant::now() >= deadline {
                    if let Some(f) = timeout_err.take() {
                        return Err(f(lock_path));
                    }
                    return Err(WorkspaceError::Io(err));
                }
                if let Some(parent) = lock_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
            }
            #[cfg(windows)]
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                let now = Instant::now();
                if now >= deadline {
                    if let Some(f) = timeout_err.take() {
                        return Err(f(lock_path));
                    }
                    return Err(WorkspaceError::Io(err));
                }
                std::thread::sleep(Duration::from_millis(5).min(deadline - now));
            }
            Err(err) => return Err(WorkspaceError::Io(err)),
        }
    }
}

const MAX_LOCK_INODE_MISMATCHES: u32 = 4;

const fn should_abort_inode_mismatch(mismatches: u32) -> bool {
    mismatches >= MAX_LOCK_INODE_MISMATCHES
}

fn lock_backoff_ms(attempt: u32, seq: u64) -> u64 {
    let base_ms = match attempt {
        0 => 5,
        1 => 8,
        2 => 12,
        3 => 16,
        _ => 20,
    };
    base_ms + (seq % 6)
}

/// Acquires an exclusive cross-process OS lock at `lock_path` using a monotonic
/// [`Instant`] deadline and short jittered backoff (5–25 ms).
///
/// `_stale_after` is retained only for call-site clarity; kernel-managed OS
/// locks (`File::try_lock`) automatically release on process exit or `SIGKILL`
/// and are never stolen from live long-running holders.
pub(crate) fn acquire_file_lock<F>(
    lock_path: &Path,
    wait_timeout: Duration,
    _stale_after: Duration,
    timeout_err: F,
) -> Result<FileLockGuard, WorkspaceError>
where
    F: FnOnce(&Path) -> WorkspaceError,
{
    let deadline = Instant::now() + wait_timeout;
    let mut attempt: u32 = 0;
    let mut inode_mismatches: u32 = 0;
    let mut timeout_err = Some(timeout_err);

    loop {
        let mut file = open_lockfile_with_retry(lock_path, deadline, &mut timeout_err)?;

        match file.try_lock() {
            Ok(()) => {
                if locked_file_matches_path(&file, lock_path) {
                    let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let token = format!("pid={} seq={seq} ts={ts}\n", std::process::id());
                    let _ = file.set_len(0);
                    let _ = file.seek(SeekFrom::Start(0));
                    let _ = file.write_all(token.as_bytes());
                    return Ok(FileLockGuard { file });
                }
                // Path was unlinked/replaced between open and flock; unlock and
                // retry up to a bounded cap so persistent path corruption fails
                // fast instead of spinning until the full 30s lock timeout.
                let _ = file.unlock();
                inode_mismatches = inode_mismatches.saturating_add(1);
                if should_abort_inode_mismatch(inode_mismatches) {
                    return Err(timeout_err.take().expect("timeout_err")(lock_path));
                }
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(err)) => return Err(WorkspaceError::Io(err)),
        }
        drop(file);
        let now = Instant::now();
        if now >= deadline {
            return Err(timeout_err.take().expect("timeout_err")(lock_path));
        }
        let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let sleep_dur = Duration::from_millis(lock_backoff_ms(attempt, seq))
            .min(deadline.saturating_duration_since(now));
        attempt = attempt.saturating_add(1);
        std::thread::sleep(sleep_dur);
    }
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

/// Version marker for verified `base-meta.json` `synced_commits` tracking.
///
/// Legacy metadata files (`sync_format_version == 0`) could record unverified
/// commits in `synced_commits` when bare-SHA bundles were skipped; only
/// `checked_out_commit` is trusted until upgraded to this version.
pub const BASE_DISK_SYNC_FORMAT_VERSION: u32 = 1;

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
    /// Schema marker for verified `synced_commits` entries (`0` for legacy metadata).
    #[serde(default)]
    pub sync_format_version: u32,
}

impl BaseDiskMeta {
    /// Loads `base-meta.json` if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists but cannot be parsed.
    pub fn load(path: &Path) -> Result<Option<Self>, WorkspaceError> {
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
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

    /// Returns true if `commit` is verified to be inside `base.ext4`.
    #[must_use]
    pub fn contains_commit(&self, commit: &str) -> bool {
        self.checked_out_commit == commit
            || (self.sync_format_version >= BASE_DISK_SYNC_FORMAT_VERSION
                && self.synced_commits.iter().any(|c| c == commit))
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
    /// Optional explicit minimum isolation class persisted from `wt fork --isolation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_class: Option<String>,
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
    pub extra_mounts: Vec<WorkspaceMountSpec>,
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

    /// Returns the cross-process lockfile path (`<project_dir>/state.lock`)
    /// protecting read-modify-write updates to `state.json`.
    #[must_use]
    pub fn state_lock_path(worktrees_root: &Path, repo_root: &Path) -> PathBuf {
        Self::project_dir(worktrees_root, repo_root).join("state.lock")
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
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::new(
                    repo_root.to_path_buf(),
                    endpoint.to_owned(),
                    tenant.to_owned(),
                ));
            }
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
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

    /// Acquires `<project_dir>/state.lock`, reloads the latest `state.json`,
    /// runs `f(&mut registry)`, atomically persists the updated registry on
    /// `Ok`, and releases `state.lock`.
    ///
    /// Callers must keep `f` fast and purely in-memory (never hold `state.lock`
    /// across git commands, disk clones, VM boots, or HTTP RPCs).
    ///
    /// # Errors
    ///
    /// Returns an error if acquiring the lock times out, loading/saving fails,
    /// or `f` returns an error (in which case `state.json` is not modified).
    pub fn update_locked<T, F>(
        worktrees_root: &Path,
        repo_root: &Path,
        endpoint: &str,
        tenant: &str,
        f: F,
    ) -> Result<T, WorkspaceError>
    where
        F: FnOnce(&mut Self) -> Result<T, WorkspaceError>,
    {
        let lock_path = Self::state_lock_path(worktrees_root, repo_root);
        let _lock = acquire_file_lock(
            &lock_path,
            STATE_LOCK_WAIT_TIMEOUT,
            STATE_LOCK_STALE_AFTER,
            |p| {
                WorkspaceError::Registry(format!(
                    "timed out waiting for worktree registry lock {}",
                    p.display()
                ))
            },
        )?;
        let mut registry = Self::load(worktrees_root, repo_root, endpoint, tenant)?;
        let out = f(&mut registry)?;
        let _ = registry.save(worktrees_root)?;
        Ok(out)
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

    fn sample_record(name: &str) -> WorktreeRecord {
        WorktreeRecord {
            name: name.to_owned(),
            sandbox_id: None,
            state: WorktreeState::Staged,
            parent_worktree: None,
            base_spec: "HEAD".to_owned(),
            base_commit: "0000000000000000000000000000000000000001".to_owned(),
            guest_base_commit: None,
            mount_path: "/repo".to_owned(),
            mode: WorktreeMode::LocalShadow,
            template: None,
            vcpu_count: None,
            memory_mib: None,
            isolation_class: None,
            frozen_lowerdir: None,
            disk_image: None,
            host_delta_patch: None,
            pending_checkout_commit: None,
            stage_dir: None,
            hide_paths: Vec::new(),
            allow_hosts: Vec::new(),
            allow_private_ips: false,
            extra_mounts: Vec::new(),
            steps: Vec::new(),
            last_checkpoint_id: None,
            last_activity_unix_ms: 1,
            created_at_unix_ms: 1,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn stale_state_lock_is_reclaimed_and_drop_only_removes_owned_lock() {
        let base = std::env::temp_dir().join(format!(
            "mabox-ws-registry-stale-lock-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let worktrees_root = base.join("worktrees");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::create_dir_all(&worktrees_root).expect("mkdir worktrees");

        let lock_path = WorktreeRegistry::state_lock_path(&worktrees_root, &repo);
        fs::create_dir_all(lock_path.parent().expect("lock parent")).expect("mkdir project dir");
        // Even a brand-new leftover lockfile (fresh mtime, simulating a SIGKILL'd
        // holder) must be acquired immediately via OS flock with zero stall.
        let started = Instant::now();
        {
            let mut stale = fs::File::create(&lock_path).expect("create leftover lock");
            stale
                .write_all(b"pid=999999 seq=0 ts=9999999999\n")
                .expect("write leftover lock");
        }

        WorktreeRegistry::update_locked(
            &worktrees_root,
            &repo,
            "http://127.0.0.1:1",
            "default",
            |reg| {
                reg.worktrees
                    .insert("reclaimed".to_owned(), sample_record("reclaimed"));
                Ok(())
            },
        )
        .expect("update_locked must immediately acquire unlocked leftover state.lock");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "leftover dead-PID lockfile must not stall on stale_after"
        );

        let loaded =
            WorktreeRegistry::load(&worktrees_root, &repo, "http://127.0.0.1:1", "default")
                .expect("load registry");
        assert!(loaded.worktrees.contains_key("reclaimed"));

        // Verify a live lock held by another thread blocks until release and preserves updates.
        let held = acquire_file_lock(
            &lock_path,
            Duration::from_secs(2),
            Duration::from_secs(30),
            |p| WorkspaceError::Registry(format!("timeout {}", p.display())),
        )
        .expect("acquire fresh lock");
        let wt_clone = worktrees_root.clone();
        let repo_clone = repo.clone();
        let waiter = std::thread::spawn(move || {
            WorktreeRegistry::update_locked(
                &wt_clone,
                &repo_clone,
                "http://127.0.0.1:1",
                "default",
                |reg| {
                    reg.worktrees
                        .insert("after-wait".to_owned(), sample_record("after-wait"));
                    Ok(())
                },
            )
            .expect("waiter update_locked succeeds after holder releases");
        });
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            !WorktreeRegistry::load(&worktrees_root, &repo, "http://127.0.0.1:1", "default")
                .expect("load while locked")
                .worktrees
                .contains_key("after-wait"),
            "waiter must not mutate state.json while fresh lock is held"
        );
        drop(held);
        waiter.join().expect("join waiter");

        let final_reg =
            WorktreeRegistry::load(&worktrees_root, &repo, "http://127.0.0.1:1", "default")
                .expect("load final registry");
        assert!(final_reg.worktrees.contains_key("reclaimed"));
        assert!(final_reg.worktrees.contains_key("after-wait"));
        // Verify the lock is released and immediately re-acquirable.
        let reacquired = acquire_file_lock(
            &lock_path,
            Duration::from_millis(200),
            Duration::from_secs(30),
            |p| WorkspaceError::Registry(format!("timeout {}", p.display())),
        )
        .expect("lock must be released after waiter completes");

        // Holding the lock must cause a second caller with a short timeout to fail.
        let timed_out = acquire_file_lock(
            &lock_path,
            Duration::from_millis(25),
            Duration::from_secs(30),
            |p| WorkspaceError::Registry(format!("timeout {}", p.display())),
        );
        assert!(timed_out.is_err(), "contended lock must time out");

        // Verify `(dev, ino)` path verification catches unlinked/recreated lockfile.
        assert!(locked_file_matches_path(&reacquired.file, &lock_path));
        fs::remove_file(&lock_path).expect("unlink lockfile");
        fs::write(&lock_path, b"replaced\n").expect("recreate lockfile with fresh inode");
        assert!(
            !locked_file_matches_path(&reacquired.file, &lock_path),
            "recreated lockfile with distinct inode must not match held fd"
        );
        assert_eq!(lock_backoff_ms(0, 0), 5);
        assert_eq!(lock_backoff_ms(1, 0), 8);
        assert_eq!(lock_backoff_ms(2, 0), 12);
        assert_eq!(lock_backoff_ms(3, 0), 16);
        assert_eq!(lock_backoff_ms(4, 0), 20);
        assert_eq!(lock_backoff_ms(0, 8), 7);
        assert!(!should_abort_inode_mismatch(0));
        assert!(!should_abort_inode_mismatch(3));
        assert!(should_abort_inode_mismatch(4));
        assert!(should_abort_inode_mismatch(5));
        drop(reacquired);

        // Verify acquire_file_lock creates a missing parent directory for lock_path.
        let nested_lock = base.join("missing_parent_dir/nested.lock");
        let nested_guard = acquire_file_lock(
            &nested_lock,
            Duration::from_millis(50),
            Duration::from_secs(30),
            |p| WorkspaceError::Registry(format!("timeout {}", p.display())),
        )
        .expect("acquire_file_lock must create missing parent dir");
        assert!(nested_lock.is_file());
        drop(nested_guard);

        let _ = fs::remove_dir_all(&base);
    }
}
