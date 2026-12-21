//! Hardened host-side Git operations, `CoW` lowerdir freezing, and
//! case-sensitive deferred staging (`StageStore`).
//!
//! Every host `git` command unconditionally disables hooks, fsmonitor,
//! autocrlf, and `file://` transport so untrusted guest outputs can never
//! execute code on the host.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::WorkspaceError;
use crate::patch::{PatchSummary, is_path_hidden, validate_patch, validate_repo_relative_path};
use crate::registry::{
    acquire_file_lock, atomic_rename_replace, atomic_write_bytes, unique_sibling_tmp_path,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const STAGE_LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const STAGE_LOCK_STALE_AFTER: Duration = Duration::from_secs(30);

/// Safe Git configuration flags prepended to EVERY host-side `git` invocation.
const SAFE_GIT_ARGS: &[&str] = &[
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.autocrlf=false",
    "-c",
    "protocol.file.allow=never",
];

/// Returns `true` if a Git `config` file sets `core.bare` to a truthy value.
fn is_bare_git_config(config_text: &str) -> bool {
    let mut in_core = false;
    let mut bare = false;
    for raw_line in config_text.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[')
            && let Some((header, after)) = rest.split_once(']')
        {
            in_core = header.trim().eq_ignore_ascii_case("core");
            line = after.trim();
        }
        if !in_core || line.is_empty() {
            continue;
        }
        // Strip inline comments not inside double quotes.
        let mut stripped = String::with_capacity(line.len());
        let mut in_quotes = false;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                stripped.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' if in_quotes => {
                    escaped = true;
                }
                '"' => {
                    in_quotes = !in_quotes;
                }
                '#' | ';' if !in_quotes => break,
                _ => stripped.push(ch),
            }
        }
        let entry = stripped.trim();
        if let Some((key, raw_val)) = entry.split_once('=') {
            if key.trim().eq_ignore_ascii_case("bare") {
                let val = raw_val.trim().to_ascii_lowercase();
                bare = matches!(val.as_str(), "true" | "yes" | "on" | "1");
            }
        } else if entry.eq_ignore_ascii_case("bare") {
            bare = true;
        }
    }
    bare
}

fn parse_gitfile_target(contents: &str) -> Option<&str> {
    let rest = contents.strip_prefix("gitdir: ")?;
    let target = rest.trim_end_matches(['\r', '\n']);
    (!target.is_empty()).then_some(target)
}

fn has_git_head(git_dir: &Path) -> bool {
    fs::symlink_metadata(git_dir.join("HEAD")).is_ok()
}

fn has_bare_config(git_dir: &Path) -> bool {
    fs::read_to_string(git_dir.join("config")).is_ok_and(|text| is_bare_git_config(&text))
}

/// Resolves the explicit `GIT_DIR` when `repo_root` itself is a bare Git
/// repository (`core.bare = true`).
///
/// Inspects only `repo_root` directly (never ancestor directories) and supports:
/// 1. `<repo_root>/.git/` directory with `core.bare = true`;
/// 2. `<repo_root>/.git` gitfile pointing inside `repo_root` to a bare directory
///    without a `commondir` file (worktree container layout);
/// 3. `<repo_root>/` itself containing `HEAD`, `objects/`, and `config` with
///    `core.bare = true` (`git init --bare` / `git clone --bare`).
#[must_use]
pub fn resolve_explicit_bare_git_dir(repo_root: &Path) -> Option<PathBuf> {
    if !repo_root.is_dir() {
        return None;
    }
    let dot_git = repo_root.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git) {
        if meta.is_dir() {
            return (has_git_head(&dot_git) && has_bare_config(&dot_git)).then_some(dot_git);
        }
        if meta.is_file() {
            let contents = fs::read_to_string(&dot_git).ok()?;
            let target = parse_gitfile_target(&contents)?;
            let resolved = repo_root.join(target);
            let canon_root = fs::canonicalize(repo_root).ok()?;
            let canon_git_dir = fs::canonicalize(&resolved).ok()?;
            if !canon_git_dir.starts_with(&canon_root) || canon_git_dir == canon_root {
                return None;
            }
            if canon_git_dir.join("commondir").exists() {
                return None;
            }
            return (has_git_head(&canon_git_dir) && has_bare_config(&canon_git_dir))
                .then_some(canon_git_dir);
        }
        return None;
    }
    if repo_root.join("objects").is_dir() && has_git_head(repo_root) && has_bare_config(repo_root) {
        return Some(repo_root.to_path_buf());
    }
    None
}

fn git_cmd(repo_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.args(SAFE_GIT_ARGS);
    if let Some(bare_git_dir) = resolve_explicit_bare_git_dir(repo_root) {
        cmd.env("GIT_DIR", bare_git_dir);
    }
    cmd.arg("-C").arg(repo_root);
    cmd
}

/// Normalizes a private frozen copy (`clean_src` or `frozen_lowerdir`) of a bare
/// host repository so the guest microVM always sees a standard non-bare `.git/`
/// working tree.
///
/// **Never modifies the host repository** — only mutates `frozen_dir` (breaking
/// APFS `CoW` links on `.git/config` via atomic `git config` write-and-rename).
///
/// Returns `Ok(true)` if `frozen_dir` was bare and normalized, or `Ok(false)`
/// if it was already a normal non-bare checkout.
///
/// # Errors
///
/// Returns an I/O or Git error if rearranging metadata or clearing `core.bare`
/// fails inside `frozen_dir`.
pub fn normalize_frozen_git_for_guest(frozen_dir: &Path) -> Result<bool, WorkspaceError> {
    let Some(bare_git_dir) = resolve_explicit_bare_git_dir(frozen_dir) else {
        return Ok(false);
    };

    let dot_git = frozen_dir.join(".git");
    let canonical_frozen =
        fs::canonicalize(frozen_dir).unwrap_or_else(|_| frozen_dir.to_path_buf());
    let canonical_bare = fs::canonicalize(&bare_git_dir).unwrap_or_else(|_| bare_git_dir.clone());

    if canonical_bare == canonical_frozen {
        const BARE_GIT_ENTRIES: &[&str] = &[
            "HEAD",
            "config",
            "objects",
            "refs",
            "packed-refs",
            "info",
            "description",
            "branches",
            "logs",
            "reftable",
            "shallow",
            "FETCH_HEAD",
            "ORIG_HEAD",
            "worktrees",
            "modules",
            "hooks",
        ];
        // Layout 3: true bare `repo.git/` copied directly into `frozen_dir`.
        // Move standard bare Git entries into `frozen_dir/.git/`.
        fs::create_dir_all(&dot_git)?;
        for name in BARE_GIT_ENTRIES {
            let src = frozen_dir.join(name);
            if fs::symlink_metadata(&src).is_ok() {
                fs::rename(&src, dot_git.join(name))?;
            }
        }
    } else if fs::symlink_metadata(&dot_git).is_ok_and(|m| m.is_file()) {
        // Layout 2: `.git` gitfile pointing inside `frozen_dir` (e.g. `./.bare`).
        fs::remove_file(&dot_git)?;
        fs::rename(&canonical_bare, &dot_git)?;
    }

    // Remove stale host linked-worktree admin entries from the private guest copy.
    let copied_worktrees = dot_git.join("worktrees");
    if copied_worktrees.is_dir() {
        let _ = fs::remove_dir_all(&copied_worktrees);
    }

    // Atomically clear `core.bare` inside the private frozen copy's `.git/config`.
    let out = Command::new("git")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "--git-dir",
        ])
        .arg(&dot_git)
        .args(["config", "--bool", "core.bare", "false"])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "failed to clear core.bare in frozen guest copy: {stderr}"
        )));
    }

    Ok(true)
}

/// Discovers the enclosing Git repository root from `start_dir`.
///
/// Uses a fast pure-Rust ancestor directory walk when `.git` is a standard
/// directory (saving ~5 ms per CLI invocation over spawning `git rev-parse`),
/// falling back to `git rev-parse --show-toplevel` for linked worktrees or
/// submodules where `.git` is a gitlink file.
///
/// # Errors
///
/// Returns [`WorkspaceError::NotGitRepo`] if `start_dir` is not inside a Git
/// repository.
pub fn discover_repo_root(start_dir: &Path) -> Result<PathBuf, WorkspaceError> {
    let canonical_start = fs::canonicalize(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    if resolve_explicit_bare_git_dir(&canonical_start).is_some() {
        return Ok(canonical_start);
    }
    let mut cur: Option<&Path> = Some(canonical_start.as_path());
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() {
                return Ok(dir.to_path_buf());
            }
            // `.git` is a gitlink file (linked worktree / submodule): let Git resolve.
            let output = git_cmd(start_dir)
                .args(["rev-parse", "--show-toplevel"])
                .output()?;
            if !output.status.success() {
                return Err(WorkspaceError::NotGitRepo(start_dir.to_path_buf()));
            }
            let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let path = PathBuf::from(raw);
            return Ok(fs::canonicalize(&path).unwrap_or(path));
        }
        cur = dir.parent();
    }
    Err(WorkspaceError::NotGitRepo(start_dir.to_path_buf()))
}

/// Resolves a Git revision (e.g. `HEAD`, `main`, `origin/main`, commit SHA)
/// to its full 40-character commit SHA.
///
/// # Errors
///
/// Returns [`WorkspaceError::Git`] if the revision does not exist.
pub fn resolve_commit(repo_root: &Path, rev: &str) -> Result<String, WorkspaceError> {
    let output = git_cmd(repo_root)
        .args(["rev-parse", "--verify", &format!("{rev}^{{commit}}")])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "cannot resolve git ref `{rev}`: {stderr}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Fetches a remote-tracking ref (e.g. `origin/main` -> `git fetch origin main`).
///
/// Uses the user's configured host remote (allowing local bare remotes in
/// addition to SSH/HTTPS) while still disabling hooks and fsmonitor.
///
/// # Errors
///
/// Returns [`WorkspaceError::Git`] if fetching fails.
pub fn fetch_remote_ref(repo_root: &Path, remote_ref: &str) -> Result<(), WorkspaceError> {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.autocrlf=false",
    ]);
    if let Some(bare_git_dir) = resolve_explicit_bare_git_dir(repo_root) {
        cmd.env("GIT_DIR", bare_git_dir);
    }
    cmd.arg("-C").arg(repo_root);
    if let Some((remote, branch)) = remote_ref.split_once('/') {
        cmd.args(["fetch", "--quiet", remote, branch]);
    } else {
        cmd.args(["fetch", "--quiet", "--all"]);
    }
    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git fetch for `{remote_ref}` failed: {stderr}"
        )));
    }
    Ok(())
}

/// Returns true if the host working tree has any tracked modifications or
/// non-ignored untracked files relative to `HEAD`.
///
/// Bare repositories (`core.bare = true`) have no host working tree and always
/// return `Ok(false)`.
///
/// # Errors
///
/// Returns [`WorkspaceError::Git`] if `git status` fails.
pub fn host_working_tree_is_dirty(repo_root: &Path) -> Result<bool, WorkspaceError> {
    if resolve_explicit_bare_git_dir(repo_root).is_some() {
        return Ok(false);
    }
    let out = git_cmd(repo_root)
        .args([
            "-c",
            "core.preloadIndex=true",
            "status",
            "--porcelain",
            "--untracked-files=normal",
        ])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git status --porcelain failed: {stderr}"
        )));
    }
    Ok(!out.stdout.is_empty())
}

/// Returns true if `ancestor` is an ancestor of (or equal to) `descendant`.
#[must_use]
pub fn is_commit_ancestor(repo_root: &Path, ancestor: &str, descendant: &str) -> bool {
    if ancestor == descendant {
        return true;
    }
    git_cmd(repo_root)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Exports an incremental Git bundle at `bundle_path` containing objects
/// reachable from `target_commit` (from `target_ref`, e.g. `HEAD`,
/// `origin/main`, or a bare commit SHA) excluding commits already present in
/// `exclude_commits`.
///
/// Returns `Ok(true)` if a non-empty bundle was written, or `Ok(false)` if
/// `target_commit` is already contained within `exclude_commits`.
///
/// # Errors
///
/// Returns [`WorkspaceError::Git`] if bundle creation fails.
pub fn export_incremental_bundle(
    repo_root: &Path,
    target_ref: &str,
    target_commit: &str,
    exclude_commits: &[String],
    bundle_path: &Path,
) -> Result<bool, WorkspaceError> {
    if exclude_commits
        .iter()
        .any(|known| is_commit_ancestor(repo_root, target_commit, known))
    {
        return Ok(false);
    }

    if let Some(parent) = bundle_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let valid_excludes: Vec<String> = exclude_commits
        .iter()
        .filter(|excl| resolve_commit(repo_root, excl).is_ok())
        .cloned()
        .collect();

    // `git bundle create` only packages refs (never bare commit SHAs, which
    // fail with `Refusing to create empty bundle`). Use the symbolic ref fast
    // path only when it resolves to a `refs/...` name pointing at the exact
    // `target_commit`; otherwise bundle through an ephemeral bare git-dir using
    // `objects/info/alternates` so host `.git/refs` is never mutated.
    let direct_ref = resolve_symbolic_ref(repo_root, target_ref).filter(|sym| {
        sym.starts_with("refs/")
            && resolve_commit(repo_root, sym).ok().as_deref() == Some(target_commit)
    });

    let out = if let Some(bundle_ref) = direct_ref {
        let mut cmd = git_cmd(repo_root);
        cmd.args(["bundle", "create", "--quiet"])
            .arg(bundle_path)
            .arg(&bundle_ref);
        for excl in &valid_excludes {
            cmd.arg(format!("^{excl}"));
        }
        cmd.output()?
    } else {
        create_bundle_via_ephemeral_git_dir(repo_root, target_commit, &valid_excludes, bundle_path)?
    };

    if !out.status.success() {
        let _ = fs::remove_file(bundle_path);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git bundle create for `{target_ref}` ({target_commit}) failed: {stderr}"
        )));
    }
    if !(bundle_path.is_file() && fs::metadata(bundle_path).is_ok_and(|m| m.len() > 0)) {
        let _ = fs::remove_file(bundle_path);
        return Err(WorkspaceError::Git(format!(
            "git bundle create for `{target_ref}` ({target_commit}) produced an empty bundle"
        )));
    }
    Ok(true)
}

struct EphemeralDirGuard(PathBuf);

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn resolve_git_objects_dir(repo_root: &Path) -> Result<PathBuf, WorkspaceError> {
    let out = git_cmd(repo_root)
        .args(["rev-parse", "--git-common-dir"])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git rev-parse --git-common-dir failed: {stderr}"
        )));
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let common = PathBuf::from(raw);
    let abs_common = if common.is_absolute() {
        common
    } else {
        repo_root.join(common)
    };
    let objects_dir = abs_common.join("objects");
    Ok(fs::canonicalize(&objects_dir).unwrap_or(objects_dir))
}

fn detect_git_object_format(repo_root: &Path) -> Option<String> {
    let out = git_cmd(repo_root)
        .args(["rev-parse", "--show-object-format"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let fmt = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!fmt.is_empty()).then_some(fmt)
}

fn create_bundle_via_ephemeral_git_dir(
    repo_root: &Path,
    target_commit: &str,
    valid_excludes: &[String],
    bundle_path: &Path,
) -> Result<std::process::Output, WorkspaceError> {
    let objects_dir = resolve_git_objects_dir(repo_root)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_parent = bundle_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(std::env::temp_dir, Path::to_path_buf);
    let tmp_dir = tmp_parent.join(format!(".mabox-bundle-git-{}-{seq}", std::process::id()));
    let _guard = EphemeralDirGuard(tmp_dir.clone());

    fs::create_dir_all(tmp_dir.join("objects/info"))?;
    fs::create_dir_all(tmp_dir.join("refs/mabox"))?;
    fs::write(tmp_dir.join("HEAD"), "ref: refs/mabox/target\n")?;
    fs::write(
        tmp_dir.join("refs/mabox/target"),
        format!("{target_commit}\n"),
    )?;
    if let Some(fmt) = detect_git_object_format(repo_root)
        && fmt != "sha1"
    {
        fs::write(
            tmp_dir.join("config"),
            format!(
                "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectFormat = {fmt}\n"
            ),
        )?;
    }

    #[cfg(windows)]
    let alternates_line = format!("{}\n", objects_dir.to_string_lossy().replace('\\', "/"));
    #[cfg(not(windows))]
    let alternates_line = format!("{}\n", objects_dir.display());
    fs::write(tmp_dir.join("objects/info/alternates"), alternates_line)?;

    let mut cmd = Command::new("git");
    cmd.args(SAFE_GIT_ARGS)
        .arg("--git-dir")
        .arg(&tmp_dir)
        .args(["bundle", "create", "--quiet"])
        .arg(bundle_path)
        .arg("refs/mabox/target");
    for excl in valid_excludes {
        cmd.arg(format!("^{excl}"));
    }
    Ok(cmd.output()?)
}

fn resolve_symbolic_ref(repo_root: &Path, rev: &str) -> Option<String> {
    let out = git_cmd(repo_root)
        .args(["rev-parse", "--symbolic-full-name", rev])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Probes whether the filesystem containing `dir` supports O(1) single-file
/// `CoW` reflinks (`APFS clonefile`, `XFS/Btrfs FICLONE`).
#[must_use]
pub fn supports_file_reflink(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let src = dir.join(format!(".reflink-probe-src-{pid}-{seq}"));
    let dst = dir.join(format!(".reflink-probe-dst-{pid}-{seq}"));
    let ok = fs::write(&src, b"x").is_ok() && reflink_copy::reflink(&src, &dst).is_ok();
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    ok
}

/// Creates a zero-allocated sparse raw disk image of logical length `size_bytes`.
///
/// # Errors
///
/// Returns an I/O error if the file cannot be created or resized.
pub fn create_sparse_disk_image(path: &Path, size_bytes: u64) -> Result<(), WorkspaceError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.set_len(size_bytes)?;
    Ok(())
}

/// Returns true if `path` contains a valid `ext4` superblock magic (`0xEF53`)
/// at byte offset `1024 + 56 = 1080`.
#[must_use]
pub fn has_ext4_superblock(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    if file.seek(SeekFrom::Start(1024 + 56)).is_err() {
        return false;
    }
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == [0x53, 0xEF]
}

/// Clones a block disk image via O(1) single-file `CoW` reflink (`clonefile` / `FICLONE`).
///
/// Clones into a unique sibling temporary path and atomically renames into
/// `dst` so readers never observe a missing or partially replaced destination.
/// Retries briefly on transient `NotFound` in case a concurrent `base.ext4`
/// refresh is mid-rename.
///
/// # Errors
///
/// Returns an I/O error if the filesystem does not support single-file reflinks
/// or the clone fails.
pub fn clone_disk_image_cow(src: &Path, dst: &Path) -> Result<(), WorkspaceError> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_sibling_tmp_path(dst);
    let mut last_err = None;
    for attempt in 0..5u32 {
        match reflink_copy::reflink(src, &tmp) {
            Ok(()) => {
                last_err = None;
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && attempt < 4 => {
                let _ = fs::remove_file(&tmp);
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(10 * u64::from(attempt + 1)));
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
        }
    }
    if let Some(err) = last_err {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Err(err) = atomic_rename_replace(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Exports the clean patch between two commits in the host repository
/// (`git diff --binary <from> <to>`).
///
/// # Errors
///
/// Returns [`WorkspaceError::Git`] if diff generation fails.
pub fn export_commit_delta(
    repo_root: &Path,
    from_commit: &str,
    to_ref: &str,
) -> Result<Vec<u8>, WorkspaceError> {
    let output = git_cmd(repo_root)
        .args(["diff", "--binary", from_commit, to_ref])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git diff {from_commit}..{to_ref} failed: {stderr}"
        )));
    }
    Ok(output.stdout)
}

/// Exports the host working tree's uncommitted changes (tracked + non-ignored
/// untracked files) relative to `HEAD` using an isolated temporary index.
///
/// Never mutates the host's `.git/index` or working tree.
///
/// # Errors
///
/// Returns [`WorkspaceError::Git`] if diffing fails.
pub fn export_host_working_tree_delta(
    repo_root: &Path,
    base_commit: &str,
    hide_paths: &[String],
) -> Result<Vec<u8>, WorkspaceError> {
    if resolve_explicit_bare_git_dir(repo_root).is_some() {
        return Ok(Vec::new());
    }
    let tmp_index = make_temp_index_path("wt-host-delta");
    let _guard = TempFileGuard(tmp_index.clone());

    let read_tree = git_cmd(repo_root)
        .env("GIT_INDEX_FILE", &tmp_index)
        .args(["read-tree", base_commit])
        .output()?;
    if !read_tree.status.success() {
        let stderr = String::from_utf8_lossy(&read_tree.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git read-tree failed: {stderr}"
        )));
    }

    let add_all = git_cmd(repo_root)
        .env("GIT_INDEX_FILE", &tmp_index)
        .args(["add", "-A"])
        .output()?;
    if !add_all.status.success() {
        let stderr = String::from_utf8_lossy(&add_all.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git add -A (temp index) failed: {stderr}"
        )));
    }

    // Remove hidden paths from the temp index so hidden secrets are never
    // included in patches pushed to cloud templates.
    if !hide_paths.is_empty() {
        let ls = git_cmd(repo_root)
            .env("GIT_INDEX_FILE", &tmp_index)
            .args(["ls-files", "-z"])
            .output()?;
        if !ls.status.success() {
            let stderr = String::from_utf8_lossy(&ls.stderr).trim().to_owned();
            return Err(WorkspaceError::Git(format!(
                "git ls-files (hide_paths scrub) failed: {stderr}"
            )));
        }
        let mut to_remove = Vec::new();
        for raw in ls.stdout.split(|b| *b == 0) {
            if raw.is_empty() {
                continue;
            }
            let p = String::from_utf8_lossy(raw);
            if is_path_hidden(&p, hide_paths) {
                to_remove.push(p.into_owned());
            }
        }
        if !to_remove.is_empty() {
            let mut rm = git_cmd(repo_root);
            rm.env("GIT_INDEX_FILE", &tmp_index).args([
                "rm",
                "--cached",
                "--quiet",
                "--ignore-unmatch",
                "--",
            ]);
            for path in &to_remove {
                rm.arg(path);
            }
            let rm_out = rm.output()?;
            if !rm_out.status.success() {
                let stderr = String::from_utf8_lossy(&rm_out.stderr).trim().to_owned();
                return Err(WorkspaceError::Git(format!(
                    "git rm --cached (hide_paths scrub) failed: {stderr}"
                )));
            }
        }
    }

    let diff = git_cmd(repo_root)
        .env("GIT_INDEX_FILE", &tmp_index)
        .args(["diff", "--cached", "--binary", base_commit])
        .output()?;
    if !diff.status.success() {
        let stderr = String::from_utf8_lossy(&diff.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git diff --cached failed: {stderr}"
        )));
    }
    Ok(diff.stdout)
}

/// Result of publishing a validated patch into the host Git repository.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostBranchPublishResult {
    pub branch: String,
    pub commit_sha: String,
    pub parent_commit: String,
    pub summary: PatchSummary,
}

/// Publishes a validated patch onto a host Git branch (`refs/heads/<branch>`)
/// using an isolated temporary `GIT_INDEX_FILE` (`read-tree` -> `apply --cached`
/// -> `write-tree` -> `commit-tree` -> `update-ref`).
///
/// Guarantees:
/// - **Never touches or disturbs the user's host working directory or staging index.**
/// - **Zero host Git hook execution** (`core.hooksPath=/dev/null`).
/// - **Fail-closed patch validation** before invoking Git.
/// - Refuses overwriting an existing branch whose tip is not `base_commit`
///   unless `force == true`.
///
/// # Errors
///
/// Returns an error if validation fails, the patch does not apply cleanly, or
/// the target branch already exists at a different commit without `force`.
#[allow(clippy::too_many_arguments)]
pub fn publish_patch_to_host_branch(
    repo_root: &Path,
    base_commit: &str,
    patch_bytes: &[u8],
    branch_name: &str,
    message: &str,
    hide_paths: &[String],
    max_patch_bytes: usize,
    force: bool,
) -> Result<HostBranchPublishResult, WorkspaceError> {
    let summary = validate_patch(patch_bytes, hide_paths, max_patch_bytes)?;
    if summary.is_empty() {
        return Err(WorkspaceError::InvalidInput(
            "worktree has no source changes to publish".to_owned(),
        ));
    }

    let ref_name = format!("refs/heads/{branch_name}");
    let existing_tip = resolve_ref_optional(repo_root, &ref_name)?;
    if let Some(tip) = &existing_tip
        && tip != base_commit
        && !force
    {
        return Err(WorkspaceError::BranchExists(format!(
            "branch `{branch_name}` already exists at {tip} (base={base_commit}); pass --force to overwrite or choose another --branch"
        )));
    }

    let tmp_index = make_temp_index_path("wt-publish");
    let _guard = TempFileGuard(tmp_index.clone());

    let read_tree = git_cmd(repo_root)
        .env("GIT_INDEX_FILE", &tmp_index)
        .args(["read-tree", base_commit])
        .output()?;
    if !read_tree.status.success() {
        let stderr = String::from_utf8_lossy(&read_tree.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git read-tree {base_commit} failed: {stderr}"
        )));
    }

    run_git_with_stdin(
        repo_root,
        Some(&tmp_index),
        &["apply", "--cached", "--whitespace=nowarn"],
        patch_bytes,
    )
    .map_err(|err| WorkspaceError::Git(format!("git apply --cached failed: {err}")))?;

    // Post-apply index verification: inspect every path actually mutated by
    // `git apply --cached` in `tmp_index` before creating any commit or updating
    // any host branch ref. Eliminates parser differentials (e.g., retargeting an
    // existing symlink without an `index ... 120000` line).
    verify_staged_index_mutations(repo_root, &tmp_index, base_commit, hide_paths)?;

    let tree_out = git_cmd(repo_root)
        .env("GIT_INDEX_FILE", &tmp_index)
        .arg("write-tree")
        .output()?;
    if !tree_out.status.success() {
        let stderr = String::from_utf8_lossy(&tree_out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git write-tree failed: {stderr}"
        )));
    }
    let tree_sha = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();

    let commit_out = git_cmd(repo_root)
        .args([
            "-c",
            "user.name=mabox-worktree",
            "-c",
            "user.email=worktree@mabox.local",
            "commit-tree",
            &tree_sha,
            "-p",
            base_commit,
            "-m",
            message,
        ])
        .output()?;
    if !commit_out.status.success() {
        let stderr = String::from_utf8_lossy(&commit_out.stderr)
            .trim()
            .to_owned();
        return Err(WorkspaceError::Git(format!(
            "git commit-tree failed: {stderr}"
        )));
    }
    let commit_sha = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_owned();

    let mut update = git_cmd(repo_root);
    update.args(["update-ref", &ref_name, &commit_sha]);
    if let Some(old_tip) = &existing_tip {
        update.arg(old_tip);
    } else {
        update.arg("0000000000000000000000000000000000000000");
    }
    let update_out = update.output()?;
    if !update_out.status.success() {
        let stderr = String::from_utf8_lossy(&update_out.stderr)
            .trim()
            .to_owned();
        return Err(WorkspaceError::Git(format!(
            "git update-ref {ref_name} failed: {stderr}"
        )));
    }

    Ok(HostBranchPublishResult {
        branch: branch_name.to_owned(),
        commit_sha,
        parent_commit: base_commit.to_owned(),
        summary,
    })
}

/// Applies a validated patch atomically to the host working tree (checking
/// cleanly with `git apply --check` before modifying any file).
///
/// # Errors
///
/// Returns an error if validation fails or `git apply --check` detects a conflict.
pub fn publish_patch_to_host_working_tree(
    repo_root: &Path,
    patch_bytes: &[u8],
    hide_paths: &[String],
    max_patch_bytes: usize,
) -> Result<PatchSummary, WorkspaceError> {
    if resolve_explicit_bare_git_dir(repo_root).is_some() {
        return Err(WorkspaceError::InvalidInput(
            "cannot publish directly to host working-tree on a bare repository; use --mode branch or --mode patch"
                .to_owned(),
        ));
    }
    let summary = validate_patch(patch_bytes, hide_paths, max_patch_bytes)?;
    if summary.is_empty() {
        return Err(WorkspaceError::InvalidInput(
            "worktree has no source changes to apply".to_owned(),
        ));
    }

    // Check whether any path touched by this patch is already a symlink on disk
    // in `repo_root`. If so, re-validate treating those paths as symlinks so a
    // guest patch omitting `index ... 120000` cannot retarget an existing host
    // symlink outside the repository or into hidden/protected paths.
    let existing_symlinks = collect_existing_symlinks(repo_root, &summary);
    if !existing_symlinks.is_empty() {
        let _ = crate::patch::validate_patch_with_existing_symlinks(
            patch_bytes,
            hide_paths,
            max_patch_bytes,
            &existing_symlinks,
        )?;
    }

    run_git_with_stdin(
        repo_root,
        None,
        &["apply", "--check", "--whitespace=nowarn"],
        patch_bytes,
    )
    .map_err(|err| {
        WorkspaceError::Conflict(format!(
            "patch does not apply cleanly to host working tree: {err}"
        ))
    })?;

    run_git_with_stdin(
        repo_root,
        None,
        &["apply", "--whitespace=nowarn"],
        patch_bytes,
    )
    .map_err(|err| WorkspaceError::Git(format!("git apply failed: {err}")))?;

    Ok(summary)
}

fn collect_existing_symlinks(
    repo_root: &Path,
    summary: &PatchSummary,
) -> std::collections::BTreeSet<String> {
    let mut symlinks = std::collections::BTreeSet::new();
    let mut check = |rel: &str| {
        if fs::symlink_metadata(repo_root.join(rel)).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            symlinks.insert(rel.to_owned());
        }
    };
    for p in &summary.added {
        check(p);
    }
    for p in &summary.modified {
        check(p);
    }
    for p in &summary.deleted {
        check(p);
    }
    for (from, to) in &summary.renamed {
        check(from);
        check(to);
    }
    symlinks
}

fn verify_staged_index_mutations(
    repo_root: &Path,
    tmp_index: &Path,
    base_commit: &str,
    hide_paths: &[String],
) -> Result<(), WorkspaceError> {
    // `--raw -z` format: `:<old_mode> <new_mode> <old_sha> <new_sha> <status>\0<path>\0[<dst_path>\0]`
    let out = git_cmd(repo_root)
        .env("GIT_INDEX_FILE", tmp_index)
        .args(["diff-index", "--cached", "--raw", "-z", base_commit])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "git diff-index --cached failed: {stderr}"
        )));
    }
    let mut fields = out.stdout.split(|&b| b == 0);
    while let Some(meta_bytes) = fields.next() {
        if meta_bytes.is_empty() {
            continue;
        }
        let meta = std::str::from_utf8(meta_bytes).map_err(|_| {
            WorkspaceError::UnsafePatch("non-UTF8 metadata in staged git diff-index".to_owned())
        })?;
        let parts: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        if parts.len() < 5 {
            return Err(WorkspaceError::UnsafePatch(format!(
                "malformed git diff-index record: `{meta}`"
            )));
        }
        let new_mode = parts[1];
        let new_sha = parts[3];
        let status = parts[4];
        let Some(path_bytes) = fields.next() else {
            return Err(WorkspaceError::UnsafePatch(
                "truncated git diff-index path".to_owned(),
            ));
        };
        let path = std::str::from_utf8(path_bytes).map_err(|_| {
            WorkspaceError::UnsafePatch("non-UTF8 path in staged git diff-index".to_owned())
        })?;
        crate::patch::validate_repo_relative_path(path, hide_paths)?;

        let effective_path = if status.starts_with('R') || status.starts_with('C') {
            let Some(dst_bytes) = fields.next() else {
                return Err(WorkspaceError::UnsafePatch(
                    "truncated git diff-index rename destination".to_owned(),
                ));
            };
            let dst = std::str::from_utf8(dst_bytes).map_err(|_| {
                WorkspaceError::UnsafePatch(
                    "non-UTF8 rename destination in staged git diff-index".to_owned(),
                )
            })?;
            crate::patch::validate_repo_relative_path(dst, hide_paths)?;
            dst
        } else {
            path
        };

        if new_mode == "120000" {
            let blob_out = git_cmd(repo_root)
                .env("GIT_INDEX_FILE", tmp_index)
                .args(["cat-file", "blob", new_sha])
                .output()?;
            if !blob_out.status.success() {
                return Err(WorkspaceError::UnsafePatch(format!(
                    "failed to inspect staged symlink blob {new_sha} for `{effective_path}`"
                )));
            }
            let target = std::str::from_utf8(&blob_out.stdout).map_err(|_| {
                WorkspaceError::UnsafePatch(format!(
                    "non-UTF8 symlink target staged at `{effective_path}`"
                ))
            })?;
            crate::patch::validate_symlink_target_with_hide_paths(
                effective_path,
                target,
                hide_paths,
            )?;
        }
    }
    Ok(())
}

fn resolve_ref_optional(
    repo_root: &Path,
    ref_name: &str,
) -> Result<Option<String>, WorkspaceError> {
    let out = git_cmd(repo_root)
        .args(["rev-parse", "--verify", "--quiet", ref_name])
        .output()?;
    if out.status.success() {
        Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned()))
    } else {
        Ok(None)
    }
}

fn run_git_with_stdin(
    repo_root: &Path,
    temp_index: Option<&Path>,
    args: &[&str],
    stdin_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let mut cmd = git_cmd(repo_root);
    if let Some(index) = temp_index {
        cmd.env("GIT_INDEX_FILE", index);
    }
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let stdin_pipe = child.stdin.take();
    let (write_res, output_res) = std::thread::scope(|scope| {
        let writer = stdin_pipe.map(|mut stdin| {
            scope.spawn(move || {
                let res = stdin.write_all(stdin_bytes);
                drop(stdin);
                res
            })
        });
        let output_res = child.wait_with_output();
        let write_res = match writer {
            Some(handle) => match handle.join() {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::other("git stdin writer thread panicked")),
            },
            None => Ok(()),
        };
        (write_res, output_res)
    });
    let output = output_res.map_err(|e| e.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(stderr);
    }
    if let Err(err) = write_res
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(err.to_string());
    }
    Ok(output.stdout)
}

fn make_temp_index_path(prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("mabox-{prefix}-{}-{seq}.idx", std::process::id()))
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Sweeps stale entries left inside `<trash_parent>/.trash/` whose modification
/// timestamp is older than `max_age` (for example, if a background `rm -rf`
/// child was interrupted on shutdown, Issue #289). Returns the number of
/// removed entries.
#[must_use]
pub fn sweep_stale_trash(trash_parent: &Path, max_age: std::time::Duration) -> usize {
    let trash_root = trash_parent.join(".trash");
    let Ok(entries) = fs::read_dir(&trash_root) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0_usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age >= max_age);
        if !stale {
            continue;
        }
        let ok = if path.is_dir() {
            fs::remove_dir_all(&path).is_ok()
        } else {
            fs::remove_file(&path).is_ok()
        };
        if ok {
            removed += 1;
        }
    }
    removed
}

/// Atomically moves `target` into `<trash_parent>/.trash/<unique>` and reaps it
/// asynchronously so worktree teardown returns in sub-millisecond time even for
/// repositories with 10,000+ files.
pub fn remove_dir_fast(trash_parent: &Path, target: &Path) {
    let _ = sweep_stale_trash(trash_parent, std::time::Duration::from_secs(600));
    if !target.exists() {
        return;
    }
    let trash_root = trash_parent.join(".trash");
    if fs::create_dir_all(&trash_root).is_ok() {
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("worktree");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let trashed = trash_root.join(format!("{name}-{}-{seq}", std::process::id()));
        if fs::rename(target, &trashed).is_ok() {
            #[cfg(unix)]
            {
                if Command::new("/bin/rm")
                    .args(["-rf", "--"])
                    .arg(&trashed)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
            let _ = fs::remove_dir_all(&trashed);
            return;
        }
    }
    let _ = fs::remove_dir_all(target);
}

/// Freezes `src_dir` into an immutable `CoW` directory `dst_dir`.
///
/// On macOS APFS, attempts a single `O(1)` directory-level `clonefile(2)` via
/// `reflink_copy::reflink` into a private sibling staging path, scrubs all
/// `hide_paths` before publication, and atomically renames into `dst_dir`.
/// Falls back transparently to the concurrent-`git-gc`-safe recursive file
/// `reflink_or_copy` walk on filesystems without directory-level reflinks (such
/// as Linux `ext4` or Windows `NTFS`).
///
/// # Errors
///
/// Returns an I/O error if cloning fails.
pub fn freeze_cow_directory(
    src_dir: &Path,
    dst_dir: &Path,
    hide_paths: &[String],
) -> Result<(), WorkspaceError> {
    freeze_cow_directory_with_excludes(src_dir, dst_dir, hide_paths, &[])
}

/// Attempts a single `O(1)` directory-level `reflink` (`clonefile(2)` on macOS
/// APFS) of `src_dir` into `dst_dir` without walking or scrubbing files.
///
/// Returns `Ok(true)` if the `O(1)` directory reflink succeeded, or `Ok(false)`
/// if the underlying filesystem does not support directory-level reflinks.
///
/// # Errors
///
/// Returns an I/O error if creating parent directories or renaming fails.
// OS/filesystem-specific CoW reflink fast path (APFS `clonefile` / Btrfs
// `FICLONE`); declines on ext4 CI runners and is verified on real APFS hardware
// in `benchmarks/results/ablations/2026-12-12_base-disk-seed-tar-and-flock.json`.
#[cfg_attr(mutants, mutants::skip)]
pub fn try_freeze_cow_directory_raw(
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<bool, WorkspaceError> {
    let Some(parent) = dst_dir.parent() else {
        return Ok(false);
    };
    fs::create_dir_all(parent)?;
    if dst_dir.exists() {
        remove_dir_fast(parent, dst_dir);
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dst_name = dst_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("base");
    let staging = parent.join(format!(".staging-{dst_name}-{}-{seq}", std::process::id()));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    if reflink_copy::reflink(src_dir, &staging).is_ok() {
        if let Err(err) = fs::rename(&staging, dst_dir) {
            remove_dir_fast(parent, &staging);
            return Err(err.into());
        }
        return Ok(true);
    }
    let _ = fs::remove_dir_all(&staging);
    Ok(false)
}

/// Auto-probes a host `mke2fs` (`e2fsprogs`) binary capable of offline `-d`
/// ext4 image population without `VirtioFS` file-copy overhead.
// Host OS binary probe for optional `mke2fs` (`e2fsprogs`) tool; pure
// strategy selection (`select_base_disk_seed_strategy`) is 100% mutation-tested
// in `mabox-core`.
#[cfg_attr(mutants, mutants::skip)]
#[must_use]
pub fn find_host_mke2fs_bin() -> Option<PathBuf> {
    if let Some(raw) = std::env::var_os("MABOX_MKE2FS_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(raw);
        if path.is_file() {
            return Some(path);
        }
    }
    let candidates = [
        "mke2fs",
        "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs",
        "/usr/local/opt/e2fsprogs/sbin/mke2fs",
        "/sbin/mke2fs",
        "/usr/sbin/mke2fs",
        "/usr/bin/mke2fs",
    ];
    for candidate in candidates {
        let path = Path::new(candidate);
        if path.is_absolute() {
            if path.is_file() {
                return Some(path.to_path_buf());
            }
            continue;
        }
        if let Some(path_env) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let full = dir.join(candidate);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }
    None
}

/// Attempts offline host-side `ext4` population of `staging_disk` from
/// `clean_src` using `mke2fs -d`.
///
/// Returns `Ok(true)` if `mke2fs` succeeded and produced a valid ext4
/// superblock; returns `Ok(false)` when host `mke2fs` is absent or declines the
/// invocation (letting the caller fall back transparently to guest packing).
///
/// # Errors
///
/// Returns an I/O error if creating the sparse staging file fails.
// Invokes external host `mke2fs -d` subprocess; pure strategy decision is
// 100% mutation-tested in `mabox-core` and measured in real-hardware ablations.
#[cfg_attr(mutants, mutants::skip)]
pub fn try_pack_base_ext4_host(
    clean_src: &Path,
    staging_disk: &Path,
    disk_size_bytes: u64,
) -> Result<bool, WorkspaceError> {
    if std::env::var_os("MABOX_DISABLE_HOST_MKE2FS")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return Ok(false);
    }
    let Some(mke2fs) = find_host_mke2fs_bin() else {
        return Ok(false);
    };
    create_sparse_disk_image(staging_disk, disk_size_bytes)?;
    let status = Command::new(&mke2fs)
        .args([
            "-t",
            "ext4",
            "-q",
            "-F",
            "-m",
            "0",
            "-O",
            "^has_journal",
            "-E",
            "lazy_itable_init=1,root_owner=0:0",
            "-d",
        ])
        .arg(clean_src)
        .arg(staging_disk)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(st) if st.success() && has_ext4_superblock(staging_disk) => Ok(true),
        _ => {
            let _ = fs::remove_file(staging_disk);
            Ok(false)
        }
    }
}

struct SeedPackFilter {
    hide_exact: Vec<String>,
    hide_basename: Vec<String>,
    hide_path: Vec<String>,
    skip_git_objects_hide: bool,
    rooted_excludes: Vec<String>,
}

impl SeedPackFilter {
    fn new(hide_paths: &[String], rooted_excludes: &[String]) -> Self {
        let mut hide_exact = Vec::new();
        let mut hide_basename = Vec::new();
        let mut hide_path = Vec::new();
        for raw in hide_paths {
            let pat = raw.trim().trim_start_matches("./").trim_end_matches('/');
            if pat.is_empty() {
                continue;
            }
            if pat.contains('/') && !pat.contains('*') && !pat.contains('?') {
                hide_exact.push(pat.to_owned());
            } else if pat.contains('/') {
                hide_path.push(pat.to_owned());
            } else {
                hide_basename.push(pat.to_owned());
            }
        }
        let skip_git_objects_hide = !hide_basename
            .iter()
            .chain(hide_path.iter())
            .any(|p| p.contains(".git") || p.contains("objects"));
        let excludes = rooted_excludes
            .iter()
            .filter_map(|raw| {
                let norm = raw.trim().trim_start_matches("./").trim_end_matches('/');
                if norm.is_empty()
                    || norm.starts_with('/')
                    || norm
                        .split('/')
                        .any(|p| p == "." || p == ".." || p.is_empty() || p == ".git")
                    || norm.split('/').all(|p| p == "*" || p == "**")
                {
                    None
                } else {
                    Some(norm.to_owned())
                }
            })
            .collect();
        Self {
            hide_exact,
            hide_basename,
            hide_path,
            skip_git_objects_hide,
            rooted_excludes: excludes,
        }
    }

    fn is_excluded(&self, rel: &str, name: &str, in_dot_git: bool, in_git_objects: bool) -> bool {
        if !in_dot_git
            && !self.rooted_excludes.is_empty()
            && is_rooted_excluded(rel, &self.rooted_excludes)
        {
            return true;
        }
        if in_git_objects && self.skip_git_objects_hide {
            return false;
        }
        if self.hide_exact.iter().any(|p| {
            rel == p
                || rel
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return true;
        }
        if self
            .hide_basename
            .iter()
            .any(|pat| match_basename_pattern(name, pat))
        {
            return true;
        }
        !self.hide_path.is_empty() && is_path_hidden(rel, &self.hide_path)
    }
}

enum SeedTarPayload {
    Dir,
    FileBytes(Vec<u8>),
    FileStream { path: PathBuf, len: u64 },
    Symlink(PathBuf),
}

struct SeedTarEntry {
    rel_posix: String,
    mode: u32,
    payload: SeedTarPayload,
}

const SEED_TAR_INLINE_MAX_BYTES: u64 = 2_097_152;
const SEED_TAR_CHANNEL_BOUND: usize = 512;
const SEED_TAR_WRITE_BUF_BYTES: usize = 4_194_304;

const fn should_inline_seed_file(len: u64) -> bool {
    len <= SEED_TAR_INLINE_MAX_BYTES
}

// TOCTOU race guard for files/directories concurrently unlinked during
// parallel directory walks; cannot be deterministically raced in unit tests
// and is exercised under real-hardware parallel walks.
#[cfg_attr(mutants, mutants::skip)]
fn ignore_not_found<T>(res: std::io::Result<T>) -> Result<Option<T>, WorkspaceError> {
    match res {
        Ok(v) => Ok(Some(v)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorkspaceError::Io(err)),
    }
}

fn remove_path_if_exists(path: &Path) -> Result<(), WorkspaceError> {
    let Some(meta) = ignore_not_found(fs::symlink_metadata(path))? else {
        return Ok(());
    };
    if meta.file_type().is_dir() {
        let _ = ignore_not_found(fs::remove_dir_all(path))?;
    } else {
        let _ = ignore_not_found(fs::remove_file(path))?;
    }
    Ok(())
}

#[cfg(unix)]
fn entry_unix_mode(meta: &fs::Metadata, is_dir: bool) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let raw = meta.permissions().mode() & 0o7777;
    if is_dir { raw | 0o700 } else { raw }
}

// Windows-only fallback branch (not compiled on Linux mutation runners;
// compiled and unit-tested by the Windows x86_64 CI job).
#[cfg(not(unix))]
#[cfg_attr(mutants, mutants::skip)]
fn entry_unix_mode(_meta: &fs::Metadata, is_dir: bool) -> u32 {
    if is_dir { 0o755 } else { 0o644 }
}

fn push_seed_dir_entries(
    cur_dir: &Path,
    rel_prefix: &str,
    in_dot_git: bool,
    in_git_objects: bool,
    filter: &SeedPackFilter,
    tx: &mpsc::SyncSender<SeedTarEntry>,
    cancel: &AtomicBool,
) -> Result<(), WorkspaceError> {
    if cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    let Some(dir_iter) = ignore_not_found(fs::read_dir(cur_dir))? else {
        return Ok(());
    };
    for entry in dir_iter {
        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }
        let Some(entry) = ignore_not_found(entry)? else {
            continue;
        };
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let basename = rel.rsplit('/').next().unwrap_or(&rel);
        if filter.is_excluded(&rel, basename, in_dot_git, in_git_objects) {
            continue;
        }
        let path = entry.path();
        let Some(meta) = ignore_not_found(fs::symlink_metadata(&path))? else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            let Some(target) = ignore_not_found(fs::read_link(&path))? else {
                continue;
            };
            if tx
                .send(SeedTarEntry {
                    rel_posix: rel,
                    mode: 0o777,
                    payload: SeedTarPayload::Symlink(target),
                })
                .is_err()
            {
                return Ok(());
            }
        } else if ft.is_dir() {
            let mode = entry_unix_mode(&meta, true);
            if tx
                .send(SeedTarEntry {
                    rel_posix: rel.clone(),
                    mode,
                    payload: SeedTarPayload::Dir,
                })
                .is_err()
            {
                return Ok(());
            }
            push_seed_dir_entries(&path, &rel, in_dot_git, in_git_objects, filter, tx, cancel)?;
        } else if ft.is_file() {
            let mode = entry_unix_mode(&meta, false);
            let len = meta.len();
            let payload = if should_inline_seed_file(len) {
                let Some(bytes) = ignore_not_found(fs::read(&path))? else {
                    continue;
                };
                SeedTarPayload::FileBytes(bytes)
            } else {
                SeedTarPayload::FileStream { path, len }
            };
            if tx
                .send(SeedTarEntry {
                    rel_posix: rel,
                    mode,
                    payload,
                })
                .is_err()
            {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Packs `src_root` into a single uncompressed POSIX/GNU `seed.tar` at
/// `tar_path` in a single parallel pass, filtering `hide_paths` and
/// `rooted_excludes` on the fly so the guest VM can unpack with a single
/// sequential read instead of hundreds of thousands of `VirtioFS` RPCs.
///
/// # Errors
///
/// Returns an I/O error if reading `src_root` or writing `tar_path` fails.
#[allow(clippy::too_many_lines)]
pub fn pack_dir_to_seed_tar(
    src_root: &Path,
    tar_path: &Path,
    hide_paths: &[String],
    rooted_excludes: &[String],
    file_secs: u64,
) -> Result<(), WorkspaceError> {
    if let Some(parent) = tar_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let filter = SeedPackFilter::new(hide_paths, rooted_excludes);
    let out_file = File::create(tar_path)?;
    let writer = BufWriter::with_capacity(SEED_TAR_WRITE_BUF_BYTES, out_file);
    let mut builder = tar::Builder::new(writer);
    builder.follow_symlinks(false);

    // Collect top-2-level directory tasks so even a single giant top-level
    // directory (e.g. `node_modules/` with 500+ packages) fans out across
    // all CPU cores while still emitting every parent directory before its
    // children.
    let mut dir_tasks: Vec<(PathBuf, String, bool, bool)> = Vec::new();
    let mut direct_entries: Vec<SeedTarEntry> = Vec::new();

    for entry in fs::read_dir(src_root)? {
        let Some(entry) = ignore_not_found(entry)? else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let in_dot_git = name == ".git";
        if filter.is_excluded(&name, &name, in_dot_git, false) {
            continue;
        }
        let path = entry.path();
        let Some(meta) = ignore_not_found(fs::symlink_metadata(&path))? else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            if let Ok(target) = fs::read_link(&path) {
                direct_entries.push(SeedTarEntry {
                    rel_posix: name,
                    mode: 0o777,
                    payload: SeedTarPayload::Symlink(target),
                });
            }
        } else if ft.is_file() {
            let mode = entry_unix_mode(&meta, false);
            let len = meta.len();
            let payload = if should_inline_seed_file(len) {
                let Some(bytes) = ignore_not_found(fs::read(&path))? else {
                    continue;
                };
                SeedTarPayload::FileBytes(bytes)
            } else {
                SeedTarPayload::FileStream { path, len }
            };
            direct_entries.push(SeedTarEntry {
                rel_posix: name,
                mode,
                payload,
            });
        } else if ft.is_dir() {
            direct_entries.push(SeedTarEntry {
                rel_posix: name.clone(),
                mode: entry_unix_mode(&meta, true),
                payload: SeedTarPayload::Dir,
            });
            // Fan out level-2 children into the worker queue.
            let Some(sub_iter) = ignore_not_found(fs::read_dir(&path))? else {
                continue;
            };
            for sub in sub_iter {
                let Some(sub) = ignore_not_found(sub)? else {
                    continue;
                };
                let sub_name = sub.file_name().to_string_lossy().into_owned();
                let rel = format!("{name}/{sub_name}");
                let in_git_objects = in_dot_git && sub_name == "objects";
                if filter.is_excluded(&rel, &sub_name, in_dot_git, in_git_objects) {
                    continue;
                }
                let sub_path = sub.path();
                let Some(sub_meta) = ignore_not_found(fs::symlink_metadata(&sub_path))? else {
                    continue;
                };
                let sub_ft = sub_meta.file_type();
                if sub_ft.is_symlink() {
                    if let Ok(target) = fs::read_link(&sub_path) {
                        direct_entries.push(SeedTarEntry {
                            rel_posix: rel,
                            mode: 0o777,
                            payload: SeedTarPayload::Symlink(target),
                        });
                    }
                } else if sub_ft.is_file() {
                    let mode = entry_unix_mode(&sub_meta, false);
                    let len = sub_meta.len();
                    let payload = if should_inline_seed_file(len) {
                        let Some(bytes) = ignore_not_found(fs::read(&sub_path))? else {
                            continue;
                        };
                        SeedTarPayload::FileBytes(bytes)
                    } else {
                        SeedTarPayload::FileStream {
                            path: sub_path,
                            len,
                        }
                    };
                    direct_entries.push(SeedTarEntry {
                        rel_posix: rel,
                        mode,
                        payload,
                    });
                } else if sub_ft.is_dir() {
                    direct_entries.push(SeedTarEntry {
                        rel_posix: rel.clone(),
                        mode: entry_unix_mode(&sub_meta, true),
                        payload: SeedTarPayload::Dir,
                    });
                    dir_tasks.push((sub_path, rel, in_dot_git, in_git_objects));
                }
            }
        }
    }

    let write_entry = |builder: &mut tar::Builder<BufWriter<File>>,
                       entry: SeedTarEntry|
     -> Result<(), WorkspaceError> {
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(file_secs);
        header.set_mode(entry.mode);
        match entry.payload {
            SeedTarPayload::Dir => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                builder.append_data(&mut header, &entry.rel_posix, std::io::empty())?;
            }
            SeedTarPayload::FileBytes(bytes) => {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(bytes.len() as u64);
                builder.append_data(&mut header, &entry.rel_posix, bytes.as_slice())?;
            }
            SeedTarPayload::FileStream { path, len } => {
                let Some(mut f) = ignore_not_found(File::open(&path))? else {
                    return Ok(());
                };
                let actual_len = f.metadata().map_or(len, |m| m.len());
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(actual_len);
                builder.append_data(&mut header, &entry.rel_posix, &mut f)?;
            }
            SeedTarPayload::Symlink(target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                builder.append_link(&mut header, &entry.rel_posix, &target)?;
            }
        }
        Ok(())
    };

    for entry in direct_entries {
        write_entry(&mut builder, entry)?;
    }

    if !dir_tasks.is_empty() {
        let worker_count = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .clamp(1, 8)
            .min(dir_tasks.len());
        let queue = Mutex::new(dir_tasks);
        let cancel = AtomicBool::new(false);
        let first_err: Mutex<Option<WorkspaceError>> = Mutex::new(None);
        let (tx, rx) = mpsc::sync_channel::<SeedTarEntry>(SEED_TAR_CHANNEL_BOUND);

        let write_res: Result<(), WorkspaceError> = std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let tx_w = tx.clone();
                let queue_ref = &queue;
                let filter_ref = &filter;
                let cancel_ref = &cancel;
                let err_ref = &first_err;
                scope.spawn(move || {
                    loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let next_task = {
                            let Ok(mut guard) = queue_ref.lock() else {
                                break;
                            };
                            guard.pop()
                        };
                        let Some((dir_path, rel, in_dot_git, in_git_objects)) = next_task else {
                            break;
                        };
                        if let Err(err) = push_seed_dir_entries(
                            &dir_path,
                            &rel,
                            in_dot_git,
                            in_git_objects,
                            filter_ref,
                            &tx_w,
                            cancel_ref,
                        ) {
                            cancel_ref.store(true, Ordering::Relaxed);
                            if let Ok(mut slot) = err_ref.lock()
                                && slot.is_none()
                            {
                                *slot = Some(err);
                            }
                            break;
                        }
                    }
                });
            }
            drop(tx);

            for entry in rx {
                if let Err(err) = write_entry(&mut builder, entry) {
                    cancel.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            }
            Ok(())
        });
        write_res?;
        if let Ok(mut slot) = first_err.lock()
            && let Some(err) = slot.take()
        {
            return Err(err);
        }
    }

    builder.finish()?;
    let mut inner = builder.into_inner()?;
    inner.flush()?;
    Ok(())
}

/// Like [`freeze_cow_directory`], and additionally omits exact repo-root-relative
/// paths listed in `rooted_excludes` (such as `["target"]` for cross-OS builds)
/// without affecting nested paths sharing the same basename.
///
/// # Errors
///
/// Returns an I/O error if cloning or scrubbing fails.
pub fn freeze_cow_directory_with_excludes(
    src_dir: &Path,
    dst_dir: &Path,
    hide_paths: &[String],
    rooted_excludes: &[String],
) -> Result<(), WorkspaceError> {
    if let Some(parent) = dst_dir.parent() {
        fs::create_dir_all(parent)?;
        if dst_dir.exists() {
            remove_dir_fast(parent, dst_dir);
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dst_name = dst_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("base");
        let staging = parent.join(format!(".staging-{dst_name}-{}-{seq}", std::process::id()));
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        if reflink_copy::reflink(src_dir, &staging).is_ok() {
            if let Err(err) = scrub_rooted_excludes(parent, &staging, rooted_excludes)
                .and_then(|()| scrub_hidden_paths(&staging, hide_paths))
            {
                let _ = fs::remove_dir_all(&staging);
                return Err(err);
            }
            fs::rename(&staging, dst_dir)?;
            return Ok(());
        }
        let _ = fs::remove_dir_all(&staging);
    } else if dst_dir.exists() {
        fs::remove_dir_all(dst_dir)?;
    }

    fs::create_dir_all(dst_dir)?;
    clone_tree_recursive(src_dir, src_dir, dst_dir, hide_paths, rooted_excludes)
}

fn scrub_rooted_excludes(
    trash_parent: &Path,
    root: &Path,
    rooted_excludes: &[String],
) -> Result<(), WorkspaceError> {
    let mut exact_paths = Vec::new();
    let mut glob_patterns = Vec::new();
    for raw in rooted_excludes {
        let norm = raw.trim().trim_start_matches("./").trim_end_matches('/');
        if norm.is_empty()
            || norm.starts_with('/')
            || norm
                .split('/')
                .any(|p| p == "." || p == ".." || p.is_empty() || p == ".git")
            || norm.split('/').all(|p| p == "*" || p == "**")
        {
            continue;
        }
        if norm.contains('*') || norm.contains('?') {
            glob_patterns.push(norm.to_owned());
        } else {
            exact_paths.push(norm.to_owned());
        }
    }

    // 1. O(1) direct eviction for exact repo-root-relative paths (e.g. `target`).
    for rel in &exact_paths {
        if !all_parents_are_real_dirs(root, Path::new(rel)) {
            continue;
        }
        let target = root.join(rel);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_dir() => {
                remove_dir_fast(trash_parent, &target);
            }
            Ok(_) => fs::remove_file(&target)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(WorkspaceError::Io(err)),
        }
    }

    // 2. Recursive eviction for glob patterns (e.g. `**/node_modules`,
    //    `packages/*/node_modules`) skipping `.git` and never descending into
    //    matched directories.
    if !glob_patterns.is_empty() {
        scrub_exclude_globs_recursive(trash_parent, root, root, &glob_patterns)?;
    }
    Ok(())
}

fn scrub_exclude_globs_recursive(
    trash_parent: &Path,
    root: &Path,
    cur_dir: &Path,
    glob_patterns: &[String],
) -> Result<(), WorkspaceError> {
    let dir_iter = match fs::read_dir(cur_dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(WorkspaceError::Io(err)),
    };
    for entry in dir_iter {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WorkspaceError::Io(err)),
        };

        if glob_patterns
            .iter()
            .any(|pat| base_exclude_pattern_matches(&rel, pat))
        {
            if file_type.is_dir() && !file_type.is_symlink() {
                remove_dir_fast(trash_parent, &path);
            } else if let Err(err) = fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(WorkspaceError::Io(err));
            }
            continue;
        }

        if file_type.is_dir() && !file_type.is_symlink() {
            scrub_exclude_globs_recursive(trash_parent, root, &path, glob_patterns)?;
        }
    }
    Ok(())
}

fn base_exclude_pattern_matches(rel: &str, pattern: &str) -> bool {
    let rel_parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let pat_parts: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    if rel_parts.is_empty() || pat_parts.is_empty() {
        return false;
    }
    match_segments(&rel_parts, &pat_parts)
}

fn match_segments(rel: &[&str], pat: &[&str]) -> bool {
    if pat.is_empty() {
        return rel.is_empty();
    }
    if pat[0] == "**" {
        if match_segments(rel, &pat[1..]) {
            return true;
        }
        return !rel.is_empty() && match_segments(&rel[1..], pat);
    }
    if rel.is_empty() {
        return false;
    }
    match_basename_pattern(rel[0], pat[0]) && match_segments(&rel[1..], &pat[1..])
}

fn is_rooted_excluded(rel: &str, rooted_excludes: &[String]) -> bool {
    rooted_excludes.iter().any(|excl| {
        let norm = excl.trim().trim_start_matches("./").trim_end_matches('/');
        if norm.is_empty() {
            return false;
        }
        if norm.contains('*') || norm.contains('?') {
            if base_exclude_pattern_matches(rel, norm) {
                return true;
            }
            // Also exclude descendants of any matched directory prefix.
            let mut prefix = rel;
            while let Some((parent, _)) = prefix.rsplit_once('/') {
                if base_exclude_pattern_matches(parent, norm) {
                    return true;
                }
                prefix = parent;
            }
            false
        } else {
            rel == norm
                || rel
                    .strip_prefix(norm)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    })
}

fn scrub_hidden_paths(root: &Path, hide_paths: &[String]) -> Result<(), WorkspaceError> {
    if hide_paths.is_empty() {
        return Ok(());
    }

    let mut exact_anchored = Vec::new();
    let mut scan_patterns = Vec::new();
    for raw in hide_paths {
        let pat = raw.trim().trim_start_matches("./").trim_end_matches('/');
        if pat.is_empty() {
            continue;
        }
        // Only slash-containing literal paths (e.g. `.git/hooks`) are strictly
        // rooted; basename rules (e.g. `.env`, `.env.*`, `*.pem`) match at any
        // nesting depth and therefore require a directory scan.
        if pat.contains('/') && !pat.contains('*') && !pat.contains('?') {
            exact_anchored.push(pat.to_owned());
        } else {
            scan_patterns.push(pat.to_owned());
        }
    }

    // 1. O(1) direct removal for rooted literal rules (e.g. `.git/hooks`).
    for rel in &exact_anchored {
        if !all_parents_are_real_dirs(root, Path::new(rel)) {
            continue;
        }
        let target = root.join(rel);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(&target)?,
            Ok(_) => fs::remove_file(&target)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(WorkspaceError::Io(err)),
        }
    }

    // 2. Fast zero-allocation directory scan for basename/glob patterns
    //    (e.g. `.env`, `.env.*`, `*.pem`, `*.key`), skipping `.git/objects`
    //    unless a rule targets it.
    if !scan_patterns.is_empty() {
        let skip_git_objects = !scan_patterns
            .iter()
            .any(|p| p.contains(".git") || p.contains("objects"));
        let mut basename_patterns = Vec::new();
        let mut path_patterns = Vec::new();
        for pat in &scan_patterns {
            if pat.contains('/') {
                path_patterns.push(pat.clone());
            } else {
                basename_patterns.push(pat.clone());
            }
        }
        scrub_globs_parallel(root, &basename_patterns, &path_patterns, skip_git_objects)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn scrub_globs_parallel(
    root: &Path,
    basename_patterns: &[String],
    path_patterns: &[String],
    skip_git_objects: bool,
) -> Result<(), WorkspaceError> {
    let mut work_dirs = Vec::new();
    let Some(dir_iter) = ignore_not_found(fs::read_dir(root))? else {
        return Ok(());
    };

    for entry in dir_iter {
        let Some(entry) = ignore_not_found(entry)? else {
            continue;
        };
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        let path = entry.path();
        let matched = basename_patterns
            .iter()
            .any(|pat| match_basename_pattern(&name_str, pat))
            || (!path_patterns.is_empty() && {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                is_path_hidden(&rel, path_patterns)
            });
        if matched {
            remove_path_if_exists(&path)?;
            continue;
        }
        if entry
            .file_type()
            .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
        {
            // Expand level-2 children so a single large directory (e.g.
            // `node_modules`) fans out across all worker threads.
            let in_dot_git = skip_git_objects && name_str == ".git";
            let Some(sub_iter) = ignore_not_found(fs::read_dir(&path))? else {
                continue;
            };
            for sub in sub_iter {
                let Some(sub) = ignore_not_found(sub)? else {
                    continue;
                };
                let child_os_name = sub.file_name();
                let child_name = child_os_name.to_string_lossy();
                if in_dot_git && child_name == "objects" {
                    continue;
                }
                let sub_path = sub.path();
                let sub_matched = basename_patterns
                    .iter()
                    .any(|pat| match_basename_pattern(&child_name, pat))
                    || (!path_patterns.is_empty() && {
                        let rel = sub_path
                            .strip_prefix(root)
                            .unwrap_or(&sub_path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        is_path_hidden(&rel, path_patterns)
                    });
                if sub_matched {
                    remove_path_if_exists(&sub_path)?;
                    continue;
                }
                if sub
                    .file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                {
                    work_dirs.push(sub_path);
                }
            }
        }
    }

    if work_dirs.is_empty() {
        return Ok(());
    }
    let worker_count = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 8)
        .min(work_dirs.len());

    let queue = Mutex::new(work_dirs);
    let first_err: Mutex<Option<WorkspaceError>> = Mutex::new(None);
    let cancel = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let queue_ref = &queue;
            let err_ref = &first_err;
            let cancel_ref = &cancel;
            scope.spawn(move || {
                loop {
                    if cancel_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    let next = {
                        let Ok(mut guard) = queue_ref.lock() else {
                            break;
                        };
                        guard.pop()
                    };
                    let Some(dir) = next else {
                        break;
                    };
                    if let Err(err) = scrub_globs_recursive(
                        root,
                        &dir,
                        basename_patterns,
                        path_patterns,
                        skip_git_objects,
                    ) {
                        cancel_ref.store(true, Ordering::Relaxed);
                        if let Ok(mut slot) = err_ref.lock()
                            && slot.is_none()
                        {
                            *slot = Some(err);
                        }
                        break;
                    }
                }
            });
        }
    });
    if let Ok(mut slot) = first_err.lock()
        && let Some(err) = slot.take()
    {
        return Err(err);
    }
    Ok(())
}

fn match_basename_pattern(name: &str, pattern: &str) -> bool {
    let name_lower = name.to_ascii_lowercase();
    let pattern_lower = pattern.to_ascii_lowercase();
    if pattern_lower == name_lower {
        return true;
    }
    if let Some(prefix) = pattern_lower.strip_suffix('*')
        && !prefix.contains('*')
        && !prefix.contains('?')
    {
        return name_lower.starts_with(prefix);
    }
    if let Some(suffix) = pattern_lower.strip_prefix('*')
        && !suffix.contains('*')
        && !suffix.contains('?')
    {
        return name_lower.ends_with(suffix);
    }
    is_path_hidden(&name_lower, std::slice::from_ref(&pattern_lower))
}

fn all_parents_are_real_dirs(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    let Some(parent) = rel.parent() else {
        return true;
    };
    for comp in parent.components() {
        cur.push(comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

fn scrub_globs_recursive(
    root: &Path,
    cur: &Path,
    basename_patterns: &[String],
    path_patterns: &[String],
    skip_git_objects: bool,
) -> Result<(), WorkspaceError> {
    let dir_iter = match fs::read_dir(cur) {
        Ok(iter) => iter,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(WorkspaceError::Io(err)),
    };

    let in_dot_git = skip_git_objects
        && cur.file_name().and_then(std::ffi::OsStr::to_str) == Some(".git")
        && cur.parent() == Some(root);

    for entry in dir_iter {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        if in_dot_git && name_str == "objects" {
            continue;
        }

        let matched = basename_patterns
            .iter()
            .any(|pat| match_basename_pattern(&name_str, pat))
            || (!path_patterns.is_empty() && {
                let path = entry.path();
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                is_path_hidden(&rel, path_patterns)
            });

        if matched {
            let path = entry.path();
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(&path)?,
                Ok(_) => fs::remove_file(&path)?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(WorkspaceError::Io(err)),
            }
            continue;
        }

        // Only descend into real directories (never follow symlinks).
        let is_real_dir = entry
            .file_type()
            .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink());
        if is_real_dir {
            scrub_globs_recursive(
                root,
                &entry.path(),
                basename_patterns,
                path_patterns,
                skip_git_objects,
            )?;
        }
    }
    Ok(())
}

fn clone_tree_recursive(
    root: &Path,
    cur_src: &Path,
    cur_dst: &Path,
    hide_paths: &[String],
    rooted_excludes: &[String],
) -> Result<(), WorkspaceError> {
    let dir_iter = match fs::read_dir(cur_src) {
        Ok(iter) => iter,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(WorkspaceError::Io(err)),
    };

    let mut entries = Vec::new();
    for entry in dir_iter {
        match entry {
            Ok(e) => entries.push(e),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(WorkspaceError::Io(err)),
        }
    }

    // Visit `.git/objects/pack` and `.git/objects/info` AFTER loose object
    // shards (`00`..`ff`): Git always writes new packfiles before pruning loose
    // objects during background `git gc` / `git maintenance`, so cloning `pack`
    // last guarantees crash-consistent object visibility even under concurrent
    // repacking.
    let cur_rel = cur_src
        .strip_prefix(root)
        .unwrap_or(cur_src)
        .to_string_lossy()
        .replace('\\', "/");
    if cur_rel == ".git/objects" {
        entries.sort_by_key(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            let rank = match s.as_ref() {
                "pack" => 2u8,
                "info" => 1u8,
                _ => 0u8,
            };
            (rank, s.into_owned())
        });
    }

    for entry in entries {
        let src_path = entry.path();
        let file_name = entry.file_name();
        let rel = src_path
            .strip_prefix(root)
            .unwrap_or(&src_path)
            .to_string_lossy()
            .replace('\\', "/");

        if is_path_hidden(&rel, hide_paths) || is_rooted_excluded(&rel, rooted_excludes) {
            continue;
        }

        let dst_path = cur_dst.join(&file_name);
        let meta = match fs::symlink_metadata(&src_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
        let file_type = meta.file_type();

        if file_type.is_dir() {
            fs::create_dir_all(&dst_path)?;
            clone_tree_recursive(root, &src_path, &dst_path, hide_paths, rooted_excludes)?;
        } else if file_type.is_symlink() {
            let target = match fs::read_link(&src_path) {
                Ok(target) => target,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(WorkspaceError::Io(err)),
            };
            create_symlink_portable(&target, &dst_path)?;
        } else if file_type.is_file() {
            match reflink_copy::reflink_or_copy(&src_path, &dst_path) {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(WorkspaceError::Io(err)),
            }
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_symlink_portable(target: &Path, dst: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, dst)
}

#[cfg(not(unix))]
fn create_symlink_portable(target: &Path, dst: &Path) -> std::io::Result<()> {
    let _ = (target, dst);
    Ok(())
}

/// Entry inside the case-sensitive pre-VM deferred [`StageStore`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StagedEntry {
    Write { blob_sha256: String, bytes: usize },
    Delete,
}

/// Case-sensitive host-side staging overlay used during the zero-RAM pre-VM
/// deferred materialization phase.
///
/// Payloads are stored by SHA-256 under `<stage_dir>/blobs/` and indexed by
/// exact POSIX path inside `<stage_dir>/manifest.json`, completely eliminating
/// macOS APFS case-insensitivity collisions (e.g. `Foo.ts` vs `foo.ts`).
#[derive(Clone, Debug)]
pub struct StageStore {
    root: PathBuf,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StageManifest {
    entries: BTreeMap<String, StagedEntry>,
}

impl StageStore {
    /// Opens (or initializes) a [`StageStore`] at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    fn manifest_lock_path(&self) -> PathBuf {
        self.root.join("manifest.lock")
    }

    fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    fn load_manifest(&self) -> Result<StageManifest, WorkspaceError> {
        let path = self.manifest_path();
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(StageManifest::default());
            }
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
        serde_json::from_str(&raw)
            .map_err(|e| WorkspaceError::Registry(format!("corrupt stage manifest: {e}")))
    }

    fn save_manifest(&self, manifest: &StageManifest) -> Result<(), WorkspaceError> {
        let encoded = serde_json::to_vec_pretty(manifest)
            .map_err(|e| WorkspaceError::Registry(format!("encode stage manifest: {e}")))?;
        atomic_write_bytes(&self.manifest_path(), &encoded)
    }

    fn update_manifest_locked<T, F>(&self, f: F) -> Result<T, WorkspaceError>
    where
        F: FnOnce(&mut StageManifest) -> Result<T, WorkspaceError>,
    {
        let _lock = acquire_file_lock(
            &self.manifest_lock_path(),
            STAGE_LOCK_WAIT_TIMEOUT,
            STAGE_LOCK_STALE_AFTER,
            |p| {
                WorkspaceError::Registry(format!(
                    "timed out waiting for stage manifest lock {}",
                    p.display()
                ))
            },
        )?;
        let mut manifest = self.load_manifest()?;
        let out = f(&mut manifest)?;
        self.save_manifest(&manifest)?;
        Ok(out)
    }

    /// Returns all currently staged entries (exact POSIX repo-relative paths).
    ///
    /// # Errors
    ///
    /// Returns an error if the manifest cannot be read.
    pub fn entries(&self) -> Result<BTreeMap<String, StagedEntry>, WorkspaceError> {
        Ok(self.load_manifest()?.entries)
    }

    /// Returns true if any staged writes or deletes exist.
    ///
    /// # Errors
    ///
    /// Returns an error if the manifest cannot be read.
    pub fn is_dirty(&self) -> Result<bool, WorkspaceError> {
        Ok(!self.load_manifest()?.entries.is_empty())
    }

    /// Stages a file write at `rel_path` (validated against traversal, `.git`,
    /// and `hide_paths`).
    ///
    /// # Errors
    ///
    /// Returns an error if the path is disallowed or writing the blob fails.
    pub fn write_file(
        &self,
        rel_path: &str,
        bytes: &[u8],
        hide_paths: &[String],
    ) -> Result<(), WorkspaceError> {
        let normalized = normalize_rel_path(rel_path);
        validate_repo_relative_path(&normalized, hide_paths)?;

        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hex_encode(&hasher.finalize());

        let blob_path = self.blobs_dir().join(&digest);
        if !blob_path.exists() {
            atomic_write_bytes(&blob_path, bytes)?;
        }

        self.update_manifest_locked(|manifest| {
            manifest.entries.insert(
                normalized,
                StagedEntry::Write {
                    blob_sha256: digest,
                    bytes: bytes.len(),
                },
            );
            Ok(())
        })
    }

    /// Stages a file deletion at `rel_path`.
    ///
    /// If `rel_path` does not exist in `frozen_lowerdir`, removes any staged
    /// entry directly instead of keeping a redundant delete tombstone.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is disallowed or saving the manifest fails.
    pub fn delete_file(
        &self,
        frozen_lowerdir: Option<&Path>,
        rel_path: &str,
        hide_paths: &[String],
    ) -> Result<(), WorkspaceError> {
        let normalized = normalize_rel_path(rel_path);
        validate_repo_relative_path(&normalized, hide_paths)?;
        let exists_in_lower = frozen_lowerdir.is_none_or(|dir| dir.join(&normalized).exists());

        self.update_manifest_locked(|manifest| {
            if exists_in_lower {
                manifest.entries.insert(normalized, StagedEntry::Delete);
            } else {
                manifest.entries.remove(&normalized);
            }
            Ok(())
        })
    }

    /// Reads `rel_path` through the overlay (`StageStore` on top of
    /// `frozen_lowerdir`), enforcing `hide_paths`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is forbidden, deleted, or missing.
    pub fn read_file(
        &self,
        frozen_lowerdir: &Path,
        rel_path: &str,
        hide_paths: &[String],
    ) -> Result<Vec<u8>, WorkspaceError> {
        let normalized = normalize_rel_path(rel_path);
        validate_repo_relative_path(&normalized, hide_paths)?;

        let manifest = self.load_manifest()?;
        if let Some(entry) = manifest.entries.get(&normalized) {
            return match entry {
                StagedEntry::Write { blob_sha256, .. } => {
                    Ok(fs::read(self.blobs_dir().join(blob_sha256))?)
                }
                StagedEntry::Delete => Err(WorkspaceError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("file `{normalized}` was deleted in staged worktree"),
                ))),
            };
        }

        let lower_path = frozen_lowerdir.join(&normalized);
        let canon_root = fs::canonicalize(frozen_lowerdir)?;
        let canon_file = fs::canonicalize(&lower_path)?;
        if !canon_file.starts_with(&canon_root) {
            return Err(WorkspaceError::UnsafePatch(format!(
                "path `{normalized}` escapes frozen worktree via symlink"
            )));
        }
        if let Ok(resolved_rel) = canon_file.strip_prefix(&canon_root) {
            let resolved_str = resolved_rel.to_string_lossy().replace('\\', "/");
            if !resolved_str.is_empty() {
                validate_repo_relative_path(&resolved_str, hide_paths)?;
            }
        }
        Ok(fs::read(canon_file)?)
    }

    /// Reads the raw payload of a staged write blob by SHA-256.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the blob is missing.
    pub fn read_blob(&self, blob_sha256: &str) -> Result<Vec<u8>, WorkspaceError> {
        Ok(fs::read(self.blobs_dir().join(blob_sha256))?)
    }

    /// Produces a standard Git unified/binary diff of all staged changes
    /// against `frozen_lowerdir` without mutating `frozen_lowerdir` or the host
    /// repo.
    ///
    /// # Errors
    ///
    /// Returns an error if diffing fails.
    pub fn build_unified_diff(&self, frozen_lowerdir: &Path) -> Result<Vec<u8>, WorkspaceError> {
        let manifest = self.load_manifest()?;
        if manifest.entries.is_empty() {
            return Ok(Vec::new());
        }

        let mut combined = Vec::new();
        for (rel_path, entry) in &manifest.entries {
            let lower_file = frozen_lowerdir.join(rel_path);
            let old_exists = lower_file.is_file();

            match entry {
                StagedEntry::Write { blob_sha256, .. } => {
                    let blob_path = self.blobs_dir().join(blob_sha256);
                    let old_arg = if old_exists {
                        lower_file.as_path()
                    } else {
                        Path::new("/dev/null")
                    };
                    let raw = diff_two_files(old_arg, &blob_path)?;
                    combined.extend(rewrite_no_index_header(&raw, rel_path, old_exists, true));
                }
                StagedEntry::Delete => {
                    if !old_exists {
                        continue;
                    }
                    let raw = diff_two_files(&lower_file, Path::new("/dev/null"))?;
                    combined.extend(rewrite_no_index_header(&raw, rel_path, true, false));
                }
            }
        }
        Ok(combined)
    }

    /// Clears all staged entries once replayed into a materialized VM.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if cleanup fails.
    pub fn clear(&self) -> Result<(), WorkspaceError> {
        if !self.root.exists() {
            return Ok(());
        }
        {
            let _lock = acquire_file_lock(
                &self.manifest_lock_path(),
                STAGE_LOCK_WAIT_TIMEOUT,
                STAGE_LOCK_STALE_AFTER,
                |p| {
                    WorkspaceError::Registry(format!(
                        "timed out waiting for stage manifest lock {}",
                        p.display()
                    ))
                },
            )?;
            let _ = fs::remove_file(self.manifest_path());
            let _ = fs::remove_dir_all(self.blobs_dir());
        }
        match fs::remove_dir_all(&self.root) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(WorkspaceError::Io(err)),
        }
    }
}

fn diff_two_files(old_path: &Path, new_path: &Path) -> Result<Vec<u8>, WorkspaceError> {
    let mut cmd = Command::new("git");
    cmd.args(SAFE_GIT_ARGS)
        .args(["diff", "--no-index", "--binary", "--"])
        .arg(old_path)
        .arg(new_path);
    let out = cmd.output()?;
    // `git diff --no-index` returns exit 0 (equal) or 1 (differences).
    if matches!(out.status.code(), Some(0 | 1)) {
        Ok(out.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(WorkspaceError::Git(format!(
            "git diff --no-index failed: {stderr}"
        )))
    }
}

fn rewrite_no_index_header(
    raw: &[u8],
    rel_path: &str,
    old_exists: bool,
    new_exists: bool,
) -> Vec<u8> {
    use std::fmt::Write as _;

    if raw.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len() + 64);
    let mut in_header = true;
    let mut rewrote_diff = false;
    let mut rewrote_old = false;
    let mut rewrote_new = false;
    for line in text.lines() {
        if in_header && (line.starts_with("@@ ") || line == "GIT binary patch") {
            in_header = false;
        }
        if in_header && !rewrote_diff && line.starts_with("diff --git ") {
            let _ = writeln!(out, "diff --git a/{rel_path} b/{rel_path}");
            rewrote_diff = true;
        } else if in_header && !rewrote_old && line.starts_with("--- ") {
            if old_exists {
                let _ = writeln!(out, "--- a/{rel_path}");
            } else {
                out.push_str("--- /dev/null\n");
            }
            rewrote_old = true;
        } else if in_header && !rewrote_new && line.starts_with("+++ ") {
            if new_exists {
                let _ = writeln!(out, "+++ b/{rel_path}");
            } else {
                out.push_str("+++ /dev/null\n");
            }
            rewrote_new = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.into_bytes()
}

fn normalize_rel_path(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("/repo/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .replace('\\', "/")
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_basename_pattern_is_case_insensitive() {
        assert!(match_basename_pattern(".ENV", ".env"));
        assert!(match_basename_pattern(".Env.Local", ".env.*"));
        assert!(match_basename_pattern("CERT.PEM", "*.pem"));
        assert!(!match_basename_pattern("readme.md", "*.pem"));
    }

    #[test]
    fn rewrite_no_index_header_preserves_hunk_lines_starting_with_dashes_or_pluses() {
        let raw = concat!(
            "diff --git a/tmp/old b/tmp/new\n",
            "index 111..222 100644\n",
            "--- a/tmp/old\n",
            "+++ b/tmp/new\n",
            "@@ -1,2 +1,2 @@\n",
            "--- sql comment removed\n",
            "+++ sql comment added\n",
            " context\n",
        );
        let rewritten = String::from_utf8(rewrite_no_index_header(
            raw.as_bytes(),
            "query.sql",
            true,
            true,
        ))
        .expect("utf8");
        assert!(rewritten.contains("diff --git a/query.sql b/query.sql\n"));
        assert!(rewritten.contains("--- a/query.sql\n"));
        assert!(rewritten.contains("+++ b/query.sql\n"));
        assert!(
            rewritten.contains("--- sql comment removed\n"),
            "hunk body `--- ` line must not be rewritten: {rewritten}"
        );
        assert!(
            rewritten.contains("+++ sql comment added\n"),
            "hunk body `+++ ` line must not be rewritten: {rewritten}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stage_store_read_file_rejects_symlink_escaping_frozen_lowerdir() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("mabox-ws-stage-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let outside = base.join("outside.txt");
        let lower = base.join("lower");
        let stage_dir = base.join("stage");
        fs::create_dir_all(&lower).expect("mkdir lower");
        fs::write(&outside, b"top-secret").expect("write outside");
        symlink(&outside, lower.join("escape.txt")).expect("symlink");

        let store = StageStore::new(stage_dir);
        let res = store.read_file(&lower, "escape.txt", &[]);
        assert!(
            matches!(res, Err(WorkspaceError::UnsafePatch(_))),
            "escaping symlink read must fail with UnsafePatch, got: {res:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn publish_patch_blocks_diff_git_space_bypass_octal_symlink_modes_and_existing_symlink_retarget()
     {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "mabox-ws-patch-bypass-bughunt-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let run_git = |args: &[&str]| {
            let out = git_cmd(&base).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@mabox.local"]);
        run_git(&["config", "user.name", "mabox-test"]);
        fs::write(base.join("README.md"), b"hello\n").unwrap();
        symlink("README.md", base.join("docs_link")).unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-qm", "init"]);

        let hides = vec![".env".to_owned(), ".env.*".to_owned()];

        // Vector 11a: `diff --git` containing ` b/` inside filename hides `.env` tail.
        let space_patch = concat!(
            "diff --git a/x b/y b/.env b/x b/y b/.env\n",
            "new file mode 100644\n",
            "index 0000000..e69de29\n",
        );
        let space_outcome =
            publish_patch_to_host_working_tree(&base, space_patch.as_bytes(), &hides, 65536);
        assert!(
            matches!(space_outcome, Err(WorkspaceError::UnsafePatch(_))),
            "Bug #11a: diff --git space-delimiter bypass allowed creating hidden .env! res={space_outcome:?}"
        );
        assert!(!base.join("x b/y b/.env").exists());

        // Vector 11b: leading-zero octal symlink mode `0120000` bypasses `== "120000"`.
        let zero_mode_patch = concat!(
            "diff --git a/pwn_zero b/pwn_zero\n",
            "new file mode 0120000\n",
            "--- /dev/null\n",
            "+++ b/pwn_zero\n",
            "@@ -0,0 +1 @@\n",
            "+/etc/passwd\n",
            "\\ No newline at end of file\n",
        );
        let zero_outcome =
            publish_patch_to_host_working_tree(&base, zero_mode_patch.as_bytes(), &hides, 65536);
        assert!(
            matches!(zero_outcome, Err(WorkspaceError::UnsafePatch(_))),
            "Bug #11b: leading-zero mode 0120000 bypassed symlink check! res={zero_outcome:?}"
        );
        assert!(fs::symlink_metadata(base.join("pwn_zero")).is_err());

        // Vector 11c: S_IFLNK|0777 mode `120777` bypasses `== "120000"`.
        let perm_mode_patch = concat!(
            "diff --git a/pwn_777 b/pwn_777\n",
            "new file mode 120777\n",
            "--- /dev/null\n",
            "+++ b/pwn_777\n",
            "@@ -0,0 +1 @@\n",
            "+/etc/passwd\n",
            "\\ No newline at end of file\n",
        );
        let perm_outcome =
            publish_patch_to_host_working_tree(&base, perm_mode_patch.as_bytes(), &hides, 65536);
        assert!(
            matches!(perm_outcome, Err(WorkspaceError::UnsafePatch(_))),
            "Bug #11c: mode 120777 bypassed symlink check! res={perm_outcome:?}"
        );
        assert!(fs::symlink_metadata(base.join("pwn_777")).is_err());

        // Vector 11d: modifying existing tracked symlink WITHOUT `index ... 120000` line!
        let retarget_patch = concat!(
            "diff --git a/docs_link b/docs_link\n",
            "--- a/docs_link\n",
            "+++ b/docs_link\n",
            "@@ -1 +1 @@\n",
            "-README.md\n",
            "\\ No newline at end of file\n",
            "+/etc/passwd\n",
            "\\ No newline at end of file\n",
        );
        let retarget_outcome =
            publish_patch_to_host_working_tree(&base, retarget_patch.as_bytes(), &hides, 65536);
        assert!(
            matches!(retarget_outcome, Err(WorkspaceError::UnsafePatch(_))),
            "Bug #11d: retargeting existing symlink without index 120000 bypassed check! res={retarget_outcome:?}"
        );
        assert_eq!(
            fs::read_link(base.join("docs_link")).unwrap(),
            Path::new("README.md"),
            "Bug #11d: host symlink docs_link was retargeted to /etc/passwd!"
        );

        // Also verify `publish_patch_to_host_branch` rejects vector 11d via post-apply index inspection!
        let head = resolve_commit(&base, "HEAD").unwrap();
        let branch_outcome = publish_patch_to_host_branch(
            &base,
            &head,
            retarget_patch.as_bytes(),
            "evil-branch",
            "attempt",
            &hides,
            65536,
            false,
        );
        assert!(
            matches!(branch_outcome, Err(WorkspaceError::UnsafePatch(_))),
            "Bug #11d branch publish must reject existing symlink retargeting! res={branch_outcome:?}"
        );
        assert!(
            resolve_ref_optional(&base, "refs/heads/evil-branch")
                .unwrap()
                .is_none()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_stage_store_writes_and_deletes_preserve_all_entries() {
        use std::sync::{Arc, Barrier};

        let base =
            std::env::temp_dir().join(format!("mabox-ws-stage-concurrent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let stage_root = base.join("stage");
        let lower = base.join("lower");
        fs::create_dir_all(&lower).expect("mkdir lower");
        for i in 0..4 {
            fs::write(lower.join(format!("del-{i}.txt")), b"old").expect("seed lower");
        }

        let writers = 10;
        let files_per_writer = 8;
        let barrier = Arc::new(Barrier::new(writers + 4));
        let mut handles = Vec::new();

        for w in 0..writers {
            let root = stage_root.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let store = StageStore::new(root);
                b.wait();
                for f in 0..files_per_writer {
                    let path = format!("dir-{w}/file-{f}.txt");
                    let body = format!("payload-{w}-{f}");
                    store
                        .write_file(&path, body.as_bytes(), &[])
                        .expect("concurrent StageStore::write_file");
                }
            }));
        }

        for d in 0..4 {
            let root = stage_root.clone();
            let lower_dir = lower.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let store = StageStore::new(root);
                b.wait();
                store
                    .delete_file(Some(&lower_dir), &format!("del-{d}.txt"), &[])
                    .expect("concurrent StageStore::delete_file");
            }));
        }

        for h in handles {
            h.join().expect("join thread");
        }

        let store = StageStore::new(stage_root.clone());
        let entries = store.entries().expect("load manifest");
        assert_eq!(
            entries.len(),
            writers * files_per_writer + 4,
            "zero lost manifest entries under concurrent writes and deletes"
        );
        for w in 0..writers {
            for f in 0..files_per_writer {
                let path = format!("dir-{w}/file-{f}.txt");
                let expected = format!("payload-{w}-{f}");
                let actual = store
                    .read_file(&lower, &path, &[])
                    .expect("read staged file");
                assert_eq!(actual, expected.as_bytes());
            }
        }
        for d in 0..4 {
            assert_eq!(
                entries.get(&format!("del-{d}.txt")),
                Some(&StagedEntry::Delete)
            );
        }
        // Verify the OS lock on manifest.lock is fully released after concurrent ops.
        let _reacquired = acquire_file_lock(
            &stage_root.join("manifest.lock"),
            Duration::from_millis(200),
            Duration::from_secs(30),
            |p| WorkspaceError::Registry(format!("timeout {}", p.display())),
        )
        .expect("manifest.lock must be unlocked after concurrent operations");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clone_disk_image_cow_preserves_existing_dst_on_error_and_cleans_temp() {
        let base =
            std::env::temp_dir().join(format!("mabox-ws-clone-cow-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");

        let existing_dst = base.join("disk.ext4");
        fs::write(&existing_dst, b"original-disk-contents").expect("seed dst");

        // Cloning from missing source must fail cleanly WITHOUT deleting existing_dst or leaking tmp.
        let missing_src = base.join("missing.ext4");
        let err =
            clone_disk_image_cow(&missing_src, &existing_dst).expect_err("missing src must error");
        assert!(matches!(err, WorkspaceError::Io(_)));
        assert_eq!(
            fs::read(&existing_dst).expect("dst preserved"),
            b"original-disk-contents"
        );

        if supports_file_reflink(&base) {
            let new_src = base.join("new-base.ext4");
            fs::write(&new_src, b"replacement-disk-contents").expect("write src");
            clone_disk_image_cow(&new_src, &existing_dst).expect("atomic reflink replace");
            assert_eq!(
                fs::read(&existing_dst).expect("dst replaced"),
                b"replacement-disk-contents"
            );
        }

        let leftovers: Vec<_> = fs::read_dir(&base)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no leftover temp files after clone_disk_image_cow: {leftovers:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn export_incremental_bundle_supports_bare_sha_detached_head_and_historical_commits() {
        let base =
            std::env::temp_dir().join(format!("mabox-ws-bare-sha-bundle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let host = base.join("host");
        let clone = base.join("clone");
        let empty = base.join("empty");
        let bundle_dir = base.join("bundles");
        fs::create_dir_all(&host).expect("mkdir host");
        fs::create_dir_all(&empty).expect("mkdir empty");
        fs::create_dir_all(&bundle_dir).expect("mkdir bundles");

        let run_git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "core.hooksPath=/dev/null", "-C"])
                .arg(dir)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} in {} failed: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        run_git(&host, &["init", "-q", "-b", "main"]);
        run_git(&host, &["config", "user.email", "test@mabox.local"]);
        run_git(&host, &["config", "user.name", "mabox-test"]);
        fs::write(
            host.join("a.txt"),
            b"v1
",
        )
        .expect("write v1");
        run_git(&host, &["add", "."]);
        run_git(&host, &["commit", "-qm", "c1"]);
        let c1 = resolve_commit(&host, "HEAD").expect("c1");

        // Seed a clone containing only c1 (simulating base.ext4).
        let clone_out = Command::new("git")
            .args(["clone", "-q"])
            .arg(&host)
            .arg(&clone)
            .output()
            .expect("git clone");
        assert!(clone_out.status.success(), "git clone failed");

        // Advance host to c2 and c3 so c2 is a historical bare SHA with no ref.
        fs::write(
            host.join("a.txt"),
            b"v2
",
        )
        .expect("write v2");
        run_git(&host, &["commit", "-qam", "c2"]);
        let c2 = resolve_commit(&host, "HEAD").expect("c2");

        fs::write(
            host.join("a.txt"),
            b"v3
",
        )
        .expect("write v3");
        run_git(&host, &["commit", "-qam", "c3"]);
        let c3 = resolve_commit(&host, "HEAD").expect("c3");

        let refs_before = run_git(&host, &["for-each-ref"]);

        // 1. Historical bare commit SHA (c2) excluding c1 must export a valid non-empty bundle.
        let b_c2 = bundle_dir.join("c2.bundle");
        let created = export_incremental_bundle(&host, &c2, &c2, std::slice::from_ref(&c1), &b_c2)
            .expect("bare SHA c2 bundle");
        assert!(created, "bare SHA c2 bundle must not be treated as empty");
        assert!(b_c2.is_file() && fs::metadata(&b_c2).expect("meta").len() > 0);

        run_git(
            &clone,
            &[
                "fetch",
                "--quiet",
                "--force",
                b_c2.to_str().expect("utf8 path"),
                "+*:refs/mabox/synced/*",
            ],
        );
        run_git(&clone, &["cat-file", "-e", &format!("{c2}^{{commit}}")]);

        // 2. Detached HEAD at c3 excluding c2 must export a valid incremental bundle.
        run_git(&host, &["checkout", "--quiet", "--detach", &c3]);
        let b_detached = bundle_dir.join("detached.bundle");
        let created_detached =
            export_incremental_bundle(&host, "HEAD", &c3, std::slice::from_ref(&c2), &b_detached)
                .expect("detached HEAD bundle");
        assert!(created_detached);
        run_git(
            &clone,
            &[
                "fetch",
                "--quiet",
                "--force",
                b_detached.to_str().expect("utf8 path"),
                "+*:refs/mabox/synced/*",
            ],
        );
        run_git(&clone, &["cat-file", "-e", &format!("{c3}^{{commit}}")]);

        // 3. Full self-contained bundle (empty exclude) for bare SHA c3 fetches into an empty repo.
        run_git(&empty, &["init", "-q"]);
        let b_full = bundle_dir.join("full-c3.bundle");
        let created_full =
            export_incremental_bundle(&host, &c3, &c3, &[], &b_full).expect("full bare SHA bundle");
        assert!(created_full);
        run_git(
            &empty,
            &[
                "fetch",
                "--quiet",
                "--force",
                b_full.to_str().expect("utf8 path"),
                "+*:refs/mabox/synced/*",
            ],
        );
        run_git(&empty, &["cat-file", "-e", &format!("{c3}^{{commit}}")]);

        // 4. Ancestor check still returns Ok(false) without creating a bundle.
        let b_noop = bundle_dir.join("noop.bundle");
        let created_noop =
            export_incremental_bundle(&host, &c1, &c1, std::slice::from_ref(&c2), &b_noop)
                .expect("ancestor noop");
        assert!(!created_noop);
        assert!(!b_noop.exists());

        // Host refs must never be mutated, and ephemeral git dirs must be cleaned up.
        assert_eq!(run_git(&host, &["for-each-ref"]), refs_before);
        let leaked: Vec<_> = fs::read_dir(&bundle_dir)
            .expect("read bundle_dir")
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains(".mabox-bundle-git-")
            })
            .collect();
        assert!(leaked.is_empty(), "ephemeral git dir leaked: {leaked:?}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bare_repositories_discover_resolve_freeze_and_publish_without_mutating_host() {
        let base =
            std::env::temp_dir().join(format!("mabox-ws-bare-layouts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");

        // Build a source repo with one commit.
        let src = base.join("src");
        fs::create_dir_all(&src).expect("mkdir src");
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Test"],
            vec!["config", "user.email", "test@mabox.local"],
        ] {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&src)
                    .args(args)
                    .status()
                    .expect("git")
                    .success()
            );
        }
        fs::write(src.join("hello.txt"), "hello world\n").expect("write hello");
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&src)
                .args(["add", "."])
                .status()
                .expect("add")
                .success()
        );
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&src)
                .args(["commit", "-m", "initial"])
                .status()
                .expect("commit")
                .success()
        );
        let expected_sha = resolve_commit(&src, "HEAD").expect("resolve src HEAD");

        // Layout A: `.git/` directory with `core.bare = true` + linked worktree.
        let layout_a = base.join("dotgit-bare");
        assert!(
            Command::new("git")
                .args(["clone", "--quiet"])
                .arg(&src)
                .arg(&layout_a)
                .status()
                .expect("clone")
                .success()
        );
        let linked_wt = base.join("linked-wt");
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&layout_a)
                .args(["worktree", "add", "--quiet", "-b", "side"])
                .arg(&linked_wt)
                .arg("HEAD")
                .status()
                .expect("wt add")
                .success()
        );
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&layout_a)
                .args(["config", "core.bare", "true"])
                .status()
                .expect("set bare")
                .success()
        );

        // Layout B: true bare `repo.git/`.
        let layout_b = base.join("repo.git");
        assert!(
            Command::new("git")
                .args(["clone", "--quiet", "--bare"])
                .arg(&src)
                .arg(&layout_b)
                .status()
                .expect("clone bare")
                .success()
        );

        // Layout C: bare container (`.git` gitfile -> `./.bare`).
        let layout_c = base.join("container");
        fs::create_dir_all(&layout_c).expect("mkdir container");
        let bare_inner = layout_c.join(".bare");
        assert!(
            Command::new("git")
                .args(["clone", "--quiet", "--bare"])
                .arg(&src)
                .arg(&bare_inner)
                .status()
                .expect("clone bare inner")
                .success()
        );
        fs::write(layout_c.join(".git"), "gitdir: ./.bare\n").expect("write gitfile");

        for (label, repo_dir) in [
            ("dotgit-bare", &layout_a),
            ("true-bare", &layout_b),
            ("bare-container", &layout_c),
        ] {
            let discovered = discover_repo_root(repo_dir).expect(label);
            assert_eq!(
                fs::canonicalize(&discovered).unwrap(),
                fs::canonicalize(repo_dir).unwrap(),
                "{label} discover_repo_root"
            );
            assert!(
                resolve_explicit_bare_git_dir(repo_dir).is_some(),
                "{label} should resolve explicit bare git dir"
            );
            assert_eq!(
                resolve_commit(repo_dir, "HEAD").expect(label),
                expected_sha,
                "{label} resolve_commit"
            );
            assert!(
                !host_working_tree_is_dirty(repo_dir).expect(label),
                "{label} host_working_tree_is_dirty must return false"
            );
            assert!(
                export_host_working_tree_delta(repo_dir, &expected_sha, &[])
                    .expect(label)
                    .is_empty(),
                "{label} working-tree delta must be empty"
            );

            // Freeze + normalize private copy for guest microVM.
            let frozen = base.join(format!("frozen-{label}"));
            freeze_cow_directory_with_excludes(repo_dir, &frozen, &[], &[]).expect("freeze");
            assert!(
                normalize_frozen_git_for_guest(&frozen).expect("normalize"),
                "{label} frozen copy must report normalized"
            );
            assert!(
                resolve_explicit_bare_git_dir(&frozen).is_none(),
                "{label} frozen copy must no longer be bare"
            );
            assert!(
                !frozen.join(".git").join("worktrees").exists(),
                "{label} stale host worktrees metadata must be stripped from guest copy"
            );
            // Resetting inside frozen copy must succeed cleanly and check out hello.txt!
            let reset = Command::new("git")
                .arg("-C")
                .arg(&frozen)
                .args(["reset", "--hard", "--quiet", &expected_sha])
                .output()
                .expect("reset frozen");
            assert!(
                reset.status.success(),
                "{label} frozen git reset failed: {}",
                String::from_utf8_lossy(&reset.stderr)
            );
            assert_eq!(
                fs::read_to_string(frozen.join("hello.txt")).expect("read checked-out file"),
                "hello world\n"
            );

            // Host repo MUST STILL be bare (CoW link broken cleanly on frozen copy).
            assert!(
                resolve_explicit_bare_git_dir(repo_dir).is_some(),
                "{label} host repository must remain untouched (bare = true)"
            );

            // Publishing to a host branch works purely via git object DB even when host is bare.
            let patch = b"diff --git a/hello.txt b/hello.txt\nindex 3b18e51..9daeafb 100644\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello world\n+hello bare\n";
            let published = publish_patch_to_host_branch(
                repo_dir,
                &expected_sha,
                patch,
                "mabox/from-bare",
                "publish from bare",
                &[],
                65_536,
                false,
            )
            .expect("publish branch on bare host");
            assert_eq!(published.branch, "mabox/from-bare");
            assert_eq!(
                resolve_commit(repo_dir, "refs/heads/mabox/from-bare").expect("published ref"),
                published.commit_sha
            );
        }

        // Linked worktree attached to a bare=true host is itself a normal working tree (NOT bare).
        assert!(
            resolve_explicit_bare_git_dir(&linked_wt).is_none(),
            "linked worktree must not be treated as bare"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pack_dir_to_seed_tar_filters_hidden_and_excluded_and_preserves_long_paths_and_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "mabox-ws-seed-tar-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(src.join(".git/hooks")).expect("mkdir hooks");
        fs::create_dir_all(src.join(".git/objects/pack")).expect("mkdir objects");
        fs::create_dir_all(src.join("node_modules/pkg")).expect("mkdir node_modules");
        fs::create_dir_all(src.join("packages/web/node_modules/dep"))
            .expect("mkdir nested node_modules");
        let long_dir = src.join(
            "packages/very-long-package-name-for-monorepo/src/components/deeply-nested-directory-exceeding-one-hundred-bytes",
        );
        fs::create_dir_all(&long_dir).expect("mkdir long_dir");

        fs::write(src.join(".git/hooks/pre-commit"), "#!/bin/sh\n").expect("write hook");
        fs::write(src.join(".git/objects/pack/pack-abc.pack"), b"PACKDATA").expect("write pack");
        fs::write(src.join(".env"), "SECRET=1\n").expect("write .env");
        fs::write(src.join("packages/secret.pem"), "PRIVATE KEY").expect("write pem");
        fs::write(src.join("node_modules/pkg/index.js"), "ignored").expect("write nm");
        fs::write(
            src.join("packages/web/node_modules/dep/index.js"),
            "ignored nested",
        )
        .expect("write nested nm");
        fs::write(long_dir.join("index.ts"), "export const ok = true;\n").expect("write long");
        let script_path = src.join("run.sh");
        fs::write(&script_path, "#!/bin/sh\necho hi\n").expect("write script");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
            std::os::unix::fs::symlink("run.sh", src.join("run-link.sh")).expect("symlink");
        }

        let tar_path = base.join("nested_out/seed.tar");
        let mut hide: Vec<String> = crate::config::DEFAULT_HIDE_PATHS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        hide.push("config/*.secret".to_owned());
        fs::create_dir_all(src.join("config")).expect("mkdir config");
        fs::write(src.join("config/db.secret"), "TOP_SECRET").expect("write secret");
        fs::write(src.join("config/public.json"), "{}").expect("write public");
        let plain_path = src.join("plain.txt");
        fs::write(&plain_path, "hello\n").expect("write plain");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&plain_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            fs::set_permissions(src.join("config"), fs::Permissions::from_mode(0o755))
                .expect("chmod dir 755");
        }
        let excludes = vec!["**/node_modules".to_owned()];
        let file_secs = 1_700_000_000u64;
        pack_dir_to_seed_tar(&src, &tar_path, &hide, &excludes, file_secs)
            .expect("pack_dir_to_seed_tar");

        let mut archive = tar::Archive::new(File::open(&tar_path).expect("open tar"));
        let mut seen = BTreeMap::new();
        for entry in archive.entries().expect("tar entries") {
            let entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().into_owned();
            let header = entry.header();
            assert_eq!(header.mtime().expect("mtime"), file_secs);
            seen.insert(
                path,
                (
                    header.entry_type(),
                    header.mode().expect("mode"),
                    entry
                        .link_name()
                        .expect("link_name")
                        .map(|p| p.to_string_lossy().into_owned()),
                ),
            );
        }

        assert!(seen.contains_key(".git/objects/pack/pack-abc.pack"));
        assert!(seen.contains_key(
            "packages/very-long-package-name-for-monorepo/src/components/deeply-nested-directory-exceeding-one-hundred-bytes/index.ts"
        ));
        assert!(seen.contains_key("config/public.json"));
        assert!(!seen.contains_key("config/db.secret"));
        assert!(!seen.contains_key(".env"));
        assert!(!seen.contains_key("packages/secret.pem"));
        assert!(!seen.contains_key(".git/hooks/pre-commit"));
        assert!(!seen.keys().any(|k| k.contains("node_modules")));
        assert!(should_inline_seed_file(0));
        assert!(should_inline_seed_file(SEED_TAR_INLINE_MAX_BYTES));
        assert!(!should_inline_seed_file(SEED_TAR_INLINE_MAX_BYTES + 1));

        // Direct SeedPackFilter check with empty hide_path vs path glob.
        let empty_filter = SeedPackFilter::new(&[], &[]);
        assert!(!empty_filter.is_excluded("config/db.secret", "db.secret", false, false));

        #[cfg(unix)]
        {
            let (_, script_mode, _) = seen.get("run.sh").expect("run.sh present");
            assert_eq!(script_mode & 0o111, 0o111, "executable bits preserved");
            let (_, plain_mode, _) = seen.get("plain.txt").expect("plain.txt present");
            assert_eq!(*plain_mode, 0o644, "regular mode masked cleanly");
            let (_, dir_mode, _) = seen.get("config").expect("config dir present");
            assert_eq!(*dir_mode, 0o755, "dir mode preserves group/other rx + 0700");
            let (link_ty, _, link_target) = seen.get("run-link.sh").expect("symlink present");
            assert_eq!(*link_ty, tar::EntryType::Symlink);
            assert_eq!(link_target.as_deref(), Some("run.sh"));
        }

        // Verify scrub_hidden_paths + scrub_globs_parallel across exact, basename,
        // path-glob, level-2, deep parallel dirs, .git/objects skip, and symlink safety.
        let scrub_root = base.join("scrub");
        let outside = base.join("outside_secret_dir");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(outside.join(".env"), "OUTSIDE_KEEP").expect("write outside env");
        fs::create_dir_all(scrub_root.join(".git/hooks")).expect("mkdir hooks");
        fs::create_dir_all(scrub_root.join(".git/objects/ab")).expect("mkdir git objects");
        fs::create_dir_all(scrub_root.join(".git/other_dir")).expect("mkdir git other");
        fs::create_dir_all(scrub_root.join("top_secret_dir")).expect("mkdir top dir");
        fs::create_dir_all(scrub_root.join("pkg/sub_secret_dir")).expect("mkdir sub dir");
        fs::create_dir_all(scrub_root.join("pkg/objects")).expect("mkdir pkg objects");
        fs::create_dir_all(scrub_root.join("pkg/deep1/inner")).expect("mkdir deep1");
        fs::create_dir_all(scrub_root.join("pkg/deep2/inner")).expect("mkdir deep2");
        fs::create_dir_all(scrub_root.join("cfg")).expect("mkdir cfg");
        fs::write(scrub_root.join(".git/hooks/pre-commit"), "hook").expect("write");
        fs::write(scrub_root.join(".git/objects/ab/keep.pem"), "gitobj").expect("write");
        fs::write(scrub_root.join(".git/other_dir/drop.pem"), "gitother").expect("write");
        fs::write(scrub_root.join(".env"), "SECRET").expect("write");
        fs::write(scrub_root.join("top_secret_dir/inside.txt"), "x").expect("write");
        fs::write(scrub_root.join("pkg/sub_secret_dir/inside.txt"), "x").expect("write");
        fs::write(scrub_root.join("pkg/objects/drop.pem"), "pkgobj").expect("write");
        fs::write(scrub_root.join("pkg/a.pem"), "pem").expect("write");
        fs::write(scrub_root.join("pkg/keep.txt"), "keep").expect("write");
        fs::write(scrub_root.join("pkg/deep1/inner/.env"), "deep1").expect("write");
        fs::write(scrub_root.join("pkg/deep2/inner/.env"), "deep2").expect("write");
        fs::write(scrub_root.join("cfg/db.secret"), "secret").expect("write");
        fs::write(scrub_root.join("cfg/ok.json"), "{}").expect("write");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, scrub_root.join("link_outside")).expect("sym1");
            std::os::unix::fs::symlink(&outside, scrub_root.join("pkg/link_outside_2"))
                .expect("sym2");
        }

        let scrub_rules = vec![
            ".git/hooks".to_owned(),
            ".env".to_owned(),
            "*.pem".to_owned(),
            "*_secret_dir".to_owned(),
            "cfg/*.secret".to_owned(),
        ];
        scrub_hidden_paths(&scrub_root, &scrub_rules).expect("scrub_hidden_paths");
        assert!(!scrub_root.join(".git/hooks").exists());
        assert!(scrub_root.join(".git/objects/ab/keep.pem").is_file());
        assert!(!scrub_root.join(".git/other_dir/drop.pem").exists());
        assert!(!scrub_root.join(".env").exists());
        assert!(!scrub_root.join("top_secret_dir").exists());
        assert!(!scrub_root.join("pkg/sub_secret_dir").exists());
        assert!(!scrub_root.join("pkg/objects/drop.pem").exists());
        assert!(!scrub_root.join("pkg/a.pem").exists());
        assert!(scrub_root.join("pkg/keep.txt").is_file());
        assert!(!scrub_root.join("pkg/deep1/inner/.env").exists());
        assert!(!scrub_root.join("pkg/deep2/inner/.env").exists());
        assert!(!scrub_root.join("cfg/db.secret").exists());
        assert!(scrub_root.join("cfg/ok.json").is_file());
        assert!(
            outside.join(".env").is_file(),
            "scrub must never follow symlinked directories outside root"
        );

        // Also test top-level path-glob match (e.g. `top/*.key`).
        let top_glob_root = base.join("top_glob");
        fs::create_dir_all(&top_glob_root).expect("mkdir top_glob");
        fs::write(top_glob_root.join("a.key"), "k").expect("write key");
        fs::write(top_glob_root.join("a.txt"), "ok").expect("write txt");
        scrub_globs_parallel(&top_glob_root, &[], &["*.key".to_owned()], true)
            .expect("scrub top path pattern");
        assert!(!top_glob_root.join("a.key").exists());
        assert!(top_glob_root.join("a.txt").is_file());

        // Verify StageStore::clear actually removes staged entries and directory.
        let stage_dir = base.join("stage-clear-test");
        let store = StageStore::new(stage_dir.clone());
        store
            .write_file("hello.txt", b"staged-bytes", &[])
            .expect("stage write");
        assert!(stage_dir.join("manifest.json").is_file());
        store.clear().expect("stage clear");
        assert!(!stage_dir.join("manifest.json").exists());
        assert!(!stage_dir.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sweep_stale_trash_removes_expired_entries_and_preserves_fresh() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("mabox-trash-sweep-{}-{stamp}", std::process::id()));
        let trash = root.join(".trash");
        fs::create_dir_all(trash.join("stale-dir")).expect("mkdir stale");
        fs::write(trash.join("stale-dir/file.txt"), b"old").expect("write");

        // Fresh entry is preserved when max_age is 1 hour.
        assert_eq!(
            sweep_stale_trash(&root, std::time::Duration::from_secs(3600)),
            0
        );
        assert!(trash.join("stale-dir").is_dir());

        // Zero-age sweep removes the entry cleanly.
        assert_eq!(sweep_stale_trash(&root, std::time::Duration::ZERO), 1);
        assert!(!trash.join("stale-dir").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
