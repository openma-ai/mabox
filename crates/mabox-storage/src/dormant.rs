//! Whole-rootfs zero-compute `Dormant` filesystem store (ADR-014 Decision 4).
//!
//! Enables AI coding agents and lazy-compute sandboxes to read, write, stat,
//! list, create directories, and delete files across the **entire rootfs (`/`)**
//! with `0` vCPU, `0` guest RAM, zero FUSE, and zero fake shell emulation:
//!
//! - **Directory-backed engines (`Container` / `gVisor`)**: merges a lightweight
//!   `dormant_upper/` overlay on top of the sandbox's `CoW` rootfs directory
//!   (or flushes directly into the directory before starting the container).
//! - **`ext4`-backed engines (`Firecracker` / `AppleVz`)**: reads the lower
//!   `.ext4` image purely read-only via [`crate::Ext4Reader`] (never mutating
//!   `.ext4` blocks from the host!), records every write/mkdir/delete inside
//!   `dormant_upper/` using OCI whiteout markers (`.wh.<name>` and
//!   `.wh..wh..opq`), and exports a compact `tar` delta for CAS persistence
//!   or guest-kernel flush on wake.
//! - **Fail-safe boundaries**: rejects kernel pseudo-filesystems (`/proc`,
//!   `/sys`, `/dev`, `/run`) with [`DormantFsError::RequiresLiveKernel`],
//!   blocks symlink/path-traversal escapes, and caps `dormant_upper/` size
//!   (default 64 MiB) via [`DormantFsError::UpperQuotaExceeded`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::Sha256;
use crate::ext4_reader::{Ext4Error, Ext4Reader};

/// Default byte quota for `dormant_upper/` before auto-wake flush (64 MiB).
pub const DEFAULT_DORMANT_UPPER_QUOTA_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum entries returned by [`DormantRootfsStore::walk_glob`].
pub const DEFAULT_DORMANT_WALK_MAX_ENTRIES: usize = 1_000;
/// Hard ceiling on entries returned by [`DormantRootfsStore::walk_glob`].
pub const HARD_DORMANT_WALK_MAX_ENTRIES: usize = 10_000;
/// Default maximum directory depth for `walk_glob` / `grep`.
pub const DEFAULT_DORMANT_WALK_MAX_DEPTH: usize = 32;
/// Hard ceiling on directory depth for `walk_glob` / `grep`.
pub const HARD_DORMANT_WALK_MAX_DEPTH: usize = 64;
/// Default wall-clock budget (ms) for `walk_glob`.
pub const DEFAULT_DORMANT_WALK_MAX_DURATION_MS: u64 = 2_000;
/// Default wall-clock budget (ms) for `grep`.
pub const DEFAULT_DORMANT_GREP_MAX_DURATION_MS: u64 = 3_000;
/// Hard ceiling on wall-clock budget (ms) for `walk_glob` / `grep`.
pub const HARD_DORMANT_SCAN_MAX_DURATION_MS: u64 = 10_000;
/// Default maximum matches returned by [`DormantRootfsStore::grep`].
pub const DEFAULT_DORMANT_GREP_MAX_MATCHES: usize = 200;
/// Hard ceiling on matches returned by [`DormantRootfsStore::grep`].
pub const HARD_DORMANT_GREP_MAX_MATCHES: usize = 2_000;
/// Default maximum output bytes returned by [`DormantRootfsStore::grep`] (256 KiB).
pub const DEFAULT_DORMANT_GREP_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Hard ceiling on output bytes returned by [`DormantRootfsStore::grep`] (1 MiB).
pub const HARD_DORMANT_GREP_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Default per-file byte limit scanned by [`DormantRootfsStore::grep`] (2 MiB).
pub const DEFAULT_DORMANT_GREP_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Hard ceiling on per-file byte limit scanned by [`DormantRootfsStore::grep`] (8 MiB).
pub const HARD_DORMANT_GREP_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// OCI whiteout prefix for a deleted lower-layer entry.
pub const OCI_WHITEOUT_PREFIX: &str = ".wh.";

/// OCI opaque directory marker hiding all lower-layer siblings in that directory.
pub const OCI_OPAQUE_MARKER: &str = ".wh..wh..opq";

/// Backing lower-layer rootfs representation for a dormant sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DormantRootfsBacking {
    /// Host-side extracted / `CoW` rootfs directory (`gVisor`, `LinuxNamespace`, `crun`).
    Directory(PathBuf),
    /// Read-only `ext4` filesystem image (`Firecracker`, `AppleVz`).
    Ext4Image(PathBuf),
}

/// Errors returned by [`DormantRootfsStore`].
#[derive(Debug)]
pub enum DormantFsError {
    Io(io::Error),
    Ext4(Ext4Error),
    /// Path targets a live kernel pseudo-filesystem (`/proc`, `/sys`, `/dev`,
    /// `/run`) or cannot be statically resolved without booting the guest kernel.
    RequiresLiveKernel(String),
    /// `dormant_upper/` would exceed its configured byte quota; caller should
    /// wake the sandbox and flush `dormant_upper/` into the live rootfs.
    UpperQuotaExceeded {
        current_bytes: u64,
        attempted_bytes: u64,
        limit_bytes: u64,
    },
    /// Path is malformed, relative, contains NUL, or attempts to escape `/`.
    InvalidPath(String),
    NotFound(String),
    NotADirectory(String),
    IsADirectory(String),
    DirectoryNotEmpty(String),
    /// Archive upload/import attempted zip-slip path traversal.
    ArchiveEscape(String),
    /// Optimistic CAS `WriteFile(expected_sha256)` failed because the current
    /// merged file digest did not match the caller's precondition.
    CasMismatch {
        path: String,
        expected_sha256: String,
        actual_sha256: Option<String>,
    },
}

impl fmt::Display for DormantFsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(formatter, "dormant fs I/O error: {err}"),
            Self::Ext4(err) => write!(formatter, "dormant ext4 error: {err}"),
            Self::RequiresLiveKernel(path) => write!(
                formatter,
                "path {path:?} requires a live guest kernel (wake sandbox to Running)"
            ),
            Self::UpperQuotaExceeded {
                current_bytes,
                attempted_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "dormant_upper quota exceeded (current={current_bytes} attempted={attempted_bytes} limit={limit_bytes}); wake sandbox to flush"
            ),
            Self::InvalidPath(msg) => write!(formatter, "invalid dormant path: {msg}"),
            Self::NotFound(path) => write!(formatter, "No such file or directory: {path}"),
            Self::NotADirectory(path) => write!(formatter, "Not a directory: {path}"),
            Self::IsADirectory(path) => write!(formatter, "Is a directory: {path}"),
            Self::DirectoryNotEmpty(path) => write!(formatter, "Directory not empty: {path}"),
            Self::ArchiveEscape(path) => {
                write!(formatter, "dormant archive entry escapes rootfs: {path}")
            }
            Self::CasMismatch {
                path,
                expected_sha256,
                actual_sha256,
            } => write!(
                formatter,
                "CAS digest mismatch for {path}: expected sha256={expected_sha256}, actual={}",
                actual_sha256.as_deref().unwrap_or("<missing>")
            ),
        }
    }
}

impl std::error::Error for DormantFsError {}

impl From<io::Error> for DormantFsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<Ext4Error> for DormantFsError {
    fn from(err: Ext4Error) -> Self {
        match err {
            Ext4Error::NotFound(p) => Self::NotFound(p),
            Ext4Error::NotADirectory(p) => Self::NotADirectory(p),
            Ext4Error::NotAFile(p) => Self::IsADirectory(p),
            other => Self::Ext4(other),
        }
    }
}

/// File payload read from a dormant rootfs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantFileData {
    pub data: Vec<u8>,
    pub truncated: bool,
}

/// Ranged file payload returned by [`DormantRootfsStore::read_file_range`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantFileRangeData {
    pub data: Vec<u8>,
    pub truncated: bool,
    pub total_size_bytes: u64,
    pub offset: u64,
}

/// Options controlling [`DormantRootfsStore::walk_glob`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantWalkOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_duration_ms: u64,
}

impl Default for DormantWalkOptions {
    fn default() -> Self {
        Self {
            glob: None,
            max_entries: DEFAULT_DORMANT_WALK_MAX_ENTRIES,
            max_depth: DEFAULT_DORMANT_WALK_MAX_DEPTH,
            max_duration_ms: DEFAULT_DORMANT_WALK_MAX_DURATION_MS,
        }
    }
}

/// One path entry yielded by [`DormantRootfsStore::walk_glob`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantWalkEntry {
    pub path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Bounded result of [`DormantRootfsStore::walk_glob`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantWalkResult {
    pub entries: Vec<DormantWalkEntry>,
    pub truncated: bool,
}

/// Options controlling [`DormantRootfsStore::grep`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantGrepOptions {
    pub pattern: String,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    pub max_matches: usize,
    pub max_output_bytes: usize,
    pub max_file_bytes: u64,
    pub max_depth: usize,
    pub max_duration_ms: u64,
}

impl DormantGrepOptions {
    /// Creates bounded default grep options for `pattern`.
    #[must_use]
    pub fn new(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            case_insensitive: false,
            glob: None,
            max_matches: DEFAULT_DORMANT_GREP_MAX_MATCHES,
            max_output_bytes: DEFAULT_DORMANT_GREP_MAX_OUTPUT_BYTES,
            max_file_bytes: DEFAULT_DORMANT_GREP_MAX_FILE_BYTES,
            max_depth: DEFAULT_DORMANT_WALK_MAX_DEPTH,
            max_duration_ms: DEFAULT_DORMANT_GREP_MAX_DURATION_MS,
        }
    }
}

/// One matched line returned by [`DormantRootfsStore::grep`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantGrepMatch {
    pub path: String,
    pub line_number: u64,
    pub line: String,
}

/// Bounded result of [`DormantRootfsStore::grep`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantGrepResult {
    pub matches: Vec<DormantGrepMatch>,
    pub files_searched: u64,
    pub truncated: bool,
}

/// Summary of O(1) `CoW` cloning `dormant_upper/` for a Dormant fork.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantCloneStats {
    pub files_cloned: u64,
    pub dirs_created: u64,
    pub bytes_cloned: u64,
}

/// Alias for [`DormantRootfsStore`] (merged `lower + dormant_upper/` overlay).
pub type DormantOverlayFs = DormantRootfsStore;

/// Path metadata in a dormant rootfs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantPathStat {
    pub exists: bool,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Directory entry in a dormant rootfs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Summary of applying `dormant_upper/` onto a materialized rootfs directory.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantFlushStats {
    pub files_written: u64,
    pub dirs_created: u64,
    pub entries_deleted: u64,
    pub bytes_written: u64,
}

/// Whole-rootfs zero-compute storage overlay (`lower` + `dormant_upper/`).
#[derive(Clone, Debug)]
pub struct DormantRootfsStore {
    backing: DormantRootfsBacking,
    upper_dir: PathBuf,
    max_upper_bytes: u64,
}

impl DormantRootfsStore {
    /// Opens or initializes a dormant rootfs store pairing `backing` with
    /// overlay directory `upper_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::Io`] if `upper_dir` cannot be created.
    pub fn open(
        backing: DormantRootfsBacking,
        upper_dir: impl Into<PathBuf>,
    ) -> Result<Self, DormantFsError> {
        let upper_dir = upper_dir.into();
        fs::create_dir_all(&upper_dir)?;
        Ok(Self {
            backing,
            upper_dir,
            max_upper_bytes: DEFAULT_DORMANT_UPPER_QUOTA_BYTES,
        })
    }

    /// Overrides the maximum allowed byte size of `dormant_upper/`.
    #[must_use]
    pub const fn with_max_upper_bytes(mut self, max_bytes: u64) -> Self {
        self.max_upper_bytes = max_bytes;
        self
    }

    /// Returns the lower backing specification.
    #[must_use]
    pub const fn backing(&self) -> &DormantRootfsBacking {
        &self.backing
    }

    /// Returns the `dormant_upper/` directory path.
    #[must_use]
    pub fn upper_dir(&self) -> &Path {
        &self.upper_dir
    }

    /// Returns whether `dormant_upper/` has any pending mutations to flush on wake.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::Io`] if `upper_dir` cannot be read.
    pub fn has_pending_upper_changes(&self) -> Result<bool, DormantFsError> {
        if !self.upper_dir.is_dir() {
            return Ok(false);
        }
        Ok(fs::read_dir(&self.upper_dir)?.next().is_some())
    }

    /// Computes total regular-file bytes currently stored inside `dormant_upper/`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::Io`] on traversal error.
    pub fn upper_usage_bytes(&self) -> Result<u64, DormantFsError> {
        dir_regular_bytes(&self.upper_dir)
    }

    /// Queries metadata for `path` across the merged `upper + lower` whole rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::RequiresLiveKernel`] for kernel pseudo-paths
    /// or [`DormantFsError::InvalidPath`] for malformed paths.
    pub fn stat(&self, path: &str) -> Result<DormantPathStat, DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Ok(DormantPathStat {
                exists: true,
                is_dir: true,
                is_file: false,
                size_bytes: 0,
                mode: 0o040_755,
            });
        }
        if self.is_hidden_by_upper_whiteout(&segs) || self.has_non_dir_upper_ancestor(&segs) {
            return Ok(DormantPathStat {
                exists: false,
                is_dir: false,
                is_file: false,
                size_bytes: 0,
                mode: 0,
            });
        }
        let upper_path = self.upper_path_for(&segs);
        if let Ok(meta) = fs::symlink_metadata(&upper_path) {
            return Ok(stat_from_host_meta(&meta));
        }
        if self.is_masked_from_lower(&segs) {
            return Ok(DormantPathStat {
                exists: false,
                is_dir: false,
                is_file: false,
                size_bytes: 0,
                mode: 0,
            });
        }
        self.lower_stat(&segs)
    }

    /// Reads regular file bytes at `path` across the merged `upper + lower` rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on missing file, directory target, kernel
    /// pseudo-path, or I/O error.
    pub fn read_file(
        &self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<DormantFileData, DormantFsError> {
        let range = self.read_file_range(path, 0, max_bytes)?;
        Ok(DormantFileData {
            data: range.data,
            truncated: range.truncated,
        })
    }

    /// Reads a byte range `[offset, offset + max_bytes)` from regular file `path`
    /// across the merged `upper + lower` rootfs without loading the full file into memory.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on missing file, directory target, kernel
    /// pseudo-path, or I/O error.
    pub fn read_file_range(
        &self,
        path: &str,
        offset: u64,
        max_bytes: Option<u64>,
    ) -> Result<DormantFileRangeData, DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Err(DormantFsError::IsADirectory("/".to_owned()));
        }
        if self.is_hidden_by_upper_whiteout(&segs) || self.has_non_dir_upper_ancestor(&segs) {
            return Err(DormantFsError::NotFound(format_segments(&segs)));
        }
        let upper_path = self.upper_path_for(&segs);
        if let Ok(meta) = fs::symlink_metadata(&upper_path) {
            if meta.is_dir() {
                return Err(DormantFsError::IsADirectory(format_segments(&segs)));
            }
            if meta.file_type().is_symlink() {
                return Err(DormantFsError::InvalidPath(format!(
                    "symlink in dormant_upper is not permitted: {}",
                    format_segments(&segs)
                )));
            }
            return read_host_file_range_bounded(&upper_path, offset, max_bytes);
        }
        if self.is_masked_from_lower(&segs) {
            return Err(DormantFsError::NotFound(format_segments(&segs)));
        }
        self.lower_read_file_range(&segs, offset, max_bytes)
    }

    /// Computes the lowercase hex SHA-256 digest of the merged regular file at
    /// `path`, or returns `Ok(None)` when the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] if `path` is invalid, targets a kernel
    /// pseudo-filesystem, or is a directory.
    pub fn file_sha256(&self, path: &str) -> Result<Option<String>, DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Err(DormantFsError::IsADirectory("/".to_owned()));
        }
        if self.is_hidden_by_upper_whiteout(&segs) || self.has_non_dir_upper_ancestor(&segs) {
            return Ok(None);
        }
        let upper_path = self.upper_path_for(&segs);
        if let Ok(meta) = fs::symlink_metadata(&upper_path) {
            if meta.is_dir() {
                return Err(DormantFsError::IsADirectory(format_segments(&segs)));
            }
            if meta.file_type().is_symlink() {
                return Err(DormantFsError::InvalidPath(format!(
                    "symlink in dormant_upper is not permitted: {}",
                    format_segments(&segs)
                )));
            }
            return Ok(Some(hash_host_file_sha256(&upper_path)?));
        }
        if self.is_masked_from_lower(&segs) {
            return Ok(None);
        }
        self.lower_file_sha256(&segs)
    }

    /// Writes regular file bytes into `dormant_upper/` (never mutating lower `.ext4`).
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::UpperQuotaExceeded`] if the write exceeds
    /// `max_upper_bytes`, [`DormantFsError::RequiresLiveKernel`] for kernel
    /// pseudo-paths, or [`DormantFsError::NotFound`] when parent dir is absent
    /// and `create_parents == false`.
    pub fn write_file(
        &self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, DormantFsError> {
        self.write_file_cas(path, data, mode, create_parents, None)
    }

    /// Writes regular file bytes into `dormant_upper/` with an optional
    /// optimistic Compare-And-Swap (`expected_sha256`) precondition.
    ///
    /// When `expected_sha256` is `Some(hex)`, the current merged file's SHA-256
    /// digest must match before any parent directory or file write occurs;
    /// otherwise [`DormantFsError::CasMismatch`] is returned deterministically.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::CasMismatch`] on digest mismatch,
    /// [`DormantFsError::UpperQuotaExceeded`] on quota breach,
    /// [`DormantFsError::RequiresLiveKernel`] on pseudo-paths, or I/O errors.
    pub fn write_file_cas(
        &self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        create_parents: bool,
        expected_sha256: Option<&str>,
    ) -> Result<u64, DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Err(DormantFsError::IsADirectory("/".to_owned()));
        }
        let canonical_path = format_segments(&segs);
        if let Some(raw_expected) = expected_sha256 {
            let expected = normalize_expected_sha256(raw_expected)?;
            let actual = self.file_sha256(&canonical_path)?;
            if actual.as_deref() != Some(expected.as_str()) {
                return Err(DormantFsError::CasMismatch {
                    path: canonical_path,
                    expected_sha256: expected,
                    actual_sha256: actual,
                });
            }
        }
        let parent_segs = &segs[..segs.len() - 1];
        self.ensure_parent_dir_exists(parent_segs, create_parents)?;

        let upper_path = self.upper_path_for(&segs);
        let upper_meta = fs::symlink_metadata(&upper_path).ok();
        if upper_meta
            .as_ref()
            .is_some_and(|meta| meta.file_type().is_dir())
        {
            return Err(DormantFsError::IsADirectory(canonical_path));
        }
        if upper_meta.is_none()
            && !self.is_hidden_by_upper_whiteout(&segs)
            && !self.is_masked_from_lower(&segs)
            && self.lower_stat(&segs)?.is_dir
        {
            return Err(DormantFsError::IsADirectory(canonical_path));
        }
        let current_total = self.upper_usage_bytes()?;
        let existing_file_len = fs::symlink_metadata(&upper_path)
            .ok()
            .filter(fs::Metadata::is_file)
            .map_or(0, |m| m.len());
        let attempted_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let projected = current_total
            .saturating_sub(existing_file_len)
            .saturating_add(attempted_bytes);
        if projected > self.max_upper_bytes {
            return Err(DormantFsError::UpperQuotaExceeded {
                current_bytes: current_total,
                attempted_bytes,
                limit_bytes: self.max_upper_bytes,
            });
        }

        // Remove any prior whiteout for this exact entry before creating it in upper.
        let wh = self.whiteout_path_for(&segs);
        if wh.exists() {
            let _ = fs::remove_file(&wh);
        }
        if let Some(parent) = upper_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&upper_path, data)?;
        #[cfg(unix)]
        if let Some(raw_mode) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&upper_path, fs::Permissions::from_mode(raw_mode & 0o7777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(attempted_bytes)
    }

    /// Walks the merged `lower + upper` directory tree rooted at `root_path`
    /// with optional glob filtering and strict entry/depth/time caps.
    ///
    /// Enforces path normalization, rejects kernel pseudo-paths, respects OCI
    /// whiteouts and opaque directories, and never follows symlinks outside
    /// the confined rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on invalid/pseudo paths, missing root, or I/O errors.
    pub fn walk_glob(
        &self,
        root_path: &str,
        opts: &DormantWalkOptions,
    ) -> Result<DormantWalkResult, DormantFsError> {
        let root_segs = normalize_dormant_segments(root_path)?;
        let root_str = format_segments(&root_segs);
        let root_stat = self.stat(&root_str)?;
        if !root_stat.exists {
            return Err(DormantFsError::NotFound(root_str));
        }

        let max_entries = opts.max_entries.min(HARD_DORMANT_WALK_MAX_ENTRIES);
        let max_depth = opts.max_depth.min(HARD_DORMANT_WALK_MAX_DEPTH);
        let max_duration = Duration::from_millis(
            opts.max_duration_ms
                .clamp(1, HARD_DORMANT_SCAN_MAX_DURATION_MS),
        );
        let deadline = Instant::now() + max_duration;
        let glob_pat = opts
            .glob
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());

        let mut entries = Vec::new();
        let mut truncated = false;

        if !root_stat.is_dir {
            let name = root_segs.last().map_or("/", String::as_str);
            if glob_pat.is_none_or(|pat| glob_matches_path(pat, name, &root_str)) {
                if max_entries == 0 {
                    truncated = true;
                } else {
                    entries.push(DormantWalkEntry {
                        path: root_str,
                        is_dir: false,
                        is_file: root_stat.is_file,
                        size_bytes: root_stat.size_bytes,
                        mode: root_stat.mode,
                    });
                }
            }
            return Ok(DormantWalkResult { entries, truncated });
        }

        let mut stack: Vec<(Vec<String>, usize)> = vec![(root_segs.clone(), 0)];
        while let Some((dir_segs, depth)) = stack.pop() {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            let dir_path = format_segments(&dir_segs);
            let children = self.list_dir(&dir_path)?;
            let mut subdirs_to_push: Vec<(Vec<String>, usize)> = Vec::new();

            for child in children {
                if Instant::now() >= deadline {
                    truncated = true;
                    break;
                }
                if dir_segs.is_empty()
                    && matches!(child.name.as_str(), "proc" | "sys" | "dev" | "run")
                {
                    continue;
                }
                let mut child_segs = dir_segs.clone();
                child_segs.push(child.name.clone());
                let full_path = format_segments(&child_segs);
                let rel_path = child_segs[root_segs.len()..].join("/");

                let matched =
                    glob_pat.is_none_or(|pat| glob_matches_path(pat, &rel_path, &full_path));
                if matched {
                    if entries.len() >= max_entries {
                        truncated = true;
                        break;
                    }
                    entries.push(DormantWalkEntry {
                        path: full_path,
                        is_dir: child.is_dir,
                        is_file: child.is_file,
                        size_bytes: child.size_bytes,
                        mode: child.mode,
                    });
                }
                if child.is_dir {
                    if depth < max_depth {
                        subdirs_to_push.push((child_segs, depth + 1));
                    } else {
                        truncated = true;
                    }
                }
            }
            if truncated && entries.len() >= max_entries {
                break;
            }
            // Push in reverse lexicographic order so LIFO stack pops deterministically in sorted order.
            for sub in subdirs_to_push.into_iter().rev() {
                stack.push(sub);
            }
        }

        Ok(DormantWalkResult { entries, truncated })
    }

    /// Searches text files under `root_path` across the merged `lower + upper`
    /// view for `opts.pattern` with strict file-size, match-count, output-byte,
    /// depth, and duration caps.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on empty pattern, invalid/pseudo path, missing
    /// root, or I/O failure.
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    pub fn grep(
        &self,
        root_path: &str,
        opts: &DormantGrepOptions,
    ) -> Result<DormantGrepResult, DormantFsError> {
        if opts.pattern.is_empty() {
            return Err(DormantFsError::InvalidPath(
                "grep pattern must not be empty".to_owned(),
            ));
        }
        let root_segs = normalize_dormant_segments(root_path)?;
        let root_str = format_segments(&root_segs);
        let root_stat = self.stat(&root_str)?;
        if !root_stat.exists {
            return Err(DormantFsError::NotFound(root_str));
        }

        let max_matches = opts.max_matches.min(HARD_DORMANT_GREP_MAX_MATCHES);
        let max_output_bytes = opts
            .max_output_bytes
            .min(HARD_DORMANT_GREP_MAX_OUTPUT_BYTES);
        let max_file_bytes = opts.max_file_bytes.min(HARD_DORMANT_GREP_MAX_FILE_BYTES);
        let max_depth = opts.max_depth.min(HARD_DORMANT_WALK_MAX_DEPTH);
        let max_duration = Duration::from_millis(
            opts.max_duration_ms
                .clamp(1, HARD_DORMANT_SCAN_MAX_DURATION_MS),
        );
        let deadline = Instant::now() + max_duration;
        let glob_pat = opts
            .glob
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let needle_lower = if opts.case_insensitive {
            opts.pattern.to_lowercase()
        } else {
            String::new()
        };

        struct GrepAcc<'a> {
            store: &'a DormantRootfsStore,
            pattern: &'a str,
            needle_lower: String,
            case_insensitive: bool,
            max_matches: usize,
            max_output_bytes: usize,
            max_file_bytes: u64,
            deadline: Instant,
            matches: Vec<DormantGrepMatch>,
            files_searched: u64,
            output_bytes: usize,
            truncated: bool,
        }

        impl GrepAcc<'_> {
            fn at_limit(&self) -> bool {
                self.matches.len() >= self.max_matches
                    || self.output_bytes >= self.max_output_bytes
                    || Instant::now() >= self.deadline
            }

            fn scan_file(
                &mut self,
                file_path: &str,
                size_bytes: u64,
            ) -> Result<(), DormantFsError> {
                if size_bytes > self.max_file_bytes {
                    self.truncated = true;
                    return Ok(());
                }
                let file_data =
                    self.store
                        .read_file_range(file_path, 0, Some(self.max_file_bytes))?;
                // Skip binary files (NUL byte in initial 8 KiB probe).
                let probe_len = file_data.data.len().min(8192);
                if file_data.data[..probe_len].contains(&0) {
                    return Ok(());
                }
                self.files_searched = self.files_searched.saturating_add(1);
                let text = String::from_utf8_lossy(&file_data.data);
                for (idx, raw_line) in text.lines().enumerate() {
                    if Instant::now() >= self.deadline {
                        self.truncated = true;
                        break;
                    }
                    let matched = if self.case_insensitive {
                        raw_line.to_lowercase().contains(&self.needle_lower)
                    } else {
                        raw_line.contains(self.pattern)
                    };
                    if !matched {
                        continue;
                    }
                    if self.matches.len() >= self.max_matches {
                        self.truncated = true;
                        break;
                    }
                    let entry_overhead = file_path.len().saturating_add(16);
                    let remaining_bytes = self.max_output_bytes.saturating_sub(self.output_bytes);
                    if remaining_bytes <= entry_overhead {
                        self.truncated = true;
                        break;
                    }
                    let max_line_bytes = remaining_bytes.saturating_sub(entry_overhead);
                    let line = truncate_utf8_str(raw_line, max_line_bytes);
                    let hit_line_trunc = line.len() < raw_line.len();
                    self.output_bytes = self
                        .output_bytes
                        .saturating_add(entry_overhead)
                        .saturating_add(line.len());
                    self.matches.push(DormantGrepMatch {
                        path: file_path.to_owned(),
                        line_number: u64::try_from(idx + 1).unwrap_or(u64::MAX),
                        line,
                    });
                    if hit_line_trunc || self.output_bytes >= self.max_output_bytes {
                        self.truncated = true;
                        break;
                    }
                }
                Ok(())
            }
        }

        let mut acc = GrepAcc {
            store: self,
            pattern: &opts.pattern,
            needle_lower,
            case_insensitive: opts.case_insensitive,
            max_matches,
            max_output_bytes,
            max_file_bytes,
            deadline,
            matches: Vec::new(),
            files_searched: 0,
            output_bytes: 0,
            truncated: false,
        };

        if !root_stat.is_dir {
            if root_stat.is_file {
                acc.scan_file(&root_str, root_stat.size_bytes)?;
            }
            return Ok(DormantGrepResult {
                matches: acc.matches,
                files_searched: acc.files_searched,
                truncated: acc.truncated,
            });
        }

        let mut stack: Vec<(Vec<String>, usize)> = vec![(root_segs.clone(), 0)];
        'walk: while let Some((dir_segs, depth)) = stack.pop() {
            if Instant::now() >= deadline {
                acc.truncated = true;
                break;
            }
            let dir_path = format_segments(&dir_segs);
            let children = self.list_dir(&dir_path)?;
            let mut subdirs: Vec<(Vec<String>, usize)> = Vec::new();
            for child in children {
                if Instant::now() >= deadline {
                    acc.truncated = true;
                    break 'walk;
                }
                if dir_segs.is_empty()
                    && matches!(child.name.as_str(), "proc" | "sys" | "dev" | "run")
                {
                    continue;
                }
                let mut child_segs = dir_segs.clone();
                child_segs.push(child.name.clone());
                let full_path = format_segments(&child_segs);
                let rel_path = child_segs[root_segs.len()..].join("/");
                if child.is_dir {
                    if depth < max_depth {
                        subdirs.push((child_segs, depth + 1));
                    } else {
                        acc.truncated = true;
                    }
                    continue;
                }
                if !child.is_file {
                    continue;
                }
                if glob_pat.is_some_and(|pat| !glob_matches_path(pat, &rel_path, &full_path)) {
                    continue;
                }
                acc.scan_file(&full_path, child.size_bytes)?;
                if acc.at_limit() {
                    acc.truncated = true;
                    break 'walk;
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }

        Ok(DormantGrepResult {
            matches: acc.matches,
            files_searched: acc.files_searched,
            truncated: acc.truncated,
        })
    }

    /// Clones `dormant_upper/` (including OCI `.wh.*` whiteout markers and
    /// opaque directory markers) into `dest_upper_dir` using O(1) `CoW` reflinks
    /// (`reflink_copy::reflink_or_copy`) with regular-copy fallback, never
    /// following symlinks.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on I/O failure or symlink escape.
    pub fn clone_upper_to(
        &self,
        dest_upper_dir: &Path,
    ) -> Result<DormantCloneStats, DormantFsError> {
        if fs::symlink_metadata(dest_upper_dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(DormantFsError::ArchiveEscape(
                dest_upper_dir.display().to_string(),
            ));
        }
        fs::create_dir_all(dest_upper_dir)?;
        let mut stats = DormantCloneStats::default();
        if self.upper_dir.is_dir() {
            clone_upper_recursive(&self.upper_dir, dest_upper_dir, &mut stats)?;
        }
        Ok(stats)
    }

    /// Creates an isolated O(1) `CoW` forked [`DormantRootfsStore`] sharing the
    /// same read-only `backing` and cloning `dormant_upper/` into
    /// `dest_upper_dir`. Subsequent writes in either store never mutate the other.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] if `dest_upper_dir` cannot be initialized or cloned.
    pub fn open_cloned(&self, dest_upper_dir: impl Into<PathBuf>) -> Result<Self, DormantFsError> {
        let dest = dest_upper_dir.into();
        let _ = self.clone_upper_to(&dest)?;
        Ok(Self {
            backing: self.backing.clone(),
            upper_dir: dest,
            max_upper_bytes: self.max_upper_bytes,
        })
    }

    /// Creates a directory inside `dormant_upper/`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on invalid/pseudo path or missing parent
    /// when `create_parents == false`.
    pub fn mkdir(&self, path: &str, create_parents: bool) -> Result<(), DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Ok(());
        }
        let parent_segs = &segs[..segs.len() - 1];
        self.ensure_parent_dir_exists(parent_segs, create_parents)?;

        let upper_path = self.upper_path_for(&segs);
        let had_whiteout = self.whiteout_path_for(&segs).exists();
        if had_whiteout {
            let _ = fs::remove_file(self.whiteout_path_for(&segs));
        }
        fs::create_dir_all(&upper_path)?;
        // If this path previously had a whiteout (or deleted a lower dir), mark
        // the newly created upper dir opaque so old lower entries stay hidden!
        if had_whiteout {
            fs::write(upper_path.join(OCI_OPAQUE_MARKER), [])?;
        }
        Ok(())
    }

    /// Deletes a file or directory from the merged view (removing upper data
    /// and emitting an OCI whiteout marker if the entry exists in lower).
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on missing path or non-empty directory when
    /// `recursive == false`.
    pub fn remove(&self, path: &str, recursive: bool) -> Result<bool, DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Err(DormantFsError::InvalidPath(
                "cannot remove rootfs /".to_owned(),
            ));
        }
        let stat = self.stat(path)?;
        if !stat.exists {
            return Ok(false);
        }
        if stat.is_dir && !recursive {
            let children = self.list_dir(path)?;
            if !children.is_empty() {
                return Err(DormantFsError::DirectoryNotEmpty(format_segments(&segs)));
            }
        }

        let upper_path = self.upper_path_for(&segs);
        if upper_path.is_dir() {
            fs::remove_dir_all(&upper_path)?;
        } else if upper_path.exists() || fs::symlink_metadata(&upper_path).is_ok() {
            fs::remove_file(&upper_path)?;
        }

        let lower_exists = !self.is_masked_from_lower(&segs) && self.lower_stat(&segs)?.exists;
        if lower_exists {
            let wh = self.whiteout_path_for(&segs);
            if let Some(parent) = wh.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(wh, [])?;
        }
        Ok(true)
    }

    /// Lists merged entries in directory `path` (upper overrides lower, OCI
    /// whiteouts & opaque markers honored, internal `.wh.*` files never exposed).
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] when `path` does not exist or is not a directory.
    pub fn list_dir(&self, path: &str) -> Result<Vec<DormantDirEntry>, DormantFsError> {
        let segs = normalize_dormant_segments(path)?;
        let dir_stat = self.stat(path)?;
        if !dir_stat.exists {
            return Err(DormantFsError::NotFound(format_segments(&segs)));
        }
        if !dir_stat.is_dir {
            return Err(DormantFsError::NotADirectory(format_segments(&segs)));
        }

        let upper_dir_path = self.upper_path_for(&segs);
        let is_opaque =
            self.is_masked_from_lower(&segs) || upper_dir_path.join(OCI_OPAQUE_MARKER).exists();

        let mut merged: BTreeMap<String, DormantDirEntry> = BTreeMap::new();
        let mut whiteouts: BTreeSet<String> = BTreeSet::new();

        // 1) Start with lower entries unless opaque/masked.
        if !is_opaque && let Ok(lower_entries) = self.lower_list_dir(&segs) {
            for entry in lower_entries {
                merged.insert(entry.name.clone(), entry);
            }
        }

        // 2) Overlay upper entries and collect whiteouts.
        if upper_dir_path.is_dir() {
            for item in fs::read_dir(&upper_dir_path)? {
                let item = item?;
                let name = item.file_name().to_string_lossy().into_owned();
                if name == OCI_OPAQUE_MARKER {
                    continue;
                }
                if let Some(deleted_name) = name.strip_prefix(OCI_WHITEOUT_PREFIX) {
                    whiteouts.insert(deleted_name.to_owned());
                    continue;
                }
                let meta = fs::symlink_metadata(item.path())?;
                let st = stat_from_host_meta(&meta);
                merged.insert(
                    name.clone(),
                    DormantDirEntry {
                        name,
                        is_dir: st.is_dir,
                        is_file: st.is_file,
                        size_bytes: st.size_bytes,
                        mode: st.mode,
                    },
                );
            }
        }

        for deleted in whiteouts {
            merged.remove(&deleted);
        }
        Ok(merged.into_values().collect())
    }

    /// Exports `dormant_upper/` (including OCI `.wh.*` whiteout markers) as a
    /// deterministic `tar` byte buffer suitable for `LayerStore` CAS upload or
    /// `mabox-guest-agent` flush on Firecracker wake.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::Io`] on archive serialization error.
    pub fn export_upper_tar(&self) -> Result<Vec<u8>, DormantFsError> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            if self.upper_dir.is_dir() {
                append_upper_tree_to_tar(&mut builder, &self.upper_dir, Path::new(""))?;
            }
            builder.finish()?;
        }
        Ok(buf)
    }

    /// Imports a previously exported `dormant_upper/` `tar` stream (e.g. when
    /// hydrating a dormant sandbox on a peer node after Spot preemption),
    /// rejecting any path traversal or quota breach.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on zip-slip, quota breach, or I/O error.
    pub fn import_upper_tar(&self, tar_bytes: &[u8]) -> Result<u64, DormantFsError> {
        let mut archive = tar::Archive::new(tar_bytes);
        let mut entries_restored = 0_u64;
        fs::create_dir_all(&self.upper_dir)?;
        let mut total_bytes = self.upper_usage_bytes()?;

        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let rel = entry.path()?.into_owned();
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
            {
                return Err(DormantFsError::ArchiveEscape(rel.display().to_string()));
            }
            // Validate OCI whiteout filenames: `.wh...` (`target_name == ".."`) or
            // `.wh.` / `.wh..` would otherwise resolve outside or onto `target_dir`
            // during `apply_upper_to_dir`.
            if let Some(name) = rel.file_name().and_then(|n| n.to_str())
                && name != OCI_OPAQUE_MARKER
                && let Some(target_name) = name.strip_prefix(OCI_WHITEOUT_PREFIX)
                && (target_name.is_empty()
                    || target_name == "."
                    || target_name == ".."
                    || target_name.contains('/')
                    || target_name.contains('\\')
                    || target_name.contains('\0'))
            {
                return Err(DormantFsError::ArchiveEscape(rel.display().to_string()));
            }
            let target = self.upper_dir.join(&rel);
            if entry.header().entry_type().is_dir() {
                fs::create_dir_all(&target)?;
            } else if entry.header().entry_type().is_file() {
                let sz = entry.header().size()?;
                total_bytes = total_bytes.saturating_add(sz);
                if total_bytes > self.max_upper_bytes {
                    return Err(DormantFsError::UpperQuotaExceeded {
                        current_bytes: total_bytes.saturating_sub(sz),
                        attempted_bytes: sz,
                        limit_bytes: self.max_upper_bytes,
                    });
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                entry.unpack(&target)?;
            }
            entries_restored = entries_restored.saturating_add(1);
        }
        Ok(entries_restored)
    }

    /// Applies all pending `dormant_upper/` mutations (deletions, opaque clears,
    /// directories, and files) onto `target_rootfs` and clears `dormant_upper/`.
    ///
    /// Used when waking directory-backed engines (`gVisor`, `LinuxNamespace`,
    /// `crun`) or inside the guest kernel when flushing a Firecracker wake tar.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError`] on I/O failure.
    pub fn apply_upper_to_dir(
        &self,
        target_rootfs: &Path,
    ) -> Result<DormantFlushStats, DormantFsError> {
        let mut stats = DormantFlushStats::default();
        if !self.upper_dir.is_dir() {
            return Ok(stats);
        }
        if fs::symlink_metadata(target_rootfs).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(DormantFsError::ArchiveEscape(
                target_rootfs.display().to_string(),
            ));
        }
        fs::create_dir_all(target_rootfs)?;
        apply_upper_recursive(&self.upper_dir, target_rootfs, &mut stats)?;
        self.clear_upper()?;
        Ok(stats)
    }

    /// Removes all entries inside `dormant_upper/` while preserving the upper
    /// directory itself. Called after a wake flush has committed into the live
    /// rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`DormantFsError::Io`] on removal failure.
    pub fn clear_upper(&self) -> Result<(), DormantFsError> {
        if !self.upper_dir.is_dir() {
            return Ok(());
        }
        for item in fs::read_dir(&self.upper_dir)? {
            let item = item?;
            if item.path().is_dir() {
                fs::remove_dir_all(item.path())?;
            } else {
                fs::remove_file(item.path())?;
            }
        }
        Ok(())
    }

    fn ensure_parent_dir_exists(
        &self,
        parent_segs: &[String],
        create_parents: bool,
    ) -> Result<(), DormantFsError> {
        if parent_segs.is_empty() {
            return Ok(());
        }
        let parent_str = format_segments(parent_segs);
        let st = self.stat(&parent_str)?;
        if st.exists {
            if !st.is_dir {
                return Err(DormantFsError::NotADirectory(parent_str));
            }
            return Ok(());
        }
        if !create_parents {
            return Err(DormantFsError::NotFound(parent_str));
        }
        // Clear any ancestor whiteouts along the created parent chain.
        for depth in 1..=parent_segs.len() {
            let prefix = &parent_segs[..depth];
            let wh = self.whiteout_path_for(prefix);
            let dir_path = self.upper_path_for(prefix);
            if wh.exists() {
                let _ = fs::remove_file(&wh);
                fs::create_dir_all(&dir_path)?;
                fs::write(dir_path.join(OCI_OPAQUE_MARKER), [])?;
            } else {
                fs::create_dir_all(&dir_path)?;
            }
        }
        Ok(())
    }

    fn upper_path_for(&self, segs: &[String]) -> PathBuf {
        let mut p = self.upper_dir.clone();
        for seg in segs {
            p.push(seg);
        }
        p
    }

    fn whiteout_path_for(&self, segs: &[String]) -> PathBuf {
        let mut p = self.upper_dir.clone();
        for seg in &segs[..segs.len() - 1] {
            p.push(seg);
        }
        let leaf = &segs[segs.len() - 1];
        p.push(format!("{OCI_WHITEOUT_PREFIX}{leaf}"));
        p
    }

    fn is_hidden_by_upper_whiteout(&self, segs: &[String]) -> bool {
        for depth in 1..=segs.len() {
            let prefix = &segs[..depth];
            if self.whiteout_path_for(prefix).exists() {
                return true;
            }
        }
        false
    }

    fn has_non_dir_upper_ancestor(&self, segs: &[String]) -> bool {
        // If any proper ancestor in `dormant_upper/` is a regular file or symlink
        // (not a directory), child paths beneath it cannot exist even if lower has
        // a directory at that ancestor.
        for depth in 1..segs.len() {
            let ancestor = self.upper_path_for(&segs[..depth]);
            if fs::symlink_metadata(&ancestor).is_ok_and(|meta| !meta.file_type().is_dir()) {
                return true;
            }
        }
        false
    }

    fn is_masked_from_lower(&self, segs: &[String]) -> bool {
        // Any ancestor directory marked opaque in upper, or replaced by a non-dir
        // entry in upper, hides all lower descendants.
        for depth in 1..segs.len() {
            let ancestor = self.upper_path_for(&segs[..depth]);
            if fs::symlink_metadata(&ancestor).is_ok_and(|meta| !meta.file_type().is_dir())
                || ancestor.join(OCI_OPAQUE_MARKER).exists()
            {
                return true;
            }
        }
        false
    }

    fn lower_stat(&self, segs: &[String]) -> Result<DormantPathStat, DormantFsError> {
        match &self.backing {
            DormantRootfsBacking::Directory(root) => {
                let Some(target) = resolve_confined_dir_path(root, segs)? else {
                    return Ok(DormantPathStat {
                        exists: false,
                        is_dir: false,
                        is_file: false,
                        size_bytes: 0,
                        mode: 0,
                    });
                };
                let meta = fs::metadata(&target)?;
                Ok(stat_from_host_meta(&meta))
            }
            DormantRootfsBacking::Ext4Image(img) => {
                let mut reader = Ext4Reader::open(img)?;
                let path = format_segments(segs);
                match reader.stat(&path)? {
                    Some(st) => Ok(DormantPathStat {
                        exists: true,
                        is_dir: st.is_dir,
                        is_file: st.is_file,
                        size_bytes: st.size_bytes,
                        mode: st.mode,
                    }),
                    None => Ok(DormantPathStat {
                        exists: false,
                        is_dir: false,
                        is_file: false,
                        size_bytes: 0,
                        mode: 0,
                    }),
                }
            }
        }
    }

    fn lower_read_file_range(
        &self,
        segs: &[String],
        offset: u64,
        max_bytes: Option<u64>,
    ) -> Result<DormantFileRangeData, DormantFsError> {
        match &self.backing {
            DormantRootfsBacking::Directory(root) => {
                let Some(target) = resolve_confined_dir_path(root, segs)? else {
                    return Err(DormantFsError::NotFound(format_segments(segs)));
                };
                if target.is_dir() {
                    return Err(DormantFsError::IsADirectory(format_segments(segs)));
                }
                read_host_file_range_bounded(&target, offset, max_bytes)
            }
            DormantRootfsBacking::Ext4Image(img) => {
                let mut reader = Ext4Reader::open(img)?;
                let path = format_segments(segs);
                let data = reader.read_file_range(&path, offset, max_bytes)?;
                Ok(DormantFileRangeData {
                    data: data.data,
                    truncated: data.truncated,
                    total_size_bytes: data.total_size_bytes,
                    offset,
                })
            }
        }
    }

    fn lower_file_sha256(&self, segs: &[String]) -> Result<Option<String>, DormantFsError> {
        match &self.backing {
            DormantRootfsBacking::Directory(root) => {
                let Some(target) = resolve_confined_dir_path(root, segs)? else {
                    return Ok(None);
                };
                if target.is_dir() {
                    return Err(DormantFsError::IsADirectory(format_segments(segs)));
                }
                Ok(Some(hash_host_file_sha256(&target)?))
            }
            DormantRootfsBacking::Ext4Image(img) => {
                let mut reader = Ext4Reader::open(img)?;
                let path = format_segments(segs);
                let Some(st) = reader.stat(&path)? else {
                    return Ok(None);
                };
                if st.is_dir {
                    return Err(DormantFsError::IsADirectory(path));
                }
                let mut hasher = Sha256::new();
                let chunk_size = 256 * 1024_u64;
                let mut offset = 0_u64;
                while offset < st.size_bytes {
                    let slice = reader.read_file_range(&path, offset, Some(chunk_size))?;
                    if slice.data.is_empty() {
                        break;
                    }
                    hasher.update(&slice.data);
                    offset = offset.saturating_add(u64::try_from(slice.data.len()).unwrap_or(0));
                }
                Ok(Some(hex_encode_32(&hasher.finalize())))
            }
        }
    }

    fn lower_list_dir(&self, segs: &[String]) -> Result<Vec<DormantDirEntry>, DormantFsError> {
        match &self.backing {
            DormantRootfsBacking::Directory(root) => {
                let Some(target) = resolve_confined_dir_path(root, segs)? else {
                    return Ok(Vec::new());
                };
                if !target.is_dir() {
                    return Err(DormantFsError::NotADirectory(format_segments(segs)));
                }
                let mut out = Vec::new();
                for item in fs::read_dir(&target)? {
                    let item = item?;
                    let meta = fs::symlink_metadata(item.path())?;
                    let st = stat_from_host_meta(&meta);
                    out.push(DormantDirEntry {
                        name: item.file_name().to_string_lossy().into_owned(),
                        is_dir: st.is_dir,
                        is_file: st.is_file,
                        size_bytes: st.size_bytes,
                        mode: st.mode,
                    });
                }
                Ok(out)
            }
            DormantRootfsBacking::Ext4Image(img) => {
                let mut reader = Ext4Reader::open(img)?;
                let path = format_segments(segs);
                let entries = reader.list_dir(&path)?;
                Ok(entries
                    .into_iter()
                    .map(|e| DormantDirEntry {
                        name: e.name,
                        is_dir: e.is_dir,
                        is_file: e.is_file,
                        size_bytes: e.size_bytes,
                        mode: e.mode,
                    })
                    .collect())
            }
        }
    }
}

/// Validates and normalizes a dormant rootfs path, rejecting kernel
/// pseudo-filesystems (`/proc`, `/sys`, `/dev`, `/run`) and malformed paths.
///
/// # Errors
///
/// Returns [`DormantFsError::RequiresLiveKernel`] for kernel pseudo-paths or
/// [`DormantFsError::InvalidPath`] for malformed/non-absolute paths.
pub fn normalize_dormant_segments(raw_path: &str) -> Result<Vec<String>, DormantFsError> {
    if raw_path.is_empty() || !raw_path.starts_with('/') || raw_path.as_bytes().contains(&0) {
        return Err(DormantFsError::InvalidPath(format!(
            "dormant path must be a clean absolute path: {raw_path:?}"
        )));
    }
    let mut segs: Vec<String> = Vec::new();
    for comp in Path::new(raw_path).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                segs.pop();
            }
            Component::Normal(s) => {
                let part = s.to_string_lossy().into_owned();
                if part.starts_with(OCI_WHITEOUT_PREFIX) {
                    return Err(DormantFsError::InvalidPath(format!(
                        "reserved whiteout filename {part:?} is not allowed"
                    )));
                }
                segs.push(part);
            }
            Component::Prefix(_) => {
                return Err(DormantFsError::InvalidPath(format!(
                    "unsupported prefix in path {raw_path:?}"
                )));
            }
        }
    }
    if let Some(first) = segs.first()
        && matches!(first.as_str(), "proc" | "sys" | "dev" | "run")
    {
        return Err(DormantFsError::RequiresLiveKernel(format_segments(&segs)));
    }
    Ok(segs)
}

fn format_segments(segs: &[String]) -> String {
    if segs.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn resolve_confined_dir_path(
    root: &Path,
    segs: &[String],
) -> Result<Option<PathBuf>, DormantFsError> {
    let canonical_root = fs::canonicalize(root)?;
    let mut current = canonical_root.clone();
    for seg in segs {
        let candidate = current.join(seg);
        if !candidate.exists() && fs::symlink_metadata(&candidate).is_err() {
            return Ok(None);
        }
        let resolved = fs::canonicalize(&candidate)?;
        if !resolved.starts_with(&canonical_root) {
            return Err(DormantFsError::InvalidPath(format!(
                "path {} escapes dormant rootfs via symlink",
                format_segments(segs)
            )));
        }
        current = resolved;
    }
    Ok(Some(current))
}

fn read_host_file_range_bounded(
    path: &Path,
    offset: u64,
    max_bytes: Option<u64>,
) -> Result<DormantFileRangeData, DormantFsError> {
    let mut file = fs::File::open(path)?;
    let total_size_bytes = file.metadata()?.len();
    if offset >= total_size_bytes {
        return Ok(DormantFileRangeData {
            data: Vec::new(),
            truncated: false,
            total_size_bytes,
            offset,
        });
    }
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))?;
    }
    let remaining = total_size_bytes - offset;
    let limit = max_bytes.unwrap_or(u64::MAX);
    let truncated = remaining > limit;
    let to_read = remaining.min(limit);
    let mut data = Vec::with_capacity(usize::try_from(to_read).unwrap_or(0).min(1024 * 1024));
    file.by_ref().take(limit).read_to_end(&mut data)?;
    Ok(DormantFileRangeData {
        data,
        truncated,
        total_size_bytes,
        offset,
    })
}

fn hash_host_file_sha256(path: &Path) -> Result<String, DormantFsError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 8 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode_32(&hasher.finalize()))
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn normalize_expected_sha256(raw: &str) -> Result<String, DormantFsError> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DormantFsError::InvalidPath(format!(
            "expected_sha256 must be a 64-character hex SHA-256 digest: {raw:?}"
        )));
    }
    Ok(hex.to_ascii_lowercase())
}

fn truncate_utf8_str(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn glob_matches_path(pattern: &str, rel_path: &str, full_path: &str) -> bool {
    if pattern.starts_with('/') {
        return glob_matches(pattern, full_path);
    }
    if pattern.contains('/') {
        return glob_matches(pattern, rel_path);
    }
    let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
    glob_matches(pattern, basename) || glob_matches(pattern, rel_path)
}

/// Deterministic, ReDoS-proof pure-Rust glob matcher supporting `*`, `?`, `**`,
/// and character classes (`[abc]`, `[a-z]`, `[!a-z]`).
#[must_use]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p_chars: Vec<char> = pattern.chars().collect();
    let t_chars: Vec<char> = text.chars().collect();
    let p_len = p_chars.len();
    let t_len = t_chars.len();

    // Parse pattern into flat tokens for O(tokens * t_len) DP matching.
    #[derive(Clone)]
    enum Tok {
        DoubleStarSlash,
        DoubleStar,
        Star,
        Question,
        Class {
            negated: bool,
            chars: Vec<char>,
            ranges: Vec<(char, char)>,
        },
        Literal(char),
    }

    let mut tokens = Vec::with_capacity(p_len);
    let mut i = 0;
    while i < p_len {
        if p_chars[i] == '*' {
            if i + 1 < p_len && p_chars[i + 1] == '*' {
                while i + 1 < p_len && p_chars[i + 1] == '*' {
                    i += 1;
                }
                if i + 1 < p_len && p_chars[i + 1] == '/' {
                    tokens.push(Tok::DoubleStarSlash);
                    i += 2;
                } else {
                    tokens.push(Tok::DoubleStar);
                    i += 1;
                }
            } else {
                tokens.push(Tok::Star);
                i += 1;
            }
        } else if p_chars[i] == '?' {
            tokens.push(Tok::Question);
            i += 1;
        } else if p_chars[i] == '[' {
            let mut j = i + 1;
            let negated = j < p_len && matches!(p_chars[j], '!' | '^');
            if negated {
                j += 1;
            }
            let mut chars = Vec::new();
            let mut ranges = Vec::new();
            let mut closed = false;
            while j < p_len {
                if p_chars[j] == ']' && (!chars.is_empty() || !ranges.is_empty()) {
                    closed = true;
                    j += 1;
                    break;
                }
                if j + 2 < p_len && p_chars[j + 1] == '-' && p_chars[j + 2] != ']' {
                    ranges.push((p_chars[j], p_chars[j + 2]));
                    j += 3;
                } else {
                    chars.push(p_chars[j]);
                    j += 1;
                }
            }
            if closed {
                tokens.push(Tok::Class {
                    negated,
                    chars,
                    ranges,
                });
                i = j;
            } else {
                tokens.push(Tok::Literal('['));
                i += 1;
            }
        } else {
            tokens.push(Tok::Literal(p_chars[i]));
            i += 1;
        }
    }

    let mut dp = vec![false; t_len + 1];
    dp[0] = true;
    for tok in &tokens {
        let mut next = vec![false; t_len + 1];
        match tok {
            Tok::DoubleStar => {
                let mut seen = false;
                for j in 0..=t_len {
                    if dp[j] {
                        seen = true;
                    }
                    next[j] = seen;
                }
            }
            Tok::DoubleStarSlash => {
                // Matches zero segments (empty) or any prefix ending in `/`.
                let mut seen = false;
                for j in 0..=t_len {
                    if dp[j] {
                        seen = true;
                        next[j] = true;
                    }
                    if seen && j > 0 && t_chars[j - 1] == '/' {
                        next[j] = true;
                    }
                }
            }
            Tok::Star => {
                let mut seen = false;
                for j in 0..=t_len {
                    if j > 0 && t_chars[j - 1] == '/' {
                        seen = false;
                    }
                    if dp[j] {
                        seen = true;
                    }
                    next[j] = seen;
                }
            }
            Tok::Question => {
                for j in 0..t_len {
                    if dp[j] && t_chars[j] != '/' {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Class {
                negated,
                chars,
                ranges,
            } => {
                for j in 0..t_len {
                    if dp[j] && t_chars[j] != '/' {
                        let ch = t_chars[j];
                        let in_set = chars.contains(&ch)
                            || ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                        if in_set != *negated {
                            next[j + 1] = true;
                        }
                    }
                }
            }
            Tok::Literal(expected) => {
                for j in 0..t_len {
                    if dp[j] && t_chars[j] == *expected {
                        next[j + 1] = true;
                    }
                }
            }
        }
        dp = next;
    }
    dp[t_len]
}

fn clone_upper_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    stats: &mut DormantCloneStats,
) -> Result<(), DormantFsError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(src_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for src_path in entries {
        let Some(name) = src_path.file_name() else {
            continue;
        };
        let dst_path = dst_dir.join(name);
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            return Err(DormantFsError::ArchiveEscape(
                src_path.display().to_string(),
            ));
        }
        if meta.file_type().is_dir() {
            fs::create_dir_all(&dst_path)?;
            stats.dirs_created = stats.dirs_created.saturating_add(1);
            clone_upper_recursive(&src_path, &dst_path, stats)?;
        } else if meta.file_type().is_file() {
            reflink_copy::reflink_or_copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
            stats.files_cloned = stats.files_cloned.saturating_add(1);
            stats.bytes_cloned = stats.bytes_cloned.saturating_add(meta.len());
        }
    }
    Ok(())
}

fn stat_from_host_meta(meta: &fs::Metadata) -> DormantPathStat {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = if meta.is_dir() { 0o040_755 } else { 0o100_644 };
    DormantPathStat {
        exists: true,
        is_dir: meta.is_dir(),
        is_file: meta.is_file(),
        size_bytes: if meta.is_file() { meta.len() } else { 0 },
        mode,
    }
}

fn dir_regular_bytes(dir: &Path) -> Result<u64, DormantFsError> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut total = 0_u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for item in fs::read_dir(&cur)? {
            let item = item?;
            let meta = fs::symlink_metadata(item.path())?;
            if meta.is_dir() {
                stack.push(item.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn append_upper_tree_to_tar<W: io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &Path,
) -> Result<(), DormantFsError> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name() else {
            continue;
        };
        let rel = prefix.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            builder.append_dir(&rel, &path)?;
            append_upper_tree_to_tar(builder, &path, &rel)?;
        } else if meta.is_file() {
            builder.append_path_with_name(&path, &rel)?;
        }
    }
    Ok(())
}

fn remove_symlink_path(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(path)
    }
}

fn remove_without_following_symlink(path: &Path) -> Result<bool, DormantFsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                remove_symlink_path(path)?;
            } else if meta.file_type().is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DormantFsError::Io(err)),
    }
}

fn apply_upper_recursive(
    upper_dir: &Path,
    target_dir: &Path,
    stats: &mut DormantFlushStats,
) -> Result<(), DormantFsError> {
    if fs::symlink_metadata(target_dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
        remove_symlink_path(target_dir)?;
        fs::create_dir(target_dir)?;
    } else {
        fs::create_dir_all(target_dir)?;
    }
    // Pass 1: handle opaque marker first so recreating a directory wipes stale lower entries.
    if upper_dir.join(OCI_OPAQUE_MARKER).exists() {
        for item in fs::read_dir(target_dir)? {
            let item = item?;
            if remove_without_following_symlink(&item.path())? {
                stats.entries_deleted = stats.entries_deleted.saturating_add(1);
            }
        }
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(upper_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    // Pass 2: handle whiteouts before writes.
    for path in &entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == OCI_OPAQUE_MARKER {
            continue;
        }
        if let Some(target_name) = name.strip_prefix(OCI_WHITEOUT_PREFIX) {
            if target_name.is_empty()
                || target_name == "."
                || target_name == ".."
                || target_name.contains('/')
                || target_name.contains('\\')
                || target_name.contains('\0')
            {
                return Err(DormantFsError::ArchiveEscape(name.to_owned()));
            }
            let dst = target_dir.join(target_name);
            if remove_without_following_symlink(&dst)? {
                stats.entries_deleted = stats.entries_deleted.saturating_add(1);
            }
        }
    }

    // Pass 3: copy dirs and files, never following symlinks inside target_rootfs.
    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == OCI_OPAQUE_MARKER || name.starts_with(OCI_WHITEOUT_PREFIX) {
            continue;
        }
        let dst = target_dir.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            match fs::symlink_metadata(&dst) {
                Ok(dst_meta) if dst_meta.file_type().is_dir() => {}
                Ok(dst_meta) if dst_meta.file_type().is_symlink() => {
                    remove_symlink_path(&dst)?;
                    fs::create_dir(&dst)?;
                }
                Ok(_) => {
                    fs::remove_file(&dst)?;
                    fs::create_dir(&dst)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&dst)?;
                }
                Err(err) => return Err(DormantFsError::Io(err)),
            }
            stats.dirs_created = stats.dirs_created.saturating_add(1);
            apply_upper_recursive(&path, &dst, stats)?;
        } else if meta.file_type().is_file() {
            match fs::symlink_metadata(&dst) {
                Ok(dst_meta) if dst_meta.file_type().is_symlink() => {
                    remove_symlink_path(&dst)?;
                }
                Ok(dst_meta) if dst_meta.file_type().is_dir() => {
                    fs::remove_dir_all(&dst)?;
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(DormantFsError::Io(err)),
            }
            let bytes = fs::copy(&path, &dst)?;
            stats.files_written = stats.files_written.saturating_add(1);
            stats.bytes_written = stats.bytes_written.saturating_add(bytes);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::ext4_reader::test_helpers::write_sample_ext4_image;

    fn temp_dir(prefix: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn dormant_ext4_overlay_supports_whole_rootfs_crud_whiteouts_quota_and_tar_sync() {
        let root = temp_dir("mabox-dormant-ext4");
        let img = root.join("rootfs.ext4");
        write_sample_ext4_image(&img);
        let img_before = fs::read(&img).expect("read original ext4");

        let store = DormantRootfsStore::open(
            DormantRootfsBacking::Ext4Image(img.clone()),
            root.join("dormant_upper"),
        )
        .expect("open dormant store")
        .with_max_upper_bytes(4096);

        // 1) Read whole-rootfs files outside /workspace (/etc/os-release) directly from ext4.
        let os_rel = store.read_file("/etc/os-release", None).expect("read etc");
        assert_eq!(os_rel.data, b"NAME=MaboxExt4\n");

        // 2) Kernel pseudo-filesystems fail safe with RequiresLiveKernel.
        assert!(matches!(
            store.read_file("/proc/cpuinfo", None),
            Err(DormantFsError::RequiresLiveKernel(_))
        ));
        assert!(matches!(
            store.stat("/sys/kernel"),
            Err(DormantFsError::RequiresLiveKernel(_))
        ));
        assert!(matches!(
            store.write_file("/dev/null", b"x", None, false),
            Err(DormantFsError::RequiresLiveKernel(_))
        ));

        // 3) Override /etc/os-release and add /workspace/agent.py in upper without touching ext4!
        store
            .write_file(
                "/etc/os-release",
                b"NAME=MaboxUpdated\n",
                Some(0o644),
                false,
            )
            .expect("override etc");
        store
            .write_file(
                "/workspace/agent.py",
                b"print('zero-vm')\n",
                Some(0o644),
                true,
            )
            .expect("write agent.py");
        assert_eq!(
            store.read_file("/etc/os-release", None).expect("read").data,
            b"NAME=MaboxUpdated\n"
        );

        // 4) Delete lower file /workspace/README.md -> whiteout hides it cleanly.
        assert!(store.remove("/workspace/README.md", false).expect("rm"));
        assert!(!store.stat("/workspace/README.md").expect("stat").exists);
        let ws_entries = store.list_dir("/workspace").expect("list /workspace");
        let ws_names: Vec<&str> = ws_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(ws_names, vec!["agent.py"]);

        // 5) Upper quota enforcement triggers UpperQuotaExceeded.
        let big = vec![b'Z'; 5000];
        assert!(matches!(
            store.write_file("/workspace/too-big.bin", &big, None, false),
            Err(DormantFsError::UpperQuotaExceeded { .. })
        ));

        // 6) Verify the underlying .ext4 image bytes were NEVER modified!
        let img_after = fs::read(&img).expect("read ext4 after");
        assert_eq!(
            img_before, img_after,
            "dormant writes must never mutate .ext4"
        );

        // 7) Export upper tar -> hydrate on a second node's DormantRootfsStore!
        let tar_bytes = store.export_upper_tar().expect("export upper tar");
        let peer_store = DormantRootfsStore::open(
            DormantRootfsBacking::Ext4Image(img),
            root.join("peer_upper"),
        )
        .expect("open peer");
        peer_store.import_upper_tar(&tar_bytes).expect("import tar");
        assert_eq!(
            peer_store
                .read_file("/etc/os-release", None)
                .expect("peer etc")
                .data,
            b"NAME=MaboxUpdated\n"
        );
        assert!(
            !peer_store
                .stat("/workspace/README.md")
                .expect("peer whiteout")
                .exists
        );
        assert_eq!(
            peer_store
                .read_file("/workspace/agent.py", None)
                .expect("peer agent")
                .data,
            b"print('zero-vm')\n"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dormant_dir_backing_flushes_upper_opaque_dirs_and_whiteouts_into_target_rootfs() {
        let root = temp_dir("mabox-dormant-dir");
        let lower_dir = root.join("rootfs");
        fs::create_dir_all(lower_dir.join("app/old")).expect("mkdir");
        fs::write(lower_dir.join("app/keep.txt"), b"keep").expect("write");
        fs::write(lower_dir.join("app/old/stale.txt"), b"stale").expect("write");

        let store = DormantRootfsStore::open(
            DormantRootfsBacking::Directory(lower_dir.clone()),
            root.join("upper"),
        )
        .expect("open dir store");

        // Delete /app/old recursively then recreate /app/old with fresh file (opaque dir!).
        assert!(store.remove("/app/old", true).expect("rm -rf"));
        store.mkdir("/app/old", false).expect("mkdir recreated");
        store
            .write_file("/app/old/fresh.txt", b"fresh", Some(0o644), false)
            .expect("write fresh");

        let listed: Vec<String> = store
            .list_dir("/app/old")
            .expect("list")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(listed, vec!["fresh.txt"]);

        // Flush upper into target rootfs directory (simulating container/gVisor wake).
        let stats = store.apply_upper_to_dir(&lower_dir).expect("apply upper");
        assert!(stats.files_written >= 1);
        assert!(stats.entries_deleted >= 1);
        assert!(!store.has_pending_upper_changes().expect("empty upper"));
        assert!(!lower_dir.join("app/old/stale.txt").exists());
        assert_eq!(
            fs::read(lower_dir.join("app/old/fresh.txt")).expect("read flushed"),
            b"fresh"
        );
        assert_eq!(
            fs::read(lower_dir.join("app/keep.txt")).expect("keep untouched"),
            b"keep"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_file_rejects_lower_dir_and_upper_file_masks_lower_descendants() {
        let root = temp_dir("mabox-dormant-dir-mask");
        let lower_dir = root.join("rootfs");
        fs::create_dir_all(lower_dir.join("app/sub")).expect("mkdir");
        fs::write(lower_dir.join("app/sub/secret.txt"), b"lower-secret").expect("write");

        let store = DormantRootfsStore::open(
            DormantRootfsBacking::Directory(lower_dir),
            root.join("upper"),
        )
        .expect("open dir store");

        // Writing a regular file directly over an existing lower directory must fail.
        let err = store
            .write_file("/app/sub", b"overwrite-dir", Some(0o644), false)
            .expect_err("cannot overwrite lower directory with file");
        assert!(matches!(err, DormantFsError::IsADirectory(_)));

        // After explicitly removing the directory, replacing it with a regular file
        // must hide all lower descendants under `/app/sub/*`.
        assert!(store.remove("/app/sub", true).expect("rm -rf"));
        store
            .write_file("/app/sub", b"now-a-file", Some(0o644), false)
            .expect("write replacement file");
        assert!(store.stat("/app/sub").expect("stat file").is_file);
        assert!(
            !store
                .stat("/app/sub/secret.txt")
                .expect("stat shadowed child")
                .exists
        );
        assert!(matches!(
            store.read_file("/app/sub/secret.txt", None),
            Err(DormantFsError::NotFound(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn apply_upper_to_dir_replaces_symlinks_without_following_outside_rootfs() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("mabox-dormant-symlink");
        let outside = root.join("outside");
        let clean_lower = root.join("clean_lower");
        let target_rootfs = root.join("rootfs");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::create_dir_all(&clean_lower).expect("mkdir clean_lower");
        fs::create_dir_all(target_rootfs.join("etc")).expect("mkdir etc");

        let outside_file = outside.join("victim.txt");
        fs::write(&outside_file, b"untouched").expect("write victim");
        let outside_dir = outside.join("victim_dir");
        fs::create_dir_all(&outside_dir).expect("mkdir victim_dir");

        // Plant both a file symlink and a directory symlink inside target_rootfs.
        symlink(&outside_file, target_rootfs.join("etc/target.txt")).expect("symlink file");
        symlink(&outside_dir, target_rootfs.join("linked_dir")).expect("symlink dir");

        let store = DormantRootfsStore::open(
            DormantRootfsBacking::Directory(clean_lower),
            root.join("upper"),
        )
        .expect("open store");
        store
            .write_file("/etc/target.txt", b"replaced", Some(0o644), true)
            .expect("write upper file");
        store
            .write_file("/linked_dir/inside.txt", b"contained", Some(0o644), true)
            .expect("write upper nested file");

        store
            .apply_upper_to_dir(&target_rootfs)
            .expect("apply upper safely");

        assert_eq!(
            fs::read(&outside_file).expect("read victim"),
            b"untouched",
            "apply_upper_to_dir must never follow a symlink to overwrite host files"
        );
        assert!(
            !outside_dir.join("inside.txt").exists(),
            "apply_upper_to_dir must never follow a directory symlink outside rootfs"
        );
        assert!(
            !fs::symlink_metadata(target_rootfs.join("etc/target.txt"))
                .expect("meta file")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read(target_rootfs.join("etc/target.txt")).expect("read replaced"),
            b"replaced"
        );
        assert!(
            fs::symlink_metadata(target_rootfs.join("linked_dir"))
                .expect("meta dir")
                .file_type()
                .is_dir()
        );
        assert_eq!(
            fs::read(target_rootfs.join("linked_dir/inside.txt")).expect("read contained"),
            b"contained"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn import_upper_tar_and_apply_upper_block_whiteout_parent_traversal() {
        let root =
            std::env::temp_dir().join(format!("mabox-dormant-wh-traversal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        let target_rootfs = bundle.join("rootfs");
        let sibling_host_file = bundle.join("sibling_host_secret.txt");
        let clean_lower = root.join("lower");
        fs::create_dir_all(&target_rootfs).unwrap();
        fs::create_dir_all(&clean_lower).unwrap();
        fs::write(&sibling_host_file, b"DO-NOT-DELETE").unwrap();
        fs::write(target_rootfs.join("keep.txt"), b"keep").unwrap();

        // Build a tar containing `.wh...` (strip_prefix(".wh.") == "..")!
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(0);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, ".wh...", io::empty()).unwrap();
            b.finish().unwrap();
        }

        let store = DormantRootfsStore::open(
            DormantRootfsBacking::Directory(clean_lower),
            root.join("upper"),
        )
        .unwrap();
        let import_res = store.import_upper_tar(&tar_bytes);
        if import_res.is_ok() {
            let _ = store.apply_upper_to_dir(&target_rootfs);
        }
        assert!(
            matches!(import_res, Err(DormantFsError::ArchiveEscape(_))),
            "Bug #13: import_upper_tar must reject `.wh...` traversal whiteout, got {import_res:?}"
        );
        assert!(
            sibling_host_file.exists(),
            "CRITICAL BUG #13: apply_upper_to_dir wiped parent bundle directory outside target_rootfs!"
        );
        assert!(
            target_rootfs.join("keep.txt").exists(),
            "target_rootfs contents must not be wiped by malformed whiteout!"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn range_read_cas_write_walk_glob_grep_and_cow_fork_isolation() {
        let root = temp_dir("mabox-dormant-stage-c");
        let lower = root.join("lower");
        fs::create_dir_all(lower.join("workspace/src/nested")).expect("mkdir lower");
        fs::write(
            lower.join("workspace/src/lib.rs"),
            b"pub fn alpha() {}\npub fn beta() {}\npub fn gamma() {}\n",
        )
        .expect("write lib.rs");
        fs::write(
            lower.join("workspace/src/nested/helper.rs"),
            b"// helper ALPHA\nfn assist() {}\n",
        )
        .expect("write helper.rs");
        fs::write(lower.join("workspace/obsolete.rs"), b"fn alpha_old() {}\n")
            .expect("write obsolete.rs");
        fs::write(lower.join("workspace/binary.dat"), b"alpha\0binary\0data")
            .expect("write binary.dat");

        let store = DormantOverlayFs::open(
            DormantRootfsBacking::Directory(lower.clone()),
            root.join("upper-parent"),
        )
        .expect("open parent store");

        // 1) Range ReadFile on lower without reading full file.
        let r1 = store
            .read_file_range("/workspace/src/lib.rs", 18, Some(17))
            .expect("range read");
        assert_eq!(r1.data, b"pub fn beta() {}\n");
        assert!(r1.truncated);
        assert_eq!(r1.offset, 18);
        assert_eq!(r1.total_size_bytes, 53);

        let r_eof = store
            .read_file_range("/workspace/src/lib.rs", 1000, Some(10))
            .expect("past eof range");
        assert_eq!(r_eof.data, [] as [u8; 0]);
        assert!(!r_eof.truncated);
        assert_eq!(r_eof.total_size_bytes, 53);

        // 2) Optimistic CAS WriteFile(expected_sha256).
        let digest = store
            .file_sha256("/workspace/src/lib.rs")
            .expect("sha256")
            .expect("present");
        let wrong_digest = "0".repeat(64);
        assert!(matches!(
            store.write_file_cas(
                "/workspace/src/lib.rs",
                b"corrupted",
                None,
                false,
                Some(&wrong_digest),
            ),
            Err(DormantFsError::CasMismatch { .. })
        ));
        // File must remain untouched after failed CAS.
        assert_eq!(
            store
                .read_file("/workspace/src/lib.rs", None)
                .expect("still original")
                .data
                .len(),
            53
        );
        // Matching CAS (with sha256: prefix) succeeds.
        store
            .write_file_cas(
                "/workspace/src/lib.rs",
                b"pub fn alpha_v2() {}\npub fn beta() {}\n",
                Some(0o644),
                false,
                Some(&format!("sha256:{digest}")),
            )
            .expect("cas write succeeds");
        // Missing file fails CAS when digest is expected.
        assert!(matches!(
            store.write_file_cas(
                "/workspace/nonexistent.txt",
                b"x",
                None,
                false,
                Some(&digest),
            ),
            Err(DormantFsError::CasMismatch {
                actual_sha256: None,
                ..
            })
        ));

        // 3) Delete lower file and add upper file, then verify walk_glob honors merged view + whiteouts.
        assert!(store.remove("/workspace/obsolete.rs", false).expect("rm"));
        store
            .write_file("/workspace/new_mod.rs", b"fn alpha_new() {}\n", None, false)
            .expect("write upper");

        let walked = store
            .walk_glob(
                "/workspace",
                &DormantWalkOptions {
                    glob: Some("**/*.rs".to_owned()),
                    ..DormantWalkOptions::default()
                },
            )
            .expect("walk_glob");
        let walk_paths: Vec<&str> = walked.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            walk_paths,
            vec![
                "/workspace/new_mod.rs",
                "/workspace/src/lib.rs",
                "/workspace/src/nested/helper.rs",
            ]
        );
        assert!(!walked.truncated);

        // Entry cap and depth cap set truncated = true deterministically.
        let capped = store
            .walk_glob(
                "/workspace",
                &DormantWalkOptions {
                    glob: Some("*.rs".to_owned()),
                    max_entries: 1,
                    ..DormantWalkOptions::default()
                },
            )
            .expect("capped walk");
        assert_eq!(capped.entries.len(), 1);
        assert!(capped.truncated);

        // 4) Bounded Grep over merged lower+upper view (skips binary & whiteout files).
        let grep_res = store
            .grep(
                "/workspace",
                &DormantGrepOptions {
                    case_insensitive: true,
                    glob: Some("*.rs".to_owned()),
                    ..DormantGrepOptions::new("alpha")
                },
            )
            .expect("grep");
        assert_eq!(grep_res.files_searched, 3);
        assert!(!grep_res.truncated);
        let matched_paths: Vec<(&str, u64)> = grep_res
            .matches
            .iter()
            .map(|m| (m.path.as_str(), m.line_number))
            .collect();
        assert_eq!(
            matched_paths,
            vec![
                ("/workspace/new_mod.rs", 1),
                ("/workspace/src/lib.rs", 1),
                ("/workspace/src/nested/helper.rs", 1),
            ]
        );

        // Match count cap stops deterministically.
        let grep_capped = store
            .grep(
                "/workspace",
                &DormantGrepOptions {
                    case_insensitive: true,
                    max_matches: 1,
                    ..DormantGrepOptions::new("alpha")
                },
            )
            .expect("grep capped");
        assert_eq!(grep_capped.matches.len(), 1);
        assert!(grep_capped.truncated);

        // 5) O(1) CoW Fork (`open_cloned`) preserves upper edits & whiteouts with strict isolation!
        let child = store
            .open_cloned(root.join("upper-child"))
            .expect("cow clone");
        assert!(
            !child
                .stat("/workspace/obsolete.rs")
                .expect("child wh")
                .exists
        );
        assert_eq!(
            child
                .read_file("/workspace/new_mod.rs", None)
                .expect("child reads parent upper")
                .data,
            b"fn alpha_new() {}\n"
        );
        // Mutating child NEVER mutates parent; mutating parent NEVER mutates child.
        child
            .write_file("/workspace/new_mod.rs", b"child-edit\n", None, false)
            .expect("child edit");
        child
            .write_file("/workspace/child_only.txt", b"isolated", None, false)
            .expect("child only");
        assert_eq!(
            store
                .read_file("/workspace/new_mod.rs", None)
                .expect("parent intact")
                .data,
            b"fn alpha_new() {}\n"
        );
        assert!(
            !store
                .stat("/workspace/child_only.txt")
                .expect("parent no child file")
                .exists
        );

        store
            .write_file("/workspace/parent_only.txt", b"parent", None, false)
            .expect("parent only");
        assert!(
            !child
                .stat("/workspace/parent_only.txt")
                .expect("child no parent file")
                .exists
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ext4_range_read_and_cas_write_never_mutate_image() {
        let root = temp_dir("mabox-dormant-ext4-range");
        let img = root.join("rootfs.ext4");
        write_sample_ext4_image(&img);
        let store =
            DormantRootfsStore::open(DormantRootfsBacking::Ext4Image(img), root.join("upper"))
                .expect("open ext4 store");

        // `/etc/os-release` in sample image is `NAME=MaboxExt4\n` (15 bytes).
        let mid = store
            .read_file_range("/etc/os-release", 5, Some(5))
            .expect("ext4 range");
        assert_eq!(mid.data, b"Mabox");
        assert!(mid.truncated);
        assert_eq!(mid.total_size_bytes, 15);

        let digest = store
            .file_sha256("/etc/os-release")
            .expect("ext4 sha256")
            .expect("present");
        store
            .write_file_cas(
                "/etc/os-release",
                b"NAME=MaboxV2\n",
                None,
                false,
                Some(&digest),
            )
            .expect("cas write over ext4");
        assert_eq!(
            store.read_file("/etc/os-release", None).expect("read").data,
            b"NAME=MaboxV2\n"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
