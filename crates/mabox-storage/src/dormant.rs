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
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ext4_reader::{Ext4Error, Ext4Reader};

/// Default byte quota for `dormant_upper/` before auto-wake flush (64 MiB).
pub const DEFAULT_DORMANT_UPPER_QUOTA_BYTES: u64 = 64 * 1024 * 1024;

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
            return read_host_file_bounded(&upper_path, max_bytes);
        }
        if self.is_masked_from_lower(&segs) {
            return Err(DormantFsError::NotFound(format_segments(&segs)));
        }
        self.lower_read_file(&segs, max_bytes)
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
        let segs = normalize_dormant_segments(path)?;
        if segs.is_empty() {
            return Err(DormantFsError::IsADirectory("/".to_owned()));
        }
        let parent_segs = &segs[..segs.len() - 1];
        self.ensure_parent_dir_exists(parent_segs, create_parents)?;

        let upper_path = self.upper_path_for(&segs);
        let upper_meta = fs::symlink_metadata(&upper_path).ok();
        if upper_meta
            .as_ref()
            .is_some_and(|meta| meta.file_type().is_dir())
        {
            return Err(DormantFsError::IsADirectory(format_segments(&segs)));
        }
        if upper_meta.is_none()
            && !self.is_hidden_by_upper_whiteout(&segs)
            && !self.is_masked_from_lower(&segs)
            && self.lower_stat(&segs)?.is_dir
        {
            return Err(DormantFsError::IsADirectory(format_segments(&segs)));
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

    fn lower_read_file(
        &self,
        segs: &[String],
        max_bytes: Option<u64>,
    ) -> Result<DormantFileData, DormantFsError> {
        match &self.backing {
            DormantRootfsBacking::Directory(root) => {
                let Some(target) = resolve_confined_dir_path(root, segs)? else {
                    return Err(DormantFsError::NotFound(format_segments(segs)));
                };
                if target.is_dir() {
                    return Err(DormantFsError::IsADirectory(format_segments(segs)));
                }
                read_host_file_bounded(&target, max_bytes)
            }
            DormantRootfsBacking::Ext4Image(img) => {
                let mut reader = Ext4Reader::open(img)?;
                let path = format_segments(segs);
                let data = reader.read_file(&path, max_bytes)?;
                Ok(DormantFileData {
                    data: data.data,
                    truncated: data.truncated,
                })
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

fn read_host_file_bounded(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<DormantFileData, DormantFsError> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let limit = max_bytes.unwrap_or(u64::MAX);
    let truncated = len > limit;
    let mut data = Vec::with_capacity(
        usize::try_from(len.min(limit))
            .unwrap_or(0)
            .min(1024 * 1024),
    );
    file.by_ref().take(limit).read_to_end(&mut data)?;
    Ok(DormantFileData { data, truncated })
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
}
