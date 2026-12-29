//! Coherent multi-writer host-directory POSIX backend (`LocalPosixBackend`)
//! and zero-cache FUSE ABI 7.38+ session (`LocalPosixFuseSession`) for
//! single-host co-located `SharedPosix` workspaces (Issue #144, `INV-S45`,
//! `INV-SEC11`).
//!
//! Security & coherency guarantees:
//! - Every path resolution enforces strict workspace root containment:
//!   - Pure lexical validation rejects leading `/`, `..`, NUL, and `\`.
//!   - On Linux, opens traverse the workspace root fd via `openat2(RESOLVE_BENEATH)`
//!     so symlinks or path races can NEVER escape outside `root_dir` (`INV-SEC11`).
//!   - On non-Linux hosts (and as defense in depth), canonical ancestor checks
//!     reject any symlink escaping `canonical_root`.
//! - Coherent multi-writer FUSE flags (`entry_valid = 0`, `attr_valid = 0`,
//!   `FOPEN_DIRECT_IO` when permitted, `FUSE_POSIX_LOCKS | FUSE_FLOCK_LOCKS`)
//!   ensure sibling Firecracker microVMs never observe stale dentry, attribute,
//!   or page-cache state and coordinate locks via host Linux OFD (`F_OFD_SETLK`)
//!   and `flock` directly on the single host-mounted `mabox-ublk` `ext4` volume.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::VfsError;
use crate::engine::{ROOT_INO, VfsAttr, VfsDirEntry, VfsStatFs};
use crate::error::posix_errno;
use crate::fuse_abi::{
    FUSE_IN_HEADER_LEN, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_MAX_READAHEAD_BYTES,
    FUSE_MAX_WRITE_BYTES, FUSE_MIN_MINOR_VERSION, FuseInHeader, encode_error_reply,
    encode_ok_reply, init_flags, opcode, open_flags,
};

#[cfg(target_os = "linux")]
const FUSE_LK_FLOCK: u32 = 1 << 0;
const FUSE_SETATTR_MODE: u32 = 1 << 0;
const FUSE_SETATTR_SIZE: u32 = 1 << 3;
const FUSE_SETATTR_ATIME: u32 = 1 << 4;
const FUSE_SETATTR_MTIME: u32 = 1 << 5;
const FUSE_RENAME_NOREPLACE: u32 = 1 << 0;
const FUSE_RENAME_EXCHANGE: u32 = 1 << 1;

#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;
#[cfg(target_os = "linux")]
const LINUX_F_OFD_GETLK: libc::c_int = 36;
#[cfg(target_os = "linux")]
const LINUX_F_OFD_SETLK: libc::c_int = 37;
#[cfg(target_os = "linux")]
const LINUX_F_OFD_SETLKW: libc::c_int = 38;

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
fn openat2_beneath(
    root_fd: std::os::fd::RawFd,
    rel_path: &str,
    flags: i32,
    mode: u32,
) -> Result<File, VfsError> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;

    let rel_c = if rel_path.is_empty() { "." } else { rel_path };
    let cstr = CString::new(rel_c)
        .map_err(|_| VfsError::InvalidInput("NUL byte in relative path".to_owned()))?;
    let how = LinuxOpenHow {
        flags: u64::try_from(flags).unwrap_or(0),
        mode: u64::from(mode),
        resolve: RESOLVE_BENEATH,
    };
    #[allow(unsafe_code)]
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            cstr.as_ptr(),
            &how as *const LinuxOpenHow,
            std::mem::size_of::<LinuxOpenHow>(),
        )
    };
    if fd >= 0 {
        #[allow(unsafe_code)]
        let file = unsafe { File::from_raw_fd(fd as std::os::fd::RawFd) };
        return Ok(file);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EXDEV | libc::ELOOP) => Err(VfsError::PermissionDenied(format!(
            "path {rel_path:?} escapes shared POSIX workspace root (RESOLVE_BENEATH)"
        ))),
        Some(libc::ENOENT) => Err(VfsError::NotFound(rel_path.to_owned())),
        Some(libc::EEXIST) => Err(VfsError::AlreadyExists(rel_path.to_owned())),
        Some(libc::EACCES | libc::EPERM) => Err(VfsError::PermissionDenied(err.to_string())),
        Some(libc::ENOTDIR) => Err(VfsError::NotADirectory(rel_path.to_owned())),
        Some(libc::EISDIR) => Err(VfsError::IsADirectory(rel_path.to_owned())),
        _ => Err(VfsError::Io(err)),
    }
}

/// Validates and normalizes a single child filename (no `/`, no `..`, no NUL).
///
/// # Errors
///
/// Returns [`VfsError::InvalidInput`] or [`VfsError::PermissionDenied`] on unsafe names.
pub fn validate_posix_child_name(name: &str) -> Result<&str, VfsError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(VfsError::PermissionDenied(format!(
            "invalid POSIX child name {name:?}"
        )));
    }
    Ok(name)
}

/// Validates and normalizes a relative path inside the workspace root,
/// rejecting absolute paths, `..` traversal, NUL bytes, and backslashes.
///
/// # Errors
///
/// Returns [`VfsError::PermissionDenied`] on any escape attempt (`INV-SEC11`).
pub fn sanitize_workspace_rel_path(raw: &str) -> Result<PathBuf, VfsError> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(VfsError::PermissionDenied(format!(
            "path {raw:?} contains forbidden NUL or backslash"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => clean.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VfsError::PermissionDenied(format!(
                    "path {raw:?} escapes shared POSIX workspace root"
                )));
            }
        }
    }
    Ok(clean)
}

fn verify_contained_in_root(canonical_root: &Path, candidate: &Path) -> Result<(), VfsError> {
    // Walk existing ancestors from deepest upward to verify no symlink escapes canonical_root.
    let mut probe = candidate.to_path_buf();
    loop {
        if probe == canonical_root {
            return Ok(());
        }
        if let Ok(resolved) = fs::canonicalize(&probe) {
            if !resolved.starts_with(canonical_root) {
                return Err(VfsError::PermissionDenied(format!(
                    "resolved path {} escapes workspace root {}",
                    resolved.display(),
                    canonical_root.display()
                )));
            }
            return Ok(());
        }
        let Some(parent) = probe.parent() else {
            return Err(VfsError::PermissionDenied(format!(
                "path {} escapes workspace root {}",
                candidate.display(),
                canonical_root.display()
            )));
        };
        probe = parent.to_path_buf();
    }
}

fn system_time_to_secs(time: io::Result<SystemTime>) -> u64 {
    time.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn metadata_to_vfs_attr(ino: u64, meta: &fs::Metadata) -> VfsAttr {
    let ft = meta.file_type();
    let is_dir = ft.is_dir();
    #[cfg(unix)]
    let (mode, nlink) = {
        use std::os::unix::fs::MetadataExt;
        (meta.mode(), u32::try_from(meta.nlink()).unwrap_or(1))
    };
    #[cfg(not(unix))]
    let (mode, nlink) = {
        let m = if is_dir {
            0o040_755
        } else if ft.is_symlink() {
            0o120_777
        } else {
            0o100_644
        };
        (m, if is_dir { 2 } else { 1 })
    };
    VfsAttr {
        ino,
        size: meta.len(),
        is_dir,
        mode,
        nlink,
        mtime_secs: system_time_to_secs(meta.modified()),
        etag: None,
    }
}

fn map_io_err(err: io::Error, path_hint: &str) -> VfsError {
    match err.kind() {
        io::ErrorKind::NotFound => VfsError::NotFound(path_hint.to_owned()),
        io::ErrorKind::AlreadyExists => VfsError::AlreadyExists(path_hint.to_owned()),
        io::ErrorKind::PermissionDenied => VfsError::PermissionDenied(err.to_string()),
        io::ErrorKind::DirectoryNotEmpty => VfsError::DirectoryNotEmpty(path_hint.to_owned()),
        io::ErrorKind::IsADirectory => VfsError::IsADirectory(path_hint.to_owned()),
        io::ErrorKind::NotADirectory => VfsError::NotADirectory(path_hint.to_owned()),
        _ => VfsError::Io(err),
    }
}

#[derive(Debug, Default)]
struct LocalInodeMap {
    next_ino: u64,
    ino_to_rel: HashMap<u64, PathBuf>,
    rel_to_ino: HashMap<PathBuf, u64>,
}

impl LocalInodeMap {
    fn new() -> Self {
        let mut ino_to_rel = HashMap::new();
        let mut rel_to_ino = HashMap::new();
        ino_to_rel.insert(ROOT_INO, PathBuf::new());
        rel_to_ino.insert(PathBuf::new(), ROOT_INO);
        Self {
            next_ino: ROOT_INO + 1,
            ino_to_rel,
            rel_to_ino,
        }
    }

    fn get_or_insert(&mut self, rel: PathBuf) -> u64 {
        if let Some(&ino) = self.rel_to_ino.get(&rel) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.rel_to_ino.insert(rel.clone(), ino);
        self.ino_to_rel.insert(ino, rel);
        ino
    }

    fn get_rel(&self, ino: u64) -> Option<PathBuf> {
        self.ino_to_rel.get(&ino).cloned()
    }

    fn rename_prefix(&mut self, old_rel: &Path, new_rel: &Path) {
        if let Some(ino) = self.rel_to_ino.remove(old_rel) {
            self.rel_to_ino.insert(new_rel.to_path_buf(), ino);
            self.ino_to_rel.insert(ino, new_rel.to_path_buf());
        }
        let updates: Vec<(PathBuf, PathBuf, u64)> = self
            .rel_to_ino
            .iter()
            .filter_map(|(k, &ino)| {
                let suffix = k.strip_prefix(old_rel).ok()?;
                if suffix.as_os_str().is_empty() {
                    return None;
                }
                Some((k.clone(), new_rel.join(suffix), ino))
            })
            .collect();
        for (old_k, new_k, ino) in updates {
            self.rel_to_ino.remove(&old_k);
            self.rel_to_ino.insert(new_k.clone(), ino);
            self.ino_to_rel.insert(ino, new_k);
        }
    }

    fn remove_rel(&mut self, rel: &Path) {
        if let Some(ino) = self.rel_to_ino.remove(rel)
            && ino != ROOT_INO
        {
            self.ino_to_rel.remove(&ino);
        }
    }
}

/// Host-side zero-escape POSIX directory backend shared concurrently across
/// Firecracker (`FUSE-over-vsock`), `gVisor`, `crun`, and `Dormant` sandboxes
/// (`INV-S45`, `INV-SEC11`).
#[derive(Debug)]
pub struct LocalPosixBackend {
    canonical_root: PathBuf,
    #[cfg(target_os = "linux")]
    root_dir_file: File,
    inodes: Mutex<LocalInodeMap>,
}

impl LocalPosixBackend {
    /// Opens a host directory as a strictly contained shared POSIX workspace.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] or [`VfsError::NotADirectory`] if `root_dir` cannot be opened.
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, VfsError> {
        let root_ref = root_dir.as_ref();
        if !root_ref.is_dir() {
            return Err(VfsError::NotADirectory(root_ref.display().to_string()));
        }
        let canonical_root = fs::canonicalize(root_ref)?;
        #[cfg(target_os = "linux")]
        let root_dir_file = OpenOptions::new().read(true).open(&canonical_root)?;
        Ok(Self {
            canonical_root,
            #[cfg(target_os = "linux")]
            root_dir_file,
            inodes: Mutex::new(LocalInodeMap::new()),
        })
    }

    /// Returns the canonical host mountpoint backing this workspace.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.canonical_root
    }

    fn resolve_contained_path(&self, rel: &Path) -> Result<PathBuf, VfsError> {
        let full = if rel.as_os_str().is_empty() {
            self.canonical_root.clone()
        } else {
            self.canonical_root.join(rel)
        };
        verify_contained_in_root(&self.canonical_root, &full)?;
        Ok(full)
    }

    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    fn open_contained_file(
        &self,
        rel: &Path,
        read: bool,
        write: bool,
        create: bool,
        truncate: bool,
        exclusive: bool,
        mode: u32,
    ) -> Result<File, VfsError> {
        let full = self.resolve_contained_path(rel)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let rel_str = rel.to_string_lossy();
            let mut flags = if read && write {
                libc::O_RDWR
            } else if write {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            };
            flags |= libc::O_CLOEXEC;
            if create {
                flags |= libc::O_CREAT;
            }
            if truncate {
                flags |= libc::O_TRUNC;
            }
            if exclusive {
                flags |= libc::O_EXCL;
            }
            match openat2_beneath(
                self.root_dir_file.as_raw_fd(),
                &rel_str,
                flags,
                mode & 0o777,
            ) {
                Ok(file) => return Ok(file),
                Err(VfsError::Io(ref err)) if err.raw_os_error() == Some(libc::ENOSYS) => {
                    // Older Linux kernel without SYS_openat2: fall back to verified path open.
                }
                Err(err) => return Err(err),
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(read)
            .write(write)
            .create(create)
            .truncate(truncate);
        if exclusive {
            opts.create_new(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if create {
                opts.mode(mode & 0o777);
            }
        }
        #[cfg(not(unix))]
        let _ = mode;
        opts.open(&full)
            .map_err(|err| map_io_err(err, &rel.display().to_string()))
    }

    /// Reads the entire contents of relative file `rel_path` strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or I/O errors.
    pub fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, VfsError> {
        let rel = sanitize_workspace_rel_path(rel_path)?;
        let mut file = self.open_contained_file(&rel, true, false, false, false, false, 0)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Writes `data` to relative file `rel_path` (creating/truncating) strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or I/O errors.
    pub fn write_file(&self, rel_path: &str, data: &[u8]) -> Result<(), VfsError> {
        let rel = sanitize_workspace_rel_path(rel_path)?;
        let mut file = self.open_contained_file(&rel, false, true, true, true, false, 0o644)?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    }

    /// Returns POSIX metadata for `rel_path` strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or missing entry.
    pub fn stat_path(&self, rel_path: &str) -> Result<VfsAttr, VfsError> {
        let rel = sanitize_workspace_rel_path(rel_path)?;
        let full = self.resolve_contained_path(&rel)?;
        let meta = fs::symlink_metadata(&full)
            .map_err(|err| map_io_err(err, &rel.display().to_string()))?;
        let ino = self
            .inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(rel);
        Ok(metadata_to_vfs_attr(ino, &meta))
    }

    /// Lists directory entries directly under `rel_path` strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or non-directory.
    pub fn list_dir(&self, rel_path: &str) -> Result<Vec<VfsDirEntry>, VfsError> {
        let rel = sanitize_workspace_rel_path(rel_path)?;
        let full = self.resolve_contained_path(&rel)?;
        let rd = fs::read_dir(&full).map_err(|err| map_io_err(err, &rel.display().to_string()))?;
        let mut out = Vec::new();
        let mut guard = self.inodes.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in rd {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel.join(&name)
            };
            let meta = entry.metadata()?;
            let ino = guard.get_or_insert(child_rel);
            let attr = metadata_to_vfs_attr(ino, &meta);
            out.push(VfsDirEntry {
                ino,
                name,
                is_dir: attr.is_dir,
                size_bytes: attr.size,
                mode: attr.mode,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Creates a directory at `rel_path` strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or I/O errors.
    pub fn mkdir(&self, rel_path: &str) -> Result<VfsAttr, VfsError> {
        let rel = sanitize_workspace_rel_path(rel_path)?;
        if rel.as_os_str().is_empty() {
            return Err(VfsError::AlreadyExists("/".to_owned()));
        }
        let full = self.resolve_contained_path(&rel)?;
        fs::create_dir(&full).map_err(|err| map_io_err(err, &rel.display().to_string()))?;
        self.stat_path(rel_path)
    }

    /// Removes a file at `rel_path` strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or I/O errors.
    pub fn remove_file(&self, rel_path: &str) -> Result<(), VfsError> {
        let rel = sanitize_workspace_rel_path(rel_path)?;
        let full = self.resolve_contained_path(&rel)?;
        fs::remove_file(&full).map_err(|err| map_io_err(err, &rel.display().to_string()))?;
        self.inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_rel(&rel);
        Ok(())
    }

    /// Atomically renames `from_rel` to `to_rel` strictly within `root_dir`.
    ///
    /// # Errors
    ///
    /// Fails closed on path/symlink escape (`INV-SEC11`) or I/O errors.
    pub fn rename(&self, from_rel: &str, to_rel: &str) -> Result<(), VfsError> {
        let from = sanitize_workspace_rel_path(from_rel)?;
        let to = sanitize_workspace_rel_path(to_rel)?;
        let full_from = self.resolve_contained_path(&from)?;
        let full_to = self.resolve_contained_path(&to)?;
        fs::rename(&full_from, &full_to)
            .map_err(|err| map_io_err(err, &from.display().to_string()))?;
        self.inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .rename_prefix(&from, &to);
        Ok(())
    }

    fn resolve_ino_rel(&self, ino: u64) -> Result<PathBuf, VfsError> {
        self.inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_rel(ino)
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))
    }

    fn child_rel(&self, parent_ino: u64, name: &str) -> Result<PathBuf, VfsError> {
        let valid = validate_posix_child_name(name)?;
        let parent_rel = self.resolve_ino_rel(parent_ino)?;
        Ok(if parent_rel.as_os_str().is_empty() {
            PathBuf::from(valid)
        } else {
            parent_rel.join(valid)
        })
    }

    fn lookup_child(&self, parent_ino: u64, name: &str) -> Result<VfsAttr, VfsError> {
        let rel = self.child_rel(parent_ino, name)?;
        let full = self.resolve_contained_path(&rel)?;
        let meta = fs::symlink_metadata(&full)
            .map_err(|err| map_io_err(err, &rel.display().to_string()))?;
        let ino = self
            .inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(rel);
        Ok(metadata_to_vfs_attr(ino, &meta))
    }

    fn getattr_ino(&self, ino: u64) -> Result<VfsAttr, VfsError> {
        let rel = self.resolve_ino_rel(ino)?;
        let full = self.resolve_contained_path(&rel)?;
        let meta = fs::symlink_metadata(&full)
            .map_err(|err| map_io_err(err, &rel.display().to_string()))?;
        Ok(metadata_to_vfs_attr(ino, &meta))
    }
}

struct OpenPosixFile {
    ino: u64,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
}

impl OpenPosixFile {
    fn new(ino: u64, file: File) -> Self {
        Self {
            ino,
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
        }
    }
}

/// Pure-Rust coherent multi-writer FUSE ABI 7.38+ request dispatcher backed by
/// [`LocalPosixBackend`] (`entry_valid = 0`, `attr_valid = 0`, `FOPEN_DIRECT_IO`,
/// and Linux host OFD/flock locking).
pub struct LocalPosixFuseSession {
    backend: Arc<LocalPosixBackend>,
    read_only: bool,
    direct_io_allow_mmap: AtomicBool,
    next_fh: AtomicU64,
    open_files: Mutex<HashMap<u64, Arc<OpenPosixFile>>>,
    open_dirs: Mutex<HashMap<u64, Vec<VfsDirEntry>>>,
}

impl std::fmt::Debug for LocalPosixFuseSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPosixFuseSession")
            .field("root_dir", &self.backend.root_dir())
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl LocalPosixFuseSession {
    /// Creates a new coherent multi-writer FUSE session backed by `backend`.
    #[must_use]
    pub fn new(backend: Arc<LocalPosixBackend>, read_only: bool) -> Self {
        Self {
            backend,
            read_only,
            direct_io_allow_mmap: AtomicBool::new(false),
            next_fh: AtomicU64::new(1),
            open_files: Mutex::new(HashMap::new()),
            open_dirs: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the underlying [`LocalPosixBackend`].
    #[must_use]
    pub fn backend(&self) -> &Arc<LocalPosixBackend> {
        &self.backend
    }

    /// Dispatches one raw FUSE request frame (`fuse_in_header` + body).
    /// Returns `None` for fire-and-forget opcodes (`FUSE_FORGET` / `FUSE_BATCH_FORGET`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn handle_request(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let Some(hdr) = FuseInHeader::decode(raw) else {
            return Some(encode_error_reply(0, posix_errno::EINVAL));
        };
        let body = raw.get(FUSE_IN_HEADER_LEN..).unwrap_or(&[]);

        match hdr.opcode {
            opcode::FUSE_INIT => Some(self.handle_init(hdr.unique, body)),
            opcode::FUSE_FORGET | opcode::FUSE_BATCH_FORGET => None,
            opcode::FUSE_DESTROY => {
                self.open_files
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear();
                self.open_dirs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear();
                Some(encode_ok_reply(hdr.unique, &[]))
            }
            opcode::FUSE_LOOKUP => {
                let Some(name) = parse_cstr(body) else {
                    return Some(encode_error_reply(hdr.unique, posix_errno::EINVAL));
                };
                Some(match self.backend.lookup_child(hdr.nodeid, name) {
                    Ok(attr) => encode_ok_reply(hdr.unique, &encode_zero_ttl_entry_out(&attr)),
                    Err(err) => encode_error_reply(hdr.unique, err.errno()),
                })
            }
            opcode::FUSE_GETATTR => Some(match self.backend.getattr_ino(hdr.nodeid) {
                Ok(attr) => encode_ok_reply(hdr.unique, &encode_zero_ttl_attr_out(&attr)),
                Err(err) => encode_error_reply(hdr.unique, err.errno()),
            }),
            opcode::FUSE_SETATTR => Some(self.handle_setattr(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_READLINK => Some(self.handle_readlink(hdr.unique, hdr.nodeid)),
            opcode::FUSE_SYMLINK => Some(self.handle_symlink(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_MKDIR => Some(self.handle_mkdir(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_UNLINK => Some(self.handle_unlink(hdr.unique, hdr.nodeid, body, false)),
            opcode::FUSE_RMDIR => Some(self.handle_unlink(hdr.unique, hdr.nodeid, body, true)),
            opcode::FUSE_RENAME => Some(self.handle_rename(hdr.unique, hdr.nodeid, body, false)),
            opcode::FUSE_RENAME2 => Some(self.handle_rename(hdr.unique, hdr.nodeid, body, true)),
            opcode::FUSE_LINK => Some(self.handle_link(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_OPEN => Some(self.handle_open(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_CREATE => Some(self.handle_create(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_READ => Some(self.handle_read(hdr.unique, body)),
            opcode::FUSE_WRITE => Some(self.handle_write(hdr.unique, body)),
            opcode::FUSE_FLUSH | opcode::FUSE_FSYNC => Some(self.handle_fsync(hdr.unique, body)),
            opcode::FUSE_RELEASE => {
                if let Some(fh) = read_u64(body, 0) {
                    self.open_files
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&fh);
                }
                Some(encode_ok_reply(hdr.unique, &[]))
            }
            opcode::FUSE_OPENDIR => Some(self.handle_opendir(hdr.unique, hdr.nodeid)),
            opcode::FUSE_READDIR => Some(self.handle_readdir(hdr.unique, body, false)),
            opcode::FUSE_READDIRPLUS => Some(self.handle_readdir(hdr.unique, body, true)),
            opcode::FUSE_RELEASEDIR => {
                if let Some(dh) = read_u64(body, 0) {
                    self.open_dirs
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&dh);
                }
                Some(encode_ok_reply(hdr.unique, &[]))
            }
            opcode::FUSE_STATFS => Some(Self::handle_statfs(hdr.unique)),
            opcode::FUSE_ACCESS => Some(encode_ok_reply(hdr.unique, &[])),
            opcode::FUSE_LSEEK => Some(self.handle_lseek(hdr.unique, body)),
            opcode::FUSE_GETLK => Some(self.handle_lock(hdr.unique, opcode::FUSE_GETLK, body)),
            opcode::FUSE_SETLK => Some(self.handle_lock(hdr.unique, opcode::FUSE_SETLK, body)),
            opcode::FUSE_SETLKW => Some(self.handle_lock(hdr.unique, opcode::FUSE_SETLKW, body)),
            _ => Some(encode_error_reply(hdr.unique, posix_errno::EOPNOTSUPP)),
        }
    }

    fn handle_init(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(major) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(minor) = read_u32(body, 4) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(max_readahead) = read_u32(body, 8) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(flags_lo) = read_u32(body, 12) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        if major != FUSE_KERNEL_VERSION || minor < FUSE_MIN_MINOR_VERSION {
            return encode_error_reply(unique, posix_errno::EPROTO);
        }
        let flags_hi = if u64::from(flags_lo) & init_flags::FUSE_INIT_EXT != 0 {
            read_u32(body, 16).unwrap_or(0)
        } else {
            0
        };
        let client_flags = u64::from(flags_lo) | (u64::from(flags_hi) << 32);

        let mut negotiated = client_flags
            & (init_flags::FUSE_ASYNC_READ
                | init_flags::FUSE_POSIX_LOCKS
                | init_flags::FUSE_BIG_WRITES
                | init_flags::FUSE_FLOCK_LOCKS
                | init_flags::FUSE_DO_READDIRPLUS
                | init_flags::FUSE_MAX_PAGES
                | init_flags::FUSE_INIT_EXT
                | init_flags::FUSE_DIRECT_IO_ALLOW_MMAP);
        if negotiated & init_flags::FUSE_DIRECT_IO_ALLOW_MMAP != 0 {
            self.direct_io_allow_mmap.store(true, Ordering::Relaxed);
            negotiated |= init_flags::FUSE_INIT_EXT;
        }
        let out_flags_lo = u32::try_from(negotiated & 0xFFFF_FFFF).unwrap_or(0);
        let out_flags_hi = u32::try_from(negotiated >> 32).unwrap_or(0);
        let max_ra = max_readahead.min(FUSE_MAX_READAHEAD_BYTES);
        let mut out = Vec::with_capacity(64);
        push_u32(&mut out, FUSE_KERNEL_VERSION);
        push_u32(&mut out, minor.min(FUSE_KERNEL_MINOR_VERSION));
        push_u32(&mut out, max_ra);
        push_u32(&mut out, out_flags_lo);
        push_u16(&mut out, 64); // max_background
        push_u16(&mut out, 48); // congestion_threshold
        push_u32(&mut out, FUSE_MAX_WRITE_BYTES);
        push_u32(&mut out, 1); // time_gran
        push_u16(&mut out, 256); // max_pages
        push_u16(&mut out, 0); // map_alignment
        push_u32(&mut out, out_flags_hi); // flags2
        push_u32(&mut out, 0); // max_stack_depth
        push_u16(&mut out, 0); // request_timeout
        push_u16(&mut out, 0); // unused
        for _ in 0..5 {
            push_u32(&mut out, 0); // unused[5] (64 bytes total for Linux FUSE ABI 7.36+)
        }
        encode_ok_reply(unique, &out)
    }

    fn open_flags_for_path(&self, rel: &Path) -> u32 {
        let is_sqlite_shm = rel
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("-shm"));
        if self.direct_io_allow_mmap.load(Ordering::Relaxed) || !is_sqlite_shm {
            open_flags::FOPEN_DIRECT_IO
        } else {
            // Pre-6.2 Linux kernels reject mmap(MAP_SHARED) on FOPEN_DIRECT_IO fds;
            // omitting FOPEN_KEEP_CACHE still invalidates guest page cache on every open.
            0
        }
    }

    fn handle_open(&self, unique: u64, ino: u64, body: &[u8]) -> Vec<u8> {
        let Some(flags) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let acc = flags & 0b11;
        let want_write = acc == 1 || acc == 2;
        if self.read_only && want_write {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let rel = match self.backend.resolve_ino_rel(ino) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let read = acc != 1;
        let truncate = (flags & 0o1000) != 0 && want_write;
        let file = match self
            .backend
            .open_contained_file(&rel, read, want_write, false, truncate, false, 0)
        {
            Ok(f) => f,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(fh, Arc::new(OpenPosixFile::new(ino, file)));
        let out_flags = self.open_flags_for_path(&rel);
        encode_ok_reply(unique, &encode_open_out(fh, out_flags))
    }

    fn handle_create(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(flags) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(mode) = read_u32(body, 4) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(name) = body.get(16..).and_then(parse_cstr) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let rel = match self.backend.child_rel(parent_ino, name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let excl = (flags & 0o200) != 0;
        let trunc = (flags & 0o1000) != 0;
        let file = match self.backend.open_contained_file(
            &rel,
            true,
            true,
            true,
            trunc,
            excl,
            mode & 0o777,
        ) {
            Ok(f) => f,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => return encode_error_reply(unique, VfsError::Io(err).errno()),
        };
        let ino = self
            .backend
            .inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(rel.clone());
        let attr = metadata_to_vfs_attr(ino, &meta);
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(fh, Arc::new(OpenPosixFile::new(ino, file)));
        let mut payload = encode_zero_ttl_entry_out(&attr);
        payload.extend_from_slice(&encode_open_out(fh, self.open_flags_for_path(&rel)));
        encode_ok_reply(unique, &payload)
    }

    fn handle_read(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(offset) = read_u64(body, 8) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(size) = read_u32(body, 16) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(handle) = self
            .open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fh)
            .cloned()
        else {
            return encode_error_reply(unique, posix_errno::EBADF);
        };
        let mut buf = vec![0_u8; size as usize];
        let n = {
            #[cfg(unix)]
            let res = {
                use std::os::unix::fs::FileExt;
                handle.file.read_at(&mut buf, offset)
            };
            #[cfg(not(unix))]
            let res = {
                use std::io::{Seek, SeekFrom};
                let mut file = handle.file.lock().unwrap_or_else(PoisonError::into_inner);
                file.seek(SeekFrom::Start(offset))
                    .and_then(|_| file.read(&mut buf))
            };
            match res {
                Ok(n) => n,
                Err(err) => return encode_error_reply(unique, VfsError::Io(err).errno()),
            }
        };
        buf.truncate(n);
        encode_ok_reply(unique, &buf)
    }

    fn handle_write(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(offset) = read_u64(body, 8) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(size) = read_u32(body, 16) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(data) = body.get(40..40 + size as usize) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(handle) = self
            .open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fh)
            .cloned()
        else {
            return encode_error_reply(unique, posix_errno::EBADF);
        };
        let written = {
            #[cfg(unix)]
            let res = {
                use std::os::unix::fs::FileExt;
                handle.file.write_at(data, offset)
            };
            #[cfg(not(unix))]
            let res = {
                use std::io::{Seek, SeekFrom};
                let mut file = handle.file.lock().unwrap_or_else(PoisonError::into_inner);
                file.seek(SeekFrom::Start(offset))
                    .and_then(|_| file.write(data))
            };
            match res {
                Ok(n) => n,
                Err(err) => return encode_error_reply(unique, VfsError::Io(err).errno()),
            }
        };
        let mut out = Vec::with_capacity(8);
        push_u32(&mut out, u32::try_from(written).unwrap_or(u32::MAX));
        push_u32(&mut out, 0);
        encode_ok_reply(unique, &out)
    }

    fn handle_setattr(&self, unique: u64, ino: u64, body: &[u8]) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(valid) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let rel = match self.backend.resolve_ino_rel(ino) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full = match self.backend.resolve_contained_path(&rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        if valid & FUSE_SETATTR_SIZE != 0
            && let Some(new_size) = read_u64(body, 16)
        {
            let file = match self
                .backend
                .open_contained_file(&rel, false, true, false, false, false, 0)
            {
                Ok(f) => f,
                Err(err) => return encode_error_reply(unique, err.errno()),
            };
            if let Err(err) = file.set_len(new_size) {
                return encode_error_reply(unique, VfsError::Io(err).errno());
            }
        }
        #[cfg(unix)]
        if valid & FUSE_SETATTR_MODE != 0
            && let Some(mode) = read_u32(body, 64)
        {
            use std::os::unix::fs::PermissionsExt;
            let safe_mode = mode & 0o0777;
            if let Err(err) = fs::set_permissions(&full, fs::Permissions::from_mode(safe_mode)) {
                return encode_error_reply(unique, VfsError::Io(err).errno());
            }
        }
        let _ = (valid & (FUSE_SETATTR_ATIME | FUSE_SETATTR_MTIME), &full);
        match self.backend.getattr_ino(ino) {
            Ok(attr) => encode_ok_reply(unique, &encode_zero_ttl_attr_out(&attr)),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_readlink(&self, unique: u64, ino: u64) -> Vec<u8> {
        let rel = match self.backend.resolve_ino_rel(ino) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full = match self.backend.resolve_contained_path(&rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        match fs::read_link(&full) {
            Ok(target) => encode_ok_reply(unique, target.to_string_lossy().as_bytes()),
            Err(err) => encode_error_reply(unique, map_io_err(err, "").errno()),
        }
    }

    fn handle_symlink(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(nul) = body.iter().position(|&b| b == 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(name) = std::str::from_utf8(&body[..nul]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(link_target) = body.get(nul + 1..).and_then(parse_cstr) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let rel = match self.backend.child_rel(parent_ino, name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full = match self.backend.resolve_contained_path(&rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        #[cfg(unix)]
        if let Err(err) = std::os::unix::fs::symlink(link_target, &full) {
            return encode_error_reply(unique, map_io_err(err, name).errno());
        }
        #[cfg(not(unix))]
        {
            let _ = (link_target, &full);
            return encode_error_reply(unique, posix_errno::EOPNOTSUPP);
        }
        match self.backend.lookup_child(parent_ino, name) {
            Ok(attr) => encode_ok_reply(unique, &encode_zero_ttl_entry_out(&attr)),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_mkdir(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(name) = body.get(8..).and_then(parse_cstr) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let rel = match self.backend.child_rel(parent_ino, name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full = match self.backend.resolve_contained_path(&rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        if let Err(err) = fs::create_dir(&full) {
            return encode_error_reply(unique, map_io_err(err, name).errno());
        }
        match self.backend.lookup_child(parent_ino, name) {
            Ok(attr) => encode_ok_reply(unique, &encode_zero_ttl_entry_out(&attr)),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_unlink(&self, unique: u64, parent_ino: u64, body: &[u8], is_dir: bool) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(name) = parse_cstr(body) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let rel = match self.backend.child_rel(parent_ino, name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full = match self.backend.resolve_contained_path(&rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let res = if is_dir {
            fs::remove_dir(&full)
        } else {
            fs::remove_file(&full)
        };
        match res {
            Ok(()) => {
                self.backend
                    .inodes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove_rel(&rel);
                encode_ok_reply(unique, &[])
            }
            Err(err) => encode_error_reply(unique, map_io_err(err, name).errno()),
        }
    }

    fn handle_rename(&self, unique: u64, old_parent: u64, body: &[u8], v2: bool) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(new_parent) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let (flags, names_off) = if v2 {
            let Some(f) = read_u32(body, 8) else {
                return encode_error_reply(unique, posix_errno::EINVAL);
            };
            (f, 16)
        } else {
            (0, 8)
        };
        if flags & FUSE_RENAME_EXCHANGE != 0 {
            return encode_error_reply(unique, posix_errno::EOPNOTSUPP);
        }
        let Some(names) = body.get(names_off..) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(nul) = names.iter().position(|&b| b == 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(old_name) = std::str::from_utf8(&names[..nul]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(new_name) = names.get(nul + 1..).and_then(parse_cstr) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let old_rel = match self.backend.child_rel(old_parent, old_name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let new_rel = match self.backend.child_rel(new_parent, new_name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full_old = match self.backend.resolve_contained_path(&old_rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full_new = match self.backend.resolve_contained_path(&new_rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        if flags & FUSE_RENAME_NOREPLACE != 0 && full_new.symlink_metadata().is_ok() {
            return encode_error_reply(unique, posix_errno::EEXIST);
        }
        match fs::rename(&full_old, &full_new) {
            Ok(()) => {
                self.backend
                    .inodes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .rename_prefix(&old_rel, &new_rel);
                encode_ok_reply(unique, &[])
            }
            Err(err) => encode_error_reply(unique, map_io_err(err, old_name).errno()),
        }
    }

    fn handle_link(&self, unique: u64, new_parent: u64, body: &[u8]) -> Vec<u8> {
        if self.read_only {
            return encode_error_reply(unique, posix_errno::EROFS);
        }
        let Some(old_ino) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(new_name) = body.get(8..).and_then(parse_cstr) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let old_rel = match self.backend.resolve_ino_rel(old_ino) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let new_rel = match self.backend.child_rel(new_parent, new_name) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full_old = match self.backend.resolve_contained_path(&old_rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let full_new = match self.backend.resolve_contained_path(&new_rel) {
            Ok(p) => p,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        if let Err(err) = fs::hard_link(&full_old, &full_new) {
            return encode_error_reply(unique, map_io_err(err, new_name).errno());
        }
        match self.backend.lookup_child(new_parent, new_name) {
            Ok(attr) => encode_ok_reply(unique, &encode_zero_ttl_entry_out(&attr)),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_fsync(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(handle) = self
            .open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fh)
            .cloned()
        else {
            return encode_ok_reply(unique, &[]);
        };
        #[cfg(unix)]
        let res = handle.file.sync_all();
        #[cfg(not(unix))]
        let res = handle
            .file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sync_all();
        match res {
            Ok(()) => encode_ok_reply(unique, &[]),
            Err(err) => encode_error_reply(unique, VfsError::Io(err).errno()),
        }
    }

    fn handle_opendir(&self, unique: u64, ino: u64) -> Vec<u8> {
        let rel = match self.backend.resolve_ino_rel(ino) {
            Ok(r) => r,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let rel_str = rel.to_string_lossy();
        let entries = match self.backend.list_dir(&rel_str) {
            Ok(list) => list,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };
        let dh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.open_dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dh, entries);
        encode_ok_reply(unique, &encode_open_out(dh, 0))
    }

    fn handle_readdir(&self, unique: u64, body: &[u8], plus: bool) -> Vec<u8> {
        let Some(dh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(offset) = read_u64(body, 8) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(max_size) = read_u32(body, 16) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let entries = {
            let guard = self
                .open_dirs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.get(&dh) {
                Some(list) => list.clone(),
                None => return encode_error_reply(unique, posix_errno::EBADF),
            }
        };
        let start = usize::try_from(offset).unwrap_or(entries.len());
        let mut out = Vec::new();
        for (idx, entry) in entries.iter().enumerate().skip(start) {
            let next_off = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            let encoded = if plus {
                encode_zero_ttl_direntplus(entry, next_off)
            } else {
                encode_dirent(entry, next_off)
            };
            if out.len() + encoded.len() > max_size as usize {
                break;
            }
            out.extend_from_slice(&encoded);
        }
        encode_ok_reply(unique, &out)
    }

    fn handle_statfs(unique: u64) -> Vec<u8> {
        let sf = VfsStatFs {
            blocks: 1_048_576,
            bfree: 524_288,
            bavail: 524_288,
            files: 1_048_576,
            ffree: 524_288,
            bsize: 4096,
            namelen: 255,
        };
        let mut out = Vec::with_capacity(80);
        push_u64(&mut out, sf.blocks);
        push_u64(&mut out, sf.bfree);
        push_u64(&mut out, sf.bavail);
        push_u64(&mut out, sf.files);
        push_u64(&mut out, sf.ffree);
        push_u32(&mut out, sf.bsize);
        push_u32(&mut out, sf.namelen);
        push_u32(&mut out, sf.bsize);
        push_u32(&mut out, 0);
        for _ in 0..6 {
            push_u32(&mut out, 0);
        }
        encode_ok_reply(unique, &out)
    }

    fn handle_lseek(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(offset) = read_u64(body, 8) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(whence) = read_u32(body, 16) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(handle) = self
            .open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fh)
            .cloned()
        else {
            return encode_error_reply(unique, posix_errno::EBADF);
        };
        #[cfg(unix)]
        let len = handle.file.metadata().map_or(0, |m| m.len());
        #[cfg(not(unix))]
        let len = handle
            .file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .metadata()
            .map_or(0, |m| m.len());
        let _ = handle.ino;
        let out_off = match whence {
            3 => {
                // SEEK_DATA
                if offset >= len {
                    return encode_error_reply(unique, posix_errno::ENXIO);
                }
                offset
            }
            4 => {
                // SEEK_HOLE
                if offset >= len {
                    return encode_error_reply(unique, posix_errno::ENXIO);
                }
                len
            }
            _ => return encode_error_reply(unique, posix_errno::EINVAL),
        };
        let mut out = Vec::with_capacity(8);
        push_u64(&mut out, out_off);
        encode_ok_reply(unique, &out)
    }

    #[allow(clippy::too_many_lines)]
    fn handle_lock(&self, unique: u64, op: u32, body: &[u8]) -> Vec<u8> {
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(lk_start) = read_u64(body, 16) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(lk_end) = read_u64(body, 24) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(lk_type) = read_u32(body, 32) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(lk_pid) = read_u32(body, 36) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let lk_flags = read_u32(body, 40).unwrap_or(0);
        let Some(handle) = self
            .open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fh)
            .cloned()
        else {
            return encode_error_reply(unique, posix_errno::EBADF);
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let fd = handle.file.as_raw_fd();
            if lk_flags & FUSE_LK_FLOCK != 0 {
                let mut flock_op = match lk_type {
                    0 => libc::LOCK_SH,
                    1 => libc::LOCK_EX,
                    2 => libc::LOCK_UN,
                    _ => return encode_error_reply(unique, posix_errno::EINVAL),
                };
                if op == opcode::FUSE_SETLK {
                    flock_op |= libc::LOCK_NB;
                }
                #[allow(unsafe_code)]
                let rc = unsafe { libc::flock(fd, flock_op) };
                if rc == 0 {
                    return encode_ok_reply(unique, &[]);
                }
                let errno = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(posix_errno::EAGAIN);
                return encode_error_reply(unique, errno);
            }
            let l_len = if lk_end == u64::MAX || lk_end >= i64::MAX as u64 {
                0
            } else {
                i64::try_from(lk_end.saturating_sub(lk_start).saturating_add(1)).unwrap_or(0)
            };
            let mut fl = libc::flock {
                l_type: i16::try_from(lk_type).unwrap_or(libc::F_UNLCK as i16),
                l_whence: libc::SEEK_SET as i16,
                l_start: i64::try_from(lk_start).unwrap_or(0),
                l_len,
                l_pid: 0, // Required to be 0 for Linux F_OFD_* locks.
            };
            let cmd = match op {
                opcode::FUSE_GETLK => LINUX_F_OFD_GETLK,
                opcode::FUSE_SETLK => LINUX_F_OFD_SETLK,
                _ => LINUX_F_OFD_SETLKW,
            };
            #[allow(unsafe_code)]
            let rc = unsafe { libc::fcntl(fd, cmd, &mut fl) };
            if rc != 0 {
                let errno = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(posix_errno::EAGAIN);
                return encode_error_reply(unique, errno);
            }
            if op == opcode::FUSE_GETLK {
                let out_start = u64::try_from(fl.l_start).unwrap_or(0);
                let out_end = if fl.l_len == 0 {
                    u64::MAX
                } else {
                    out_start.saturating_add(u64::try_from(fl.l_len).unwrap_or(1).saturating_sub(1))
                };
                let mut out = Vec::with_capacity(24);
                push_u64(&mut out, out_start);
                push_u64(&mut out, out_end);
                push_u32(&mut out, u32::try_from(fl.l_type).unwrap_or(2));
                push_u32(&mut out, u32::try_from(fl.l_pid).unwrap_or(lk_pid));
                return encode_ok_reply(unique, &out);
            }
            return encode_ok_reply(unique, &[]);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&handle, lk_start, lk_end, lk_type, lk_pid, lk_flags);
            if op == opcode::FUSE_GETLK {
                let mut out = Vec::with_capacity(24);
                push_u64(&mut out, 0);
                push_u64(&mut out, 0);
                push_u32(&mut out, 2); // F_UNLCK
                push_u32(&mut out, 0);
                return encode_ok_reply(unique, &out);
            }
            encode_ok_reply(unique, &[])
        }
    }
}

fn encode_fuse_attr(attr: &VfsAttr) -> Vec<u8> {
    let mut out = Vec::with_capacity(88);
    push_u64(&mut out, attr.ino);
    push_u64(&mut out, attr.size);
    push_u64(&mut out, attr.size.div_ceil(512));
    push_u64(&mut out, attr.mtime_secs);
    push_u64(&mut out, attr.mtime_secs);
    push_u64(&mut out, attr.mtime_secs);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, attr.mode);
    push_u32(&mut out, attr.nlink);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 4096);
    push_u32(&mut out, 0);
    out
}

/// Encodes `fuse_entry_out` with `entry_valid = 0` and `attr_valid = 0` for
/// coherent multi-writer cross-sandbox visibility.
fn encode_zero_ttl_entry_out(attr: &VfsAttr) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    push_u64(&mut out, attr.ino);
    push_u64(&mut out, 1);
    push_u64(&mut out, 0); // entry_valid = 0
    push_u64(&mut out, 0); // attr_valid = 0
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    out.extend_from_slice(&encode_fuse_attr(attr));
    out
}

/// Encodes `fuse_attr_out` with `attr_valid = 0` for coherent multi-writer visibility.
fn encode_zero_ttl_attr_out(attr: &VfsAttr) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    push_u64(&mut out, 0); // attr_valid = 0
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    out.extend_from_slice(&encode_fuse_attr(attr));
    out
}

fn encode_open_out(fh: u64, flags: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    push_u64(&mut out, fh);
    push_u32(&mut out, flags);
    push_i32(&mut out, 0);
    out
}

fn encode_dirent(entry: &VfsDirEntry, next_off: u64) -> Vec<u8> {
    let name_bytes = entry.name.as_bytes();
    let raw_len = 24 + name_bytes.len();
    let padded_len = (raw_len + 7) & !7;
    let mut out = Vec::with_capacity(padded_len);
    push_u64(&mut out, entry.ino);
    push_u64(&mut out, next_off);
    push_u32(
        &mut out,
        u32::try_from(name_bytes.len()).unwrap_or(u32::MAX),
    );
    let dtype = if (entry.mode & 0o170_000) == 0o120_000 {
        10 // DT_LNK
    } else if entry.is_dir {
        4 // DT_DIR
    } else {
        8 // DT_REG
    };
    push_u32(&mut out, dtype);
    out.extend_from_slice(name_bytes);
    out.resize(padded_len, 0);
    out
}

fn encode_zero_ttl_direntplus(entry: &VfsDirEntry, next_off: u64) -> Vec<u8> {
    let attr = VfsAttr {
        ino: entry.ino,
        size: entry.size_bytes,
        is_dir: entry.is_dir,
        mode: entry.mode,
        nlink: if entry.is_dir { 2 } else { 1 },
        mtime_secs: 0,
        etag: None,
    };
    let mut out = encode_zero_ttl_entry_out(&attr);
    out.extend_from_slice(&encode_dirent(entry, next_off));
    out
}

fn parse_cstr(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..nul]).ok()
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(slice))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_ne_bytes(slice))
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_ne_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_ne_bytes());
}

fn push_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_ne_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_ne_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "mabox-local-posix-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp");
        dir
    }

    fn build_fuse_req(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(FUSE_IN_HEADER_LEN + body.len()).expect("len");
        let mut out = Vec::with_capacity(len as usize);
        push_u32(&mut out, len);
        push_u32(&mut out, opcode);
        push_u64(&mut out, unique);
        push_u64(&mut out, nodeid);
        push_u32(&mut out, 0);
        push_u32(&mut out, 0);
        push_u32(&mut out, 1);
        push_u32(&mut out, 0);
        out.extend_from_slice(body);
        out
    }

    fn reply_errno(resp: &[u8]) -> i32 {
        i32::from_ne_bytes(resp[4..8].try_into().expect("errno"))
    }

    #[test]
    fn local_posix_blocks_symlink_and_parent_escape_vectors() {
        let root = temp_dir("escape");
        let ws = root.join("workspace");
        let outside = root.join("secret.txt");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::write(&outside, b"HOST_SECRET").expect("write outside");

        let backend = LocalPosixBackend::open(&ws).expect("open workspace");
        assert!(backend.read_file("../secret.txt").is_err());
        assert!(backend.read_file("/etc/passwd").is_err());
        assert!(backend.write_file("a\\b", b"x").is_err());
        assert!(backend.write_file("a\0b", b"x").is_err());
        assert!(validate_posix_child_name("..").is_err());
        assert!(validate_posix_child_name("a/b").is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("escape-link"))
                .expect("create escape symlink");
            let err = backend
                .read_file("escape-link")
                .expect_err("symlink pointing outside workspace root must fail closed");
            assert!(matches!(err, VfsError::PermissionDenied(_)), "{err:?}");
            let err_stat = backend
                .stat_path("escape-link")
                .expect_err("stat through escaping symlink must fail closed");
            assert!(
                matches!(err_stat, VfsError::PermissionDenied(_)),
                "{err_stat:?}"
            );
        }

        // In-workspace writes, rename, list_dir, and remove work cleanly.
        backend.mkdir("sub").expect("mkdir sub");
        backend
            .write_file("sub/data.txt", b"hello-posix")
            .expect("write");
        assert_eq!(
            backend.read_file("sub/data.txt").expect("read"),
            b"hello-posix"
        );
        backend
            .rename("sub/data.txt", "sub/renamed.txt")
            .expect("rename");
        assert_eq!(
            backend.read_file("sub/renamed.txt").expect("read renamed"),
            b"hello-posix"
        );
        let entries = backend.list_dir("sub").expect("list");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "renamed.txt");
        backend.remove_file("sub/renamed.txt").expect("remove");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    fn local_posix_fuse_session_coherent_multi_writer_zero_ttl_and_direct_io() {
        let root = temp_dir("fuse-multi");
        let backend = Arc::new(LocalPosixBackend::open(&root).expect("open"));
        // Two independent FUSE sessions (representing two sibling Firecracker VMs) share ONE backend!
        let vm1 = LocalPosixFuseSession::new(Arc::clone(&backend), false);
        let vm2 = LocalPosixFuseSession::new(Arc::clone(&backend), false);

        // 1. INIT negotiates locks & zero-cache mode cleanly.
        let mut init_body = Vec::new();
        push_u32(&mut init_body, FUSE_KERNEL_VERSION);
        push_u32(&mut init_body, FUSE_KERNEL_MINOR_VERSION);
        push_u32(&mut init_body, FUSE_MAX_READAHEAD_BYTES);
        push_u32(
            &mut init_body,
            u32::try_from(
                init_flags::FUSE_ASYNC_READ
                    | init_flags::FUSE_POSIX_LOCKS
                    | init_flags::FUSE_FLOCK_LOCKS
                    | init_flags::FUSE_INIT_EXT,
            )
            .expect("lo"),
        );
        push_u32(
            &mut init_body,
            u32::try_from(init_flags::FUSE_DIRECT_IO_ALLOW_MMAP >> 32).expect("hi"),
        );
        let init_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_INIT, 1, 0, &init_body))
            .expect("init reply");
        assert_eq!(reply_errno(&init_rep), 0);

        // 2. VM1 creates `shared.bin`, writes at random offset, verifies entry_valid=0, attr_valid=0, FOPEN_DIRECT_IO.
        let mut create_body = Vec::new();
        push_u32(&mut create_body, 2); // O_RDWR
        push_u32(&mut create_body, 0o644);
        push_u32(&mut create_body, 0);
        push_u32(&mut create_body, 0);
        create_body.extend_from_slice(b"shared.bin\0");
        let create_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_CREATE,
                2,
                ROOT_INO,
                &create_body,
            ))
            .expect("create reply");
        assert_eq!(reply_errno(&create_rep), 0);
        let entry_valid = u64::from_ne_bytes(create_rep[32..40].try_into().expect("ev"));
        let attr_valid = u64::from_ne_bytes(create_rep[40..48].try_into().expect("av"));
        assert_eq!(
            entry_valid, 0,
            "entry_valid must be 0 for multi-writer coherency"
        );
        assert_eq!(
            attr_valid, 0,
            "attr_valid must be 0 for multi-writer coherency"
        );
        let fh1 = u64::from_ne_bytes(create_rep[144..152].try_into().expect("fh1"));
        let open_fl = u32::from_ne_bytes(create_rep[152..156].try_into().expect("open_fl"));
        assert_ne!(
            open_fl & open_flags::FOPEN_DIRECT_IO,
            0,
            "FOPEN_DIRECT_IO must be enabled for multi-writer coherency"
        );

        let mut write_body = Vec::new();
        push_u64(&mut write_body, fh1);
        push_u64(&mut write_body, 4); // random write at offset 4
        push_u32(&mut write_body, 6);
        for _ in 0..5 {
            push_u32(&mut write_body, 0);
        }
        write_body.extend_from_slice(b"VM1_RW");
        let wrep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_WRITE,
                3,
                ROOT_INO,
                &write_body,
            ))
            .expect("write reply");
        assert_eq!(reply_errno(&wrep), 0);

        // 3. VM2 immediately observes VM1's random write via LOOKUP + OPEN + READ!
        let lookup_rep = vm2
            .handle_request(&build_fuse_req(
                opcode::FUSE_LOOKUP,
                4,
                ROOT_INO,
                b"shared.bin\0",
            ))
            .expect("lookup reply");
        assert_eq!(reply_errno(&lookup_rep), 0);
        let ino2 = u64::from_ne_bytes(lookup_rep[16..24].try_into().expect("ino2"));
        let mut open_body = Vec::new();
        push_u32(&mut open_body, 0); // O_RDONLY
        push_u32(&mut open_body, 0);
        let open_rep = vm2
            .handle_request(&build_fuse_req(opcode::FUSE_OPEN, 5, ino2, &open_body))
            .expect("open reply");
        assert_eq!(reply_errno(&open_rep), 0);
        let fh2 = u64::from_ne_bytes(open_rep[16..24].try_into().expect("fh2"));

        let mut read_body = Vec::new();
        push_u64(&mut read_body, fh2);
        push_u64(&mut read_body, 4);
        push_u32(&mut read_body, 6);
        for _ in 0..5 {
            push_u32(&mut read_body, 0);
        }
        let read_rep = vm2
            .handle_request(&build_fuse_req(opcode::FUSE_READ, 6, ino2, &read_body))
            .expect("read reply");
        assert_eq!(reply_errno(&read_rep), 0);
        assert_eq!(&read_rep[16..], b"VM1_RW");

        // 4. Read-only FUSE session fails closed on write/create/rename with -EROFS.
        let ro = LocalPosixFuseSession::new(Arc::clone(&backend), true);
        let ro_create = ro
            .handle_request(&build_fuse_req(
                opcode::FUSE_CREATE,
                7,
                ROOT_INO,
                &create_body,
            ))
            .expect("ro create");
        assert_eq!(reply_errno(&ro_create), -posix_errno::EROFS);
        assert_eq!(init_rep.len(), 16 + 64, "fuse_init_out must be 64 bytes");

        // 5. Full POSIX opcodes: MKDIR, RENAME2, SYMLINK/READLINK, LINK, OPENDIR/READDIRPLUS,
        //    FSYNC, LSEEK, STATFS, GETLK/SETLK/SETLKW, RELEASE, UNLINK, RMDIR, DESTROY.
        let mut mkdir_body = Vec::new();
        push_u32(&mut mkdir_body, 0o755);
        push_u32(&mut mkdir_body, 0);
        mkdir_body.extend_from_slice(b"sub\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_MKDIR,
                    8,
                    ROOT_INO,
                    &mkdir_body
                ))
                .expect("mkdir")
            ),
            0
        );

        let mut sym_body = Vec::new();
        sym_body.extend_from_slice(b"link_a\0shared.bin\0");
        let sym_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_SYMLINK,
                9,
                ROOT_INO,
                &sym_body,
            ))
            .expect("symlink");
        assert_eq!(reply_errno(&sym_rep), 0);
        let sym_ino = u64::from_ne_bytes(sym_rep[16..24].try_into().expect("sym_ino"));
        let rl_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_READLINK, 10, sym_ino, &[]))
            .expect("readlink");
        assert_eq!(reply_errno(&rl_rep), 0);
        assert_eq!(&rl_rep[16..], b"shared.bin");

        let mut link_body = Vec::new();
        push_u64(&mut link_body, ino2);
        link_body.extend_from_slice(b"hard_b\0");
        assert_eq!(
            reply_errno(
                &vm2.handle_request(&build_fuse_req(opcode::FUSE_LINK, 11, ROOT_INO, &link_body))
                    .expect("link")
            ),
            0
        );

        let mut rename2_body = Vec::new();
        push_u64(&mut rename2_body, ROOT_INO);
        push_u32(&mut rename2_body, FUSE_RENAME_NOREPLACE);
        push_u32(&mut rename2_body, 0);
        rename2_body.extend_from_slice(b"hard_b\0hard_c\0");
        assert_eq!(
            reply_errno(
                &vm2.handle_request(&build_fuse_req(
                    opcode::FUSE_RENAME2,
                    12,
                    ROOT_INO,
                    &rename2_body
                ))
                .expect("rename2")
            ),
            0
        );

        // OPENDIR + READDIRPLUS + RELEASEDIR
        let od_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_OPENDIR, 13, ROOT_INO, &[]))
            .expect("opendir");
        assert_eq!(reply_errno(&od_rep), 0);
        let dh = u64::from_ne_bytes(od_rep[16..24].try_into().expect("dh"));
        let mut rd_body = Vec::new();
        push_u64(&mut rd_body, dh);
        push_u64(&mut rd_body, 0);
        push_u32(&mut rd_body, 4096);
        let rdp_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_READDIRPLUS,
                14,
                ROOT_INO,
                &rd_body,
            ))
            .expect("readdirplus");
        assert_eq!(reply_errno(&rdp_rep), 0);
        assert!(rdp_rep.len() > 16);
        let mut rel_dir = Vec::new();
        push_u64(&mut rel_dir, dh);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_RELEASEDIR,
                    15,
                    ROOT_INO,
                    &rel_dir
                ))
                .expect("releasedir")
            ),
            0
        );

        // FSYNC, LSEEK, STATFS, GETLK/SETLK/SETLKW
        let mut fsync_body = Vec::new();
        push_u64(&mut fsync_body, fh1);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_FSYNC,
                    16,
                    ROOT_INO,
                    &fsync_body
                ))
                .expect("fsync")
            ),
            0
        );
        let mut lseek_body = Vec::new();
        push_u64(&mut lseek_body, fh1);
        push_u64(&mut lseek_body, 0);
        push_u32(&mut lseek_body, 3); // SEEK_DATA
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_LSEEK,
                    17,
                    ROOT_INO,
                    &lseek_body
                ))
                .expect("lseek")
            ),
            0
        );
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_STATFS, 18, ROOT_INO, &[]))
                    .expect("statfs")
            ),
            0
        );
        let mut lk_body = Vec::new();
        push_u64(&mut lk_body, fh1);
        push_u64(&mut lk_body, 0); // owner
        push_u64(&mut lk_body, 0); // start
        push_u64(&mut lk_body, 64); // end
        push_u32(&mut lk_body, 1); // F_WRLCK
        push_u32(&mut lk_body, 100); // pid
        push_u32(&mut lk_body, 0); // lk_flags
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_SETLKW, 19, ROOT_INO, &lk_body))
                    .expect("setlkw")
            ),
            0
        );

        // UNLINK, RMDIR, RELEASE, DESTROY
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_UNLINK,
                    20,
                    ROOT_INO,
                    b"hard_c\0"
                ))
                .expect("unlink")
            ),
            0
        );
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_RMDIR, 21, ROOT_INO, b"sub\0"))
                    .expect("rmdir")
            ),
            0
        );
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_DESTROY, 22, ROOT_INO, &[]))
                    .expect("destroy")
            ),
            0
        );

        // 6. Verify HostVsockVfsBridge::register_local_posix_mount + serve_stream_concurrent.
        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let bridge = Arc::new(crate::HostVsockVfsBridge::new("sb-shared-1"));
        bridge
            .register_local_posix_mount(7, Arc::clone(&backend), false)
            .expect("register local posix mount");
        let mut wire_in = Vec::new();
        mabox_protocol::write_vfs_vsock_frame(
            &mut wire_in,
            &mabox_protocol::VfsVsockFrame::FuseRequest {
                mount_id: 7,
                raw_fuse: build_fuse_req(opcode::FUSE_STATFS, 99, ROOT_INO, &[]),
            },
        )
        .expect("encode frame");
        let wire_out = SharedBuf::default();
        let mut cursor = std::io::Cursor::new(wire_in);
        bridge
            .serve_stream_concurrent(&mut cursor, wire_out.clone())
            .expect("serve_stream_concurrent");
        let out_bytes = wire_out
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut out_cur = std::io::Cursor::new(out_bytes);
        let decoded = mabox_protocol::read_vfs_vsock_frame_opt(&mut out_cur)
            .expect("decode")
            .expect("reply frame");
        match decoded {
            mabox_protocol::VfsVsockFrame::FuseResponse { mount_id, raw_fuse } => {
                assert_eq!(mount_id, 7);
                assert_eq!(reply_errno(&raw_fuse), 0);
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }
}
