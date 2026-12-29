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
const FUSE_LK_FLOCK: u32 = 0x01;
const FUSE_SETATTR_MODE: u32 = 0x01;
const FUSE_SETATTR_SIZE: u32 = 0x08;
const FUSE_RENAME_NOREPLACE: u32 = 0x01;
const FUSE_RENAME_EXCHANGE: u32 = 0x02;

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
            std::ptr::from_ref(&how),
            std::mem::size_of::<LinuxOpenHow>(),
        )
    };
    if let Ok(raw_fd) = std::os::fd::RawFd::try_from(fd)
        && raw_fd >= 0
    {
        #[allow(unsafe_code)]
        let file = unsafe { File::from_raw_fd(raw_fd) };
        return Ok(file);
    }
    Err(map_openat2_errno(rel_path, io::Error::last_os_error()))
}

#[cfg(target_os = "linux")]
fn map_openat2_errno(rel_path: &str, err: io::Error) -> VfsError {
    match err.raw_os_error() {
        Some(libc::EXDEV | libc::ELOOP) => VfsError::PermissionDenied(format!(
            "path {rel_path:?} escapes shared POSIX workspace root (RESOLVE_BENEATH)"
        )),
        _ => map_io_err(err, rel_path),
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
        let perm = mode & 0o777;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let _ = self.resolve_contained_path(rel)?;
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
            openat2_beneath(self.root_dir_file.as_raw_fd(), &rel_str, flags, perm)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let full = self.resolve_contained_path(rel)?;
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
                    opts.mode(perm);
                }
            }
            #[cfg(not(unix))]
            let _ = perm;
            opts.open(&full)
                .map_err(|err| map_io_err(err, &rel.display().to_string()))
        }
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
            let meta = fs::symlink_metadata(entry.path())?;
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
        // Bitmask of `FUSE_ASYNC_READ | FUSE_POSIX_LOCKS | FUSE_BIG_WRITES |
        // FUSE_FLOCK_LOCKS | FUSE_DO_READDIRPLUS | FUSE_MAX_PAGES |
        // FUSE_INIT_EXT | FUSE_DIRECT_IO_ALLOW_MMAP`.
        const SUPPORTED_INIT_FLAGS: u64 = 0x0010_4040_2423;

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
        let client_flags = u64::from(flags_lo) + (u64::from(flags_hi) << 32);

        let negotiated = client_flags & SUPPORTED_INIT_FLAGS;
        if negotiated & init_flags::FUSE_DIRECT_IO_ALLOW_MMAP != 0 {
            self.direct_io_allow_mmap.store(true, Ordering::Relaxed);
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
        let _ = &full;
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
        let (out_start, out_end, out_type, out_pid) = {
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
            let l_len = if lk_end >= i64::MAX.cast_unsigned() {
                0
            } else {
                i64::try_from(lk_end.saturating_sub(lk_start).saturating_add(1)).unwrap_or(0)
            };
            let mut fl = libc::flock {
                l_type: i16::try_from(lk_type)
                    .unwrap_or_else(|_| i16::try_from(libc::F_UNLCK).unwrap_or(2)),
                l_whence: i16::try_from(libc::SEEK_SET).unwrap_or(0),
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
            let out_start = u64::try_from(fl.l_start).unwrap_or(0);
            let out_end = if fl.l_len == 0 {
                u64::MAX
            } else {
                out_start.saturating_add(u64::try_from(fl.l_len).unwrap_or(1).saturating_sub(1))
            };
            (
                out_start,
                out_end,
                u32::try_from(fl.l_type).unwrap_or(2),
                u32::try_from(fl.l_pid).unwrap_or(lk_pid),
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (out_start, out_end, out_type, out_pid) = {
            let _ = (&handle, lk_start, lk_end, lk_type, lk_pid, lk_flags);
            (0_u64, 0_u64, 2_u32, 0_u32)
        };
        if op == opcode::FUSE_GETLK {
            let mut out = Vec::with_capacity(24);
            push_u64(&mut out, out_start);
            push_u64(&mut out, out_end);
            push_u32(&mut out, out_type);
            push_u32(&mut out, out_pid);
            return encode_ok_reply(unique, &out);
        }
        encode_ok_reply(unique, &[])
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
        assert!(backend.stat_path("sub/renamed.txt").is_err());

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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn local_posix_exhaustive_fuse_opcodes_error_paths_and_locking() {
        let root = temp_dir("fuse-exhaustive");
        let not_a_dir = root.join("plain-file");
        fs::write(&not_a_dir, b"x").expect("write");
        assert!(matches!(
            LocalPosixBackend::open(&not_a_dir),
            Err(VfsError::NotADirectory(_))
        ));

        let ws = root.join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let backend = Arc::new(LocalPosixBackend::open(&ws).expect("open ws"));
        assert_eq!(backend.root_dir(), fs::canonicalize(&ws).expect("canon"));
        assert!(matches!(backend.mkdir(""), Err(VfsError::AlreadyExists(_))));
        assert_eq!(validate_posix_child_name("ok.txt").unwrap(), "ok.txt");
        assert!(validate_posix_child_name("").is_err());
        assert!(validate_posix_child_name(".").is_err());
        assert!(validate_posix_child_name("a\\b").is_err());
        assert!(validate_posix_child_name("a\0b").is_err());
        assert_eq!(
            sanitize_workspace_rel_path("./x/y").unwrap(),
            PathBuf::from("x/y")
        );
        assert!(sanitize_workspace_rel_path("x/../y").is_err());

        // Exact ABI flag constants & supported init bitmask (guards against shift/hex regressions).
        assert_eq!(init_flags::FUSE_POSIX_LOCKS, 2);
        assert_eq!(init_flags::FUSE_FLOCK_LOCKS, 1024);
        assert_eq!(init_flags::FUSE_DIRECT_IO_ALLOW_MMAP, 1_u64 << 36);
        assert_eq!(open_flags::FOPEN_DIRECT_IO, 1);
        assert_eq!(
            init_flags::FUSE_ASYNC_READ
                | init_flags::FUSE_POSIX_LOCKS
                | init_flags::FUSE_BIG_WRITES
                | init_flags::FUSE_FLOCK_LOCKS
                | init_flags::FUSE_DO_READDIRPLUS
                | init_flags::FUSE_MAX_PAGES
                | init_flags::FUSE_INIT_EXT
                | init_flags::FUSE_DIRECT_IO_ALLOW_MMAP,
            0x0010_4040_2423
        );

        // Exact `map_io_err` variant mapping (not just `.errno()`!).
        assert!(matches!(
            map_io_err(io::Error::from(io::ErrorKind::NotFound), "p"),
            VfsError::NotFound(_)
        ));
        assert!(matches!(
            map_io_err(io::Error::from(io::ErrorKind::AlreadyExists), "p"),
            VfsError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_io_err(io::Error::from(io::ErrorKind::PermissionDenied), "p"),
            VfsError::PermissionDenied(_)
        ));
        assert!(matches!(
            map_io_err(io::Error::from(io::ErrorKind::DirectoryNotEmpty), "p"),
            VfsError::DirectoryNotEmpty(_)
        ));
        assert!(matches!(
            map_io_err(io::Error::from(io::ErrorKind::IsADirectory), "p"),
            VfsError::IsADirectory(_)
        ));
        assert!(matches!(
            map_io_err(io::Error::from(io::ErrorKind::NotADirectory), "p"),
            VfsError::NotADirectory(_)
        ));

        // Verify `mode & 0o777` masks file-type bits without turning 0o600 into 0o100 or 0o700.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _perm_file = backend
                .open_contained_file(
                    Path::new("perm_mask_probe.txt"),
                    true,
                    true,
                    true,
                    true,
                    true,
                    0o100_600,
                )
                .expect("create perm probe");
            let mode_bits = fs::metadata(ws.join("perm_mask_probe.txt"))
                .expect("meta perm probe")
                .permissions()
                .mode();
            assert_eq!(
                mode_bits & 0o700,
                0o600,
                "mode & 0o777 must preserve owner rw (0o600), got {mode_bits:#o}"
            );
            backend
                .remove_file("perm_mask_probe.txt")
                .expect("rm perm probe");
        }

        #[cfg(target_os = "linux")]
        {
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::EXDEV)),
                VfsError::PermissionDenied(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::ELOOP)),
                VfsError::PermissionDenied(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::ENOENT)),
                VfsError::NotFound(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::EEXIST)),
                VfsError::AlreadyExists(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::EACCES)),
                VfsError::PermissionDenied(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::EPERM)),
                VfsError::PermissionDenied(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::ENOTDIR)),
                VfsError::NotADirectory(_)
            ));
            assert!(matches!(
                map_openat2_errno("p", io::Error::from_raw_os_error(libc::EISDIR)),
                VfsError::IsADirectory(_)
            ));
            // Verify O_RDONLY vs O_WRONLY mode selection on openat2_beneath (even under root UID).
            backend.write_file("mode_probe.txt", b"abc").expect("probe");
            let mut ro_f = backend
                .open_contained_file(
                    Path::new("mode_probe.txt"),
                    true,
                    false,
                    false,
                    false,
                    false,
                    0,
                )
                .expect("open rdonly");
            assert!(ro_f.write(b"z").is_err(), "O_RDONLY fd must reject write");
            let mut wo_f = backend
                .open_contained_file(
                    Path::new("mode_probe.txt"),
                    false,
                    true,
                    false,
                    false,
                    false,
                    0,
                )
                .expect("open wronly");
            assert!(
                wo_f.read(&mut [0_u8; 1]).is_err(),
                "O_WRONLY fd must reject read"
            );
            backend.remove_file("mode_probe.txt").expect("rm probe");
        }

        // Removing a file also evicts its inode mapping (recreating allocates a fresh inode).
        backend
            .write_file("ephemeral.txt", b"tmp")
            .expect("write tmp");
        let eph_attr = backend.stat_path("ephemeral.txt").expect("stat tmp");
        backend.remove_file("ephemeral.txt").expect("rm tmp");
        assert!(backend.getattr_ino(eph_attr.ino).is_err());
        backend
            .write_file("ephemeral.txt", b"tmp2")
            .expect("recreate tmp");
        let eph_attr2 = backend.stat_path("ephemeral.txt").expect("stat tmp2");
        assert_ne!(
            eph_attr2.ino, eph_attr.ino,
            "remove_rel must evict old inode mapping on unlink"
        );
        assert!(backend.getattr_ino(eph_attr.ino).is_err());
        backend.remove_file("ephemeral.txt").expect("rm tmp2");

        // Rename directory with nested child updates inode map prefix cleanly.
        backend.mkdir("dir_b").expect("mkdir dir_b");
        backend.mkdir("dir_a").expect("mkdir dir_a");
        backend
            .write_file("dir_a/nested.txt", b"nested-val")
            .expect("write nested");
        let nested_attr = backend.stat_path("dir_a/nested.txt").expect("stat nested");
        assert!(nested_attr.mtime_secs > 1_000_000_000);
        assert_eq!(nested_attr.size, 10);
        let top_list = backend.list_dir("").expect("list root");
        assert_eq!(
            top_list.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["dir_a", "dir_b"]
        );
        backend.rename("dir_a", "dir_renamed").expect("rename dir");
        assert_eq!(
            backend
                .getattr_ino(nested_attr.ino)
                .expect("getattr after dir rename")
                .size,
            10
        );
        // Removing root rel does not evict ROOT_INO.
        backend
            .inodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_rel(Path::new(""));
        assert!(backend.getattr_ino(ROOT_INO).is_ok());

        // Map all IO error kinds cleanly.
        for (kind, expected) in [
            (io::ErrorKind::NotFound, posix_errno::ENOENT),
            (io::ErrorKind::AlreadyExists, posix_errno::EEXIST),
            (io::ErrorKind::PermissionDenied, posix_errno::EACCES),
            (io::ErrorKind::DirectoryNotEmpty, posix_errno::ENOTEMPTY),
            (io::ErrorKind::IsADirectory, posix_errno::EISDIR),
            (io::ErrorKind::NotADirectory, posix_errno::ENOTDIR),
        ] {
            let err = map_io_err(io::Error::new(kind, "synthetic"), "p");
            assert_eq!(err.errno(), expected);
        }

        let vm1 = LocalPosixFuseSession::new(Arc::clone(&backend), false);
        let vm2 = LocalPosixFuseSession::new(Arc::clone(&backend), false);
        let ro = LocalPosixFuseSession::new(Arc::clone(&backend), true);
        assert!(format!("{vm1:?}").contains("LocalPosixFuseSession"));
        assert_eq!(vm1.backend().root_dir(), backend.root_dir());

        // Truncated header, fire-and-forget, ACCESS, unknown opcode.
        assert_eq!(
            reply_errno(&vm1.handle_request(&[0_u8; 4]).expect("short")),
            -posix_errno::EINVAL
        );
        assert!(
            vm1.handle_request(&build_fuse_req(opcode::FUSE_FORGET, 1, ROOT_INO, &[]))
                .is_none()
        );
        assert!(
            vm1.handle_request(&build_fuse_req(opcode::FUSE_BATCH_FORGET, 2, ROOT_INO, &[]))
                .is_none()
        );
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_ACCESS, 3, ROOT_INO, &[]))
                    .expect("access")
            ),
            0
        );
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(9999, 4, ROOT_INO, &[]))
                    .expect("unknown")
            ),
            -posix_errno::EOPNOTSUPP
        );

        // INIT error paths + exact flag negotiation + pre-6.2 kernel without FUSE_DIRECT_IO_ALLOW_MMAP.
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_INIT, 5, 0, &[0_u8; 8]))
                    .expect("short init")
            ),
            -posix_errno::EINVAL
        );
        let mut bad_ver = Vec::new();
        push_u32(&mut bad_ver, 6);
        push_u32(&mut bad_ver, 38);
        push_u32(&mut bad_ver, 4096);
        push_u32(&mut bad_ver, 0);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_INIT, 6, 0, &bad_ver))
                    .expect("bad major")
            ),
            -posix_errno::EPROTO
        );
        let mut bad_minor = Vec::new();
        push_u32(&mut bad_minor, FUSE_KERNEL_VERSION);
        push_u32(&mut bad_minor, FUSE_MIN_MINOR_VERSION - 1);
        push_u32(&mut bad_minor, 4096);
        push_u32(&mut bad_minor, 0);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_INIT, 60, 0, &bad_minor))
                    .expect("bad minor")
            ),
            -posix_errno::EPROTO
        );
        let mut min_minor = Vec::new();
        push_u32(&mut min_minor, FUSE_KERNEL_VERSION);
        push_u32(&mut min_minor, FUSE_MIN_MINOR_VERSION);
        push_u32(&mut min_minor, 4096);
        push_u32(&mut min_minor, 0);
        push_u32(
            &mut min_minor,
            u32::try_from(init_flags::FUSE_DIRECT_IO_ALLOW_MMAP >> 32).unwrap(),
        );
        // Without FUSE_INIT_EXT, flags_hi bytes MUST be ignored!
        let min_rep = vm2
            .handle_request(&build_fuse_req(opcode::FUSE_INIT, 61, 0, &min_minor))
            .expect("min minor init");
        assert_eq!(reply_errno(&min_rep), 0);
        assert_eq!(u32::from_ne_bytes(min_rep[28..32].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(min_rep[48..52].try_into().unwrap()), 0);
        assert_eq!(vm2.open_flags_for_path(Path::new("db.sqlite-shm")), 0);

        let mut pre62_init = Vec::new();
        push_u32(&mut pre62_init, FUSE_KERNEL_VERSION);
        push_u32(&mut pre62_init, 36);
        push_u32(&mut pre62_init, 65_536);
        let pre62_flags = init_flags::FUSE_POSIX_LOCKS | init_flags::FUSE_FLOCK_LOCKS;
        push_u32(&mut pre62_init, u32::try_from(pre62_flags).unwrap());
        let pre62_rep = vm2
            .handle_request(&build_fuse_req(opcode::FUSE_INIT, 7, 0, &pre62_init))
            .expect("pre62 init");
        assert_eq!(reply_errno(&pre62_rep), 0);
        assert_eq!(
            u32::from_ne_bytes(pre62_rep[16..20].try_into().unwrap()),
            FUSE_KERNEL_VERSION
        );
        assert_eq!(
            u32::from_ne_bytes(pre62_rep[20..24].try_into().unwrap()),
            36
        );
        assert_eq!(
            u32::from_ne_bytes(pre62_rep[24..28].try_into().unwrap()),
            65_536
        );
        assert_eq!(
            u32::from_ne_bytes(pre62_rep[28..32].try_into().unwrap()),
            u32::try_from(pre62_flags).unwrap()
        );
        assert_eq!(
            u16::from_ne_bytes(pre62_rep[32..34].try_into().unwrap()),
            64
        );
        assert_eq!(
            u16::from_ne_bytes(pre62_rep[34..36].try_into().unwrap()),
            48
        );
        assert_eq!(
            u32::from_ne_bytes(pre62_rep[36..40].try_into().unwrap()),
            FUSE_MAX_WRITE_BYTES
        );
        assert_eq!(u32::from_ne_bytes(pre62_rep[40..44].try_into().unwrap()), 1);
        assert_eq!(
            u16::from_ne_bytes(pre62_rep[44..46].try_into().unwrap()),
            256
        );
        // Pre-6.2 kernel omits FOPEN_DIRECT_IO on `-shm` files while keeping it on regular files.
        assert_eq!(vm2.open_flags_for_path(Path::new("db.sqlite-shm")), 0);
        assert_eq!(
            vm2.open_flags_for_path(Path::new("db.sqlite")),
            open_flags::FOPEN_DIRECT_IO
        );

        // INIT with ALL supported flags + unknown unsupported bit verifies exact negotiated mask.
        let all_supported = init_flags::FUSE_ASYNC_READ
            | init_flags::FUSE_POSIX_LOCKS
            | init_flags::FUSE_BIG_WRITES
            | init_flags::FUSE_FLOCK_LOCKS
            | init_flags::FUSE_DO_READDIRPLUS
            | init_flags::FUSE_MAX_PAGES
            | init_flags::FUSE_INIT_EXT
            | init_flags::FUSE_DIRECT_IO_ALLOW_MMAP;
        let unknown_bit: u64 = 1_u64 << 29;
        let mut modern_init = Vec::new();
        push_u32(&mut modern_init, FUSE_KERNEL_VERSION);
        push_u32(&mut modern_init, FUSE_KERNEL_MINOR_VERSION);
        push_u32(&mut modern_init, FUSE_MAX_READAHEAD_BYTES);
        push_u32(
            &mut modern_init,
            u32::try_from((all_supported | unknown_bit) & 0xFFFF_FFFF).unwrap(),
        );
        push_u32(
            &mut modern_init,
            u32::try_from(all_supported >> 32).unwrap(),
        );
        let mod_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_INIT, 8, 0, &modern_init))
            .expect("modern init");
        assert_eq!(reply_errno(&mod_rep), 0);
        assert_eq!(
            u32::from_ne_bytes(mod_rep[28..32].try_into().unwrap()),
            u32::try_from(all_supported & 0xFFFF_FFFF).unwrap()
        );
        assert_eq!(
            u32::from_ne_bytes(mod_rep[48..52].try_into().unwrap()),
            u32::try_from(all_supported >> 32).unwrap()
        );
        assert_eq!(
            vm1.open_flags_for_path(Path::new("db.sqlite-shm")),
            open_flags::FOPEN_DIRECT_IO
        );

        // GETATTR on root & unknown ino.
        let ga_root = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_GETATTR, 9, ROOT_INO, &[]))
            .expect("getattr root");
        assert_eq!(reply_errno(&ga_root), 0);
        assert_eq!(u64::from_ne_bytes(ga_root[16..24].try_into().unwrap()), 0); // attr_valid=0
        assert_eq!(
            u32::from_ne_bytes(ga_root[16 + 16 + 80..16 + 16 + 84].try_into().unwrap()),
            4096
        );
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_GETATTR, 10, 999_999, &[]))
                    .expect("getattr missing")
            ),
            -posix_errno::ENOENT
        );

        // CREATE with high mode bits (0o100_640) masks cleanly to 0o640, O_EXCL fails with EEXIST,
        // non-EXCL non-TRUNC preserves data, O_TRUNC clears data.
        let mut cbody = Vec::new();
        push_u32(&mut cbody, 2 | 0o200); // O_RDWR | O_EXCL
        push_u32(&mut cbody, 0o100_640);
        push_u32(&mut cbody, 0);
        push_u32(&mut cbody, 0);
        cbody.extend_from_slice(b"data.bin\0");
        let crep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_CREATE, 11, ROOT_INO, &cbody))
            .expect("create");
        assert_eq!(reply_errno(&crep), 0);
        assert_eq!(crep.len(), 16 + 128 + 16);
        #[cfg(unix)]
        {
            let created_mode = backend.stat_path("data.bin").expect("stat created").mode & 0o777;
            assert_eq!(created_mode, 0o640);
        }
        let data_ino = u64::from_ne_bytes(crep[16..24].try_into().unwrap());
        let fh1 = u64::from_ne_bytes(crep[144..152].try_into().unwrap());
        // Second O_EXCL create fails with EEXIST.
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_CREATE, 12, ROOT_INO, &cbody))
                    .expect("create excl")
            ),
            -posix_errno::EEXIST
        );
        // Write 10 bytes.
        let mut wbody = Vec::new();
        push_u64(&mut wbody, fh1);
        push_u64(&mut wbody, 0);
        push_u32(&mut wbody, 10);
        for _ in 0..5 {
            push_u32(&mut wbody, 0);
        }
        wbody.extend_from_slice(b"0123456789");
        let wrep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_WRITE, 13, data_ino, &wbody))
            .expect("write");
        assert_eq!(reply_errno(&wrep), 0);
        assert_eq!(u32::from_ne_bytes(wrep[16..20].try_into().unwrap()), 10);

        // CREATE without O_EXCL and without O_TRUNC preserves existing bytes.
        let mut cbody_keep = Vec::new();
        push_u32(&mut cbody_keep, 2); // O_RDWR
        push_u32(&mut cbody_keep, 0o644);
        push_u32(&mut cbody_keep, 0);
        push_u32(&mut cbody_keep, 0);
        cbody_keep.extend_from_slice(b"data.bin\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_CREATE,
                    130,
                    ROOT_INO,
                    &cbody_keep
                ))
                .expect("create keep")
            ),
            0
        );
        assert_eq!(backend.read_file("data.bin").expect("keep"), b"0123456789");

        // CREATE with O_TRUNC clears existing bytes.
        backend
            .write_file("trunc_me.bin", b"abcdef")
            .expect("seed trunc");
        let mut cbody_trunc = Vec::new();
        push_u32(&mut cbody_trunc, 2 | 0o1000); // O_RDWR | O_TRUNC
        push_u32(&mut cbody_trunc, 0o644);
        push_u32(&mut cbody_trunc, 0);
        push_u32(&mut cbody_trunc, 0);
        cbody_trunc.extend_from_slice(b"trunc_me.bin\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_CREATE,
                    131,
                    ROOT_INO,
                    &cbody_trunc
                ))
                .expect("create trunc")
            ),
            0
        );
        assert_eq!(backend.read_file("trunc_me.bin").expect("truncated"), b"");
        backend.remove_file("trunc_me.bin").expect("rm trunc");

        // SETATTR: SIZE only -> truncates to 5 without changing mode; MODE only -> masks 0o104_600 -> 0o600;
        // valid=0 -> leaves both unchanged.
        let mut sa_size = vec![0_u8; 88];
        sa_size[0..4].copy_from_slice(&FUSE_SETATTR_SIZE.to_ne_bytes());
        sa_size[16..24].copy_from_slice(&5_u64.to_ne_bytes());
        let sa_size_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_SETATTR,
                14,
                data_ino,
                &sa_size,
            ))
            .expect("setattr size");
        assert_eq!(reply_errno(&sa_size_rep), 0);
        assert_eq!(sa_size_rep.len(), 16 + 104);
        assert_eq!(
            backend.read_file("data.bin").expect("read truncated"),
            b"01234"
        );
        #[cfg(unix)]
        assert_eq!(
            backend.stat_path("data.bin").expect("mode intact").mode & 0o777,
            0o640
        );

        let mut sa_mode = vec![0_u8; 88];
        sa_mode[0..4].copy_from_slice(&FUSE_SETATTR_MODE.to_ne_bytes());
        sa_mode[64..68].copy_from_slice(&0o104_600_u32.to_ne_bytes());
        let sa_mode_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_SETATTR,
                141,
                data_ino,
                &sa_mode,
            ))
            .expect("setattr mode");
        assert_eq!(reply_errno(&sa_mode_rep), 0);
        #[cfg(unix)]
        assert_eq!(
            backend.stat_path("data.bin").expect("mode updated").mode & 0o7777,
            0o600
        );
        assert_eq!(
            backend.read_file("data.bin").expect("size intact"),
            b"01234"
        );

        let sabody = vec![0_u8; 88];
        let sa_noop_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_SETATTR,
                142,
                data_ino,
                &sabody,
            ))
            .expect("setattr noop");
        assert_eq!(reply_errno(&sa_noop_rep), 0);
        assert_eq!(
            backend.read_file("data.bin").expect("noop intact"),
            b"01234"
        );

        // OPEN flag tests: O_RDONLY | O_TRUNC does NOT truncate; O_WRONLY writes cleanly; O_RDWR | O_TRUNC truncates.
        let mut open_rdonly_trunc = Vec::new();
        push_u32(&mut open_rdonly_trunc, 0o1000); // O_RDONLY | O_TRUNC
        push_u32(&mut open_rdonly_trunc, 0);
        let open_rot_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_OPEN,
                143,
                data_ino,
                &open_rdonly_trunc,
            ))
            .expect("open rdonly trunc");
        assert_eq!(reply_errno(&open_rot_rep), 0);
        assert_eq!(open_rot_rep.len(), 32); // header(16) + fuse_open_out(16)
        assert_eq!(
            backend
                .read_file("data.bin")
                .expect("rdonly must not trunc"),
            b"01234"
        );
        let mut open_wronly = Vec::new();
        push_u32(&mut open_wronly, 1); // O_WRONLY
        push_u32(&mut open_wronly, 0);
        let open_wo_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_OPEN,
                144,
                data_ino,
                &open_wronly,
            ))
            .expect("open wronly");
        assert_eq!(reply_errno(&open_wo_rep), 0);
        let fh_wo = u64::from_ne_bytes(open_wo_rep[16..24].try_into().unwrap());
        let mut r_wo = Vec::new();
        push_u64(&mut r_wo, fh_wo);
        push_u64(&mut r_wo, 0);
        push_u32(&mut r_wo, 4);
        assert_ne!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_READ, 145, data_ino, &r_wo))
                    .expect("read on wronly")
            ),
            0
        );
        let mut open_rw_trunc = Vec::new();
        push_u32(&mut open_rw_trunc, 2 | 0o1000); // O_RDWR | O_TRUNC
        push_u32(&mut open_rw_trunc, 0);
        backend.write_file("ot.bin", b"xyz").expect("seed ot");
        let ot_ino = backend.stat_path("ot.bin").expect("stat ot").ino;
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_OPEN,
                    146,
                    ot_ino,
                    &open_rw_trunc
                ))
                .expect("open rw trunc")
            ),
            0
        );
        assert_eq!(backend.read_file("ot.bin").expect("ot truncated"), b"");
        backend.remove_file("ot.bin").expect("rm ot");

        // LSEEK: SEEK_DATA (3), SEEK_HOLE (4), ENXIO past EOF (both DATA & HOLE), invalid whence.
        let mut ls_data = Vec::new();
        push_u64(&mut ls_data, fh1);
        push_u64(&mut ls_data, 2);
        push_u32(&mut ls_data, 3);
        let seek_data_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_LSEEK, 15, data_ino, &ls_data))
            .expect("seek data");
        assert_eq!(reply_errno(&seek_data_rep), 0);
        assert_eq!(
            u64::from_ne_bytes(seek_data_rep[16..24].try_into().unwrap()),
            2
        );

        let mut ls_hole = Vec::new();
        push_u64(&mut ls_hole, fh1);
        push_u64(&mut ls_hole, 4);
        push_u32(&mut ls_hole, 4);
        let seek_hole_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_LSEEK, 16, data_ino, &ls_hole))
            .expect("seek hole");
        assert_eq!(reply_errno(&seek_hole_rep), 0);
        assert_eq!(
            u64::from_ne_bytes(seek_hole_rep[16..24].try_into().unwrap()),
            5
        );

        let mut ls_hole_eof = Vec::new();
        push_u64(&mut ls_hole_eof, fh1);
        push_u64(&mut ls_hole_eof, 5);
        push_u32(&mut ls_hole_eof, 4);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_LSEEK,
                    161,
                    data_ino,
                    &ls_hole_eof
                ))
                .expect("seek hole eof")
            ),
            -posix_errno::ENXIO
        );

        let mut ls_eof = Vec::new();
        push_u64(&mut ls_eof, fh1);
        push_u64(&mut ls_eof, 5);
        push_u32(&mut ls_eof, 3);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_LSEEK, 17, data_ino, &ls_eof))
                    .expect("seek eof")
            ),
            -posix_errno::ENXIO
        );
        let mut ls_bad_w = Vec::new();
        push_u64(&mut ls_bad_w, fh1);
        push_u64(&mut ls_bad_w, 0);
        push_u32(&mut ls_bad_w, 99);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_LSEEK, 18, data_ino, &ls_bad_w))
                    .expect("seek bad whence")
            ),
            -posix_errno::EINVAL
        );

        // Locking across two independent handles (vm1 + vm2): GETLK / SETLK / SETLKW / FLOCK.
        let mut open_rw = Vec::new();
        push_u32(&mut open_rw, 2); // O_RDWR
        push_u32(&mut open_rw, 0);
        let open2_rep = vm2
            .handle_request(&build_fuse_req(opcode::FUSE_OPEN, 19, data_ino, &open_rw))
            .expect("open vm2");
        assert_eq!(reply_errno(&open2_rep), 0);
        let fh2 = u64::from_ne_bytes(open2_rep[16..24].try_into().unwrap());

        let make_lk = |fh: u64, start: u64, end: u64, lk_type: u32, lk_flags: u32| {
            let mut b = Vec::new();
            push_u64(&mut b, fh);
            push_u64(&mut b, 0);
            push_u64(&mut b, start);
            push_u64(&mut b, end);
            push_u32(&mut b, lk_type);
            push_u32(&mut b, 42);
            push_u32(&mut b, lk_flags);
            b
        };
        // Helper that executes a non-blocking FUSE lock request on a scoped worker thread
        // with a 250ms deadline; if a bug/mutant turns GETLK/SETLK/LOCK_NB into a blocking
        // lock, releases `holder_fh` on `holder` (closing its fd so the kernel releases both
        // OFD and flock locks immediately) and panics so the failure is caught in <300ms.
        let run_nonblocking_lock = |target: &LocalPosixFuseSession,
                                    req: Vec<u8>,
                                    holder: &LocalPosixFuseSession,
                                    holder_fh: u64,
                                    label: &str|
         -> Vec<u8> {
            std::thread::scope(|scope| {
                let (tx, rx) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    let _ = tx.send(target.handle_request(&req));
                });
                if let Ok(res) = rx.recv_timeout(std::time::Duration::from_millis(250)) {
                    res.expect(label)
                } else {
                    let mut rel_body = Vec::new();
                    push_u64(&mut rel_body, holder_fh);
                    let _ = holder.handle_request(&build_fuse_req(
                        opcode::FUSE_RELEASE,
                        99_999,
                        data_ino,
                        &rel_body,
                    ));
                    panic!("{label}: non-blocking FUSE lock request unexpectedly blocked");
                }
            })
        };

        // vm1 takes write lock [0, 64]
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(
                    opcode::FUSE_SETLK,
                    20,
                    data_ino,
                    &make_lk(fh1, 0, 64, 1, 0)
                ))
                .expect("setlk wr")
            ),
            0
        );
        let getlk_rep = run_nonblocking_lock(
            &vm2,
            build_fuse_req(opcode::FUSE_GETLK, 21, data_ino, &make_lk(fh2, 0, 64, 1, 0)),
            &vm1,
            fh1,
            "getlk",
        );
        assert_eq!(reply_errno(&getlk_rep), 0);
        #[cfg(target_os = "linux")]
        {
            // On Linux, real OFD lock conflict is detected by vm2 with exact [start, end]!
            assert_eq!(u64::from_ne_bytes(getlk_rep[16..24].try_into().unwrap()), 0);
            assert_eq!(
                u64::from_ne_bytes(getlk_rep[24..32].try_into().unwrap()),
                64
            );
            assert_eq!(
                u32::from_ne_bytes(getlk_rep[32..36].try_into().unwrap()),
                1,
                "F_OFD_GETLK must report conflicting F_WRLCK"
            );
            assert_eq!(
                reply_errno(&run_nonblocking_lock(
                    &vm2,
                    build_fuse_req(opcode::FUSE_SETLK, 22, data_ino, &make_lk(fh2, 0, 64, 1, 0)),
                    &vm1,
                    fh1,
                    "setlk conflict",
                )),
                -posix_errno::EAGAIN
            );
            // Full-file lock using i64::MAX.cast_unsigned() reports out_end == u64::MAX via GETLK!
            assert_eq!(
                reply_errno(
                    &vm1.handle_request(&build_fuse_req(
                        opcode::FUSE_SETLK,
                        221,
                        data_ino,
                        &make_lk(fh1, 0, i64::MAX.cast_unsigned(), 1, 0)
                    ))
                    .expect("setlk full")
                ),
                0
            );
            let getlk_full = run_nonblocking_lock(
                &vm2,
                build_fuse_req(
                    opcode::FUSE_GETLK,
                    222,
                    data_ino,
                    &make_lk(fh2, 100, 200, 1, 0),
                ),
                &vm1,
                fh1,
                "getlk full",
            );
            assert_eq!(reply_errno(&getlk_full), 0);
            assert_eq!(
                u64::from_ne_bytes(getlk_full[24..32].try_into().unwrap()),
                u64::MAX
            );
            // Unlock vm1 -> vm2 now succeeds.
            assert_eq!(
                reply_errno(
                    &vm1.handle_request(&build_fuse_req(
                        opcode::FUSE_SETLK,
                        23,
                        data_ino,
                        &make_lk(fh1, 0, u64::MAX, 2, 0)
                    ))
                    .expect("unlock")
                ),
                0
            );
            assert_eq!(
                reply_errno(&run_nonblocking_lock(
                    &vm2,
                    build_fuse_req(opcode::FUSE_SETLK, 24, data_ino, &make_lk(fh2, 0, 64, 1, 0)),
                    &vm1,
                    fh1,
                    "setlk after unlock",
                )),
                0
            );
            // Release vm2's OFD lock cleanly before exercising flock path.
            assert_eq!(
                reply_errno(
                    &vm2.handle_request(&build_fuse_req(
                        opcode::FUSE_SETLK,
                        240,
                        data_ino,
                        &make_lk(fh2, 0, u64::MAX, 2, 0)
                    ))
                    .expect("unlock vm2 ofd")
                ),
                0
            );
            // Flock path: LOCK_SH (0) shared succeeds on both, LOCK_EX (1) conflicts under SETLK (LOCK_NB),
            // LOCK_UN (2) releases, invalid type returns EINVAL.
            assert_eq!(
                reply_errno(&run_nonblocking_lock(
                    &vm1,
                    build_fuse_req(
                        opcode::FUSE_SETLK,
                        241,
                        data_ino,
                        &make_lk(fh1, 0, 0, 0, FUSE_LK_FLOCK),
                    ),
                    &vm2,
                    fh2,
                    "flock sh 1",
                )),
                0
            );
            assert_eq!(
                reply_errno(&run_nonblocking_lock(
                    &vm2,
                    build_fuse_req(
                        opcode::FUSE_SETLK,
                        242,
                        data_ino,
                        &make_lk(fh2, 0, 0, 0, FUSE_LK_FLOCK),
                    ),
                    &vm1,
                    fh1,
                    "flock sh 2",
                )),
                0
            );
            assert_eq!(
                reply_errno(
                    &vm2.handle_request(&build_fuse_req(
                        opcode::FUSE_SETLK,
                        243,
                        data_ino,
                        &make_lk(fh2, 0, 0, 2, FUSE_LK_FLOCK)
                    ))
                    .expect("flock un 2")
                ),
                0
            );
            assert_eq!(
                reply_errno(&run_nonblocking_lock(
                    &vm1,
                    build_fuse_req(
                        opcode::FUSE_SETLKW,
                        25,
                        data_ino,
                        &make_lk(fh1, 0, 0, 1, FUSE_LK_FLOCK),
                    ),
                    &vm2,
                    fh2,
                    "flock ex",
                )),
                0
            );
            assert_eq!(
                reply_errno(&run_nonblocking_lock(
                    &vm2,
                    build_fuse_req(
                        opcode::FUSE_SETLK,
                        26,
                        data_ino,
                        &make_lk(fh2, 0, 0, 1, FUSE_LK_FLOCK),
                    ),
                    &vm1,
                    fh1,
                    "flock conflict",
                )),
                -posix_errno::EAGAIN
            );
            assert_eq!(
                reply_errno(
                    &vm1.handle_request(&build_fuse_req(
                        opcode::FUSE_SETLK,
                        27,
                        data_ino,
                        &make_lk(fh1, 0, 0, 2, FUSE_LK_FLOCK)
                    ))
                    .expect("flock un")
                ),
                0
            );
            assert_eq!(
                reply_errno(
                    &vm1.handle_request(&build_fuse_req(
                        opcode::FUSE_SETLK,
                        28,
                        data_ino,
                        &make_lk(fh1, 0, 0, 99, FUSE_LK_FLOCK)
                    ))
                    .expect("flock bad type")
                ),
                -posix_errno::EINVAL
            );
        }

        // FLUSH + RELEASE removes fh -> subsequent READ fails with EBADF.
        let mut fh_only = Vec::new();
        push_u64(&mut fh_only, fh2);
        assert_eq!(
            reply_errno(
                &vm2.handle_request(&build_fuse_req(opcode::FUSE_FLUSH, 29, data_ino, &fh_only))
                    .expect("flush")
            ),
            0
        );
        assert_eq!(
            reply_errno(
                &vm2.handle_request(&build_fuse_req(
                    opcode::FUSE_RELEASE,
                    30,
                    data_ino,
                    &fh_only
                ))
                .expect("release")
            ),
            0
        );
        let mut rbad = Vec::new();
        push_u64(&mut rbad, fh2);
        push_u64(&mut rbad, 0);
        push_u32(&mut rbad, 4);
        assert_eq!(
            reply_errno(
                &vm2.handle_request(&build_fuse_req(opcode::FUSE_READ, 31, data_ino, &rbad))
                    .expect("read released")
            ),
            -posix_errno::EBADF
        );

        // RENAME v1 + RENAME2 EXCHANGE (-EOPNOTSUPP) + NOREPLACE collision (-EEXIST).
        let mut rn1 = Vec::new();
        push_u64(&mut rn1, ROOT_INO);
        rn1.extend_from_slice(b"data.bin\0data_v1.bin\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_RENAME, 32, ROOT_INO, &rn1))
                    .expect("rename v1")
            ),
            0
        );
        let mut rn_ex = Vec::new();
        push_u64(&mut rn_ex, ROOT_INO);
        push_u32(&mut rn_ex, FUSE_RENAME_EXCHANGE);
        push_u32(&mut rn_ex, 0);
        rn_ex.extend_from_slice(b"data_v1.bin\0dir_b\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_RENAME2, 33, ROOT_INO, &rn_ex))
                    .expect("rename2 exchange")
            ),
            -posix_errno::EOPNOTSUPP
        );
        let mut rn_nr = Vec::new();
        push_u64(&mut rn_nr, ROOT_INO);
        push_u32(&mut rn_nr, FUSE_RENAME_NOREPLACE);
        push_u32(&mut rn_nr, 0);
        rn_nr.extend_from_slice(b"data_v1.bin\0dir_b\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_RENAME2, 34, ROOT_INO, &rn_nr))
                    .expect("rename2 noreplace")
            ),
            -posix_errno::EEXIST
        );
        // RENAME2 with flags = 0 overwrites an existing target cleanly.
        backend.write_file("ov_src.txt", b"new").expect("ov src");
        backend.write_file("ov_dst.txt", b"old").expect("ov dst");
        let mut rn_ov = Vec::new();
        push_u64(&mut rn_ov, ROOT_INO);
        push_u32(&mut rn_ov, 0);
        push_u32(&mut rn_ov, 0);
        rn_ov.extend_from_slice(b"ov_src.txt\0ov_dst.txt\0");
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_RENAME2, 341, ROOT_INO, &rn_ov))
                    .expect("rename2 overwrite")
            ),
            0
        );
        assert_eq!(backend.read_file("ov_dst.txt").expect("ov read"), b"new");
        backend.remove_file("ov_dst.txt").expect("rm ov");

        // READDIR (non-plus) + READDIRPLUS: verify exact offsets (1, 2, ...), padded lengths,
        // exact max_size boundary (== first_len fits; == first_len + second_len - 1 stops after 1),
        // DT_DIR/DT_REG/DT_LNK, and bad dh.
        backend.write_file("a", b"1").expect("short name a");
        #[cfg(unix)]
        {
            let mut sym = Vec::new();
            sym.extend_from_slice(b"zz_link\0data_v1.bin\0");
            assert_eq!(
                reply_errno(
                    &vm1.handle_request(&build_fuse_req(opcode::FUSE_SYMLINK, 35, ROOT_INO, &sym))
                        .expect("symlink")
                ),
                0
            );
        }
        let od = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_OPENDIR, 36, ROOT_INO, &[]))
            .expect("opendir");
        let dh = u64::from_ne_bytes(od[16..24].try_into().unwrap());
        let mut rd_all = Vec::new();
        push_u64(&mut rd_all, dh);
        push_u64(&mut rd_all, 0);
        push_u32(&mut rd_all, 4096);
        let rd_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_READDIR, 37, ROOT_INO, &rd_all))
            .expect("readdir");
        assert_eq!(reply_errno(&rd_rep), 0);
        let mut entry_lens = Vec::new();
        let mut cursor = 16;
        let mut expected_off = 1_u64;
        let mut saw_dir = false;
        let mut saw_reg = false;
        let mut saw_lnk = false;
        while cursor + 24 <= rd_rep.len() {
            let next_off = u64::from_ne_bytes(rd_rep[cursor + 8..cursor + 16].try_into().unwrap());
            assert_eq!(next_off, expected_off, "readdir next_off must be idx + 1");
            let namelen =
                u32::from_ne_bytes(rd_rep[cursor + 16..cursor + 20].try_into().unwrap()) as usize;
            let dtype = u32::from_ne_bytes(rd_rep[cursor + 20..cursor + 24].try_into().unwrap());
            if dtype == 4 {
                saw_dir = true;
            } else if dtype == 8 {
                saw_reg = true;
            } else if dtype == 10 {
                saw_lnk = true;
            }
            let padded = (24 + namelen + 7) & !7;
            if expected_off == 1 {
                // First sorted entry is `"a"` (len 1 -> raw 25 -> padded 32).
                assert_eq!(namelen, 1);
                assert_eq!(padded, 32);
            }
            entry_lens.push(padded);
            cursor += padded;
            expected_off += 1;
        }
        assert_eq!(cursor, rd_rep.len());
        assert!(saw_dir && saw_reg);
        #[cfg(unix)]
        assert!(saw_lnk);
        assert!(entry_lens.len() >= 2);
        // Exact boundary max_size == first entry len MUST fit entry 1 (kills > vs >= / ==).
        let first_len = u32::try_from(entry_lens[0]).unwrap();
        let second_len = u32::try_from(entry_lens[1]).unwrap();
        let mut rd_exact = Vec::new();
        push_u64(&mut rd_exact, dh);
        push_u64(&mut rd_exact, 0);
        push_u32(&mut rd_exact, first_len);
        let rd_exact_rep = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_READDIR,
                380,
                ROOT_INO,
                &rd_exact,
            ))
            .expect("readdir exact");
        assert_eq!(rd_exact_rep.len(), 16 + entry_lens[0]);
        // max_size == first + second - 1 fits entry 1 only (kills + vs * in out.len() + encoded.len()).
        let mut rd_cap = Vec::new();
        push_u64(&mut rd_cap, dh);
        push_u64(&mut rd_cap, 0);
        push_u32(&mut rd_cap, first_len + second_len - 1);
        let rd_cap_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_READDIR, 38, ROOT_INO, &rd_cap))
            .expect("readdir cap");
        assert_eq!(rd_cap_rep.len(), 16 + entry_lens[0]);
        // READDIRPLUS exact first entry verification (kills encode_zero_ttl_direntplus -> vec![0]/[1]).
        let mut plus_req = Vec::new();
        push_u64(&mut plus_req, dh);
        push_u64(&mut plus_req, 0);
        push_u32(&mut plus_req, 4096);
        let plus_out = vm1
            .handle_request(&build_fuse_req(
                opcode::FUSE_READDIRPLUS,
                381,
                ROOT_INO,
                &plus_req,
            ))
            .expect("readdirplus");
        assert_eq!(reply_errno(&plus_out), 0);
        assert!(plus_out.len() >= 16 + 128 + 32);
        assert_eq!(u64::from_ne_bytes(plus_out[32..40].try_into().unwrap()), 0); // entry_valid=0
        assert_eq!(u64::from_ne_bytes(plus_out[40..48].try_into().unwrap()), 0); // attr_valid=0
        assert_eq!(
            u64::from_ne_bytes(plus_out[16 + 128 + 8..16 + 128 + 16].try_into().unwrap()),
            1
        );
        let mut rd_bad = Vec::new();
        push_u64(&mut rd_bad, 999_999);
        push_u64(&mut rd_bad, 0);
        push_u32(&mut rd_bad, 4096);
        assert_eq!(
            reply_errno(
                &vm1.handle_request(&build_fuse_req(opcode::FUSE_READDIR, 39, ROOT_INO, &rd_bad))
                    .expect("readdir bad dh")
            ),
            -posix_errno::EBADF
        );

        // STATFS exact field assertions.
        let sf_rep = vm1
            .handle_request(&build_fuse_req(opcode::FUSE_STATFS, 40, ROOT_INO, &[]))
            .expect("statfs");
        assert_eq!(reply_errno(&sf_rep), 0);
        assert_eq!(
            u64::from_ne_bytes(sf_rep[16..24].try_into().unwrap()),
            1_048_576
        );
        assert_eq!(u32::from_ne_bytes(sf_rep[56..60].try_into().unwrap()), 4096);
        assert_eq!(u32::from_ne_bytes(sf_rep[60..64].try_into().unwrap()), 255);

        // Read-only session rejects EVERY mutating opcode with -EROFS while allowing O_RDONLY open.
        let mut rdonly_open_body = Vec::new();
        push_u32(&mut rdonly_open_body, 0); // O_RDONLY
        push_u32(&mut rdonly_open_body, 0);
        assert_eq!(
            reply_errno(
                &ro.handle_request(&build_fuse_req(
                    opcode::FUSE_OPEN,
                    41,
                    data_ino,
                    &rdonly_open_body
                ))
                .expect("ro open rdonly")
            ),
            0
        );
        assert_eq!(
            reply_errno(
                &ro.handle_request(&build_fuse_req(opcode::FUSE_OPEN, 42, data_ino, &open_rw))
                    .expect("ro open rdwr")
            ),
            -posix_errno::EROFS
        );
        assert_eq!(
            reply_errno(
                &ro.handle_request(&build_fuse_req(
                    opcode::FUSE_OPEN,
                    421,
                    data_ino,
                    &open_wronly
                ))
                .expect("ro open wronly")
            ),
            -posix_errno::EROFS
        );
        for (op, body) in [
            (opcode::FUSE_WRITE, wbody.as_slice()),
            (opcode::FUSE_SETATTR, sabody.as_slice()),
            (opcode::FUSE_SYMLINK, b"a\0b\0".as_slice()),
            (opcode::FUSE_MKDIR, b"\0\0\0\0\0\0\0\0d\0".as_slice()),
            (opcode::FUSE_UNLINK, b"data_v1.bin\0".as_slice()),
            (opcode::FUSE_RMDIR, b"dir_b\0".as_slice()),
            (opcode::FUSE_RENAME, rn1.as_slice()),
            (opcode::FUSE_LINK, b"\0\0\0\0\0\0\0\0h\0".as_slice()),
        ] {
            assert_eq!(
                reply_errno(
                    &ro.handle_request(&build_fuse_req(op, 43, ROOT_INO, body))
                        .expect("ro mutating")
                ),
                -posix_errno::EROFS,
                "ro opcode {op} must return -EROFS"
            );
        }

        // Verify HostVsockVfsBridge Debug, active_mount_ids, and unregister_mount across both mount maps.
        let bridge = crate::HostVsockVfsBridge::new("sb-bridge-inspect");
        let store = Arc::new(crate::backend::InMemoryObjectStore::new(
            "https://oss.example.com",
            "b1",
        ));
        let cache = Arc::new(
            crate::TenantReadCache::new(crate::cache::VfsCacheConfig::new(root.join("cache-e")))
                .expect("open cache"),
        );
        let cfg = mabox_control::ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "b1".into(),
            ..mabox_control::ObjectStoreMountConfig::default()
        };
        let opts = crate::engine::VfsEngineOptions::new(
            "models",
            "t1",
            "/mnt/models",
            root.join("stage-e"),
            5,
            cfg,
        );
        let engine =
            Arc::new(crate::MaboxVfsEngine::new(opts, store, cache).expect("open vfs engine"));
        bridge.register_mount(3, engine).expect("register engine");
        bridge
            .register_local_posix_mount(7, Arc::clone(&backend), false)
            .expect("register local posix");
        assert_eq!(bridge.active_mount_ids(), vec![3, 7]);
        let dbg = format!("{bridge:?}");
        assert!(dbg.contains("mount_count: 2"), "unexpected Debug: {dbg}");
        assert!(bridge.unregister_mount(3).is_some());
        assert_eq!(bridge.active_mount_ids(), vec![7]);

        let _ = fs::remove_dir_all(&root);
    }
}
