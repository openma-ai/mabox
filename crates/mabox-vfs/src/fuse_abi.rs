//! Pure-Rust Linux FUSE kernel protocol ABI 7.38+ binary codec and request
//! dispatcher (`FuseSession`, zero `libfuse` C dependency, zero `unsafe`).
//!
//! Used both by the Linux host `/dev/fuse` transport ([`crate::HostFuseMount`])
//! and (in Phase 2) by the Firecracker `FUSE-over-vsock` bridge (`port 1028`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::engine::{MaboxVfsEngine, OpenDirCursor, OpenFlags, VfsAttr, VfsDirEntry, VfsStatFs};
use crate::error::posix_errno;

/// Linux FUSE ABI major version.
pub const FUSE_KERNEL_VERSION: u32 = 7;
/// Target FUSE ABI minor version (`7.40` supports Linux 6.9+ `FUSE_PASSTHROUGH`).
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 40;
/// Minimum acceptable FUSE kernel minor version (`7.31` / `7.38+` preferred).
pub const FUSE_MIN_MINOR_VERSION: u32 = 31;
/// Default negotiated `max_write` payload (`1 MiB`).
pub const FUSE_MAX_WRITE_BYTES: u32 = 1024 * 1024;
/// Default negotiated `max_readahead` (`1 MiB`).
pub const FUSE_MAX_READAHEAD_BYTES: u32 = 1024 * 1024;
/// Maximum `fuse_in_header` size (40 bytes).
pub const FUSE_IN_HEADER_LEN: usize = 40;
/// Maximum `fuse_out_header` size (16 bytes).
pub const FUSE_OUT_HEADER_LEN: usize = 16;

/// Linux FUSE opcodes (`linux/fuse.h`).
pub mod opcode {
    pub const FUSE_LOOKUP: u32 = 1;
    pub const FUSE_FORGET: u32 = 2;
    pub const FUSE_GETATTR: u32 = 3;
    pub const FUSE_SETATTR: u32 = 4;
    pub const FUSE_READLINK: u32 = 5;
    pub const FUSE_SYMLINK: u32 = 6;
    pub const FUSE_MKNOD: u32 = 8;
    pub const FUSE_MKDIR: u32 = 9;
    pub const FUSE_UNLINK: u32 = 10;
    pub const FUSE_RMDIR: u32 = 11;
    pub const FUSE_RENAME: u32 = 12;
    pub const FUSE_LINK: u32 = 13;
    pub const FUSE_OPEN: u32 = 14;
    pub const FUSE_READ: u32 = 15;
    pub const FUSE_WRITE: u32 = 16;
    pub const FUSE_STATFS: u32 = 17;
    pub const FUSE_RELEASE: u32 = 18;
    pub const FUSE_FSYNC: u32 = 20;
    pub const FUSE_FLUSH: u32 = 25;
    pub const FUSE_INIT: u32 = 26;
    pub const FUSE_OPENDIR: u32 = 27;
    pub const FUSE_READDIR: u32 = 28;
    pub const FUSE_RELEASEDIR: u32 = 29;
    pub const FUSE_GETLK: u32 = 31;
    pub const FUSE_SETLK: u32 = 32;
    pub const FUSE_SETLKW: u32 = 33;
    pub const FUSE_ACCESS: u32 = 34;
    pub const FUSE_CREATE: u32 = 35;
    pub const FUSE_DESTROY: u32 = 38;
    pub const FUSE_IOCTL: u32 = 39;
    pub const FUSE_BATCH_FORGET: u32 = 42;
    pub const FUSE_READDIRPLUS: u32 = 44;
    pub const FUSE_RENAME2: u32 = 45;
    pub const FUSE_LSEEK: u32 = 46;
}

/// FUSE `INIT` feature flags (`linux/fuse.h`).
pub mod init_flags {
    pub const FUSE_ASYNC_READ: u64 = 1 << 0;
    pub const FUSE_POSIX_LOCKS: u64 = 0x0000_0002;
    pub const FUSE_BIG_WRITES: u64 = 1 << 5;
    pub const FUSE_FLOCK_LOCKS: u64 = 0x0000_0400;
    pub const FUSE_DO_READDIRPLUS: u64 = 1 << 13;
    pub const FUSE_READDIRPLUS_AUTO: u64 = 1 << 14;
    pub const FUSE_MAX_PAGES: u64 = 1 << 22;
    pub const FUSE_INIT_EXT: u64 = 1 << 30;
    /// Linux 6.2+ `FUSE_DIRECT_IO_ALLOW_MMAP` (bit 36 in `flags | (flags2 << 32)`).
    pub const FUSE_DIRECT_IO_ALLOW_MMAP: u64 = 0x0010_0000_0000;
    /// Linux 6.9+ `FUSE_PASSTHROUGH` (bit 37 in `flags | (flags2 << 32)`).
    pub const FUSE_PASSTHROUGH: u64 = 1 << 37;
}

/// FUSE `OPEN` response flags (`include/uapi/linux/fuse.h`).
pub mod open_flags {
    pub const FOPEN_DIRECT_IO: u32 = 0x0000_0001;
    pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;
    pub const FOPEN_NOFLUSH: u32 = 1 << 5;
    pub const FOPEN_PARALLEL_DIRECT_WRITES: u32 = 1 << 6;
    /// Linux 6.9+ `FOPEN_PASSTHROUGH` (must NOT be combined with `FOPEN_KEEP_CACHE`).
    pub const FOPEN_PASSTHROUGH: u32 = 1 << 7;
}

/// Optional platform hook that binds a cached host file path to a Linux 6.9+
/// `FUSE_PASSTHROUGH` `backing_id` via `FUSE_DEV_IOC_BACKING_OPEN` / `CLOSE`.
pub trait PassthroughBinder: Send + Sync {
    /// Registers `path` as a read-only kernel passthrough backing fd and returns its `backing_id`.
    fn open_backing(&self, path: &Path) -> Option<i32>;
    /// Releases a previously registered `backing_id`.
    fn close_backing(&self, backing_id: i32);
}

/// Decoded `fuse_in_header`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
}

impl FuseInHeader {
    /// Parses a 40-byte `fuse_in_header` from native-endian bytes.
    #[must_use]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < FUSE_IN_HEADER_LEN {
            return None;
        }
        Some(Self {
            len: read_u32(buf, 0)?,
            opcode: read_u32(buf, 4)?,
            unique: read_u64(buf, 8)?,
            nodeid: read_u64(buf, 16)?,
            uid: read_u32(buf, 24)?,
            gid: read_u32(buf, 28)?,
            pid: read_u32(buf, 32)?,
            total_extlen: read_u16(buf, 36)?,
        })
    }
}

/// Negotiated session parameters captured after `FUSE_INIT`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FuseNegotiatedCaps {
    pub major: u32,
    pub minor: u32,
    pub readdirplus_enabled: bool,
    pub passthrough_enabled: bool,
    pub max_write: u32,
}

/// Live observability counters for a [`FuseSession`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FuseSessionStats {
    pub passthrough_opens: u64,
    pub passthrough_backing_reuses: u64,
    pub cached_opens: u64,
    pub userspace_reads: u64,
    pub backing_opens: u64,
    pub backing_closes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InodeIoMode {
    Cached { handles: u32 },
    Passthrough { backing_id: i32, handles: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HandleIoMode {
    Cached,
    Passthrough,
}

#[derive(Debug, Default)]
struct SessionHandles {
    /// Per-inode active FUSE IO mode ensuring Linux `fs/fuse/iomode.c` invariants:
    /// - Never mix `FOPEN_PASSTHROUGH` with active cached opens on the same inode.
    /// - Share one identical `backing_id` across concurrent passthrough opens of an inode.
    inode_modes: HashMap<u64, InodeIoMode>,
    /// Active file handles keyed by `fh -> (ino, mode)` for leak-free `RELEASE`/`DESTROY`/`Drop`.
    open_fhs: HashMap<u64, (u64, HandleIoMode)>,
}

type OpenDirEntry = (u64, Arc<Mutex<OpenDirCursor>>);

/// Pure-Rust FUSE ABI 7.38+ request dispatcher backed by [`MaboxVfsEngine`].
pub struct FuseSession {
    engine: Arc<MaboxVfsEngine>,
    passthrough_binder: Option<Arc<dyn PassthroughBinder>>,
    caps: Mutex<FuseNegotiatedCaps>,
    handles: Mutex<SessionHandles>,
    /// Streaming paginated open directory cursors (`dh -> (dir_ino, cursor)`).
    open_dirs: Mutex<HashMap<u64, OpenDirEntry>>,
    next_dh: Mutex<u64>,
    passthrough_opens: AtomicU64,
    passthrough_backing_reuses: AtomicU64,
    cached_opens: AtomicU64,
    userspace_reads: AtomicU64,
    backing_opens: AtomicU64,
    backing_closes: AtomicU64,
}

impl FuseSession {
    /// Creates a new [`FuseSession`] dispatching requests into `engine`.
    #[must_use]
    pub fn new(
        engine: Arc<MaboxVfsEngine>,
        passthrough_binder: Option<Arc<dyn PassthroughBinder>>,
    ) -> Self {
        Self {
            engine,
            passthrough_binder,
            caps: Mutex::new(FuseNegotiatedCaps::default()),
            handles: Mutex::new(SessionHandles::default()),
            open_dirs: Mutex::new(HashMap::new()),
            next_dh: Mutex::new(1),
            passthrough_opens: AtomicU64::new(0),
            passthrough_backing_reuses: AtomicU64::new(0),
            cached_opens: AtomicU64::new(0),
            userspace_reads: AtomicU64::new(0),
            backing_opens: AtomicU64::new(0),
            backing_closes: AtomicU64::new(0),
        }
    }

    /// Returns the most recently negotiated FUSE session capabilities.
    #[must_use]
    pub fn negotiated_caps(&self) -> FuseNegotiatedCaps {
        *self.caps.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a point-in-time snapshot of FUSE session passthrough & read counters.
    #[must_use]
    pub fn stats(&self) -> FuseSessionStats {
        FuseSessionStats {
            passthrough_opens: self.passthrough_opens.load(Ordering::Relaxed),
            passthrough_backing_reuses: self.passthrough_backing_reuses.load(Ordering::Relaxed),
            cached_opens: self.cached_opens.load(Ordering::Relaxed),
            userspace_reads: self.userspace_reads.load(Ordering::Relaxed),
            backing_opens: self.backing_opens.load(Ordering::Relaxed),
            backing_closes: self.backing_closes.load(Ordering::Relaxed),
        }
    }

    fn close_all_session_resources(&self) {
        // Close FUSE_PASSTHROUGH backing fds and unpin them STRICTLY before finalizing handles.
        let (leaked_backings, leaked_fhs): (Vec<(u64, i32)>, Vec<u64>) = {
            let mut guard = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
            let backings = guard
                .inode_modes
                .drain()
                .filter_map(|(ino, mode)| match mode {
                    InodeIoMode::Passthrough { backing_id, .. } => Some((ino, backing_id)),
                    InodeIoMode::Cached { .. } => None,
                })
                .collect();
            let fhs = guard.open_fhs.drain().map(|(fh, _)| fh).collect();
            (backings, fhs)
        };
        for (ino, backing_id) in leaked_backings {
            if let Some(ref binder) = self.passthrough_binder {
                binder.close_backing(backing_id);
                self.backing_closes.fetch_add(1, Ordering::Relaxed);
            }
            self.engine.unpin_backing_fd(ino);
        }
        for fh in leaked_fhs {
            let _ = self.engine.finalize_handle(fh, true);
        }
        let leaked_dir_inos: Vec<u64> = {
            let mut guard = self
                .open_dirs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.drain().map(|(_, (dir_ino, _))| dir_ino).collect()
        };
        for dir_ino in leaked_dir_inos {
            self.engine.unpin_open_handle(dir_ino);
        }
    }

    /// Processes a single raw FUSE kernel request frame and returns the raw
    /// response frame (`None` for fire-and-forget opcodes like `FUSE_FORGET`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn handle_frame(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let Some(hdr) = FuseInHeader::decode(frame) else {
            return Some(encode_error_reply(0, posix_errno::EINVAL));
        };
        let payload_end = usize::try_from(hdr.len)
            .unwrap_or(frame.len())
            .min(frame.len());
        let body = if payload_end > FUSE_IN_HEADER_LEN {
            &frame[FUSE_IN_HEADER_LEN..payload_end]
        } else {
            &[]
        };

        match hdr.opcode {
            opcode::FUSE_FORGET => {
                self.handle_forget(hdr.nodeid, body);
                None
            }
            opcode::FUSE_BATCH_FORGET => {
                self.handle_batch_forget(body);
                None
            }
            opcode::FUSE_INIT => Some(self.handle_init(hdr.unique, body)),
            opcode::FUSE_DESTROY => {
                self.close_all_session_resources();
                Some(encode_ok_reply(hdr.unique, &[]))
            }
            opcode::FUSE_ACCESS => Some(encode_ok_reply(hdr.unique, &[])),
            opcode::FUSE_LOOKUP => Some(self.handle_lookup(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_GETATTR => Some(self.handle_getattr(hdr.unique, hdr.nodeid)),
            opcode::FUSE_SETATTR => Some(self.handle_setattr(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_MKDIR => Some(self.handle_mkdir(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_MKNOD => Some(self.handle_mknod(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_UNLINK => Some(self.handle_unlink(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_RMDIR => Some(self.handle_rmdir(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_RENAME | opcode::FUSE_RENAME2 => {
                Some(self.handle_rename(hdr.unique, hdr.opcode, hdr.nodeid, body))
            }
            opcode::FUSE_OPEN => Some(self.handle_open(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_CREATE => Some(self.handle_create(hdr.unique, hdr.nodeid, body)),
            opcode::FUSE_READ => Some(self.handle_read(hdr.unique, body)),
            opcode::FUSE_WRITE => Some(self.handle_write(hdr.unique, body)),
            opcode::FUSE_FLUSH | opcode::FUSE_FSYNC => Some(self.handle_flush(hdr.unique, body)),
            opcode::FUSE_RELEASE => Some(self.handle_release(hdr.unique, body)),
            opcode::FUSE_OPENDIR => Some(self.handle_opendir(hdr.unique, hdr.nodeid)),
            opcode::FUSE_READDIR => Some(self.handle_readdir(hdr.unique, body, false)),
            opcode::FUSE_READDIRPLUS => Some(self.handle_readdir(hdr.unique, body, true)),
            opcode::FUSE_RELEASEDIR => Some(self.handle_releasedir(hdr.unique, body)),
            opcode::FUSE_STATFS => Some(self.handle_statfs(hdr.unique)),
            // Explicitly block high-risk / unsupported opcodes (`IOCTL`, `LSEEK`).
            opcode::FUSE_IOCTL | opcode::FUSE_LSEEK => {
                Some(encode_error_reply(hdr.unique, posix_errno::EOPNOTSUPP))
            }
            // Per Linux FUSE ABI, unimplemented optional opcodes (e.g., Linux 6.2+
            // `FUSE_STATX` = 52, `FUSE_GETXATTR` = 22) must return `-ENOSYS` so the
            // kernel sets `fc->no_*` and transparently falls back (e.g. to `FUSE_GETATTR`).
            _ => Some(encode_error_reply(hdr.unique, posix_errno::ENOSYS)),
        }
    }

    fn handle_init(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(major) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(minor) = read_u32(body, 4) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let max_readahead = read_u32(body, 8).unwrap_or(FUSE_MAX_READAHEAD_BYTES);
        let flags_lo = u64::from(read_u32(body, 12).unwrap_or(0));
        let flags_hi = if (flags_lo & init_flags::FUSE_INIT_EXT) != 0 && body.len() >= 20 {
            u64::from(read_u32(body, 16).unwrap_or(0))
        } else {
            0
        };
        let kernel_flags = flags_lo | (flags_hi << 32);

        if major != FUSE_KERNEL_VERSION {
            return encode_error_reply(unique, posix_errno::EOPNOTSUPP);
        }

        let mut want = init_flags::FUSE_ASYNC_READ
            | init_flags::FUSE_BIG_WRITES
            | init_flags::FUSE_DO_READDIRPLUS
            | init_flags::FUSE_READDIRPLUS_AUTO
            | init_flags::FUSE_MAX_PAGES
            | init_flags::FUSE_INIT_EXT;
        if self.passthrough_binder.is_some() {
            want |= init_flags::FUSE_PASSTHROUGH;
        }
        let negotiated = kernel_flags & want;
        let negotiated_minor = minor.min(FUSE_KERNEL_MINOR_VERSION);
        let passthrough_enabled = (negotiated & init_flags::FUSE_PASSTHROUGH) != 0;

        *self.caps.lock().unwrap_or_else(PoisonError::into_inner) = FuseNegotiatedCaps {
            major,
            minor: negotiated_minor,
            readdirplus_enabled: (negotiated & init_flags::FUSE_DO_READDIRPLUS) != 0,
            passthrough_enabled,
            max_write: FUSE_MAX_WRITE_BYTES,
        };

        // `struct fuse_init_out` (64 bytes for ABI 7.36+).
        let mut out = Vec::with_capacity(64);
        push_u32(&mut out, FUSE_KERNEL_VERSION);
        push_u32(&mut out, negotiated_minor);
        push_u32(&mut out, max_readahead.min(FUSE_MAX_READAHEAD_BYTES));
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut out, (negotiated & 0xffff_ffff) as u32);
        push_u16(&mut out, 64); // max_background
        push_u16(&mut out, 48); // congestion_threshold
        push_u32(&mut out, FUSE_MAX_WRITE_BYTES);
        push_u32(&mut out, 1); // time_gran
        push_u16(&mut out, 256); // max_pages (1 MiB / 4 KiB)
        push_u16(&mut out, 0); // map_alignment
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut out, (negotiated >> 32) as u32); // flags2
        push_u32(&mut out, if passthrough_enabled { 2 } else { 0 }); // max_stack_depth
        push_u16(&mut out, 0); // request_timeout
        push_u16(&mut out, 0); // unused
        for _ in 0..5 {
            push_u32(&mut out, 0); // unused[5] (pads to 64 bytes total)
        }
        encode_ok_reply(unique, &out)
    }

    fn handle_forget(&self, nodeid: u64, body: &[u8]) {
        // struct fuse_forget_in { uint64_t nlookup; }
        if let Some(nlookup) = read_u64(body, 0) {
            self.engine.forget(nodeid, nlookup);
        }
    }

    fn handle_batch_forget(&self, body: &[u8]) {
        // struct fuse_batch_forget_in { uint32_t count; uint32_t dummy; }
        // followed by count * struct fuse_forget_one { uint64_t nodeid; uint64_t nlookup; }
        let Some(count) = read_u32(body, 0) else {
            return;
        };
        let available = body.len().saturating_sub(8) / 16;
        let to_read = (count as usize).min(available);
        if to_read == 0 {
            return;
        }
        let mut items = Vec::with_capacity(to_read);
        for i in 0..to_read {
            let off = 8 + i * 16;
            if let (Some(nodeid), Some(nlookup)) = (read_u64(body, off), read_u64(body, off + 8)) {
                items.push((nodeid, nlookup));
            }
        }
        self.engine.batch_forget(&items);
    }

    fn handle_lookup(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        let Some(name) = parse_cstr(body) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        match self.engine.lookup(parent_ino, name) {
            Ok(attr) => {
                self.engine.inc_nlookup(attr.ino, 1);
                encode_ok_reply(unique, &encode_entry_out(&attr))
            }
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_getattr(&self, unique: u64, ino: u64) -> Vec<u8> {
        match self.engine.getattr(ino) {
            Ok(attr) => encode_ok_reply(unique, &encode_attr_out(&attr)),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_setattr(&self, unique: u64, ino: u64, body: &[u8]) -> Vec<u8> {
        const FATTR_SIZE: u32 = 1 << 3;
        let Some(valid) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        if (valid & FATTR_SIZE) != 0 {
            let new_size = read_u64(body, 16).unwrap_or(0);
            if new_size != 0 {
                // Non-zero truncate on existing OSS object is an in-place random write -> EOPNOTSUPP.
                return encode_error_reply(unique, posix_errno::EOPNOTSUPP);
            }
            let Ok(rel_path) = self.engine.path_for_inode(ino) else {
                return encode_error_reply(unique, posix_errno::ENOENT);
            };
            match self.engine.open_file(
                &rel_path,
                OpenFlags {
                    read: false,
                    write: true,
                    create: false,
                    truncate: true,
                    append: false,
                    exclusive: false,
                },
            ) {
                Ok(opened) => {
                    if let Err(err) = self.engine.finalize_handle(opened.fh, true) {
                        return encode_error_reply(unique, err.errno());
                    }
                    return encode_ok_reply(unique, &encode_attr_out(&opened.attr));
                }
                Err(err) => return encode_error_reply(unique, err.errno()),
            }
        }
        self.handle_getattr(unique, ino)
    }

    fn handle_mkdir(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        // fuse_mkdir_in: mode(4) + umask(4) followed by NUL-terminated name.
        if body.len() <= 8 {
            return encode_error_reply(unique, posix_errno::EINVAL);
        }
        let Some(name) = parse_cstr(&body[8..]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(parent_rel) = self.engine.path_for_inode(parent_ino) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let target = if parent_rel.is_empty() {
            name.to_owned()
        } else {
            format!("{parent_rel}/{name}")
        };
        match self.engine.mkdir(&target) {
            Ok(attr) => {
                self.engine.inc_nlookup(attr.ino, 1);
                encode_ok_reply(unique, &encode_entry_out(&attr))
            }
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_mknod(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        // fuse_mknod_in: mode(4) + rdev(4) + umask(4) + padding(4) + name.
        if body.len() <= 16 {
            return encode_error_reply(unique, posix_errno::EINVAL);
        }
        let Some(mode) = read_u32(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(name) = parse_cstr(&body[16..]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(parent_rel) = self.engine.path_for_inode(parent_ino) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let target = if parent_rel.is_empty() {
            name.to_owned()
        } else {
            format!("{parent_rel}/{name}")
        };
        match self.engine.mknod(&target, mode) {
            Ok(attr) => {
                self.engine.inc_nlookup(attr.ino, 1);
                encode_ok_reply(unique, &encode_entry_out(&attr))
            }
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_unlink(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        let Some(name) = parse_cstr(body) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(parent_rel) = self.engine.path_for_inode(parent_ino) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let target = if parent_rel.is_empty() {
            name.to_owned()
        } else {
            format!("{parent_rel}/{name}")
        };
        match self.engine.unlink(&target) {
            Ok(()) => encode_ok_reply(unique, &[]),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_rmdir(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        let Some(name) = parse_cstr(body) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(parent_rel) = self.engine.path_for_inode(parent_ino) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let target = if parent_rel.is_empty() {
            name.to_owned()
        } else {
            format!("{parent_rel}/{name}")
        };
        match self.engine.rmdir(&target) {
            Ok(()) => encode_ok_reply(unique, &[]),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_rename(&self, unique: u64, op: u32, old_parent_ino: u64, body: &[u8]) -> Vec<u8> {
        let header_size = if op == opcode::FUSE_RENAME2 { 16 } else { 8 };
        if body.len() <= header_size {
            return encode_error_reply(unique, posix_errno::EINVAL);
        }
        let Some(new_parent_ino) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let names = &body[header_size..];
        let Some(nul_pos) = names.iter().position(|&b| b == 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(old_name) = std::str::from_utf8(&names[..nul_pos]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Some(new_name) = parse_cstr(&names[nul_pos + 1..]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let (Ok(old_parent), Ok(new_parent)) = (
            self.engine.path_for_inode(old_parent_ino),
            self.engine.path_for_inode(new_parent_ino),
        ) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let src = if old_parent.is_empty() {
            old_name.to_owned()
        } else {
            format!("{old_parent}/{old_name}")
        };
        let dst = if new_parent.is_empty() {
            new_name.to_owned()
        } else {
            format!("{new_parent}/{new_name}")
        };
        match self.engine.rename(&src, &dst) {
            Ok(()) => encode_ok_reply(unique, &[]),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_open(&self, unique: u64, ino: u64, body: &[u8]) -> Vec<u8> {
        let raw_flags = read_u32(body, 0).unwrap_or(0);
        let Ok(rel_path) = self.engine.path_for_inode(ino) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let flags = OpenFlags::from_posix(raw_flags);
        let opened = match self.engine.open_file(&rel_path, flags) {
            Ok(opened) => opened,
            Err(err) => return encode_error_reply(unique, err.errno()),
        };

        let target_ino = opened.attr.ino;
        let negotiated_pt = self
            .caps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .passthrough_enabled;

        // Hold `self.handles` across mode selection and `open_backing` so Linux
        // `fs/fuse/iomode.c` per-inode invariants hold atomically:
        // - Active Passthrough inode -> concurrent read-only opens reuse the exact
        //   same `backing_id` with `FOPEN_PASSTHROUGH`; write opens return `-EBUSY`.
        // - Active Cached inode -> concurrent opens stay cached (`FOPEN_KEEP_CACHE`).
        let (resp_flags, final_backing_id) = {
            let mut guard = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.inode_modes.get_mut(&target_ino) {
                Some(InodeIoMode::Passthrough {
                    backing_id,
                    handles,
                }) => {
                    if flags.write {
                        drop(guard);
                        let _ = self.engine.finalize_handle(opened.fh, true);
                        return encode_error_reply(unique, posix_errno::EBUSY);
                    }
                    let shared_id = *backing_id;
                    *handles = handles.saturating_add(1);
                    guard
                        .open_fhs
                        .insert(opened.fh, (target_ino, HandleIoMode::Passthrough));
                    self.passthrough_opens.fetch_add(1, Ordering::Relaxed);
                    self.passthrough_backing_reuses
                        .fetch_add(1, Ordering::Relaxed);
                    (open_flags::FOPEN_PASSTHROUGH, shared_id)
                }
                Some(InodeIoMode::Cached { handles }) => {
                    *handles = handles.saturating_add(1);
                    guard
                        .open_fhs
                        .insert(opened.fh, (target_ino, HandleIoMode::Cached));
                    self.cached_opens.fetch_add(1, Ordering::Relaxed);
                    (open_flags::FOPEN_KEEP_CACHE, 0)
                }
                None => {
                    let pt_id = if negotiated_pt
                        && !flags.write
                        && let Some(ref backing_path) = opened.passthrough_backing_path
                        && let Some(ref binder) = self.passthrough_binder
                        && let Some(id) = binder.open_backing(backing_path)
                    {
                        if self.engine.pin_backing_fd(target_ino).is_ok() {
                            Some(id)
                        } else {
                            binder.close_backing(id);
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(id) = pt_id {
                        guard.inode_modes.insert(
                            target_ino,
                            InodeIoMode::Passthrough {
                                backing_id: id,
                                handles: 1,
                            },
                        );
                        guard
                            .open_fhs
                            .insert(opened.fh, (target_ino, HandleIoMode::Passthrough));
                        self.backing_opens.fetch_add(1, Ordering::Relaxed);
                        self.passthrough_opens.fetch_add(1, Ordering::Relaxed);
                        // Linux `fs/fuse/iomode.c` strictly forbids combining
                        // `FOPEN_KEEP_CACHE` with `FOPEN_PASSTHROUGH`.
                        (open_flags::FOPEN_PASSTHROUGH, id)
                    } else {
                        guard
                            .inode_modes
                            .insert(target_ino, InodeIoMode::Cached { handles: 1 });
                        guard
                            .open_fhs
                            .insert(opened.fh, (target_ino, HandleIoMode::Cached));
                        self.cached_opens.fetch_add(1, Ordering::Relaxed);
                        (open_flags::FOPEN_KEEP_CACHE, 0)
                    }
                }
            }
        };

        encode_ok_reply(
            unique,
            &encode_open_out(opened.fh, resp_flags, final_backing_id),
        )
    }

    fn handle_create(&self, unique: u64, parent_ino: u64, body: &[u8]) -> Vec<u8> {
        // fuse_create_in: flags(4) + mode(4) + umask(4) + open_flags(4) + name.
        if body.len() <= 16 {
            return encode_error_reply(unique, posix_errno::EINVAL);
        }
        let raw_flags = read_u32(body, 0).unwrap_or(0);
        let Some(name) = parse_cstr(&body[16..]) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let Ok(parent_rel) = self.engine.path_for_inode(parent_ino) else {
            return encode_error_reply(unique, posix_errno::ENOENT);
        };
        let target = if parent_rel.is_empty() {
            name.to_owned()
        } else {
            format!("{parent_rel}/{name}")
        };
        let mut flags = OpenFlags::from_posix(raw_flags);
        flags.create = true;
        flags.write = true;
        match self.engine.open_file(&target, flags) {
            Ok(opened) => {
                self.engine.inc_nlookup(opened.attr.ino, 1);
                {
                    let mut guard = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
                    let next_handles = match guard.inode_modes.get(&opened.attr.ino) {
                        Some(InodeIoMode::Cached { handles }) => handles.saturating_add(1),
                        _ => 1,
                    };
                    guard.inode_modes.insert(
                        opened.attr.ino,
                        InodeIoMode::Cached {
                            handles: next_handles,
                        },
                    );
                    guard
                        .open_fhs
                        .insert(opened.fh, (opened.attr.ino, HandleIoMode::Cached));
                }
                self.cached_opens.fetch_add(1, Ordering::Relaxed);
                let mut payload = encode_entry_out(&opened.attr);
                payload.extend_from_slice(&encode_open_out(opened.fh, 0, 0));
                encode_ok_reply(unique, &payload)
            }
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_read(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        // fuse_read_in: fh(8) + offset(8) + size(4) ...
        let (Some(fh), Some(offset), Some(size)) =
            (read_u64(body, 0), read_u64(body, 8), read_u32(body, 16))
        else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        self.userspace_reads.fetch_add(1, Ordering::Relaxed);
        // Cap single FUSE read replies to `FUSE_MAX_READAHEAD_BYTES` (1 MiB) so
        // untrusted guests over FUSE-over-vsock cannot trigger unbounded host
        // allocations or exceed `MAX_VFS_VSOCK_FRAME_BYTES` (2 MiB).
        let capped_size = (size as usize).min(FUSE_MAX_READAHEAD_BYTES as usize);
        match self.engine.read(fh, offset, capped_size) {
            Ok(bytes) => encode_ok_reply(unique, &bytes),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_write(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        // fuse_write_in (40 bytes): fh(8) + offset(8) + size(4) + write_flags(4) + lock_owner(8) + flags(4) + padding(4)
        const WRITE_IN_LEN: usize = 40;
        if body.len() < WRITE_IN_LEN {
            return encode_error_reply(unique, posix_errno::EINVAL);
        }
        let (Some(fh), Some(offset), Some(size)) =
            (read_u64(body, 0), read_u64(body, 8), read_u32(body, 16))
        else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let end = WRITE_IN_LEN.saturating_add(size as usize).min(body.len());
        let data = &body[WRITE_IN_LEN..end];
        match self.engine.write(fh, offset, data) {
            Ok(written) => {
                let mut out = Vec::with_capacity(8);
                push_u32(&mut out, u32::try_from(written).unwrap_or(u32::MAX));
                push_u32(&mut out, 0);
                encode_ok_reply(unique, &out)
            }
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_flush(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        match self.engine.finalize_handle(fh, false) {
            Ok(()) => encode_ok_reply(unique, &[]),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_release(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some(fh) = read_u64(body, 0) else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let closing_backing: Option<(u64, i32)> = {
            let mut guard = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((ino, _handle_mode)) = guard.open_fhs.remove(&fh) {
                match guard.inode_modes.get_mut(&ino) {
                    Some(InodeIoMode::Passthrough {
                        backing_id,
                        handles,
                    }) => {
                        *handles = handles.saturating_sub(1);
                        if *handles == 0 {
                            let id = *backing_id;
                            guard.inode_modes.remove(&ino);
                            Some((ino, id))
                        } else {
                            None
                        }
                    }
                    Some(InodeIoMode::Cached { handles }) => {
                        *handles = handles.saturating_sub(1);
                        if *handles == 0 {
                            guard.inode_modes.remove(&ino);
                        }
                        None
                    }
                    None => None,
                }
            } else {
                None
            }
        };
        if let Some((ino, backing_id)) = closing_backing {
            if let Some(ref binder) = self.passthrough_binder {
                binder.close_backing(backing_id);
                self.backing_closes.fetch_add(1, Ordering::Relaxed);
            }
            self.engine.unpin_backing_fd(ino);
        }
        match self.engine.finalize_handle(fh, true) {
            Ok(()) => encode_ok_reply(unique, &[]),
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_opendir(&self, unique: u64, ino: u64) -> Vec<u8> {
        match self.engine.open_dir_cursor(ino) {
            Ok(cursor) => {
                let _ = self.engine.pin_open_handle(ino);
                let dh = {
                    let mut next = self.next_dh.lock().unwrap_or_else(PoisonError::into_inner);
                    let id = *next;
                    *next = next.saturating_add(1);
                    id
                };
                self.open_dirs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(dh, (ino, Arc::new(Mutex::new(cursor))));
                encode_ok_reply(unique, &encode_open_out(dh, 0, 0))
            }
            Err(err) => encode_error_reply(unique, err.errno()),
        }
    }

    fn handle_readdir(&self, unique: u64, body: &[u8], plus: bool) -> Vec<u8> {
        let (Some(dh), Some(offset), Some(max_size)) =
            (read_u64(body, 0), read_u64(body, 8), read_u32(body, 16))
        else {
            return encode_error_reply(unique, posix_errno::EINVAL);
        };
        let cursor_arc = {
            let guard = self
                .open_dirs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get(&dh).map(|(_, c)| Arc::clone(c))
        };
        let Some(cursor_arc) = cursor_arc else {
            return encode_ok_reply(unique, &[]);
        };
        let cap = (max_size as usize).min(FUSE_MAX_READAHEAD_BYTES as usize);
        let Ok(mut idx) = usize::try_from(offset) else {
            return encode_ok_reply(unique, &[]);
        };
        let mut cursor = cursor_arc.lock().unwrap_or_else(PoisonError::into_inner);
        let parent_rel = cursor.rel_path().to_owned();
        let mut out = Vec::new();
        loop {
            let entry = match self.engine.read_dir_cursor_entry(&mut cursor, idx) {
                Ok(Some(e)) => e.clone(),
                Ok(None) => break,
                Err(err) => {
                    if out.is_empty() {
                        return encode_error_reply(unique, err.errno());
                    }
                    break;
                }
            };
            let wire_len = if plus {
                direntplus_wire_len(entry.name.len())
            } else {
                dirent_wire_len(entry.name.len())
            };
            if out.len().saturating_add(wire_len) > cap {
                break;
            }
            let ino = if plus {
                // FUSE_READDIRPLUS allocates/ensures a real inode and increments
                // kernel nlookup STRICTLY for entries actually serialized into `out`.
                match self.engine.ensure_child_inode_with_nlookup(
                    &parent_rel,
                    &entry.name,
                    entry.is_dir,
                ) {
                    Ok(ino) => ino,
                    Err(err) => {
                        if out.is_empty() {
                            return encode_error_reply(unique, err.errno());
                        }
                        break;
                    }
                }
            } else {
                // Plain FUSE_READDIR avoids inode table pressure for uncached entries.
                self.engine
                    .readdir_ino_without_alloc(&parent_rel, &entry.name)
            };
            let next_off = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            let dir_entry = VfsDirEntry {
                ino,
                name: entry.name,
                is_dir: entry.is_dir,
                size_bytes: entry.size_bytes,
                mode: entry.mode,
            };
            let encoded = if plus {
                encode_direntplus(&dir_entry, next_off)
            } else {
                encode_dirent(&dir_entry, next_off)
            };
            out.extend_from_slice(&encoded);
            idx = idx.saturating_add(1);
        }
        encode_ok_reply(unique, &out)
    }

    fn handle_releasedir(&self, unique: u64, body: &[u8]) -> Vec<u8> {
        if let Some(dh) = read_u64(body, 0)
            && let Some((dir_ino, _)) = self
                .open_dirs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&dh)
        {
            self.engine.unpin_open_handle(dir_ino);
        }
        encode_ok_reply(unique, &[])
    }

    fn handle_statfs(&self, unique: u64) -> Vec<u8> {
        let sf = self.engine.statfs();
        encode_ok_reply(unique, &encode_statfs_out(sf))
    }
}

impl Drop for FuseSession {
    fn drop(&mut self) {
        self.close_all_session_resources();
    }
}

/// Encodes a successful `fuse_out_header` + payload.
#[must_use]
pub fn encode_ok_reply(unique: u64, payload: &[u8]) -> Vec<u8> {
    let total_len = u32::try_from(FUSE_OUT_HEADER_LEN + payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN + payload.len());
    push_u32(&mut out, total_len);
    push_i32(&mut out, 0);
    push_u64(&mut out, unique);
    out.extend_from_slice(payload);
    out
}

/// Encodes a negative-errno `fuse_out_header`.
#[must_use]
pub fn encode_error_reply(unique: u64, positive_errno: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN);
    push_u32(&mut out, u32::try_from(FUSE_OUT_HEADER_LEN).unwrap_or(16));
    push_i32(&mut out, -positive_errno.abs());
    push_u64(&mut out, unique);
    out
}

fn encode_fuse_attr(attr: &VfsAttr) -> Vec<u8> {
    // `struct fuse_attr` (88 bytes).
    let mut out = Vec::with_capacity(88);
    push_u64(&mut out, attr.ino);
    push_u64(&mut out, attr.size);
    push_u64(&mut out, attr.size.div_ceil(512)); // blocks
    push_u64(&mut out, attr.mtime_secs); // atime
    push_u64(&mut out, attr.mtime_secs); // mtime
    push_u64(&mut out, attr.mtime_secs); // ctime
    push_u32(&mut out, 0); // atimensec
    push_u32(&mut out, 0); // mtimensec
    push_u32(&mut out, 0); // ctimensec
    push_u32(&mut out, attr.mode);
    push_u32(&mut out, attr.nlink);
    push_u32(&mut out, 0); // uid
    push_u32(&mut out, 0); // gid
    push_u32(&mut out, 0); // rdev
    push_u32(&mut out, 4096); // blksize
    push_u32(&mut out, 0); // flags
    out
}

fn encode_entry_out(attr: &VfsAttr) -> Vec<u8> {
    // `struct fuse_entry_out`: 40-byte header + 88-byte fuse_attr = 128 bytes.
    let mut out = Vec::with_capacity(128);
    push_u64(&mut out, attr.ino);
    push_u64(&mut out, 1); // generation
    push_u64(&mut out, 5); // entry_valid (secs)
    push_u64(&mut out, 5); // attr_valid (secs)
    push_u32(&mut out, 0); // entry_valid_nsec
    push_u32(&mut out, 0); // attr_valid_nsec
    out.extend_from_slice(&encode_fuse_attr(attr));
    out
}

fn encode_attr_out(attr: &VfsAttr) -> Vec<u8> {
    // `struct fuse_attr_out`: 16-byte header + 88-byte fuse_attr = 104 bytes.
    let mut out = Vec::with_capacity(104);
    push_u64(&mut out, 5); // attr_valid (secs)
    push_u32(&mut out, 0); // attr_valid_nsec
    push_u32(&mut out, 0); // dummy
    out.extend_from_slice(&encode_fuse_attr(attr));
    out
}

fn encode_open_out(fh: u64, flags: u32, backing_id: i32) -> Vec<u8> {
    // `struct fuse_open_out` (16 bytes): fh(8) + open_flags(4) + backing_id(4).
    let mut out = Vec::with_capacity(16);
    push_u64(&mut out, fh);
    push_u32(&mut out, flags);
    push_i32(&mut out, backing_id);
    out
}

const fn dirent_wire_len(name_len: usize) -> usize {
    let raw_len = 24 + name_len;
    (raw_len + 7) & !7
}

const fn direntplus_wire_len(name_len: usize) -> usize {
    128 + dirent_wire_len(name_len)
}

fn encode_dirent(entry: &VfsDirEntry, next_off: u64) -> Vec<u8> {
    // `struct fuse_dirent` (24-byte header + name + 8-byte alignment padding).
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
    // DT_DIR = 4, DT_REG = 8
    push_u32(&mut out, if entry.is_dir { 4 } else { 8 });
    out.extend_from_slice(name_bytes);
    out.resize(padded_len, 0);
    out
}

fn encode_direntplus(entry: &VfsDirEntry, next_off: u64) -> Vec<u8> {
    // `struct fuse_direntplus`: fuse_entry_out (128) + fuse_dirent.
    let attr = VfsAttr {
        ino: entry.ino,
        size: entry.size_bytes,
        is_dir: entry.is_dir,
        mode: entry.mode,
        nlink: if entry.is_dir { 2 } else { 1 },
        mtime_secs: 0,
        etag: None,
    };
    let mut out = encode_entry_out(&attr);
    out.extend_from_slice(&encode_dirent(entry, next_off));
    out
}

fn encode_statfs_out(sf: VfsStatFs) -> Vec<u8> {
    // `struct fuse_statfs_out` = `struct fuse_kstatfs` (80 bytes).
    let mut out = Vec::with_capacity(80);
    push_u64(&mut out, sf.blocks);
    push_u64(&mut out, sf.bfree);
    push_u64(&mut out, sf.bavail);
    push_u64(&mut out, sf.files);
    push_u64(&mut out, sf.ffree);
    push_u32(&mut out, sf.bsize);
    push_u32(&mut out, sf.namelen);
    push_u32(&mut out, sf.bsize); // frsize
    push_u32(&mut out, 0); // padding
    for _ in 0..6 {
        push_u32(&mut out, 0); // spare[6]
    }
    out
}

fn parse_cstr(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..nul]).ok()
}

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_ne_bytes(slice))
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(slice))
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_ne_bytes(slice))
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_ne_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_ne_bytes());
}

fn push_i32(buf: &mut Vec<u8>, v: i32) {
    buf.extend_from_slice(&v.to_ne_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_ne_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryObjectStore;
    use crate::cache::{TenantReadCache, VfsCacheConfig};
    use crate::engine::{ROOT_INO, VfsEngineOptions};
    use mabox_control::{ObjectStoreMountConfig, ObjectStorePermissions};
    use std::fs;
    use std::sync::atomic::{AtomicI32, Ordering};

    fn make_req(op: u32, unique: u64, nodeid: u64, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(FUSE_IN_HEADER_LEN + payload.len()).unwrap();
        let mut buf = Vec::with_capacity(len as usize);
        push_u32(&mut buf, len);
        push_u32(&mut buf, op);
        push_u64(&mut buf, unique);
        push_u64(&mut buf, nodeid);
        push_u32(&mut buf, 0);
        push_u32(&mut buf, 0);
        push_u32(&mut buf, 1);
        push_u16(&mut buf, 0);
        push_u16(&mut buf, 0);
        buf.extend_from_slice(payload);
        buf
    }

    struct MockPassthroughBinder(AtomicI32);
    impl PassthroughBinder for MockPassthroughBinder {
        fn open_backing(&self, _path: &Path) -> Option<i32> {
            Some(self.0.fetch_add(1, Ordering::SeqCst))
        }
        fn close_backing(&self, _backing_id: i32) {}
    }

    #[test]
    fn fuse_abi_7_40_init_lookup_read_readdirplus_passthrough_and_ioctl_block() {
        let root = std::env::temp_dir().join(format!("mabox-vfs-fuse-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b1"));
        store.seed_object("hello.txt", b"world!".to_vec());
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "b1".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                ..ObjectStorePermissions::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let opts = VfsEngineOptions::new("m1", "t1", "/mnt/oss", root.join("stage"), 1, cfg);
        let engine = Arc::new(MaboxVfsEngine::new(opts, store, cache).unwrap());
        let binder = Arc::new(MockPassthroughBinder(AtomicI32::new(77)));
        let session = FuseSession::new(engine.clone(), Some(binder));

        // 1) FUSE_INIT negotiates 7.40 + READDIRPLUS + PASSTHROUGH.
        let mut init_body = Vec::new();
        push_u32(&mut init_body, 7);
        push_u32(&mut init_body, 40);
        push_u32(&mut init_body, 1024 * 1024);
        let flags = init_flags::FUSE_ASYNC_READ
            | init_flags::FUSE_DO_READDIRPLUS
            | init_flags::FUSE_INIT_EXT
            | init_flags::FUSE_PASSTHROUGH;
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags & 0xffff_ffff) as u32);
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags >> 32) as u32);
        let reply = session
            .handle_frame(&make_req(opcode::FUSE_INIT, 1, 0, &init_body))
            .unwrap();
        assert_eq!(read_u32(&reply, 4), Some(0)); // error == 0
        let caps = session.negotiated_caps();
        assert_eq!(caps.minor, 40);
        assert!(caps.readdirplus_enabled);
        assert!(caps.passthrough_enabled);

        // 2) FUSE_LOOKUP hello.txt
        let lookup_reply = session
            .handle_frame(&make_req(opcode::FUSE_LOOKUP, 2, ROOT_INO, b"hello.txt\0"))
            .unwrap();
        assert_eq!(read_u32(&lookup_reply, 4), Some(0));
        let ino = read_u64(&lookup_reply, FUSE_OUT_HEADER_LEN).unwrap();
        assert!(ino > ROOT_INO);

        // 3) First open + read populates chunk cache.
        let open1 = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 3, ino, &[0_u8; 8]))
            .unwrap();
        let fh1 = read_u64(&open1, FUSE_OUT_HEADER_LEN).unwrap();
        let mut read_body = Vec::new();
        push_u64(&mut read_body, fh1);
        push_u64(&mut read_body, 0);
        push_u32(&mut read_body, 64);
        let read_reply = session
            .handle_frame(&make_req(opcode::FUSE_READ, 4, ino, &read_body))
            .unwrap();
        assert_eq!(&read_reply[FUSE_OUT_HEADER_LEN..], b"world!");
        let _ = session.handle_frame(&make_req(opcode::FUSE_RELEASE, 5, ino, &fh1.to_ne_bytes()));

        // 4) Second open hits NVMe chunk cache and binds FUSE_PASSTHROUGH backing_id=77
        //    with strictly FOPEN_PASSTHROUGH (1 << 7) and NEVER FOPEN_KEEP_CACHE (Linux iomode.c).
        let open2 = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 6, ino, &[0_u8; 8]))
            .unwrap();
        let resp_flags = read_u32(&open2, FUSE_OUT_HEADER_LEN + 8).unwrap();
        let backing_id = read_u32(&open2, FUSE_OUT_HEADER_LEN + 12).unwrap();
        assert_eq!(resp_flags, open_flags::FOPEN_PASSTHROUGH);
        assert_eq!(open_flags::FOPEN_KEEP_CACHE, 2);
        assert_eq!(open_flags::FOPEN_NOFLUSH, 32);
        assert_eq!(open_flags::FOPEN_PARALLEL_DIRECT_WRITES, 64);
        assert_eq!(open_flags::FOPEN_PASSTHROUGH, 128);
        assert_eq!(resp_flags & open_flags::FOPEN_KEEP_CACHE, 0);
        assert_eq!(backing_id, 77);
        let stats = session.stats();
        assert_eq!(stats.cached_opens, 1);
        assert_eq!(stats.passthrough_opens, 1);
        assert_eq!(stats.backing_opens, 1);
        assert_eq!(stats.userspace_reads, 1);

        // 5) FUSE_IOCTL is blocked with -EOPNOTSUPP, while optional unimplemented
        // opcodes such as Linux 6.2+ FUSE_STATX (52) return -ENOSYS so the kernel
        // falls back cleanly to FUSE_GETATTR.
        let ioctl_reply = session
            .handle_frame(&make_req(opcode::FUSE_IOCTL, 7, ino, &[0_u8; 32]))
            .unwrap();
        let err_code = i32::from_ne_bytes(ioctl_reply[4..8].try_into().unwrap());
        assert_eq!(err_code, -posix_errno::EOPNOTSUPP);

        let fuse_statx_opcode: u32 = 52;
        let statx_reply = session
            .handle_frame(&make_req(fuse_statx_opcode, 8, ino, &[0_u8; 24]))
            .unwrap();
        let statx_err = i32::from_ne_bytes(statx_reply[4..8].try_into().unwrap());
        assert_eq!(statx_err, -posix_errno::ENOSYS);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fuse_read_caps_reply_within_vsock_frame_limit() {
        let root = std::env::temp_dir().join(format!("mabox-fuse-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b"));
        // Seed a >2 MiB object exceeding `MAX_VFS_VSOCK_FRAME_BYTES`.
        let oversize = (mabox_protocol::MAX_VFS_VSOCK_FRAME_BYTES as usize) + 16 * 1024;
        store.seed_object("big.bin", vec![0x42_u8; oversize]);
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new(
                    "b",
                    "tenant-1",
                    "/mnt/b",
                    root.join("stage"),
                    1,
                    ObjectStoreMountConfig {
                        endpoint: "https://oss.example.com".to_owned(),
                        bucket: "b".to_owned(),
                        ..ObjectStoreMountConfig::default()
                    },
                ),
                store,
                cache,
            )
            .unwrap(),
        );
        let session = FuseSession::new(engine, None);
        let lookup = session
            .handle_frame(&make_req(opcode::FUSE_LOOKUP, 1, ROOT_INO, b"big.bin\0"))
            .unwrap();
        let ino = read_u64(&lookup, FUSE_OUT_HEADER_LEN).unwrap();
        let open = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 2, ino, &[0_u8; 8]))
            .unwrap();
        let fh = read_u64(&open, FUSE_OUT_HEADER_LEN).unwrap();

        // Guest sends FUSE_READ with size = u32::MAX over FUSE-over-vsock.
        let mut read_body = Vec::new();
        push_u64(&mut read_body, fh);
        push_u64(&mut read_body, 0);
        push_u32(&mut read_body, u32::MAX);
        let reply = session
            .handle_frame(&make_req(opcode::FUSE_READ, 3, ino, &read_body))
            .unwrap();
        let mut wire = Vec::new();
        mabox_protocol::write_vfs_vsock_frame(
            &mut wire,
            &mabox_protocol::VfsVsockFrame::FuseResponse {
                mount_id: 1,
                raw_fuse: reply,
            },
        )
        .expect("FUSE_READ reply must fit inside MAX_VFS_VSOCK_FRAME_BYTES");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fuse_destroy_and_drop_close_all_open_passthrough_backings_and_dirs() {
        struct TrackingPassthroughBinder {
            next_id: AtomicI32,
            closed: Mutex<Vec<i32>>,
        }
        impl PassthroughBinder for TrackingPassthroughBinder {
            fn open_backing(&self, _path: &Path) -> Option<i32> {
                Some(self.next_id.fetch_add(1, Ordering::SeqCst))
            }
            fn close_backing(&self, backing_id: i32) {
                self.closed.lock().unwrap().push(backing_id);
            }
        }

        let root = std::env::temp_dir().join(format!(
            "mabox-vfs-fuse-destroy-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b-dt"));
        store.seed_object("doc.txt", b"hello".to_vec());
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new(
                    "b-dt",
                    "tenant-1",
                    "/mnt/b-dt",
                    root.join("stage"),
                    1,
                    ObjectStoreMountConfig {
                        endpoint: "https://oss.example.com".to_owned(),
                        bucket: "b-dt".to_owned(),
                        ..ObjectStoreMountConfig::default()
                    },
                ),
                store,
                cache,
            )
            .unwrap(),
        );
        let binder = Arc::new(TrackingPassthroughBinder {
            next_id: AtomicI32::new(10),
            closed: Mutex::new(Vec::new()),
        });
        let session = FuseSession::new(engine, Some(binder.clone()));

        let mut init_body = Vec::new();
        push_u32(&mut init_body, 7);
        push_u32(&mut init_body, 40);
        push_u32(&mut init_body, 1024 * 1024);
        let flags = init_flags::FUSE_INIT_EXT | init_flags::FUSE_PASSTHROUGH;
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags & 0xffff_ffff) as u32);
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags >> 32) as u32);
        let _ = session.handle_frame(&make_req(opcode::FUSE_INIT, 1, 0, &init_body));

        let lookup = session
            .handle_frame(&make_req(opcode::FUSE_LOOKUP, 2, ROOT_INO, b"doc.txt\0"))
            .unwrap();
        let ino = read_u64(&lookup, FUSE_OUT_HEADER_LEN).unwrap();
        let open = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 3, ino, &[0_u8; 8]))
            .unwrap();
        let fh = read_u64(&open, FUSE_OUT_HEADER_LEN).unwrap();
        let mut read_body = Vec::new();
        push_u64(&mut read_body, fh);
        push_u64(&mut read_body, 0);
        push_u32(&mut read_body, 16);
        let _ = session.handle_frame(&make_req(opcode::FUSE_READ, 4, ino, &read_body));
        // Release the initial cached handle before reopening so the inode can transition
        // cleanly from Cached IO mode to Passthrough IO mode (Linux `fs/fuse/iomode.c`).
        let _ = session.handle_frame(&make_req(opcode::FUSE_RELEASE, 41, ino, &fh.to_ne_bytes()));
        let _ = session.handle_frame(&make_req(opcode::FUSE_OPEN, 5, ino, &[0_u8; 8]));
        let _ = session.handle_frame(&make_req(opcode::FUSE_OPENDIR, 6, ROOT_INO, &[]));
        assert_eq!(session.handles.lock().unwrap().inode_modes.len(), 1);
        assert_eq!(session.open_dirs.lock().unwrap().len(), 1);

        // FUSE_DESTROY must close all leaked passthrough backings and open_dirs.
        let _ = session.handle_frame(&make_req(opcode::FUSE_DESTROY, 7, 0, &[]));
        assert!(session.handles.lock().unwrap().inode_modes.is_empty());
        assert!(session.handles.lock().unwrap().open_fhs.is_empty());
        assert!(session.open_dirs.lock().unwrap().is_empty());
        assert_eq!(*binder.closed.lock().unwrap(), vec![10]);
        assert_eq!(session.stats().backing_opens, 1);
        assert_eq!(session.stats().backing_closes, 1);

        // Open another passthrough backing and drop the session without FUSE_RELEASE/FUSE_DESTROY.
        let _ = session.handle_frame(&make_req(opcode::FUSE_OPEN, 8, ino, &[0_u8; 8]));
        assert_eq!(session.handles.lock().unwrap().inode_modes.len(), 1);
        drop(session);
        assert_eq!(*binder.closed.lock().unwrap(), vec![10, 11]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fuse_passthrough_enforces_linux_inode_io_mode_invariants() {
        struct CountingBinder {
            next_id: AtomicI32,
            opened: AtomicU64,
            closed: Mutex<Vec<i32>>,
        }
        impl PassthroughBinder for CountingBinder {
            fn open_backing(&self, _path: &Path) -> Option<i32> {
                self.opened.fetch_add(1, Ordering::SeqCst);
                Some(self.next_id.fetch_add(1, Ordering::SeqCst))
            }
            fn close_backing(&self, backing_id: i32) {
                self.closed.lock().unwrap().push(backing_id);
            }
        }

        let root = std::env::temp_dir().join(format!(
            "mabox-fuse-iomode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "iom"));
        store.seed_object("alpha.txt", b"hello-passthrough".to_vec());
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "iom".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                ..ObjectStorePermissions::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new("iom", "t1", "/mnt/iom", root.join("stage"), 1, cfg),
                store,
                cache,
            )
            .unwrap(),
        );
        let binder = Arc::new(CountingBinder {
            next_id: AtomicI32::new(50),
            opened: AtomicU64::new(0),
            closed: Mutex::new(Vec::new()),
        });
        let binder_trait: Arc<dyn PassthroughBinder> = binder.clone();
        let session = FuseSession::new(Arc::clone(&engine), Some(binder_trait));

        let mut init_body = Vec::new();
        push_u32(&mut init_body, 7);
        push_u32(&mut init_body, 40);
        push_u32(&mut init_body, 65536);
        let flags = init_flags::FUSE_INIT_EXT | init_flags::FUSE_PASSTHROUGH;
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags & 0xffff_ffff) as u32);
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags >> 32) as u32);
        let _ = session.handle_frame(&make_req(opcode::FUSE_INIT, 1, 0, &init_body));

        let lookup = session
            .handle_frame(&make_req(opcode::FUSE_LOOKUP, 2, ROOT_INO, b"alpha.txt\0"))
            .unwrap();
        let ino = read_u64(&lookup, FUSE_OUT_HEADER_LEN).unwrap();

        // 1) Open cached handle #1 and warm chunk cache while handle #1 remains open.
        let cached_open_first = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 3, ino, &[0_u8; 8]))
            .unwrap();
        let cached_fh_first = read_u64(&cached_open_first, FUSE_OUT_HEADER_LEN).unwrap();
        assert_eq!(
            read_u32(&cached_open_first, FUSE_OUT_HEADER_LEN + 8),
            Some(open_flags::FOPEN_KEEP_CACHE)
        );
        let mut rd = Vec::new();
        push_u64(&mut rd, cached_fh_first);
        push_u64(&mut rd, 0);
        push_u32(&mut rd, 64);
        let _ = session.handle_frame(&make_req(opcode::FUSE_READ, 4, ino, &rd));

        // 2) Concurrent open #2 while cached handle #1 is open MUST stay cached (never EIO!).
        let cached_open_second = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 5, ino, &[0_u8; 8]))
            .unwrap();
        let cached_fh_second = read_u64(&cached_open_second, FUSE_OUT_HEADER_LEN).unwrap();
        assert_eq!(
            read_u32(&cached_open_second, FUSE_OUT_HEADER_LEN + 8),
            Some(open_flags::FOPEN_KEEP_CACHE)
        );
        assert_eq!(
            read_u32(&cached_open_second, FUSE_OUT_HEADER_LEN + 12),
            Some(0)
        );
        assert_eq!(binder.opened.load(Ordering::SeqCst), 0);

        // Release both cached handles so the inode exits Cached mode.
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            6,
            ino,
            &cached_fh_first.to_ne_bytes(),
        ));
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            7,
            ino,
            &cached_fh_second.to_ne_bytes(),
        ));

        // 3) Reopen twice concurrently: both MUST receive FOPEN_PASSTHROUGH (without KEEP_CACHE)
        //    and share the EXACT SAME backing_id=50 (only 1 open_backing ioctl!).
        let pt_open_first = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 8, ino, &[0_u8; 8]))
            .unwrap();
        let pt_fh_first = read_u64(&pt_open_first, FUSE_OUT_HEADER_LEN).unwrap();
        assert_eq!(
            read_u32(&pt_open_first, FUSE_OUT_HEADER_LEN + 8),
            Some(open_flags::FOPEN_PASSTHROUGH)
        );
        assert_eq!(read_u32(&pt_open_first, FUSE_OUT_HEADER_LEN + 12), Some(50));

        let pt_open_second = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 9, ino, &[0_u8; 8]))
            .unwrap();
        let pt_fh_second = read_u64(&pt_open_second, FUSE_OUT_HEADER_LEN).unwrap();
        assert_eq!(
            read_u32(&pt_open_second, FUSE_OUT_HEADER_LEN + 8),
            Some(open_flags::FOPEN_PASSTHROUGH)
        );
        assert_eq!(
            read_u32(&pt_open_second, FUSE_OUT_HEADER_LEN + 12),
            Some(50)
        );
        assert_eq!(binder.opened.load(Ordering::SeqCst), 1);

        // 4) Write open (`O_WRONLY | O_TRUNC`) while passthrough read handle is open returns -EBUSY.
        let mut wr_body = Vec::new();
        push_u32(&mut wr_body, 1 | 0x200);
        push_u32(&mut wr_body, 0);
        let wr_open = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 10, ino, &wr_body))
            .unwrap();
        let wr_err = i32::from_ne_bytes(wr_open[4..8].try_into().unwrap());
        assert_eq!(wr_err, -posix_errno::EBUSY);

        // 5) Releasing handle #1 keeps backing_id=50 open; releasing handle #2 closes it ONCE!
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            11,
            ino,
            &pt_fh_first.to_ne_bytes(),
        ));
        assert!(binder.closed.lock().unwrap().is_empty());
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            12,
            ino,
            &pt_fh_second.to_ne_bytes(),
        ));
        assert_eq!(*binder.closed.lock().unwrap(), vec![50]);

        let st = session.stats();
        assert_eq!(st.cached_opens, 2);
        assert_eq!(st.passthrough_opens, 2);
        assert_eq!(st.passthrough_backing_reuses, 1);
        assert_eq!(st.backing_opens, 1);
        assert_eq!(st.backing_closes, 1);
        assert_eq!(st.userspace_reads, 1);

        // 6) FUSE_CREATE records the created inode in Cached mode while open, and
        //    increments an existing Cached inode handle count when called concurrently.
        let mut create_body = Vec::new();
        push_u32(&mut create_body, 1 | 0x40);
        push_u32(&mut create_body, 0o644);
        push_u32(&mut create_body, 0);
        push_u32(&mut create_body, 0);
        create_body.extend_from_slice(b"created.txt\0");
        let created = session
            .handle_frame(&make_req(opcode::FUSE_CREATE, 13, ROOT_INO, &create_body))
            .unwrap();
        assert_eq!(read_u32(&created, 4), Some(0));
        assert_eq!(session.stats().cached_opens, 3);
        let created_ino = read_u64(&created, FUSE_OUT_HEADER_LEN).unwrap();
        let created_fh = read_u64(&created, FUSE_OUT_HEADER_LEN + 128).unwrap();
        // Second FUSE_CREATE (O_TRUNC) while created.txt is open in Cached mode bumps handles to 2.
        let mut recreate_body = Vec::new();
        push_u32(&mut recreate_body, 1 | 0x40 | 0x200);
        push_u32(&mut recreate_body, 0o644);
        push_u32(&mut recreate_body, 0);
        push_u32(&mut recreate_body, 0);
        recreate_body.extend_from_slice(b"created.txt\0");
        let recreated = session
            .handle_frame(&make_req(
                opcode::FUSE_CREATE,
                131,
                ROOT_INO,
                &recreate_body,
            ))
            .unwrap();
        assert_eq!(read_u32(&recreated, 4), Some(0));
        let recreated_fh = read_u64(&recreated, FUSE_OUT_HEADER_LEN + 128).unwrap();
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            14,
            created_ino,
            &created_fh.to_ne_bytes(),
        ));
        assert!(
            session
                .handles
                .lock()
                .unwrap()
                .inode_modes
                .contains_key(&created_ino)
        );
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            141,
            created_ino,
            &recreated_fh.to_ne_bytes(),
        ));
        assert!(session.handles.lock().unwrap().inode_modes.is_empty());

        // 7) Write open (`O_WRONLY | O_TRUNC`) on a cached file with NO active handles
        //    MUST stay in Cached mode (never bind passthrough backing on write opens!).
        let mut wr_fresh_body = Vec::new();
        push_u32(&mut wr_fresh_body, 1 | 0x200);
        push_u32(&mut wr_fresh_body, 0);
        let wr_fresh = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 15, ino, &wr_fresh_body))
            .unwrap();
        assert_eq!(
            read_u32(&wr_fresh, FUSE_OUT_HEADER_LEN + 8),
            Some(open_flags::FOPEN_KEEP_CACHE)
        );
        assert_eq!(read_u32(&wr_fresh, FUSE_OUT_HEADER_LEN + 12), Some(0));
        let wr_fresh_fh = read_u64(&wr_fresh, FUSE_OUT_HEADER_LEN).unwrap();
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_RELEASE,
            16,
            ino,
            &wr_fresh_fh.to_ne_bytes(),
        ));
        assert!(session.handles.lock().unwrap().inode_modes.is_empty());

        // 8) Session without negotiated FUSE_PASSTHROUGH (or without binder) never binds passthrough.
        let uninit_session = FuseSession::new(Arc::clone(&engine), Some(binder.clone()));
        let uninit_open = uninit_session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 17, ino, &[0_u8; 8]))
            .unwrap();
        assert_eq!(
            read_u32(&uninit_open, FUSE_OUT_HEADER_LEN + 8),
            Some(open_flags::FOPEN_KEEP_CACHE)
        );
        assert_eq!(read_u32(&uninit_open, FUSE_OUT_HEADER_LEN + 12), Some(0));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fuse_forget_batch_forget_readdirplus_nlookup_and_passthrough_pin_coordination() {
        struct LocalTrackingBinder {
            next_id: AtomicI32,
            closed: Mutex<Vec<i32>>,
        }
        impl PassthroughBinder for LocalTrackingBinder {
            fn open_backing(&self, _path: &std::path::Path) -> Option<i32> {
                Some(self.next_id.fetch_add(1, Ordering::Relaxed))
            }
            fn close_backing(&self, backing_id: i32) {
                self.closed.lock().unwrap().push(backing_id);
            }
        }
        let root = std::env::temp_dir().join(format!(
            "mabox-fuse-reclaim-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);

        let store = Arc::new(InMemoryObjectStore::new(
            "https://oss.example.com",
            "bucket",
        ));
        for i in 0..60_u32 {
            store.seed_object(format!("item-{i:03}.txt"), b"payload-bytes-123".to_vec());
        }
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                ..ObjectStorePermissions::default()
            },
            sync_mode: mabox_control::VfsSyncMode::WriteThrough,
            quotas: mabox_control::VfsMountQuotas {
                max_inodes: 16,
                ..mabox_control::VfsMountQuotas::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new("b", "tenant-1", "/mnt/b", root.join("stage"), 1, cfg),
                store.clone(),
                cache,
            )
            .unwrap(),
        );
        let binder = Arc::new(LocalTrackingBinder {
            next_id: AtomicI32::new(100),
            closed: Mutex::new(Vec::new()),
        });
        let session = FuseSession::new(Arc::clone(&engine), Some(binder.clone()));

        // INIT with passthrough enabled.
        let mut init_body = Vec::new();
        push_u32(&mut init_body, 7);
        push_u32(&mut init_body, 40);
        push_u32(&mut init_body, 65536);
        let flags = init_flags::FUSE_INIT_EXT | init_flags::FUSE_PASSTHROUGH;
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags & 0xffff_ffff) as u32);
        #[allow(clippy::cast_possible_truncation)]
        push_u32(&mut init_body, (flags >> 32) as u32);
        let _ = session.handle_frame(&make_req(opcode::FUSE_INIT, 1, 0, &init_body));

        // 1) Plain FUSE_READDIR over 60 objects with max_inodes=16 MUST keep resident_inode_count == 1!
        let opendir_reply = session
            .handle_frame(&make_req(opcode::FUSE_OPENDIR, 2, ROOT_INO, &[]))
            .unwrap();
        let dh = read_u64(&opendir_reply, FUSE_OUT_HEADER_LEN).unwrap();
        let mut offset = 0_u64;
        let mut plain_count = 0usize;
        loop {
            let mut body = Vec::new();
            push_u64(&mut body, dh);
            push_u64(&mut body, offset);
            push_u32(&mut body, 512);
            let reply = session
                .handle_frame(&make_req(opcode::FUSE_READDIR, 3 + offset, ROOT_INO, &body))
                .unwrap();
            let payload = &reply[FUSE_OUT_HEADER_LEN..];
            if payload.is_empty() {
                break;
            }
            let mut pos = 0usize;
            while pos + 24 <= payload.len() {
                let next_off = read_u64(payload, pos + 8).unwrap();
                let name_len = read_u32(payload, pos + 16).unwrap() as usize;
                let rec_len = (24 + name_len + 7) & !7;
                pos += rec_len;
                offset = next_off;
                plain_count += 1;
            }
        }
        assert_eq!(plain_count, 60);
        assert_eq!(
            engine.resident_inode_count(),
            1,
            "plain FUSE_READDIR must not allocate inodes"
        );

        // 2) FUSE_READDIRPLUS with small buffer (fits exactly 2 entries) increments nlookup STRICTLY for serialized entries!
        let mut rp_body = Vec::new();
        push_u64(&mut rp_body, dh);
        push_u64(&mut rp_body, 0);
        push_u32(&mut rp_body, 360); // each direntplus is ~168 bytes -> fits 2, truncates rest
        let rp_reply = session
            .handle_frame(&make_req(opcode::FUSE_READDIRPLUS, 100, ROOT_INO, &rp_body))
            .unwrap();
        let rp_payload = &rp_reply[FUSE_OUT_HEADER_LEN..];
        let mut rp_inos = Vec::new();
        let mut pos = 0usize;
        while pos + 128 + 24 <= rp_payload.len() {
            let nodeid = read_u64(rp_payload, pos).unwrap();
            let name_len = read_u32(rp_payload, pos + 128 + 16).unwrap() as usize;
            let rec_len = 128 + ((24 + name_len + 7) & !7);
            rp_inos.push(nodeid);
            pos += rec_len;
        }
        assert_eq!(
            rp_inos.len(),
            2,
            "expected exactly 2 serialized READDIRPLUS entries"
        );
        for &ino in &rp_inos {
            assert_eq!(engine.inode_pin_state(ino).unwrap().nlookup, 1);
        }
        // Only ROOT_INO + the 2 serialized entries should be resident (no over-accounting for truncated entries).
        assert_eq!(engine.resident_inode_count(), 3);

        // 3) FUSE_BATCH_FORGET releases both entries cleanly (returns None — no FUSE reply).
        let mut bf_body = Vec::new();
        push_u32(&mut bf_body, 2);
        push_u32(&mut bf_body, 0);
        for &ino in &rp_inos {
            push_u64(&mut bf_body, ino);
            push_u64(&mut bf_body, 1);
        }
        assert!(
            session
                .handle_frame(&make_req(opcode::FUSE_BATCH_FORGET, 101, 0, &bf_body))
                .is_none()
        );
        for &ino in &rp_inos {
            assert_eq!(engine.inode_pin_state(ino).unwrap().nlookup, 0);
        }

        // Release directory handle.
        let mut rel_dir = Vec::new();
        push_u64(&mut rel_dir, dh);
        let _ = session.handle_frame(&make_req(opcode::FUSE_RELEASEDIR, 102, ROOT_INO, &rel_dir));

        // 4) FUSE_PASSTHROUGH backing-fd pin keeps inode pinned across FUSE_FORGET + unlink,
        //    and FUSE_RELEASE unpins backing-fd before closing handle so unlinked inode reclaims!
        let lookup_reply = session
            .handle_frame(&make_req(
                opcode::FUSE_LOOKUP,
                103,
                ROOT_INO,
                b"item-000.txt\0",
            ))
            .unwrap();
        let target_ino = read_u64(&lookup_reply, FUSE_OUT_HEADER_LEN).unwrap();
        // Warm local cache chunk so next OPEN activates FUSE_PASSTHROUGH.
        let open1 = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 104, target_ino, &[0_u8; 8]))
            .unwrap();
        let fh1 = read_u64(&open1, FUSE_OUT_HEADER_LEN).unwrap();
        let mut rd1 = Vec::new();
        push_u64(&mut rd1, fh1);
        push_u64(&mut rd1, 0);
        push_u32(&mut rd1, 32);
        let _ = session.handle_frame(&make_req(opcode::FUSE_READ, 105, target_ino, &rd1));
        let mut rel1 = Vec::new();
        push_u64(&mut rel1, fh1);
        let _ = session.handle_frame(&make_req(opcode::FUSE_RELEASE, 106, target_ino, &rel1));

        let open2 = session
            .handle_frame(&make_req(opcode::FUSE_OPEN, 107, target_ino, &[0_u8; 8]))
            .unwrap();
        let fh2 = read_u64(&open2, FUSE_OUT_HEADER_LEN).unwrap();
        let pin_open = engine.inode_pin_state(target_ino).unwrap();
        assert_eq!(pin_open.backing_pins, 1);
        assert_eq!(pin_open.open_handles, 1);

        // Unlink + FUSE_FORGET while passthrough backing fd is still open: inode MUST stay resident!
        let _ = session.handle_frame(&make_req(
            opcode::FUSE_UNLINK,
            108,
            ROOT_INO,
            b"item-000.txt\0",
        ));
        let mut forget_body = Vec::new();
        push_u64(&mut forget_body, 1);
        assert!(
            session
                .handle_frame(&make_req(
                    opcode::FUSE_FORGET,
                    109,
                    target_ino,
                    &forget_body
                ))
                .is_none()
        );
        let pin_after_forget = engine.inode_pin_state(target_ino).unwrap();
        assert!(pin_after_forget.unlinked);
        assert_eq!(pin_after_forget.nlookup, 0);
        assert_eq!(pin_after_forget.backing_pins, 1);

        // Now FUSE_RELEASE closes backing fd first, then releases open handle -> unlinked inode reclaims!
        let mut rel2 = Vec::new();
        push_u64(&mut rel2, fh2);
        let _ = session.handle_frame(&make_req(opcode::FUSE_RELEASE, 110, target_ino, &rel2));
        assert!(
            engine.inode_pin_state(target_ino).is_none(),
            "unlinked inode must be reclaimed immediately once backing_fd + open_handle + nlookup hit 0"
        );
        assert_eq!(*binder.closed.lock().unwrap(), vec![100]);

        let _ = fs::remove_dir_all(&root);
    }
}
