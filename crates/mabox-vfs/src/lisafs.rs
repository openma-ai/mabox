//! Pure-Rust `gVisor` direct `lisafs` wire protocol codec and Unix domain
//! socket server (`LisafsSession`, `LisafsUnixServer`, ADR-015 Phase 3).
//!
//! Connects `gVisor` Sentry directly to [`MaboxVfsEngine`] over a host UDS
//! without traversing host `/dev/fuse` or `runsc-gofer`, eliminating the extra
//! kernel-to-userspace FUSE hop on L2 sandboxes.
//!
//! Wire framing: `[payload_len: u32 LE][message_id: u16 LE][reserved: u16 LE][payload]`.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::VfsError;
use crate::engine::{MaboxVfsEngine, OpenDirCursor, OpenFlags, ROOT_INO, VfsAttr};
use crate::error::posix_errno;

/// Maximum `lisafs` message payload size (2 MiB).
pub const MAX_LISAFS_MESSAGE_BYTES: usize = 2 * 1024 * 1024;

/// `lisafs` header size: `payload_len (u32)` + `message_id (u16)` + `reserved (u16)`.
pub const LISAFS_HEADER_LEN: usize = 8;

/// Canonical `gVisor` `lisafs` message IDs (`pkg/lisafs/message.go`).
pub mod msg_id {
    pub const ERROR: u16 = 0;
    pub const MOUNT: u16 = 1;
    pub const CHANNEL: u16 = 2;
    pub const STAT: u16 = 3;
    pub const SET_STAT: u16 = 4;
    pub const WALK: u16 = 5;
    pub const WALK_STAT: u16 = 6;
    pub const OPEN_AT: u16 = 7;
    pub const OPEN_CREATE_AT: u16 = 8;
    pub const CLOSE: u16 = 9;
    pub const FSYNC: u16 = 10;
    pub const STAT_FS: u16 = 11;
    pub const PREAD: u16 = 12;
    pub const PWRITE: u16 = 13;
    pub const MKDIR_AT: u16 = 14;
    pub const UNLINK_AT: u16 = 15;
    pub const RENAME_AT: u16 = 16;
    pub const GETDENTS64: u16 = 17;
    pub const BIND_AT: u16 = 18;
}

/// Decoded `lisafs` wire frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LisafsMessage {
    pub msg_id: u16,
    pub payload: Vec<u8>,
}

/// Writes one `lisafs` wire frame (`[len:4 LE][msg_id:2 LE][0:2][payload]`).
///
/// # Errors
///
/// Returns [`io::Error`] if `payload` exceeds [`MAX_LISAFS_MESSAGE_BYTES`] or writing fails.
pub fn write_lisafs_message<W: Write>(
    writer: &mut W,
    msg_id: u16,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_LISAFS_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "lisafs payload {} exceeds max {MAX_LISAFS_MESSAGE_BYTES}",
                payload.len()
            ),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "lisafs len overflow"))?;
    let mut hdr = [0_u8; LISAFS_HEADER_LEN];
    hdr[0..4].copy_from_slice(&len.to_le_bytes());
    hdr[4..6].copy_from_slice(&msg_id.to_le_bytes());
    writer.write_all(&hdr)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()
}

/// Reads the next `lisafs` wire frame, returning `Ok(None)` on clean EOF.
///
/// # Errors
///
/// Returns [`io::Error`] on truncated input or oversized message length.
pub fn read_lisafs_message_opt<R: Read>(reader: &mut R) -> io::Result<Option<LisafsMessage>> {
    let mut hdr = [0_u8; LISAFS_HEADER_LEN];
    let first = reader.read(&mut hdr[..1])?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut hdr[1..])?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let msg_id = u16::from_le_bytes([hdr[4], hdr[5]]);
    if len > MAX_LISAFS_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("lisafs payload {len} exceeds max {MAX_LISAFS_MESSAGE_BYTES}"),
        ));
    }
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    let mut remaining = len;
    let mut scratch = [0_u8; 16 * 1024];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..want])?;
        payload.extend_from_slice(&scratch[..want]);
        remaining -= want;
    }
    Ok(Some(LisafsMessage { msg_id, payload }))
}

struct LisafsCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> LisafsCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u16(&mut self) -> Result<u16, i32> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, i32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, i32> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_str(&mut self) -> Result<String, i32> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| posix_errno::EINVAL)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], i32> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        let end = self.pos.checked_add(n).ok_or(posix_errno::EINVAL)?;
        if end > self.buf.len() {
            return Err(posix_errno::EINVAL);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_stat(out: &mut Vec<u8>, attr: &VfsAttr) {
    // Compact little-endian Stat record:
    // [ino:8][size:8][mode:4][nlink:4][mtime_secs:8]
    out.extend_from_slice(&attr.ino.to_le_bytes());
    out.extend_from_slice(&attr.size.to_le_bytes());
    out.extend_from_slice(&attr.mode.to_le_bytes());
    out.extend_from_slice(&attr.nlink.to_le_bytes());
    out.extend_from_slice(&attr.mtime_secs.to_le_bytes());
}

fn push_inode(out: &mut Vec<u8>, control_fd: u64, attr: &VfsAttr) {
    out.extend_from_slice(&control_fd.to_le_bytes());
    push_stat(out, attr);
}

fn encode_error(errno: i32) -> (u16, Vec<u8>) {
    let code = u32::try_from(errno.max(1)).unwrap_or(posix_errno::EIO as u32);
    (msg_id::ERROR, code.to_le_bytes().to_vec())
}

type LisafsDirCursor = Arc<Mutex<(OpenDirCursor, usize)>>;

/// Stateful per-connection `lisafs` session directly backed by [`MaboxVfsEngine`].
pub struct LisafsSession {
    engine: Arc<MaboxVfsEngine>,
    next_fd: AtomicU64,
    /// `control_fd -> vfs_ino`.
    control_fds: Mutex<HashMap<u64, u64>>,
    /// `open_fd -> engine_fh`.
    open_fds: Mutex<HashMap<u64, u64>>,
    /// Streaming directory cursors keyed by `control_fd`: `(cursor, next_offset)`.
    dir_cursors: Mutex<HashMap<u64, LisafsDirCursor>>,
}

impl Drop for LisafsSession {
    fn drop(&mut self) {
        self.release_all_fds();
    }
}

impl std::fmt::Debug for LisafsSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LisafsSession")
            .field("mount_name", &self.engine.mount_name())
            .finish_non_exhaustive()
    }
}

impl LisafsSession {
    /// Creates a new `lisafs` session serving `engine`.
    #[must_use]
    pub fn new(engine: Arc<MaboxVfsEngine>) -> Self {
        Self {
            engine,
            next_fd: AtomicU64::new(1),
            control_fds: Mutex::new(HashMap::new()),
            open_fds: Mutex::new(HashMap::new()),
            dir_cursors: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_control_fd(&self, ino: u64) -> u64 {
        let _ = self.engine.pin_lisafs(ino);
        let fd = self.next_fd.fetch_add(1, Ordering::Relaxed);
        self.control_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(fd, ino);
        fd
    }

    fn release_all_fds(&self) {
        let dangling_open: Vec<u64> = self
            .open_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, fh)| fh)
            .collect();
        for fh in dangling_open {
            let _ = self.engine.finalize_handle(fh, true);
        }
        self.dir_cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let dangling_control: Vec<u64> = self
            .control_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, ino)| ino)
            .collect();
        for ino in dangling_control {
            self.engine.unpin_lisafs(ino);
        }
    }

    fn resolve_control_ino(&self, fd: u64) -> Result<u64, i32> {
        self.control_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fd)
            .copied()
            .ok_or(posix_errno::EBADF)
    }

    fn resolve_open_fh(&self, fd: u64) -> Result<u64, i32> {
        self.open_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&fd)
            .copied()
            .ok_or(posix_errno::EBADF)
    }

    fn child_rel_path(&self, dir_fd: u64, name: &str) -> Result<String, i32> {
        let dir_ino = self.resolve_control_ino(dir_fd)?;
        let dir_path = self
            .engine
            .path_for_inode(dir_ino)
            .map_err(|err| err.errno())?;
        if dir_path.is_empty() {
            Ok(name.to_owned())
        } else {
            Ok(format!("{dir_path}/{name}"))
        }
    }

    /// Dispatches one decoded `lisafs` message and returns `(reply_msg_id, payload)`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn dispatch(&self, msg_id: u16, payload: &[u8]) -> (u16, Vec<u8>) {
        let res = match msg_id {
            msg_id::MOUNT => self.handle_mount(),
            msg_id::CHANNEL => Ok(Vec::new()),
            msg_id::STAT => self.handle_stat(payload),
            msg_id::SET_STAT => self.handle_set_stat(payload),
            msg_id::WALK => self.handle_walk(payload),
            msg_id::WALK_STAT => self.handle_walk_stat(payload),
            msg_id::OPEN_AT => self.handle_open_at(payload),
            msg_id::OPEN_CREATE_AT => self.handle_open_create_at(payload),
            msg_id::CLOSE => self.handle_close(payload),
            msg_id::FSYNC => self.handle_fsync(payload),
            msg_id::STAT_FS => Ok(self.handle_statfs()),
            msg_id::PREAD => self.handle_pread(payload),
            msg_id::PWRITE => self.handle_pwrite(payload),
            msg_id::MKDIR_AT => self.handle_mkdir_at(payload),
            msg_id::UNLINK_AT => self.handle_unlink_at(payload),
            msg_id::RENAME_AT => self.handle_rename_at(payload),
            msg_id::GETDENTS64 => self.handle_getdents64(payload),
            // Reject BIND_AT (Unix domain sockets inside VFS) and unknown opcodes.
            _ => Err(posix_errno::EOPNOTSUPP),
        };
        match res {
            Ok(reply_payload) => (msg_id, reply_payload),
            Err(errno) => encode_error(errno),
        }
    }

    /// Serves a stream of framed `lisafs` messages until clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on stream read/write failure.
    pub fn serve_stream<R: Read, W: Write>(&self, mut reader: R, mut writer: W) -> io::Result<()> {
        struct OpenFdCleanup<'a>(&'a LisafsSession);

        impl Drop for OpenFdCleanup<'_> {
            fn drop(&mut self) {
                self.0.release_all_fds();
            }
        }

        let _cleanup = OpenFdCleanup(self);
        while let Some(msg) = read_lisafs_message_opt(&mut reader)? {
            let (reply_id, reply_payload) = self.dispatch(msg.msg_id, &msg.payload);
            write_lisafs_message(&mut writer, reply_id, &reply_payload)?;
        }
        Ok(())
    }

    fn handle_mount(&self) -> Result<Vec<u8>, i32> {
        let root_attr = self.engine.getattr(ROOT_INO).map_err(|err| err.errno())?;
        let root_fd = self.alloc_control_fd(ROOT_INO);
        let mut out = Vec::with_capacity(64);
        push_inode(&mut out, root_fd, &root_attr);
        let max_msg = u32::try_from(MAX_LISAFS_MESSAGE_BYTES).unwrap_or(u32::MAX);
        out.extend_from_slice(&max_msg.to_le_bytes());
        Ok(out)
    }

    fn handle_stat(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let fd = cur.read_u64()?;
        let ino = self.resolve_control_ino(fd)?;
        let attr = self.engine.getattr(ino).map_err(|err| err.errno())?;
        let mut out = Vec::with_capacity(32);
        push_stat(&mut out, &attr);
        Ok(out)
    }

    fn handle_set_stat(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let fd = cur.read_u64()?;
        let _ = self.resolve_control_ino(fd)?;
        // Truncate/chmod beyond open-time flags is unsupported on object-store mounts.
        Ok(Vec::new())
    }

    fn handle_walk(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let dir_fd = cur.read_u64()?;
        let count = cur.read_u16()? as usize;
        // Each wire string has at least a 4-byte length prefix; reject impossible
        // counts and parse ALL component names before allocating any control FDs
        // so malformed multi-component WALK frames never leak `control_fds`.
        if count > cur.remaining() / 4 {
            return Err(posix_errno::EINVAL);
        }
        let mut names = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            names.push(cur.read_str()?);
        }
        let mut current_ino = self.resolve_control_ino(dir_fd)?;
        let max_entries = MAX_LISAFS_MESSAGE_BYTES.saturating_sub(2) / 40;
        let mut walked = Vec::with_capacity(names.len().min(max_entries).min(256));
        for name in names.into_iter().take(max_entries) {
            match self.engine.lookup(current_ino, &name) {
                Ok(attr) => {
                    current_ino = attr.ino;
                    let fd = self.alloc_control_fd(attr.ino);
                    walked.push((fd, attr));
                }
                Err(err) => {
                    if walked.is_empty() {
                        return Err(err.errno());
                    }
                    break;
                }
            }
        }
        let mut out = Vec::with_capacity(2 + walked.len() * 40);
        let walked_len = u16::try_from(walked.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&walked_len.to_le_bytes());
        for (fd, attr) in walked {
            push_inode(&mut out, fd, &attr);
        }
        Ok(out)
    }

    fn handle_walk_stat(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let dir_fd = cur.read_u64()?;
        let count = cur.read_u16()? as usize;
        if count > cur.remaining() / 4 {
            return Err(posix_errno::EINVAL);
        }
        let mut names = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            names.push(cur.read_str()?);
        }
        let mut current_ino = self.resolve_control_ino(dir_fd)?;
        let max_entries = MAX_LISAFS_MESSAGE_BYTES.saturating_sub(2) / 32;
        let mut stats = Vec::with_capacity(names.len().min(max_entries).min(256));
        for name in names.into_iter().take(max_entries) {
            match self.engine.lookup(current_ino, &name) {
                Ok(attr) => {
                    current_ino = attr.ino;
                    stats.push(attr);
                }
                Err(err) => {
                    if stats.is_empty() {
                        return Err(err.errno());
                    }
                    break;
                }
            }
        }
        let mut out = Vec::with_capacity(2 + stats.len() * 32);
        let n = u16::try_from(stats.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&n.to_le_bytes());
        for attr in stats {
            push_stat(&mut out, &attr);
        }
        Ok(out)
    }

    fn handle_open_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let fd = cur.read_u64()?;
        let flags = cur.read_u32()?;
        let ino = self.resolve_control_ino(fd)?;
        let rel_path = self.engine.path_for_inode(ino).map_err(|err| err.errno())?;
        let open_flags = open_flags_from_posix(flags);
        let opened = self
            .engine
            .open_file(&rel_path, open_flags)
            .map_err(|err| err.errno())?;
        let open_fd = self.next_fd.fetch_add(1, Ordering::Relaxed);
        self.open_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(open_fd, opened.fh);
        Ok(open_fd.to_le_bytes().to_vec())
    }

    fn handle_open_create_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let dir_fd = cur.read_u64()?;
        let name = cur.read_str()?;
        let _mode = cur.read_u32()?;
        let flags = cur.read_u32()?;
        let rel_path = self.child_rel_path(dir_fd, &name)?;
        let mut open_flags = open_flags_from_posix(flags);
        open_flags.create = true;
        open_flags.write = true;
        let opened = self
            .engine
            .open_file(&rel_path, open_flags)
            .map_err(|err| err.errno())?;
        let child_fd = self.alloc_control_fd(opened.attr.ino);
        let open_fd = self.next_fd.fetch_add(1, Ordering::Relaxed);
        self.open_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(open_fd, opened.fh);

        let mut out = Vec::with_capacity(48);
        push_inode(&mut out, child_fd, &opened.attr);
        out.extend_from_slice(&open_fd.to_le_bytes());
        Ok(out)
    }

    fn handle_close(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let count = cur.read_u32()? as usize;
        if count > cur.remaining() / 8 {
            return Err(posix_errno::EINVAL);
        }
        let mut fds = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            fds.push(cur.read_u64()?);
        }
        for fd in fds {
            let open_fh = self
                .open_fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&fd);
            if let Some(fh) = open_fh {
                self.engine
                    .finalize_handle(fh, true)
                    .map_err(|err| err.errno())?;
            } else {
                self.dir_cursors
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&fd);
                if let Some(ino) = self
                    .control_fds
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&fd)
                {
                    self.engine.unpin_lisafs(ino);
                }
            }
        }
        Ok(Vec::new())
    }

    fn handle_fsync(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let fd = cur.read_u64()?;
        let fh = self.resolve_open_fh(fd)?;
        self.engine
            .finalize_handle(fh, false)
            .map_err(|err| err.errno())?;
        Ok(Vec::new())
    }

    fn handle_statfs(&self) -> Vec<u8> {
        let st = self.engine.statfs();
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&u64::from(st.bsize).to_le_bytes());
        out.extend_from_slice(&st.blocks.to_le_bytes());
        out.extend_from_slice(&st.bfree.to_le_bytes());
        out.extend_from_slice(&st.bavail.to_le_bytes());
        out.extend_from_slice(&st.files.to_le_bytes());
        out.extend_from_slice(&st.ffree.to_le_bytes());
        out
    }

    fn handle_pread(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let fd = cur.read_u64()?;
        let offset = cur.read_u64()?;
        // Cap reads so the framed PREAD reply (`4 + data.len()`) never exceeds
        // `MAX_LISAFS_MESSAGE_BYTES` (valid POSIX short read, bounded host RAM).
        let max_read = MAX_LISAFS_MESSAGE_BYTES.saturating_sub(4);
        let count = (cur.read_u32()? as usize).min(max_read);
        let fh = self.resolve_open_fh(fd)?;
        let data = self
            .engine
            .read(fh, offset, count)
            .map_err(|err| err.errno())?;
        let mut out = Vec::with_capacity(4 + data.len());
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&data);
        Ok(out)
    }

    fn handle_pwrite(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let fd = cur.read_u64()?;
        let offset = cur.read_u64()?;
        let data = cur.read_bytes()?;
        let fh = self.resolve_open_fh(fd)?;
        let written = self
            .engine
            .write(fh, offset, data)
            .map_err(|err| err.errno())?;
        let written_u64 = u64::try_from(written).unwrap_or(u64::MAX);
        Ok(written_u64.to_le_bytes().to_vec())
    }

    fn handle_mkdir_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let dir_fd = cur.read_u64()?;
        let name = cur.read_str()?;
        let _mode = cur.read_u32()?;
        let rel_path = self.child_rel_path(dir_fd, &name)?;
        let attr = self.engine.mkdir(&rel_path).map_err(|err| err.errno())?;
        let child_fd = self.alloc_control_fd(attr.ino);
        let mut out = Vec::with_capacity(40);
        push_inode(&mut out, child_fd, &attr);
        Ok(out)
    }

    fn handle_unlink_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let dir_fd = cur.read_u64()?;
        let name = cur.read_str()?;
        let flags = cur.read_u32()?;
        let rel_path = self.child_rel_path(dir_fd, &name)?;
        // AT_REMOVEDIR = 0x200 on Linux.
        if (flags & 0x200) != 0 {
            self.engine.rmdir(&rel_path).map_err(|err| err.errno())?;
        } else {
            self.engine.unlink(&rel_path).map_err(|err| err.errno())?;
        }
        Ok(Vec::new())
    }

    fn handle_rename_at(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let old_dir = cur.read_u64()?;
        let old_name = cur.read_str()?;
        let new_dir = cur.read_u64()?;
        let new_name = cur.read_str()?;
        let src = self.child_rel_path(old_dir, &old_name)?;
        let dst = self.child_rel_path(new_dir, &new_name)?;
        self.engine.rename(&src, &dst).map_err(|err| err.errno())?;
        Ok(Vec::new())
    }

    fn handle_getdents64(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cur = LisafsCursor::new(payload);
        let dir_fd = cur.read_u64()?;
        let req_count = (cur.read_u32()? as usize).min(MAX_LISAFS_MESSAGE_BYTES);
        let cap = if req_count == 0 {
            MAX_LISAFS_MESSAGE_BYTES
        } else {
            req_count.max(32)
        };
        let dir_ino = self.resolve_control_ino(dir_fd)?;
        let cursor_arc = {
            let guard = self
                .dir_cursors
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = guard.get(&dir_fd) {
                Arc::clone(existing)
            } else {
                drop(guard);
                let opened = self
                    .engine
                    .open_dir_cursor(dir_ino)
                    .map_err(|err| err.errno())?;
                let arc = Arc::new(Mutex::new((opened, 0usize)));
                self.dir_cursors
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(dir_fd, Arc::clone(&arc));
                arc
            }
        };

        let mut guard = cursor_arc.lock().unwrap_or_else(PoisonError::into_inner);
        let (ref mut cursor, ref mut offset) = *guard;
        let parent_rel = cursor.rel_path().to_owned();
        let mut out = Vec::with_capacity(4 + 256);
        out.extend_from_slice(&0_u32.to_le_bytes());
        let mut written: u32 = 0;
        loop {
            let entry = match self.engine.read_dir_cursor_entry(cursor, *offset) {
                Ok(Some(e)) => e.clone(),
                Ok(None) => break,
                Err(err) => {
                    if written == 0 {
                        return Err(err.errno());
                    }
                    break;
                }
            };
            let entry_wire_len = 8 + 1 + 4 + entry.name.len();
            if out.len().saturating_add(entry_wire_len) > cap && written > 0 {
                break;
            }
            if out.len().saturating_add(entry_wire_len) > MAX_LISAFS_MESSAGE_BYTES {
                break;
            }
            let ino = self
                .engine
                .readdir_ino_without_alloc(&parent_rel, &entry.name);
            out.extend_from_slice(&ino.to_le_bytes());
            // Linux dirent64 d_type: DT_DIR = 4, DT_REG = 8.
            let d_type: u8 = if entry.is_dir { 4 } else { 8 };
            out.push(d_type);
            push_str(&mut out, &entry.name);
            written = written.saturating_add(1);
            *offset = offset.saturating_add(1);
        }
        out[0..4].copy_from_slice(&written.to_le_bytes());
        Ok(out)
    }
}

const fn open_flags_from_posix(flags: u32) -> OpenFlags {
    let accmode = flags & 0x3;
    let write = accmode == 1 || accmode == 2;
    let read = accmode == 0 || accmode == 2;
    let create = (flags & 0x40) != 0;
    let exclusive = (flags & 0x80) != 0;
    let truncate = (flags & 0x200) != 0;
    let append = (flags & 0x400) != 0;
    OpenFlags {
        read,
        write,
        create,
        truncate,
        append,
        exclusive,
    }
}

/// Host Unix domain socket server exposing a [`MaboxVfsEngine`] directly to
/// `gVisor` Sentry over `lisafs` (ADR-015 Phase 3).
#[derive(Debug)]
pub struct LisafsUnixServer {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    #[cfg(unix)]
    worker: Option<std::thread::JoinHandle<()>>,
}

impl LisafsUnixServer {
    /// Returns the host Unix domain socket path bound by this server.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Binds a Unix domain socket at `socket_path` and serves incoming `gVisor`
    /// `lisafs` connections directly from `engine` on a background thread.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::UnsupportedPlatform`] on non-Unix hosts or
    /// [`VfsError::Io`] if socket binding fails.
    #[cfg(unix)]
    pub fn bind(
        engine: Arc<MaboxVfsEngine>,
        socket_path: impl Into<PathBuf>,
    ) -> Result<Self, VfsError> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let worker = std::thread::Builder::new()
            .name(format!("mabox-lisafs-{}", engine.mount_name()))
            .spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let Ok(writer) = stream.try_clone() else {
                                continue;
                            };
                            let session = LisafsSession::new(Arc::clone(&engine));
                            std::thread::spawn(move || {
                                let _ = session.serve_stream(stream, writer);
                            });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            stop,
            worker: Some(worker),
        })
    }

    /// Non-Unix stub returning [`VfsError::UnsupportedPlatform`].
    ///
    /// # Errors
    ///
    /// Always returns [`VfsError::UnsupportedPlatform`] on non-Unix platforms.
    #[cfg(not(unix))]
    pub fn bind(
        _engine: Arc<MaboxVfsEngine>,
        _socket_path: impl Into<PathBuf>,
    ) -> Result<Self, VfsError> {
        Err(VfsError::UnsupportedPlatform(
            "gVisor direct lisafs Unix domain sockets require a Unix host".to_owned(),
        ))
    }
}

impl Drop for LisafsUnixServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(unix)]
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use mabox_control::{ObjectStoreMountConfig, ObjectStorePermissions, VfsSyncMode};

    use super::*;
    use crate::backend::InMemoryObjectStore;
    use crate::cache::{TenantReadCache, VfsCacheConfig};
    use crate::engine::VfsEngineOptions;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lisafs_session_handles_mount_walk_read_create_write_readdir_statfs_rename_and_rejects_bind()
    {
        let root = std::env::temp_dir().join(format!("mabox-lisafs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "data"));
        store.seed_object("hello.txt", b"world");

        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".to_owned(),
            bucket: "data".to_owned(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                max_append_bytes: 0,
            },
            sync_mode: VfsSyncMode::WriteThrough,
            ..ObjectStoreMountConfig::default()
        };
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new("data", "tenant-1", "/mnt/data", root.join("stage"), 1, cfg),
                store.clone(),
                cache,
            )
            .unwrap(),
        );
        let session = LisafsSession::new(engine);

        // 1) MOUNT -> root_fd
        let (id, payload) = session.dispatch(msg_id::MOUNT, &[]);
        assert_eq!(id, msg_id::MOUNT);
        let root_fd = u64::from_le_bytes(payload[0..8].try_into().unwrap());

        // 2) WALK ["hello.txt"]
        let mut walk_req = Vec::new();
        walk_req.extend_from_slice(&root_fd.to_le_bytes());
        walk_req.extend_from_slice(&1_u16.to_le_bytes());
        push_str(&mut walk_req, "hello.txt");
        let (id, walk_resp) = session.dispatch(msg_id::WALK, &walk_req);
        assert_eq!(id, msg_id::WALK);
        assert_eq!(u16::from_le_bytes(walk_resp[0..2].try_into().unwrap()), 1);
        let hello_fd = u64::from_le_bytes(walk_resp[2..10].try_into().unwrap());

        // 3) OPEN_AT + PREAD + CLOSE
        let mut open_req = Vec::new();
        open_req.extend_from_slice(&hello_fd.to_le_bytes());
        open_req.extend_from_slice(&0_u32.to_le_bytes()); // O_RDONLY
        let (id, open_resp) = session.dispatch(msg_id::OPEN_AT, &open_req);
        assert_eq!(id, msg_id::OPEN_AT);
        let read_open_fd = u64::from_le_bytes(open_resp[0..8].try_into().unwrap());

        let mut pread_req = Vec::new();
        pread_req.extend_from_slice(&read_open_fd.to_le_bytes());
        pread_req.extend_from_slice(&0_u64.to_le_bytes());
        pread_req.extend_from_slice(&64_u32.to_le_bytes());
        let (id, pread_resp) = session.dispatch(msg_id::PREAD, &pread_req);
        assert_eq!(id, msg_id::PREAD);
        let read_len = u32::from_le_bytes(pread_resp[0..4].try_into().unwrap()) as usize;
        assert_eq!(&pread_resp[4..4 + read_len], b"world");

        // 4) OPEN_CREATE_AT -> PWRITE -> CLOSE (writes through to object store!)
        let mut create_req = Vec::new();
        create_req.extend_from_slice(&root_fd.to_le_bytes());
        push_str(&mut create_req, "out.txt");
        create_req.extend_from_slice(&0o644_u32.to_le_bytes());
        create_req.extend_from_slice(&(1_u32 | 0x40_u32).to_le_bytes());
        let (id, create_resp) = session.dispatch(msg_id::OPEN_CREATE_AT, &create_req);
        assert_eq!(id, msg_id::OPEN_CREATE_AT);
        // Inode is 8 (fd) + 32 (stat) = 40 bytes, followed by open_fd (8 bytes).
        let write_open_fd = u64::from_le_bytes(create_resp[40..48].try_into().unwrap());

        let mut pwrite_req = Vec::new();
        pwrite_req.extend_from_slice(&write_open_fd.to_le_bytes());
        pwrite_req.extend_from_slice(&0_u64.to_le_bytes());
        pwrite_req.extend_from_slice(&6_u32.to_le_bytes());
        pwrite_req.extend_from_slice(b"lisafs");
        let (id, pwrite_resp) = session.dispatch(msg_id::PWRITE, &pwrite_req);
        assert_eq!(id, msg_id::PWRITE);
        assert_eq!(u64::from_le_bytes(pwrite_resp[0..8].try_into().unwrap()), 6);

        let mut close_req = Vec::new();
        close_req.extend_from_slice(&1_u32.to_le_bytes());
        close_req.extend_from_slice(&write_open_fd.to_le_bytes());
        let (id, _) = session.dispatch(msg_id::CLOSE, &close_req);
        assert_eq!(id, msg_id::CLOSE);
        assert_eq!(
            crate::backend::VfsObjectStore::get_range(store.as_ref(), "out.txt", 0, 64)
                .unwrap()
                .0,
            b"lisafs"
        );

        // 5) GETDENTS64 + STAT_FS + RENAME_AT + UNLINK_AT
        let mut dents_req = Vec::new();
        dents_req.extend_from_slice(&root_fd.to_le_bytes());
        dents_req.extend_from_slice(&4096_u32.to_le_bytes());
        let (id, dents_resp) = session.dispatch(msg_id::GETDENTS64, &dents_req);
        assert_eq!(id, msg_id::GETDENTS64);
        assert!(u32::from_le_bytes(dents_resp[0..4].try_into().unwrap()) >= 2);

        let (id, statfs_resp) = session.dispatch(msg_id::STAT_FS, &[]);
        assert_eq!(id, msg_id::STAT_FS);
        assert_eq!(statfs_resp.len(), 48);

        let mut rename_req = Vec::new();
        rename_req.extend_from_slice(&root_fd.to_le_bytes());
        push_str(&mut rename_req, "out.txt");
        rename_req.extend_from_slice(&root_fd.to_le_bytes());
        push_str(&mut rename_req, "final.txt");
        let (id, _) = session.dispatch(msg_id::RENAME_AT, &rename_req);
        assert_eq!(id, msg_id::RENAME_AT);
        assert_eq!(
            crate::backend::VfsObjectStore::get_range(store.as_ref(), "final.txt", 0, 64)
                .unwrap()
                .0,
            b"lisafs"
        );

        let mut unlink_req = Vec::new();
        unlink_req.extend_from_slice(&root_fd.to_le_bytes());
        push_str(&mut unlink_req, "final.txt");
        unlink_req.extend_from_slice(&0_u32.to_le_bytes());
        let (id, _) = session.dispatch(msg_id::UNLINK_AT, &unlink_req);
        assert_eq!(id, msg_id::UNLINK_AT);
        assert!(
            crate::backend::VfsObjectStore::head_object(store.as_ref(), "final.txt")
                .unwrap()
                .is_none()
        );

        // 6) BIND_AT (Unix domain socket creation) strictly rejected with EOPNOTSUPP.
        let (id, err_payload) = session.dispatch(msg_id::BIND_AT, &[]);
        assert_eq!(id, msg_id::ERROR);
        assert_eq!(
            u32::from_le_bytes(err_payload[0..4].try_into().unwrap()),
            posix_errno::EOPNOTSUPP as u32
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn lisafs_unix_server_accepts_client_round_trip() {
        use std::os::unix::net::UnixStream;

        let root = std::env::temp_dir().join(format!("mabox-lisafs-uds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "uds"));
        store.seed_object("ping.txt", b"pong");
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new(
                    "uds",
                    "tenant-1",
                    "/mnt/uds",
                    root.join("stage"),
                    1,
                    ObjectStoreMountConfig {
                        endpoint: "https://oss.example.com".to_owned(),
                        bucket: "uds".to_owned(),
                        ..ObjectStoreMountConfig::default()
                    },
                ),
                store,
                cache,
            )
            .unwrap(),
        );
        let sock_path = root.join("lisafs.sock");
        let server = LisafsUnixServer::bind(engine, &sock_path).unwrap();

        let mut client = UnixStream::connect(server.socket_path()).unwrap();
        write_lisafs_message(&mut client, msg_id::MOUNT, &[]).unwrap();
        let reply = read_lisafs_message_opt(&mut client).unwrap().unwrap();
        assert_eq!(reply.msg_id, msg_id::MOUNT);
        assert!(reply.payload.len() >= 44);

        drop(client);
        drop(server);
        assert!(!sock_path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lisafs_malformed_walk_leaks_zero_control_fds_and_pread_caps_reply_size() {
        let root =
            std::env::temp_dir().join(format!("mabox-lisafs-bughunt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b"));
        store.seed_object("dir/file.txt", b"hello");
        // Seed an object larger than MAX_LISAFS_MESSAGE_BYTES (2 MiB + 16 KiB).
        store.seed_object(
            "large.bin",
            vec![0x55_u8; MAX_LISAFS_MESSAGE_BYTES + 16 * 1024],
        );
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
        let session = LisafsSession::new(engine);
        let (mount_id, mount_resp) = session.dispatch(msg_id::MOUNT, &[]);
        assert_eq!(mount_id, msg_id::MOUNT);
        let root_fd = u64::from_le_bytes(mount_resp[0..8].try_into().unwrap());
        let fds_before = session
            .control_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();

        // Bug #8b: malformed 2-component WALK where component 0 ("dir") succeeds and component 1
        // is truncated/missing MUST NOT leak the control FD allocated for "dir"!
        let mut bad_walk = Vec::new();
        bad_walk.extend_from_slice(&root_fd.to_le_bytes());
        bad_walk.extend_from_slice(&2_u16.to_le_bytes());
        bad_walk.extend_from_slice(&3_u32.to_le_bytes());
        bad_walk.extend_from_slice(b"dir");
        // Component 1 intentionally omitted -> EINVAL!
        let (walk_id, _) = session.dispatch(msg_id::WALK, &bad_walk);
        assert_eq!(walk_id, msg_id::ERROR);
        let fds_after = session
            .control_fds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        assert_eq!(
            fds_after,
            fds_before,
            "malformed WALK leaked {} control_fds!",
            fds_after.saturating_sub(fds_before)
        );

        // Bug #8c: PREAD requesting u32::MAX bytes on a >2 MiB file MUST return a POSIX short
        // read <= MAX_LISAFS_MESSAGE_BYTES - 4 so write_lisafs_message always succeeds!
        let mut walk_large = Vec::new();
        walk_large.extend_from_slice(&root_fd.to_le_bytes());
        walk_large.extend_from_slice(&1_u16.to_le_bytes());
        walk_large.extend_from_slice(&9_u32.to_le_bytes());
        walk_large.extend_from_slice(b"large.bin");
        let (wl_id, wl_resp) = session.dispatch(msg_id::WALK, &walk_large);
        assert_eq!(wl_id, msg_id::WALK);
        let large_ctrl_fd = u64::from_le_bytes(wl_resp[2..10].try_into().unwrap());

        let mut open_req = Vec::new();
        open_req.extend_from_slice(&large_ctrl_fd.to_le_bytes());
        open_req.extend_from_slice(&0_u32.to_le_bytes()); // O_RDONLY
        let (open_msg_id, open_resp) = session.dispatch(msg_id::OPEN_AT, &open_req);
        assert_eq!(open_msg_id, msg_id::OPEN_AT);
        let open_fd = u64::from_le_bytes(open_resp[0..8].try_into().unwrap());

        let mut pread_req = Vec::new();
        pread_req.extend_from_slice(&open_fd.to_le_bytes());
        pread_req.extend_from_slice(&0_u64.to_le_bytes());
        pread_req.extend_from_slice(&u32::MAX.to_le_bytes());
        let (pread_id, pread_resp) = session.dispatch(msg_id::PREAD, &pread_req);
        assert_eq!(pread_id, msg_id::PREAD);
        assert!(
            pread_resp.len() <= MAX_LISAFS_MESSAGE_BYTES,
            "PREAD reply {} bytes exceeds MAX_LISAFS_MESSAGE_BYTES ({MAX_LISAFS_MESSAGE_BYTES}) and would break wire framing!",
            pread_resp.len()
        );
        let mut wire = Vec::new();
        write_lisafs_message(&mut wire, pread_id, &pread_resp)
            .expect("PREAD reply must always fit in a valid lisafs wire frame");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lisafs_control_fd_pins_and_streaming_getdents64_paginate_without_inode_pressure() {
        let root = std::env::temp_dir().join(format!(
            "mabox-lisafs-stream-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);

        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b"));
        for i in 0..200_u32 {
            store.seed_object(format!("f-{i:04}.txt"), b"v");
        }
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".to_owned(),
            bucket: "b".to_owned(),
            quotas: mabox_control::VfsMountQuotas {
                max_inodes: 8,
                ..mabox_control::VfsMountQuotas::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new("b", "tenant-1", "/mnt/b", root.join("stage"), 1, cfg),
                store,
                cache,
            )
            .unwrap(),
        );
        let session = LisafsSession::new(Arc::clone(&engine));
        let (mid, mresp) = session.dispatch(msg_id::MOUNT, &[]);
        assert_eq!(mid, msg_id::MOUNT);
        let root_fd = u64::from_le_bytes(mresp[0..8].try_into().unwrap());

        // 1) Stream all 200 entries with tiny 256-byte chunks -> resident inodes stay at ROOT_INO (1)!
        let mut total_entries = 0u32;
        loop {
            let mut req = Vec::new();
            req.extend_from_slice(&root_fd.to_le_bytes());
            req.extend_from_slice(&256_u32.to_le_bytes());
            let (id, resp) = session.dispatch(msg_id::GETDENTS64, &req);
            assert_eq!(id, msg_id::GETDENTS64);
            let count = u32::from_le_bytes(resp[0..4].try_into().unwrap());
            if count == 0 {
                break;
            }
            total_entries += count;
        }
        assert_eq!(total_entries, 200);
        assert_eq!(engine.resident_inode_count(), 1);

        // 2) WALK pins the walked inode (`lisafs_pins == 1`), and CLOSE unpins it (`lisafs_pins == 0`).
        let mut walk_req = Vec::new();
        walk_req.extend_from_slice(&root_fd.to_le_bytes());
        walk_req.extend_from_slice(&1_u16.to_le_bytes());
        push_str(&mut walk_req, "f-0000.txt");
        let (wid, wresp) = session.dispatch(msg_id::WALK, &walk_req);
        assert_eq!(wid, msg_id::WALK);
        let ctrl_fd = u64::from_le_bytes(wresp[2..10].try_into().unwrap());
        let walked_ino = u64::from_le_bytes(wresp[10..18].try_into().unwrap());
        assert_eq!(engine.inode_pin_state(walked_ino).unwrap().lisafs_pins, 1);

        let mut close_req = Vec::new();
        close_req.extend_from_slice(&1_u32.to_le_bytes());
        close_req.extend_from_slice(&ctrl_fd.to_le_bytes());
        let (cid, _) = session.dispatch(msg_id::CLOSE, &close_req);
        assert_eq!(cid, msg_id::CLOSE);
        assert_eq!(engine.inode_pin_state(walked_ino).unwrap().lisafs_pins, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
