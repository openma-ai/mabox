//! Zero-dependency Linux `io_uring` & kernel `sendfile(2)` data-plane acceleration
//! for Tier-2 Peer CAS fan-out (`#148`) and `NVMe` Quorum WAL / staging writes (`#121`).
//!
//! Design principles (`AGENTS.md`):
//! - **Auto-promote strictly superior kernel paths**: probes `io_uring_setup` once at runtime
//!   and uses native Linux `io_uring` (`IORING_OP_READ`, `IORING_OP_WRITE`, `IOSQE_IO_LINK`/
//!   `IOSQE_IO_DRAIN` `IORING_OP_FSYNC`, `IORING_OP_SEND_ZC`) and `sendfile(2)` automatically
//!   without exposing mandatory tuning knobs.
//! - **Zero gratuitous dependencies**: talks directly to the stable Linux kernel UAPI via `libc`
//!   (matching `linux_ublk.rs`), keeping `Cargo.lock` and `deny.toml` clean.
//! - **Cross-platform parity**: compiles cleanly on Linux, macOS, and Windows (`--locked`),
//!   falling back transparently to portable POSIX/stdlib I/O on non-Linux hosts or restricted
//!   seccomp profiles.

#![deny(unsafe_op_in_unsafe_fn)]

use std::fs::File;
use std::io;

/// Default `io_uring` submission queue depth for batched `NVMe` & socket operations.
pub const DEFAULT_IO_URING_QUEUE_DEPTH: u32 = 64;

/// Returns `true` when the running kernel allows Linux `io_uring` data-plane operations.
///
/// Probed once and cached process-wide. Always returns `false` on non-Linux targets.
#[must_use]
pub fn is_io_uring_dataplane_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_impl::is_io_uring_supported_cached()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Returns `true` when Linux kernel zero-copy `sendfile(2)` is available on this platform.
#[must_use]
pub const fn is_zero_copy_sendfile_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Transfers `len` bytes starting at `offset` from `file` directly into raw TCP socket `tcp_fd`
/// using Linux kernel zero-copy `sendfile(2)` (`0` userspace buffer copies, `0` heap allocations).
///
/// Does not mutate `file`'s current seek cursor (passes an explicit kernel offset).
///
/// # Errors
///
/// Returns [`io::ErrorKind::Unsupported`] on non-Linux platforms, or the underlying OS I/O error
/// (including `EINVAL` if the destination socket does not support `sendfile`).
#[cfg(target_os = "linux")]
pub fn zero_copy_send_file_range(
    file: &File,
    tcp_fd: i32,
    offset: u64,
    len: u64,
) -> io::Result<u64> {
    linux_impl::sendfile_range(file, tcp_fd, offset, len)
}

/// Cross-platform stub for [`zero_copy_send_file_range`] returning [`io::ErrorKind::Unsupported`].
///
/// # Errors
///
/// Always returns [`io::ErrorKind::Unsupported`] on non-Linux targets so callers fall back
/// seamlessly to buffered streaming.
#[cfg(not(target_os = "linux"))]
pub fn zero_copy_send_file_range(
    _file: &File,
    _tcp_fd: i32,
    _offset: u64,
    _len: u64,
) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sendfile zero-copy requires Linux",
    ))
}

/// Sends a protocol/HTTP header on `tcp_fd` with `MSG_MORE` on Linux so the kernel coalesces
/// the header with the immediately following `sendfile(2)` or `IORING_OP_SEND_ZC` payload into
/// the first MSS-sized TCP segment (zero extra `setsockopt(TCP_CORK)` syscalls).
///
/// # Errors
///
/// Returns [`io::Error`] on socket failure or [`io::ErrorKind::Unsupported`] on non-Linux.
#[cfg(target_os = "linux")]
pub fn send_tcp_header_more(tcp_fd: i32, header: &[u8]) -> io::Result<()> {
    linux_impl::send_all_with_flags(tcp_fd, header, libc::MSG_NOSIGNAL | libc::MSG_MORE)?;
    Ok(())
}

/// Cross-platform stub for [`send_tcp_header_more`] returning [`io::ErrorKind::Unsupported`].
///
/// # Errors
///
/// Always returns [`io::ErrorKind::Unsupported`] on non-Linux targets.
#[cfg(not(target_os = "linux"))]
pub fn send_tcp_header_more(_tcp_fd: i32, _header: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "MSG_MORE header coalescing requires Linux",
    ))
}

/// Sends an in-memory byte slice over `tcp_fd` using a lazily initialized per-thread Linux
/// `IoUringDataPlane` (`IORING_OP_SEND_ZC` with full `IORING_CQE_F_NOTIF` draining), falling
/// back automatically to blocking `send(2)` if the kernel rejects `SEND_ZC`.
///
/// # Errors
///
/// Returns [`io::Error`] on socket failure or [`io::ErrorKind::Unsupported`] on non-Linux.
#[cfg(target_os = "linux")]
pub fn zero_copy_send_memory_slice(tcp_fd: i32, buf: &[u8]) -> io::Result<usize> {
    use std::cell::RefCell;

    thread_local! {
        static SEND_ZC_PLANE: RefCell<Option<IoUringDataPlane>> = const { RefCell::new(None) };
    }

    SEND_ZC_PLANE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let dp = guard.get_or_insert_with(|| IoUringDataPlane::open_with_depth(16));
        dp.send_zc_all(tcp_fd, buf)
    })
}

/// Cross-platform stub for [`zero_copy_send_memory_slice`] returning [`io::ErrorKind::Unsupported`].
///
/// # Errors
///
/// Always returns [`io::ErrorKind::Unsupported`] on non-Linux targets.
#[cfg(not(target_os = "linux"))]
pub fn zero_copy_send_memory_slice(_tcp_fd: i32, _buf: &[u8]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "io_uring SEND_ZC requires Linux",
    ))
}

/// Reusable per-thread Linux `io_uring` data-plane ring supporting:
/// - Single-syscall linked `IORING_OP_WRITE` + `IORING_OP_FSYNC` (`IORING_FSYNC_DATASYNC`)
/// - Single-syscall batched parallel `N × IORING_OP_WRITE` + drained `IORING_OP_FSYNC`
/// - Single-syscall batched parallel `N × IORING_OP_READ` (saturating `NVMe` hardware queue depth)
/// - Linux 6.0+ zero-copy `IORING_OP_SEND_ZC` with airtight `IORING_CQE_F_NOTIF` borrow draining
///
/// Falls back cleanly to portable synchronous file/socket I/O on non-Linux targets or hosts
/// where `io_uring_setup` is blocked by seccomp.
pub struct IoUringDataPlane {
    #[cfg(target_os = "linux")]
    ring: Option<linux_impl::DataPlaneRing>,
}

impl std::fmt::Debug for IoUringDataPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoUringDataPlane")
            .field("using_io_uring", &self.is_using_io_uring())
            .finish()
    }
}

impl IoUringDataPlane {
    /// Creates an [`IoUringDataPlane`] with [`DEFAULT_IO_URING_QUEUE_DEPTH`], auto-promoting
    /// to native Linux `io_uring` when supported and falling back to portable I/O otherwise.
    #[must_use]
    pub fn open_auto() -> Self {
        Self::open_with_depth(DEFAULT_IO_URING_QUEUE_DEPTH)
    }

    /// Creates an [`IoUringDataPlane`] with requested submission queue depth `queue_depth`
    /// (clamped to `8..=256`, rounded up to a power of two).
    #[must_use]
    pub fn open_with_depth(queue_depth: u32) -> Self {
        #[cfg(target_os = "linux")]
        {
            let depth = queue_depth.clamp(8, 256).next_power_of_two();
            let ring = linux_impl::DataPlaneRing::new(depth).ok();
            Self { ring }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = queue_depth;
            Self {}
        }
    }

    /// Returns `true` when this instance is actively backed by a live kernel `io_uring` ring.
    #[must_use]
    pub const fn is_using_io_uring(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.ring.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Writes `buf` at `offset` into `file` and commits `fdatasync` in a single linked
    /// `io_uring_enter` syscall (`IOSQE_IO_LINK`: `WRITE -> FSYNC_DATASYNC`) on Linux, or
    /// `write_all_at` + `sync_data` on fallback platforms.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if writing or syncing fails.
    pub fn write_and_datasync(&mut self, file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return file.sync_data();
        }
        #[cfg(target_os = "linux")]
        if let Some(ref mut ring) = self.ring {
            return ring.write_and_datasync(file, offset, buf);
        }
        portable_write_at(file, offset, buf)?;
        file.sync_data()
    }

    /// Submits all `(offset, slice)` writes in `ops` in parallel followed by an `IOSQE_IO_DRAIN`
    /// `IORING_OP_FSYNC` (`IORING_FSYNC_DATASYNC`) in a single `io_uring_enter` syscall on Linux,
    /// exposing real `NVMe` hardware queue depth while collapsing `N + 1` syscalls down to `1`.
    ///
    /// **Hardware Pareto note (Linux 6.8 `NVMe` ablation)**: use this method on `O_DIRECT` or raw
    /// block-device descriptors where the kernel dispatches directly to `NVMe` queues; for
    /// buffered `ext4` page-cache files, Linux dispatches `IORING_OP_WRITE` via `io-wq` worker
    /// threads, so standard `pwrite + fdatasync` remains strictly faster on buffered `ext4`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if any write in the batch or the trailing `fdatasync` fails.
    pub fn write_batch_and_datasync(
        &mut self,
        file: &File,
        ops: &[(u64, &[u8])],
    ) -> io::Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(ref mut ring) = self.ring {
            return ring.write_batch_and_datasync(file, ops);
        }
        for &(offset, buf) in ops {
            portable_write_at(file, offset, buf)?;
        }
        file.sync_data()
    }

    /// Submits all `(offset, dst_slice)` reads in `ops` concurrently in a single `io_uring_enter`
    /// syscall on Linux (`IORING_OP_READ`), saturating `NVMe` random read IOPS.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if any read fails or encounters unexpected EOF.
    pub fn read_batch(&mut self, file: &File, ops: &mut [(u64, &mut [u8])]) -> io::Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(ref mut ring) = self.ring {
            return ring.read_batch(file, ops);
        }
        for (offset, dst) in ops.iter_mut() {
            portable_read_exact_at(file, *offset, dst)?;
        }
        Ok(())
    }

    /// Sends all bytes of `buf` over raw TCP socket `tcp_fd` using Linux 6.0+ `IORING_OP_SEND_ZC`
    /// (strictly awaiting both the completion CQE and `IORING_CQE_F_NOTIF` before returning so
    /// the kernel holds zero lingering DMA references to `buf`).
    ///
    /// Automatically falls back to standard `send(2)` if the kernel rejects `SEND_ZC` (`EINVAL` /
    /// `EOPNOTSUPP`) or on non-Linux targets.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on socket failure or [`io::ErrorKind::Unsupported`] on non-Linux.
    #[cfg(target_os = "linux")]
    pub fn send_zc_all(&mut self, tcp_fd: i32, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(ref mut ring) = self.ring {
            match ring.send_zc_all(tcp_fd, buf) {
                Ok(n) => return Ok(n),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) => {}
                Err(err) => return Err(err),
            }
        }
        linux_impl::send_all_blocking(tcp_fd, buf)
    }
}

#[cfg(unix)]
fn portable_write_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write_at in portable fallback",
            ));
        }
        offset = offset.saturating_add(n as u64);
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn portable_write_at(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut handle = file.try_clone()?;
    handle.seek(SeekFrom::Start(offset))?;
    handle.write_all(buf)
}

#[cfg(unix)]
fn portable_read_exact_at(file: &File, mut offset: u64, mut dst: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !dst.is_empty() {
        let n = file.read_at(dst, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in portable read_at fallback",
            ));
        }
        offset = offset.saturating_add(n as u64);
        dst = &mut dst[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn portable_read_exact_at(file: &File, offset: u64, dst: &mut [u8]) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut handle = file.try_clone()?;
    handle.seek(SeekFrom::Start(offset))?;
    handle.read_exact(dst)
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs::File;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU32, Ordering};

    const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;

    const IORING_OP_FSYNC: u8 = 3;
    const IORING_OP_READ: u8 = 22;
    const IORING_OP_WRITE: u8 = 23;
    const IORING_OP_SEND_ZC: u8 = 53;

    const IORING_FSYNC_DATASYNC: u32 = 1 << 0;
    const IOSQE_IO_DRAIN: u8 = 1 << 1;
    const IOSQE_IO_LINK: u8 = 1 << 2;

    const IORING_CQE_F_MORE: u32 = 1 << 1;
    const IORING_CQE_F_NOTIF: u32 = 1 << 3;

    const SENDFILE_SLICE_MAX: usize = 4 * 1024 * 1024;
    const SEND_ZC_SLICE_MAX: usize = 4 * 1024 * 1024;

    #[repr(C)]
    #[derive(Default)]
    struct IoSqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        flags: u32,
        dropped: u32,
        array: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        overflow: u32,
        cqes: u32,
        flags: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoUringParams {
        sq_entries: u32,
        cq_entries: u32,
        flags: u32,
        sq_thread_cpu: u32,
        sq_thread_idle: u32,
        features: u32,
        wq_fd: u32,
        resv: [u32; 3],
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoUringSqe64 {
        opcode: u8,
        flags: u8,
        ioprio: u16,
        fd: i32,
        off: u64,
        addr: u64,
        len: u32,
        op_flags: u32,
        user_data: u64,
        buf_index: u16,
        personality: u16,
        splice_fd_in: i32,
        pad2: [u64; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoUringCqe16 {
        user_data: u64,
        res: i32,
        flags: u32,
    }

    const _: () = {
        assert!(size_of::<IoUringSqe64>() == 64);
        assert!(size_of::<IoUringCqe16>() == 16);
    };

    pub fn is_io_uring_supported_cached() -> bool {
        static PROBED: OnceLock<bool> = OnceLock::new();
        *PROBED.get_or_init(|| {
            let mut params = IoUringParams::default();
            // SAFETY: valid zero-initialized `IoUringParams` passed to `SYS_io_uring_setup`.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_setup,
                    8_u32,
                    (&raw mut params).cast::<libc::c_void>(),
                )
            };
            if let Ok(raw) = i32::try_from(fd)
                && raw >= 0
            {
                // SAFETY: closing newly returned kernel ring fd.
                unsafe {
                    libc::close(raw);
                }
                true
            } else {
                false
            }
        })
    }

    pub fn sendfile_range(file: &File, tcp_fd: i32, offset: u64, len: u64) -> io::Result<u64> {
        let in_fd = file.as_raw_fd();
        let mut cur_offset = libc::off_t::try_from(offset).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "sendfile offset overflows off_t",
            )
        })?;
        let mut remaining = len;
        let mut total_sent = 0_u64;

        while remaining > 0 {
            let want = usize::try_from(remaining.min(SENDFILE_SLICE_MAX as u64))
                .unwrap_or(SENDFILE_SLICE_MAX);
            // SAFETY: valid open file fd and TCP socket fd, explicit `cur_offset` pointer.
            let written = unsafe { libc::sendfile(tcp_fd, in_fd, &raw mut cur_offset, want) };
            if written < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sendfile reached unexpected EOF",
                ));
            }
            let sent = written as u64;
            remaining = remaining.saturating_sub(sent);
            total_sent = total_sent.saturating_add(sent);
        }
        Ok(total_sent)
    }

    pub fn send_all_blocking(tcp_fd: i32, buf: &[u8]) -> io::Result<usize> {
        send_all_with_flags(tcp_fd, buf, libc::MSG_NOSIGNAL)
    }

    pub fn send_all_with_flags(tcp_fd: i32, mut buf: &[u8], flags: i32) -> io::Result<usize> {
        let total = buf.len();
        while !buf.is_empty() {
            // SAFETY: valid buffer slice and socket fd.
            let n = unsafe {
                libc::send(
                    tcp_fd,
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    flags,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "socket closed during send",
                ));
            }
            buf = &buf[usize::try_from(n).unwrap_or(buf.len())..];
        }
        Ok(total)
    }

    fn mmap_ring(fd: RawFd, len: usize, offset: i64) -> io::Result<*mut u8> {
        // SAFETY: mapping valid `io_uring` ring offset from owned `ring_fd`.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            Err(io::Error::last_os_error())
        } else {
            Ok(ptr.cast::<u8>())
        }
    }

    pub struct DataPlaneRing {
        ring_fd: OwnedFd,
        sq_ring_ptr: *mut u8,
        sq_ring_len: usize,
        cq_ring_ptr: *mut u8,
        cq_ring_len: usize,
        sqes_ptr: *mut u8,
        sqes_len: usize,
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
        sq_mask: u32,
        cq_mask: u32,
        sq_capacity: u32,
    }

    // SAFETY: `DataPlaneRing` owns its file descriptor and mmap regions exclusively.
    unsafe impl Send for DataPlaneRing {}

    impl Drop for DataPlaneRing {
        fn drop(&mut self) {
            // SAFETY: all 3 regions were mapped in `new` with matching lengths.
            unsafe {
                libc::munmap(self.sqes_ptr.cast(), self.sqes_len);
                libc::munmap(self.cq_ring_ptr.cast(), self.cq_ring_len);
                libc::munmap(self.sq_ring_ptr.cast(), self.sq_ring_len);
            }
        }
    }

    #[allow(clippy::cast_ptr_alignment)]
    impl DataPlaneRing {
        pub fn new(entries: u32) -> io::Result<Self> {
            let mut params = IoUringParams::default();
            // SAFETY: valid zero-initialized `IoUringParams`.
            let raw_fd = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_setup,
                    entries,
                    (&raw mut params).cast::<libc::c_void>(),
                )
            };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let raw_fd = i32::try_from(raw_fd).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "io_uring fd out of range")
            })?;
            // SAFETY: kernel returned a fresh owned fd >= 0.
            let ring_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let sq_ring_len =
                (params.sq_off.array as usize) + (params.sq_entries as usize) * size_of::<u32>();
            let cq_ring_len = (params.cq_off.cqes as usize)
                + (params.cq_entries as usize) * size_of::<IoUringCqe16>();
            let sqes_len = (params.sq_entries as usize) * size_of::<IoUringSqe64>();

            let sq_ring_ptr = mmap_ring(ring_fd.as_raw_fd(), sq_ring_len, IORING_OFF_SQ_RING)?;
            let cq_ring_ptr = match mmap_ring(ring_fd.as_raw_fd(), cq_ring_len, IORING_OFF_CQ_RING)
            {
                Ok(p) => p,
                Err(e) => {
                    // SAFETY: `sq_ring_ptr` was mapped above.
                    unsafe {
                        libc::munmap(sq_ring_ptr.cast(), sq_ring_len);
                    }
                    return Err(e);
                }
            };
            let sqes_ptr = match mmap_ring(ring_fd.as_raw_fd(), sqes_len, IORING_OFF_SQES) {
                Ok(p) => p,
                Err(e) => {
                    // SAFETY: both rings were mapped above.
                    unsafe {
                        libc::munmap(cq_ring_ptr.cast(), cq_ring_len);
                        libc::munmap(sq_ring_ptr.cast(), sq_ring_len);
                    }
                    return Err(e);
                }
            };

            // SAFETY: offsets validated by kernel `io_uring_setup`.
            let sq_mask = unsafe {
                *sq_ring_ptr
                    .add(params.sq_off.ring_mask as usize)
                    .cast::<u32>()
            };
            let cq_mask = unsafe {
                *cq_ring_ptr
                    .add(params.cq_off.ring_mask as usize)
                    .cast::<u32>()
            };

            Ok(Self {
                ring_fd,
                sq_ring_ptr,
                sq_ring_len,
                cq_ring_ptr,
                cq_ring_len,
                sqes_ptr,
                sqes_len,
                sq_off: params.sq_off,
                cq_off: params.cq_off,
                sq_mask,
                cq_mask,
                sq_capacity: params.sq_entries,
            })
        }

        fn push_sqe(&mut self, sqe: IoUringSqe64) {
            // SAFETY: offsets and mask validated by kernel during `io_uring_setup`.
            unsafe {
                let tail_ptr = self
                    .sq_ring_ptr
                    .add(self.sq_off.tail as usize)
                    .cast::<AtomicU32>();
                let tail = (*tail_ptr).load(Ordering::Relaxed);
                let index = tail & self.sq_mask;
                let sqe_slot = self.sqes_ptr.cast::<IoUringSqe64>().add(index as usize);
                ptr::write(sqe_slot, sqe);
                let array_slot = self
                    .sq_ring_ptr
                    .add(self.sq_off.array as usize)
                    .cast::<u32>()
                    .add(index as usize);
                ptr::write(array_slot, index);
                (*tail_ptr).store(tail.wrapping_add(1), Ordering::Release);
            }
        }

        fn enter(&self, to_submit: u32, min_complete: u32) -> io::Result<u32> {
            let flags = if min_complete > 0 {
                IORING_ENTER_GETEVENTS
            } else {
                0
            };
            // SAFETY: valid `ring_fd` and null sigset.
            let res = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.ring_fd.as_raw_fd(),
                    to_submit,
                    min_complete,
                    flags,
                    ptr::null::<libc::c_void>(),
                    0_usize,
                )
            };
            if res < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(u32::try_from(res).unwrap_or(0))
            }
        }

        fn try_pop_cqe(&mut self) -> Option<IoUringCqe16> {
            // SAFETY: offsets and mask validated by kernel during `io_uring_setup`.
            unsafe {
                let head_ptr = self
                    .cq_ring_ptr
                    .add(self.cq_off.head as usize)
                    .cast::<AtomicU32>();
                let tail_ptr = self
                    .cq_ring_ptr
                    .add(self.cq_off.tail as usize)
                    .cast::<AtomicU32>();
                let head = (*head_ptr).load(Ordering::Relaxed);
                let tail = (*tail_ptr).load(Ordering::Acquire);
                if head == tail {
                    return None;
                }
                let index = head & self.cq_mask;
                let cqe = *self
                    .cq_ring_ptr
                    .add(self.cq_off.cqes as usize)
                    .cast::<IoUringCqe16>()
                    .add(index as usize);
                (*head_ptr).store(head.wrapping_add(1), Ordering::Release);
                Some(cqe)
            }
        }

        fn submit_and_wait_all(
            &mut self,
            mut to_submit: u32,
            expected_cqes: usize,
            out: &mut Vec<IoUringCqe16>,
        ) -> io::Result<()> {
            out.clear();
            while out.len() < expected_cqes {
                let remaining = u32::try_from(expected_cqes - out.len()).unwrap_or(1);
                match self.enter(to_submit, remaining) {
                    Ok(submitted) => {
                        to_submit = to_submit.saturating_sub(submitted);
                        while let Some(cqe) = self.try_pop_cqe() {
                            out.push(cqe);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(())
        }

        pub fn write_and_datasync(
            &mut self,
            file: &File,
            offset: u64,
            buf: &[u8],
        ) -> io::Result<()> {
            let fd = file.as_raw_fd();
            let mut cur_off = offset;
            let mut slice = buf;
            let mut cqes = Vec::with_capacity(2);

            while !slice.is_empty() {
                let chunk_len =
                    u32::try_from(slice.len().min(u32::MAX as usize)).unwrap_or(u32::MAX);
                let is_final = chunk_len as usize == slice.len();

                // SAFETY: `IoUringSqe64` is plain C POD data.
                let mut write_sqe: IoUringSqe64 = unsafe { zeroed() };
                write_sqe.opcode = IORING_OP_WRITE;
                write_sqe.flags = if is_final { IOSQE_IO_LINK } else { 0 };
                write_sqe.fd = fd;
                write_sqe.off = cur_off;
                write_sqe.addr = slice.as_ptr() as u64;
                write_sqe.len = chunk_len;
                write_sqe.user_data = 1;
                self.push_sqe(write_sqe);

                let expected = if is_final {
                    // SAFETY: `IoUringSqe64` is plain C POD data.
                    let mut fsync_sqe: IoUringSqe64 = unsafe { zeroed() };
                    fsync_sqe.opcode = IORING_OP_FSYNC;
                    fsync_sqe.fd = fd;
                    fsync_sqe.op_flags = IORING_FSYNC_DATASYNC;
                    fsync_sqe.user_data = 2;
                    self.push_sqe(fsync_sqe);
                    2
                } else {
                    1
                };

                self.submit_and_wait_all(
                    u32::try_from(expected).unwrap_or(2),
                    expected,
                    &mut cqes,
                )?;

                let mut written_bytes = 0_usize;
                for cqe in &cqes {
                    if cqe.res < 0 {
                        return Err(io::Error::from_raw_os_error(-cqe.res));
                    }
                    if cqe.user_data == 1 {
                        written_bytes = usize::try_from(cqe.res).unwrap_or(0);
                    }
                }
                if written_bytes == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "io_uring IORING_OP_WRITE returned 0 bytes",
                    ));
                }
                cur_off = cur_off.saturating_add(written_bytes as u64);
                slice = &slice[written_bytes..];
                if !slice.is_empty() && is_final {
                    // Partial write broke the linked fsync; continue loop to finish & fsync.
                }
            }
            Ok(())
        }

        pub fn write_batch_and_datasync(
            &mut self,
            file: &File,
            ops: &[(u64, &[u8])],
        ) -> io::Result<()> {
            let fd = file.as_raw_fd();
            // Reserve 1 SQE slot for trailing drained `IORING_OP_FSYNC`.
            let max_chunk = usize::try_from(self.sq_capacity.saturating_sub(1))
                .unwrap_or(1)
                .max(1);
            let mut cqes = Vec::with_capacity(self.sq_capacity as usize);

            let total_chunks = ops.len().div_ceil(max_chunk);
            for (chunk_idx, batch) in ops.chunks(max_chunk).enumerate() {
                let is_last_batch = chunk_idx + 1 == total_chunks;
                let mut pending = Vec::with_capacity(batch.len());

                for (local_idx, &(offset, data)) in batch.iter().enumerate() {
                    if data.is_empty() {
                        continue;
                    }
                    let len = u32::try_from(data.len()).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "io_uring batch write slice exceeds u32::MAX",
                        )
                    })?;
                    // SAFETY: `IoUringSqe64` is plain C POD data.
                    let mut sqe: IoUringSqe64 = unsafe { zeroed() };
                    sqe.opcode = IORING_OP_WRITE;
                    sqe.fd = fd;
                    sqe.off = offset;
                    sqe.addr = data.as_ptr() as u64;
                    sqe.len = len;
                    sqe.user_data = (local_idx as u64) + 1;
                    self.push_sqe(sqe);
                    pending.push((local_idx, offset, data));
                }

                let mut submitted_count = pending.len();
                if is_last_batch {
                    // SAFETY: `IoUringSqe64` is plain C POD data.
                    let mut fsync_sqe: IoUringSqe64 = unsafe { zeroed() };
                    fsync_sqe.opcode = IORING_OP_FSYNC;
                    fsync_sqe.flags = IOSQE_IO_DRAIN;
                    fsync_sqe.fd = fd;
                    fsync_sqe.op_flags = IORING_FSYNC_DATASYNC;
                    fsync_sqe.user_data = 0;
                    self.push_sqe(fsync_sqe);
                    submitted_count += 1;
                }

                if submitted_count == 0 {
                    continue;
                }

                self.submit_and_wait_all(
                    u32::try_from(submitted_count).unwrap_or(1),
                    submitted_count,
                    &mut cqes,
                )?;

                let mut short_tails: Vec<(u64, &[u8])> = Vec::new();
                for cqe in &cqes {
                    if cqe.res < 0 {
                        return Err(io::Error::from_raw_os_error(-cqe.res));
                    }
                    if cqe.user_data == 0 {
                        continue;
                    }
                    let idx = usize::try_from(cqe.user_data - 1).unwrap_or(0);
                    let written = usize::try_from(cqe.res).unwrap_or(0);
                    let (_, offset, data) = batch
                        .get(idx)
                        .map(|&(o, d)| (idx, o, d))
                        .ok_or_else(|| io::Error::other("unexpected io_uring user_data"))?;
                    if written == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short zero write in io_uring batch",
                        ));
                    }
                    if written < data.len() {
                        short_tails.push((offset.saturating_add(written as u64), &data[written..]));
                    }
                }
                if !short_tails.is_empty() {
                    for (off, tail) in short_tails {
                        self.write_and_datasync(file, off, tail)?;
                    }
                }
            }
            Ok(())
        }

        pub fn read_batch(&mut self, file: &File, ops: &mut [(u64, &mut [u8])]) -> io::Result<()> {
            let fd = file.as_raw_fd();
            let max_chunk = usize::try_from(self.sq_capacity).unwrap_or(1).max(1);
            let mut cqes = Vec::with_capacity(max_chunk);

            for batch in ops.chunks_mut(max_chunk) {
                let mut submitted = 0_usize;
                for (local_idx, (offset, dst)) in batch.iter_mut().enumerate() {
                    if dst.is_empty() {
                        continue;
                    }
                    let len = u32::try_from(dst.len()).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "io_uring batch read slice exceeds u32::MAX",
                        )
                    })?;
                    // SAFETY: `IoUringSqe64` is plain C POD data; `dst` remains pinned & live
                    // until `submit_and_wait_all` completes below.
                    let mut sqe: IoUringSqe64 = unsafe { zeroed() };
                    sqe.opcode = IORING_OP_READ;
                    sqe.fd = fd;
                    sqe.off = *offset;
                    sqe.addr = dst.as_mut_ptr() as u64;
                    sqe.len = len;
                    sqe.user_data = local_idx as u64;
                    self.push_sqe(sqe);
                    submitted += 1;
                }
                if submitted == 0 {
                    continue;
                }
                self.submit_and_wait_all(
                    u32::try_from(submitted).unwrap_or(1),
                    submitted,
                    &mut cqes,
                )?;
                for cqe in &cqes {
                    if cqe.res < 0 {
                        return Err(io::Error::from_raw_os_error(-cqe.res));
                    }
                    let idx = usize::try_from(cqe.user_data).unwrap_or(0);
                    let got = usize::try_from(cqe.res).unwrap_or(0);
                    let (offset, dst) = &mut batch[idx];
                    if got == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "io_uring IORING_OP_READ reached EOF",
                        ));
                    }
                    if got < dst.len() {
                        super::portable_read_exact_at(
                            file,
                            offset.saturating_add(got as u64),
                            &mut dst[got..],
                        )?;
                    }
                }
            }
            Ok(())
        }

        pub fn send_zc_all(&mut self, tcp_fd: RawFd, mut buf: &[u8]) -> io::Result<usize> {
            let total = buf.len();
            while !buf.is_empty() {
                let want = u32::try_from(buf.len().min(SEND_ZC_SLICE_MAX))
                    .unwrap_or(SEND_ZC_SLICE_MAX as u32);
                // SAFETY: `IoUringSqe64` is plain C POD data; `buf` stays alive until BOTH the
                // completion CQE AND any `IORING_CQE_F_NOTIF` CQE have been drained below.
                let mut sqe: IoUringSqe64 = unsafe { zeroed() };
                sqe.opcode = IORING_OP_SEND_ZC;
                sqe.fd = tcp_fd;
                sqe.addr = buf.as_ptr() as u64;
                sqe.len = want;
                sqe.op_flags = u32::try_from(libc::MSG_NOSIGNAL).unwrap_or(0);
                sqe.user_data = 1;
                self.push_sqe(sqe);

                let mut to_submit = 1_u32;
                let mut sent_res: Option<i32> = None;
                let mut waiting_notif = false;

                loop {
                    while let Some(cqe) = self.try_pop_cqe() {
                        if (cqe.flags & IORING_CQE_F_NOTIF) != 0 {
                            waiting_notif = false;
                        } else {
                            sent_res = Some(cqe.res);
                            waiting_notif = (cqe.flags & IORING_CQE_F_MORE) != 0;
                        }
                    }
                    if sent_res.is_some() && !waiting_notif {
                        break;
                    }
                    match self.enter(to_submit, 1) {
                        Ok(n) => to_submit = to_submit.saturating_sub(n),
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(err) => {
                            // If a ZC op is in flight with pending NOTIF, keep waiting so we never
                            // drop `buf` while kernel DMA still holds pages.
                            if waiting_notif {
                                continue;
                            }
                            return Err(err);
                        }
                    }
                }

                let res = sent_res.unwrap_or(0);
                if res < 0 {
                    return Err(io::Error::from_raw_os_error(-res));
                }
                if res == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "io_uring IORING_OP_SEND_ZC returned 0 bytes",
                    ));
                }
                let sent = usize::try_from(res).unwrap_or(0);
                buf = &buf[sent..];
            }
            Ok(total)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn io_uring_dataplane_batch_write_read_and_datasync_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "mabox-iouring-dp-{}-{nanos}.bin",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .expect("create temp file");

        let mut dp = IoUringDataPlane::open_auto();
        let blocks: Vec<Vec<u8>> = (0..16_u8)
            .map(|i| vec![i.wrapping_mul(17).wrapping_add(3); 4096])
            .collect();
        let ops: Vec<(u64, &[u8])> = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| ((i as u64) * 4096, b.as_slice()))
            .collect();
        dp.write_batch_and_datasync(&file, &ops)
            .expect("batch write+datasync");

        let extra = vec![0xAB_u8; 4096];
        dp.write_and_datasync(&file, 16 * 4096, &extra)
            .expect("linked write+datasync");

        let mut read_bufs: Vec<Vec<u8>> = (0..17).map(|_| vec![0_u8; 4096]).collect();
        {
            let mut read_ops: Vec<(u64, &mut [u8])> = read_bufs
                .iter_mut()
                .enumerate()
                .map(|(i, b)| ((i as u64) * 4096, b.as_mut_slice()))
                .collect();
            dp.read_batch(&file, &mut read_ops).expect("batch read");
        }
        for (i, expected) in blocks.iter().enumerate() {
            assert_eq!(&read_bufs[i], expected);
        }
        assert_eq!(read_bufs[16], extra);

        // Verify file contents with standard Read too.
        let mut all = Vec::new();
        file.read_to_end(&mut all).expect("read back");
        assert_eq!(all.len(), 17 * 4096);
        let _ = std::fs::remove_file(&path);
    }
}
