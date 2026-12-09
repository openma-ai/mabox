//! Linux `/dev/ublk-control` (`ublk_drv`) kernel UAPI definitions and native
//! read-only shared page-cache block device implementation (ADR-008).
//!
//! All kernel ABI structures (`UblksrvCtrlCmd`, `UblksrvCtrlDevInfo`,
//! `UblkParamBasic`, `UblkParams`, `UblksrvIoDesc`, `UblksrvIoCmd`) are
//! compiled and size/offset-verified on EVERY platform via compile-time
//! `const` assertions so struct layout regressions are caught even on macOS.
//!
//! On Linux hosts with `/dev/ublk-control` and `io_uring`, `LinuxUblkBackend`
//! registers a read-only `/dev/ublkb<id>` device whose `UBLK_IO_OP_READ` I/O
//! requests are served out of [`crate::backend::SharedPageCache`] backed by
//! [`mabox_storage::MemorySnapshotView`]. Multiple Firecracker microVMs
//! `mmap(..., MAP_PRIVATE)` the same `/dev/ublkb<id>`, sharing a single Linux
//! kernel page-cache copy of all unmodified template memory pages!

use std::mem::{offset_of, size_of};
use std::path::Path;

/// Path to the Linux kernel ublk control character device.
pub const UBLK_CONTROL_DEV: &str = "/dev/ublk-control";

/// Linux ublk control ioctl / `URING_CMD` opcodes (`linux/ublk_cmd.h`).
pub const UBLK_CMD_GET_QUEUE_AFFINITY: u32 = 0x01;
pub const UBLK_CMD_GET_DEV_INFO: u32 = 0x02;
pub const UBLK_CMD_ADD_DEV: u32 = 0x04;
pub const UBLK_CMD_DEL_DEV: u32 = 0x05;
pub const UBLK_CMD_START_DEV: u32 = 0x06;
pub const UBLK_CMD_STOP_DEV: u32 = 0x07;
pub const UBLK_CMD_SET_PARAMS: u32 = 0x08;
pub const UBLK_CMD_GET_PARAMS: u32 = 0x09;

/// Linux ublk per-queue I/O `URING_CMD` opcodes (`linux/ublk_cmd.h`).
pub const UBLK_IO_FETCH_REQ: u32 = 0x20;
pub const UBLK_IO_COMMIT_AND_FETCH_REQ: u32 = 0x21;

/// Linux ublk I/O operation codes stored in `UblksrvIoDesc::op_flags & 0xff`.
pub const UBLK_IO_OP_READ: u32 = 0;
pub const UBLK_IO_OP_WRITE: u32 = 1;
pub const UBLK_IO_OP_FLUSH: u32 = 2;
pub const UBLK_IO_OP_DISCARD: u32 = 3;
pub const UBLK_IO_OP_WRITE_ZEROES: u32 = 5;

/// Linux ublk I/O flag indicating Forced Unit Access (`FUA`) on a write request.
pub const UBLK_IO_F_FUA: u32 = 1 << 9;

/// Linux ublk basic parameter attribute: device is strictly read-only.
pub const UBLK_ATTR_READ_ONLY: u32 = 1 << 0;
/// Linux ublk basic parameter attribute: device exposes a volatile write cache
/// so the kernel block layer delivers `REQ_OP_FLUSH` barriers to userspace.
pub const UBLK_ATTR_VOLATILE_CACHE: u32 = 1 << 2;
/// Linux ublk basic parameter attribute: device honors `REQ_FUA` writes.
pub const UBLK_ATTR_FUA: u32 = 1 << 3;

/// Parameter type mask: `UblkParamBasic` is populated.
pub const UBLK_PARAM_TYPE_BASIC: u32 = 1 << 0;

/// `UBLK_F_UNPRIVILEGED_DEV` / `UBLK_F_CMD_IOCTL_ENCODE` feature flags.
pub const UBLK_F_CMD_IOCTL_ENCODE: u64 = 1 << 6;

/// `UBLKSRV_CMD_BUF_OFFSET` mmap offset for `/dev/ublkc<id>` I/O descriptor ring.
pub const UBLKSRV_CMD_BUF_OFFSET: u64 = 0;

/// Maximum I/O descriptor queue depth per ublk device (power of two).
pub const DEFAULT_UBLK_QUEUE_DEPTH: u16 = 64;

/// Maximum single ublk I/O transfer size (256 KiB = 64 x 4 KiB pages).
pub const DEFAULT_UBLK_MAX_IO_BYTES: u32 = 256 * 1024;

/// Standard 512-byte Linux block sector shift (`1 << 9 = 512`).
pub const UBLK_SECTOR_SHIFT: u32 = 9;

/// Encodes a ublk `ioctl`-style `URING_CMD` command number for Linux 6.5+
/// (`_IOWR('u', cmd, ublksrv_ctrl_cmd)` or `_IOWR('u', cmd, ublksrv_io_cmd)`).
#[must_use]
pub const fn ublk_ctrl_cmd_ioctl(nr: u32) -> u32 {
    // _IOWR('u', nr, struct ublksrv_ctrl_cmd [32 bytes])
    (3_u32 << 30) | (32_u32 << 16) | ((b'u' as u32) << 8) | nr
}

#[must_use]
pub const fn ublk_io_cmd_ioctl(nr: u32) -> u32 {
    // _IOWR('u', nr, struct ublksrv_io_cmd [16 bytes])
    (3_u32 << 30) | (16_u32 << 16) | ((b'u' as u32) << 8) | nr
}

/// Linux `struct ublksrv_ctrl_cmd` (32 bytes, `include/uapi/linux/ublk_cmd.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblksrvCtrlCmd {
    pub dev_id: u32,
    pub queue_id: u16,
    pub len: u16,
    pub addr: u64,
    pub data: [u64; 1],
    pub dev_path_len: u16,
    pub pad: u16,
    pub reserved: u32,
}

/// Linux `struct ublksrv_ctrl_dev_info` (64 bytes, `include/uapi/linux/ublk_cmd.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblksrvCtrlDevInfo {
    pub nr_hw_queues: u16,
    pub queue_depth: u16,
    pub state: u16,
    pub pad0: u16,
    pub max_io_buf_bytes: u32,
    pub dev_id: u32,
    pub ublksrv_pid: i32,
    pub pad1: u32,
    pub flags: u64,
    pub ublksrv_flags: u64,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub reserved1: u64,
    pub reserved2: u64,
}

/// Linux `struct ublk_param_basic` (32 bytes, `include/uapi/linux/ublk_cmd.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblkParamBasic {
    pub attrs: u32,
    pub logical_bs_shift: u8,
    pub physical_bs_shift: u8,
    pub io_opt_shift: u8,
    pub io_min_shift: u8,
    pub max_sectors: u32,
    pub chunk_sectors: u32,
    pub dev_sectors: u64,
    pub virt_boundary_mask: u64,
}

/// Linux `struct ublk_param_discard` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblkParamDiscard {
    pub discard_alignment: u32,
    pub discard_granularity: u32,
    pub max_discard_sectors: u32,
    pub max_write_zeroes_sectors: u32,
    pub max_discard_segments: u16,
    pub reserved0: u16,
}

/// Linux `struct ublk_param_devt` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblkParamDevt {
    pub char_major: u32,
    pub char_minor: u32,
    pub disk_major: u32,
    pub disk_minor: u32,
}

/// Linux `struct ublk_params` prefix (80 bytes for `basic` + `discard` + `devt`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblkParams {
    pub len: u32,
    pub types: u32,
    pub basic: UblkParamBasic,
    pub discard: UblkParamDiscard,
    pub devt: UblkParamDevt,
}

/// Linux `struct ublksrv_io_desc` (24 bytes, mapped from `/dev/ublkc<id>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblksrvIoDesc {
    pub op_flags: u32,
    pub nr_sectors: u32,
    pub start_sector: u64,
    pub addr: u64,
}

impl UblksrvIoDesc {
    /// Extracts the `UBLK_IO_OP_*` operation code from `op_flags`.
    #[must_use]
    pub const fn op(&self) -> u32 {
        self.op_flags & 0xff
    }

    /// Returns `true` when the kernel requested Forced Unit Access (`FUA`).
    #[must_use]
    pub const fn is_fua(&self) -> bool {
        (self.op_flags & UBLK_IO_F_FUA) != 0
    }

    /// Returns the byte offset into the virtual memory device.
    #[must_use]
    pub const fn byte_offset(&self) -> u64 {
        self.start_sector << UBLK_SECTOR_SHIFT
    }

    /// Returns the requested transfer length in bytes.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        (self.nr_sectors as usize) << UBLK_SECTOR_SHIFT
    }
}

/// Linux `struct ublksrv_io_cmd` (16 bytes, submitted in SQE cmd payload).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblksrvIoCmd {
    pub q_id: u16,
    pub tag: u16,
    pub result: i32,
    pub addr: u64,
}

const _: () = {
    assert!(size_of::<UblksrvCtrlCmd>() == 32);
    assert!(offset_of!(UblksrvCtrlCmd, addr) == 8);
    assert!(size_of::<UblksrvCtrlDevInfo>() == 64);
    assert!(offset_of!(UblksrvCtrlDevInfo, dev_id) == 12);
    assert!(offset_of!(UblksrvCtrlDevInfo, flags) == 24);
    assert!(size_of::<UblkParamBasic>() == 32);
    assert!(offset_of!(UblkParamBasic, dev_sectors) == 16);
    assert!(size_of::<UblkParamDiscard>() == 20);
    assert!(size_of::<UblkParamDevt>() == 16);
    assert!(size_of::<UblkParams>() == 80);
    assert!(size_of::<UblksrvIoDesc>() == 24);
    assert!(offset_of!(UblksrvIoDesc, start_sector) == 8);
    assert!(size_of::<UblksrvIoCmd>() == 16);
};

/// Builds read-only 4 KiB-block [`UblkParams`] for a guest memory image of
/// `logical_bytes` (rounded up to 4 KiB page boundary).
#[must_use]
pub fn build_readonly_ublk_params(logical_bytes: u64, max_io_bytes: u32) -> UblkParams {
    let aligned_bytes = logical_bytes.div_ceil(4096).saturating_mul(4096).max(4096);
    let dev_sectors = aligned_bytes >> UBLK_SECTOR_SHIFT;
    let max_sectors = (max_io_bytes >> UBLK_SECTOR_SHIFT).max(8);
    UblkParams {
        len: u32::try_from(size_of::<UblkParams>()).unwrap_or(80),
        types: UBLK_PARAM_TYPE_BASIC,
        basic: UblkParamBasic {
            attrs: UBLK_ATTR_READ_ONLY,
            logical_bs_shift: 12,  // 4096 bytes
            physical_bs_shift: 12, // 4096 bytes
            io_opt_shift: 16,      // 64 KiB preferred prefetch
            io_min_shift: 12,      // 4096 bytes
            max_sectors,
            chunk_sectors: 0,
            dev_sectors,
            virt_boundary_mask: 0,
        },
        discard: UblkParamDiscard::default(),
        devt: UblkParamDevt::default(),
    }
}

/// Builds read-write 512 B logical / 4 KiB physical / 256 KiB optimal-I/O
/// [`UblkParams`] for a lazy chunked or cross-FS `CoW` rootfs block device.
#[must_use]
pub fn build_rw_ublk_params(logical_bytes: u64, max_io_bytes: u32) -> UblkParams {
    let dev_sectors = logical_bytes.div_ceil(512).max(8);
    let max_sectors = (max_io_bytes >> UBLK_SECTOR_SHIFT).max(8);
    UblkParams {
        len: u32::try_from(size_of::<UblkParams>()).unwrap_or(80),
        types: UBLK_PARAM_TYPE_BASIC,
        basic: UblkParamBasic {
            // Advertise volatile write cache + FUA so the Linux block layer
            // delivers every `fsync`/`fdatasync`/`ext4` JBD2 `REQ_OP_FLUSH`
            // and `REQ_FUA` barrier to userspace (`LazyCowRootfsDevice::flush`
            // and `QuorumWalCowBlockDevice::flush`) instead of silently no-oping.
            attrs: UBLK_ATTR_VOLATILE_CACHE | UBLK_ATTR_FUA,
            logical_bs_shift: 9,   // 512 bytes (supports ext4 1K/4K & virtio-blk)
            physical_bs_shift: 12, // 4096 bytes (matches CoW bitmap block size)
            io_opt_shift: 18,      // 256 KiB (matches remote chunked rootfs size)
            io_min_shift: 12,      // 4096 bytes
            max_sectors,
            chunk_sectors: 0,
            dev_sectors,
            virt_boundary_mask: 0,
        },
        discard: UblkParamDiscard::default(),
        devt: UblkParamDevt::default(),
    }
}

/// Reports whether the running Linux host exposes `/dev/ublk-control` and can
/// initialize `io_uring`. Always returns `false` on non-Linux hosts.
#[must_use]
pub fn is_ublk_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(UBLK_CONTROL_DEV).exists() && linux_impl::probe_io_uring_support()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = Path::new(UBLK_CONTROL_DEV);
        false
    }
}

/// Native Linux `/dev/ublk-control` + `io_uring` read-only shared-memory backend.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub mod linux_impl {
    use std::fs::OpenOptions;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use super::{
        DEFAULT_UBLK_MAX_IO_BYTES, DEFAULT_UBLK_QUEUE_DEPTH, UBLK_CMD_ADD_DEV, UBLK_CMD_DEL_DEV,
        UBLK_CMD_SET_PARAMS, UBLK_CMD_START_DEV, UBLK_CMD_STOP_DEV, UBLK_CONTROL_DEV,
        UBLK_IO_COMMIT_AND_FETCH_REQ, UBLK_IO_FETCH_REQ, UBLK_IO_OP_FLUSH, UBLK_IO_OP_READ,
        UBLKSRV_CMD_BUF_OFFSET, UblkParams, UblksrvCtrlCmd, UblksrvCtrlDevInfo, UblksrvIoCmd,
        UblksrvIoDesc, build_readonly_ublk_params, ublk_ctrl_cmd_ioctl, ublk_io_cmd_ioctl,
    };
    use crate::UblkError;
    use crate::backend::{SharedMemoryBackend, SharedPageCache};

    const IORING_SETUP_SQE128: u32 = 1 << 10;
    const IORING_SETUP_CQE32: u32 = 1 << 11;
    const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
    const IORING_OP_URING_CMD: u8 = 46;
    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;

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
        off_or_cmd_op: u64,
        addr: u64,
        len: u32,
        op_flags: u32,
        user_data: u64,
        buf_index: u16,
        personality: u16,
        splice_fd_in: i32,
        cmd_payload: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoUringSqe128 {
        base: IoUringSqe64,
        ext_cmd: [u8; 64],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoUringCqe16 {
        user_data: u64,
        res: i32,
        flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoUringCqe32 {
        base: IoUringCqe16,
        big_cqe: [u64; 2],
    }

    const _: () = {
        assert!(size_of::<IoUringSqe64>() == 64);
        assert!(size_of::<IoUringSqe128>() == 128);
        assert!(size_of::<IoUringCqe16>() == 16);
        assert!(size_of::<IoUringCqe32>() == 32);
    };

    /// Probes whether `io_uring_setup` is allowed by kernel/seccomp on this host.
    #[must_use]
    pub fn probe_io_uring_support() -> bool {
        let mut params = IoUringParams::default();
        // SAFETY: `params` is a valid zero-initialized `io_uring_params` struct.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                2_u32,
                (&raw mut params).cast::<libc::c_void>(),
            )
        };
        if let Ok(raw_fd) = i32::try_from(fd)
            && raw_fd >= 0
        {
            // SAFETY: closing a newly returned valid file descriptor.
            unsafe {
                libc::close(raw_fd);
            }
            true
        } else {
            false
        }
    }

    struct MiniUring {
        ring_fd: OwnedFd,
        sq_ring_ptr: *mut u8,
        sq_ring_len: usize,
        cq_ring_ptr: *mut u8,
        cq_ring_len: usize,
        sqes_ptr: *mut u8,
        sqes_len: usize,
        sqe128: bool,
        cqe32: bool,
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
        sq_mask: u32,
        cq_mask: u32,
    }

    // SAFETY: `MiniUring` owns its file descriptor and mmap regions exclusively and is
    // accessed from a single owner thread at a time.
    unsafe impl Send for MiniUring {}

    #[allow(clippy::cast_ptr_alignment)]
    impl MiniUring {
        fn new(entries: u32, sqe128: bool, cqe32: bool) -> io::Result<Self> {
            use std::os::fd::FromRawFd;

            let mut params = IoUringParams::default();
            if sqe128 {
                params.flags |= IORING_SETUP_SQE128;
            }
            if cqe32 {
                params.flags |= IORING_SETUP_CQE32;
            }
            // SAFETY: invoking `io_uring_setup` with valid `params`.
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
                io::Error::new(io::ErrorKind::InvalidData, "io_uring_setup fd out of range")
            })?;
            // SAFETY: kernel returned a newly owned fd >= 0.
            let ring_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let sq_ring_len =
                (params.sq_off.array as usize) + (params.sq_entries as usize) * size_of::<u32>();
            let cqe_size = if cqe32 { 32 } else { 16 };
            let cq_ring_len =
                (params.cq_off.cqes as usize) + (params.cq_entries as usize) * cqe_size;
            let sqe_size = if sqe128 { 128 } else { 64 };
            let sqes_len = (params.sq_entries as usize) * sqe_size;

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

            // SAFETY: offsets come from kernel `io_uring_setup` inside the mapped rings.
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
                sqe128,
                cqe32,
                sq_off: params.sq_off,
                cq_off: params.cq_off,
                sq_mask,
                cq_mask,
            })
        }

        fn submit_ctrl_cmd(
            &mut self,
            ctrl_fd: RawFd,
            cmd_op: u32,
            cmd: &UblksrvCtrlCmd,
        ) -> io::Result<i32> {
            assert!(self.sqe128 && self.cqe32);
            let mut sqe: IoUringSqe128 = unsafe { zeroed() };
            sqe.base.opcode = IORING_OP_URING_CMD;
            sqe.base.fd = ctrl_fd;
            sqe.base.off_or_cmd_op = u64::from(ublk_ctrl_cmd_ioctl(cmd_op));
            sqe.base.user_data = u64::from(cmd_op);
            // SAFETY: copying 32-byte `UblksrvCtrlCmd` into SQE cmd payload area
            // (starts at byte 48 of SQE = `base.cmd_payload` [16B] + first 16B of `ext_cmd`).
            unsafe {
                let cmd_bytes = ptr::from_ref(cmd).cast::<u8>();
                ptr::copy_nonoverlapping(cmd_bytes, sqe.base.cmd_payload.as_mut_ptr(), 16);
                ptr::copy_nonoverlapping(cmd_bytes.add(16), sqe.ext_cmd.as_mut_ptr(), 16);
            }
            self.push_sqe128(sqe);
            let mut submitted = 0_u32;
            loop {
                let remaining = 1_u32.saturating_sub(submitted);
                match self.enter(remaining, 1) {
                    Ok(n) => {
                        submitted = submitted.saturating_add(n);
                        match self.pop_cqe() {
                            Ok((_, res)) => {
                                return if res < 0 {
                                    Err(io::Error::from_raw_os_error(-res))
                                } else {
                                    Ok(res)
                                };
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }
        }

        fn push_sqe128(&mut self, sqe: IoUringSqe128) {
            // SAFETY: offsets validated by kernel during `io_uring_setup`.
            unsafe {
                let tail_ptr = self
                    .sq_ring_ptr
                    .add(self.sq_off.tail as usize)
                    .cast::<AtomicU32>();
                let tail = (*tail_ptr).load(Ordering::Relaxed);
                let idx = tail & self.sq_mask;
                let dst = self.sqes_ptr.cast::<IoUringSqe128>().add(idx as usize);
                ptr::write(dst, sqe);
                let arr = self
                    .sq_ring_ptr
                    .add(self.sq_off.array as usize)
                    .cast::<u32>();
                ptr::write(arr.add(idx as usize), idx);
                (*tail_ptr).store(tail.wrapping_add(1), Ordering::Release);
            }
        }

        fn push_io_cmd(
            &mut self,
            char_fd: RawFd,
            cmd_op: u32,
            io_cmd: &UblksrvIoCmd,
            user_data: u64,
        ) {
            assert!(!self.sqe128 && !self.cqe32);
            let mut sqe: IoUringSqe64 = unsafe { zeroed() };
            sqe.opcode = IORING_OP_URING_CMD;
            sqe.fd = char_fd;
            sqe.off_or_cmd_op = u64::from(ublk_io_cmd_ioctl(cmd_op));
            sqe.user_data = user_data;
            // SAFETY: `UblksrvIoCmd` is 16 bytes matching `sqe.cmd_payload`.
            unsafe {
                ptr::copy_nonoverlapping(
                    ptr::from_ref(io_cmd).cast::<u8>(),
                    sqe.cmd_payload.as_mut_ptr(),
                    16,
                );
                let tail_ptr = self
                    .sq_ring_ptr
                    .add(self.sq_off.tail as usize)
                    .cast::<AtomicU32>();
                let tail = (*tail_ptr).load(Ordering::Relaxed);
                let idx = tail & self.sq_mask;
                ptr::write(self.sqes_ptr.cast::<IoUringSqe64>().add(idx as usize), sqe);
                let arr = self
                    .sq_ring_ptr
                    .add(self.sq_off.array as usize)
                    .cast::<u32>();
                ptr::write(arr.add(idx as usize), idx);
                (*tail_ptr).store(tail.wrapping_add(1), Ordering::Release);
            }
        }

        fn enter(&self, to_submit: u32, min_complete: u32) -> io::Result<u32> {
            let flags = if min_complete > 0 {
                IORING_ENTER_GETEVENTS
            } else {
                0
            };
            // SAFETY: calling `io_uring_enter` with a valid ring fd.
            let ret = unsafe {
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
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(u32::try_from(ret).unwrap_or(0))
            }
        }

        fn enter_submit_all(&self, mut to_submit: u32) -> io::Result<()> {
            while to_submit > 0 {
                match self.enter(to_submit, 0) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "io_uring_enter submitted zero SQEs",
                        ));
                    }
                    Ok(n) => {
                        to_submit = to_submit.saturating_sub(n);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(())
        }

        fn pop_cqe(&self) -> io::Result<(u64, i32)> {
            // SAFETY: offsets come from kernel `io_uring_setup`.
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
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let idx = (head & self.cq_mask) as usize;
                let (user_data, res) = if self.cqe32 {
                    let cqe = *self
                        .cq_ring_ptr
                        .add(self.cq_off.cqes as usize)
                        .cast::<IoUringCqe32>()
                        .add(idx);
                    (cqe.base.user_data, cqe.base.res)
                } else {
                    let cqe = *self
                        .cq_ring_ptr
                        .add(self.cq_off.cqes as usize)
                        .cast::<IoUringCqe16>()
                        .add(idx);
                    (cqe.user_data, cqe.res)
                };
                (*head_ptr).store(head.wrapping_add(1), Ordering::Release);
                Ok((user_data, res))
            }
        }
    }

    impl Drop for MiniUring {
        fn drop(&mut self) {
            // SAFETY: pointers and lengths were obtained from `mmap_ring`.
            unsafe {
                libc::munmap(self.sqes_ptr.cast(), self.sqes_len);
                libc::munmap(self.cq_ring_ptr.cast(), self.cq_ring_len);
                libc::munmap(self.sq_ring_ptr.cast(), self.sq_ring_len);
            }
        }
    }

    fn mmap_ring(fd: RawFd, len: usize, offset: i64) -> io::Result<*mut u8> {
        // SAFETY: `mmap` on a valid `io_uring` fd with kernel-defined ring offsets.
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

    /// Running Linux `/dev/ublkb<id>` shared-memory backend device.
    pub struct LinuxUblkBackend {
        dev_id: i32,
        logical_bytes: u64,
        block_path: PathBuf,
        ctrl_fd: OwnedFd,
        ctrl_ring: MiniUring,
        stop_flag: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle,
    }

    // SAFETY: `LinuxUblkBackend` is accessed exclusively through `&mut self` or
    // synchronized by `LeaseManager`.
    unsafe impl Sync for LinuxUblkBackend {}

    impl LinuxUblkBackend {
        /// Registers a new read-only `/dev/ublkb<id>` device backed by `cache`.
        ///
        /// # Errors
        ///
        /// Returns [`UblkError`] if `/dev/ublk-control` or `io_uring` fails.
        #[allow(clippy::too_many_lines)]
        pub fn start(cache: Arc<SharedPageCache>) -> Result<Self, UblkError> {
            let logical_bytes = cache.logical_bytes();
            let ctrl_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(UBLK_CONTROL_DEV)
                .map_err(|e| UblkError::Backend(format!("open {UBLK_CONTROL_DEV}: {e}")))?;
            let ctrl_fd: OwnedFd = ctrl_file.into();
            let mut ctrl_ring = MiniUring::new(4, true, true)
                .map_err(|e| UblkError::Backend(format!("setup ublk control io_uring: {e}")))?;

            let mut dev_info = UblksrvCtrlDevInfo {
                nr_hw_queues: 1,
                queue_depth: DEFAULT_UBLK_QUEUE_DEPTH,
                max_io_buf_bytes: DEFAULT_UBLK_MAX_IO_BYTES,
                dev_id: u32::MAX, // auto-allocate device ID
                ublksrv_pid: std::process::id().cast_signed(),
                flags: super::UBLK_F_CMD_IOCTL_ENCODE,
                ..UblksrvCtrlDevInfo::default()
            };
            let add_cmd = UblksrvCtrlCmd {
                dev_id: u32::MAX,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<UblksrvCtrlDevInfo>()).unwrap_or(64),
                addr: ptr::from_mut(&mut dev_info) as u64,
                ..UblksrvCtrlCmd::default()
            };
            ctrl_ring
                .submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_ADD_DEV, &add_cmd)
                .map_err(|e| UblkError::Backend(format!("UBLK_CMD_ADD_DEV failed: {e}")))?;
            let dev_id = dev_info.dev_id.cast_signed();

            let mut params: UblkParams =
                build_readonly_ublk_params(logical_bytes, DEFAULT_UBLK_MAX_IO_BYTES);
            let set_params_cmd = UblksrvCtrlCmd {
                dev_id: dev_info.dev_id,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<UblkParams>()).unwrap_or(80),
                addr: ptr::from_mut(&mut params) as u64,
                ..UblksrvCtrlCmd::default()
            };
            if let Err(err) =
                ctrl_ring.submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_SET_PARAMS, &set_params_cmd)
            {
                let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_SET_PARAMS failed: {err}"
                )));
            }

            let char_path = PathBuf::from(format!("/dev/ublkc{dev_id}"));
            let block_path = PathBuf::from(format!("/dev/ublkb{dev_id}"));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let worker_stop = Arc::clone(&stop_flag);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let worker = thread::Builder::new()
                .name(format!("mabox-ublk-{dev_id}"))
                .spawn(move || {
                    run_ublk_queue_worker(
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        &cache,
                        &worker_stop,
                        &ready_tx,
                    );
                })
                .map_err(|e| UblkError::Backend(format!("spawn ublk worker: {e}")))?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    stop_flag.store(true, Ordering::Release);
                    let _ = worker.join();
                    let _ =
                        delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                    return Err(UblkError::Backend(msg));
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::Release);
                    let _ =
                        delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                    return Err(UblkError::Backend(
                        "ublk queue worker startup timed out".to_owned(),
                    ));
                }
            }

            let start_cmd = UblksrvCtrlCmd {
                dev_id: dev_info.dev_id,
                queue_id: u16::MAX,
                data: [u64::from(std::process::id())],
                ..UblksrvCtrlCmd::default()
            };
            if let Err(err) =
                ctrl_ring.submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_START_DEV, &start_cmd)
            {
                stop_flag.store(true, Ordering::Release);
                let _ = stop_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                let _ = worker.join();
                let _ = del_ublk_device_only(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_START_DEV failed: {err}"
                )));
            }

            // Wait briefly for udev/devtmpfs to materialize `/dev/ublkb<id>`.
            let deadline = Instant::now() + Duration::from_secs(2);
            while !block_path.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }

            Ok(Self {
                dev_id,
                logical_bytes,
                block_path,
                ctrl_fd,
                ctrl_ring,
                stop_flag,
                worker: Some(worker),
                lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle::Running,
            })
        }
    }

    fn delete_ublk_device(
        ctrl_ring: &mut MiniUring,
        ctrl_fd: RawFd,
        dev_id: u32,
    ) -> io::Result<()> {
        let stop_cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            ..UblksrvCtrlCmd::default()
        };
        let _ = ctrl_ring.submit_ctrl_cmd(ctrl_fd, UBLK_CMD_STOP_DEV, &stop_cmd);
        let del_cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            ..UblksrvCtrlCmd::default()
        };
        ctrl_ring.submit_ctrl_cmd(ctrl_fd, UBLK_CMD_DEL_DEV, &del_cmd)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn run_ublk_queue_worker(
        char_path: &Path,
        queue_depth: u16,
        max_io_bytes: usize,
        cache: &SharedPageCache,
        stop_flag: &AtomicBool,
        ready_tx: &std::sync::mpsc::SyncSender<Result<(), String>>,
    ) {
        let char_file = match OpenOptions::new().read(true).write(true).open(char_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("open {}: {e}", char_path.display())));
                return;
            }
        };
        let char_fd = char_file.as_raw_fd();
        let depth = usize::from(queue_depth);
        let cmd_buf_len = (depth * size_of::<UblksrvIoDesc>()).div_ceil(4096) * 4096;
        // SAFETY: mapping the kernel-exported read-only `ublksrv_io_desc` ring.
        let desc_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                cmd_buf_len,
                libc::PROT_READ,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                char_fd,
                UBLKSRV_CMD_BUF_OFFSET.cast_signed(),
            )
        };
        if desc_ptr == libc::MAP_FAILED {
            let _ = ready_tx.send(Err(format!(
                "mmap {} failed: {}",
                char_path.display(),
                io::Error::last_os_error()
            )));
            return;
        }
        let mut ring = match MiniUring::new(u32::from(queue_depth) * 2, false, false) {
            Ok(r) => r,
            Err(e) => {
                // SAFETY: unmapping `desc_ptr` on failure.
                unsafe {
                    libc::munmap(desc_ptr, cmd_buf_len);
                }
                let _ = ready_tx.send(Err(format!("setup ublk I/O io_uring: {e}")));
                return;
            }
        };

        let mut io_bufs: Vec<Vec<u8>> = (0..depth).map(|_| vec![0_u8; max_io_bytes]).collect();
        for (tag, buf) in io_bufs.iter_mut().enumerate() {
            let io_cmd = UblksrvIoCmd {
                q_id: 0,
                tag: u16::try_from(tag).unwrap_or(0),
                result: 0,
                addr: buf.as_mut_ptr() as u64,
            };
            ring.push_io_cmd(char_fd, UBLK_IO_FETCH_REQ, &io_cmd, tag as u64);
        }
        if let Err(e) = ring.enter_submit_all(u32::from(queue_depth)) {
            // SAFETY: unmapping `desc_ptr`.
            unsafe {
                libc::munmap(desc_ptr, cmd_buf_len);
            }
            let _ = ready_tx.send(Err(format!("submit initial UBLK_IO_FETCH_REQ: {e}")));
            return;
        }
        let _ = ready_tx.send(Ok(()));

        while !stop_flag.load(Ordering::Acquire) {
            match ring.enter(0, 1) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            let mut to_submit = 0_u32;
            while let Ok((user_data, cqe_res)) = ring.pop_cqe() {
                // `UBLK_IO_RES_ABORT = -ENODEV` signals device stop.
                if cqe_res < 0 {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
                let tag = usize::try_from(user_data).unwrap_or(0);
                if tag >= depth {
                    continue;
                }
                // SAFETY: `tag < depth` is within mapped `desc_ptr` slice.
                let desc = unsafe { *desc_ptr.cast::<UblksrvIoDesc>().add(tag) };
                let io_res: i32 = match desc.op() {
                    UBLK_IO_OP_READ => {
                        let byte_len = desc.byte_len().min(max_io_bytes);
                        let slice = &mut io_bufs[tag][..byte_len];
                        match cache.read_at(desc.byte_offset(), slice) {
                            Ok(_) => i32::try_from(byte_len).unwrap_or(-libc::EIO),
                            Err(_) => -libc::EIO,
                        }
                    }
                    UBLK_IO_OP_FLUSH => 0,
                    _ => -libc::EROFS,
                };
                let commit_cmd = UblksrvIoCmd {
                    q_id: 0,
                    tag: u16::try_from(tag).unwrap_or(0),
                    result: io_res,
                    addr: io_bufs[tag].as_mut_ptr() as u64,
                };
                ring.push_io_cmd(
                    char_fd,
                    UBLK_IO_COMMIT_AND_FETCH_REQ,
                    &commit_cmd,
                    tag as u64,
                );
                to_submit += 1;
            }
            if to_submit > 0 && ring.enter_submit_all(to_submit).is_err() {
                break;
            }
        }

        // SAFETY: unmapping `desc_ptr` cleanly on exit.
        unsafe {
            libc::munmap(desc_ptr, cmd_buf_len);
        }
    }

    impl SharedMemoryBackend for LinuxUblkBackend {
        fn backend_kind(&self) -> &'static str {
            "ublk"
        }

        fn backend_path(&self) -> &Path {
            &self.block_path
        }

        fn device_id(&self) -> i32 {
            self.dev_id
        }

        fn logical_bytes(&self) -> u64 {
            self.logical_bytes
        }

        fn shutdown(&mut self) {
            let (next, should_stop) = self.lifecycle.request_shutdown();
            self.lifecycle = next;
            if !should_stop {
                return;
            }
            let raw_dev_id = u32::try_from(self.dev_id).unwrap_or(0);
            self.stop_flag.store(true, Ordering::Release);
            let _ = stop_ublk_device(&mut self.ctrl_ring, self.ctrl_fd.as_raw_fd(), raw_dev_id);
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            let _ = del_ublk_device_only(&mut self.ctrl_ring, self.ctrl_fd.as_raw_fd(), raw_dev_id);
        }
    }

    impl Drop for LinuxUblkBackend {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    /// Running Linux `/dev/ublkb<id>` read-write `CoW` block device backed by a
    /// [`crate::rootfs::CowBlockDevice`] (e.g. [`crate::rootfs::LazyCowRootfsDevice`]).
    pub struct LinuxUblkCowBackend {
        dev_id: i32,
        logical_bytes: u64,
        block_path: PathBuf,
        ctrl_fd: OwnedFd,
        ctrl_ring: MiniUring,
        stop_flag: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle,
    }

    // SAFETY: `LinuxUblkCowBackend` is owned exclusively by one sandbox and
    // mutated only via `&mut self` (or dropped on teardown).
    unsafe impl Sync for LinuxUblkCowBackend {}

    impl LinuxUblkCowBackend {
        /// Registers and starts a new read-write `/dev/ublkb<id>` block device
        /// backed by `device`.
        ///
        /// # Errors
        ///
        /// Returns [`UblkError`] if `/dev/ublk-control`, `io_uring`, or device
        /// startup fails.
        #[allow(clippy::too_many_lines)]
        pub fn start(device: Arc<dyn crate::rootfs::CowBlockDevice>) -> Result<Self, UblkError> {
            let logical_bytes = device.logical_bytes();
            let ctrl_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(UBLK_CONTROL_DEV)
                .map_err(|e| UblkError::Backend(format!("open {UBLK_CONTROL_DEV}: {e}")))?;
            let ctrl_fd: OwnedFd = ctrl_file.into();
            let mut ctrl_ring = MiniUring::new(4, true, true)
                .map_err(|e| UblkError::Backend(format!("setup ublk control io_uring: {e}")))?;

            let mut dev_info = UblksrvCtrlDevInfo {
                nr_hw_queues: 1,
                queue_depth: DEFAULT_UBLK_QUEUE_DEPTH,
                max_io_buf_bytes: DEFAULT_UBLK_MAX_IO_BYTES,
                dev_id: u32::MAX, // auto-allocate device ID
                ublksrv_pid: std::process::id().cast_signed(),
                flags: super::UBLK_F_CMD_IOCTL_ENCODE,
                ..UblksrvCtrlDevInfo::default()
            };
            let add_cmd = UblksrvCtrlCmd {
                dev_id: u32::MAX,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<UblksrvCtrlDevInfo>()).unwrap_or(64),
                addr: ptr::from_mut(&mut dev_info) as u64,
                ..UblksrvCtrlCmd::default()
            };
            ctrl_ring
                .submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_ADD_DEV, &add_cmd)
                .map_err(|e| UblkError::Backend(format!("UBLK_CMD_ADD_DEV failed: {e}")))?;
            let dev_id = dev_info.dev_id.cast_signed();

            let mut params: UblkParams =
                super::build_rw_ublk_params(logical_bytes, DEFAULT_UBLK_MAX_IO_BYTES);
            let set_params_cmd = UblksrvCtrlCmd {
                dev_id: dev_info.dev_id,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<UblkParams>()).unwrap_or(80),
                addr: ptr::from_mut(&mut params) as u64,
                ..UblksrvCtrlCmd::default()
            };
            if let Err(err) =
                ctrl_ring.submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_SET_PARAMS, &set_params_cmd)
            {
                let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_SET_PARAMS failed: {err}"
                )));
            }

            let char_path = PathBuf::from(format!("/dev/ublkc{dev_id}"));
            let block_path = PathBuf::from(format!("/dev/ublkb{dev_id}"));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let worker_stop = Arc::clone(&stop_flag);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let worker = thread::Builder::new()
                .name(format!("mabox-ublk-cow-{dev_id}"))
                .spawn(move || {
                    run_ublk_cow_queue_worker(
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        device.as_ref(),
                        &worker_stop,
                        &ready_tx,
                    );
                })
                .map_err(|e| UblkError::Backend(format!("spawn ublk cow worker: {e}")))?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    stop_flag.store(true, Ordering::Release);
                    let _ = worker.join();
                    let _ =
                        delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                    return Err(UblkError::Backend(msg));
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::Release);
                    let _ =
                        delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                    return Err(UblkError::Backend(
                        "ublk cow queue worker startup timed out".to_owned(),
                    ));
                }
            }

            let start_cmd = UblksrvCtrlCmd {
                dev_id: dev_info.dev_id,
                queue_id: u16::MAX,
                data: [u64::from(std::process::id())],
                ..UblksrvCtrlCmd::default()
            };
            if let Err(err) =
                ctrl_ring.submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_START_DEV, &start_cmd)
            {
                stop_flag.store(true, Ordering::Release);
                let _ = stop_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                let _ = worker.join();
                let _ = del_ublk_device_only(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_START_DEV failed: {err}"
                )));
            }

            // Wait briefly for udev/devtmpfs to materialize `/dev/ublkb<id>`.
            let deadline = Instant::now() + Duration::from_secs(2);
            while !block_path.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            if !block_path.exists() {
                stop_flag.store(true, Ordering::Release);
                let _ = stop_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                let _ = worker.join();
                let _ = del_ublk_device_only(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                return Err(UblkError::Backend(format!(
                    "timed out waiting for {} to appear",
                    block_path.display()
                )));
            }

            Ok(Self {
                dev_id,
                logical_bytes,
                block_path,
                ctrl_fd,
                ctrl_ring,
                stop_flag,
                worker: Some(worker),
                lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle::Running,
            })
        }

        /// Returns the kernel block device path (`/dev/ublkb<id>`).
        #[must_use]
        pub fn block_path(&self) -> &Path {
            &self.block_path
        }

        /// Returns the kernel-assigned ublk device ID.
        #[must_use]
        pub const fn device_id(&self) -> i32 {
            self.dev_id
        }

        /// Returns the logical capacity in bytes.
        #[must_use]
        pub const fn logical_bytes(&self) -> u64 {
            self.logical_bytes
        }

        /// Stops the ublk device, joins the queue worker so `/dev/ublkc<id>` is
        /// closed, and deletes `/dev/ublkb<id>` cleanly.
        pub fn shutdown(&mut self) {
            let (next, should_stop) = self.lifecycle.request_shutdown();
            self.lifecycle = next;
            if !should_stop {
                return;
            }
            let raw_dev_id = u32::try_from(self.dev_id).unwrap_or(0);
            self.stop_flag.store(true, Ordering::Release);
            let _ = stop_ublk_device(&mut self.ctrl_ring, self.ctrl_fd.as_raw_fd(), raw_dev_id);
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            let _ = del_ublk_device_only(&mut self.ctrl_ring, self.ctrl_fd.as_raw_fd(), raw_dev_id);
        }
    }

    impl Drop for LinuxUblkCowBackend {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn stop_ublk_device(ctrl_ring: &mut MiniUring, ctrl_fd: RawFd, dev_id: u32) -> io::Result<()> {
        let stop_cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            ..UblksrvCtrlCmd::default()
        };
        ctrl_ring
            .submit_ctrl_cmd(ctrl_fd, UBLK_CMD_STOP_DEV, &stop_cmd)
            .map(|_| ())
    }

    fn del_ublk_device_only(
        ctrl_ring: &mut MiniUring,
        ctrl_fd: RawFd,
        dev_id: u32,
    ) -> io::Result<()> {
        let del_cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            ..UblksrvCtrlCmd::default()
        };
        ctrl_ring
            .submit_ctrl_cmd(ctrl_fd, UBLK_CMD_DEL_DEV, &del_cmd)
            .map(|_| ())
    }

    #[allow(clippy::too_many_lines)]
    fn run_ublk_cow_queue_worker(
        char_path: &Path,
        queue_depth: u16,
        max_io_bytes: usize,
        device: &dyn crate::rootfs::CowBlockDevice,
        stop_flag: &AtomicBool,
        ready_tx: &std::sync::mpsc::SyncSender<Result<(), String>>,
    ) {
        let char_file = match OpenOptions::new().read(true).write(true).open(char_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("open {}: {e}", char_path.display())));
                return;
            }
        };
        let char_fd = char_file.as_raw_fd();
        let depth = usize::from(queue_depth);
        let cmd_buf_len = (depth * size_of::<UblksrvIoDesc>()).div_ceil(4096) * 4096;
        // SAFETY: mapping the kernel-exported read-only `ublksrv_io_desc` ring.
        let desc_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                cmd_buf_len,
                libc::PROT_READ,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                char_fd,
                UBLKSRV_CMD_BUF_OFFSET.cast_signed(),
            )
        };
        if desc_ptr == libc::MAP_FAILED {
            let _ = ready_tx.send(Err(format!(
                "mmap {} failed: {}",
                char_path.display(),
                io::Error::last_os_error()
            )));
            return;
        }
        let mut ring = match MiniUring::new(u32::from(queue_depth) * 2, false, false) {
            Ok(r) => r,
            Err(e) => {
                // SAFETY: unmapping `desc_ptr` on failure.
                unsafe {
                    libc::munmap(desc_ptr, cmd_buf_len);
                }
                let _ = ready_tx.send(Err(format!("setup ublk cow I/O io_uring: {e}")));
                return;
            }
        };

        let mut io_bufs: Vec<Vec<u8>> = (0..depth).map(|_| vec![0_u8; max_io_bytes]).collect();
        for (tag, buf) in io_bufs.iter_mut().enumerate() {
            let io_cmd = UblksrvIoCmd {
                q_id: 0,
                tag: u16::try_from(tag).unwrap_or(0),
                result: 0,
                addr: buf.as_mut_ptr() as u64,
            };
            ring.push_io_cmd(char_fd, UBLK_IO_FETCH_REQ, &io_cmd, tag as u64);
        }
        if let Err(e) = ring.enter_submit_all(u32::from(queue_depth)) {
            // SAFETY: unmapping `desc_ptr`.
            unsafe {
                libc::munmap(desc_ptr, cmd_buf_len);
            }
            let _ = ready_tx.send(Err(format!("submit initial UBLK_IO_FETCH_REQ: {e}")));
            return;
        }
        let _ = ready_tx.send(Ok(()));

        while !stop_flag.load(Ordering::Acquire) {
            match ring.enter(0, 1) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            let mut to_submit = 0_u32;
            while let Ok((user_data, cqe_res)) = ring.pop_cqe() {
                // `UBLK_IO_RES_ABORT = -ENODEV` signals device stop.
                if cqe_res < 0 {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
                let tag = usize::try_from(user_data).unwrap_or(0);
                if tag >= depth {
                    continue;
                }
                // SAFETY: `tag < depth` is within mapped `desc_ptr` slice.
                let desc = unsafe { *desc_ptr.cast::<UblksrvIoDesc>().add(tag) };
                let io_res: i32 = match desc.op() {
                    super::UBLK_IO_OP_READ => {
                        let byte_len = desc.byte_len().min(max_io_bytes);
                        let slice = &mut io_bufs[tag][..byte_len];
                        match device.read_at(desc.byte_offset(), slice) {
                            Ok(()) => i32::try_from(byte_len).unwrap_or(-libc::EIO),
                            Err(_) => -libc::EIO,
                        }
                    }
                    super::UBLK_IO_OP_WRITE => {
                        let byte_len = desc.byte_len().min(max_io_bytes);
                        let slice = &io_bufs[tag][..byte_len];
                        let write_ok = device.write_at(desc.byte_offset(), slice).and_then(|()| {
                            if desc.is_fua() {
                                device.flush()
                            } else {
                                Ok(())
                            }
                        });
                        match write_ok {
                            Ok(()) => i32::try_from(byte_len).unwrap_or(-libc::EIO),
                            Err(_) => -libc::EIO,
                        }
                    }
                    super::UBLK_IO_OP_FLUSH => match device.flush() {
                        Ok(()) => 0,
                        Err(_) => -libc::EIO,
                    },
                    super::UBLK_IO_OP_DISCARD | super::UBLK_IO_OP_WRITE_ZEROES => {
                        match device.discard(
                            desc.byte_offset(),
                            u64::try_from(desc.byte_len()).unwrap_or(u64::MAX),
                        ) {
                            Ok(()) => 0,
                            Err(_) => -libc::EIO,
                        }
                    }
                    _ => -libc::EOPNOTSUPP,
                };
                let commit_cmd = UblksrvIoCmd {
                    q_id: 0,
                    tag: u16::try_from(tag).unwrap_or(0),
                    result: io_res,
                    addr: io_bufs[tag].as_mut_ptr() as u64,
                };
                ring.push_io_cmd(
                    char_fd,
                    UBLK_IO_COMMIT_AND_FETCH_REQ,
                    &commit_cmd,
                    tag as u64,
                );
                to_submit += 1;
            }
            if to_submit > 0 && ring.enter_submit_all(to_submit).is_err() {
                break;
            }
        }

        // SAFETY: unmapping `desc_ptr` cleanly on exit before `char_file` drops.
        unsafe {
            libc::munmap(desc_ptr, cmd_buf_len);
        }
    }
}

/// Cross-platform stub for [`LinuxUblkCowBackend`] on non-Linux hosts so
/// runtime callers compile cleanly and transparently fall back to local disks.
#[cfg(not(target_os = "linux"))]
pub struct LinuxUblkCowBackend {
    block_path: std::path::PathBuf,
}

#[cfg(not(target_os = "linux"))]
impl LinuxUblkCowBackend {
    /// Always returns [`crate::UblkError::Unsupported`] on non-Linux hosts.
    ///
    /// # Errors
    ///
    /// Always returns [`crate::UblkError::Unsupported`].
    pub fn start(
        _device: std::sync::Arc<dyn crate::rootfs::CowBlockDevice>,
    ) -> Result<Self, crate::UblkError> {
        Err(crate::UblkError::Unsupported(
            "Linux ublk block devices require a Linux 6.0+ host with /dev/ublk-control".to_owned(),
        ))
    }

    #[must_use]
    pub fn block_path(&self) -> &Path {
        &self.block_path
    }

    #[must_use]
    pub const fn device_id(&self) -> i32 {
        -1
    }

    #[must_use]
    pub const fn logical_bytes(&self) -> u64 {
        0
    }

    pub fn shutdown(&mut self) {}
}

#[cfg(target_os = "linux")]
pub use linux_impl::LinuxUblkCowBackend;

#[cfg(test)]
mod tests {
    use super::{
        UBLK_ATTR_FUA, UBLK_ATTR_READ_ONLY, UBLK_ATTR_VOLATILE_CACHE, UBLK_CMD_ADD_DEV,
        UBLK_IO_F_FUA, UBLK_IO_OP_READ, UBLK_IO_OP_WRITE, UBLK_PARAM_TYPE_BASIC, UblksrvIoDesc,
        build_readonly_ublk_params, build_rw_ublk_params, ublk_ctrl_cmd_ioctl, ublk_io_cmd_ioctl,
    };

    #[test]
    fn ublk_uapi_params_and_io_desc_match_linux_kernel_abi() {
        let params = build_readonly_ublk_params(128 * 1024 * 1024 + 17, 256 * 1024);
        assert_eq!(params.len, 80);
        assert_eq!(params.types, UBLK_PARAM_TYPE_BASIC);
        assert_eq!(params.basic.attrs, UBLK_ATTR_READ_ONLY);
        assert_eq!(params.basic.logical_bs_shift, 12);
        assert_eq!(params.basic.physical_bs_shift, 12);
        // 128 MiB + 1 page (4096 B) = 262_152 sectors of 512 B
        assert_eq!(params.basic.dev_sectors, (128 * 1024 * 1024 + 4096) / 512);
        assert_eq!(params.basic.max_sectors, 512);

        let rw_params = build_rw_ublk_params(2 * 1024 * 1024 * 1024, 256 * 1024);
        assert_eq!(rw_params.len, 80);
        assert_eq!(rw_params.types, UBLK_PARAM_TYPE_BASIC);
        assert_eq!(
            rw_params.basic.attrs,
            UBLK_ATTR_VOLATILE_CACHE | UBLK_ATTR_FUA
        );
        assert_eq!(rw_params.basic.logical_bs_shift, 9);
        assert_eq!(rw_params.basic.physical_bs_shift, 12);
        assert_eq!(rw_params.basic.io_opt_shift, 18);
        assert_eq!(rw_params.basic.dev_sectors, (2 * 1024 * 1024 * 1024) / 512);

        let desc = UblksrvIoDesc {
            op_flags: UBLK_IO_OP_READ,
            nr_sectors: 8,
            start_sector: 16,
            addr: 0,
        };
        assert_eq!(desc.op(), UBLK_IO_OP_READ);
        assert!(!desc.is_fua());
        assert_eq!(desc.byte_offset(), 8192);
        assert_eq!(desc.byte_len(), 4096);

        let fua_write = UblksrvIoDesc {
            op_flags: UBLK_IO_OP_WRITE | UBLK_IO_F_FUA,
            nr_sectors: 8,
            start_sector: 0,
            addr: 0,
        };
        assert_eq!(fua_write.op(), UBLK_IO_OP_WRITE);
        assert!(fua_write.is_fua());

        assert_ne!(ublk_ctrl_cmd_ioctl(UBLK_CMD_ADD_DEV), 0);
        assert_ne!(ublk_io_cmd_ioctl(super::UBLK_IO_FETCH_REQ), 0);
    }
}
