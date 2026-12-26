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
/// Linux 6.5+ `UBLK_U_CMD_START_USER_RECOVERY` (`_IOWR('u', 0x10, struct ublksrv_ctrl_cmd)`).
pub const UBLK_CMD_START_USER_RECOVERY: u32 = 0x10;
/// Linux 6.5+ `UBLK_U_CMD_END_USER_RECOVERY` (`_IOWR('u', 0x11, struct ublksrv_ctrl_cmd)`).
pub const UBLK_CMD_END_USER_RECOVERY: u32 = 0x11;
pub const UBLK_CMD_GET_FEATURES: u32 = 0x13;
/// Linux 6.12+ `UBLK_U_CMD_QUIESCE_DEV` (`_IOWR('u', 0x16, struct ublksrv_ctrl_cmd)`).
/// (Note: `0x14` is `UBLK_U_CMD_DEL_DEV_ASYNC`.)
pub const UBLK_CMD_QUIESCE_DEV: u32 = 0x16;

/// Linux ublk per-queue I/O `URING_CMD` opcodes (`linux/ublk_cmd.h`).
pub const UBLK_IO_FETCH_REQ: u32 = 0x20;
pub const UBLK_IO_COMMIT_AND_FETCH_REQ: u32 = 0x21;
/// Linux 6.14+ `UBLK_U_IO_REGISTER_IO_BUF` (`_IOWR('u', 0x23, struct ublksrv_io_cmd)`).
pub const UBLK_IO_REGISTER_IO_BUF: u32 = 0x23;
/// Linux 6.14+ `UBLK_U_IO_UNREGISTER_IO_BUF` (`_IOWR('u', 0x24, struct ublksrv_io_cmd)`).
pub const UBLK_IO_UNREGISTER_IO_BUF: u32 = 0x24;

/// Linux ublk I/O operation codes stored in `UblksrvIoDesc::op_flags & 0xff`.
pub const UBLK_IO_OP_READ: u32 = 0;
pub const UBLK_IO_OP_WRITE: u32 = 1;
pub const UBLK_IO_OP_FLUSH: u32 = 2;
pub const UBLK_IO_OP_DISCARD: u32 = 3;
pub const UBLK_IO_OP_WRITE_ZEROES: u32 = 5;

/// Linux ublk I/O flag indicating Forced Unit Access (`FUA`) on a write request
/// (`UBLK_IO_F_FUA = 1U << 13` in `include/uapi/linux/ublk_cmd.h`).
pub const UBLK_IO_F_FUA: u32 = 1 << 13;
/// Linux 6.15+ `UBLK_IO_F_NEED_REG_BUF`: set in `UblksrvIoDesc::op_flags` when
/// `UBLK_AUTO_BUF_REG_FALLBACK` fell back because the bio buffer could not be
/// auto-registered into the fixed buffer table.
pub const UBLK_IO_F_NEED_REG_BUF: u32 = 1 << 16;

/// Linux ublk basic parameter attribute: device is strictly read-only.
pub const UBLK_ATTR_READ_ONLY: u32 = 1 << 0;
/// Linux ublk basic parameter attribute: device exposes a volatile write cache
/// so the kernel block layer delivers `REQ_OP_FLUSH` barriers to userspace.
pub const UBLK_ATTR_VOLATILE_CACHE: u32 = 1 << 2;
/// Linux ublk basic parameter attribute: device honors `REQ_FUA` writes.
pub const UBLK_ATTR_FUA: u32 = 1 << 3;

/// Parameter type mask: `UblkParamBasic` is populated.
pub const UBLK_PARAM_TYPE_BASIC: u32 = 1 << 0;

/// Parameter type mask: `UblkParamDiscard` is populated.
pub const UBLK_PARAM_TYPE_DISCARD: u32 = 1 << 1;

/// Linux 6.14+ `UBLK_F_SUPPORT_ZERO_COPY` (register request bio buffers directly
/// into `io_uring`'s sparse fixed buffer table for 0-copy `READ_FIXED`/`WRITE_FIXED`).
pub const UBLK_F_SUPPORT_ZERO_COPY: u64 = 0x0001;
/// Linux 6.5+ `UBLK_F_USER_RECOVERY`: keep `/dev/ublkb<id>` alive while a
/// replacement daemon reattaches via `START_USER_RECOVERY` / `END_USER_RECOVERY`.
pub const UBLK_F_USER_RECOVERY: u64 = 1 << 3;
/// Linux 6.5+ `UBLK_F_USER_RECOVERY_REISSUE`: automatically reissue in-flight
/// I/Os on recovery with zero `-EIO` exposed to guests.
pub const UBLK_F_USER_RECOVERY_REISSUE: u64 = 1 << 4;
/// Combined feature mask required for lossless zero-EIO user recovery.
pub const UBLK_USER_RECOVERY_FLAGS: u64 = 0x18;
const UBLK_USER_RECOVERY_QUIESCE_FLAGS: u64 = 0x1018;
/// `UBLK_F_CMD_IOCTL_ENCODE` feature flag (Linux 6.5+).
pub const UBLK_F_CMD_IOCTL_ENCODE: u64 = 1 << 6;
/// `UBLK_F_USER_COPY` (`pread`/`pwrite` against `/dev/ublkc<id>` at [`ublk_user_copy_offset`]).
pub const UBLK_F_USER_COPY: u64 = 1 << 7;
/// Linux 6.12+ `UBLK_F_QUIESCE`: supports clean `UBLK_CMD_QUIESCE_DEV` before detach
/// (`1 << 12` in `include/uapi/linux/ublk_cmd.h`; `1 << 10` is `UBLK_F_USER_RECOVERY_FAIL_IO`).
pub const UBLK_F_QUIESCE: u64 = 1 << 12;
/// Linux 6.15+ `UBLK_F_AUTO_BUF_REG` feature flag.
pub const UBLK_F_AUTO_BUF_REG: u64 = 1 << 11;
/// `UBLK_AUTO_BUF_REG_FALLBACK`: allow kernel fallback (`UBLK_IO_F_NEED_REG_BUF`)
/// instead of failing a request if auto buffer registration cannot bind.
pub const UBLK_AUTO_BUF_REG_FALLBACK: u8 = 1;

const _: () = {
    assert!(UBLK_USER_RECOVERY_FLAGS == (UBLK_F_USER_RECOVERY | UBLK_F_USER_RECOVERY_REISSUE));
    assert!(UBLK_USER_RECOVERY_QUIESCE_FLAGS == (UBLK_USER_RECOVERY_FLAGS | UBLK_F_QUIESCE));
};

/// Default committed shared-base read volume (4 MiB) before triggering an
/// asynchronous `posix_fadvise(..., POSIX_FADV_DONTNEED)` batch on `/dev/ublkb<id>`.
pub const DEFAULT_BDEV_DEDUP_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum disjoint byte ranges buffered before flushing a dedup batch.
pub const MAX_TRACKED_DEDUP_RANGES: usize = 16;
/// Merge nearby clean shared-base read spans separated by at most 256 KiB to
/// minimize `fadvise` syscalls.
pub const BDEV_DEDUP_MERGE_GAP_BYTES: u64 = 256 * 1024;

/// `UBLKSRV_CMD_BUF_OFFSET` mmap offset for `/dev/ublkc<id>` I/O descriptor ring.
pub const UBLKSRV_CMD_BUF_OFFSET: u64 = 0;
/// `UBLKSRV_IO_BUF_OFFSET` base offset for `UBLK_F_USER_COPY` `pread`/`pwrite` on `/dev/ublkc<id>`.
pub const UBLKSRV_IO_BUF_OFFSET: u64 = 0x8000_0000;
const UBLK_TAG_OFF: u32 = 25;
const UBLK_QID_OFF: u32 = 41;
const UBLK_IO_BUF_BITS_MASK: u64 = (1_u64 << UBLK_TAG_OFF) - 1;

/// Maximum I/O descriptor queue depth per ublk device (power of two).
pub const DEFAULT_UBLK_QUEUE_DEPTH: u16 = 64;

/// Maximum single ublk I/O transfer size (256 KiB = 64 x 4 KiB pages).
pub const DEFAULT_UBLK_MAX_IO_BYTES: u32 = 256 * 1024;

/// Bounded background I/O worker pool size per Linux `ublk` device so cold
/// remote misses, `FLUSH`, `DISCARD`, and `FUA` writes execute concurrently
/// without head-of-line blocking the `io_uring` queue loop.
pub const DEFAULT_UBLK_IO_WORKERS: usize = 8;

/// Standard 512-byte Linux block sector shift (`1 << 9 = 512`).
pub const UBLK_SECTOR_SHIFT: u32 = 9;

/// Encodes a ublk `ioctl`-style `URING_CMD` command number for Linux 6.5+
/// (`_IOWR('u', cmd, ublksrv_ctrl_cmd)` or `_IOWR('u', cmd, ublksrv_io_cmd)`).
#[must_use]
pub const fn ublk_ctrl_cmd_ioctl(nr: u32) -> u32 {
    // _IOWR('u', nr, struct ublksrv_ctrl_cmd [32 bytes])
    (3_u32 << 30) | (32_u32 << 16) | ((b'u' as u32) << 8) | nr
}

const UBLK_CTRL_CMD_IOR_BASE: u32 = 0x8020_7500;

/// Encodes a read-only ublk control `ioctl` command (`_IOR('u', nr, struct ublksrv_ctrl_cmd)`),
/// required by Linux `UBLK_U_CMD_GET_FEATURES` (`0x13`).
#[must_use]
pub const fn ublk_ctrl_cmd_ioctl_read(nr: u32) -> u32 {
    // _IOR('u', nr, struct ublksrv_ctrl_cmd [32 bytes])
    UBLK_CTRL_CMD_IOR_BASE + nr
}

#[must_use]
pub const fn ublk_io_cmd_ioctl(nr: u32) -> u32 {
    // _IOWR('u', nr, struct ublksrv_io_cmd [16 bytes])
    (3_u32 << 30) | (16_u32 << 16) | ((b'u' as u32) << 8) | nr
}

/// Computes the `/dev/ublkc<id>` file offset for `UBLK_F_USER_COPY` `pread`/`pwrite`
/// (`UBLKSRV_IO_BUF_OFFSET + (q_id << 41) + (tag << 25) + buf_off`).
///
/// Must use addition (not bitwise OR) because Linux `drivers/block/ublk_drv.c`
/// computes `pos - UBLKSRV_IO_BUF_OFFSET` before shifting out `tag` and `q_id`
/// (`tag >= 64` sets bit 31, overlapping `UBLKSRV_IO_BUF_OFFSET = 0x8000_0000`).
#[must_use]
pub const fn ublk_user_copy_offset(q_id: u16, tag: u16, buf_off: u32) -> u64 {
    UBLKSRV_IO_BUF_OFFSET
        + ((q_id as u64) << UBLK_QID_OFF)
        + ((tag as u64) << UBLK_TAG_OFF)
        + ((buf_off as u64) & UBLK_IO_BUF_BITS_MASK)
}

/// Linux `struct ublk_auto_buf_reg` (8 bytes, `include/uapi/linux/ublk_cmd.h`)
/// packed into `sqe->addr` when `UBLK_F_AUTO_BUF_REG` is enabled.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblkAutoBufReg {
    pub index: u16,
    pub flags: u8,
    pub reserved0: u8,
    pub reserved1: u32,
}

const _: () = {
    assert!(size_of::<UblkAutoBufReg>() == 8);
};

impl UblkAutoBufReg {
    /// Creates an auto-register descriptor targeting sparse fixed buffer slot `index`.
    #[must_use]
    pub const fn new(index: u16, flags: u8) -> Self {
        Self {
            index,
            flags,
            reserved0: 0,
            reserved1: 0,
        }
    }

    /// Packs `self` into the 64-bit `sqe->addr` wire encoding defined by
    /// `ublk_auto_buf_reg_to_sqe_addr()` in `linux/ublk_cmd.h`.
    #[must_use]
    pub const fn to_sqe_addr(self) -> u64 {
        let idx = self.index.to_le_bytes();
        let res1 = self.reserved1.to_le_bytes();
        u64::from_le_bytes([
            idx[0],
            idx[1],
            self.flags,
            self.reserved0,
            res1[0],
            res1[1],
            res1[2],
            res1[3],
        ])
    }

    /// Unpacks a 64-bit `sqe->addr` back into [`UblkAutoBufReg`].
    #[must_use]
    pub const fn from_sqe_addr(sqe_addr: u64) -> Self {
        let b = sqe_addr.to_le_bytes();
        Self {
            index: u16::from_le_bytes([b[0], b[1]]),
            flags: b[2],
            reserved0: b[3],
            reserved1: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

/// Data transfer mode negotiated for a Linux `/dev/ublkb<id>` `CoW` device (Issue #102).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UblkDataTransferMode {
    /// Linux 6.15+ `UBLK_F_AUTO_BUF_REG | UBLK_F_USER_COPY`: kernel auto-binds
    /// the request bio buffer into sparse slot `tag` on `FETCH_REQ` /
    /// `COMMIT_AND_FETCH_REQ` so local reads/writes complete in a single
    /// `READ_FIXED`/`WRITE_FIXED` SQE (zero `REGISTER_IO_BUF`/`UNREGISTER_IO_BUF`
    /// overhead) while cold/mixed spans fall back to `UBLK_F_USER_COPY`.
    AutoBufRegZeroCopy,
    /// Linux 6.14+ `UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY`: hot local
    /// reads/writes use 3 linked `io_uring` SQEs (`REGISTER_IO_BUF` ->
    /// `READ_FIXED`/`WRITE_FIXED` -> `UNREGISTER_IO_BUF`), while cold/mixed
    /// spans fall back seamlessly to `UBLK_F_USER_COPY` `pread`/`pwrite`.
    ZeroCopy,
    /// Standard Linux 6.0+ `UBLK_F_CMD_IOCTL_ENCODE` user-buffer copy mode.
    #[default]
    Copy,
}

impl UblkDataTransferMode {
    /// Returns `true` for either Linux 6.15+ `AutoBufRegZeroCopy` or Linux 6.14+ `ZeroCopy`.
    #[must_use]
    pub const fn is_zero_copy(self) -> bool {
        matches!(self, Self::AutoBufRegZeroCopy | Self::ZeroCopy)
    }
}

/// Point-in-time transfer counters for a [`LinuxUblkCowBackend`] instance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UblkTransferStats {
    pub transfer_mode: UblkDataTransferMode,
    pub zero_copy_ops: u64,
    pub user_copy_ops: u64,
    pub copy_ops: u64,
}

/// Pure policy selector choosing [`UblkDataTransferMode`] from the kernel's
/// `UBLK_U_CMD_GET_FEATURES` bitmask and optional `MABOX_UBLK_ZERO_COPY_DISABLE`
/// ablation switch.
#[must_use]
pub const fn select_ublk_transfer_mode(
    kernel_features: u64,
    disable_zero_copy: bool,
) -> UblkDataTransferMode {
    if disable_zero_copy {
        return UblkDataTransferMode::Copy;
    }
    let has_user_copy = (kernel_features & UBLK_F_USER_COPY) != 0;
    if has_user_copy && (kernel_features & UBLK_F_AUTO_BUF_REG) != 0 {
        UblkDataTransferMode::AutoBufRegZeroCopy
    } else if has_user_copy && (kernel_features & UBLK_F_SUPPORT_ZERO_COPY) != 0 {
        UblkDataTransferMode::ZeroCopy
    } else {
        UblkDataTransferMode::Copy
    }
}

/// Computes the optional `UBLK_F_USER_RECOVERY | UBLK_F_USER_RECOVERY_REISSUE`
/// (+ `UBLK_F_QUIESCE`) flag bitmask supported by `kernel_features`.
#[must_use]
pub const fn build_ublk_recovery_flags(kernel_features: u64) -> u64 {
    if (kernel_features & UBLK_USER_RECOVERY_FLAGS) != UBLK_USER_RECOVERY_FLAGS {
        return 0;
    }
    if (kernel_features & UBLK_F_QUIESCE) != 0 {
        UBLK_USER_RECOVERY_QUIESCE_FLAGS
    } else {
        UBLK_USER_RECOVERY_FLAGS
    }
}

/// Ownership token returned by `detach_for_recovery()` representing a live
/// quiesced kernel `/dev/ublkb<id>` device awaiting replacement daemon
/// attachment via `recover()` (or explicit force-deletion via
/// [`force_delete_recovery_handle`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UblkRecoveryHandle {
    pub dev_id: i32,
    pub logical_bytes: u64,
    pub block_path: std::path::PathBuf,
    pub transfer_mode: UblkDataTransferMode,
    pub dev_flags: u64,
}

/// Pure Sans-I/O coalesced byte-range tracker for per-sandbox `/dev/ublkb<id>`
/// host block-device page-cache deduplication.
///
/// Tracks committed clean reads served from an immutable shared base file and
/// flushes merged 4 KiB-aligned ranges once `threshold_bytes` (default 4 MiB)
/// or [`MAX_TRACKED_DEDUP_RANGES`] is reached, enabling asynchronous
/// `posix_fadvise(..., POSIX_FADV_DONTNEED)` off the I/O hot path.
#[derive(Clone, Debug)]
pub struct BdevCacheDedupTracker {
    threshold_bytes: u64,
    accumulated_bytes: u64,
    ranges: Vec<(u64, u64)>,
}

impl Default for BdevCacheDedupTracker {
    fn default() -> Self {
        Self::new(DEFAULT_BDEV_DEDUP_THRESHOLD_BYTES)
    }
}

impl BdevCacheDedupTracker {
    /// Creates a new tracker flushing once `threshold_bytes` of committed clean
    /// shared-base reads have accumulated.
    #[must_use]
    pub fn new(threshold_bytes: u64) -> Self {
        Self {
            threshold_bytes: threshold_bytes.max(4096),
            accumulated_bytes: 0,
            ranges: Vec::with_capacity(MAX_TRACKED_DEDUP_RANGES),
        }
    }

    /// Records a committed clean shared-base read `[offset..offset + len)` and
    /// returns merged `(start, len)` spans to evict once the threshold trips.
    pub fn record_committed_shared_read(
        &mut self,
        offset: u64,
        len: u64,
    ) -> Option<Vec<(u64, u64)>> {
        if len == 0 {
            return None;
        }
        let aligned_start = offset & !4095_u64;
        let aligned_end = offset.saturating_add(len).saturating_add(4095) & !4095_u64;
        if aligned_end <= aligned_start {
            return None;
        }
        self.insert_merged(aligned_start, aligned_end);
        self.accumulated_bytes = self.accumulated_bytes.saturating_add(len);
        if self.accumulated_bytes >= self.threshold_bytes
            || self.ranges.len() >= MAX_TRACKED_DEDUP_RANGES
        {
            Some(self.take_pending())
        } else {
            None
        }
    }

    /// Drains all currently pending merged `(start, len)` spans (for example on
    /// `UBLK_IO_OP_FLUSH`).
    pub fn take_pending(&mut self) -> Vec<(u64, u64)> {
        self.accumulated_bytes = 0;
        self.ranges
            .drain(..)
            .map(|(start, end)| (start, end.saturating_sub(start)))
            .collect()
    }

    /// Returns the number of tracked disjoint spans currently buffered.
    #[must_use]
    pub fn pending_range_count(&self) -> usize {
        self.ranges.len()
    }

    fn insert_merged(&mut self, mut start: u64, mut end: u64) {
        let mut out = Vec::with_capacity(self.ranges.len() + 1);
        let mut inserted = false;
        for &(r_start, r_end) in &self.ranges {
            if r_end.saturating_add(BDEV_DEDUP_MERGE_GAP_BYTES) < start {
                out.push((r_start, r_end));
            } else if end.saturating_add(BDEV_DEDUP_MERGE_GAP_BYTES) < r_start {
                if !inserted {
                    out.push((start, end));
                    inserted = true;
                }
                out.push((r_start, r_end));
            } else {
                start = start.min(r_start);
                end = end.max(r_end);
            }
        }
        if !inserted {
            out.push((start, end));
        }
        self.ranges = out;
    }
}

/// Byte size of Linux `struct io_uring_rsrc_register` passed as `nr_args` to
/// `io_uring_register(IORING_REGISTER_BUFFERS2)` (`fs/io_uring/rsrc.c` checks
/// `size != sizeof(struct io_uring_rsrc_register)` and returns `-EINVAL`).
pub const IO_URING_RSRC_REGISTER_BYTES: u32 = 32;

/// Computes the `io_uring` submission queue size for the zero-copy worker:
/// a full queue-depth burst can stage 3 linked SQEs per tag (`REGISTER_IO_BUF` +
/// `READ_FIXED`/`WRITE_FIXED` + `UNREGISTER_IO_BUF`), `queue_depth` concurrent
/// `COMMIT_AND_FETCH_REQ` SQEs, plus `POLL_ADD` (`4 * depth + 1`), so `8 * depth`
/// guarantees power-of-two headroom with zero SQ wrap-around.
#[must_use]
pub const fn zero_copy_io_uring_sq_entries(queue_depth: u16) -> u32 {
    (queue_depth as u32) * 8
}

/// Pure parser for the `MABOX_UBLK_ZERO_COPY_DISABLE` ablation environment flag.
#[must_use]
pub fn parse_ublk_zero_copy_disable_env(raw: Option<&str>) -> bool {
    raw.is_some_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

const UBLK_USER_DATA_KIND_SHIFT: u32 = 56;
const UBLK_USER_DATA_TAG_MASK: u64 = (1_u64 << UBLK_USER_DATA_KIND_SHIFT) - 1;

/// Encodes `(kind, tag)` into an `io_uring` `user_data` cookie (`(kind << 56) + tag`).
#[must_use]
pub const fn encode_ublk_user_data(kind: u64, tag: usize) -> u64 {
    (kind << UBLK_USER_DATA_KIND_SHIFT) + ((tag as u64) & UBLK_USER_DATA_TAG_MASK)
}

/// Decodes `(kind, tag)` from an `io_uring` `user_data` cookie.
#[must_use]
pub const fn decode_ublk_user_data(user_data: u64) -> (u64, usize) {
    let kind = user_data >> UBLK_USER_DATA_KIND_SHIFT;
    #[allow(clippy::cast_possible_truncation)]
    let tag = (user_data & UBLK_USER_DATA_TAG_MASK) as usize;
    (kind, tag)
}

/// Evaluates a completed 3-SQE zero-copy `READ_FIXED`/`WRITE_FIXED` result
/// into `(succeeded, ublk_commit_result)`.
#[must_use]
pub fn finalize_zero_copy_rw_result(
    rw_res: Option<i32>,
    byte_len: usize,
    eio_errno: i32,
) -> (bool, i32) {
    let Ok(expected) = i32::try_from(byte_len) else {
        return (false, -eio_errno);
    };
    let Some(raw) = rw_res else {
        return (false, -eio_errno);
    };
    if raw == expected {
        (true, expected)
    } else if raw < 0 {
        (false, raw)
    } else {
        (false, -eio_errno)
    }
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
    assert!(offset_of!(UblkParams, discard) == 40);
    assert!(offset_of!(UblkParams, devt) == 60);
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
/// [`UblkParams`] with 4 KiB discard / write-zeroes support for a lazy chunked
/// or cross-FS `CoW` rootfs block device.
#[must_use]
pub fn build_rw_ublk_params(logical_bytes: u64, max_io_bytes: u32) -> UblkParams {
    let dev_sectors = logical_bytes.div_ceil(512).max(8);
    let max_sectors = (max_io_bytes >> UBLK_SECTOR_SHIFT).max(8);
    // Cap per-request discard/write-zeroes at 32 MiB (65,536 x 512 B sectors),
    // aligned to the 4 KiB (8-sector) CoW bitmap granularity.
    let max_discard_sectors =
        (u32::try_from(dev_sectors.min(65_536)).unwrap_or(65_536) & !7_u32).max(8);
    UblkParams {
        len: u32::try_from(size_of::<UblkParams>()).unwrap_or(80),
        types: UBLK_PARAM_TYPE_BASIC | UBLK_PARAM_TYPE_DISCARD,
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
        discard: UblkParamDiscard {
            discard_alignment: 0,
            discard_granularity: 4096,
            max_discard_sectors,
            max_write_zeroes_sectors: max_discard_sectors,
            max_discard_segments: 1,
            reserved0: 0,
        },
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

/// Queries the Linux kernel `ublk_drv` feature bitmask via `UBLK_U_CMD_GET_FEATURES`.
///
/// Returns `None` on non-Linux hosts, kernels older than 6.5 lacking `GET_FEATURES`,
/// or when `/dev/ublk-control` cannot be opened.
// Live `/dev/ublk-control` kernel probe; pure mode selection is mutation-tested via `select_ublk_transfer_mode`.
#[cfg_attr(mutants, mutants::skip)]
#[must_use]
pub fn probe_ublk_features() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::probe_ublk_features_live()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Reports whether Linux 6.14+ `UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY`
/// registered fixed-buffer zero-copy transfers are supported and enabled on this host.
///
/// Respects `MABOX_UBLK_ZERO_COPY_DISABLE=1` for controlled OFF vs ON ablations.
// Live `/dev/ublk-control` + env probe; pure parsers are mutation-tested via `parse_ublk_zero_copy_disable_env` & `select_ublk_transfer_mode`.
#[cfg_attr(mutants, mutants::skip)]
#[must_use]
pub fn is_ublk_zero_copy_supported() -> bool {
    let disabled = parse_ublk_zero_copy_disable_env(
        std::env::var("MABOX_UBLK_ZERO_COPY_DISABLE")
            .ok()
            .as_deref(),
    );
    probe_ublk_features()
        .is_some_and(|features| select_ublk_transfer_mode(features, disabled).is_zero_copy())
}

/// Checks whether `/dev/ublk-control` and `io_uring` are usable, and on Linux
/// attempts a best-effort non-interactive `modprobe ublk_drv` once when
/// `/dev/ublk-control` is missing before re-probing (`Issue #221`).
///
/// Never fails startup: returns `true` if `ublk_drv` is ready after the probe
/// or load attempt, and `false` otherwise so callers can emit an actionable
/// warning before falling back to local writable rootfs clones.
#[must_use]
pub fn probe_or_load_ublk_driver() -> bool {
    #[cfg(target_os = "linux")]
    {
        if is_ublk_supported() {
            return true;
        }
        if !Path::new(UBLK_CONTROL_DEV).exists() {
            let _ = std::process::Command::new("modprobe")
                .arg("ublk_drv")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        is_ublk_supported()
    }
    #[cfg(not(target_os = "linux"))]
    {
        is_ublk_supported()
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub mod linux_impl {
    use std::collections::VecDeque;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use super::{
        BdevCacheDedupTracker, DEFAULT_UBLK_IO_WORKERS, DEFAULT_UBLK_MAX_IO_BYTES,
        DEFAULT_UBLK_QUEUE_DEPTH, UBLK_AUTO_BUF_REG_FALLBACK, UBLK_CMD_ADD_DEV, UBLK_CMD_DEL_DEV,
        UBLK_CMD_END_USER_RECOVERY, UBLK_CMD_GET_FEATURES, UBLK_CMD_QUIESCE_DEV,
        UBLK_CMD_SET_PARAMS, UBLK_CMD_START_DEV, UBLK_CMD_START_USER_RECOVERY, UBLK_CMD_STOP_DEV,
        UBLK_CONTROL_DEV, UBLK_F_AUTO_BUF_REG, UBLK_F_CMD_IOCTL_ENCODE, UBLK_F_QUIESCE,
        UBLK_F_SUPPORT_ZERO_COPY, UBLK_F_USER_COPY, UBLK_IO_COMMIT_AND_FETCH_REQ,
        UBLK_IO_F_NEED_REG_BUF, UBLK_IO_FETCH_REQ, UBLK_IO_OP_FLUSH, UBLK_IO_OP_READ,
        UBLK_IO_OP_WRITE, UBLK_IO_REGISTER_IO_BUF, UBLK_IO_UNREGISTER_IO_BUF,
        UBLKSRV_CMD_BUF_OFFSET, UblkAutoBufReg, UblkDataTransferMode, UblkParams,
        UblkRecoveryHandle, UblkTransferStats, UblksrvCtrlCmd, UblksrvCtrlDevInfo, UblksrvIoCmd,
        UblksrvIoDesc, build_readonly_ublk_params, build_ublk_recovery_flags,
        decode_ublk_user_data, encode_ublk_user_data, finalize_zero_copy_rw_result,
        parse_ublk_zero_copy_disable_env, select_ublk_transfer_mode, ublk_ctrl_cmd_ioctl,
        ublk_ctrl_cmd_ioctl_read, ublk_io_cmd_ioctl, ublk_user_copy_offset,
    };
    use crate::UblkError;
    use crate::backend::{SharedMemoryBackend, SharedPageCache};
    use crate::rootfs::DirectBackingFile;

    const IORING_SETUP_SQE128: u32 = 1 << 10;
    const IORING_SETUP_CQE32: u32 = 1 << 11;
    const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
    pub(super) const IOSQE_IO_LINK: u8 = 1 << 2;
    pub(super) const IOSQE_IO_HARDLINK: u8 = 1 << 3;
    pub(super) const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;
    const IORING_OP_READ_FIXED: u8 = 4;
    const IORING_OP_WRITE_FIXED: u8 = 5;
    const IORING_OP_POLL_ADD: u8 = 6;
    const IORING_OP_URING_CMD: u8 = 46;
    const IORING_REGISTER_BUFFERS2: u32 = 15;
    pub(super) const IORING_RSRC_REGISTER_SPARSE: u32 = 0x0001;
    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;
    const WAKEUP_USER_DATA: u64 = u64::MAX;
    const USER_DATA_KIND_UBLK_IO: u64 = 0;
    const USER_DATA_KIND_ZC_REG: u64 = 1;
    const USER_DATA_KIND_ZC_RW: u64 = 2;
    const USER_DATA_KIND_ZC_UNREG: u64 = 3;
    const USER_DATA_KIND_ZC_AUTO_RW: u64 = 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoUringRsrcRegister {
        nr: u32,
        flags: u32,
        resv2: u64,
        data: u64,
        tags: u64,
    }

    const _: () = {
        assert!(size_of::<IoUringRsrcRegister>() == super::IO_URING_RSRC_REGISTER_BYTES as usize);
    };

    /// Reclaims physical backing blocks in `[offset..offset + len)` of a sparse
    /// overlay file via `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`
    /// so discarded regions read back as exact zeros at zero physical disk cost.
    pub(crate) fn punch_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let off = libc::off_t::try_from(offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "punch_hole offset overflow")
        })?;
        let length = libc::off_t::try_from(len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "punch_hole length overflow")
        })?;
        loop {
            // SAFETY: `file` owns a valid open file descriptor; `fallocate`
            // operates strictly on that fd without dereferencing any pointer.
            let rc = unsafe {
                libc::fallocate(
                    file.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    off,
                    length,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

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

        // Kernel `io_uring` `URING_CMD` submission shell requiring live `/dev/ublk-control`.
        #[cfg_attr(mutants, mutants::skip)]
        fn submit_ctrl_cmd(
            &mut self,
            ctrl_fd: RawFd,
            cmd_op: u32,
            cmd: &UblksrvCtrlCmd,
        ) -> io::Result<i32> {
            self.submit_ctrl_cmd_ioctl(ctrl_fd, ublk_ctrl_cmd_ioctl(cmd_op), cmd_op, cmd)
        }

        // Kernel `io_uring` `URING_CMD` submission shell requiring live `/dev/ublk-control`.
        #[cfg_attr(mutants, mutants::skip)]
        fn submit_ctrl_cmd_ioctl(
            &mut self,
            ctrl_fd: RawFd,
            ioctl_cmd: u32,
            user_data_op: u32,
            cmd: &UblksrvCtrlCmd,
        ) -> io::Result<i32> {
            assert!(self.sqe128 && self.cqe32);
            let mut sqe: IoUringSqe128 = unsafe { zeroed() };
            sqe.base.opcode = IORING_OP_URING_CMD;
            sqe.base.fd = ctrl_fd;
            sqe.base.off_or_cmd_op = u64::from(ioctl_cmd);
            sqe.base.user_data = u64::from(user_data_op);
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

        // Kernel `SYS_io_uring_register(IORING_REGISTER_BUFFERS2)` syscall requiring live Linux 6.14+ ring.
        #[cfg_attr(mutants, mutants::skip)]
        fn register_sparse_buffers(&self, nr_bufs: u32) -> io::Result<()> {
            let reg = IoUringRsrcRegister {
                nr: nr_bufs,
                flags: IORING_RSRC_REGISTER_SPARSE,
                resv2: 0,
                data: 0,
                tags: 0,
            };
            // SAFETY: `ring_fd` is a valid `io_uring` fd and `reg` matches
            // Linux `struct io_uring_rsrc_register` (`IO_URING_RSRC_REGISTER_BYTES` = 32).
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_register,
                    self.ring_fd.as_raw_fd(),
                    IORING_REGISTER_BUFFERS2,
                    ptr::from_ref(&reg).cast::<libc::c_void>(),
                    super::IO_URING_RSRC_REGISTER_BYTES,
                )
            };
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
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

        fn push_sqe64(&mut self, sqe: IoUringSqe64) {
            // SAFETY: offsets validated by kernel during `io_uring_setup`.
            unsafe {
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

        // Kernel SQE submission helpers exercised by live Linux 6.14+ `/dev/ublk-control` hardware tests.
        #[cfg_attr(mutants, mutants::skip)]
        fn push_io_cmd(
            &mut self,
            char_fd: RawFd,
            cmd_op: u32,
            io_cmd: &UblksrvIoCmd,
            user_data: u64,
        ) {
            self.push_io_cmd_with_flags(char_fd, cmd_op, io_cmd, user_data, 0);
        }

        #[cfg_attr(mutants, mutants::skip)]
        fn push_io_cmd_with_addr(
            &mut self,
            char_fd: RawFd,
            cmd_op: u32,
            io_cmd: &UblksrvIoCmd,
            sqe_addr: u64,
            user_data: u64,
        ) {
            self.push_io_cmd_inner(char_fd, cmd_op, io_cmd, sqe_addr, user_data, 0);
        }

        #[cfg_attr(mutants, mutants::skip)]
        fn push_io_cmd_with_flags(
            &mut self,
            char_fd: RawFd,
            cmd_op: u32,
            io_cmd: &UblksrvIoCmd,
            user_data: u64,
            sqe_flags: u8,
        ) {
            self.push_io_cmd_inner(char_fd, cmd_op, io_cmd, 0, user_data, sqe_flags);
        }

        #[cfg_attr(mutants, mutants::skip)]
        fn push_io_cmd_inner(
            &mut self,
            char_fd: RawFd,
            cmd_op: u32,
            io_cmd: &UblksrvIoCmd,
            sqe_addr: u64,
            user_data: u64,
            sqe_flags: u8,
        ) {
            assert!(!self.sqe128 && !self.cqe32);
            let mut sqe: IoUringSqe64 = unsafe { zeroed() };
            sqe.opcode = IORING_OP_URING_CMD;
            sqe.flags = sqe_flags;
            sqe.fd = char_fd;
            sqe.off_or_cmd_op = u64::from(ublk_io_cmd_ioctl(cmd_op));
            sqe.addr = sqe_addr;
            sqe.user_data = user_data;
            // SAFETY: `UblksrvIoCmd` is 16 bytes matching `sqe.cmd_payload`.
            unsafe {
                ptr::copy_nonoverlapping(
                    ptr::from_ref(io_cmd).cast::<u8>(),
                    sqe.cmd_payload.as_mut_ptr(),
                    16,
                );
            }
            self.push_sqe64(sqe);
        }

        #[cfg_attr(mutants, mutants::skip)]
        #[allow(clippy::too_many_arguments)]
        fn push_rw_fixed(
            &mut self,
            opcode: u8,
            backing_fd: RawFd,
            file_offset: u64,
            len: u32,
            buf_index: u16,
            sqe_flags: u8,
            user_data: u64,
        ) {
            assert!(!self.sqe128 && !self.cqe32);
            let mut sqe: IoUringSqe64 = unsafe { zeroed() };
            sqe.opcode = opcode;
            sqe.flags = sqe_flags;
            sqe.fd = backing_fd;
            sqe.off_or_cmd_op = file_offset;
            // For `UBLK_F_SUPPORT_ZERO_COPY`, `addr` is the offset within the
            // registered kernel bio buffer (`0`), never a userspace pointer.
            sqe.addr = 0;
            sqe.len = len;
            sqe.buf_index = buf_index;
            sqe.user_data = user_data;
            self.push_sqe64(sqe);
        }

        fn push_poll_add(&mut self, fd: RawFd, poll_mask: u32, user_data: u64) {
            assert!(!self.sqe128 && !self.cqe32);
            let mut sqe: IoUringSqe64 = unsafe { zeroed() };
            sqe.opcode = IORING_OP_POLL_ADD;
            sqe.fd = fd;
            sqe.op_flags = poll_mask;
            sqe.user_data = user_data;
            self.push_sqe64(sqe);
        }

        fn unsubmitted_sqes(&self) -> u32 {
            // SAFETY: offsets come from kernel `io_uring_setup`.
            unsafe {
                let head_ptr = self
                    .sq_ring_ptr
                    .add(self.sq_off.head as usize)
                    .cast::<AtomicU32>();
                let tail_ptr = self
                    .sq_ring_ptr
                    .add(self.sq_off.tail as usize)
                    .cast::<AtomicU32>();
                let head = (*head_ptr).load(Ordering::Acquire);
                let tail = (*tail_ptr).load(Ordering::Relaxed);
                tail.wrapping_sub(head)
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

    struct EventWakeup {
        fd: OwnedFd,
    }

    impl EventWakeup {
        fn new() -> io::Result<Self> {
            // SAFETY: creating a non-blocking close-on-exec eventfd.
            let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: kernel returned a newly owned valid fd >= 0.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            Ok(Self { fd })
        }

        fn as_raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        fn notify(&self) {
            let val: u64 = 1;
            // SAFETY: writing an 8-byte increment to a valid eventfd.
            let _ = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    (&raw const val).cast::<libc::c_void>(),
                    size_of::<u64>(),
                )
            };
        }

        fn drain(&self) {
            let mut val: u64 = 0;
            loop {
                // SAFETY: reading an 8-byte counter from a valid non-blocking eventfd.
                let rc = unsafe {
                    libc::read(
                        self.fd.as_raw_fd(),
                        (&raw mut val).cast::<libc::c_void>(),
                        size_of::<u64>(),
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
        }
    }

    struct CompletedIo {
        tag: usize,
        buf: Vec<u8>,
        result: i32,
        evict_span: Option<(u64, u64)>,
    }

    /// Synchronized optional read-only fd to `/dev/ublkb<id>` used solely for
    /// coalesced async `posix_fadvise(..., POSIX_FADV_DONTNEED)` dedup of
    /// clean shared-base reads on per-sandbox `CoW` block devices.
    ///
    /// Closing via [`Self::close`] holds the mutex so any in-flight `fadvise`
    /// completes before the fd is closed, guaranteeing zero fd-reuse races and
    /// zero lingering openers across `DEL_DEV` or `detach_for_recovery`
    /// (`formal/ilvm/ublk_device_recovery.ilvm`).
    struct BdevEvictHandle {
        fd: Mutex<Option<OwnedFd>>,
    }

    impl BdevEvictHandle {
        fn empty() -> Self {
            Self {
                fd: Mutex::new(None),
            }
        }

        #[cfg_attr(mutants, mutants::skip)]
        fn install(&self, block_path: &Path) {
            let opened = OpenOptions::new()
                .read(true)
                .open(block_path)
                .ok()
                .map(OwnedFd::from);
            let mut guard = self
                .fd
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = opened;
        }

        #[cfg_attr(mutants, mutants::skip)]
        fn close(&self) {
            let mut guard = self
                .fd
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.take();
        }

        #[cfg_attr(mutants, mutants::skip)]
        fn evict_ranges(&self, ranges: &[(u64, u64)]) {
            if ranges.is_empty() {
                return;
            }
            let guard = self
                .fd
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(fd) = guard.as_ref() else {
                return;
            };
            let raw = fd.as_raw_fd();
            for &(offset, len) in ranges {
                let (Ok(off), Ok(length)) =
                    (libc::off_t::try_from(offset), libc::off_t::try_from(len))
                else {
                    continue;
                };
                if length <= 0 {
                    continue;
                }
                // SAFETY: `raw` is owned and pinned by `guard`; advisory
                // `POSIX_FADV_DONTNEED` only evicts clean unlocked pages.
                let _ = unsafe { libc::posix_fadvise(raw, off, length, libc::POSIX_FADV_DONTNEED) };
            }
        }
    }

    struct PoolQueue<J> {
        jobs: VecDeque<J>,
        closed: bool,
    }

    struct PoolShared<J> {
        queue: Mutex<PoolQueue<J>>,
        available: Condvar,
        completed: Mutex<Vec<CompletedIo>>,
        wakeup_pending: AtomicBool,
        wakeup: Arc<EventWakeup>,
    }

    struct UblkIoWorkerPool<J: Send + 'static> {
        shared: Arc<PoolShared<J>>,
        workers: Vec<JoinHandle<()>>,
    }

    impl<J: Send + 'static> UblkIoWorkerPool<J> {
        // Linux eventfd + OS thread pool backing live `/dev/ublkc<id>` I/O workers.
        #[cfg_attr(mutants, mutants::skip)]
        fn spawn<F>(
            worker_count: usize,
            thread_prefix: &str,
            wakeup: Arc<EventWakeup>,
            handler: F,
        ) -> io::Result<Self>
        where
            F: Fn(J) -> Option<CompletedIo> + Send + Sync + 'static,
        {
            let shared = Arc::new(PoolShared {
                queue: Mutex::new(PoolQueue {
                    jobs: VecDeque::new(),
                    closed: false,
                }),
                available: Condvar::new(),
                completed: Mutex::new(Vec::new()),
                wakeup_pending: AtomicBool::new(false),
                wakeup,
            });
            let handler = Arc::new(handler);
            let count = worker_count.max(1);
            let mut workers = Vec::with_capacity(count);
            for idx in 0..count {
                let worker_shared = Arc::clone(&shared);
                let worker_handler = Arc::clone(&handler);
                match thread::Builder::new()
                    .name(format!("{thread_prefix}-{idx}"))
                    .spawn(move || {
                        loop {
                            let job = {
                                let mut q = worker_shared
                                    .queue
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                while q.jobs.is_empty() && !q.closed {
                                    q = worker_shared
                                        .available
                                        .wait(q)
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                }
                                if q.closed {
                                    return;
                                }
                                q.jobs.pop_front()
                            };
                            let Some(job) = job else {
                                continue;
                            };
                            if let Some(done) = worker_handler(job) {
                                {
                                    let mut completed = worker_shared
                                        .completed
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    completed.push(done);
                                }
                                if !worker_shared.wakeup_pending.swap(true, Ordering::AcqRel) {
                                    worker_shared.wakeup.notify();
                                }
                            }
                        }
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(err) => {
                        let pool = Self { shared, workers };
                        pool.shutdown_and_join();
                        return Err(err);
                    }
                }
            }
            Ok(Self { shared, workers })
        }

        fn submit(&self, job: J) {
            let mut q = self
                .shared
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.jobs.push_back(job);
            drop(q);
            self.shared.available.notify_one();
        }

        fn acknowledge_wakeup(&self) {
            // Drain the eventfd BEFORE clearing `wakeup_pending` so any worker
            // pushing a completion after `drain_completed` observes `false` and
            // posts a fresh eventfd increment (zero lost wakeups).
            self.shared.wakeup.drain();
            self.shared.wakeup_pending.store(false, Ordering::SeqCst);
        }

        fn drain_completed(&self, out: &mut Vec<CompletedIo>) {
            let mut completed = self
                .shared
                .completed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            out.append(&mut *completed);
        }

        fn shutdown_and_join(mut self) {
            self.shutdown_inner();
        }

        fn shutdown_inner(&mut self) {
            {
                let mut q = self
                    .shared
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.closed = true;
                q.jobs.clear();
            }
            self.shared.available.notify_all();
            for handle in self.workers.drain(..) {
                let _ = handle.join();
            }
        }
    }

    impl<J: Send + 'static> Drop for UblkIoWorkerPool<J> {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
    }

    struct RoReadJob {
        tag: usize,
        byte_offset: u64,
        byte_len: usize,
        buf: Vec<u8>,
    }

    struct CowIoJob {
        tag: usize,
        op: u32,
        byte_offset: u64,
        byte_len: usize,
        discard_len: u64,
        is_fua: bool,
        is_shared_base: bool,
        buf: Vec<u8>,
    }

    enum CowWorkerJob {
        Io(CowIoJob),
        EvictBdev(Vec<(u64, u64)>),
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn start_user_recovery_with_retry(
        ctrl_ring: &mut MiniUring,
        ctrl_fd: RawFd,
        raw_dev_id: u32,
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let cmd = UblksrvCtrlCmd {
                dev_id: raw_dev_id,
                queue_id: u16::MAX,
                ..UblksrvCtrlCmd::default()
            };
            match ctrl_ring.submit_ctrl_cmd(ctrl_fd, UBLK_CMD_START_USER_RECOVERY, &cmd) {
                Ok(_) => return Ok(()),
                Err(err)
                    if err.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err),
            }
        }
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn end_user_recovery_cmd(
        ctrl_ring: &mut MiniUring,
        ctrl_fd: RawFd,
        raw_dev_id: u32,
    ) -> io::Result<()> {
        let cmd = UblksrvCtrlCmd {
            dev_id: raw_dev_id,
            queue_id: u16::MAX,
            data: [u64::from(std::process::id())],
            ..UblksrvCtrlCmd::default()
        };
        ctrl_ring
            .submit_ctrl_cmd(ctrl_fd, UBLK_CMD_END_USER_RECOVERY, &cmd)
            .map(|_| ())
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn quiesce_ublk_device(
        ctrl_ring: &mut MiniUring,
        ctrl_fd: RawFd,
        raw_dev_id: u32,
    ) -> io::Result<()> {
        let cmd = UblksrvCtrlCmd {
            dev_id: raw_dev_id,
            queue_id: u16::MAX,
            ..UblksrvCtrlCmd::default()
        };
        ctrl_ring
            .submit_ctrl_cmd(ctrl_fd, UBLK_CMD_QUIESCE_DEV, &cmd)
            .map(|_| ())
    }

    /// Force-deletes a detached [`UblkRecoveryHandle`] if replacement recovery
    /// fails so waiting guests receive clean `-EIO` instead of hanging forever.
    ///
    /// # Errors
    ///
    /// Returns [`UblkError`] if `/dev/ublk-control` cannot be opened or `DEL_DEV` fails.
    #[cfg_attr(mutants, mutants::skip)]
    pub fn force_delete_recovery_handle(handle: &UblkRecoveryHandle) -> Result<(), UblkError> {
        let ctrl_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(UBLK_CONTROL_DEV)
            .map_err(|e| UblkError::Backend(format!("open {UBLK_CONTROL_DEV}: {e}")))?;
        let mut ctrl_ring = MiniUring::new(4, true, true)
            .map_err(|e| UblkError::Backend(format!("setup ublk control io_uring: {e}")))?;
        let raw_dev_id = u32::try_from(handle.dev_id).map_err(|_| {
            UblkError::Backend(format!("invalid recovery dev_id {}", handle.dev_id))
        })?;
        delete_ublk_device(&mut ctrl_ring, ctrl_file.as_raw_fd(), raw_dev_id)
            .map_err(|e| UblkError::Backend(format!("force-delete ublk dev {raw_dev_id}: {e}")))
    }

    /// Running Linux `/dev/ublkb<id>` shared-memory backend device.
    pub struct LinuxUblkBackend {
        dev_id: i32,
        logical_bytes: u64,
        block_path: PathBuf,
        dev_flags: u64,
        recovery_enabled: bool,
        ctrl_fd: OwnedFd,
        ctrl_ring: MiniUring,
        stop_flag: Arc<AtomicBool>,
        wakeup: Arc<EventWakeup>,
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
        #[cfg_attr(mutants, mutants::skip)]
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

            let mut features_buf: u64 = 0;
            let feat_cmd = UblksrvCtrlCmd {
                dev_id: u32::MAX,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<u64>()).unwrap_or(8),
                addr: ptr::from_mut(&mut features_buf) as u64,
                ..UblksrvCtrlCmd::default()
            };
            let probed_features = ctrl_ring
                .submit_ctrl_cmd_ioctl(
                    ctrl_fd.as_raw_fd(),
                    ublk_ctrl_cmd_ioctl_read(UBLK_CMD_GET_FEATURES),
                    UBLK_CMD_GET_FEATURES,
                    &feat_cmd,
                )
                .ok()
                .map_or(0, |_| features_buf);
            let recovery_flags = build_ublk_recovery_flags(probed_features);
            let mut dev_flags = UBLK_F_CMD_IOCTL_ENCODE | recovery_flags;
            let mut recovery_enabled = recovery_flags != 0;

            let mut dev_info = UblksrvCtrlDevInfo {
                nr_hw_queues: 1,
                queue_depth: DEFAULT_UBLK_QUEUE_DEPTH,
                max_io_buf_bytes: DEFAULT_UBLK_MAX_IO_BYTES,
                dev_id: u32::MAX, // auto-allocate device ID
                ublksrv_pid: std::process::id().cast_signed(),
                flags: dev_flags,
                ..UblksrvCtrlDevInfo::default()
            };
            let add_cmd = UblksrvCtrlCmd {
                dev_id: u32::MAX,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<UblksrvCtrlDevInfo>()).unwrap_or(64),
                addr: ptr::from_mut(&mut dev_info) as u64,
                ..UblksrvCtrlCmd::default()
            };
            if let Err(add_err) =
                ctrl_ring.submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_ADD_DEV, &add_cmd)
            {
                if recovery_enabled {
                    dev_flags = UBLK_F_CMD_IOCTL_ENCODE;
                    recovery_enabled = false;
                    dev_info.dev_id = u32::MAX;
                    dev_info.flags = dev_flags;
                    let fallback_cmd = UblksrvCtrlCmd {
                        dev_id: u32::MAX,
                        queue_id: u16::MAX,
                        len: u16::try_from(size_of::<UblksrvCtrlDevInfo>()).unwrap_or(64),
                        addr: ptr::from_mut(&mut dev_info) as u64,
                        ..UblksrvCtrlCmd::default()
                    };
                    ctrl_ring
                        .submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_ADD_DEV, &fallback_cmd)
                        .map_err(|e| UblkError::Backend(format!("UBLK_CMD_ADD_DEV failed: {e}")))?;
                } else {
                    return Err(UblkError::Backend(format!(
                        "UBLK_CMD_ADD_DEV failed: {add_err}"
                    )));
                }
            }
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
            let wakeup = Arc::new(EventWakeup::new().map_err(|e| {
                let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                UblkError::Backend(format!("create ublk wakeup eventfd: {e}"))
            })?);
            let worker_stop = Arc::clone(&stop_flag);
            let worker_wakeup = Arc::clone(&wakeup);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let worker = thread::Builder::new()
                .name(format!("mabox-ublk-{dev_id}"))
                .spawn(move || {
                    run_ublk_queue_worker(
                        dev_id,
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        cache,
                        &worker_stop,
                        worker_wakeup,
                        &ready_tx,
                    );
                })
                .map_err(|e| UblkError::Backend(format!("spawn ublk worker: {e}")))?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
                    let _ = worker.join();
                    let _ =
                        delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                    return Err(UblkError::Backend(msg));
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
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
                wakeup.notify();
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
                dev_flags,
                recovery_enabled,
                ctrl_fd,
                ctrl_ring,
                stop_flag,
                wakeup,
                worker: Some(worker),
                lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle::Running,
            })
        }

        /// Returns whether lossless `UBLK_F_USER_RECOVERY_REISSUE` is active.
        #[cfg_attr(mutants, mutants::skip)]
        #[must_use]
        #[allow(dead_code)]
        pub const fn recovery_enabled(&self) -> bool {
            self.recovery_enabled
        }

        /// Detaches the queue worker while leaving `/dev/ublkb<id>` live and
        /// quiesced so a replacement daemon can reattach via [`Self::recover`].
        ///
        /// # Errors
        ///
        /// Fails closed with [`UblkError::Unsupported`] when recovery is not enabled.
        #[cfg_attr(mutants, mutants::skip)]
        #[allow(dead_code)]
        pub fn detach_for_recovery(&mut self) -> Result<UblkRecoveryHandle, UblkError> {
            let (next, should_detach) = self
                .lifecycle
                .request_detach_for_recovery(self.recovery_enabled);
            if !should_detach {
                return Err(UblkError::Unsupported(
                    "ublk device does not have UBLK_F_USER_RECOVERY_REISSUE enabled or is not Running"
                        .to_owned(),
                ));
            }
            self.lifecycle = next;
            let raw_dev_id = u32::try_from(self.dev_id).unwrap_or(0);
            if (self.dev_flags & UBLK_F_QUIESCE) != 0 {
                let _ =
                    quiesce_ublk_device(&mut self.ctrl_ring, self.ctrl_fd.as_raw_fd(), raw_dev_id);
            }
            self.stop_flag.store(true, Ordering::Release);
            self.wakeup.notify();
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            Ok(UblkRecoveryHandle {
                dev_id: self.dev_id,
                logical_bytes: self.logical_bytes,
                block_path: self.block_path.clone(),
                transfer_mode: UblkDataTransferMode::Copy,
                dev_flags: self.dev_flags,
            })
        }

        /// Reattaches a replacement read-only worker to a quiesced `/dev/ublkb<id>`
        /// via `UBLK_CMD_START_USER_RECOVERY` + `UBLK_CMD_END_USER_RECOVERY`.
        ///
        /// # Errors
        ///
        /// Returns [`UblkError`] if recovery fails (force-deleting the device on
        /// post-start failure so guests never hang indefinitely).
        #[cfg_attr(mutants, mutants::skip)]
        #[allow(dead_code)]
        pub fn recover(
            handle: UblkRecoveryHandle,
            cache: Arc<SharedPageCache>,
        ) -> Result<Self, UblkError> {
            let raw_dev_id = u32::try_from(handle.dev_id).map_err(|_| {
                UblkError::Backend(format!("invalid recovery dev_id {}", handle.dev_id))
            })?;
            let ctrl_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(UBLK_CONTROL_DEV)
                .map_err(|e| UblkError::Backend(format!("open {UBLK_CONTROL_DEV}: {e}")))?;
            let ctrl_fd: OwnedFd = ctrl_file.into();
            let mut ctrl_ring = MiniUring::new(4, true, true)
                .map_err(|e| UblkError::Backend(format!("setup ublk control io_uring: {e}")))?;

            start_user_recovery_with_retry(
                &mut ctrl_ring,
                ctrl_fd.as_raw_fd(),
                raw_dev_id,
                Duration::from_secs(5),
            )
            .map_err(|e| UblkError::Backend(format!("UBLK_CMD_START_USER_RECOVERY failed: {e}")))?;

            let char_path = PathBuf::from(format!("/dev/ublkc{}", handle.dev_id));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let wakeup = Arc::new(EventWakeup::new().map_err(|e| {
                let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                UblkError::Backend(format!("create recovery wakeup eventfd: {e}"))
            })?);
            let worker_stop = Arc::clone(&stop_flag);
            let worker_wakeup = Arc::clone(&wakeup);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let dev_id = handle.dev_id;
            let worker = thread::Builder::new()
                .name(format!("mabox-ublk-rec-{dev_id}"))
                .spawn(move || {
                    run_ublk_queue_worker(
                        dev_id,
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        cache,
                        &worker_stop,
                        worker_wakeup,
                        &ready_tx,
                    );
                })
                .map_err(|e| {
                    let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                    UblkError::Backend(format!("spawn recovery ublk worker: {e}"))
                })?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
                    let _ = worker.join();
                    let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                    return Err(UblkError::Backend(msg));
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
                    let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                    return Err(UblkError::Backend(
                        "recovery ublk worker startup timed out".to_owned(),
                    ));
                }
            }

            if let Err(err) = end_user_recovery_cmd(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id)
            {
                stop_flag.store(true, Ordering::Release);
                wakeup.notify();
                let _ = stop_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                let _ = worker.join();
                let _ = del_ublk_device_only(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_END_USER_RECOVERY failed: {err}"
                )));
            }

            Ok(Self {
                dev_id,
                logical_bytes: handle.logical_bytes,
                block_path: handle.block_path,
                dev_flags: handle.dev_flags,
                recovery_enabled: true,
                ctrl_fd,
                ctrl_ring,
                stop_flag,
                wakeup,
                worker: Some(worker),
                lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle::Running,
            })
        }
    }

    // Kernel `STOP_DEV` + `DEL_DEV` teardown shell requiring live `/dev/ublk-control`.
    #[cfg_attr(mutants, mutants::skip)]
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

    // Kernel `io_uring` + `/dev/ublkc<id>` read-only queue worker requiring live `/dev/ublk-control`.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::needless_pass_by_value
    )]
    fn run_ublk_queue_worker(
        dev_id: i32,
        char_path: &Path,
        queue_depth: u16,
        max_io_bytes: usize,
        cache: Arc<SharedPageCache>,
        stop_flag: &AtomicBool,
        wakeup: Arc<EventWakeup>,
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

        let pool_cache = Arc::clone(&cache);
        let pool = match UblkIoWorkerPool::spawn(
            DEFAULT_UBLK_IO_WORKERS,
            &format!("ublk-io-{dev_id}"),
            Arc::clone(&wakeup),
            move |mut job: RoReadJob| {
                let result = match pool_cache.read_at(job.byte_offset, &mut job.buf[..job.byte_len])
                {
                    Ok(_) => i32::try_from(job.byte_len).unwrap_or(-libc::EIO),
                    Err(_) => -libc::EIO,
                };
                Some(CompletedIo {
                    tag: job.tag,
                    buf: job.buf,
                    result,
                    evict_span: None,
                })
            },
        ) {
            Ok(pool) => pool,
            Err(e) => {
                // SAFETY: unmapping `desc_ptr` on failure.
                unsafe {
                    libc::munmap(desc_ptr, cmd_buf_len);
                }
                let _ = ready_tx.send(Err(format!("spawn ublk I/O worker pool: {e}")));
                return;
            }
        };

        let mut io_bufs: Vec<Option<Vec<u8>>> =
            (0..depth).map(|_| Some(vec![0_u8; max_io_bytes])).collect();
        for (tag, slot) in io_bufs.iter_mut().enumerate() {
            if let Some(buf) = slot.as_mut() {
                let io_cmd = UblksrvIoCmd {
                    q_id: 0,
                    tag: u16::try_from(tag).unwrap_or(0),
                    result: 0,
                    addr: buf.as_mut_ptr() as u64,
                };
                ring.push_io_cmd(char_fd, UBLK_IO_FETCH_REQ, &io_cmd, tag as u64);
            }
        }
        let poll_mask = u32::try_from(libc::POLLIN).unwrap_or(1);
        ring.push_poll_add(wakeup.as_raw_fd(), poll_mask, WAKEUP_USER_DATA);
        let mut poll_armed = true;

        if let Err(e) = ring.enter_submit_all(u32::from(queue_depth) + 1) {
            pool.shutdown_and_join();
            // SAFETY: unmapping `desc_ptr`.
            unsafe {
                libc::munmap(desc_ptr, cmd_buf_len);
            }
            let _ = ready_tx.send(Err(format!("submit initial UBLK_IO_FETCH_REQ: {e}")));
            return;
        }
        let _ = ready_tx.send(Ok(()));

        let mut cqe_batch: Vec<(u64, i32)> = Vec::with_capacity(depth + 1);
        let mut completed_batch: Vec<CompletedIo> = Vec::with_capacity(depth);

        while !stop_flag.load(Ordering::Acquire) {
            let to_submit = ring.unsubmitted_sqes();
            match ring.enter(to_submit, 1) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }

            let mut wakeup_fired = false;
            cqe_batch.clear();
            while let Ok((user_data, cqe_res)) = ring.pop_cqe() {
                if user_data == WAKEUP_USER_DATA {
                    poll_armed = false;
                    if cqe_res < 0 {
                        stop_flag.store(true, Ordering::Release);
                        break;
                    }
                    wakeup_fired = true;
                    continue;
                }
                // `UBLK_IO_RES_ABORT = -ENODEV` signals device stop.
                if cqe_res < 0 {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
                cqe_batch.push((user_data, cqe_res));
            }
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            if wakeup_fired {
                pool.acknowledge_wakeup();
            }
            completed_batch.clear();
            pool.drain_completed(&mut completed_batch);
            for done in completed_batch.drain(..) {
                let tag = done.tag;
                if tag >= depth {
                    continue;
                }
                io_bufs[tag] = Some(done.buf);
                if let Some(buf) = io_bufs[tag].as_mut() {
                    let commit_cmd = UblksrvIoCmd {
                        q_id: 0,
                        tag: u16::try_from(tag).unwrap_or(0),
                        result: done.result,
                        addr: buf.as_mut_ptr() as u64,
                    };
                    ring.push_io_cmd(
                        char_fd,
                        UBLK_IO_COMMIT_AND_FETCH_REQ,
                        &commit_cmd,
                        tag as u64,
                    );
                }
            }

            for (user_data, _) in cqe_batch.drain(..) {
                let tag = usize::try_from(user_data).unwrap_or(usize::MAX);
                if tag >= depth || io_bufs[tag].is_none() {
                    continue;
                }
                // SAFETY: `tag < depth` is within mapped `desc_ptr` slice.
                let desc = unsafe { *desc_ptr.cast::<UblksrvIoDesc>().add(tag) };
                let inline_res: Option<i32> = match desc.op() {
                    UBLK_IO_OP_READ => {
                        let byte_offset = desc.byte_offset();
                        let byte_len = desc.byte_len().min(max_io_bytes);
                        if let Some(buf) = io_bufs[tag].as_mut()
                            && cache
                                .try_read_cached_at(byte_offset, &mut buf[..byte_len])
                                .is_some()
                        {
                            Some(i32::try_from(byte_len).unwrap_or(-libc::EIO))
                        } else if let Some(buf) = io_bufs[tag].take() {
                            pool.submit(RoReadJob {
                                tag,
                                byte_offset,
                                byte_len,
                                buf,
                            });
                            None
                        } else {
                            None
                        }
                    }
                    UBLK_IO_OP_FLUSH => Some(0),
                    _ => Some(-libc::EROFS),
                };
                if let Some(io_res) = inline_res
                    && let Some(buf) = io_bufs[tag].as_mut()
                {
                    let commit_cmd = UblksrvIoCmd {
                        q_id: 0,
                        tag: u16::try_from(tag).unwrap_or(0),
                        result: io_res,
                        addr: buf.as_mut_ptr() as u64,
                    };
                    ring.push_io_cmd(
                        char_fd,
                        UBLK_IO_COMMIT_AND_FETCH_REQ,
                        &commit_cmd,
                        tag as u64,
                    );
                }
            }

            if !poll_armed && !stop_flag.load(Ordering::Acquire) {
                ring.push_poll_add(wakeup.as_raw_fd(), poll_mask, WAKEUP_USER_DATA);
                poll_armed = true;
            }
        }

        // Join all worker threads BEFORE unmapping `desc_ptr` or closing `char_fd`.
        pool.shutdown_and_join();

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
            self.wakeup.notify();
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

    // Live `/dev/ublk-control` feature ioctl; cannot execute on unprivileged CI runners.
    #[cfg_attr(mutants, mutants::skip)]
    pub(super) fn probe_ublk_features_live() -> Option<u64> {
        let ctrl_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(UBLK_CONTROL_DEV)
            .ok()?;
        let ctrl_fd: OwnedFd = ctrl_file.into();
        let mut ctrl_ring = MiniUring::new(2, true, true).ok()?;
        let mut features: u64 = 0;
        let cmd = UblksrvCtrlCmd {
            dev_id: u32::MAX,
            queue_id: u16::MAX,
            len: u16::try_from(size_of::<u64>()).unwrap_or(8),
            addr: ptr::from_mut(&mut features) as u64,
            ..UblksrvCtrlCmd::default()
        };
        ctrl_ring
            .submit_ctrl_cmd_ioctl(
                ctrl_fd.as_raw_fd(),
                ublk_ctrl_cmd_ioctl_read(UBLK_CMD_GET_FEATURES),
                UBLK_CMD_GET_FEATURES,
                &cmd,
            )
            .ok()?;
        Some(features)
    }

    #[allow(clippy::struct_field_names)]
    pub(super) struct TransferCounters {
        pub(super) zero_copy_ops: AtomicU64,
        pub(super) user_copy_ops: AtomicU64,
        pub(super) copy_ops: AtomicU64,
    }

    impl TransferCounters {
        pub(super) const fn new() -> Self {
            Self {
                zero_copy_ops: AtomicU64::new(0),
                user_copy_ops: AtomicU64::new(0),
                copy_ops: AtomicU64::new(0),
            }
        }

        pub(super) fn snapshot(&self, transfer_mode: UblkDataTransferMode) -> UblkTransferStats {
            UblkTransferStats {
                transfer_mode,
                zero_copy_ops: self.zero_copy_ops.load(Ordering::Relaxed),
                user_copy_ops: self.user_copy_ops.load(Ordering::Relaxed),
                copy_ops: self.copy_ops.load(Ordering::Relaxed),
            }
        }
    }

    struct InFlightZeroCopy {
        _backing: DirectBackingFile,
        is_write: bool,
        is_shared_base: bool,
        byte_offset: u64,
        byte_len: usize,
        rw_res: Option<i32>,
    }

    /// Running Linux `/dev/ublkb<id>` read-write `CoW` block device backed by a
    /// [`crate::rootfs::CowBlockDevice`] (e.g. [`crate::rootfs::LazyCowRootfsDevice`]).
    pub struct LinuxUblkCowBackend {
        dev_id: i32,
        logical_bytes: u64,
        block_path: PathBuf,
        dev_flags: u64,
        recovery_enabled: bool,
        bdev_evict: Arc<BdevEvictHandle>,
        ctrl_fd: OwnedFd,
        ctrl_ring: MiniUring,
        stop_flag: Arc<AtomicBool>,
        wakeup: Arc<EventWakeup>,
        worker: Option<JoinHandle<()>>,
        transfer_mode: UblkDataTransferMode,
        counters: Arc<TransferCounters>,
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
        // Live `/dev/ublk-control` device registration; verified end-to-end by
        // `linux_ublk_zero_copy_off_vs_on_4k_random_iops` on real Linux 6.14+/7.0 hardware.
        #[cfg_attr(mutants, mutants::skip)]
        pub fn start(device: Arc<dyn crate::rootfs::CowBlockDevice>) -> Result<Self, UblkError> {
            Self::start_inner(device, None)
        }

        #[cfg(test)]
        #[cfg_attr(mutants, mutants::skip)]
        pub(crate) fn start_with_mode_override(
            device: Arc<dyn crate::rootfs::CowBlockDevice>,
            mode_override: Option<UblkDataTransferMode>,
        ) -> Result<Self, UblkError> {
            Self::start_inner(device, mode_override)
        }

        #[cfg_attr(mutants, mutants::skip)]
        #[allow(clippy::too_many_lines)]
        fn start_inner(
            device: Arc<dyn crate::rootfs::CowBlockDevice>,
            mode_override: Option<UblkDataTransferMode>,
        ) -> Result<Self, UblkError> {
            let logical_bytes = device.logical_bytes();
            let ctrl_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(UBLK_CONTROL_DEV)
                .map_err(|e| UblkError::Backend(format!("open {UBLK_CONTROL_DEV}: {e}")))?;
            let ctrl_fd: OwnedFd = ctrl_file.into();
            let mut ctrl_ring = MiniUring::new(4, true, true)
                .map_err(|e| UblkError::Backend(format!("setup ublk control io_uring: {e}")))?;

            let disable_zc = parse_ublk_zero_copy_disable_env(
                std::env::var("MABOX_UBLK_ZERO_COPY_DISABLE")
                    .ok()
                    .as_deref(),
            );
            let mut features_buf: u64 = 0;
            let feat_cmd = UblksrvCtrlCmd {
                dev_id: u32::MAX,
                queue_id: u16::MAX,
                len: u16::try_from(size_of::<u64>()).unwrap_or(8),
                addr: ptr::from_mut(&mut features_buf) as u64,
                ..UblksrvCtrlCmd::default()
            };
            let probed_features = ctrl_ring
                .submit_ctrl_cmd_ioctl(
                    ctrl_fd.as_raw_fd(),
                    ublk_ctrl_cmd_ioctl_read(UBLK_CMD_GET_FEATURES),
                    UBLK_CMD_GET_FEATURES,
                    &feat_cmd,
                )
                .ok()
                .map_or(0, |_| features_buf);
            let mut transfer_mode = mode_override
                .unwrap_or_else(|| select_ublk_transfer_mode(probed_features, disable_zc));
            let recovery_flags = build_ublk_recovery_flags(probed_features);
            let mut recovery_enabled = recovery_flags != 0;

            let flags_for = |mode: UblkDataTransferMode, rec: bool| -> u64 {
                let rec_bits = if rec { recovery_flags } else { 0 };
                match mode {
                    UblkDataTransferMode::AutoBufRegZeroCopy => {
                        UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_AUTO_BUF_REG | UBLK_F_USER_COPY | rec_bits
                    }
                    UblkDataTransferMode::ZeroCopy => {
                        UBLK_F_CMD_IOCTL_ENCODE
                            | UBLK_F_SUPPORT_ZERO_COPY
                            | UBLK_F_USER_COPY
                            | rec_bits
                    }
                    UblkDataTransferMode::Copy => UBLK_F_CMD_IOCTL_ENCODE | rec_bits,
                }
            };

            let mut dev_flags = flags_for(transfer_mode, recovery_enabled);
            let mut dev_info = UblksrvCtrlDevInfo {
                nr_hw_queues: 1,
                queue_depth: DEFAULT_UBLK_QUEUE_DEPTH,
                max_io_buf_bytes: DEFAULT_UBLK_MAX_IO_BYTES,
                dev_id: u32::MAX, // auto-allocate device ID
                ublksrv_pid: std::process::id().cast_signed(),
                flags: dev_flags,
                ..UblksrvCtrlDevInfo::default()
            };
            let mut add_ok = false;
            let mut last_add_err: Option<io::Error> = None;
            let mut candidates: Vec<(UblkDataTransferMode, bool)> = Vec::new();
            candidates.push((transfer_mode, recovery_enabled));
            if recovery_enabled {
                candidates.push((transfer_mode, false));
            }
            if mode_override.is_none() {
                if transfer_mode == UblkDataTransferMode::AutoBufRegZeroCopy
                    && (probed_features & (UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY))
                        == (UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY)
                {
                    candidates.push((UblkDataTransferMode::ZeroCopy, recovery_enabled));
                    if recovery_enabled {
                        candidates.push((UblkDataTransferMode::ZeroCopy, false));
                    }
                }
                if transfer_mode != UblkDataTransferMode::Copy {
                    candidates.push((UblkDataTransferMode::Copy, recovery_enabled));
                    if recovery_enabled {
                        candidates.push((UblkDataTransferMode::Copy, false));
                    }
                }
            }
            for (cand_mode, cand_rec) in candidates {
                let cand_flags = flags_for(cand_mode, cand_rec);
                dev_info.dev_id = u32::MAX;
                dev_info.flags = cand_flags;
                let add_cmd = UblksrvCtrlCmd {
                    dev_id: u32::MAX,
                    queue_id: u16::MAX,
                    len: u16::try_from(size_of::<UblksrvCtrlDevInfo>()).unwrap_or(64),
                    addr: ptr::from_mut(&mut dev_info) as u64,
                    ..UblksrvCtrlCmd::default()
                };
                match ctrl_ring.submit_ctrl_cmd(ctrl_fd.as_raw_fd(), UBLK_CMD_ADD_DEV, &add_cmd) {
                    Ok(_) => {
                        transfer_mode = cand_mode;
                        recovery_enabled = cand_rec;
                        dev_flags = cand_flags;
                        add_ok = true;
                        break;
                    }
                    Err(err) => {
                        last_add_err = Some(err);
                    }
                }
            }
            if !add_ok {
                let err_msg =
                    last_add_err.map_or_else(|| "unknown error".to_owned(), |e| e.to_string());
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_ADD_DEV failed: {err_msg}"
                )));
            }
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
            let bdev_evict = Arc::new(BdevEvictHandle::empty());
            let wakeup = Arc::new(EventWakeup::new().map_err(|e| {
                let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                UblkError::Backend(format!("create ublk cow wakeup eventfd: {e}"))
            })?);
            let worker_stop = Arc::clone(&stop_flag);
            let worker_wakeup = Arc::clone(&wakeup);
            let worker_evict = Arc::clone(&bdev_evict);
            let counters = Arc::new(TransferCounters::new());
            let worker_counters = Arc::clone(&counters);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let worker = thread::Builder::new()
                .name(format!("mabox-ublk-cow-{dev_id}"))
                .spawn(move || match transfer_mode {
                    UblkDataTransferMode::AutoBufRegZeroCopy => {
                        run_ublk_cow_zero_copy_queue_worker(
                            dev_id,
                            &char_path,
                            DEFAULT_UBLK_QUEUE_DEPTH,
                            DEFAULT_UBLK_MAX_IO_BYTES as usize,
                            true,
                            device,
                            worker_evict,
                            &worker_stop,
                            worker_wakeup,
                            worker_counters,
                            &ready_tx,
                        );
                    }
                    UblkDataTransferMode::ZeroCopy => run_ublk_cow_zero_copy_queue_worker(
                        dev_id,
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        false,
                        device,
                        worker_evict,
                        &worker_stop,
                        worker_wakeup,
                        worker_counters,
                        &ready_tx,
                    ),
                    UblkDataTransferMode::Copy => run_ublk_cow_queue_worker(
                        dev_id,
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        device,
                        worker_evict,
                        &worker_stop,
                        worker_wakeup,
                        worker_counters,
                        &ready_tx,
                    ),
                })
                .map_err(|e| UblkError::Backend(format!("spawn ublk cow worker: {e}")))?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
                    let _ = worker.join();
                    let _ =
                        delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                    return Err(UblkError::Backend(msg));
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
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
                wakeup.notify();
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
                wakeup.notify();
                let _ = stop_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                let _ = worker.join();
                let _ = del_ublk_device_only(&mut ctrl_ring, ctrl_fd.as_raw_fd(), dev_info.dev_id);
                return Err(UblkError::Backend(format!(
                    "timed out waiting for {} to appear",
                    block_path.display()
                )));
            }

            bdev_evict.install(&block_path);

            Ok(Self {
                dev_id,
                logical_bytes,
                block_path,
                dev_flags,
                recovery_enabled,
                bdev_evict,
                ctrl_fd,
                ctrl_ring,
                stop_flag,
                wakeup,
                worker: Some(worker),
                transfer_mode,
                counters,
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

        /// Returns the negotiated [`UblkDataTransferMode`] (`ZeroCopy` on Linux 6.14+, else `Copy`).
        // Instance accessor requiring a live `/dev/ublk-control` backend; `TransferCounters::snapshot` is unit-tested directly.
        #[cfg_attr(mutants, mutants::skip)]
        #[must_use]
        pub const fn transfer_mode(&self) -> UblkDataTransferMode {
            self.transfer_mode
        }

        /// Returns live zero-copy / user-copy / copy transfer operation counters.
        #[cfg_attr(mutants, mutants::skip)]
        #[must_use]
        pub fn transfer_stats(&self) -> UblkTransferStats {
            self.counters.snapshot(self.transfer_mode)
        }

        /// Returns whether lossless `UBLK_F_USER_RECOVERY_REISSUE` is active.
        #[cfg_attr(mutants, mutants::skip)]
        #[must_use]
        pub const fn recovery_enabled(&self) -> bool {
            self.recovery_enabled
        }

        /// Detaches the `CoW` queue worker while keeping `/dev/ublkb<id>` live
        /// and quiesced so a replacement daemon can reattach via [`Self::recover`]
        /// with zero guest `-EIO` (`formal/ilvm/ublk_device_recovery.ilvm`).
        ///
        /// # Errors
        ///
        /// Fails closed with [`UblkError::Unsupported`] when recovery is not enabled.
        #[cfg_attr(mutants, mutants::skip)]
        pub fn detach_for_recovery(&mut self) -> Result<UblkRecoveryHandle, UblkError> {
            let (next, should_detach) = self
                .lifecycle
                .request_detach_for_recovery(self.recovery_enabled);
            if !should_detach {
                return Err(UblkError::Unsupported(
                    "ublk cow device does not have UBLK_F_USER_RECOVERY_REISSUE enabled or is not Running"
                        .to_owned(),
                ));
            }
            self.lifecycle = next;
            // Close `/dev/ublkb<id>` fd strictly before quiescing/detaching.
            self.bdev_evict.close();
            let raw_dev_id = u32::try_from(self.dev_id).unwrap_or(0);
            if (self.dev_flags & UBLK_F_QUIESCE) != 0 {
                let _ =
                    quiesce_ublk_device(&mut self.ctrl_ring, self.ctrl_fd.as_raw_fd(), raw_dev_id);
            }
            self.stop_flag.store(true, Ordering::Release);
            self.wakeup.notify();
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            Ok(UblkRecoveryHandle {
                dev_id: self.dev_id,
                logical_bytes: self.logical_bytes,
                block_path: self.block_path.clone(),
                transfer_mode: self.transfer_mode,
                dev_flags: self.dev_flags,
            })
        }

        /// Reattaches a replacement worker to an existing quiesced `CoW` `/dev/ublkb<id>`
        /// via `UBLK_CMD_START_USER_RECOVERY` + `UBLK_CMD_END_USER_RECOVERY`.
        ///
        /// # Errors
        ///
        /// Returns [`UblkError`] if recovery fails (force-deleting the device on
        /// post-start failure so guests never hang indefinitely).
        #[cfg_attr(mutants, mutants::skip)]
        #[allow(clippy::too_many_lines)]
        pub fn recover(
            handle: UblkRecoveryHandle,
            device: Arc<dyn crate::rootfs::CowBlockDevice>,
        ) -> Result<Self, UblkError> {
            let raw_dev_id = u32::try_from(handle.dev_id).map_err(|_| {
                UblkError::Backend(format!("invalid recovery dev_id {}", handle.dev_id))
            })?;
            let ctrl_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(UBLK_CONTROL_DEV)
                .map_err(|e| UblkError::Backend(format!("open {UBLK_CONTROL_DEV}: {e}")))?;
            let ctrl_fd: OwnedFd = ctrl_file.into();
            let mut ctrl_ring = MiniUring::new(4, true, true)
                .map_err(|e| UblkError::Backend(format!("setup ublk control io_uring: {e}")))?;

            start_user_recovery_with_retry(
                &mut ctrl_ring,
                ctrl_fd.as_raw_fd(),
                raw_dev_id,
                Duration::from_secs(5),
            )
            .map_err(|e| UblkError::Backend(format!("UBLK_CMD_START_USER_RECOVERY failed: {e}")))?;

            let char_path = PathBuf::from(format!("/dev/ublkc{}", handle.dev_id));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let bdev_evict = Arc::new(BdevEvictHandle::empty());
            let wakeup = Arc::new(EventWakeup::new().map_err(|e| {
                let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                UblkError::Backend(format!("create recovery cow wakeup eventfd: {e}"))
            })?);
            let worker_stop = Arc::clone(&stop_flag);
            let worker_wakeup = Arc::clone(&wakeup);
            let worker_evict = Arc::clone(&bdev_evict);
            let counters = Arc::new(TransferCounters::new());
            let worker_counters = Arc::clone(&counters);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let transfer_mode = handle.transfer_mode;
            let dev_id = handle.dev_id;
            let worker = thread::Builder::new()
                .name(format!("mabox-ublk-cow-rec-{dev_id}"))
                .spawn(move || match transfer_mode {
                    UblkDataTransferMode::AutoBufRegZeroCopy => {
                        run_ublk_cow_zero_copy_queue_worker(
                            dev_id,
                            &char_path,
                            DEFAULT_UBLK_QUEUE_DEPTH,
                            DEFAULT_UBLK_MAX_IO_BYTES as usize,
                            true,
                            device,
                            worker_evict,
                            &worker_stop,
                            worker_wakeup,
                            worker_counters,
                            &ready_tx,
                        );
                    }
                    UblkDataTransferMode::ZeroCopy => run_ublk_cow_zero_copy_queue_worker(
                        dev_id,
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        false,
                        device,
                        worker_evict,
                        &worker_stop,
                        worker_wakeup,
                        worker_counters,
                        &ready_tx,
                    ),
                    UblkDataTransferMode::Copy => run_ublk_cow_queue_worker(
                        dev_id,
                        &char_path,
                        DEFAULT_UBLK_QUEUE_DEPTH,
                        DEFAULT_UBLK_MAX_IO_BYTES as usize,
                        device,
                        worker_evict,
                        &worker_stop,
                        worker_wakeup,
                        worker_counters,
                        &ready_tx,
                    ),
                })
                .map_err(|e| {
                    let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                    UblkError::Backend(format!("spawn recovery cow worker: {e}"))
                })?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
                    let _ = worker.join();
                    let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                    return Err(UblkError::Backend(msg));
                }
                Err(_) => {
                    stop_flag.store(true, Ordering::Release);
                    wakeup.notify();
                    let _ = delete_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                    return Err(UblkError::Backend(
                        "recovery ublk cow worker startup timed out".to_owned(),
                    ));
                }
            }

            if let Err(err) = end_user_recovery_cmd(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id)
            {
                stop_flag.store(true, Ordering::Release);
                wakeup.notify();
                let _ = stop_ublk_device(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                let _ = worker.join();
                let _ = del_ublk_device_only(&mut ctrl_ring, ctrl_fd.as_raw_fd(), raw_dev_id);
                return Err(UblkError::Backend(format!(
                    "UBLK_CMD_END_USER_RECOVERY failed: {err}"
                )));
            }

            bdev_evict.install(&handle.block_path);

            Ok(Self {
                dev_id,
                logical_bytes: handle.logical_bytes,
                block_path: handle.block_path,
                dev_flags: handle.dev_flags,
                recovery_enabled: true,
                bdev_evict,
                ctrl_fd,
                ctrl_ring,
                stop_flag,
                wakeup,
                worker: Some(worker),
                transfer_mode,
                counters,
                lifecycle: mabox_core::fsm::ublk_uffd::UblkDeviceLifecycle::Running,
            })
        }

        /// Stops the ublk device, closes `bdev_fd`, joins the queue worker so
        /// `/dev/ublkc<id>` is closed, and deletes `/dev/ublkb<id>` cleanly.
        // Live `/dev/ublk-control` teardown shell; idempotency/lifecycle FSM is verified via `UblkDeviceLifecycle` and `ublk_device_recovery.ilvm`.
        #[cfg_attr(mutants, mutants::skip)]
        pub fn shutdown(&mut self) {
            let (next, should_stop) = self.lifecycle.request_shutdown();
            self.lifecycle = next;
            if !should_stop {
                return;
            }
            // Close `/dev/ublkb<id>` fd strictly before STOP_DEV + DEL_DEV.
            self.bdev_evict.close();
            let raw_dev_id = u32::try_from(self.dev_id).unwrap_or(0);
            self.stop_flag.store(true, Ordering::Release);
            self.wakeup.notify();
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

    fn execute_cow_op(
        device: &dyn crate::rootfs::CowBlockDevice,
        op: u32,
        byte_offset: u64,
        byte_len: usize,
        discard_len: u64,
        is_fua: bool,
        buf: &mut [u8],
    ) -> i32 {
        match op {
            super::UBLK_IO_OP_READ => match device.read_at(byte_offset, &mut buf[..byte_len]) {
                Ok(()) => i32::try_from(byte_len).unwrap_or(-libc::EIO),
                Err(_) => -libc::EIO,
            },
            super::UBLK_IO_OP_WRITE => {
                let write_ok = device
                    .write_at(byte_offset, &buf[..byte_len])
                    .and_then(|()| if is_fua { device.flush() } else { Ok(()) });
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
                match device.discard(byte_offset, discard_len) {
                    Ok(()) => 0,
                    Err(_) => -libc::EIO,
                }
            }
            _ => -libc::EOPNOTSUPP,
        }
    }

    // Kernel `io_uring` + `/dev/ublkc<id>` zero-copy queue worker requiring live Linux 6.14+ `/dev/ublk-control`.
    // Pure encoding, mode negotiation, and completion classification are mutation-tested in unit tests.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::needless_pass_by_value
    )]
    fn run_ublk_cow_zero_copy_queue_worker(
        dev_id: i32,
        char_path: &Path,
        queue_depth: u16,
        max_io_bytes: usize,
        auto_buf_reg: bool,
        device: Arc<dyn crate::rootfs::CowBlockDevice>,
        bdev_evict: Arc<BdevEvictHandle>,
        stop_flag: &AtomicBool,
        wakeup: Arc<EventWakeup>,
        counters: Arc<TransferCounters>,
        ready_tx: &std::sync::mpsc::SyncSender<Result<(), String>>,
    ) {
        let char_file = match OpenOptions::new().read(true).write(true).open(char_path) {
            Ok(f) => Arc::new(f),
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
        // Each in-flight zero-copy request submits 3 linked SQEs (`REGISTER_IO_BUF`
        // -> `READ_FIXED`/`WRITE_FIXED` -> `UNREGISTER_IO_BUF`), plus concurrent
        // `COMMIT_AND_FETCH_REQ` and `POLL_ADD`.
        let mut ring = match MiniUring::new(
            super::zero_copy_io_uring_sq_entries(queue_depth),
            false,
            false,
        ) {
            Ok(r) => r,
            Err(e) => {
                // SAFETY: unmapping `desc_ptr` on failure.
                unsafe {
                    libc::munmap(desc_ptr, cmd_buf_len);
                }
                let _ = ready_tx.send(Err(format!("setup ublk zc I/O io_uring: {e}")));
                return;
            }
        };
        if let Err(e) = ring.register_sparse_buffers(u32::from(queue_depth)) {
            // SAFETY: unmapping `desc_ptr` on failure.
            unsafe {
                libc::munmap(desc_ptr, cmd_buf_len);
            }
            let _ = ready_tx.send(Err(format!(
                "io_uring IORING_REGISTER_BUFFERS2 (SPARSE) failed: {e}"
            )));
            return;
        }

        // Worker pool serves cold/mixed/FUA/FLUSH/DISCARD requests via `UBLK_F_USER_COPY`
        // (`pread`/`pwrite` against `/dev/ublkc<id>` at `ublk_user_copy_offset(0, tag, 0)`)
        // and runs coalesced async `posix_fadvise(DONTNEED)` off the I/O hot loop.
        let pool_device = Arc::clone(&device);
        let pool_char = Arc::clone(&char_file);
        let pool_counters = Arc::clone(&counters);
        let pool_evict = Arc::clone(&bdev_evict);
        let pool = match UblkIoWorkerPool::spawn(
            DEFAULT_UBLK_IO_WORKERS,
            &format!("ublk-zc-uc-{dev_id}"),
            Arc::clone(&wakeup),
            move |worker_job: CowWorkerJob| match worker_job {
                CowWorkerJob::EvictBdev(ranges) => {
                    pool_evict.evict_ranges(&ranges);
                    None
                }
                CowWorkerJob::Io(mut job) => {
                    let tag_u16 = u16::try_from(job.tag).unwrap_or(0);
                    let ublk_pos = ublk_user_copy_offset(0, tag_u16, 0);
                    let result = match job.op {
                        UBLK_IO_OP_READ => {
                            match pool_device.read_at(job.byte_offset, &mut job.buf[..job.byte_len])
                            {
                                Ok(()) => {
                                    match pool_char.write_all_at(&job.buf[..job.byte_len], ublk_pos)
                                    {
                                        Ok(()) => i32::try_from(job.byte_len).unwrap_or(-libc::EIO),
                                        Err(_) => -libc::EIO,
                                    }
                                }
                                Err(_) => -libc::EIO,
                            }
                        }
                        UBLK_IO_OP_WRITE => {
                            match pool_char.read_exact_at(&mut job.buf[..job.byte_len], ublk_pos) {
                                Ok(()) => execute_cow_op(
                                    pool_device.as_ref(),
                                    job.op,
                                    job.byte_offset,
                                    job.byte_len,
                                    job.discard_len,
                                    job.is_fua,
                                    &mut job.buf,
                                ),
                                Err(_) => -libc::EIO,
                            }
                        }
                        _ => execute_cow_op(
                            pool_device.as_ref(),
                            job.op,
                            job.byte_offset,
                            job.byte_len,
                            job.discard_len,
                            job.is_fua,
                            &mut job.buf,
                        ),
                    };
                    pool_counters.user_copy_ops.fetch_add(1, Ordering::Relaxed);
                    let evict_span =
                        (job.op == UBLK_IO_OP_READ && result > 0 && job.is_shared_base)
                            .then_some((job.byte_offset, job.byte_len as u64));
                    Some(CompletedIo {
                        tag: job.tag,
                        buf: job.buf,
                        result,
                        evict_span,
                    })
                }
            },
        ) {
            Ok(pool) => pool,
            Err(e) => {
                // SAFETY: unmapping `desc_ptr` on failure.
                unsafe {
                    libc::munmap(desc_ptr, cmd_buf_len);
                }
                let _ = ready_tx.send(Err(format!("spawn ublk zc worker pool: {e}")));
                return;
            }
        };

        let fetch_addr = |tag: usize| -> u64 {
            if auto_buf_reg {
                UblkAutoBufReg::new(u16::try_from(tag).unwrap_or(0), UBLK_AUTO_BUF_REG_FALLBACK)
                    .to_sqe_addr()
            } else {
                0
            }
        };

        // Submit initial `UBLK_IO_FETCH_REQ` (`auto_buf_reg` puts `UblkAutoBufReg`
        // into `sqe.addr` while `io_cmd.addr` stays `0`, per `linux/ublk_cmd.h`).
        for tag in 0..depth {
            let io_cmd = UblksrvIoCmd {
                q_id: 0,
                tag: u16::try_from(tag).unwrap_or(0),
                result: 0,
                addr: 0,
            };
            ring.push_io_cmd_with_addr(
                char_fd,
                UBLK_IO_FETCH_REQ,
                &io_cmd,
                fetch_addr(tag),
                encode_ublk_user_data(USER_DATA_KIND_UBLK_IO, tag),
            );
        }
        let poll_mask = u32::try_from(libc::POLLIN).unwrap_or(1);
        ring.push_poll_add(wakeup.as_raw_fd(), poll_mask, WAKEUP_USER_DATA);
        let mut poll_armed = true;

        if let Err(e) = ring.enter_submit_all(u32::from(queue_depth) + 1) {
            pool.shutdown_and_join();
            // SAFETY: unmapping `desc_ptr`.
            unsafe {
                libc::munmap(desc_ptr, cmd_buf_len);
            }
            let _ = ready_tx.send(Err(format!("submit initial zc UBLK_IO_FETCH_REQ: {e}")));
            return;
        }
        let _ = ready_tx.send(Ok(()));

        // Lazily-used fallback scratch buffers for `UBLK_F_USER_COPY` offload path.
        let mut fallback_bufs: Vec<Option<Vec<u8>>> = (0..depth).map(|_| None).collect();
        let mut in_flight_zc: Vec<Option<InFlightZeroCopy>> = (0..depth).map(|_| None).collect();
        let mut incoming_tags: Vec<usize> = Vec::with_capacity(depth);
        let mut completed_batch: Vec<CompletedIo> = Vec::with_capacity(depth);
        let mut dedup_tracker = BdevCacheDedupTracker::default();
        let mut pending_evicts: Vec<Vec<(u64, u64)>> = Vec::new();

        while !stop_flag.load(Ordering::Acquire) {
            let to_submit = ring.unsubmitted_sqes();
            match ring.enter(to_submit, 1) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }

            let mut wakeup_fired = false;
            incoming_tags.clear();
            while let Ok((user_data, cqe_res)) = ring.pop_cqe() {
                if user_data == WAKEUP_USER_DATA {
                    poll_armed = false;
                    if cqe_res < 0 {
                        stop_flag.store(true, Ordering::Release);
                        break;
                    }
                    wakeup_fired = true;
                    continue;
                }
                let (kind, tag) = decode_ublk_user_data(user_data);
                if tag >= depth {
                    continue;
                }
                match kind {
                    USER_DATA_KIND_UBLK_IO => {
                        if cqe_res < 0 {
                            stop_flag.store(true, Ordering::Release);
                            break;
                        }
                        incoming_tags.push(tag);
                    }
                    USER_DATA_KIND_ZC_REG => {
                        // Only delivered on error (`IOSQE_CQE_SKIP_SUCCESS` is set on SQE 0).
                        if let Some(state) = in_flight_zc[tag].as_mut() {
                            state.rw_res = Some(if cqe_res < 0 { cqe_res } else { -libc::EIO });
                        }
                    }
                    USER_DATA_KIND_ZC_RW => {
                        if let Some(state) = in_flight_zc[tag].as_mut()
                            && state.rw_res.is_none()
                        {
                            state.rw_res = Some(cqe_res);
                        }
                    }
                    USER_DATA_KIND_ZC_UNREG => {
                        if let Some(state) = in_flight_zc[tag].take() {
                            let (succeeded, final_res) = finalize_zero_copy_rw_result(
                                state.rw_res,
                                state.byte_len,
                                libc::EIO,
                            );
                            if state.is_write {
                                device.complete_direct_zero_copy_write(
                                    state.byte_offset,
                                    state.byte_len,
                                    succeeded,
                                );
                            } else if succeeded
                                && state.is_shared_base
                                && let Some(ranges) = dedup_tracker.record_committed_shared_read(
                                    state.byte_offset,
                                    state.byte_len as u64,
                                )
                            {
                                pending_evicts.push(ranges);
                            }
                            counters.zero_copy_ops.fetch_add(1, Ordering::Relaxed);
                            let commit_cmd = UblksrvIoCmd {
                                q_id: 0,
                                tag: u16::try_from(tag).unwrap_or(0),
                                result: final_res,
                                addr: 0,
                            };
                            ring.push_io_cmd_with_addr(
                                char_fd,
                                UBLK_IO_COMMIT_AND_FETCH_REQ,
                                &commit_cmd,
                                fetch_addr(tag),
                                encode_ublk_user_data(USER_DATA_KIND_UBLK_IO, tag),
                            );
                        }
                    }
                    USER_DATA_KIND_ZC_AUTO_RW => {
                        if let Some(state) = in_flight_zc[tag].take() {
                            let (succeeded, final_res) = finalize_zero_copy_rw_result(
                                Some(cqe_res),
                                state.byte_len,
                                libc::EIO,
                            );
                            if state.is_write {
                                device.complete_direct_zero_copy_write(
                                    state.byte_offset,
                                    state.byte_len,
                                    succeeded,
                                );
                            } else if succeeded
                                && state.is_shared_base
                                && let Some(ranges) = dedup_tracker.record_committed_shared_read(
                                    state.byte_offset,
                                    state.byte_len as u64,
                                )
                            {
                                pending_evicts.push(ranges);
                            }
                            counters.zero_copy_ops.fetch_add(1, Ordering::Relaxed);
                            let commit_cmd = UblksrvIoCmd {
                                q_id: 0,
                                tag: u16::try_from(tag).unwrap_or(0),
                                result: final_res,
                                addr: 0,
                            };
                            ring.push_io_cmd_with_addr(
                                char_fd,
                                UBLK_IO_COMMIT_AND_FETCH_REQ,
                                &commit_cmd,
                                fetch_addr(tag),
                                encode_ublk_user_data(USER_DATA_KIND_UBLK_IO, tag),
                            );
                        }
                    }
                    _ => {}
                }
            }
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            if wakeup_fired {
                pool.acknowledge_wakeup();
            }
            completed_batch.clear();
            pool.drain_completed(&mut completed_batch);
            for done in completed_batch.drain(..) {
                let tag = done.tag;
                if tag >= depth {
                    continue;
                }
                fallback_bufs[tag] = Some(done.buf);
                if let Some((evict_off, evict_len)) = done.evict_span
                    && let Some(ranges) =
                        dedup_tracker.record_committed_shared_read(evict_off, evict_len)
                {
                    pending_evicts.push(ranges);
                }
                let commit_cmd = UblksrvIoCmd {
                    q_id: 0,
                    tag: u16::try_from(tag).unwrap_or(0),
                    result: done.result,
                    addr: 0,
                };
                ring.push_io_cmd_with_addr(
                    char_fd,
                    UBLK_IO_COMMIT_AND_FETCH_REQ,
                    &commit_cmd,
                    fetch_addr(tag),
                    encode_ublk_user_data(USER_DATA_KIND_UBLK_IO, tag),
                );
            }

            for tag in incoming_tags.drain(..) {
                if tag >= depth || in_flight_zc[tag].is_some() {
                    continue;
                }
                // SAFETY: `tag < depth` is within mapped `desc_ptr` slice.
                let desc = unsafe { *desc_ptr.cast::<UblksrvIoDesc>().add(tag) };
                let op = desc.op();
                let byte_offset = desc.byte_offset();
                let raw_byte_len = desc.byte_len();
                let byte_len = raw_byte_len.min(max_io_bytes);
                let discard_len = u64::try_from(raw_byte_len).unwrap_or(u64::MAX);
                let is_fua = desc.is_fua();
                let auto_buf_available =
                    !auto_buf_reg || (desc.op_flags & UBLK_IO_F_NEED_REG_BUF) == 0;

                if op == UBLK_IO_OP_FLUSH {
                    let pending = dedup_tracker.take_pending();
                    if !pending.is_empty() {
                        pending_evicts.push(pending);
                    }
                }

                let is_shared_base = op == UBLK_IO_OP_READ
                    && byte_len > 0
                    && device.is_shared_base_read(byte_offset, byte_len);

                let direct_target: Option<(u8, bool, DirectBackingFile)> = if auto_buf_available {
                    match op {
                        UBLK_IO_OP_READ if byte_len > 0 => device
                            .direct_zero_copy_read_target(byte_offset, byte_len)
                            .map(|t| (IORING_OP_READ_FIXED, false, t)),
                        UBLK_IO_OP_WRITE if !is_fua && byte_len > 0 => device
                            .prepare_direct_zero_copy_write_target(byte_offset, byte_len)
                            .map(|t| (IORING_OP_WRITE_FIXED, true, t)),
                        _ => None,
                    }
                } else {
                    None
                };

                if let Some((uring_op, is_write, target)) = direct_target {
                    let tag_u16 = u16::try_from(tag).unwrap_or(0);
                    if auto_buf_reg {
                        // Linux 6.15+ `UBLK_F_AUTO_BUF_REG`: kernel already bound
                        // bio pages to sparse slot `tag_u16` — 1 single SQE!
                        ring.push_rw_fixed(
                            uring_op,
                            target.file.as_raw_fd(),
                            target.file_offset,
                            u32::try_from(byte_len).unwrap_or(u32::MAX),
                            tag_u16,
                            0,
                            encode_ublk_user_data(USER_DATA_KIND_ZC_AUTO_RW, tag),
                        );
                    } else {
                        let buf_idx = u64::from(tag_u16);
                        let reg_cmd = UblksrvIoCmd {
                            q_id: 0,
                            tag: tag_u16,
                            result: 0,
                            addr: buf_idx,
                        };
                        // Linux 6.14 3-SQE linked zero-copy pipeline:
                        // 1. REGISTER_IO_BUF (IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS)
                        // 2. READ_FIXED / WRITE_FIXED directly on backing fd (IOSQE_IO_HARDLINK)
                        // 3. UNREGISTER_IO_BUF (always executes after successful register)
                        ring.push_io_cmd_with_flags(
                            char_fd,
                            UBLK_IO_REGISTER_IO_BUF,
                            &reg_cmd,
                            encode_ublk_user_data(USER_DATA_KIND_ZC_REG, tag),
                            IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS,
                        );
                        ring.push_rw_fixed(
                            uring_op,
                            target.file.as_raw_fd(),
                            target.file_offset,
                            u32::try_from(byte_len).unwrap_or(u32::MAX),
                            tag_u16,
                            IOSQE_IO_HARDLINK,
                            encode_ublk_user_data(USER_DATA_KIND_ZC_RW, tag),
                        );
                        ring.push_io_cmd_with_flags(
                            char_fd,
                            UBLK_IO_UNREGISTER_IO_BUF,
                            &reg_cmd,
                            encode_ublk_user_data(USER_DATA_KIND_ZC_UNREG, tag),
                            0,
                        );
                    }
                    in_flight_zc[tag] = Some(InFlightZeroCopy {
                        _backing: target,
                        is_write,
                        is_shared_base,
                        byte_offset,
                        byte_len,
                        rw_res: None,
                    });
                } else {
                    let buf = fallback_bufs[tag]
                        .take()
                        .unwrap_or_else(|| vec![0_u8; max_io_bytes]);
                    pool.submit(CowWorkerJob::Io(CowIoJob {
                        tag,
                        op,
                        byte_offset,
                        byte_len,
                        discard_len,
                        is_fua,
                        is_shared_base,
                        buf,
                    }));
                }
            }

            if !poll_armed && !stop_flag.load(Ordering::Acquire) {
                ring.push_poll_add(wakeup.as_raw_fd(), poll_mask, WAKEUP_USER_DATA);
                poll_armed = true;
            }

            // Flush all `UBLK_IO_COMMIT_AND_FETCH_REQ` SQEs into the kernel BEFORE
            // dispatching `posix_fadvise(POSIX_FADV_DONTNEED)` so every bio in the
            // evicted span completes and unlocks its page-cache folios first.
            if !pending_evicts.is_empty() {
                let to_flush = ring.unsubmitted_sqes();
                if to_flush > 0 {
                    let _ = ring.enter(to_flush, 0);
                }
                for ranges in pending_evicts.drain(..) {
                    pool.submit(CowWorkerJob::EvictBdev(ranges));
                }
            }
        }

        // Release any in-flight write guards cleanly before shutdown.
        for slot in &mut in_flight_zc {
            if let Some(state) = slot.take()
                && state.is_write
            {
                device.complete_direct_zero_copy_write(state.byte_offset, state.byte_len, false);
            }
        }

        // Join all worker threads BEFORE unmapping `desc_ptr` or closing `char_fd`.
        pool.shutdown_and_join();

        // SAFETY: unmapping `desc_ptr` cleanly on exit before `char_file` drops.
        unsafe {
            libc::munmap(desc_ptr, cmd_buf_len);
        }
    }

    // Kernel `io_uring` + `/dev/ublkc<id>` copy-mode queue worker requiring live `/dev/ublk-control`.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        clippy::needless_pass_by_value
    )]
    fn run_ublk_cow_queue_worker(
        dev_id: i32,
        char_path: &Path,
        queue_depth: u16,
        max_io_bytes: usize,
        device: Arc<dyn crate::rootfs::CowBlockDevice>,
        bdev_evict: Arc<BdevEvictHandle>,
        stop_flag: &AtomicBool,
        wakeup: Arc<EventWakeup>,
        counters: Arc<TransferCounters>,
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

        let pool_device = Arc::clone(&device);
        let pool_counters = Arc::clone(&counters);
        let pool_evict = Arc::clone(&bdev_evict);
        let pool = match UblkIoWorkerPool::spawn(
            DEFAULT_UBLK_IO_WORKERS,
            &format!("ublk-cow-{dev_id}"),
            Arc::clone(&wakeup),
            move |worker_job: CowWorkerJob| match worker_job {
                CowWorkerJob::EvictBdev(ranges) => {
                    pool_evict.evict_ranges(&ranges);
                    None
                }
                CowWorkerJob::Io(mut job) => {
                    let result = execute_cow_op(
                        pool_device.as_ref(),
                        job.op,
                        job.byte_offset,
                        job.byte_len,
                        job.discard_len,
                        job.is_fua,
                        &mut job.buf,
                    );
                    pool_counters.copy_ops.fetch_add(1, Ordering::Relaxed);
                    let evict_span =
                        (job.op == UBLK_IO_OP_READ && result > 0 && job.is_shared_base)
                            .then_some((job.byte_offset, job.byte_len as u64));
                    Some(CompletedIo {
                        tag: job.tag,
                        buf: job.buf,
                        result,
                        evict_span,
                    })
                }
            },
        ) {
            Ok(pool) => pool,
            Err(e) => {
                // SAFETY: unmapping `desc_ptr` on failure.
                unsafe {
                    libc::munmap(desc_ptr, cmd_buf_len);
                }
                let _ = ready_tx.send(Err(format!("spawn ublk cow I/O worker pool: {e}")));
                return;
            }
        };

        let mut io_bufs: Vec<Option<Vec<u8>>> =
            (0..depth).map(|_| Some(vec![0_u8; max_io_bytes])).collect();
        for (tag, slot) in io_bufs.iter_mut().enumerate() {
            if let Some(buf) = slot.as_mut() {
                let io_cmd = UblksrvIoCmd {
                    q_id: 0,
                    tag: u16::try_from(tag).unwrap_or(0),
                    result: 0,
                    addr: buf.as_mut_ptr() as u64,
                };
                ring.push_io_cmd(char_fd, UBLK_IO_FETCH_REQ, &io_cmd, tag as u64);
            }
        }
        let poll_mask = u32::try_from(libc::POLLIN).unwrap_or(1);
        ring.push_poll_add(wakeup.as_raw_fd(), poll_mask, WAKEUP_USER_DATA);
        let mut poll_armed = true;

        if let Err(e) = ring.enter_submit_all(u32::from(queue_depth) + 1) {
            pool.shutdown_and_join();
            // SAFETY: unmapping `desc_ptr`.
            unsafe {
                libc::munmap(desc_ptr, cmd_buf_len);
            }
            let _ = ready_tx.send(Err(format!("submit initial UBLK_IO_FETCH_REQ: {e}")));
            return;
        }
        let _ = ready_tx.send(Ok(()));

        let mut cqe_batch: Vec<(u64, i32)> = Vec::with_capacity(depth + 1);
        let mut completed_batch: Vec<CompletedIo> = Vec::with_capacity(depth);
        let mut in_flight_offloaded: usize = 0;
        let mut dedup_tracker = BdevCacheDedupTracker::default();
        let mut pending_evicts: Vec<Vec<(u64, u64)>> = Vec::new();

        while !stop_flag.load(Ordering::Acquire) {
            let to_submit = ring.unsubmitted_sqes();
            match ring.enter(to_submit, 1) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }

            let mut wakeup_fired = false;
            cqe_batch.clear();
            while let Ok((user_data, cqe_res)) = ring.pop_cqe() {
                if user_data == WAKEUP_USER_DATA {
                    poll_armed = false;
                    if cqe_res < 0 {
                        stop_flag.store(true, Ordering::Release);
                        break;
                    }
                    wakeup_fired = true;
                    continue;
                }
                // `UBLK_IO_RES_ABORT = -ENODEV` signals device stop.
                if cqe_res < 0 {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
                cqe_batch.push((user_data, cqe_res));
            }
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            if wakeup_fired {
                pool.acknowledge_wakeup();
            }
            completed_batch.clear();
            pool.drain_completed(&mut completed_batch);
            for done in completed_batch.drain(..) {
                in_flight_offloaded = in_flight_offloaded.saturating_sub(1);
                let tag = done.tag;
                if tag >= depth {
                    continue;
                }
                io_bufs[tag] = Some(done.buf);
                if let Some((evict_off, evict_len)) = done.evict_span
                    && let Some(ranges) =
                        dedup_tracker.record_committed_shared_read(evict_off, evict_len)
                {
                    pending_evicts.push(ranges);
                }
                if let Some(buf) = io_bufs[tag].as_mut() {
                    let commit_cmd = UblksrvIoCmd {
                        q_id: 0,
                        tag: u16::try_from(tag).unwrap_or(0),
                        result: done.result,
                        addr: buf.as_mut_ptr() as u64,
                    };
                    ring.push_io_cmd(
                        char_fd,
                        UBLK_IO_COMMIT_AND_FETCH_REQ,
                        &commit_cmd,
                        tag as u64,
                    );
                }
            }

            // Hybrid Pareto fast path: serve a solo QD=1 local read/non-FUA
            // write inline (zero thread hop); offload all cold remote I/O,
            // FLUSH, DISCARD, FUA writes, and concurrent bursts (QD > 1) to the
            // bounded worker pool.
            let allow_inline_fast_path = cqe_batch.len() == 1 && in_flight_offloaded == 0;

            for (user_data, _) in cqe_batch.drain(..) {
                let tag = usize::try_from(user_data).unwrap_or(usize::MAX);
                if tag >= depth || io_bufs[tag].is_none() {
                    continue;
                }
                // SAFETY: `tag < depth` is within mapped `desc_ptr` slice.
                let desc = unsafe { *desc_ptr.cast::<UblksrvIoDesc>().add(tag) };
                let op = desc.op();
                let byte_offset = desc.byte_offset();
                let raw_byte_len = desc.byte_len();
                let byte_len = raw_byte_len.min(max_io_bytes);
                let discard_len = u64::try_from(raw_byte_len).unwrap_or(u64::MAX);
                let is_fua = desc.is_fua();

                if op == UBLK_IO_OP_FLUSH {
                    let pending = dedup_tracker.take_pending();
                    if !pending.is_empty() {
                        pending_evicts.push(pending);
                    }
                }
                let is_shared_base = op == UBLK_IO_OP_READ
                    && byte_len > 0
                    && device.is_shared_base_read(byte_offset, byte_len);

                let inline_fast = match op {
                    super::UBLK_IO_OP_READ => {
                        allow_inline_fast_path && device.is_local_fast_read(byte_offset, byte_len)
                    }
                    super::UBLK_IO_OP_WRITE => {
                        allow_inline_fast_path
                            && !is_fua
                            && device.is_local_fast_write(byte_offset, byte_len)
                    }
                    super::UBLK_IO_OP_FLUSH
                    | super::UBLK_IO_OP_DISCARD
                    | super::UBLK_IO_OP_WRITE_ZEROES => false,
                    _ => true,
                };

                if inline_fast {
                    if let Some(buf) = io_bufs[tag].as_mut() {
                        let io_res = execute_cow_op(
                            device.as_ref(),
                            op,
                            byte_offset,
                            byte_len,
                            discard_len,
                            is_fua,
                            buf,
                        );
                        counters.copy_ops.fetch_add(1, Ordering::Relaxed);
                        if op == UBLK_IO_OP_READ
                            && io_res > 0
                            && is_shared_base
                            && let Some(ranges) = dedup_tracker
                                .record_committed_shared_read(byte_offset, byte_len as u64)
                        {
                            pending_evicts.push(ranges);
                        }
                        let commit_cmd = UblksrvIoCmd {
                            q_id: 0,
                            tag: u16::try_from(tag).unwrap_or(0),
                            result: io_res,
                            addr: buf.as_mut_ptr() as u64,
                        };
                        ring.push_io_cmd(
                            char_fd,
                            UBLK_IO_COMMIT_AND_FETCH_REQ,
                            &commit_cmd,
                            tag as u64,
                        );
                    }
                } else if let Some(buf) = io_bufs[tag].take() {
                    pool.submit(CowWorkerJob::Io(CowIoJob {
                        tag,
                        op,
                        byte_offset,
                        byte_len,
                        discard_len,
                        is_fua,
                        is_shared_base,
                        buf,
                    }));
                    in_flight_offloaded = in_flight_offloaded.saturating_add(1);
                }
            }

            if !poll_armed && !stop_flag.load(Ordering::Acquire) {
                ring.push_poll_add(wakeup.as_raw_fd(), poll_mask, WAKEUP_USER_DATA);
                poll_armed = true;
            }

            if !pending_evicts.is_empty() {
                let to_flush = ring.unsubmitted_sqes();
                if to_flush > 0 {
                    let _ = ring.enter(to_flush, 0);
                }
                for ranges in pending_evicts.drain(..) {
                    pool.submit(CowWorkerJob::EvictBdev(ranges));
                }
            }
        }

        // Join all worker threads BEFORE unmapping `desc_ptr` or closing `char_fd`.
        pool.shutdown_and_join();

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

    #[cfg_attr(mutants, mutants::skip)]
    #[must_use]
    pub const fn transfer_mode(&self) -> UblkDataTransferMode {
        UblkDataTransferMode::Copy
    }

    #[cfg_attr(mutants, mutants::skip)]
    #[must_use]
    pub const fn transfer_stats(&self) -> UblkTransferStats {
        UblkTransferStats {
            transfer_mode: UblkDataTransferMode::Copy,
            zero_copy_ops: 0,
            user_copy_ops: 0,
            copy_ops: 0,
        }
    }

    #[cfg_attr(mutants, mutants::skip)]
    #[must_use]
    pub const fn recovery_enabled(&self) -> bool {
        false
    }

    /// Always returns [`crate::UblkError::Unsupported`] on non-Linux hosts.
    ///
    /// # Errors
    ///
    /// Always returns [`crate::UblkError::Unsupported`].
    #[cfg_attr(mutants, mutants::skip)]
    pub fn detach_for_recovery(&mut self) -> Result<UblkRecoveryHandle, crate::UblkError> {
        Err(crate::UblkError::Unsupported(
            "Linux ublk recovery requires a Linux 6.5+ host with /dev/ublk-control".to_owned(),
        ))
    }

    /// Always returns [`crate::UblkError::Unsupported`] on non-Linux hosts.
    ///
    /// # Errors
    ///
    /// Always returns [`crate::UblkError::Unsupported`].
    #[cfg_attr(mutants, mutants::skip)]
    pub fn recover(
        _handle: UblkRecoveryHandle,
        _device: std::sync::Arc<dyn crate::rootfs::CowBlockDevice>,
    ) -> Result<Self, crate::UblkError> {
        Err(crate::UblkError::Unsupported(
            "Linux ublk recovery requires a Linux 6.5+ host with /dev/ublk-control".to_owned(),
        ))
    }

    pub fn shutdown(&mut self) {}
}

/// Always returns [`crate::UblkError::Unsupported`] on non-Linux hosts.
///
/// # Errors
///
/// Always returns [`crate::UblkError::Unsupported`].
#[cfg(not(target_os = "linux"))]
#[cfg_attr(mutants, mutants::skip)]
pub fn force_delete_recovery_handle(_handle: &UblkRecoveryHandle) -> Result<(), crate::UblkError> {
    Err(crate::UblkError::Unsupported(
        "Linux ublk recovery requires a Linux 6.5+ host with /dev/ublk-control".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
pub use linux_impl::{LinuxUblkCowBackend, force_delete_recovery_handle};

#[cfg(target_os = "linux")]
pub(crate) use linux_impl::punch_hole;

#[cfg(test)]
mod tests {
    use super::{
        BDEV_DEDUP_MERGE_GAP_BYTES, BdevCacheDedupTracker, DEFAULT_BDEV_DEDUP_THRESHOLD_BYTES,
        MAX_TRACKED_DEDUP_RANGES, UBLK_ATTR_FUA, UBLK_ATTR_READ_ONLY, UBLK_ATTR_VOLATILE_CACHE,
        UBLK_AUTO_BUF_REG_FALLBACK, UBLK_CMD_ADD_DEV, UBLK_CMD_END_USER_RECOVERY,
        UBLK_CMD_GET_FEATURES, UBLK_CMD_QUIESCE_DEV, UBLK_CMD_START_USER_RECOVERY,
        UBLK_F_AUTO_BUF_REG, UBLK_F_CMD_IOCTL_ENCODE, UBLK_F_QUIESCE, UBLK_F_SUPPORT_ZERO_COPY,
        UBLK_F_USER_COPY, UBLK_F_USER_RECOVERY, UBLK_F_USER_RECOVERY_REISSUE, UBLK_IO_F_FUA,
        UBLK_IO_F_NEED_REG_BUF, UBLK_IO_OP_READ, UBLK_IO_OP_WRITE, UBLK_IO_REGISTER_IO_BUF,
        UBLK_IO_UNREGISTER_IO_BUF, UBLK_PARAM_TYPE_BASIC, UBLK_PARAM_TYPE_DISCARD,
        UBLK_USER_RECOVERY_FLAGS, UBLKSRV_IO_BUF_OFFSET, UblkAutoBufReg, UblkDataTransferMode,
        UblksrvIoDesc, build_readonly_ublk_params, build_rw_ublk_params, build_ublk_recovery_flags,
        decode_ublk_user_data, encode_ublk_user_data, finalize_zero_copy_rw_result,
        parse_ublk_zero_copy_disable_env, select_ublk_transfer_mode, ublk_ctrl_cmd_ioctl,
        ublk_ctrl_cmd_ioctl_read, ublk_io_cmd_ioctl, ublk_user_copy_offset,
    };

    #[test]
    #[allow(clippy::too_many_lines)]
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
        assert_eq!(
            rw_params.types,
            UBLK_PARAM_TYPE_BASIC | UBLK_PARAM_TYPE_DISCARD
        );
        assert_eq!(
            rw_params.basic.attrs,
            UBLK_ATTR_VOLATILE_CACHE | UBLK_ATTR_FUA
        );
        assert_eq!(rw_params.basic.logical_bs_shift, 9);
        assert_eq!(rw_params.basic.physical_bs_shift, 12);
        assert_eq!(rw_params.basic.io_opt_shift, 18);
        assert_eq!(rw_params.basic.dev_sectors, (2 * 1024 * 1024 * 1024) / 512);
        assert_eq!(rw_params.discard.discard_granularity, 4096);
        assert_eq!(rw_params.discard.max_discard_sectors, 65_536);
        assert_eq!(rw_params.discard.max_write_zeroes_sectors, 65_536);
        assert_eq!(rw_params.discard.max_discard_segments, 1);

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
        // `_IOR('u', 0x13, struct ublksrv_ctrl_cmd [32])` == 0x8020_7513.
        assert_eq!(ublk_ctrl_cmd_ioctl_read(UBLK_CMD_GET_FEATURES), 0x8020_7513);
        // `_IOWR('u', 0x23/0x24, struct ublksrv_io_cmd [16])` == 0xc010_7523 / 0xc010_7524.
        assert_eq!(ublk_io_cmd_ioctl(UBLK_IO_REGISTER_IO_BUF), 0xc010_7523);
        assert_eq!(ublk_io_cmd_ioctl(UBLK_IO_UNREGISTER_IO_BUF), 0xc010_7524);
        assert_ne!(ublk_io_cmd_ioctl(super::UBLK_IO_FETCH_REQ), 0);

        // Verify exact UAPI feature bit positions (`include/uapi/linux/ublk_cmd.h`).
        assert_eq!(UBLK_IO_F_FUA, 1 << 13);
        assert_eq!(UBLK_IO_F_NEED_REG_BUF, 1 << 16);
        assert_eq!(UBLK_F_SUPPORT_ZERO_COPY, 1);
        assert_eq!(UBLK_F_USER_RECOVERY, 8);
        assert_eq!(UBLK_F_USER_RECOVERY_REISSUE, 16);
        assert_eq!(UBLK_USER_RECOVERY_FLAGS, 24);
        assert_eq!(UBLK_F_CMD_IOCTL_ENCODE, 64);
        assert_eq!(UBLK_F_USER_COPY, 128);
        assert_eq!(UBLK_F_AUTO_BUF_REG, 2048);
        assert_eq!(UBLK_F_QUIESCE, 4096);
        assert_eq!(UBLK_CMD_START_USER_RECOVERY, 0x10);
        assert_eq!(UBLK_CMD_END_USER_RECOVERY, 0x11);
        assert_eq!(UBLK_CMD_QUIESCE_DEV, 0x16);

        // Verify `UblkAutoBufReg` 64-bit `sqe->addr` wire encoding roundtrip.
        let reg = UblkAutoBufReg::new(0x002a, UBLK_AUTO_BUF_REG_FALLBACK);
        assert_eq!(reg.to_sqe_addr(), 0x0001_002a);
        assert_eq!(UblkAutoBufReg::from_sqe_addr(reg.to_sqe_addr()), reg);
        let full_reg = UblkAutoBufReg {
            index: 0x1234,
            flags: 0x56,
            reserved0: 0x78,
            reserved1: 0x9abc_def0,
        };
        assert_eq!(
            UblkAutoBufReg::from_sqe_addr(full_reg.to_sqe_addr()),
            full_reg
        );

        // Verify Linux 6.15+ `AUTO_BUF_REG`, Linux 6.14 `ZERO_COPY`, and `Copy` negotiation.
        assert_eq!(
            select_ublk_transfer_mode(
                UBLK_F_CMD_IOCTL_ENCODE
                    | UBLK_F_SUPPORT_ZERO_COPY
                    | UBLK_F_AUTO_BUF_REG
                    | UBLK_F_USER_COPY,
                false
            ),
            UblkDataTransferMode::AutoBufRegZeroCopy
        );
        assert_eq!(
            select_ublk_transfer_mode(
                UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_AUTO_BUF_REG | UBLK_F_USER_COPY,
                true
            ),
            UblkDataTransferMode::Copy
        );
        assert_eq!(
            select_ublk_transfer_mode(UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_AUTO_BUF_REG, false),
            UblkDataTransferMode::Copy
        );
        assert!(UblkDataTransferMode::AutoBufRegZeroCopy.is_zero_copy());
        assert!(UblkDataTransferMode::ZeroCopy.is_zero_copy());
        assert!(!UblkDataTransferMode::Copy.is_zero_copy());

        // Verify `build_ublk_recovery_flags` truth table.
        assert_eq!(build_ublk_recovery_flags(0), 0);
        assert_eq!(build_ublk_recovery_flags(UBLK_F_USER_RECOVERY), 0);
        assert_eq!(build_ublk_recovery_flags(UBLK_F_USER_RECOVERY_REISSUE), 0);
        assert_eq!(
            build_ublk_recovery_flags(UBLK_USER_RECOVERY_FLAGS),
            UBLK_USER_RECOVERY_FLAGS
        );
        assert_eq!(
            build_ublk_recovery_flags(UBLK_USER_RECOVERY_FLAGS | UBLK_F_QUIESCE),
            UBLK_USER_RECOVERY_FLAGS | UBLK_F_QUIESCE
        );

        // Verify `BdevCacheDedupTracker` coalescing, threshold, range-cap, and drain behavior.
        assert_eq!(DEFAULT_BDEV_DEDUP_THRESHOLD_BYTES, 4 * 1024 * 1024);
        assert_eq!(BDEV_DEDUP_MERGE_GAP_BYTES, 262_144);
        let mut tracker = BdevCacheDedupTracker::new(64 * 1024);
        assert!(tracker.record_committed_shared_read(0, 0).is_none());
        assert_eq!(tracker.pending_range_count(), 0);
        // Unaligned read rounds to [0..8192); second read within 256 KiB gap merges into one span.
        assert!(tracker.record_committed_shared_read(512, 4096).is_none());
        assert_eq!(tracker.pending_range_count(), 1);
        assert!(
            tracker
                .record_committed_shared_read(8192 + BDEV_DEDUP_MERGE_GAP_BYTES, 4096)
                .is_none()
        );
        assert_eq!(tracker.pending_range_count(), 1);
        // Disjoint read beyond gap stays separate until threshold trips.
        let far_off = 2 * 1024 * 1024;
        let flushed = tracker
            .record_committed_shared_read(far_off, 64 * 1024)
            .expect("threshold flush");
        assert_eq!(tracker.pending_range_count(), 0);
        assert_eq!(
            flushed,
            vec![
                (0, 8192 + BDEV_DEDUP_MERGE_GAP_BYTES + 4096),
                (far_off, 64 * 1024)
            ]
        );
        // Inserting an earlier range before an existing far range preserves sorted order,
        // and an earlier range separated by exactly `BDEV_DEDUP_MERGE_GAP_BYTES` merges (`<` vs `<=`).
        let mut sorted = BdevCacheDedupTracker::new(1024 * 1024);
        let second_start = 4 * 1024 * 1024;
        assert!(
            sorted
                .record_committed_shared_read(second_start, 4096)
                .is_none()
        );
        assert!(
            sorted
                .record_committed_shared_read(
                    second_start - BDEV_DEDUP_MERGE_GAP_BYTES - 4096,
                    4096
                )
                .is_none()
        );
        assert_eq!(sorted.pending_range_count(), 1);
        assert!(sorted.record_committed_shared_read(0, 4096).is_none());
        assert_eq!(
            sorted.take_pending(),
            vec![
                (0, 4096),
                (
                    second_start - BDEV_DEDUP_MERGE_GAP_BYTES - 4096,
                    BDEV_DEDUP_MERGE_GAP_BYTES + 8192
                )
            ]
        );
        // Range-cap flush at `MAX_TRACKED_DEDUP_RANGES` disjoint spans.
        let mut capped = BdevCacheDedupTracker::new(100 * 1024 * 1024);
        let mut cap_flushed = None;
        for idx in 0..MAX_TRACKED_DEDUP_RANGES {
            let off = (idx as u64) * (1024 * 1024);
            cap_flushed = capped.record_committed_shared_read(off, 4096);
        }
        assert_eq!(
            cap_flushed.as_ref().map(Vec::len),
            Some(MAX_TRACKED_DEDUP_RANGES)
        );
        assert_eq!(capped.pending_range_count(), 0);

        // Verify Linux 6.14+ `UBLK_F_USER_COPY` offset encoding (`UBLKSRV_IO_BUF_OFFSET + q<<41 + tag<<25 + off`).
        assert_eq!(ublk_user_copy_offset(0, 0, 0), UBLKSRV_IO_BUF_OFFSET);
        assert_eq!(
            ublk_user_copy_offset(1, 3, 4096),
            UBLKSRV_IO_BUF_OFFSET + (1_u64 << 41) + (3_u64 << 25) + 4096
        );
        // `tag = 64` overlaps bit 31 (`UBLKSRV_IO_BUF_OFFSET`), proving addition is required.
        assert_eq!(
            ublk_user_copy_offset(0, 64, 0),
            UBLKSRV_IO_BUF_OFFSET + (64_u64 << 25)
        );
        // Oversized `buf_off` MUST be masked to the lower 25 bits without corrupting `tag` or `q_id`.
        assert_eq!(
            ublk_user_copy_offset(0, 0, u32::MAX),
            UBLKSRV_IO_BUF_OFFSET + ((1_u64 << 25) - 1)
        );
        assert_eq!(
            ublk_user_copy_offset(2, 5, (1_u32 << 25) + 0x7b),
            UBLKSRV_IO_BUF_OFFSET + (2_u64 << 41) + (5_u64 << 25) + 0x7b
        );

        // Verify zero-copy transfer mode negotiation matrix.
        assert_eq!(
            select_ublk_transfer_mode(
                UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY,
                false
            ),
            UblkDataTransferMode::ZeroCopy
        );
        assert_eq!(
            select_ublk_transfer_mode(
                UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY,
                true
            ),
            UblkDataTransferMode::Copy
        );
        assert_eq!(
            select_ublk_transfer_mode(UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_SUPPORT_ZERO_COPY, false),
            UblkDataTransferMode::Copy
        );
        assert_eq!(
            select_ublk_transfer_mode(UBLK_F_CMD_IOCTL_ENCODE | UBLK_F_USER_COPY, false),
            UblkDataTransferMode::Copy
        );
        assert_eq!(
            select_ublk_transfer_mode(UBLK_F_CMD_IOCTL_ENCODE, false),
            UblkDataTransferMode::Copy
        );
        assert_eq!(
            select_ublk_transfer_mode(0, false),
            UblkDataTransferMode::Copy
        );

        // Verify `MABOX_UBLK_ZERO_COPY_DISABLE` parser truth table.
        assert!(!parse_ublk_zero_copy_disable_env(None));
        assert!(!parse_ublk_zero_copy_disable_env(Some("")));
        assert!(!parse_ublk_zero_copy_disable_env(Some("0")));
        assert!(!parse_ublk_zero_copy_disable_env(Some("false")));
        assert!(parse_ublk_zero_copy_disable_env(Some("1")));
        assert!(parse_ublk_zero_copy_disable_env(Some(" true ")));
        assert!(parse_ublk_zero_copy_disable_env(Some("YES")));

        // Verify `io_uring` `user_data` `(kind, tag)` packing and unpacking.
        let cookie = encode_ublk_user_data(3, 0x2a);
        assert_eq!(cookie, (3_u64 << 56) | 0x2a);
        assert_eq!(decode_ublk_user_data(cookie), (3, 0x2a));
        assert_eq!(decode_ublk_user_data(encode_ublk_user_data(0, 0)), (0, 0));
        assert_eq!(decode_ublk_user_data(encode_ublk_user_data(2, 63)), (2, 63));
        // Upper bits of `tag` beyond 56 bits must never clobber `kind`.
        assert_eq!(
            decode_ublk_user_data(encode_ublk_user_data(1, usize::MAX)).0,
            1
        );

        // Verify zero-copy completion classification across success, short I/O, errno, and missing CQE.
        assert_eq!(
            finalize_zero_copy_rw_result(Some(4096), 4096, 5),
            (true, 4096)
        );
        assert_eq!(
            finalize_zero_copy_rw_result(Some(2048), 4096, 5),
            (false, -5)
        );
        assert_eq!(finalize_zero_copy_rw_result(Some(0), 4096, 5), (false, -5));
        assert_eq!(
            finalize_zero_copy_rw_result(Some(-12), 4096, 5),
            (false, -12)
        );
        assert_eq!(finalize_zero_copy_rw_result(None, 4096, 5), (false, -5));
        assert_eq!(finalize_zero_copy_rw_result(None, 5, 5), (false, -5));
        assert_eq!(
            finalize_zero_copy_rw_result(Some(5), usize::MAX, 5),
            (false, -5)
        );
        assert_eq!(super::IO_URING_RSRC_REGISTER_BYTES, 32);
        assert_eq!(super::zero_copy_io_uring_sq_entries(64), 512);
        assert_eq!(super::zero_copy_io_uring_sq_entries(16), 128);

        #[cfg(target_os = "linux")]
        {
            use std::sync::atomic::Ordering;

            assert_eq!(super::linux_impl::IOSQE_IO_LINK, 0x04);
            assert_eq!(super::linux_impl::IOSQE_IO_HARDLINK, 0x08);
            assert_eq!(super::linux_impl::IOSQE_CQE_SKIP_SUCCESS, 0x40);
            assert_eq!(super::linux_impl::IORING_RSRC_REGISTER_SPARSE, 0x01);

            let counters = super::linux_impl::TransferCounters::new();
            counters.zero_copy_ops.store(11, Ordering::Relaxed);
            counters.user_copy_ops.store(3, Ordering::Relaxed);
            counters.copy_ops.store(7, Ordering::Relaxed);
            let snap = counters.snapshot(UblkDataTransferMode::ZeroCopy);
            assert_eq!(snap.transfer_mode, UblkDataTransferMode::ZeroCopy);
            assert_eq!(snap.zero_copy_ops, 11);
            assert_eq!(snap.user_copy_ops, 3);
            assert_eq!(snap.copy_ops, 7);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux 6.14+ kernel with /dev/ublk-control and CAP_SYS_ADMIN"]
    #[allow(clippy::too_many_lines)]
    fn linux_ublk_zero_copy_off_vs_on_4k_random_iops() {
        use std::fs::{self, OpenOptions};
        use std::os::unix::fs::{FileExt, OpenOptionsExt};
        use std::sync::Arc;
        use std::time::Instant;

        use super::{LinuxUblkCowBackend, is_ublk_zero_copy_supported};
        use crate::rootfs::{COW_BLOCK_BYTES, LazyCowRootfsDevice};

        // Page-aligned 4 KiB buffer for O_DIRECT.
        #[repr(C, align(4096))]
        struct Aligned4K([u8; COW_BLOCK_BYTES]);

        fn aligned_slice_mut(backing: &mut [u8], len: usize) -> &mut [u8] {
            let addr = backing.as_ptr() as usize;
            let align_off = (COW_BLOCK_BYTES - (addr % COW_BLOCK_BYTES)) % COW_BLOCK_BYTES;
            &mut backing[align_off..align_off + len]
        }

        assert!(
            is_ublk_zero_copy_supported(),
            "host kernel must advertise UBLK_F_SUPPORT_ZERO_COPY | UBLK_F_USER_COPY"
        );

        let root = std::env::temp_dir().join(format!("mabox-ublk-zc-live-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let base_path = root.join("base.ext4");
        let logical_bytes: u64 = 32 * 1024 * 1024;
        let base_data = vec![0x5A_u8; usize::try_from(logical_bytes).unwrap()];
        fs::write(&base_path, &base_data).unwrap();

        let run_bench = |label: &str, mode: UblkDataTransferMode, overlay_name: &str| {
            let dev = Arc::new(
                LazyCowRootfsDevice::from_local_file(&base_path, root.join(overlay_name)).unwrap(),
            );
            let mut backend = LinuxUblkCowBackend::start_with_mode_override(dev, Some(mode))
                .expect("start ublk device");
            assert_eq!(backend.transfer_mode(), mode);

            let blk = Arc::new(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_DIRECT)
                    .open(backend.block_path())
                    .expect("open /dev/ublkb<id> O_DIRECT"),
            );

            // 1. 4 KiB QD=1 random R/W (2,000 write + 2,000 read = 4,000 ops)
            let mut page_w = Box::new(Aligned4K([0xC3_u8; COW_BLOCK_BYTES]));
            let mut page_r = Box::new(Aligned4K([0_u8; COW_BLOCK_BYTES]));
            let ops_4k = 2_000_usize;
            let t0 = Instant::now();
            for i in 0..ops_4k {
                let blk_idx = (i * 37) % 1024;
                let off = (blk_idx * COW_BLOCK_BYTES) as u64;
                page_w.0[0] = u8::try_from(i & 0xff).unwrap_or(0);
                blk.write_all_at(&page_w.0, off).expect("O_DIRECT 4K write");
                blk.read_exact_at(&mut page_r.0, off)
                    .expect("O_DIRECT 4K read");
                assert_eq!(page_r.0[0], page_w.0[0]);
                assert_eq!(page_r.0[4095], 0xC3);
            }
            let elapsed_4k = t0.elapsed();

            // 2. 128 KiB QD=1 R/W (1,000 write + 1,000 read = 256 MiB)
            let chunk_128k = 128 * 1024;
            let mut write_slab = vec![0x7E_u8; chunk_128k + COW_BLOCK_BYTES];
            let mut read_slab = vec![0_u8; chunk_128k + COW_BLOCK_BYTES];
            let write_buf = aligned_slice_mut(&mut write_slab, chunk_128k);
            let read_buf = aligned_slice_mut(&mut read_slab, chunk_128k);
            let ops_128k = 1_000_usize;
            let t1 = Instant::now();
            for i in 0..ops_128k {
                let slot = (i * 13) % 128;
                let off = (slot * chunk_128k) as u64;
                write_buf[0] = u8::try_from(i & 0xff).unwrap_or(0);
                blk.write_all_at(write_buf, off)
                    .expect("O_DIRECT 128K write");
                blk.read_exact_at(read_buf, off)
                    .expect("O_DIRECT 128K read");
                assert_eq!(read_buf[0], write_buf[0]);
                assert_eq!(read_buf[chunk_128k - 1], 0x7E);
            }
            let elapsed_128k = t1.elapsed();

            // 3. 8-thread concurrent 4 KiB O_DIRECT R/W (8,000 ops)
            let t2 = Instant::now();
            let mut handles = Vec::new();
            for tid in 0..8_usize {
                let b = Arc::clone(&blk);
                handles.push(std::thread::spawn(move || {
                    let mut w = Box::new(Aligned4K(
                        [u8::try_from(0xA0 + tid).unwrap_or(0); COW_BLOCK_BYTES],
                    ));
                    let mut r = Box::new(Aligned4K([0_u8; COW_BLOCK_BYTES]));
                    for j in 0..500_usize {
                        let blk_idx = 2048 + tid * 256 + (j % 256);
                        let off = (blk_idx * COW_BLOCK_BYTES) as u64;
                        w.0[0] = u8::try_from((tid * 31 + j) & 0xff).unwrap_or(0);
                        b.write_all_at(&w.0, off).expect("MT 4K write");
                        b.read_exact_at(&mut r.0, off).expect("MT 4K read");
                        assert_eq!(r.0[0], w.0[0]);
                        assert_eq!(r.0[4095], w.0[4095]);
                    }
                }));
            }
            for h in handles {
                h.join().expect("mt 4k worker join");
            }
            let elapsed_mt4k = t2.elapsed();

            // 4. 8-thread concurrent 128 KiB O_DIRECT R/W (512 MiB)
            let t3 = Instant::now();
            let mut h128 = Vec::new();
            for tid in 0..8_usize {
                let b = Arc::clone(&blk);
                h128.push(std::thread::spawn(move || {
                    let mut write_backing =
                        vec![u8::try_from(0x50 + tid).unwrap_or(0); chunk_128k + COW_BLOCK_BYTES];
                    let mut read_backing = vec![0_u8; chunk_128k + COW_BLOCK_BYTES];
                    let w = aligned_slice_mut(&mut write_backing, chunk_128k);
                    let r = aligned_slice_mut(&mut read_backing, chunk_128k);
                    for j in 0..256_usize {
                        let slot = tid * 16 + (j % 16);
                        let off = (slot * chunk_128k) as u64;
                        w[0] = u8::try_from((tid * 17 + j) & 0xff).unwrap_or(0);
                        b.write_all_at(w, off).expect("MT 128K write");
                        b.read_exact_at(r, off).expect("MT 128K read");
                        assert_eq!(r[0], w[0]);
                    }
                }));
            }
            for h in h128 {
                h.join().expect("mt 128k worker join");
            }
            let elapsed_mt128k = t3.elapsed();

            let stats = backend.transfer_stats();
            println!(
                "ABLATION_METRIC ublk_{label} qd1_4k_ms={:.2} qd1_128k_ms={:.2} qd8_4k_ms={:.2} qd8_128k_ms={:.2} zc_ops={} uc_ops={} copy_ops={}",
                elapsed_4k.as_secs_f64() * 1000.0,
                elapsed_128k.as_secs_f64() * 1000.0,
                elapsed_mt4k.as_secs_f64() * 1000.0,
                elapsed_mt128k.as_secs_f64() * 1000.0,
                stats.zero_copy_ops,
                stats.user_copy_ops,
                stats.copy_ops
            );
            drop(blk);
            backend.shutdown();
            stats
        };

        let off_stats = run_bench("off_copy", UblkDataTransferMode::Copy, "cow-off.overlay");
        assert!(
            off_stats.copy_ops >= 18_000,
            "expected >= 18000 copy ops, got {off_stats:?}"
        );
        assert_eq!(off_stats.zero_copy_ops, 0);

        let on_stats = run_bench(
            "on_zerocopy",
            UblkDataTransferMode::ZeroCopy,
            "cow-on.overlay",
        );
        assert!(
            on_stats.zero_copy_ops >= 18_000,
            "expected >= 18000 zero-copy ops, got {on_stats:?}"
        );
        assert_eq!(on_stats.copy_ops, 0);

        let _ = fs::remove_dir_all(&root);
    }
}
