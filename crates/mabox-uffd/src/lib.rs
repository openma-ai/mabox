//! Zero-lock Firecracker `userfaultfd` lazy-memory page-fault server.
//!
//! This crate provides:
//! - Parsing and validation of Firecracker's UFFD UDS guest-memory region mappings
//!   ([`GuestRegionUffdMapping`] and [`UffdRegionMap`]).
//! - A lock-free per-region page bitmap ([`RegionBitmap`]) and fault batch planner
//!   ([`plan_fault_batch`]) with `UFFD_EVENT_REMOVE` range invalidation ([`clear_range`]).
//! - Cross-platform fault resolution ([`resolve_fault_with_ops`]) abstracted over
//!   [`UffdOps`] so all batching, zero-page, `EEXIST` retry/wake, and invalidation
//!   paths can be verified without Linux kernel syscalls.
//! - A dedicated Linux `userfaultfd` background server ([`UffdMemoryServer`]) that
//!   binds its Unix socket synchronously before returning [`UffdServerHandle`],
//!   receives Firecracker's `SCM_RIGHTS` descriptor and region JSON, and resolves
//!   page faults in a non-blocking `poll(2)` loop with zero locks.

use std::collections::HashSet;
#[cfg(any(target_os = "linux", test))]
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::ublk_uffd::{PartialOpOutcome, evaluate_partial_op_pages};
#[cfg(any(target_os = "linux", test))]
use mabox_core::fsm::ublk_uffd::{
    UffdFaultEffect, UffdFaultEvent, UffdFaultFsm, UffdFaultState, UffdReplayQueueState,
    UffdReplayScheduleAction, evaluate_uffd_replay_schedule,
};
use serde::{Deserialize, Serialize};

pub mod process_reclaim;
pub use process_reclaim::{
    AnonVmaRange, MIN_RECLAIM_VMA_BYTES, ProcessMadviseReclaimOutcome, parse_reclaimable_anon_vmas,
    reclaim_process_anonymous_pages,
};

/// Default guest memory page size in bytes (4 KiB).
pub const DEFAULT_PAGE_SIZE: usize = 4096;

/// Standard 2 MiB `hugetlbfs` hugepage size in bytes.
pub const HUGEPAGE_SIZE_2M: usize = 2 * 1024 * 1024;

/// Maximum byte budget per fault batch for hugepage regions (`page_size > DEFAULT_PAGE_SIZE`).
///
/// Caps a 2 MiB `hugetlbfs` region to at most `2` pages (`4 MiB`) per demand fault or replay
/// batch instead of `16 * 2 MiB = 32 MiB` latency spikes.
pub const MAX_HUGEPAGE_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Returns the effective contiguous page batch limit for a region with `page_size` bytes.
///
/// - Standard 4 KiB regions use `max_batch_pages.clamp(1, MAX_PREFETCH_PAGES)`.
/// - Hugepage regions (`page_size > DEFAULT_PAGE_SIZE`) are capped by total byte budget
///   (`max(1, MAX_HUGEPAGE_BATCH_BYTES / page_size)`), keeping 2 MiB fault batches bounded
///   to `1..=2` pages (`2..=4 MiB`).
#[must_use]
pub fn effective_batch_pages_for_page_size(max_batch_pages: usize, page_size: usize) -> usize {
    let clamped = max_batch_pages.clamp(1, MAX_PREFETCH_PAGES);
    if page_size > DEFAULT_PAGE_SIZE {
        let budget_pages = (MAX_HUGEPAGE_BATCH_BYTES / page_size).max(1);
        clamped.min(budget_pages)
    } else {
        clamped
    }
}

/// Returns `true` when zero-page faults for `page_size` must be resolved via `UFFDIO_COPY`
/// from a reusable zero buffer instead of `UFFDIO_ZEROPAGE`.
///
/// Linux `hugetlbfs` mappings reject `UFFDIO_ZEROPAGE` with `EINVAL`; routing hugepage
/// zero faults directly through `UFFDIO_COPY` avoids wasted syscalls and guarantees
/// zero `UFFDIO_ZEROPAGE` attempts on hugepage regions.
#[must_use]
pub const fn requires_copy_for_zero_page(page_size: usize) -> bool {
    page_size > DEFAULT_PAGE_SIZE
}

fn shared_zero_slice(len: usize) -> Option<&'static [u8]> {
    static ZERO_BUF: OnceLock<Box<[u8]>> = OnceLock::new();
    if len > MAX_HUGEPAGE_BATCH_BYTES {
        return None;
    }
    let buf = ZERO_BUF.get_or_init(|| vec![0_u8; MAX_HUGEPAGE_BATCH_BYTES].into_boxed_slice());
    Some(&buf[..len])
}

fn is_zeropage_unsupported_error(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(libc::EINVAL) {
        return true;
    }
    err.kind() == io::ErrorKind::InvalidInput
}

fn copy_zero_pages<O: UffdOps>(ops: &mut O, dst: u64, len: usize) -> Result<(), UffdOpError> {
    if let Some(zeros) = shared_zero_slice(len) {
        ops.copy_pages(dst, zeros)
    } else {
        let zeros = vec![0_u8; len];
        ops.copy_pages(dst, &zeros)
    }
}

fn execute_zero_pages<O: UffdOps>(
    ops: &mut O,
    dst: u64,
    len: usize,
    page_size: usize,
) -> Result<(), UffdOpError> {
    if requires_copy_for_zero_page(page_size) {
        return copy_zero_pages(ops, dst, len);
    }
    match ops.zero_pages(dst, len) {
        Err(UffdOpError::Io(ref err)) if is_zeropage_unsupported_error(err) => {
            copy_zero_pages(ops, dst, len)
        }
        other => other,
    }
}

/// Default logical chunk granularity (256 KiB) used by [`WorkingSetRecorder`]
/// matching `mabox-storage`'s `DEFAULT_MEMORY_CHUNK_BYTES`.
pub const DEFAULT_WORKING_SET_CHUNK_BYTES: u32 = 256 * 1024;

/// Default maximum logical working-set bytes captured by [`WorkingSetRecorder`] (64 MiB).
pub const DEFAULT_WORKING_SET_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default number of contiguous pages resolved per fault batch (16 x 4 KiB = 64 KiB).
pub const DEFAULT_PREFETCH_PAGES: usize = 16;

/// Maximum number of contiguous pages resolved in a single fault batch.
pub const MAX_PREFETCH_PAGES: usize = 64;

/// Default timeout waiting for Firecracker's UFFD UDS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default `poll(2)` interval while checking for shutdown.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum consecutive `EAGAIN` (`mmap_changing > 0`) retries with no new
/// `uffd` control event readable before recording a fault error.
#[cfg(any(target_os = "linux", test))]
const MAX_EAGAIN_IDLE_RETRIES: u16 = 250;

/// Hard safety cap on total defer/retry cycles for a single page fault even
/// under continuous `UFFD_EVENT_REMOVE` bursts.
#[cfg(any(target_os = "linux", test))]
const MAX_EAGAIN_TOTAL_RETRIES: u16 = 512;

/// Maximum bounded retries for transient `PageSource` / `uffd` I/O errors
/// before failing fast and terminating the dispatcher.
#[cfg(any(target_os = "linux", test))]
const MAX_TRANSIENT_IO_RETRIES: u16 = 3;

/// Linux `UFFD_EVENT_PAGEFAULT` event tag.
#[cfg(any(target_os = "linux", test))]
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
/// Linux `UFFD_EVENT_REMOVE` event tag (`MADV_DONTNEED` / balloon discard).
#[cfg(any(target_os = "linux", test))]
const UFFD_EVENT_REMOVE: u8 = 0x15;
/// Linux `UFFD_EVENT_UNMAP` event tag.
#[cfg(any(target_os = "linux", test))]
const UFFD_EVENT_UNMAP: u8 = 0x16;

/// Raw Linux `UFFDIO_WAKE` ioctl request number (`_IOR(0xAA, 0x02, struct uffdio_range)`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const UFFDIO_WAKE_RAW: u32 = 0x8010_AA02;
/// Raw Linux `UFFDIO_COPY` ioctl request number (`_IOWR(0xAA, 0x03, struct uffdio_copy)`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const UFFDIO_COPY_RAW: u32 = 0xC028_AA03;
/// Raw Linux `UFFDIO_ZEROPAGE` ioctl request number (`_IOWR(0xAA, 0x04, struct uffdio_zeropage)`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const UFFDIO_ZEROPAGE_RAW: u32 = 0xC020_AA04;

/// Linux `struct uffd_msg` UAPI representation (32 bytes on x86\_64 and aarch64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct UffdMsg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    arg: [u64; 3],
}

/// Linux `struct uffdio_range` UAPI representation (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
struct UffdioRange {
    start: u64,
    len: u64,
}

/// Linux `struct uffdio_copy` UAPI representation (40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

/// Linux `struct uffdio_zeropage` UAPI representation (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
struct UffdioZeropage {
    range: UffdioRange,
    mode: u64,
    zeropage: i64,
}

const _: () = {
    assert!(size_of::<UffdMsg>() == 32);
    assert!(size_of::<UffdioRange>() == 16);
    assert!(size_of::<UffdioCopy>() == 40);
    assert!(size_of::<UffdioZeropage>() == 32);
};

/// Wire representation accepting Firecracker payloads that emit `page_size`,
/// legacy `page_size_kib`, or BOTH simultaneously (Firecracker v1.18+).
#[derive(Deserialize)]
struct GuestRegionUffdMappingWire {
    base_host_virt_addr: u64,
    size: usize,
    offset: u64,
    #[serde(default)]
    page_size: Option<usize>,
    #[serde(default)]
    page_size_kib: Option<usize>,
}

/// One guest memory region sent by Firecracker over the UFFD Unix domain socket.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(from = "GuestRegionUffdMappingWire")]
pub struct GuestRegionUffdMapping {
    /// Base host virtual address of this guest memory slot inside Firecracker.
    pub base_host_virt_addr: u64,
    /// Size of this guest memory region in bytes.
    pub size: usize,
    /// Logical byte offset of this region within the snapshot memory file.
    pub offset: u64,
    /// Page size reported by Firecracker (bytes in newer builds or KiB in legacy builds).
    #[serde(default)]
    pub page_size: Option<usize>,
}

impl From<GuestRegionUffdMappingWire> for GuestRegionUffdMapping {
    fn from(wire: GuestRegionUffdMappingWire) -> Self {
        let page_size = match (wire.page_size, wire.page_size_kib) {
            (Some(bytes), _) => Some(bytes),
            (None, Some(kib)) if kib > 0 && kib.is_power_of_two() => {
                if kib < DEFAULT_PAGE_SIZE {
                    Some(kib)
                } else if let Some(as_bytes) = kib.checked_mul(1024)
                    && as_bytes.is_power_of_two()
                    && let Ok(as_bytes_u64) = u64::try_from(as_bytes)
                    && wire.size > 0
                    && wire.size.is_multiple_of(as_bytes)
                    && wire.base_host_virt_addr.is_multiple_of(as_bytes_u64)
                    && wire.offset.is_multiple_of(as_bytes_u64)
                {
                    // `page_size_kib >= 4096` (e.g. 4 MiB or 1 GiB hugepages in KiB)
                    // aligned with the region geometry: convert explicitly to bytes
                    // so `effective_page_size_bytes()` never misparses it by 1024x.
                    Some(as_bytes)
                } else {
                    // Historical Firecracker quirk where `page_size_kib` carried raw
                    // bytes (e.g. `4096` for 4 KiB pages on a smaller region).
                    Some(kib)
                }
            }
            (None, other) => other,
        };
        Self {
            base_host_virt_addr: wire.base_host_virt_addr,
            size: wire.size,
            offset: wire.offset,
            page_size,
        }
    }
}

impl GuestRegionUffdMapping {
    /// Returns the effective page size in bytes for this region.
    ///
    /// Firecracker historically emitted `"page_size_kib"` containing either
    /// kibibytes (e.g. `4` or `2048`) or raw bytes (e.g. `4096` or `2_097_152`),
    /// and newer versions emit `"page_size"` in bytes. Values in `1..4096` are
    /// interpreted as KiB when multiplying by 1024 produces a power of two; values
    /// `>= 4096` that are powers of two are used directly as bytes; everything
    /// else falls back to [`DEFAULT_PAGE_SIZE`] (`4096`).
    #[must_use]
    pub fn effective_page_size_bytes(&self) -> usize {
        match self.page_size {
            Some(v) if v > 0 && v < DEFAULT_PAGE_SIZE => {
                let bytes = v.saturating_mul(1024);
                if bytes.is_power_of_two() {
                    bytes
                } else {
                    DEFAULT_PAGE_SIZE
                }
            }
            Some(v) if v >= DEFAULT_PAGE_SIZE && v.is_power_of_two() => v,
            _ => DEFAULT_PAGE_SIZE,
        }
    }
}

/// Validated guest memory region inside a [`UffdRegionMap`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestRegion {
    /// Page-aligned base host virtual address in Firecracker.
    pub base_host_virt_addr: u64,
    /// Page-aligned region size in bytes.
    pub size: usize,
    /// Page-aligned logical byte offset in the backing [`PageSource`].
    pub offset: u64,
    /// Effective page size in bytes (always a non-zero power of two).
    pub page_size: usize,
    /// Total number of pages in this region (`size / page_size`).
    pub page_count: usize,
}

impl GuestRegion {
    /// Exclusive end host virtual address of this region.
    #[must_use]
    pub fn end_host_virt_addr(&self) -> u64 {
        let size_u64 = u64::try_from(self.size).unwrap_or(u64::MAX);
        self.base_host_virt_addr.saturating_add(size_u64)
    }
}

/// Result of resolving a raw faulting host virtual address against a [`UffdRegionMap`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedFault {
    /// Index of the matched region in [`UffdRegionMap::regions`].
    pub region_index: usize,
    /// Zero-based page index within that region.
    pub page_index: usize,
    /// Effective page size in bytes for this region.
    pub page_size: usize,
    /// Page-aligned host virtual address for the faulting page.
    pub aligned_host_addr: u64,
    /// Logical byte offset in the backing [`PageSource`] for the faulting page.
    pub logical_offset: u64,
    /// Total number of pages in the matched region.
    pub region_pages: usize,
}

/// Validated, sorted, non-overlapping host-VA to logical-offset mapper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UffdRegionMap {
    regions: Vec<GuestRegion>,
}

impl UffdRegionMap {
    /// Validates and builds a sorted, non-overlapping region map.
    ///
    /// # Errors
    ///
    /// Returns [`UffdError`] if `mappings` is empty, any region has zero size,
    /// `base_host_virt_addr`/`size`/`offset` are not aligned to the region's
    /// effective page size, address/offset arithmetic overflows `u64`, or any
    /// two regions overlap in host virtual address space.
    pub fn new(mappings: Vec<GuestRegionUffdMapping>) -> Result<Self, UffdError> {
        if mappings.is_empty() {
            return Err(UffdError::EmptyMappings);
        }

        let mut regions = Vec::with_capacity(mappings.len());
        for (index, mapping) in mappings.into_iter().enumerate() {
            if mapping.size == 0 {
                return Err(UffdError::ZeroSizeRegion { index });
            }

            let page_size = mapping.effective_page_size_bytes();
            let page_size_u64 =
                u64::try_from(page_size).map_err(|_| UffdError::AddressOverflow { index })?;
            let size_u64 =
                u64::try_from(mapping.size).map_err(|_| UffdError::AddressOverflow { index })?;

            if mapping.base_host_virt_addr % page_size_u64 != 0 {
                return Err(UffdError::UnalignedAddress {
                    index,
                    field: "base_host_virt_addr",
                    value: mapping.base_host_virt_addr,
                    page_size,
                });
            }
            if mapping.size % page_size != 0 {
                return Err(UffdError::UnalignedAddress {
                    index,
                    field: "size",
                    value: size_u64,
                    page_size,
                });
            }
            if mapping.offset % page_size_u64 != 0 {
                return Err(UffdError::UnalignedAddress {
                    index,
                    field: "offset",
                    value: mapping.offset,
                    page_size,
                });
            }
            if mapping.base_host_virt_addr.checked_add(size_u64).is_none() {
                return Err(UffdError::AddressOverflow { index });
            }
            if mapping.offset.checked_add(size_u64).is_none() {
                return Err(UffdError::AddressOverflow { index });
            }

            let page_count = mapping.size / page_size;
            regions.push(GuestRegion {
                base_host_virt_addr: mapping.base_host_virt_addr,
                size: mapping.size,
                offset: mapping.offset,
                page_size,
                page_count,
            });
        }

        regions.sort_unstable_by_key(|region| region.base_host_virt_addr);

        for pair in regions.windows(2) {
            let prev_end = pair[0].end_host_virt_addr();
            let next_start = pair[1].base_host_virt_addr;
            if prev_end > next_start {
                return Err(UffdError::OverlappingRegions {
                    prev_end,
                    next_start,
                });
            }
        }

        Ok(Self { regions })
    }

    /// Parses Firecracker's JSON region mapping payload and validates it.
    ///
    /// # Errors
    ///
    /// Returns [`UffdError::InvalidMappingsJson`] on malformed JSON or any
    /// validation error produced by [`UffdRegionMap::new`].
    pub fn parse_mappings_json(payload: &[u8]) -> Result<Self, UffdError> {
        let mappings: Vec<GuestRegionUffdMapping> =
            serde_json::from_slice(payload).map_err(UffdError::InvalidMappingsJson)?;
        Self::new(mappings)
    }

    /// Resolves a faulting host virtual address into its region and page coordinates.
    #[must_use]
    pub fn resolve_fault(&self, fault_addr: u64) -> Option<ResolvedFault> {
        let idx = self
            .regions
            .partition_point(|region| region.base_host_virt_addr <= fault_addr);
        let region_index = idx.checked_sub(1)?;
        let region = self.regions[region_index];
        if fault_addr >= region.end_host_virt_addr() {
            return None;
        }

        let page_size_u64 = u64::try_from(region.page_size).ok()?;
        let relative = fault_addr - region.base_host_virt_addr;
        let aligned_relative = relative & !(page_size_u64 - 1);
        let page_index = usize::try_from(aligned_relative / page_size_u64).ok()?;

        Some(ResolvedFault {
            region_index,
            page_index,
            page_size: region.page_size,
            aligned_host_addr: region.base_host_virt_addr + aligned_relative,
            logical_offset: region.offset + aligned_relative,
            region_pages: region.page_count,
        })
    }

    /// Resolves a backing-file logical byte offset into its guest memory region
    /// and aligned host virtual address coordinates (used by directed
    /// working-set replay prefetch).
    #[must_use]
    pub fn resolve_logical_offset(&self, logical_offset: u64) -> Option<ResolvedFault> {
        for (region_index, region) in self.regions.iter().enumerate() {
            let size_u64 = u64::try_from(region.size).ok()?;
            let region_logical_end = region.offset.checked_add(size_u64)?;
            if logical_offset >= region.offset && logical_offset < region_logical_end {
                let page_size_u64 = u64::try_from(region.page_size).ok()?;
                let relative = logical_offset - region.offset;
                let aligned_relative = relative & !(page_size_u64 - 1);
                let page_index = usize::try_from(aligned_relative / page_size_u64).ok()?;
                return Some(ResolvedFault {
                    region_index,
                    page_index,
                    page_size: region.page_size,
                    aligned_host_addr: region.base_host_virt_addr + aligned_relative,
                    logical_offset: region.offset + aligned_relative,
                    region_pages: region.page_count,
                });
            }
        }
        None
    }

    /// Returns the validated regions sorted by ascending `base_host_virt_addr`.
    #[must_use]
    pub fn regions(&self) -> &[GuestRegion] {
        &self.regions
    }

    /// Returns the number of mapped guest memory regions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.regions.len()
    }

    /// Returns `true` if the region map contains no regions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    /// Returns the total number of pages across all regions.
    #[must_use]
    pub fn total_pages(&self) -> usize {
        self.regions
            .iter()
            .fold(0_usize, |acc, r| acc.saturating_add(r.page_count))
    }
}

/// Classification of a page range returned by [`PageSource::read_range`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageContent {
    /// Every byte in the requested range is zero; callers may use `UFFDIO_ZEROPAGE`.
    Zero,
    /// The buffer has been populated with guest memory bytes; callers must use `UFFDIO_COPY`.
    Data,
}

/// Backing store providing guest memory pages to the `userfaultfd` server.
pub trait PageSource: Send + Sync + 'static {
    /// Total logical size of the backing memory image in bytes.
    fn logical_bytes(&self) -> u64;

    /// Reads `[offset, offset + buf.len())` into `buf` and reports whether the
    /// range is all-zero ([`PageContent::Zero`]) or populated ([`PageContent::Data`]).
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the underlying storage read fails.
    fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent>;

    /// Non-blocking hint reporting whether `[offset, offset + len)` is already
    /// locally resident and can be read without blocking on remote I/O.
    ///
    /// Local files and in-memory sources return `true` by default; lazy remote
    /// sources override this so background working-set replay never blocks the
    /// UFFD fault dispatcher on uncached WAN ranges.
    fn is_range_cached(&self, _offset: u64, _len: usize) -> bool {
        true
    }

    /// Non-blocking read used by background working-set replay prefetch.
    ///
    /// Returns `Ok(None)` immediately when `[offset, offset + buf.len())` is
    /// not yet locally cached, or `Ok(Some(content))` when populated locally.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if reading locally cached bytes fails.
    fn try_read_cached_range(
        &self,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<Option<PageContent>> {
        if self.is_range_cached(offset, buf.len()) {
            self.read_range(offset, buf).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Returns `true` when this source accelerates multi-range reads via batched I/O
    /// (for example, Linux `io_uring` `IORING_OP_READ` over a local `NVMe` snapshot file).
    ///
    /// When `false`, background working-set replay reads one slice at a time directly into
    /// the shared scratch buffer with zero extra staging allocation.
    fn supports_batched_cached_reads(&self) -> bool {
        false
    }

    /// Batched non-blocking read used by background working-set replay prefetch.
    ///
    /// Implementations backed by local files on Linux override this to submit multiple
    /// non-contiguous ranges concurrently in a single `io_uring_enter` syscall (`QD=N`),
    /// saturating cold `NVMe` random read IOPS while foreground demand faults continue
    /// executing synchronously at lowest P50/P99 latency.
    ///
    /// Implementations must populate `out[i]` for every `ops[i]` (`out.len() == ops.len()`).
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if reading locally cached bytes fails.
    fn try_read_cached_ranges_batch(
        &self,
        ops: &mut [(u64, &mut [u8])],
        out: &mut [Option<PageContent>],
    ) -> io::Result<()> {
        for ((offset, buf), slot) in ops.iter_mut().zip(out.iter_mut()) {
            *slot = self.try_read_cached_range(*offset, buf)?;
        }
        Ok(())
    }

    /// Returns `true` while an external background storage prefetcher is
    /// actively streaming remote chunks into local cache.
    fn is_prefetch_active(&self) -> bool {
        false
    }
}

/// Snapshot of unique accessed memory pages and chunks captured by a
/// [`WorkingSetRecorder`] in exact first-access order.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkingSetTrace {
    /// Logical chunk granularity in bytes (typically 256 KiB).
    pub chunk_bytes: u32,
    /// Guest page size in bytes (typically 4 KiB).
    pub page_size: u32,
    /// Unique page-aligned logical byte offsets in exact first-access order.
    pub page_offsets: Vec<u64>,
    /// Unique logical chunk indices (`page_offset / chunk_bytes`) in exact
    /// first-access order.
    pub chunk_indices: Vec<u32>,
    /// Total demand faults observed while recording was active.
    pub total_faults_observed: u64,
    /// `true` when the recorder reached its configured page/chunk budget cap.
    pub budget_reached: bool,
}

#[derive(Default)]
struct WorkingSetRecorderInner {
    seen_pages: HashSet<u64>,
    page_offsets: Vec<u64>,
    seen_chunks: HashSet<u32>,
    chunk_indices: Vec<u32>,
    total_faults_observed: u64,
}

/// Bounded-budget, first-access-ordered working-set trace recorder attached
/// optionally during Golden Snapshot probe restores (Issue #92).
///
/// Normal runtime restores pass `None`, incurring zero allocation, zero locks,
/// and zero atomic overhead. When attached, calling [`Self::stop`] flips a
/// single atomic flag so post-window faults immediately skip recording.
pub struct WorkingSetRecorder {
    chunk_bytes: u32,
    page_size: u32,
    max_pages: usize,
    max_chunks: usize,
    stopped: AtomicBool,
    budget_reached: AtomicBool,
    inner: Mutex<WorkingSetRecorderInner>,
}

impl fmt::Debug for WorkingSetRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkingSetRecorder")
            .field("chunk_bytes", &self.chunk_bytes)
            .field("page_size", &self.page_size)
            .field("max_pages", &self.max_pages)
            .field("max_chunks", &self.max_chunks)
            .field("active", &self.is_active())
            .field("budget_reached", &self.is_budget_reached())
            .finish_non_exhaustive()
    }
}

impl WorkingSetRecorder {
    /// Creates a new working-set recorder bounded to `max_working_set_bytes`
    /// with 4 KiB page granularity and `chunk_bytes` logical chunk granularity.
    #[must_use]
    pub fn new(max_working_set_bytes: u64, chunk_bytes: u32) -> Self {
        let page_size = u32::try_from(DEFAULT_PAGE_SIZE).unwrap_or(4096);
        Self::with_page_size(max_working_set_bytes, chunk_bytes, page_size)
    }

    /// Creates a new working-set recorder with explicit `page_size` and
    /// `chunk_bytes` granularities bounded to `max_working_set_bytes`.
    #[must_use]
    pub fn with_page_size(max_working_set_bytes: u64, chunk_bytes: u32, page_size: u32) -> Self {
        let page_size = page_size.max(1);
        let chunk_bytes = chunk_bytes.max(1);
        let max_pages =
            usize::try_from(max_working_set_bytes.div_ceil(u64::from(page_size))).unwrap_or(0);
        let max_chunks =
            usize::try_from(max_working_set_bytes.div_ceil(u64::from(chunk_bytes))).unwrap_or(0);
        let initially_full = max_pages == 0 && max_chunks == 0;
        Self {
            chunk_bytes,
            page_size,
            max_pages,
            max_chunks,
            stopped: AtomicBool::new(false),
            budget_reached: AtomicBool::new(initially_full),
            inner: Mutex::new(WorkingSetRecorderInner::default()),
        }
    }

    /// Records one accessed guest logical byte offset in exact first-access order.
    #[inline]
    pub fn record_page(&self, logical_offset: u64) {
        if self.stopped.load(Ordering::Acquire) || self.budget_reached.load(Ordering::Acquire) {
            return;
        }
        let page_size_u64 = u64::from(self.page_size);
        let chunk_bytes_u64 = u64::from(self.chunk_bytes);
        let aligned_page = (logical_offset / page_size_u64) * page_size_u64;
        let first_chunk = aligned_page / chunk_bytes_u64;
        let last_chunk_excl = aligned_page
            .saturating_add(page_size_u64)
            .div_ceil(chunk_bytes_u64)
            .max(first_chunk.saturating_add(1));

        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.total_faults_observed = inner.total_faults_observed.saturating_add(1);
        if inner.page_offsets.len() < self.max_pages && inner.seen_pages.insert(aligned_page) {
            inner.page_offsets.push(aligned_page);
        }
        for raw_ci in first_chunk..last_chunk_excl {
            if inner.chunk_indices.len() >= self.max_chunks {
                break;
            }
            if let Ok(ci) = u32::try_from(raw_ci)
                && inner.seen_chunks.insert(ci)
            {
                inner.chunk_indices.push(ci);
            }
        }
        if inner.page_offsets.len() >= self.max_pages
            && inner.chunk_indices.len() >= self.max_chunks
        {
            self.budget_reached.store(true, Ordering::Release);
        }
    }

    /// Stops recording further accesses immediately.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    /// Returns `true` while the recorder has not been stopped.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
    }

    /// Returns `true` once both page and chunk budgets are exhausted.
    #[must_use]
    pub fn is_budget_reached(&self) -> bool {
        self.budget_reached.load(Ordering::Acquire)
    }

    /// Returns the logical chunk granularity in bytes.
    #[must_use]
    pub const fn chunk_bytes(&self) -> u32 {
        self.chunk_bytes
    }

    /// Captures a point-in-time [`WorkingSetTrace`] preserving exact first-access order.
    #[must_use]
    pub fn snapshot(&self) -> WorkingSetTrace {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        WorkingSetTrace {
            chunk_bytes: self.chunk_bytes,
            page_size: self.page_size,
            page_offsets: inner.page_offsets.clone(),
            chunk_indices: inner.chunk_indices.clone(),
            total_faults_observed: inner.total_faults_observed,
            budget_reached: self.budget_reached.load(Ordering::Acquire),
        }
    }
}

/// One contiguous logical byte range scheduled for proactive `UFFDIO_COPY` /
/// `UFFDIO_ZEROPAGE` replay in recorded first-access order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkingSetReplayRange {
    pub logical_offset: u64,
    pub byte_len: usize,
}

/// Ordered proactive replay plan fed into [`UffdMemoryServer::spawn_with_options`].
///
/// Demand faults ALWAYS preempt replay batches with zero deadlocks and zero
/// duplicate-copy races.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkingSetReplayPlan {
    /// Ordered logical byte ranges to populate proactively.
    pub ranges: Vec<WorkingSetReplayRange>,
    /// Maximum contiguous pages populated per replay ioctl batch (clamped to
    /// `1..=MAX_PREFETCH_PAGES`) so foreground demand faults preempt promptly.
    pub max_batch_pages: usize,
}

impl WorkingSetReplayPlan {
    /// Builds a replay plan from recorded `hot_chunk_indices` and optional
    /// `hot_page_offsets` in exact first-access order.
    ///
    /// Fine-grained `hot_page_offsets` (coalescing adjacent consecutive pages
    /// while preserving exact order) are scheduled first so the earliest guest
    /// touches are mapped immediately, followed by full chunk ranges for all
    /// `hot_chunk_indices` (already-mapped pages are skipped in O(1) via
    /// [`RegionBitmap`]).
    #[must_use]
    pub fn from_chunks_and_pages(
        chunk_bytes: u32,
        hot_chunk_indices: &[u32],
        hot_page_offsets: &[u64],
        page_size: usize,
    ) -> Self {
        let page_size = page_size.max(DEFAULT_PAGE_SIZE);
        let page_size_u64 = u64::try_from(page_size).unwrap_or(4096);
        let mut ranges = Vec::new();

        // 1. Coalesce consecutive recorded hot pages while preserving exact order.
        let mut cur_start: Option<u64> = None;
        let mut cur_len = 0_usize;
        for &raw_off in hot_page_offsets {
            let aligned = (raw_off / page_size_u64) * page_size_u64;
            match cur_start {
                Some(start)
                    if start.checked_add(u64::try_from(cur_len).unwrap_or(u64::MAX))
                        == Some(aligned) =>
                {
                    cur_len = cur_len.saturating_add(page_size);
                }
                Some(start) => {
                    ranges.push(WorkingSetReplayRange {
                        logical_offset: start,
                        byte_len: cur_len,
                    });
                    cur_start = Some(aligned);
                    cur_len = page_size;
                }
                None => {
                    cur_start = Some(aligned);
                    cur_len = page_size;
                }
            }
        }
        if let Some(start) = cur_start
            && cur_len > 0
        {
            ranges.push(WorkingSetReplayRange {
                logical_offset: start,
                byte_len: cur_len,
            });
        }

        // 2. Append hot chunk ranges in recorded first-access order.
        if chunk_bytes > 0
            && let Ok(chunk_len) = usize::try_from(chunk_bytes)
        {
            let chunk_size_u64 = u64::from(chunk_bytes);
            for &ci in hot_chunk_indices {
                if let Some(logical_offset) = u64::from(ci).checked_mul(chunk_size_u64) {
                    ranges.push(WorkingSetReplayRange {
                        logical_offset,
                        byte_len: chunk_len,
                    });
                }
            }
        }

        Self {
            ranges,
            max_batch_pages: DEFAULT_PREFETCH_PAGES,
        }
    }

    /// Returns `true` if no ranges are scheduled for proactive replay.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

/// Optional working-set record/replay hooks passed to
/// [`UffdMemoryServer::spawn_with_options`].
///
/// Leaving both fields `None` (the default) incurs zero runtime overhead.
#[derive(Clone, Debug, Default)]
pub struct UffdWorkingSetOptions {
    /// Optional probe-time access trace recorder (`None` on normal restores).
    pub recorder: Option<Arc<WorkingSetRecorder>>,
    /// Optional proactive replay plan derived from a persisted `WorkingSetProfile`.
    pub replay_plan: Option<WorkingSetReplayPlan>,
}

/// Lock-free per-region page population bitmap backed by atomic 64-bit words.
#[derive(Debug)]
pub struct RegionBitmap {
    page_count: usize,
    words: Vec<AtomicU64>,
}

impl RegionBitmap {
    /// Creates a zero-initialized bitmap covering `page_count` pages.
    #[must_use]
    pub fn new(page_count: usize) -> Self {
        let word_count = page_count.div_ceil(64);
        let words = (0..word_count).map(|_| AtomicU64::new(0)).collect();
        Self { page_count, words }
    }

    /// Creates one zero-initialized [`RegionBitmap`] per region in `region_map`.
    #[must_use]
    pub fn for_regions(region_map: &UffdRegionMap) -> Vec<Self> {
        region_map
            .regions()
            .iter()
            .map(|region| Self::new(region.page_count))
            .collect()
    }

    /// Returns the number of pages tracked by this bitmap.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.page_count
    }

    /// Returns `true` if `page_index` is currently marked populated.
    #[must_use]
    pub fn is_set(&self, page_index: usize) -> bool {
        if page_index >= self.page_count {
            return false;
        }
        let word = self.words[page_index / 64].load(Ordering::Acquire);
        (word & (1_u64 << (page_index % 64))) != 0
    }

    /// Marks `[start_page, start_page + count)` as populated.
    pub fn set_range(&self, start_page: usize, count: usize) {
        let end_page = start_page.saturating_add(count).min(self.page_count);
        let mut cur = start_page;
        while cur < end_page {
            let word_idx = cur / 64;
            let bit_offset = cur % 64;
            let bits_in_word = (64 - bit_offset).min(end_page - cur);
            let mask = bit_range_mask(bit_offset, bits_in_word);
            self.words[word_idx].fetch_or(mask, Ordering::Release);
            cur += bits_in_word;
        }
    }

    /// Clears `[start_page, start_page + count)` so pages can be re-faulted.
    pub fn clear_pages(&self, start_page: usize, count: usize) {
        let end_page = start_page.saturating_add(count).min(self.page_count);
        let mut cur = start_page;
        while cur < end_page {
            let word_idx = cur / 64;
            let bit_offset = cur % 64;
            let bits_in_word = (64 - bit_offset).min(end_page - cur);
            let mask = bit_range_mask(bit_offset, bits_in_word);
            self.words[word_idx].fetch_and(!mask, Ordering::Release);
            cur += bits_in_word;
        }
    }

    /// Counts contiguous unpopulated pages starting at `start_page`, up to `max_pages`.
    #[must_use]
    pub fn count_contiguous_unpopulated(&self, start_page: usize, max_pages: usize) -> usize {
        let limit = start_page.saturating_add(max_pages).min(self.page_count);
        if start_page >= limit {
            return 0;
        }
        let mut cur = start_page;
        while cur < limit {
            let word_idx = cur / 64;
            let bit_offset = cur % 64;
            let word = self.words[word_idx].load(Ordering::Acquire);
            let shifted = word >> bit_offset;
            let trailing_zeros = usize::try_from(shifted.trailing_zeros()).unwrap_or(64);
            let avail_in_word = (64 - bit_offset).min(limit - cur);
            let free_here = trailing_zeros.min(avail_in_word);
            cur += free_here;
            if free_here < avail_in_word {
                break;
            }
        }
        cur - start_page
    }

    /// Counts how many pages are currently marked populated in this bitmap.
    #[must_use]
    pub fn populated_count(&self) -> usize {
        self.words
            .iter()
            .map(|word| usize::try_from(word.load(Ordering::Acquire).count_ones()).unwrap_or(0))
            .sum()
    }
}

const fn bit_range_mask(bit_offset: usize, bits_in_word: usize) -> u64 {
    if bits_in_word >= 64 {
        u64::MAX
    } else {
        ((1_u64 << bits_in_word) - 1) << bit_offset
    }
}

/// Clears all bitmap entries overlapping `[start_addr, end_addr)` across regions.
///
/// Used when handling `UFFD_EVENT_REMOVE` (e.g., virtio-balloon `MADV_DONTNEED`)
/// and `UFFD_EVENT_UNMAP` so discarded pages can be cleanly re-faulted later.
/// Returns the total number of page slots cleared.
#[must_use]
pub fn clear_range(
    region_map: &UffdRegionMap,
    bitmaps: &[RegionBitmap],
    start_addr: u64,
    end_addr: u64,
) -> usize {
    if end_addr <= start_addr {
        return 0;
    }

    let mut cleared = 0_usize;
    for (region_idx, region) in region_map.regions().iter().enumerate() {
        let Some(bitmap) = bitmaps.get(region_idx) else {
            continue;
        };
        let region_start = region.base_host_virt_addr;
        let region_end = region.end_host_virt_addr();
        let overlap_start = start_addr.max(region_start);
        let overlap_end = end_addr.min(region_end);
        if overlap_start >= overlap_end {
            continue;
        }
        let page_size_u64 = u64::try_from(region.page_size).unwrap_or(u64::MAX);
        let first_page =
            usize::try_from((overlap_start - region_start) / page_size_u64).unwrap_or(usize::MAX);
        let last_page_excl = usize::try_from((overlap_end - region_start).div_ceil(page_size_u64))
            .unwrap_or(region.page_count)
            .min(region.page_count);
        let count = last_page_excl.saturating_sub(first_page);
        if count > 0 {
            bitmap.clear_pages(first_page, count);
            cleared = cleared.saturating_add(count);
        }
    }
    cleared
}

/// Marks all bitmap entries overlapping `[start_addr, end_addr)` across regions.
///
/// Paired with [`clear_range`] when handling `UFFD_EVENT_REMOVE`
/// (`MADV_DONTNEED` / virtio-balloon discard): recording removed pages ensures
/// any subsequent guest fault resolves to `UFFDIO_ZEROPAGE` rather than
/// resurrecting stale pre-discard bytes from the immutable snapshot.
#[must_use]
pub fn mark_removed_range(
    region_map: &UffdRegionMap,
    removed_bitmaps: &[RegionBitmap],
    start_addr: u64,
    end_addr: u64,
) -> usize {
    if start_addr >= end_addr {
        return 0;
    }
    let mut marked = 0_usize;
    for (region, bitmap) in region_map.regions().iter().zip(removed_bitmaps.iter()) {
        let region_start = region.base_host_virt_addr;
        let region_end = region.end_host_virt_addr();
        let overlap_start = start_addr.max(region_start);
        let overlap_end = end_addr.min(region_end);
        if overlap_start >= overlap_end {
            continue;
        }
        let page_size_u64 = u64::try_from(region.page_size).unwrap_or(u64::MAX);
        let first_page =
            usize::try_from((overlap_start - region_start) / page_size_u64).unwrap_or(usize::MAX);
        let last_page_excl = usize::try_from((overlap_end - region_start).div_ceil(page_size_u64))
            .unwrap_or(region.page_count)
            .min(region.page_count);
        let count = last_page_excl.saturating_sub(first_page);
        if count > 0 {
            bitmap.set_range(first_page, count);
            marked = marked.saturating_add(count);
        }
    }
    marked
}

/// Planned page batch to resolve for a single page fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaultBatchPlan {
    /// Resolved faulting page metadata (aligned down to region page boundary).
    pub fault: ResolvedFault,
    /// Number of contiguous unpopulated pages to resolve (`0` if `already_populated`).
    pub page_count: usize,
    /// `true` when the faulting page itself is already marked populated in the bitmap.
    pub already_populated: bool,
    /// `true` when `fault.logical_offset >= source.logical_bytes()` (must be zero-filled).
    pub beyond_source: bool,
    /// For a single trailing page straddling `source.logical_bytes()`, the readable byte count.
    pub partial_source_bytes: Option<usize>,
}

impl FaultBatchPlan {
    /// Total byte length covered by this batch (`page_count * fault.page_size`).
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.page_count.saturating_mul(self.fault.page_size)
    }
}

/// Plans a contiguous unpopulated page batch starting at `fault_addr`.
///
/// Aligns `fault_addr` down to the region's page boundary and counts contiguous
/// unpopulated pages starting at `page_index`, capped by:
/// - `max_batch_pages` (clamped to `1..=MAX_PREFETCH_PAGES`),
/// - the end of the matched guest memory region,
/// - `logical_bytes` of the backing [`PageSource`], and
/// - the first already-populated page in `bitmaps`.
///
/// # Errors
///
/// Returns [`UffdError::UnmappedFault`] if `fault_addr` is outside all regions,
/// or [`UffdError::BitmapMismatch`] if `bitmaps` does not match `region_map`.
pub fn plan_fault_batch(
    region_map: &UffdRegionMap,
    bitmaps: &[RegionBitmap],
    fault_addr: u64,
    max_batch_pages: usize,
    logical_bytes: u64,
) -> Result<FaultBatchPlan, UffdError> {
    let fault = region_map
        .resolve_fault(fault_addr)
        .ok_or(UffdError::UnmappedFault { addr: fault_addr })?;

    let bitmap = bitmaps
        .get(fault.region_index)
        .ok_or(UffdError::BitmapMismatch {
            region_index: fault.region_index,
            expected_pages: fault.region_pages,
            actual_pages: 0,
        })?;
    if bitmap.page_count() < fault.region_pages {
        return Err(UffdError::BitmapMismatch {
            region_index: fault.region_index,
            expected_pages: fault.region_pages,
            actual_pages: bitmap.page_count(),
        });
    }

    if bitmap.is_set(fault.page_index) {
        return Ok(FaultBatchPlan {
            fault,
            page_count: 0,
            already_populated: true,
            beyond_source: fault.logical_offset >= logical_bytes,
            partial_source_bytes: None,
        });
    }

    let clamped_batch = effective_batch_pages_for_page_size(max_batch_pages, fault.page_size);
    let remaining_in_region = fault.region_pages.saturating_sub(fault.page_index);
    let page_size_u64 = u64::try_from(fault.page_size).unwrap_or(u64::MAX);

    let (source_cap, beyond_source, partial_source_bytes) = if fault.logical_offset >= logical_bytes
    {
        (remaining_in_region, true, None)
    } else {
        let remaining_source = logical_bytes - fault.logical_offset;
        let full_source_pages =
            usize::try_from(remaining_source / page_size_u64).unwrap_or(usize::MAX);
        if full_source_pages >= 1 {
            (full_source_pages, false, None)
        } else {
            let partial = usize::try_from(remaining_source).unwrap_or(fault.page_size);
            (1, false, Some(partial))
        }
    };

    let cap = clamped_batch.min(remaining_in_region).min(source_cap);
    let page_count = bitmap.count_contiguous_unpopulated(fault.page_index, cap);

    Ok(FaultBatchPlan {
        fault,
        page_count,
        already_populated: page_count == 0,
        beyond_source,
        partial_source_bytes,
    })
}

/// Errors returned by low-level `userfaultfd` page-resolution operations.
#[derive(Debug)]
pub enum UffdOpError {
    /// Target page range was already mapped (`EEXIST`).
    AlreadyMapped,
    /// Kernel resolved a non-empty prefix (`bytes > 0`) of the requested batch
    /// before stopping early due to an existing page or concurrent `mmap_changing`.
    Partial { bytes: usize },
    /// Kernel returned `EAGAIN` with zero bytes transferred because a concurrent
    /// `UFFD_EVENT_REMOVE` / `UFFD_EVENT_UNMAP` is pending (`mmap_changing > 0`).
    /// The event loop must drain `uffd` control events before retrying.
    RetryPendingEvents,
    /// Guest address space or process exited (`ENOENT` / `ESRCH`).
    ProcessExited,
    /// Underlying OS or I/O error.
    Io(io::Error),
}

impl fmt::Display for UffdOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyMapped => f.write_str("target page range already mapped"),
            Self::Partial { bytes } => {
                write!(f, "uffd operation partially completed ({bytes} bytes)")
            }
            Self::RetryPendingEvents => {
                f.write_str("uffd operation deferred while kernel mmap_changing events are pending")
            }
            Self::ProcessExited => f.write_str("guest process exited"),
            Self::Io(err) => write!(f, "uffd operation I/O error: {err}"),
        }
    }
}

impl std::error::Error for UffdOpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::AlreadyMapped
            | Self::Partial { .. }
            | Self::RetryPendingEvents
            | Self::ProcessExited => None,
        }
    }
}

/// Abstraction over `userfaultfd` kernel ioctl operations for cross-platform testing.
pub trait UffdOps {
    /// Copies `data` into the guest mapping starting at host VA `dst` (`UFFDIO_COPY`).
    ///
    /// # Errors
    ///
    /// Returns [`UffdOpError::AlreadyMapped`] on `EEXIST`,
    /// [`UffdOpError::ProcessExited`] on `ENOENT`/`ESRCH`, or [`UffdOpError::Io`]
    /// on any other failure.
    fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError>;

    /// Maps `len` zero-filled bytes at host VA `dst` (`UFFDIO_ZEROPAGE`).
    ///
    /// # Errors
    ///
    /// Returns [`UffdOpError::AlreadyMapped`] on `EEXIST`,
    /// [`UffdOpError::ProcessExited`] on `ENOENT`/`ESRCH`, or [`UffdOpError::Io`]
    /// on any other failure.
    fn zero_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError>;

    /// Wakes guest vCPUs blocked on `[dst, dst + len)` (`UFFDIO_WAKE`).
    ///
    /// # Errors
    ///
    /// Returns [`UffdOpError::ProcessExited`] on `ENOENT`/`ESRCH`, or
    /// [`UffdOpError::Io`] on any other failure.
    fn wake_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError>;
}

/// Outcome of resolving one page fault via [`resolve_fault_with_ops`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultResolution {
    /// Copied `pages` pages from [`PageSource`] starting at `addr`.
    Copied {
        addr: u64,
        pages: usize,
        page_size: usize,
    },
    /// Zero-filled `pages` pages starting at `addr`.
    Zeroed {
        addr: u64,
        pages: usize,
        page_size: usize,
    },
    /// Faulting page was already mapped; guest vCPU was woken via `wake_pages`.
    AlreadyMapped { addr: u64, page_size: usize },
}

/// Lock-free runtime counters for a `userfaultfd` server.
#[derive(Debug, Default)]
pub struct UffdStats {
    /// Total page-fault events processed.
    pub faults_total: AtomicU64,
    /// Total pages resolved via `copy_pages` (`UFFDIO_COPY`).
    pub pages_copied: AtomicU64,
    /// Total pages resolved via `zero_pages` (`UFFDIO_ZEROPAGE`).
    pub pages_zeroed: AtomicU64,
    /// Additional pages proactively populated beyond the single faulting page.
    pub prefetch_pages: AtomicU64,
    /// Pages proactively copied by directed working-set replay prefetch.
    pub replay_pages_copied: AtomicU64,
    /// Pages proactively zero-mapped by directed working-set replay prefetch.
    pub replay_pages_zeroed: AtomicU64,
    /// Number of times foreground demand faults preempted active working-set replay.
    pub replay_preemptions: AtomicU64,
    /// Total `UFFD_EVENT_REMOVE` events processed.
    pub remove_events: AtomicU64,
    /// Total faults where the faulting page was already mapped and woken.
    pub already_mapped: AtomicU64,
    /// Total errors encountered while planning, reading, or mapping faults.
    pub errors: AtomicU64,
}

/// Point-in-time snapshot of [`UffdStats`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UffdStatsSnapshot {
    pub faults_total: u64,
    pub pages_copied: u64,
    pub pages_zeroed: u64,
    pub prefetch_pages: u64,
    pub replay_pages_copied: u64,
    pub replay_pages_zeroed: u64,
    pub replay_preemptions: u64,
    pub remove_events: u64,
    pub already_mapped: u64,
    pub errors: u64,
}

impl UffdStats {
    /// Creates a zero-initialized counter set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures a point-in-time snapshot of all atomic counters.
    #[must_use]
    pub fn snapshot(&self) -> UffdStatsSnapshot {
        UffdStatsSnapshot {
            faults_total: self.faults_total.load(Ordering::Relaxed),
            pages_copied: self.pages_copied.load(Ordering::Relaxed),
            pages_zeroed: self.pages_zeroed.load(Ordering::Relaxed),
            prefetch_pages: self.prefetch_pages.load(Ordering::Relaxed),
            replay_pages_copied: self.replay_pages_copied.load(Ordering::Relaxed),
            replay_pages_zeroed: self.replay_pages_zeroed.load(Ordering::Relaxed),
            replay_preemptions: self.replay_preemptions.load(Ordering::Relaxed),
            remove_events: self.remove_events.load(Ordering::Relaxed),
            already_mapped: self.already_mapped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Resolves one guest page fault using `region_map`, lock-free `bitmaps`,
/// `source`, and `ops`.
///
/// On [`UffdOpError::AlreadyMapped`] (`EEXIST`):
/// - If the planned batch contained more than 1 page, retries ONLY the single
///   faulting page (`1` page) without marking unmapped tail pages in `bitmaps`.
/// - If the single faulting page is also `AlreadyMapped`, marks it in `bitmaps`
///   and calls [`UffdOps::wake_pages`] so the guest vCPU never deadlocks.
///
/// # Errors
///
/// Returns [`UffdError::UnmappedFault`] if `fault_addr` is not in any mapped
/// region, [`UffdError::BitmapMismatch`] if `bitmaps` does not match
/// `region_map`, [`UffdError::ProcessExited`] if the guest process exited, or
/// [`UffdError::Io`] if reading from `source` or invoking `ops` fails.
pub fn resolve_fault_with_ops<O: UffdOps>(
    region_map: &UffdRegionMap,
    bitmaps: &[RegionBitmap],
    source: &dyn PageSource,
    ops: &mut O,
    stats: &UffdStats,
    fault_addr: u64,
    max_batch_pages: usize,
) -> Result<FaultResolution, UffdError> {
    let mut scratch = Vec::new();
    let mut ctx = FaultContext {
        region_map,
        bitmaps,
        removed_bitmaps: None,
        source,
        stats,
        recorder: None,
        max_batch_pages,
        scratch: &mut scratch,
    };
    resolve_fault_in_context(&mut ctx, ops, fault_addr)
}

/// Resolves one guest page fault while recording the faulted logical offset
/// into `recorder` (when `Some`) in exact first-access order.
///
/// # Errors
///
/// Same error conditions as [`resolve_fault_with_ops`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_fault_with_recorder_ops<O: UffdOps>(
    region_map: &UffdRegionMap,
    bitmaps: &[RegionBitmap],
    removed_bitmaps: Option<&[RegionBitmap]>,
    source: &dyn PageSource,
    ops: &mut O,
    stats: &UffdStats,
    recorder: Option<&WorkingSetRecorder>,
    fault_addr: u64,
    max_batch_pages: usize,
) -> Result<FaultResolution, UffdError> {
    let mut scratch = Vec::new();
    let mut ctx = FaultContext {
        region_map,
        bitmaps,
        removed_bitmaps,
        source,
        stats,
        recorder,
        max_batch_pages,
        scratch: &mut scratch,
    };
    resolve_fault_in_context(&mut ctx, ops, fault_addr)
}

/// Resolves one guest page fault while enforcing `UFFD_EVENT_REMOVE`
/// (`MADV_DONTNEED` / virtio-balloon) zero-page semantics via `removed_bitmaps`.
///
/// Pages recorded in `removed_bitmaps` always resolve via [`UffdOps::zero_pages`]
/// and never reload stale bytes from `source`, and snapshot prefetch batches
/// stop before any removed page boundary.
///
/// # Errors
///
/// Same error conditions as [`resolve_fault_with_ops`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_fault_with_removed_ops<O: UffdOps>(
    region_map: &UffdRegionMap,
    bitmaps: &[RegionBitmap],
    removed_bitmaps: &[RegionBitmap],
    source: &dyn PageSource,
    ops: &mut O,
    stats: &UffdStats,
    fault_addr: u64,
    max_batch_pages: usize,
) -> Result<FaultResolution, UffdError> {
    let mut scratch = Vec::new();
    let mut ctx = FaultContext {
        region_map,
        bitmaps,
        removed_bitmaps: Some(removed_bitmaps),
        source,
        stats,
        recorder: None,
        max_batch_pages,
        scratch: &mut scratch,
    };
    resolve_fault_in_context(&mut ctx, ops, fault_addr)
}

struct FaultContext<'a> {
    region_map: &'a UffdRegionMap,
    bitmaps: &'a [RegionBitmap],
    removed_bitmaps: Option<&'a [RegionBitmap]>,
    source: &'a dyn PageSource,
    stats: &'a UffdStats,
    recorder: Option<&'a WorkingSetRecorder>,
    max_batch_pages: usize,
    scratch: &'a mut Vec<u8>,
}

fn resolve_fault_in_context<O: UffdOps>(
    ctx: &mut FaultContext<'_>,
    ops: &mut O,
    fault_addr: u64,
) -> Result<FaultResolution, UffdError> {
    let result = resolve_fault_attempt(ctx, ops, fault_addr);
    if !matches!(result, Err(UffdError::RetryPendingEvents)) {
        ctx.stats.faults_total.fetch_add(1, Ordering::Relaxed);
    }
    result
}

fn resolve_fault_attempt<O: UffdOps>(
    ctx: &mut FaultContext<'_>,
    ops: &mut O,
    fault_addr: u64,
) -> Result<FaultResolution, UffdError> {
    let mut plan = match plan_fault_batch(
        ctx.region_map,
        ctx.bitmaps,
        fault_addr,
        ctx.max_batch_pages,
        ctx.source.logical_bytes(),
    ) {
        Ok(plan) => plan,
        Err(err) => {
            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }
    };

    if plan.already_populated {
        return wake_already_mapped(
            ops,
            &ctx.bitmaps[plan.fault.region_index],
            ctx.stats,
            plan.fault,
        );
    }

    // Fast-path `None` check: zero overhead on normal runtime restores.
    if let Some(recorder) = ctx.recorder
        && !plan.beyond_source
    {
        recorder.record_page(plan.fault.logical_offset);
    }

    if let Some(removed) = ctx
        .removed_bitmaps
        .and_then(|bitmaps| bitmaps.get(plan.fault.region_index))
    {
        if removed.is_set(plan.fault.page_index) {
            let mut removed_run = 0_usize;
            while removed_run < plan.page_count
                && removed.is_set(plan.fault.page_index + removed_run)
            {
                removed_run += 1;
            }
            plan.page_count = removed_run.max(1);
            plan.partial_source_bytes = None;
            return apply_zero_batch(ops, &ctx.bitmaps[plan.fault.region_index], ctx.stats, plan);
        }
        let mut clean_run = 0_usize;
        while clean_run < plan.page_count && !removed.is_set(plan.fault.page_index + clean_run) {
            clean_run += 1;
        }
        plan.page_count = clean_run.max(1);
    }

    if plan.beyond_source {
        return apply_zero_batch(ops, &ctx.bitmaps[plan.fault.region_index], ctx.stats, plan);
    }

    let total_bytes = plan
        .page_count
        .checked_mul(plan.fault.page_size)
        .ok_or_else(|| {
            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
            UffdError::AddressOverflow {
                index: plan.fault.region_index,
            }
        })?;

    let read_result = if let Some(partial_len) = plan.partial_source_bytes {
        ctx.scratch.clear();
        ctx.scratch.resize(plan.fault.page_size, 0);
        ctx.source
            .read_range(plan.fault.logical_offset, &mut ctx.scratch[..partial_len])
    } else {
        ctx.scratch.resize(total_bytes, 0);
        ctx.source
            .read_range(plan.fault.logical_offset, &mut ctx.scratch[..total_bytes])
    };

    let content = match read_result {
        Ok(content) => content,
        Err(err) => {
            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
            return Err(UffdError::Io(err));
        }
    };

    let bitmap = &ctx.bitmaps[plan.fault.region_index];
    match content {
        PageContent::Zero => apply_zero_batch(ops, bitmap, ctx.stats, plan),
        PageContent::Data => {
            apply_copy_batch(ops, bitmap, ctx.stats, plan, &ctx.scratch[..total_bytes])
        }
    }
}

fn apply_zero_batch<O: UffdOps>(
    ops: &mut O,
    bitmap: &RegionBitmap,
    stats: &UffdStats,
    plan: FaultBatchPlan,
) -> Result<FaultResolution, UffdError> {
    let fault = plan.fault;
    let total_bytes = plan.byte_len();
    match execute_zero_pages(ops, fault.aligned_host_addr, total_bytes, fault.page_size) {
        Ok(()) => {
            record_zero_success(bitmap, stats, fault, plan.page_count);
            Ok(FaultResolution::Zeroed {
                addr: fault.aligned_host_addr,
                pages: plan.page_count,
                page_size: fault.page_size,
            })
        }
        Err(UffdOpError::Partial { bytes }) => {
            match evaluate_partial_op_pages(bytes, fault.page_size, plan.page_count) {
                PartialOpOutcome::MarkPages(zeroed_pages) => {
                    record_zero_success(bitmap, stats, fault, zeroed_pages);
                    Ok(FaultResolution::Zeroed {
                        addr: fault.aligned_host_addr,
                        pages: zeroed_pages,
                        page_size: fault.page_size,
                    })
                }
                PartialOpOutcome::RetryPendingEvents => Err(UffdError::RetryPendingEvents),
            }
        }
        Err(UffdOpError::RetryPendingEvents) => Err(UffdError::RetryPendingEvents),
        Err(UffdOpError::AlreadyMapped) => {
            if plan.page_count > 1 {
                match execute_zero_pages(
                    ops,
                    fault.aligned_host_addr,
                    fault.page_size,
                    fault.page_size,
                ) {
                    Ok(()) => {
                        record_zero_success(bitmap, stats, fault, 1);
                        return Ok(FaultResolution::Zeroed {
                            addr: fault.aligned_host_addr,
                            pages: 1,
                            page_size: fault.page_size,
                        });
                    }
                    Err(UffdOpError::Partial { bytes }) if bytes >= fault.page_size => {
                        record_zero_success(bitmap, stats, fault, 1);
                        return Ok(FaultResolution::Zeroed {
                            addr: fault.aligned_host_addr,
                            pages: 1,
                            page_size: fault.page_size,
                        });
                    }
                    Err(UffdOpError::RetryPendingEvents | UffdOpError::Partial { .. }) => {
                        return Err(UffdError::RetryPendingEvents);
                    }
                    Err(UffdOpError::AlreadyMapped) => {}
                    Err(UffdOpError::ProcessExited) => return Err(UffdError::ProcessExited),
                    Err(UffdOpError::Io(err)) => {
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        return Err(UffdError::Io(err));
                    }
                }
            }
            wake_already_mapped(ops, bitmap, stats, fault)
        }
        Err(UffdOpError::ProcessExited) => Err(UffdError::ProcessExited),
        Err(UffdOpError::Io(err)) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            Err(UffdError::Io(err))
        }
    }
}

fn apply_copy_batch<O: UffdOps>(
    ops: &mut O,
    bitmap: &RegionBitmap,
    stats: &UffdStats,
    plan: FaultBatchPlan,
    data: &[u8],
) -> Result<FaultResolution, UffdError> {
    let fault = plan.fault;
    match ops.copy_pages(fault.aligned_host_addr, data) {
        Ok(()) => {
            record_copy_success(bitmap, stats, fault, plan.page_count);
            Ok(FaultResolution::Copied {
                addr: fault.aligned_host_addr,
                pages: plan.page_count,
                page_size: fault.page_size,
            })
        }
        Err(UffdOpError::Partial { bytes }) => {
            match evaluate_partial_op_pages(bytes, fault.page_size, plan.page_count) {
                PartialOpOutcome::MarkPages(copied_pages) => {
                    record_copy_success(bitmap, stats, fault, copied_pages);
                    Ok(FaultResolution::Copied {
                        addr: fault.aligned_host_addr,
                        pages: copied_pages,
                        page_size: fault.page_size,
                    })
                }
                PartialOpOutcome::RetryPendingEvents => Err(UffdError::RetryPendingEvents),
            }
        }
        Err(UffdOpError::RetryPendingEvents) => Err(UffdError::RetryPendingEvents),
        Err(UffdOpError::AlreadyMapped) => {
            if plan.page_count > 1 {
                match ops.copy_pages(fault.aligned_host_addr, &data[..fault.page_size]) {
                    Ok(()) => {
                        record_copy_success(bitmap, stats, fault, 1);
                        return Ok(FaultResolution::Copied {
                            addr: fault.aligned_host_addr,
                            pages: 1,
                            page_size: fault.page_size,
                        });
                    }
                    Err(UffdOpError::Partial { bytes }) if bytes >= fault.page_size => {
                        record_copy_success(bitmap, stats, fault, 1);
                        return Ok(FaultResolution::Copied {
                            addr: fault.aligned_host_addr,
                            pages: 1,
                            page_size: fault.page_size,
                        });
                    }
                    Err(UffdOpError::RetryPendingEvents | UffdOpError::Partial { .. }) => {
                        return Err(UffdError::RetryPendingEvents);
                    }
                    Err(UffdOpError::AlreadyMapped) => {}
                    Err(UffdOpError::ProcessExited) => return Err(UffdError::ProcessExited),
                    Err(UffdOpError::Io(err)) => {
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        return Err(UffdError::Io(err));
                    }
                }
            }
            wake_already_mapped(ops, bitmap, stats, fault)
        }
        Err(UffdOpError::ProcessExited) => Err(UffdError::ProcessExited),
        Err(UffdOpError::Io(err)) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            Err(UffdError::Io(err))
        }
    }
}

fn record_zero_success(
    bitmap: &RegionBitmap,
    stats: &UffdStats,
    fault: ResolvedFault,
    pages: usize,
) {
    bitmap.set_range(fault.page_index, pages);
    let pages_u64 = u64::try_from(pages).unwrap_or(u64::MAX);
    stats.pages_zeroed.fetch_add(pages_u64, Ordering::Relaxed);
    let prefetched = pages.saturating_sub(1);
    if prefetched > 0 {
        let prefetched_u64 = u64::try_from(prefetched).unwrap_or(u64::MAX);
        stats
            .prefetch_pages
            .fetch_add(prefetched_u64, Ordering::Relaxed);
    }
}

fn record_copy_success(
    bitmap: &RegionBitmap,
    stats: &UffdStats,
    fault: ResolvedFault,
    pages: usize,
) {
    bitmap.set_range(fault.page_index, pages);
    let pages_u64 = u64::try_from(pages).unwrap_or(u64::MAX);
    stats.pages_copied.fetch_add(pages_u64, Ordering::Relaxed);
    let prefetched = pages.saturating_sub(1);
    if prefetched > 0 {
        let prefetched_u64 = u64::try_from(prefetched).unwrap_or(u64::MAX);
        stats
            .prefetch_pages
            .fetch_add(prefetched_u64, Ordering::Relaxed);
    }
}

fn wake_already_mapped<O: UffdOps>(
    ops: &mut O,
    bitmap: &RegionBitmap,
    stats: &UffdStats,
    fault: ResolvedFault,
) -> Result<FaultResolution, UffdError> {
    match ops.wake_pages(fault.aligned_host_addr, fault.page_size) {
        Ok(()) | Err(UffdOpError::AlreadyMapped | UffdOpError::Partial { .. }) => {
            bitmap.set_range(fault.page_index, 1);
            stats.already_mapped.fetch_add(1, Ordering::Relaxed);
            Ok(FaultResolution::AlreadyMapped {
                addr: fault.aligned_host_addr,
                page_size: fault.page_size,
            })
        }
        Err(UffdOpError::RetryPendingEvents) => Err(UffdError::RetryPendingEvents),
        Err(UffdOpError::ProcessExited) => Err(UffdError::ProcessExited),
        Err(UffdOpError::Io(err)) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            Err(UffdError::Io(err))
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UffdReadStatus {
    Message(UffdMsg),
    WouldBlock,
    Eof,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingFault {
    addr: u64,
    fsm: UffdFaultState,
}

#[cfg(any(target_os = "linux", test))]
fn is_transient_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DispatchStep {
    /// All currently queued events and pending faults were drained and resolved.
    Continue,
    /// At least one deferred fault hit `EAGAIN` (`mmap_changing > 0`) with no
    /// control event readable yet; caller should yield or briefly `poll` `uffd`
    /// and invoke [`UffdEventDispatcher::step`] again.
    WaitForEvents,
    /// Background working-set replay encountered an uncached range while
    /// storage streaming is still active; caller should briefly `poll` `uffd`
    /// (waking immediately on any demand fault) before retrying replay.
    WaitForCache,
    /// Guest exited, all guest regions were unmapped, or `uffd` hit EOF/error.
    Exit,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplayBatchOutcome {
    Progressed,
    WaitingForCache,
    RetryPendingEvents,
    Completed,
    Exit,
}

#[cfg(any(target_os = "linux", test))]
const REPLAY_IO_BATCH_MAX_SLICES: usize = 32;
#[cfg(any(target_os = "linux", test))]
const REPLAY_IO_BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;

#[cfg(any(target_os = "linux", test))]
struct PlannedReplaySlice {
    region_index: usize,
    page_index: usize,
    page_size: usize,
    page_count: usize,
    logical_offset: u64,
    aligned_host_addr: u64,
    total_bytes: usize,
    read_bytes: usize,
}

#[cfg(any(target_os = "linux", test))]
struct PrefetchedReplaySlice {
    region_index: usize,
    page_index: usize,
    page_size: usize,
    page_count: usize,
    aligned_host_addr: u64,
    content: PageContent,
    data: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
struct WorkingSetReplayCursor {
    ranges: Vec<WorkingSetReplayRange>,
    range_idx: usize,
    in_range_offset: usize,
    max_batch_pages: usize,
    waiting_for_cache: bool,
    prefetched: VecDeque<PrefetchedReplaySlice>,
}

#[cfg(any(target_os = "linux", test))]
impl WorkingSetReplayCursor {
    fn new(plan: WorkingSetReplayPlan) -> Self {
        Self {
            ranges: plan.ranges,
            range_idx: 0,
            in_range_offset: 0,
            max_batch_pages: plan.max_batch_pages.clamp(1, MAX_PREFETCH_PAGES),
            waiting_for_cache: false,
            prefetched: VecDeque::new(),
        }
    }

    fn has_remaining(&self) -> bool {
        !self.prefetched.is_empty() || self.range_idx < self.ranges.len()
    }

    fn is_waiting_for_cache(&self) -> bool {
        self.waiting_for_cache
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn clear_waiting_for_cache(&mut self) {
        self.waiting_for_cache = false;
    }

    fn advance_bytes(&mut self, bytes: usize) {
        if let Some(range) = self.ranges.get(self.range_idx) {
            let next = self.in_range_offset.saturating_add(bytes);
            if next >= range.byte_len {
                self.range_idx += 1;
                self.in_range_offset = 0;
            } else {
                self.in_range_offset = next;
            }
        }
    }

    fn advance_range(&mut self) {
        self.range_idx += 1;
        self.in_range_offset = 0;
    }

    fn plan_next_slice(&mut self, ctx: &FaultContext<'_>) -> Option<PlannedReplaySlice> {
        let source_logical_bytes = ctx.source.logical_bytes();
        while let Some(&range) = self.ranges.get(self.range_idx) {
            if self.in_range_offset >= range.byte_len {
                self.advance_range();
                continue;
            }
            let remaining_in_range = range.byte_len - self.in_range_offset;
            let Some(cur_logical_offset) = range
                .logical_offset
                .checked_add(u64::try_from(self.in_range_offset).unwrap_or(u64::MAX))
            else {
                self.advance_range();
                continue;
            };
            if cur_logical_offset >= source_logical_bytes {
                self.advance_range();
                continue;
            }
            let Some(fault) = ctx.region_map.resolve_logical_offset(cur_logical_offset) else {
                self.advance_range();
                continue;
            };
            let Some(bitmap) = ctx.bitmaps.get(fault.region_index) else {
                self.advance_range();
                continue;
            };
            let page_size = fault.page_size;
            if bitmap.is_set(fault.page_index) {
                self.advance_bytes(page_size);
                continue;
            }
            if let Some(removed) = ctx
                .removed_bitmaps
                .and_then(|bitmaps| bitmaps.get(fault.region_index))
                && removed.is_set(fault.page_index)
            {
                self.advance_bytes(page_size);
                continue;
            }

            let range_pages = remaining_in_range.div_ceil(page_size).max(1);
            let remaining_in_region = fault.region_pages.saturating_sub(fault.page_index);
            let page_size_u64 = u64::try_from(page_size).unwrap_or(u64::MAX);
            let remaining_source = source_logical_bytes.saturating_sub(fault.logical_offset);
            let full_source_pages =
                usize::try_from(remaining_source / page_size_u64).unwrap_or(usize::MAX);
            let (source_cap, partial_source_bytes) = if full_source_pages >= 1 {
                (full_source_pages, None)
            } else {
                let partial = usize::try_from(remaining_source).unwrap_or(page_size);
                (1, Some(partial))
            };

            let cap = effective_batch_pages_for_page_size(self.max_batch_pages, page_size)
                .min(range_pages)
                .min(remaining_in_region)
                .min(source_cap);
            let mut page_count = bitmap.count_contiguous_unpopulated(fault.page_index, cap);
            if page_count == 0 {
                self.advance_bytes(page_size);
                continue;
            }
            if let Some(removed) = ctx
                .removed_bitmaps
                .and_then(|bitmaps| bitmaps.get(fault.region_index))
            {
                let mut clean_run = 0_usize;
                while clean_run < page_count && !removed.is_set(fault.page_index + clean_run) {
                    clean_run += 1;
                }
                page_count = clean_run;
                if page_count == 0 {
                    self.advance_bytes(page_size);
                    continue;
                }
            }

            let Some(total_bytes) = page_count.checked_mul(page_size) else {
                self.advance_range();
                continue;
            };
            let read_bytes = partial_source_bytes.unwrap_or(total_bytes);
            return Some(PlannedReplaySlice {
                region_index: fault.region_index,
                page_index: fault.page_index,
                page_size,
                page_count,
                logical_offset: fault.logical_offset,
                aligned_host_addr: fault.aligned_host_addr,
                total_bytes,
                read_bytes,
            });
        }
        None
    }

    fn refill_prefetch_batch(&mut self, ctx: &FaultContext<'_>) -> bool {
        let mut planned: Vec<PlannedReplaySlice> = Vec::with_capacity(REPLAY_IO_BATCH_MAX_SLICES);
        let mut queued_bytes = 0_usize;

        while planned.len() < REPLAY_IO_BATCH_MAX_SLICES && queued_bytes < REPLAY_IO_BATCH_MAX_BYTES
        {
            let Some(slice) = self.plan_next_slice(ctx) else {
                break;
            };
            if !planned.is_empty()
                && queued_bytes.saturating_add(slice.total_bytes) > REPLAY_IO_BATCH_MAX_BYTES
            {
                break;
            }
            queued_bytes = queued_bytes.saturating_add(slice.total_bytes);
            self.advance_bytes(slice.total_bytes);
            planned.push(slice);
        }

        if planned.is_empty() {
            return false;
        }

        let mut bufs: Vec<Vec<u8>> = planned.iter().map(|s| vec![0_u8; s.total_bytes]).collect();
        let mut outcomes: Vec<Option<PageContent>> = vec![None; planned.len()];
        let read_res = {
            let mut ops: Vec<(u64, &mut [u8])> = planned
                .iter()
                .zip(bufs.iter_mut())
                .map(|(s, buf)| (s.logical_offset, &mut buf[..s.read_bytes]))
                .collect();
            ctx.source
                .try_read_cached_ranges_batch(&mut ops, &mut outcomes)
        };

        if read_res.is_err() {
            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        for ((plan, outcome), buf) in planned.into_iter().zip(outcomes).zip(bufs) {
            match outcome {
                Some(PageContent::Zero) => {
                    self.prefetched.push_back(PrefetchedReplaySlice {
                        region_index: plan.region_index,
                        page_index: plan.page_index,
                        page_size: plan.page_size,
                        page_count: plan.page_count,
                        aligned_host_addr: plan.aligned_host_addr,
                        content: PageContent::Zero,
                        data: Vec::new(),
                    });
                }
                Some(PageContent::Data) => {
                    self.prefetched.push_back(PrefetchedReplaySlice {
                        region_index: plan.region_index,
                        page_index: plan.page_index,
                        page_size: plan.page_size,
                        page_count: plan.page_count,
                        aligned_host_addr: plan.aligned_host_addr,
                        content: PageContent::Data,
                        data: buf,
                    });
                }
                None => {}
            }
        }
        !self.prefetched.is_empty()
    }

    #[allow(clippy::too_many_lines)]
    fn inject_prefetched_slice<O: UffdOps>(
        &mut self,
        slice: PrefetchedReplaySlice,
        ctx: &FaultContext<'_>,
        ops: &mut O,
    ) -> ReplayBatchOutcome {
        let Some(bitmap) = ctx.bitmaps.get(slice.region_index) else {
            return ReplayBatchOutcome::Progressed;
        };
        let removed = ctx
            .removed_bitmaps
            .and_then(|bitmaps| bitmaps.get(slice.region_index));

        // Trim any leading pages that were populated by a preempting demand fault or
        // discarded by `UFFD_EVENT_REMOVE` while this slice waited in the lookahead queue.
        let mut first_unpop = 0_usize;
        while first_unpop < slice.page_count {
            let p = slice.page_index + first_unpop;
            if bitmap.is_set(p) || removed.is_some_and(|r| r.is_set(p)) {
                first_unpop += 1;
            } else {
                break;
            }
        }
        if first_unpop >= slice.page_count {
            return ReplayBatchOutcome::Progressed;
        }

        // Find the longest contiguous clean run starting at `first_unpop`.
        let mut run_pages = 0_usize;
        while first_unpop + run_pages < slice.page_count {
            let p = slice.page_index + first_unpop + run_pages;
            if bitmap.is_set(p) || removed.is_some_and(|r| r.is_set(p)) {
                break;
            }
            run_pages += 1;
        }
        let start_page = slice.page_index + first_unpop;
        let byte_off = first_unpop.saturating_mul(slice.page_size);
        let run_bytes = run_pages.saturating_mul(slice.page_size);
        let host_addr = slice
            .aligned_host_addr
            .saturating_add(u64::try_from(byte_off).unwrap_or(u64::MAX));

        // Helper to requeue any remaining tail pages from `next_local_page` onward.
        let requeue_tail = |queue: &mut VecDeque<PrefetchedReplaySlice>,
                            next_local_page: usize,
                            slice: PrefetchedReplaySlice| {
            if next_local_page < slice.page_count {
                let rem_pages = slice.page_count - next_local_page;
                let rem_byte_off = next_local_page.saturating_mul(slice.page_size);
                let rem_data = if slice.data.is_empty() {
                    Vec::new()
                } else {
                    slice.data[rem_byte_off..].to_vec()
                };
                queue.push_front(PrefetchedReplaySlice {
                    region_index: slice.region_index,
                    page_index: slice.page_index + next_local_page,
                    page_size: slice.page_size,
                    page_count: rem_pages,
                    aligned_host_addr: slice
                        .aligned_host_addr
                        .saturating_add(u64::try_from(rem_byte_off).unwrap_or(u64::MAX)),
                    content: slice.content,
                    data: rem_data,
                });
            }
        };

        let result = match slice.content {
            PageContent::Zero => execute_zero_pages(ops, host_addr, run_bytes, slice.page_size),
            PageContent::Data => {
                ops.copy_pages(host_addr, &slice.data[byte_off..byte_off + run_bytes])
            }
        };

        match result {
            Ok(()) => {
                match slice.content {
                    PageContent::Zero => {
                        record_replay_zero(bitmap, ctx.stats, start_page, run_pages);
                    }
                    PageContent::Data => {
                        record_replay_copy(bitmap, ctx.stats, start_page, run_pages);
                    }
                }
                requeue_tail(&mut self.prefetched, first_unpop + run_pages, slice);
                ReplayBatchOutcome::Progressed
            }
            Err(UffdOpError::Partial { bytes }) => {
                match evaluate_partial_op_pages(bytes, slice.page_size, run_pages) {
                    PartialOpOutcome::MarkPages(n) => {
                        match slice.content {
                            PageContent::Zero => {
                                record_replay_zero(bitmap, ctx.stats, start_page, n);
                            }
                            PageContent::Data => {
                                record_replay_copy(bitmap, ctx.stats, start_page, n);
                            }
                        }
                        requeue_tail(&mut self.prefetched, first_unpop + n, slice);
                        ReplayBatchOutcome::Progressed
                    }
                    PartialOpOutcome::RetryPendingEvents => {
                        requeue_tail(&mut self.prefetched, first_unpop, slice);
                        ReplayBatchOutcome::RetryPendingEvents
                    }
                }
            }
            Err(UffdOpError::AlreadyMapped) => {
                if run_pages > 1 {
                    let single_res = match slice.content {
                        PageContent::Zero => {
                            execute_zero_pages(ops, host_addr, slice.page_size, slice.page_size)
                        }
                        PageContent::Data => ops.copy_pages(
                            host_addr,
                            &slice.data[byte_off..byte_off + slice.page_size],
                        ),
                    };
                    match single_res {
                        Ok(()) => {
                            match slice.content {
                                PageContent::Zero => {
                                    record_replay_zero(bitmap, ctx.stats, start_page, 1);
                                }
                                PageContent::Data => {
                                    record_replay_copy(bitmap, ctx.stats, start_page, 1);
                                }
                            }
                            requeue_tail(&mut self.prefetched, first_unpop + 1, slice);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::Partial { bytes }) if bytes >= slice.page_size => {
                            match slice.content {
                                PageContent::Zero => {
                                    record_replay_zero(bitmap, ctx.stats, start_page, 1);
                                }
                                PageContent::Data => {
                                    record_replay_copy(bitmap, ctx.stats, start_page, 1);
                                }
                            }
                            requeue_tail(&mut self.prefetched, first_unpop + 1, slice);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::AlreadyMapped) => {
                            bitmap.set_range(start_page, 1);
                            requeue_tail(&mut self.prefetched, first_unpop + 1, slice);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::RetryPendingEvents | UffdOpError::Partial { .. }) => {
                            requeue_tail(&mut self.prefetched, first_unpop, slice);
                            return ReplayBatchOutcome::RetryPendingEvents;
                        }
                        Err(UffdOpError::ProcessExited) => return ReplayBatchOutcome::Exit,
                        Err(UffdOpError::Io(_)) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            requeue_tail(&mut self.prefetched, first_unpop + 1, slice);
                            return ReplayBatchOutcome::Progressed;
                        }
                    }
                }
                bitmap.set_range(start_page, 1);
                requeue_tail(&mut self.prefetched, first_unpop + 1, slice);
                ReplayBatchOutcome::Progressed
            }
            Err(UffdOpError::RetryPendingEvents) => {
                requeue_tail(&mut self.prefetched, first_unpop, slice);
                ReplayBatchOutcome::RetryPendingEvents
            }
            Err(UffdOpError::ProcessExited) => ReplayBatchOutcome::Exit,
            Err(UffdOpError::Io(_)) => {
                ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                requeue_tail(&mut self.prefetched, first_unpop + run_pages, slice);
                ReplayBatchOutcome::Progressed
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn step_one_batch<O: UffdOps>(
        &mut self,
        ctx: &mut FaultContext<'_>,
        ops: &mut O,
    ) -> ReplayBatchOutcome {
        self.waiting_for_cache = false;

        // Hybrid Pareto path: when the PageSource supports batched local I/O (Linux `io_uring`),
        // drain prefetched slices one-by-one (preserving immediate foreground demand-fault
        // preemption between every slice) and refill the lookahead ring in a single `QD=32`
        // `io_uring_enter` syscall whenever it empties.
        if let Some(slice) = self.prefetched.pop_front() {
            return self.inject_prefetched_slice(slice, ctx, ops);
        }
        if ctx.source.supports_batched_cached_reads() {
            if self.refill_prefetch_batch(ctx)
                && let Some(slice) = self.prefetched.pop_front()
            {
                return self.inject_prefetched_slice(slice, ctx, ops);
            }
            return if self.range_idx < self.ranges.len() {
                ReplayBatchOutcome::Progressed
            } else {
                ReplayBatchOutcome::Completed
            };
        }

        let source_logical_bytes = ctx.source.logical_bytes();

        while let Some(&range) = self.ranges.get(self.range_idx) {
            if self.in_range_offset >= range.byte_len {
                self.advance_range();
                continue;
            }
            let remaining_in_range = range.byte_len - self.in_range_offset;
            let Some(cur_logical_offset) = range
                .logical_offset
                .checked_add(u64::try_from(self.in_range_offset).unwrap_or(u64::MAX))
            else {
                self.advance_range();
                continue;
            };
            if cur_logical_offset >= source_logical_bytes {
                self.advance_range();
                continue;
            }
            let Some(fault) = ctx.region_map.resolve_logical_offset(cur_logical_offset) else {
                self.advance_range();
                continue;
            };
            let Some(bitmap) = ctx.bitmaps.get(fault.region_index) else {
                self.advance_range();
                continue;
            };
            let page_size = fault.page_size;
            if bitmap.is_set(fault.page_index) {
                self.advance_bytes(page_size);
                continue;
            }
            if let Some(removed) = ctx
                .removed_bitmaps
                .and_then(|bitmaps| bitmaps.get(fault.region_index))
                && removed.is_set(fault.page_index)
            {
                // Never resurrect pages discarded by `UFFD_EVENT_REMOVE`.
                self.advance_bytes(page_size);
                continue;
            }

            let range_pages = remaining_in_range.div_ceil(page_size).max(1);
            let remaining_in_region = fault.region_pages.saturating_sub(fault.page_index);
            let page_size_u64 = u64::try_from(page_size).unwrap_or(u64::MAX);
            let remaining_source = source_logical_bytes.saturating_sub(fault.logical_offset);
            let full_source_pages =
                usize::try_from(remaining_source / page_size_u64).unwrap_or(usize::MAX);
            let (source_cap, partial_source_bytes) = if full_source_pages >= 1 {
                (full_source_pages, None)
            } else {
                let partial = usize::try_from(remaining_source).unwrap_or(page_size);
                (1, Some(partial))
            };

            let cap = effective_batch_pages_for_page_size(self.max_batch_pages, page_size)
                .min(range_pages)
                .min(remaining_in_region)
                .min(source_cap);
            let mut page_count = bitmap.count_contiguous_unpopulated(fault.page_index, cap);
            if page_count == 0 {
                self.advance_bytes(page_size);
                continue;
            }
            if let Some(removed) = ctx
                .removed_bitmaps
                .and_then(|bitmaps| bitmaps.get(fault.region_index))
            {
                let mut clean_run = 0_usize;
                while clean_run < page_count && !removed.is_set(fault.page_index + clean_run) {
                    clean_run += 1;
                }
                page_count = clean_run;
                if page_count == 0 {
                    self.advance_bytes(page_size);
                    continue;
                }
            }

            let Some(total_bytes) = page_count.checked_mul(page_size) else {
                self.advance_range();
                continue;
            };
            let read_result = if let Some(partial_len) = partial_source_bytes {
                ctx.scratch.clear();
                ctx.scratch.resize(page_size, 0);
                ctx.source
                    .try_read_cached_range(fault.logical_offset, &mut ctx.scratch[..partial_len])
            } else {
                ctx.scratch.resize(total_bytes, 0);
                ctx.source
                    .try_read_cached_range(fault.logical_offset, &mut ctx.scratch[..total_bytes])
            };

            let content = match read_result {
                Ok(Some(content)) => content,
                Ok(None) => {
                    if ctx.source.is_prefetch_active() {
                        self.waiting_for_cache = true;
                        return ReplayBatchOutcome::WaitingForCache;
                    }
                    // Storage prefetcher is not active (completed/disabled); skip
                    // uncached bytes so replay finishes cleanly without stalling.
                    self.advance_bytes(total_bytes);
                    continue;
                }
                Err(_) => {
                    ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                    self.advance_bytes(total_bytes);
                    return ReplayBatchOutcome::Progressed;
                }
            };

            match content {
                PageContent::Zero => {
                    match execute_zero_pages(ops, fault.aligned_host_addr, total_bytes, page_size) {
                        Ok(()) => {
                            record_replay_zero(bitmap, ctx.stats, fault.page_index, page_count);
                            self.advance_bytes(total_bytes);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::Partial { bytes }) => {
                            match evaluate_partial_op_pages(bytes, page_size, page_count) {
                                PartialOpOutcome::MarkPages(n) => {
                                    record_replay_zero(bitmap, ctx.stats, fault.page_index, n);
                                    self.advance_bytes(n.saturating_mul(page_size));
                                    return ReplayBatchOutcome::Progressed;
                                }
                                PartialOpOutcome::RetryPendingEvents => {
                                    return ReplayBatchOutcome::RetryPendingEvents;
                                }
                            }
                        }
                        Err(UffdOpError::AlreadyMapped) => {
                            if page_count > 1 {
                                match execute_zero_pages(
                                    ops,
                                    fault.aligned_host_addr,
                                    page_size,
                                    page_size,
                                ) {
                                    Ok(()) => {
                                        record_replay_zero(bitmap, ctx.stats, fault.page_index, 1);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                    Err(UffdOpError::Partial { bytes }) if bytes >= page_size => {
                                        record_replay_zero(bitmap, ctx.stats, fault.page_index, 1);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                    Err(UffdOpError::AlreadyMapped) => {
                                        bitmap.set_range(fault.page_index, 1);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                    Err(
                                        UffdOpError::RetryPendingEvents
                                        | UffdOpError::Partial { .. },
                                    ) => return ReplayBatchOutcome::RetryPendingEvents,
                                    Err(UffdOpError::ProcessExited) => {
                                        return ReplayBatchOutcome::Exit;
                                    }
                                    Err(UffdOpError::Io(_)) => {
                                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                }
                            }
                            bitmap.set_range(fault.page_index, 1);
                            self.advance_bytes(page_size);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::RetryPendingEvents) => {
                            return ReplayBatchOutcome::RetryPendingEvents;
                        }
                        Err(UffdOpError::ProcessExited) => return ReplayBatchOutcome::Exit,
                        Err(UffdOpError::Io(_)) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            self.advance_bytes(total_bytes);
                            return ReplayBatchOutcome::Progressed;
                        }
                    }
                }
                PageContent::Data => {
                    match ops.copy_pages(fault.aligned_host_addr, &ctx.scratch[..total_bytes]) {
                        Ok(()) => {
                            record_replay_copy(bitmap, ctx.stats, fault.page_index, page_count);
                            self.advance_bytes(total_bytes);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::Partial { bytes }) => {
                            match evaluate_partial_op_pages(bytes, page_size, page_count) {
                                PartialOpOutcome::MarkPages(n) => {
                                    record_replay_copy(bitmap, ctx.stats, fault.page_index, n);
                                    self.advance_bytes(n.saturating_mul(page_size));
                                    return ReplayBatchOutcome::Progressed;
                                }
                                PartialOpOutcome::RetryPendingEvents => {
                                    return ReplayBatchOutcome::RetryPendingEvents;
                                }
                            }
                        }
                        Err(UffdOpError::AlreadyMapped) => {
                            if page_count > 1 {
                                match ops
                                    .copy_pages(fault.aligned_host_addr, &ctx.scratch[..page_size])
                                {
                                    Ok(()) => {
                                        record_replay_copy(bitmap, ctx.stats, fault.page_index, 1);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                    Err(UffdOpError::Partial { bytes }) if bytes >= page_size => {
                                        record_replay_copy(bitmap, ctx.stats, fault.page_index, 1);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                    Err(UffdOpError::AlreadyMapped) => {
                                        bitmap.set_range(fault.page_index, 1);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                    Err(
                                        UffdOpError::RetryPendingEvents
                                        | UffdOpError::Partial { .. },
                                    ) => return ReplayBatchOutcome::RetryPendingEvents,
                                    Err(UffdOpError::ProcessExited) => {
                                        return ReplayBatchOutcome::Exit;
                                    }
                                    Err(UffdOpError::Io(_)) => {
                                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                                        self.advance_bytes(page_size);
                                        return ReplayBatchOutcome::Progressed;
                                    }
                                }
                            }
                            bitmap.set_range(fault.page_index, 1);
                            self.advance_bytes(page_size);
                            return ReplayBatchOutcome::Progressed;
                        }
                        Err(UffdOpError::RetryPendingEvents) => {
                            return ReplayBatchOutcome::RetryPendingEvents;
                        }
                        Err(UffdOpError::ProcessExited) => return ReplayBatchOutcome::Exit,
                        Err(UffdOpError::Io(_)) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            self.advance_bytes(total_bytes);
                            return ReplayBatchOutcome::Progressed;
                        }
                    }
                }
            }
        }

        ReplayBatchOutcome::Completed
    }
}

#[cfg(any(target_os = "linux", test))]
fn record_replay_zero(bitmap: &RegionBitmap, stats: &UffdStats, start_page: usize, pages: usize) {
    bitmap.set_range(start_page, pages);
    let pages_u64 = u64::try_from(pages).unwrap_or(u64::MAX);
    stats.pages_zeroed.fetch_add(pages_u64, Ordering::Relaxed);
    stats
        .replay_pages_zeroed
        .fetch_add(pages_u64, Ordering::Relaxed);
}

#[cfg(any(target_os = "linux", test))]
fn record_replay_copy(bitmap: &RegionBitmap, stats: &UffdStats, start_page: usize, pages: usize) {
    bitmap.set_range(start_page, pages);
    let pages_u64 = u64::try_from(pages).unwrap_or(u64::MAX);
    stats.pages_copied.fetch_add(pages_u64, Ordering::Relaxed);
    stats
        .replay_pages_copied
        .fetch_add(pages_u64, Ordering::Relaxed);
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrainOutcome {
    Drained { control_events: usize },
    Exit,
}

#[cfg(any(target_os = "linux", test))]
fn apply_control_event(msg: UffdMsg, ctx: &FaultContext<'_>, region_unmapped: &mut [bool]) -> bool {
    match msg.event {
        UFFD_EVENT_REMOVE => {
            let start = msg.arg[0];
            let end = msg.arg[1];
            let _ = clear_range(ctx.region_map, ctx.bitmaps, start, end);
            if let Some(removed) = ctx.removed_bitmaps {
                let _ = mark_removed_range(ctx.region_map, removed, start, end);
            }
            ctx.stats.remove_events.fetch_add(1, Ordering::Relaxed);
            true
        }
        UFFD_EVENT_UNMAP => {
            let start = msg.arg[0];
            let end = msg.arg[1];
            let _ = clear_range(ctx.region_map, ctx.bitmaps, start, end);
            for (idx, region) in ctx.region_map.regions().iter().enumerate() {
                if let Some(slot) = region_unmapped.get_mut(idx)
                    && start <= region.base_host_virt_addr
                    && end >= region.end_host_virt_addr()
                {
                    *slot = true;
                }
            }
            !region_unmapped.iter().all(|&unmapped| unmapped)
        }
        _ => true,
    }
}

/// Event-loop dispatcher that drains `UFFD_EVENT_REMOVE` / `UFFD_EVENT_UNMAP`
/// ahead of pending page faults, defers/retries faults that hit kernel
/// `EAGAIN` (`mmap_changing > 0`), and optionally drives background working-set
/// replay prefetch strictly preempted by foreground demand faults.
#[cfg(any(target_os = "linux", test))]
struct UffdEventDispatcher {
    region_unmapped: Vec<bool>,
    pending_faults: VecDeque<PendingFault>,
    replay: Option<WorkingSetReplayCursor>,
}

#[cfg(any(target_os = "linux", test))]
impl UffdEventDispatcher {
    #[cfg(test)]
    fn new(region_count: usize) -> Self {
        Self::with_replay(region_count, None)
    }

    fn with_replay(region_count: usize, replay_plan: Option<WorkingSetReplayPlan>) -> Self {
        let replay = replay_plan
            .filter(|plan| !plan.is_empty())
            .map(WorkingSetReplayCursor::new);
        Self {
            region_unmapped: vec![false; region_count],
            pending_faults: VecDeque::new(),
            replay,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn has_pending_faults(&self) -> bool {
        !self.pending_faults.is_empty()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn has_remaining_replay(&self) -> bool {
        self.replay
            .as_ref()
            .is_some_and(WorkingSetReplayCursor::has_remaining)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn replay_waiting_for_cache(&self) -> bool {
        self.replay
            .as_ref()
            .is_some_and(WorkingSetReplayCursor::is_waiting_for_cache)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn clear_replay_cache_wait(&mut self) {
        if let Some(replay) = self.replay.as_mut() {
            replay.clear_waiting_for_cache();
        }
    }

    #[cfg(test)]
    fn front_idle_retries(&self) -> u16 {
        self.pending_faults
            .front()
            .map_or(0, |fault| fault.fsm.idle_retries)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn front_should_yield_fast(&self, fast_limit: u16) -> bool {
        self.pending_faults
            .front()
            .is_some_and(|fault| fault.fsm.should_yield_fast(fast_limit))
    }

    fn drain_available<R>(
        &mut self,
        read_msg: &mut R,
        ctx: &FaultContext<'_>,
        shutdown: &AtomicBool,
    ) -> DrainOutcome
    where
        R: FnMut() -> io::Result<UffdReadStatus>,
    {
        let mut control_events = 0_usize;
        while !shutdown.load(Ordering::Acquire) {
            match read_msg() {
                Ok(UffdReadStatus::Message(msg)) => {
                    if msg.event == UFFD_EVENT_PAGEFAULT {
                        self.pending_faults.push_back(PendingFault {
                            addr: msg.arg[1],
                            fsm: UffdFaultState::new(
                                MAX_EAGAIN_IDLE_RETRIES,
                                MAX_EAGAIN_TOTAL_RETRIES,
                                MAX_TRANSIENT_IO_RETRIES,
                            ),
                        });
                    } else {
                        if matches!(msg.event, UFFD_EVENT_REMOVE | UFFD_EVENT_UNMAP) {
                            control_events += 1;
                        }
                        if !apply_control_event(msg, ctx, &mut self.region_unmapped) {
                            return DrainOutcome::Exit;
                        }
                    }
                }
                Ok(UffdReadStatus::WouldBlock) => break,
                Ok(UffdReadStatus::Eof) => return DrainOutcome::Exit,
                Err(_) => {
                    ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                    return DrainOutcome::Exit;
                }
            }
        }
        DrainOutcome::Drained { control_events }
    }

    #[allow(clippy::too_many_lines)]
    fn step<R, O>(
        &mut self,
        mut read_msg: R,
        ctx: &mut FaultContext<'_>,
        ops: &mut O,
        shutdown: &AtomicBool,
    ) -> DispatchStep
    where
        R: FnMut() -> io::Result<UffdReadStatus>,
        O: UffdOps,
    {
        if matches!(
            self.drain_available(&mut read_msg, ctx, shutdown),
            DrainOutcome::Exit
        ) {
            return DispatchStep::Exit;
        }

        let mut replay_was_active = false;

        while !shutdown.load(Ordering::Acquire) {
            let replay_state = if !self.has_remaining_replay() {
                UffdReplayQueueState::Exhausted
            } else if self.replay_waiting_for_cache() {
                UffdReplayQueueState::WaitingForCache {
                    prefetch_active: ctx.source.is_prefetch_active(),
                }
            } else {
                UffdReplayQueueState::Ready
            };
            let action =
                evaluate_uffd_replay_schedule(!self.pending_faults.is_empty(), replay_state);

            match action {
                UffdReplayScheduleAction::ServiceDemandFault => {
                    if replay_was_active {
                        ctx.stats.replay_preemptions.fetch_add(1, Ordering::Relaxed);
                        replay_was_active = false;
                    }
                    let Some(mut fault) = self.pending_faults.pop_front() else {
                        continue;
                    };

                    let event = match resolve_fault_in_context(ctx, ops, fault.addr) {
                        Ok(_) => UffdFaultEvent::Resolved,
                        Err(UffdError::ProcessExited) => UffdFaultEvent::ProcessExited,
                        Err(UffdError::RetryPendingEvents) => {
                            let control_events_drained =
                                match self.drain_available(&mut read_msg, ctx, shutdown) {
                                    DrainOutcome::Exit => return DispatchStep::Exit,
                                    DrainOutcome::Drained { control_events } => control_events,
                                };
                            UffdFaultEvent::RetryPendingEvents {
                                control_events_drained,
                            }
                        }
                        Err(UffdError::Io(ref err)) => UffdFaultEvent::IoError {
                            transient: is_transient_io_error(err),
                        },
                        Err(_) => UffdFaultEvent::UnrecoverableError,
                    };

                    let Ok(outcome) = UffdFaultFsm::step(&fault.fsm, &event) else {
                        return DispatchStep::Exit;
                    };
                    mabox_core::invariant!(
                        UffdFaultFsm::check_invariants(&outcome.state).is_ok(),
                        "uffd fault FSM violated retry/abort invariants"
                    );
                    fault.fsm = outcome.state;
                    for effect in outcome.effects {
                        match effect {
                            UffdFaultEffect::CompleteFault => {}
                            UffdFaultEffect::RequeueFrontAndContinue => {
                                self.pending_faults.push_front(fault);
                            }
                            UffdFaultEffect::RequeueFrontAndWait => {
                                self.pending_faults.push_front(fault);
                                return DispatchStep::WaitForEvents;
                            }
                            UffdFaultEffect::RecordExhaustedAndExit => {
                                ctx.stats.faults_total.fetch_add(1, Ordering::Relaxed);
                                ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                                // Fail fast and close the UFFD descriptor rather than silently
                                // dropping the fault and wedging the guest vCPU forever.
                                return DispatchStep::Exit;
                            }
                            UffdFaultEffect::ExitDispatcher => return DispatchStep::Exit,
                        }
                    }

                    // Drain newly arrived demand faults or control events after
                    // every resolved fault so demand faults keep strict priority.
                    if matches!(
                        self.drain_available(&mut read_msg, ctx, shutdown),
                        DrainOutcome::Exit
                    ) {
                        return DispatchStep::Exit;
                    }
                }
                UffdReplayScheduleAction::AdvanceReplayBatch => {
                    // Always re-drain right before touching a replay batch so
                    // any just-arrived demand fault preempts immediately.
                    if matches!(
                        self.drain_available(&mut read_msg, ctx, shutdown),
                        DrainOutcome::Exit
                    ) {
                        return DispatchStep::Exit;
                    }
                    if !self.pending_faults.is_empty() {
                        replay_was_active = true;
                        continue;
                    }
                    let Some(replay) = self.replay.as_mut() else {
                        return DispatchStep::Continue;
                    };
                    replay_was_active = true;
                    match replay.step_one_batch(ctx, ops) {
                        ReplayBatchOutcome::Progressed => {
                            if matches!(
                                self.drain_available(&mut read_msg, ctx, shutdown),
                                DrainOutcome::Exit
                            ) {
                                return DispatchStep::Exit;
                            }
                        }
                        ReplayBatchOutcome::WaitingForCache => {
                            return DispatchStep::WaitForCache;
                        }
                        ReplayBatchOutcome::RetryPendingEvents => {
                            match self.drain_available(&mut read_msg, ctx, shutdown) {
                                DrainOutcome::Exit => return DispatchStep::Exit,
                                DrainOutcome::Drained { control_events } if control_events > 0 => {}
                                DrainOutcome::Drained { .. } => {
                                    return DispatchStep::WaitForEvents;
                                }
                            }
                        }
                        ReplayBatchOutcome::Completed => {
                            self.replay = None;
                            replay_was_active = false;
                        }
                        ReplayBatchOutcome::Exit => return DispatchStep::Exit,
                    }
                }
                UffdReplayScheduleAction::WaitForCacheWarmup => {
                    return DispatchStep::WaitForCache;
                }
                UffdReplayScheduleAction::IdlePoll => {
                    match self.drain_available(&mut read_msg, ctx, shutdown) {
                        DrainOutcome::Exit => return DispatchStep::Exit,
                        DrainOutcome::Drained { .. } if !self.pending_faults.is_empty() => {}
                        DrainOutcome::Drained { .. } => return DispatchStep::Continue,
                    }
                }
            }
        }

        DispatchStep::Continue
    }
}

/// Dispatches one decoded `UffdMsg` against the cross-platform fault state.
///
/// Returns `true` to keep serving events, or `false` when the guest exited or
/// all guest regions were unmapped.
#[cfg(test)]
fn dispatch_uffd_msg<O: UffdOps>(
    msg: UffdMsg,
    ctx: &mut FaultContext<'_>,
    ops: &mut O,
    region_unmapped: &mut [bool],
) -> bool {
    match msg.event {
        UFFD_EVENT_PAGEFAULT => {
            let fault_addr = msg.arg[1];
            !matches!(
                resolve_fault_in_context(ctx, ops, fault_addr),
                Err(UffdError::ProcessExited)
            )
        }
        _ => apply_control_event(msg, ctx, region_unmapped),
    }
}

/// Configuration for [`UffdMemoryServer`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UffdServerConfig {
    /// Contiguous pages to prefetch per page fault (clamped to `1..=64`).
    pub prefetch_pages: usize,
    /// Maximum duration to wait for Firecracker's UDS connection and handshake.
    pub handshake_timeout: Duration,
    /// `poll(2)` timeout slice used to observe shutdown requests promptly.
    pub poll_interval: Duration,
}

impl Default for UffdServerConfig {
    fn default() -> Self {
        Self {
            prefetch_pages: DEFAULT_PREFETCH_PAGES,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }
}

impl UffdServerConfig {
    /// Returns [`Self::prefetch_pages`] clamped to `1..=MAX_PREFETCH_PAGES`.
    #[must_use]
    pub fn clamped_prefetch_pages(&self) -> usize {
        self.prefetch_pages.clamp(1, MAX_PREFETCH_PAGES)
    }
}

/// Returns `true` if the host kernel permits creating a `userfaultfd` descriptor
/// for Firecracker lazy memory serving.
///
/// On Linux, probes `SYS_userfaultfd` with `O_CLOEXEC | O_NONBLOCK` and closes
/// the descriptor immediately on success. On non-Linux targets, always returns
/// `false`.
#[must_use]
pub fn is_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::probe_userfaultfd()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Running handle to a spawned [`UffdMemoryServer`].
///
/// Dropping the handle shuts down the background thread cleanly and removes the
/// bound Unix socket path so neither threads nor socket files leak.
#[derive(Debug)]
pub struct UffdServerHandle {
    socket_path: PathBuf,
    stats: Arc<UffdStats>,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl UffdServerHandle {
    /// Returns the Unix domain socket path bound for Firecracker's UFFD handshake.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Updates the tracked UDS path after the owning sandbox directory is
    /// atomically moved into a generation-scoped reaping tombstone (`Issue #350`),
    /// preventing asynchronous shutdown from unlinking a newer generation's socket.
    pub fn relocate_socket_path(&mut self, new_path: PathBuf) {
        self.socket_path = new_path;
    }

    /// Captures a point-in-time snapshot of the server's atomic counters.
    #[must_use]
    pub fn stats(&self) -> UffdStatsSnapshot {
        self.stats.snapshot()
    }

    /// Signals the server thread to stop, joins it, and cleans up the socket path.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for UffdServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Firecracker `userfaultfd` lazy-memory page-fault server launcher.
#[derive(Debug)]
pub struct UffdMemoryServer;

impl UffdMemoryServer {
    /// Binds `socket_path` and spawns the background `mabox-uffd` fault-handler thread.
    ///
    /// On Linux, the Unix socket listener is bound synchronously before returning
    /// `Ok(UffdServerHandle)` so Firecracker can immediately connect without any
    /// startup race.
    ///
    /// # Errors
    ///
    /// Returns [`UffdError::UnsupportedPlatform`] on non-Linux targets, or
    /// [`UffdError::Io`] on Linux if socket cleanup, binding, or thread spawn fails.
    pub fn spawn(
        socket_path: impl Into<PathBuf>,
        source: Arc<dyn PageSource>,
        config: UffdServerConfig,
    ) -> Result<UffdServerHandle, UffdError> {
        Self::spawn_with_options(
            socket_path,
            source,
            config,
            UffdWorkingSetOptions::default(),
        )
    }

    /// Binds `socket_path` and spawns the background `mabox-uffd` fault-handler
    /// thread with optional working-set access recording and/or directed
    /// working-set proactive replay prefetch.
    ///
    /// # Errors
    ///
    /// Returns [`UffdError::UnsupportedPlatform`] on non-Linux targets, or
    /// [`UffdError::Io`] on Linux if socket cleanup, binding, or thread spawn fails.
    pub fn spawn_with_options(
        socket_path: impl Into<PathBuf>,
        source: Arc<dyn PageSource>,
        config: UffdServerConfig,
        working_set: UffdWorkingSetOptions,
    ) -> Result<UffdServerHandle, UffdError> {
        #[cfg(target_os = "linux")]
        {
            linux::spawn_server(socket_path.into(), source, config, working_set)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (socket_path.into(), source, config, working_set);
            Err(UffdError::UnsupportedPlatform)
        }
    }
}

/// Errors returned by `mabox-uffd` validation, fault resolution, and server startup.
#[derive(Debug)]
pub enum UffdError {
    /// `userfaultfd` is only available on Linux.
    UnsupportedPlatform,
    /// Firecracker sent an empty guest region mapping list.
    EmptyMappings,
    /// A guest region declared `size == 0`.
    ZeroSizeRegion { index: usize },
    /// A guest region field was not aligned to its effective page size.
    UnalignedAddress {
        index: usize,
        field: &'static str,
        value: u64,
        page_size: usize,
    },
    /// Address or offset arithmetic overflowed `u64` / `usize`.
    AddressOverflow { index: usize },
    /// Two guest regions overlapped in host virtual address space.
    OverlappingRegions { prev_end: u64, next_start: u64 },
    /// Failed to deserialize Firecracker's JSON region mappings.
    InvalidMappingsJson(serde_json::Error),
    /// Firecracker's UFFD UDS handshake was malformed or timed out.
    InvalidHandshake(String),
    /// Region bitmaps slice did not match the region map dimensions.
    BitmapMismatch {
        region_index: usize,
        expected_pages: usize,
        actual_pages: usize,
    },
    /// Faulting address did not fall within any registered guest memory region.
    UnmappedFault { addr: u64 },
    /// Fault resolution was deferred because `UFFD_EVENT_REMOVE` /
    /// `UFFD_EVENT_UNMAP` is pending (`mmap_changing > 0`); caller must drain
    /// control events and retry.
    RetryPendingEvents,
    /// Target guest process exited while serving a fault.
    ProcessExited,
    /// Underlying OS or storage I/O error.
    Io(io::Error),
}

impl fmt::Display for UffdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                f.write_str("userfaultfd memory server is only supported on Linux")
            }
            Self::EmptyMappings => f.write_str("guest region mappings must not be empty"),
            Self::ZeroSizeRegion { index } => {
                write!(f, "guest memory region {index} has zero size")
            }
            Self::UnalignedAddress {
                index,
                field,
                value,
                page_size,
            } => write!(
                f,
                "guest memory region {index} field {field} (0x{value:x}) is not aligned to page size {page_size}"
            ),
            Self::AddressOverflow { index } => {
                write!(f, "guest memory region {index} address range overflows")
            }
            Self::OverlappingRegions {
                prev_end,
                next_start,
            } => write!(
                f,
                "guest memory regions overlap: previous end 0x{prev_end:x} > next start 0x{next_start:x}"
            ),
            Self::InvalidMappingsJson(err) => {
                write!(f, "invalid Firecracker UFFD mappings JSON: {err}")
            }
            Self::InvalidHandshake(reason) => {
                write!(f, "invalid Firecracker UFFD handshake: {reason}")
            }
            Self::BitmapMismatch {
                region_index,
                expected_pages,
                actual_pages,
            } => write!(
                f,
                "region {region_index} bitmap mismatch: expected at least {expected_pages} pages, got {actual_pages}"
            ),
            Self::UnmappedFault { addr } => {
                write!(f, "page fault at unmapped host virtual address 0x{addr:x}")
            }
            Self::RetryPendingEvents => {
                f.write_str("page fault deferred pending UFFD control events")
            }
            Self::ProcessExited => f.write_str("guest process exited"),
            Self::Io(err) => write!(f, "uffd I/O error: {err}"),
        }
    }
}

impl std::error::Error for UffdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidMappingsJson(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, IoSliceMut};
    use std::mem::size_of;
    use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use nix::errno::Errno;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

    use super::{
        DispatchStep, FaultContext, PageSource, RegionBitmap, UFFDIO_COPY_RAW, UFFDIO_WAKE_RAW,
        UFFDIO_ZEROPAGE_RAW, UffdError, UffdEventDispatcher, UffdMsg, UffdOpError, UffdOps,
        UffdReadStatus, UffdRegionMap, UffdServerConfig, UffdServerHandle, UffdStats,
        UffdWorkingSetOptions, UffdioCopy, UffdioRange, UffdioZeropage, WorkingSetReplayPlan,
    };

    const HANDSHAKE_BUFFER_BYTES: usize = 64 * 1024;
    const FAST_EAGAIN_YIELD_RETRIES: u16 = 8;
    const EAGAIN_RETRY_POLL_INTERVAL: Duration = Duration::from_millis(1);

    #[allow(
        clippy::cast_lossless,
        clippy::cast_possible_wrap,
        clippy::unnecessary_cast
    )]
    const fn ioctl_request(raw: u32) -> libc::Ioctl {
        raw as libc::Ioctl
    }

    const UFFDIO_WAKE: libc::Ioctl = ioctl_request(UFFDIO_WAKE_RAW);
    const UFFDIO_COPY: libc::Ioctl = ioctl_request(UFFDIO_COPY_RAW);
    const UFFDIO_ZEROPAGE: libc::Ioctl = ioctl_request(UFFDIO_ZEROPAGE_RAW);

    enum HandshakeStep<T> {
        Ready(T),
        Shutdown,
        Failed,
    }

    struct SocketCleanupGuard<'a>(&'a Path);

    impl Drop for SocketCleanupGuard<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }

    struct LinuxUffdOps<'a> {
        fd: BorrowedFd<'a>,
    }

    impl UffdOps for LinuxUffdOps<'_> {
        fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
            uffdio_copy(self.fd, dst, data)
        }

        fn zero_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
            uffdio_zeropage(self.fd, dst, len)
        }

        fn wake_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
            uffdio_wake(self.fd, dst, len)
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn probe_userfaultfd() -> bool {
        let flags = libc::c_long::from(libc::O_CLOEXEC | libc::O_NONBLOCK);
        // SAFETY: `SYS_userfaultfd` takes one `flags` integer argument and
        // returns either a freshly created file descriptor (`>= 0`) or `-1`.
        let res = unsafe { libc::syscall(libc::SYS_userfaultfd, flags) };
        if res < 0 {
            return false;
        }
        if let Ok(raw_fd) = RawFd::try_from(res) {
            drop(from_raw_fd(raw_fd));
        }
        true
    }

    #[allow(unsafe_code)]
    fn from_raw_fd(raw_fd: RawFd) -> Option<OwnedFd> {
        if raw_fd < 0 {
            return None;
        }
        // SAFETY: Only invoked with file descriptors newly produced by the
        // Linux kernel (`SYS_userfaultfd` or `recvmsg` `SCM_RIGHTS`) that are
        // uniquely owned by this process and not managed elsewhere.
        Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }

    #[allow(unsafe_code)]
    fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
        let raw_fd = fd.as_raw_fd();
        // SAFETY: `raw_fd` is borrowed from a live `BorrowedFd` for this call;
        // `F_GETFL` takes no additional variadic arguments.
        let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if (flags & libc::O_NONBLOCK) != 0 {
            return Ok(());
        }
        // SAFETY: `raw_fd` is a valid open descriptor and `F_SETFL` takes the
        // updated `c_int` status flags bitmask.
        let rc = unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn read_uffd_msg(fd: BorrowedFd<'_>) -> io::Result<UffdReadStatus> {
        let mut msg = UffdMsg::default();
        let expected = size_of::<UffdMsg>();
        loop {
            // SAFETY: `fd` is a valid open `userfaultfd` descriptor, `msg` is a
            // `#[repr(C)]` plain-old-data struct of `expected` bytes with every
            // bit pattern valid, and `&raw mut msg` points to `expected` writable
            // bytes for the duration of the syscall.
            let rc = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    (&raw mut msg).cast::<libc::c_void>(),
                    expected,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(UffdReadStatus::WouldBlock);
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(UffdReadStatus::Eof);
            }
            let read_bytes = usize::try_from(rc).unwrap_or(0);
            if read_bytes != expected {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short userfaultfd read: expected {expected} bytes, got {read_bytes}"),
                ));
            }
            return Ok(UffdReadStatus::Message(msg));
        }
    }

    #[allow(unsafe_code)]
    fn uffdio_copy(fd: BorrowedFd<'_>, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
        let len = u64::try_from(data.len()).map_err(|_| {
            UffdOpError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UFFDIO_COPY length exceeds u64",
            ))
        })?;
        let src = u64::try_from(data.as_ptr().addr()).map_err(|_| {
            UffdOpError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UFFDIO_COPY source pointer exceeds u64",
            ))
        })?;
        let mut arg = UffdioCopy {
            dst,
            src,
            len,
            mode: 0,
            copy: 0,
        };
        loop {
            arg.copy = 0;
            // SAFETY: `fd` is a valid open `userfaultfd` descriptor, `arg` is a
            // properly aligned `#[repr(C)]` `uffdio_copy` struct whose `src`
            // points to valid readable memory of `len` bytes for the duration of
            // the `UFFDIO_COPY` ioctl.
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_COPY, &raw mut arg) };
            if rc == 0 {
                if u64::try_from(arg.copy).ok() == Some(len) {
                    return Ok(());
                }
                if arg.copy > 0
                    && let Ok(bytes) = usize::try_from(arg.copy)
                {
                    return Err(UffdOpError::Partial { bytes });
                }
                return Err(UffdOpError::AlreadyMapped);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            match err.raw_os_error() {
                Some(libc::EEXIST) => {
                    if arg.copy > 0
                        && let Ok(bytes) = usize::try_from(arg.copy)
                    {
                        return Err(UffdOpError::Partial { bytes });
                    }
                    return Err(UffdOpError::AlreadyMapped);
                }
                Some(libc::ENOENT | libc::ESRCH) => return Err(UffdOpError::ProcessExited),
                Some(libc::EAGAIN) => {
                    if arg.copy > 0
                        && let Ok(bytes) = usize::try_from(arg.copy)
                    {
                        return Err(UffdOpError::Partial { bytes });
                    }
                    // `mmap_changing > 0` blocks `UFFDIO_COPY` until our own
                    // event loop drains pending `UFFD_EVENT_REMOVE`/`UNMAP`
                    // messages from `fd`. Return immediately so the loop drains
                    // and re-plans the fault instead of spinning here.
                    return Err(UffdOpError::RetryPendingEvents);
                }
                _ => return Err(UffdOpError::Io(err)),
            }
        }
    }

    #[allow(unsafe_code)]
    fn uffdio_zeropage(fd: BorrowedFd<'_>, dst: u64, len: usize) -> Result<(), UffdOpError> {
        let len_u64 = u64::try_from(len).map_err(|_| {
            UffdOpError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UFFDIO_ZEROPAGE length exceeds u64",
            ))
        })?;
        let mut arg = UffdioZeropage {
            range: UffdioRange {
                start: dst,
                len: len_u64,
            },
            mode: 0,
            zeropage: 0,
        };
        loop {
            arg.zeropage = 0;
            // SAFETY: `fd` is a valid open `userfaultfd` descriptor and `arg` is
            // a valid `#[repr(C)]` `uffdio_zeropage` struct passed to
            // `UFFDIO_ZEROPAGE`.
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_ZEROPAGE, &raw mut arg) };
            if rc == 0 {
                if u64::try_from(arg.zeropage).ok() == Some(len_u64) {
                    return Ok(());
                }
                if arg.zeropage > 0
                    && let Ok(bytes) = usize::try_from(arg.zeropage)
                {
                    return Err(UffdOpError::Partial { bytes });
                }
                return Err(UffdOpError::AlreadyMapped);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            match err.raw_os_error() {
                Some(libc::EEXIST) => {
                    if arg.zeropage > 0
                        && let Ok(bytes) = usize::try_from(arg.zeropage)
                    {
                        return Err(UffdOpError::Partial { bytes });
                    }
                    return Err(UffdOpError::AlreadyMapped);
                }
                Some(libc::ENOENT | libc::ESRCH) => return Err(UffdOpError::ProcessExited),
                Some(libc::EAGAIN) => {
                    if arg.zeropage > 0
                        && let Ok(bytes) = usize::try_from(arg.zeropage)
                    {
                        return Err(UffdOpError::Partial { bytes });
                    }
                    return Err(UffdOpError::RetryPendingEvents);
                }
                _ => return Err(UffdOpError::Io(err)),
            }
        }
    }

    #[allow(unsafe_code)]
    fn uffdio_wake(fd: BorrowedFd<'_>, dst: u64, len: usize) -> Result<(), UffdOpError> {
        let len_u64 = u64::try_from(len).map_err(|_| {
            UffdOpError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UFFDIO_WAKE length exceeds u64",
            ))
        })?;
        let mut range = UffdioRange {
            start: dst,
            len: len_u64,
        };
        loop {
            // SAFETY: `fd` is a valid open `userfaultfd` descriptor and `range`
            // is a valid `#[repr(C)]` `uffdio_range` struct passed to
            // `UFFDIO_WAKE`.
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_WAKE, &raw mut range) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            match err.raw_os_error() {
                Some(libc::ENOENT | libc::ESRCH) => return Err(UffdOpError::ProcessExited),
                _ => return Err(UffdOpError::Io(err)),
            }
        }
    }

    pub(super) fn spawn_server(
        socket_path: PathBuf,
        source: Arc<dyn PageSource>,
        config: UffdServerConfig,
        working_set: UffdWorkingSetOptions,
    ) -> Result<UffdServerHandle, UffdError> {
        match std::fs::remove_file(&socket_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(UffdError::Io(err)),
        }

        let listener = UnixListener::bind(&socket_path).map_err(UffdError::Io)?;
        if let Err(err) = listener.set_nonblocking(true) {
            let _ = std::fs::remove_file(&socket_path);
            return Err(UffdError::Io(err));
        }

        let stats = Arc::new(UffdStats::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_socket_path = socket_path.clone();
        let thread_stats = Arc::clone(&stats);
        let thread_shutdown = Arc::clone(&shutdown);

        let join_handle = thread::Builder::new()
            .name("mabox-uffd".to_owned())
            .spawn(move || {
                run_server_thread(
                    &listener,
                    &thread_socket_path,
                    source.as_ref(),
                    config,
                    working_set,
                    &thread_stats,
                    &thread_shutdown,
                );
            })
            .map_err(|err| {
                let _ = std::fs::remove_file(&socket_path);
                UffdError::Io(err)
            })?;

        Ok(UffdServerHandle {
            socket_path,
            stats,
            shutdown,
            join_handle: Some(join_handle),
        })
    }

    fn poll_step(poll_interval: Duration) -> Duration {
        poll_interval.max(Duration::from_millis(1))
    }

    fn run_server_thread(
        listener: &UnixListener,
        socket_path: &Path,
        source: &dyn PageSource,
        config: UffdServerConfig,
        working_set: UffdWorkingSetOptions,
        stats: &UffdStats,
        shutdown: &AtomicBool,
    ) {
        let _cleanup = SocketCleanupGuard(socket_path);
        let deadline = Instant::now() + config.handshake_timeout;
        let step = poll_step(config.poll_interval);

        let stream = match wait_for_connection(listener, deadline, step, shutdown) {
            HandshakeStep::Ready(stream) => stream,
            HandshakeStep::Shutdown => return,
            HandshakeStep::Failed => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };

        let (region_map, uffd_fd) = match receive_handshake(&stream, deadline, step, shutdown) {
            HandshakeStep::Ready(pair) => pair,
            HandshakeStep::Shutdown => return,
            HandshakeStep::Failed => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        drop(stream);

        if set_nonblocking(uffd_fd.as_fd()).is_err() {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let bitmaps = RegionBitmap::for_regions(&region_map);
        let removed_bitmaps = RegionBitmap::for_regions(&region_map);
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &region_map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source,
            stats,
            recorder: working_set.recorder.as_deref(),
            max_batch_pages: config.clamped_prefetch_pages(),
            scratch: &mut scratch,
        };
        let poll_timeout = PollTimeout::try_from(step).unwrap_or(PollTimeout::MAX);
        run_event_loop(
            uffd_fd.as_fd(),
            &mut ctx,
            working_set.replay_plan,
            poll_timeout,
            shutdown,
        );
    }

    fn run_event_loop(
        uffd_fd: BorrowedFd<'_>,
        ctx: &mut FaultContext<'_>,
        replay_plan: Option<WorkingSetReplayPlan>,
        poll_timeout: PollTimeout,
        shutdown: &AtomicBool,
    ) {
        let mut dispatcher = UffdEventDispatcher::with_replay(ctx.region_map.len(), replay_plan);
        let mut ops = LinuxUffdOps { fd: uffd_fd };
        let retry_poll_timeout =
            PollTimeout::try_from(EAGAIN_RETRY_POLL_INTERVAL).unwrap_or(PollTimeout::MAX);

        // Kick off initial replay work immediately when a replay plan is present
        // rather than waiting a full idle `poll_timeout` before mapping cached hot pages.
        if dispatcher.has_remaining_replay()
            && matches!(
                dispatcher.step(|| read_uffd_msg(uffd_fd), ctx, &mut ops, shutdown),
                DispatchStep::Exit
            )
        {
            return;
        }

        while !shutdown.load(Ordering::Acquire) {
            if dispatcher.has_pending_faults() {
                if dispatcher.front_should_yield_fast(FAST_EAGAIN_YIELD_RETRIES) {
                    thread::yield_now();
                } else {
                    let mut pollfds = [PollFd::new(uffd_fd, PollFlags::POLLIN)];
                    match poll(&mut pollfds, retry_poll_timeout) {
                        Ok(_) | Err(Errno::EINTR) => {}
                        Err(_) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                    let revents = pollfds[0].revents().unwrap_or(PollFlags::empty());
                    if !revents.contains(PollFlags::POLLIN)
                        && revents.intersects(
                            PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL,
                        )
                    {
                        break;
                    }
                }
                match dispatcher.step(|| read_uffd_msg(uffd_fd), ctx, &mut ops, shutdown) {
                    DispatchStep::Continue
                    | DispatchStep::WaitForEvents
                    | DispatchStep::WaitForCache => continue,
                    DispatchStep::Exit => break,
                }
            }

            let active_poll_timeout = if dispatcher.has_remaining_replay() {
                retry_poll_timeout
            } else {
                poll_timeout
            };
            let mut pollfds = [PollFd::new(uffd_fd, PollFlags::POLLIN)];
            let ready = match poll(&mut pollfds, active_poll_timeout) {
                Ok(n) => n,
                Err(Errno::EINTR) => continue,
                Err(_) => {
                    ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            };
            if ready == 0 {
                if dispatcher.has_remaining_replay() {
                    dispatcher.clear_replay_cache_wait();
                    if matches!(
                        dispatcher.step(|| read_uffd_msg(uffd_fd), ctx, &mut ops, shutdown),
                        DispatchStep::Exit
                    ) {
                        break;
                    }
                }
                continue;
            }

            let revents = pollfds[0].revents().unwrap_or(PollFlags::empty());
            if revents.contains(PollFlags::POLLIN) {
                dispatcher.clear_replay_cache_wait();
                if matches!(
                    dispatcher.step(|| read_uffd_msg(uffd_fd), ctx, &mut ops, shutdown),
                    DispatchStep::Exit
                ) {
                    break;
                }
            }

            if revents.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) {
                break;
            }
        }
    }

    fn wait_for_connection(
        listener: &UnixListener,
        deadline: Instant,
        step: Duration,
        shutdown: &AtomicBool,
    ) -> HandshakeStep<UnixStream> {
        loop {
            if shutdown.load(Ordering::Acquire) {
                return HandshakeStep::Shutdown;
            }
            let now = Instant::now();
            if now >= deadline {
                return HandshakeStep::Failed;
            }
            let wait = deadline.saturating_duration_since(now).min(step);
            let timeout = PollTimeout::try_from(wait).unwrap_or(PollTimeout::MAX);
            let mut pollfds = [PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
            match poll(&mut pollfds, timeout) {
                Ok(0) | Err(Errno::EINTR) => {}
                Ok(_) => match listener.accept() {
                    Ok((stream, _)) => return HandshakeStep::Ready(stream),
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return HandshakeStep::Failed,
                },
                Err(_) => return HandshakeStep::Failed,
            }
        }
    }

    fn receive_handshake(
        stream: &UnixStream,
        deadline: Instant,
        step: Duration,
        shutdown: &AtomicBool,
    ) -> HandshakeStep<(UffdRegionMap, OwnedFd)> {
        loop {
            if shutdown.load(Ordering::Acquire) {
                return HandshakeStep::Shutdown;
            }
            let now = Instant::now();
            if now >= deadline {
                return HandshakeStep::Failed;
            }
            let wait = deadline.saturating_duration_since(now).min(step);
            let timeout = PollTimeout::try_from(wait).unwrap_or(PollTimeout::MAX);
            let mut pollfds = [PollFd::new(stream.as_fd(), PollFlags::POLLIN)];
            match poll(&mut pollfds, timeout) {
                Ok(0) | Err(Errno::EINTR) => {}
                Ok(_) => {
                    let revents = pollfds[0].revents().unwrap_or(PollFlags::empty());
                    if revents.contains(PollFlags::POLLIN) {
                        break;
                    }
                    if revents
                        .intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL)
                    {
                        return HandshakeStep::Failed;
                    }
                }
                Err(_) => return HandshakeStep::Failed,
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return HandshakeStep::Failed;
        }
        let _ = stream.set_read_timeout(Some(remaining));

        let mut payload = vec![0_u8; HANDSHAKE_BUFFER_BYTES];
        let mut cmsg_buf = nix::cmsg_space!([RawFd; 4]);
        let (bytes_read, received_fds) = loop {
            let mut iov = [IoSliceMut::new(&mut payload)];
            match recvmsg::<()>(
                stream.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::MSG_CMSG_CLOEXEC,
            ) {
                Ok(msg) => {
                    let mut fds = Vec::new();
                    let Ok(cmsgs) = msg.cmsgs() else {
                        return HandshakeStep::Failed;
                    };
                    for cmsg in cmsgs {
                        if let ControlMessageOwned::ScmRights(raw_fds) = cmsg {
                            for raw_fd in raw_fds {
                                if let Some(owned) = from_raw_fd(raw_fd) {
                                    fds.push(owned);
                                }
                            }
                        }
                    }
                    break (msg.bytes, fds);
                }
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) if Instant::now() < deadline => {
                    thread::yield_now();
                }
                Err(_) => return HandshakeStep::Failed,
            }
        };

        if bytes_read == 0 {
            eprintln!("mabox-uffd handshake failed: peer closed before sending mappings");
            return HandshakeStep::Failed;
        }
        let Some(uffd_fd) = received_fds.into_iter().next() else {
            eprintln!("mabox-uffd handshake failed: missing SCM_RIGHTS userfaultfd descriptor");
            return HandshakeStep::Failed;
        };
        let region_map = match UffdRegionMap::parse_mappings_json(&payload[..bytes_read]) {
            Ok(map) => map,
            Err(err) => {
                eprintln!(
                    "mabox-uffd handshake failed: invalid mappings JSON ({err}) payload={}",
                    String::from_utf8_lossy(&payload[..bytes_read])
                );
                return HandshakeStep::Failed;
            }
        };
        HandshakeStep::Ready((region_map, uffd_fd))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io;
    use std::mem::size_of;
    use std::rc::Rc;
    #[cfg(not(target_os = "linux"))]
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[cfg(not(target_os = "linux"))]
    use super::UffdMemoryServer;
    use super::{
        DEFAULT_PAGE_SIZE, DispatchStep, FaultContext, FaultResolution, GuestRegionUffdMapping,
        MAX_EAGAIN_IDLE_RETRIES, MAX_PREFETCH_PAGES, PageContent, PageSource, RegionBitmap,
        ResolvedFault, UFFD_EVENT_PAGEFAULT, UFFD_EVENT_REMOVE, UFFD_EVENT_UNMAP, UFFDIO_COPY_RAW,
        UFFDIO_WAKE_RAW, UFFDIO_ZEROPAGE_RAW, UffdError, UffdEventDispatcher, UffdMsg, UffdOpError,
        UffdOps, UffdReadStatus, UffdRegionMap, UffdServerConfig, UffdStats, UffdioCopy,
        UffdioRange, UffdioZeropage, clear_range, dispatch_uffd_msg, is_supported,
        plan_fault_batch, resolve_fault_with_ops,
    };

    const BASE_A: u64 = 0x7000_0000_0000;
    const BASE_B: u64 = 0x7000_1000_0000;

    /// Deterministic PRNG (`xorshift64*`) page content generator.
    fn fill_prng_bytes(seed: u64, offset: u64, buf: &mut [u8]) {
        let mut state = seed ^ offset.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA076_1D64_78BD_642F;
        if state == 0 {
            state = 0xDEAD_BEEF_CAFE_BABE;
        }
        for (i, byte) in buf.iter_mut().enumerate() {
            let pos = offset.wrapping_add(u64::try_from(i).unwrap_or(0));
            state ^= pos.rotate_left(17);
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let mixed = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            *byte = u8::try_from(mixed & 0xFF).unwrap_or(0);
        }
    }

    struct ZeroPageSource {
        logical_bytes: u64,
    }

    impl PageSource for ZeroPageSource {
        fn logical_bytes(&self) -> u64 {
            self.logical_bytes
        }

        fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
            let len_u64 = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            assert!(
                offset.saturating_add(len_u64) <= self.logical_bytes,
                "read_range exceeded logical_bytes"
            );
            buf.fill(0);
            Ok(PageContent::Zero)
        }
    }

    struct PrngPageSource {
        seed: u64,
        logical_bytes: u64,
        page_size: usize,
        zero_pages: Vec<usize>,
    }

    impl PrngPageSource {
        fn expected_page(&self, logical_offset: u64) -> Vec<u8> {
            let page_idx = usize::try_from(logical_offset / u64::try_from(self.page_size).unwrap())
                .unwrap_or(usize::MAX);
            let mut buf = vec![0_u8; self.page_size];
            if !self.zero_pages.contains(&page_idx) {
                fill_prng_bytes(self.seed, logical_offset, &mut buf);
            }
            buf
        }
    }

    impl PageSource for PrngPageSource {
        fn logical_bytes(&self) -> u64 {
            self.logical_bytes
        }

        fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
            let len_u64 = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            assert!(
                offset.saturating_add(len_u64) <= self.logical_bytes,
                "read_range exceeded logical_bytes"
            );
            let page_size_u64 = u64::try_from(self.page_size).unwrap();
            let mut all_zero = true;
            let mut pos = 0_usize;
            while pos < buf.len() {
                let cur_offset = offset + u64::try_from(pos).unwrap();
                let page_idx = usize::try_from(cur_offset / page_size_u64).unwrap();
                let chunk_len = (buf.len() - pos).min(self.page_size);
                if self.zero_pages.contains(&page_idx) {
                    buf[pos..pos + chunk_len].fill(0);
                } else {
                    all_zero = false;
                    fill_prng_bytes(self.seed, cur_offset, &mut buf[pos..pos + chunk_len]);
                }
                pos += chunk_len;
            }
            if all_zero {
                Ok(PageContent::Zero)
            } else {
                Ok(PageContent::Data)
            }
        }
    }

    #[derive(Default)]
    struct MockUffdOps {
        copies: Vec<(u64, Vec<u8>)>,
        zeros: Vec<(u64, usize)>,
        wakes: Vec<(u64, usize)>,
        fail_copy_already_mapped_count: usize,
        fail_zero_already_mapped_count: usize,
        fail_process_exited: bool,
    }

    impl UffdOps for MockUffdOps {
        fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
            if self.fail_process_exited {
                return Err(UffdOpError::ProcessExited);
            }
            if self.fail_copy_already_mapped_count > 0 {
                self.fail_copy_already_mapped_count -= 1;
                return Err(UffdOpError::AlreadyMapped);
            }
            self.copies.push((dst, data.to_vec()));
            Ok(())
        }

        fn zero_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
            if self.fail_process_exited {
                return Err(UffdOpError::ProcessExited);
            }
            if self.fail_zero_already_mapped_count > 0 {
                self.fail_zero_already_mapped_count -= 1;
                return Err(UffdOpError::AlreadyMapped);
            }
            self.zeros.push((dst, len));
            Ok(())
        }

        fn wake_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
            if self.fail_process_exited {
                return Err(UffdOpError::ProcessExited);
            }
            self.wakes.push((dst, len));
            Ok(())
        }
    }

    #[test]
    fn uapi_struct_sizes_and_ioctls_match_linux_abi() {
        assert_eq!(size_of::<UffdMsg>(), 32);
        assert_eq!(size_of::<UffdioRange>(), 16);
        assert_eq!(size_of::<UffdioCopy>(), 40);
        assert_eq!(size_of::<UffdioZeropage>(), 32);
        assert_eq!(UFFDIO_WAKE_RAW, 0x8010_AA02);
        assert_eq!(UFFDIO_COPY_RAW, 0xC028_AA03);
        assert_eq!(UFFDIO_ZEROPAGE_RAW, 0xC020_AA04);
    }

    #[test]
    fn parses_guest_region_uffd_mapping_page_size_variants() {
        // 1) New Firecracker `page_size` in bytes (4096)
        let new_fc: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 4096, "size": 65536, "offset": 0, "page_size": 4096}"#,
        )
        .expect("new page_size JSON should parse");
        assert_eq!(new_fc.page_size, Some(4096));
        assert_eq!(new_fc.effective_page_size_bytes(), 4096);

        // 2) Legacy Firecracker `page_size_kib` in KiB (4 -> 4096)
        let legacy_kib: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 4096, "size": 65536, "offset": 0, "page_size_kib": 4}"#,
        )
        .expect("legacy page_size_kib KiB JSON should parse");
        assert_eq!(legacy_kib.page_size, Some(4));
        assert_eq!(legacy_kib.effective_page_size_bytes(), 4096);

        // 3) Historical Firecracker quirk: `page_size_kib` holding bytes (4096)
        let quirk_bytes: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 4096, "size": 65536, "offset": 0, "page_size_kib": 4096}"#,
        )
        .expect("quirk page_size_kib bytes JSON should parse");
        assert_eq!(quirk_bytes.page_size, Some(4096));
        assert_eq!(quirk_bytes.effective_page_size_bytes(), 4096);

        // 4) Omitted `page_size` -> None -> 4096
        let omitted: GuestRegionUffdMapping =
            serde_json::from_str(r#"{"base_host_virt_addr": 4096, "size": 65536, "offset": 0}"#)
                .expect("omitted page_size JSON should parse");
        assert_eq!(omitted.page_size, None);
        assert_eq!(omitted.effective_page_size_bytes(), DEFAULT_PAGE_SIZE);

        // 5) 2 MiB hugepages in both KiB (2048) and bytes (2_097_152)
        let huge_kib: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 2097152, "size": 4194304, "offset": 0, "page_size_kib": 2048}"#,
        )
        .expect("2 MiB KiB JSON should parse");
        assert_eq!(huge_kib.effective_page_size_bytes(), 2 * 1024 * 1024);

        let huge_bytes: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 2097152, "size": 4194304, "offset": 0, "page_size": 2097152}"#,
        )
        .expect("2 MiB bytes JSON should parse");
        assert_eq!(huge_bytes.effective_page_size_bytes(), 2 * 1024 * 1024);

        // 6) Firecracker v1.18+ emits BOTH `page_size` and `page_size_kib` together
        let fc_1_18 = UffdRegionMap::parse_mappings_json(
            br#"[{"base_host_virt_addr":138315336515584,"size":268435456,"offset":0,"page_size":4096,"page_size_kib":4096}]"#,
        )
        .expect("Firecracker v1.18 dual page_size + page_size_kib JSON must parse");
        assert_eq!(fc_1_18.len(), 1);
        assert_eq!(fc_1_18.regions()[0].page_size, 4096);
        assert_eq!(fc_1_18.regions()[0].size, 268_435_456);

        // 6) Non-power-of-two / zero fallback to 4096
        let non_pow2 = GuestRegionUffdMapping {
            base_host_virt_addr: 4096,
            size: 4096,
            offset: 0,
            page_size: Some(3),
        };
        assert_eq!(non_pow2.effective_page_size_bytes(), DEFAULT_PAGE_SIZE);
        let non_pow2_large = GuestRegionUffdMapping {
            base_host_virt_addr: 4096,
            size: 4096,
            offset: 0,
            page_size: Some(5000),
        };
        assert_eq!(
            non_pow2_large.effective_page_size_bytes(),
            DEFAULT_PAGE_SIZE
        );
        let zero_ps = GuestRegionUffdMapping {
            base_host_virt_addr: 4096,
            size: 4096,
            offset: 0,
            page_size: Some(0),
        };
        assert_eq!(zero_ps.effective_page_size_bytes(), DEFAULT_PAGE_SIZE);
    }

    #[test]
    fn region_map_rejects_invalid_mappings() {
        // Empty
        assert!(matches!(
            UffdRegionMap::new(Vec::new()),
            Err(UffdError::EmptyMappings)
        ));

        // Zero size
        assert!(matches!(
            UffdRegionMap::new(vec![GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A,
                size: 0,
                offset: 0,
                page_size: Some(4096),
            }]),
            Err(UffdError::ZeroSizeRegion { index: 0 })
        ));

        // Unaligned base_host_virt_addr
        assert!(matches!(
            UffdRegionMap::new(vec![GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A + 1,
                size: 4096,
                offset: 0,
                page_size: Some(4096),
            }]),
            Err(UffdError::UnalignedAddress {
                index: 0,
                field: "base_host_virt_addr",
                ..
            })
        ));

        // Unaligned size
        assert!(matches!(
            UffdRegionMap::new(vec![GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A,
                size: 4097,
                offset: 0,
                page_size: Some(4096),
            }]),
            Err(UffdError::UnalignedAddress {
                index: 0,
                field: "size",
                ..
            })
        ));

        // Unaligned offset
        assert!(matches!(
            UffdRegionMap::new(vec![GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A,
                size: 4096,
                offset: 128,
                page_size: Some(4096),
            }]),
            Err(UffdError::UnalignedAddress {
                index: 0,
                field: "offset",
                ..
            })
        ));

        // Virtual address overflow
        assert!(matches!(
            UffdRegionMap::new(vec![GuestRegionUffdMapping {
                base_host_virt_addr: u64::MAX - 4095,
                size: 8192,
                offset: 0,
                page_size: Some(4096),
            }]),
            Err(UffdError::AddressOverflow { index: 0 })
        ));

        // Logical offset overflow
        assert!(matches!(
            UffdRegionMap::new(vec![GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A,
                size: 8192,
                offset: u64::MAX - 4095,
                page_size: Some(4096),
            }]),
            Err(UffdError::AddressOverflow { index: 0 })
        ));

        // Overlapping regions (even when provided unsorted)
        assert!(matches!(
            UffdRegionMap::new(vec![
                GuestRegionUffdMapping {
                    base_host_virt_addr: BASE_A + 4096,
                    size: 8192,
                    offset: 8192,
                    page_size: Some(4096),
                },
                GuestRegionUffdMapping {
                    base_host_virt_addr: BASE_A,
                    size: 8192,
                    offset: 0,
                    page_size: Some(4096),
                },
            ]),
            Err(UffdError::OverlappingRegions { .. })
        ));
    }

    #[test]
    fn region_map_resolves_multi_region_addresses() {
        // Valid unsorted multi-region JSON (including a 2 MiB region + a 4 KiB region)
        let two_mib = 2 * 1024 * 1024_u64;
        let json = format!(
            r#"[
                {{"base_host_virt_addr": {BASE_B}, "size": 4194304, "offset": {two_mib}, "page_size_kib": 2048}},
                {{"base_host_virt_addr": {BASE_A}, "size": 65536, "offset": 0, "page_size": 4096}}
            ]"#
        );
        let map = UffdRegionMap::parse_mappings_json(json.as_bytes())
            .expect("multi-region JSON should validate");
        assert_eq!(map.len(), 2);
        assert!(!map.is_empty());
        assert_eq!(map.total_pages(), 16 + 2);

        // Unaligned fault inside region 0 page 3
        let resolved_a = map
            .resolve_fault(BASE_A + 3 * 4096 + 777)
            .expect("region 0 address should resolve");
        assert_eq!(
            resolved_a,
            ResolvedFault {
                region_index: 0,
                page_index: 3,
                page_size: 4096,
                aligned_host_addr: BASE_A + 3 * 4096,
                logical_offset: 3 * 4096,
                region_pages: 16,
            }
        );

        // Unaligned fault inside region 1 (2 MiB page 1)
        let resolved_b = map
            .resolve_fault(BASE_B + two_mib + 12345)
            .expect("region 1 address should resolve");
        assert_eq!(
            resolved_b,
            ResolvedFault {
                region_index: 1,
                page_index: 1,
                page_size: 2 * 1024 * 1024,
                aligned_host_addr: BASE_B + two_mib,
                logical_offset: 2 * two_mib,
                region_pages: 2,
            }
        );

        // Boundary / out-of-bounds addresses
        assert!(map.resolve_fault(BASE_A - 1).is_none());
        assert!(map.resolve_fault(BASE_A + 65536).is_none());
        assert!(map.resolve_fault(BASE_B + 2 * two_mib).is_none());
    }

    #[test]
    fn resolves_all_zero_region_using_zero_pages_not_copy_pages() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 32 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: 32 * 4096,
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        let res =
            resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A + 123, 16)
                .expect("zero fault should resolve");

        assert_eq!(
            res,
            FaultResolution::Zeroed {
                addr: BASE_A,
                pages: 16,
                page_size: 4096,
            }
        );
        assert_eq!(ops.copies, Vec::new(), "must not copy all-zero pages");
        assert_eq!(ops.zeros, vec![(BASE_A, 16 * 4096)]);
        assert_eq!(ops.wakes, Vec::new());

        let snap = stats.snapshot();
        assert_eq!(snap.faults_total, 1);
        assert_eq!(snap.pages_copied, 0);
        assert_eq!(snap.pages_zeroed, 16);
        assert_eq!(snap.prefetch_pages, 15);
        assert_eq!(snap.already_mapped, 0);
        assert_eq!(snap.errors, 0);
        assert_eq!(bitmaps[0].populated_count(), 16);
    }

    #[test]
    fn resolves_prng_pages_with_prefetch_batching_and_bit_exact_bytes() {
        let total_pages = 20_usize;
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: total_pages * 4096,
            offset: 4096,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 0x1234_5678_9ABC_DEF0,
            logical_bytes: u64::try_from((total_pages + 1) * 4096).unwrap(),
            page_size: 4096,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        // First fault at page 0 batches 16 pages (0..16)
        let first =
            resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A + 511, 16)
                .expect("first PRNG batch should succeed");
        assert_eq!(
            first,
            FaultResolution::Copied {
                addr: BASE_A,
                pages: 16,
                page_size: 4096,
            }
        );
        assert_eq!(ops.zeros, Vec::new());
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].0, BASE_A);
        assert_eq!(ops.copies[0].1.len(), 16 * 4096);
        for page_idx in 0..16_usize {
            let start = page_idx * 4096;
            let expected = source.expected_page(4096 + u64::try_from(start).unwrap());
            assert_eq!(&ops.copies[0].1[start..start + 4096], expected.as_slice());
        }

        // Second fault at page 16 is capped at region end (remaining 4 pages: 16..20)
        let second = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE_A + 16 * 4096,
            16,
        )
        .expect("tail PRNG batch should succeed");
        assert_eq!(
            second,
            FaultResolution::Copied {
                addr: BASE_A + 16 * 4096,
                pages: 4,
                page_size: 4096,
            }
        );
        assert_eq!(ops.copies.len(), 2);
        for rel_page in 0..4_usize {
            let start = rel_page * 4096;
            let logical = 4096 + u64::try_from((16 + rel_page) * 4096).unwrap();
            let expected = source.expected_page(logical);
            assert_eq!(&ops.copies[1].1[start..start + 4096], expected.as_slice());
        }

        let snap = stats.snapshot();
        assert_eq!(snap.faults_total, 2);
        assert_eq!(snap.pages_copied, 20);
        assert_eq!(snap.pages_zeroed, 0);
        assert_eq!(snap.prefetch_pages, 15 + 3);
        assert_eq!(snap.already_mapped, 0);
        assert_eq!(snap.errors, 0);
        assert_eq!(bitmaps[0].populated_count(), 20);
    }

    #[test]
    fn batched_already_mapped_retries_single_page_and_falls_back_to_wake() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 32 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 42,
            logical_bytes: 32 * 4096,
            page_size: 4096,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps {
            // Case A: Batch copy (16 pages) fails with EEXIST, single-page retry SUCCEEDS!
            fail_copy_already_mapped_count: 1,
            ..MockUffdOps::default()
        };

        let retry_ok =
            resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A, 16)
                .expect("single-page retry after batch EEXIST should succeed");
        assert_eq!(
            retry_ok,
            FaultResolution::Copied {
                addr: BASE_A,
                pages: 1,
                page_size: 4096,
            }
        );
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].0, BASE_A);
        assert_eq!(ops.copies[0].1, source.expected_page(0));
        assert_eq!(ops.wakes, Vec::new());
        assert!(bitmaps[0].is_set(0));
        assert!(
            !bitmaps[0].is_set(1),
            "tail pages must stay unpopulated after single-page fallback"
        );

        // Case B: Batch copy AND single-page retry BOTH return EEXIST -> must call wake_pages!
        ops.fail_copy_already_mapped_count = 2;
        let wake_res = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE_A + 4 * 4096,
            16,
        )
        .expect("double EEXIST should fall back to wake_pages cleanly");
        assert_eq!(
            wake_res,
            FaultResolution::AlreadyMapped {
                addr: BASE_A + 4 * 4096,
                page_size: 4096,
            }
        );
        assert_eq!(ops.wakes, vec![(BASE_A + 4 * 4096, 4096)]);
        assert!(bitmaps[0].is_set(4));
        assert!(!bitmaps[0].is_set(5));

        // Case C: Fault on a page already marked in bitmap -> direct wake_pages without copying
        let direct_wake =
            resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A, 16)
                .expect("already-populated page should wake cleanly");
        assert_eq!(
            direct_wake,
            FaultResolution::AlreadyMapped {
                addr: BASE_A,
                page_size: 4096,
            }
        );
        assert_eq!(ops.wakes.len(), 2);
        assert_eq!(ops.wakes[1], (BASE_A, 4096));

        let snap = stats.snapshot();
        assert_eq!(snap.faults_total, 3);
        assert_eq!(snap.pages_copied, 1);
        assert_eq!(snap.already_mapped, 2);
        assert_eq!(snap.errors, 0);
    }

    #[test]
    fn clear_range_allows_discarded_pages_to_be_refaulted_cleanly() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 16 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 99,
            logical_bytes: 16 * 4096,
            page_size: 4096,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        // Populate all 16 pages in one batch
        resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A, 16)
            .expect("initial batch should succeed");
        assert_eq!(bitmaps[0].populated_count(), 16);

        // Simulate UFFD_EVENT_REMOVE for pages [4, 7)
        let cleared = clear_range(&map, &bitmaps, BASE_A + 4 * 4096, BASE_A + 7 * 4096);
        assert_eq!(cleared, 3);
        assert_eq!(bitmaps[0].populated_count(), 13);
        assert!(bitmaps[0].is_set(3));
        assert!(!bitmaps[0].is_set(4));
        assert!(!bitmaps[0].is_set(5));
        assert!(!bitmaps[0].is_set(6));
        assert!(bitmaps[0].is_set(7));

        // Re-faulting page 4 must plan exactly 3 pages (stops at populated page 7!)
        let plan = plan_fault_batch(&map, &bitmaps, BASE_A + 4 * 4096 + 99, 16, 16 * 4096)
            .expect("batch plan should succeed");
        assert!(!plan.already_populated);
        assert_eq!(plan.page_count, 3);
        assert_eq!(plan.fault.aligned_host_addr, BASE_A + 4 * 4096);

        let refault = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE_A + 4 * 4096,
            16,
        )
        .expect("refault after remove should copy cleanly");
        assert_eq!(
            refault,
            FaultResolution::Copied {
                addr: BASE_A + 4 * 4096,
                pages: 3,
                page_size: 4096,
            }
        );
        assert_eq!(bitmaps[0].populated_count(), 16);
        assert_eq!(ops.copies.len(), 2);
        assert_eq!(ops.copies[1].0, BASE_A + 4 * 4096);
        assert_eq!(ops.copies[1].1.len(), 3 * 4096);
    }

    #[test]
    fn out_of_bounds_fault_returns_unmapped_without_calling_ops() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 8 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: 8 * 4096,
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        let bad_addr = BASE_A + 8 * 4096;
        let err = resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, bad_addr, 16)
            .expect_err("out-of-bounds address must fail");
        assert!(matches!(err, UffdError::UnmappedFault { addr } if addr == bad_addr));
        assert_eq!(ops.copies, Vec::new());
        assert_eq!(ops.zeros, Vec::new());
        assert_eq!(ops.wakes, Vec::new());

        let snap = stats.snapshot();
        assert_eq!(snap.faults_total, 1);
        assert_eq!(snap.errors, 1);
    }

    #[test]
    fn batch_is_capped_at_source_logical_bytes_and_tail_beyond_source_is_zeroed() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 16 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        // Only 6 pages exist in the backing source; pages 6..16 are beyond logical_bytes.
        let source = PrngPageSource {
            seed: 7,
            logical_bytes: 6 * 4096,
            page_size: 4096,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        // Fault at page 4 with batch 16 -> capped to 2 pages (4..6)
        let res = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE_A + 4 * 4096,
            16,
        )
        .expect("capped batch should copy 2 pages");
        assert_eq!(
            res,
            FaultResolution::Copied {
                addr: BASE_A + 4 * 4096,
                pages: 2,
                page_size: 4096,
            }
        );

        // Fault at page 6 (beyond logical_bytes) -> zeroed without touching source
        let beyond = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE_A + 6 * 4096,
            16,
        )
        .expect("beyond-source fault should zero-fill cleanly");
        assert_eq!(
            beyond,
            FaultResolution::Zeroed {
                addr: BASE_A + 6 * 4096,
                pages: 10,
                page_size: 4096,
            }
        );
        assert_eq!(ops.zeros, vec![(BASE_A + 6 * 4096, 10 * 4096)]);
    }

    #[test]
    fn dispatch_handles_pagefault_remove_unmap_and_unknown_events() {
        let map = UffdRegionMap::new(vec![
            GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A,
                size: 8 * 4096,
                offset: 0,
                page_size: Some(4096),
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: BASE_B,
                size: 4 * 4096,
                offset: 8 * 4096,
                page_size: Some(4096),
            },
        ])
        .expect("two-region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: 12 * 4096,
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let mut scratch = Vec::new();
        let mut region_unmapped = vec![false; map.len()];
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 16,
            scratch: &mut scratch,
        };

        // 1) Pagefault on region 0
        let pf_msg = UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            arg: [0, BASE_A + 4096, 0],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            pf_msg,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert_eq!(bitmaps[0].populated_count(), 7);

        // 2) UFFD_EVENT_REMOVE clears pages [1, 3) and increments remove_events
        let remove_msg = UffdMsg {
            event: UFFD_EVENT_REMOVE,
            arg: [BASE_A + 4096, BASE_A + 3 * 4096, 0],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            remove_msg,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert_eq!(bitmaps[0].populated_count(), 5);
        assert_eq!(stats.snapshot().remove_events, 1);

        // 3) Unknown event is ignored cleanly
        let unknown_msg = UffdMsg {
            event: 0xFF,
            arg: [1, 2, 3],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            unknown_msg,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));

        // 4) Unmapping only region 0 keeps loop running
        let unmap_a = UffdMsg {
            event: UFFD_EVENT_UNMAP,
            arg: [BASE_A, BASE_A + 8 * 4096, 0],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            unmap_a,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert_eq!(bitmaps[0].populated_count(), 0);

        // 5) Unmapping region 1 completes all regions -> exits cleanly (returns false)
        let unmap_b = UffdMsg {
            event: UFFD_EVENT_UNMAP,
            arg: [BASE_B, BASE_B + 4 * 4096, 0],
            ..UffdMsg::default()
        };
        assert!(!dispatch_uffd_msg(
            unmap_b,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
    }

    #[test]
    fn removed_pages_fault_as_zero_and_never_resurrect_stale_snapshot_bytes() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 8 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 0x5555_AAAA,
            logical_bytes: 8 * 4096,
            page_size: DEFAULT_PAGE_SIZE,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();
        let mut scratch = Vec::new();
        let mut region_unmapped = vec![false; map.len()];
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 8,
            scratch: &mut scratch,
        };

        // Discard pages [3, 5) via UFFD_EVENT_REMOVE (simulating MADV_DONTNEED / balloon).
        let remove_msg = UffdMsg {
            event: UFFD_EVENT_REMOVE,
            arg: [BASE_A + 3 * 4096, BASE_A + 5 * 4096, 0],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            remove_msg,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert!(removed_bitmaps[0].is_set(3));
        assert!(removed_bitmaps[0].is_set(4));

        // Fault page 1: prefetch MUST stop before removed page 3 (only pages 1..3 copied).
        let pf1 = UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            arg: [0, BASE_A + 4096, 0],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            pf1,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].0, BASE_A + 4096);
        assert_eq!(ops.copies[0].1.len(), 2 * DEFAULT_PAGE_SIZE);
        assert!(!bitmaps[0].is_set(3));

        // Fault removed page 3: MUST resolve pages [3, 5) via UFFDIO_ZEROPAGE, never stale PRNG bytes.
        let pf3 = UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            arg: [0, BASE_A + 3 * 4096, 0],
            ..UffdMsg::default()
        };
        assert!(dispatch_uffd_msg(
            pf3,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert_eq!(
            ops.copies.len(),
            1,
            "removed page must never copy from snapshot"
        );
        assert_eq!(ops.zeros, vec![(BASE_A + 3 * 4096, 2 * DEFAULT_PAGE_SIZE)]);
        assert!(bitmaps[0].is_set(3));
        assert!(bitmaps[0].is_set(4));
        assert!(!bitmaps[0].is_set(5));
    }

    #[test]
    fn region_bitmap_handles_multi_word_boundaries() {
        let bitmap = RegionBitmap::new(200);
        assert_eq!(bitmap.page_count(), 200);
        assert_eq!(bitmap.count_contiguous_unpopulated(0, 200), 200);

        bitmap.set_range(60, 10); // Spans word 0 (bits 60..64) and word 1 (bits 0..6)
        assert_eq!(bitmap.populated_count(), 10);
        assert!(!bitmap.is_set(59));
        for idx in 60..70 {
            assert!(bitmap.is_set(idx), "page {idx} should be set");
        }
        assert!(!bitmap.is_set(70));
        assert_eq!(bitmap.count_contiguous_unpopulated(55, 20), 5);
        assert_eq!(bitmap.count_contiguous_unpopulated(60, 20), 0);
        assert_eq!(bitmap.count_contiguous_unpopulated(70, 200), 130);

        bitmap.clear_pages(62, 6); // Clears across word boundary (62..68)
        assert_eq!(bitmap.populated_count(), 4);
        assert!(bitmap.is_set(61));
        assert!(!bitmap.is_set(62));
        assert!(!bitmap.is_set(67));
        assert!(bitmap.is_set(68));
        assert_eq!(bitmap.count_contiguous_unpopulated(62, 20), 6);
    }

    #[test]
    fn config_defaults_clamping_and_platform_behavior() {
        let defaults = UffdServerConfig::default();
        assert_eq!(defaults.prefetch_pages, 16);
        assert_eq!(defaults.clamped_prefetch_pages(), 16);
        assert_eq!(defaults.handshake_timeout, Duration::from_secs(5));
        assert_eq!(defaults.poll_interval, Duration::from_millis(50));

        let low = UffdServerConfig {
            prefetch_pages: 0,
            ..defaults
        };
        assert_eq!(low.clamped_prefetch_pages(), 1);

        let high = UffdServerConfig {
            prefetch_pages: 1024,
            ..defaults
        };
        assert_eq!(high.clamped_prefetch_pages(), MAX_PREFETCH_PAGES);

        #[cfg(not(target_os = "linux"))]
        {
            assert!(!is_supported());
            let source: Arc<dyn PageSource> = Arc::new(ZeroPageSource {
                logical_bytes: 4096,
            });
            let err = UffdMemoryServer::spawn("/tmp/mabox-uffd-unused.sock", source, defaults)
                .expect_err("non-Linux spawn must return UnsupportedPlatform");
            assert!(matches!(err, UffdError::UnsupportedPlatform));
        }
        #[cfg(target_os = "linux")]
        {
            let _ = is_supported();
        }
    }

    #[test]
    fn batched_zero_already_mapped_retries_single_page_and_wakes() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 16 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: 16 * 4096,
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps {
            fail_zero_already_mapped_count: 1,
            ..MockUffdOps::default()
        };

        // First call: batch zero hits EEXIST -> single-page zero succeeds
        let single = resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A, 16)
            .expect("single-page zero retry should succeed");
        assert_eq!(
            single,
            FaultResolution::Zeroed {
                addr: BASE_A,
                pages: 1,
                page_size: 4096,
            }
        );
        assert_eq!(ops.zeros, vec![(BASE_A, 4096)]);
        assert_eq!(ops.wakes, Vec::new());

        // Second call: both batch and single-page zero hit EEXIST -> falls back to wake_pages
        ops.fail_zero_already_mapped_count = 2;
        let woken =
            resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A + 4096, 16)
                .expect("double zero EEXIST should wake cleanly");
        assert_eq!(
            woken,
            FaultResolution::AlreadyMapped {
                addr: BASE_A + 4096,
                page_size: 4096,
            }
        );
        assert_eq!(ops.wakes, vec![(BASE_A + 4096, 4096)]);
        assert_eq!(stats.snapshot().pages_zeroed, 1);
        assert_eq!(stats.snapshot().already_mapped, 1);
    }

    #[test]
    fn partial_trailing_source_page_zero_pads_tail_and_process_exited_stops_dispatch() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 4 * 4096,
            offset: 0,
            page_size: Some(4096),
        }])
        .expect("region map should validate");
        let bitmaps = RegionBitmap::for_regions(&map);
        // Logical image ends 1000 bytes into page 1.
        let source = PrngPageSource {
            seed: 555,
            logical_bytes: 4096 + 1000,
            page_size: 4096,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        let partial =
            resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE_A + 4096, 16)
                .expect("partial trailing page should copy cleanly");
        assert_eq!(
            partial,
            FaultResolution::Copied {
                addr: BASE_A + 4096,
                pages: 1,
                page_size: 4096,
            }
        );
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].1.len(), 4096);
        let mut expected = vec![0_u8; 4096];
        fill_prng_bytes(555, 4096, &mut expected[..1000]);
        assert_eq!(ops.copies[0].1, expected);

        // ProcessExited stops event dispatch loop cleanly without counting an error
        ops.fail_process_exited = true;
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let mut scratch = Vec::new();
        let mut region_unmapped = vec![false; map.len()];
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 16,
            scratch: &mut scratch,
        };
        let pf_msg = UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            arg: [0, BASE_A, 0],
            ..UffdMsg::default()
        };
        assert!(!dispatch_uffd_msg(
            pf_msg,
            &mut ctx,
            &mut ops,
            &mut region_unmapped
        ));
        assert_eq!(stats.snapshot().errors, 0);
    }

    type EventQueue = Rc<RefCell<VecDeque<UffdReadStatus>>>;

    #[derive(Default)]
    struct ScriptedRaceOps {
        copies: Vec<(u64, Vec<u8>)>,
        zeros: Vec<(u64, usize)>,
        wakes: Vec<(u64, usize)>,
        copy_outcomes: VecDeque<Result<(), UffdOpError>>,
        zero_outcomes: VecDeque<Result<(), UffdOpError>>,
        inject_on_copy_retry: Option<(EventQueue, Vec<UffdMsg>)>,
    }

    impl UffdOps for ScriptedRaceOps {
        fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
            if let Some(outcome) = self.copy_outcomes.pop_front() {
                if matches!(outcome, Err(UffdOpError::RetryPendingEvents))
                    && let Some((queue, msgs)) = self.inject_on_copy_retry.take()
                {
                    let mut q = queue.borrow_mut();
                    for msg in msgs {
                        q.push_back(UffdReadStatus::Message(msg));
                    }
                }
                return outcome;
            }
            self.copies.push((dst, data.to_vec()));
            Ok(())
        }

        fn zero_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
            if let Some(outcome) = self.zero_outcomes.pop_front() {
                return outcome;
            }
            self.zeros.push((dst, len));
            Ok(())
        }

        fn wake_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
            self.wakes.push((dst, len));
            Ok(())
        }
    }

    fn pop_event(queue: &EventQueue) -> UffdReadStatus {
        queue
            .borrow_mut()
            .pop_front()
            .unwrap_or(UffdReadStatus::WouldBlock)
    }

    #[test]
    fn dispatcher_drains_queued_remove_before_resolving_queued_pagefault() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 8 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 0x1111_2222,
            logical_bytes: 8 * 4096,
            page_size: DEFAULT_PAGE_SIZE,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = ScriptedRaceOps::default();
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 8,
            scratch: &mut scratch,
        };

        // PAGEFAULT arrives ahead of REMOVE in the same kernel read burst.
        let queue = Rc::new(RefCell::new(VecDeque::from([
            UffdReadStatus::Message(UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A + 3 * 4096, 0],
                ..UffdMsg::default()
            }),
            UffdReadStatus::Message(UffdMsg {
                event: UFFD_EVENT_REMOVE,
                arg: [BASE_A + 3 * 4096, BASE_A + 5 * 4096, 0],
                ..UffdMsg::default()
            }),
        ])));
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::new(map.len());

        let step = dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown);
        assert_eq!(step, DispatchStep::Continue);
        assert_eq!(
            ops.copies,
            Vec::new(),
            "REMOVE drained first must prevent copying stale snapshot bytes"
        );
        assert_eq!(ops.zeros, vec![(BASE_A + 3 * 4096, 2 * DEFAULT_PAGE_SIZE)]);
        let snap = stats.snapshot();
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.remove_events, 1);
        assert_eq!(snap.faults_total, 1);
        assert_eq!(snap.pages_zeroed, 2);
    }

    #[test]
    fn eagain_during_pending_remove_drains_remove_and_zeroes_removed_page() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 8 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 0x3333_4444,
            logical_bytes: 8 * 4096,
            page_size: DEFAULT_PAGE_SIZE,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let queue = Rc::new(RefCell::new(VecDeque::from([UffdReadStatus::Message(
            UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A + 4096, 0],
                ..UffdMsg::default()
            },
        )])));
        let mut ops = ScriptedRaceOps {
            copy_outcomes: VecDeque::from([Err(UffdOpError::RetryPendingEvents)]),
            inject_on_copy_retry: Some((
                Rc::clone(&queue),
                vec![UffdMsg {
                    event: UFFD_EVENT_REMOVE,
                    arg: [BASE_A + 4096, BASE_A + 3 * 4096, 0],
                    ..UffdMsg::default()
                }],
            )),
            ..ScriptedRaceOps::default()
        };
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 8,
            scratch: &mut scratch,
        };
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::new(map.len());

        let step = dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown);
        assert_eq!(step, DispatchStep::Continue);
        assert_eq!(ops.copies, Vec::new());
        assert_eq!(ops.zeros, vec![(BASE_A + 4096, 2 * DEFAULT_PAGE_SIZE)]);
        assert!(bitmaps[0].is_set(1));
        assert!(bitmaps[0].is_set(2));
        assert!(removed_bitmaps[0].is_set(1));
        assert!(removed_bitmaps[0].is_set(2));
        let snap = stats.snapshot();
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.remove_events, 1);
        assert_eq!(snap.faults_total, 1);
        assert_eq!(snap.pages_zeroed, 2);
    }

    #[test]
    fn eagain_during_partial_overlap_remove_truncates_prefetch_and_copies_clean_prefix() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 8 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 0x5555_6666,
            logical_bytes: 8 * 4096,
            page_size: DEFAULT_PAGE_SIZE,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let queue = Rc::new(RefCell::new(VecDeque::from([UffdReadStatus::Message(
            UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A + 4096, 0],
                ..UffdMsg::default()
            },
        )])));
        // While resolving fault at page 1 (initial batch 1..8), balloon removes pages [3, 5).
        let mut ops = ScriptedRaceOps {
            copy_outcomes: VecDeque::from([Err(UffdOpError::RetryPendingEvents)]),
            inject_on_copy_retry: Some((
                Rc::clone(&queue),
                vec![UffdMsg {
                    event: UFFD_EVENT_REMOVE,
                    arg: [BASE_A + 3 * 4096, BASE_A + 5 * 4096, 0],
                    ..UffdMsg::default()
                }],
            )),
            ..ScriptedRaceOps::default()
        };
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 8,
            scratch: &mut scratch,
        };
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::new(map.len());

        let step = dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown);
        assert_eq!(step, DispatchStep::Continue);
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].0, BASE_A + 4096);
        assert_eq!(
            ops.copies[0].1.len(),
            2 * DEFAULT_PAGE_SIZE,
            "re-planned prefetch must stop before newly removed page 3"
        );
        assert!(bitmaps[0].is_set(1));
        assert!(bitmaps[0].is_set(2));
        assert!(!bitmaps[0].is_set(3));
        assert!(removed_bitmaps[0].is_set(3));
        assert!(removed_bitmaps[0].is_set(4));
        let snap = stats.snapshot();
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.remove_events, 1);
        assert_eq!(snap.faults_total, 1);
        assert_eq!(snap.pages_copied, 2);
    }

    #[test]
    fn eagain_with_delayed_mmap_changing_waits_and_retries_cleanly() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 4 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let source = PrngPageSource {
            seed: 0x7777_8888,
            logical_bytes: 4 * 4096,
            page_size: DEFAULT_PAGE_SIZE,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let queue = Rc::new(RefCell::new(VecDeque::from([UffdReadStatus::Message(
            UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A, 0],
                ..UffdMsg::default()
            },
        )])));
        // Two consecutive EAGAINs while mmap_changing is transiently > 0 with WouldBlock reads,
        // followed by a clean copy on the third attempt.
        let mut ops = ScriptedRaceOps {
            copy_outcomes: VecDeque::from([
                Err(UffdOpError::RetryPendingEvents),
                Err(UffdOpError::RetryPendingEvents),
            ]),
            ..ScriptedRaceOps::default()
        };
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 4,
            scratch: &mut scratch,
        };
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::new(map.len());

        assert_eq!(
            dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::WaitForEvents
        );
        assert!(dispatcher.has_pending_faults());
        assert_eq!(dispatcher.front_idle_retries(), 1);
        assert_eq!(stats.snapshot().errors, 0);

        assert_eq!(
            dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::WaitForEvents
        );
        assert_eq!(dispatcher.front_idle_retries(), 2);
        assert_eq!(stats.snapshot().errors, 0);

        assert_eq!(
            dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::Continue
        );
        assert!(!dispatcher.has_pending_faults());
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].0, BASE_A);
        assert_eq!(ops.copies[0].1.len(), 4 * DEFAULT_PAGE_SIZE);
        let snap = stats.snapshot();
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.faults_total, 1);
        assert_eq!(snap.pages_copied, 4);
    }

    #[test]
    fn partial_copy_and_zero_record_only_mapped_prefix_without_error() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 16 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let prng = PrngPageSource {
            seed: 0xABCD_EF01,
            logical_bytes: 16 * 4096,
            page_size: DEFAULT_PAGE_SIZE,
            zero_pages: Vec::new(),
        };
        let stats = UffdStats::new();
        let mut ops = ScriptedRaceOps {
            copy_outcomes: VecDeque::from([Err(UffdOpError::Partial {
                bytes: 3 * DEFAULT_PAGE_SIZE,
            })]),
            zero_outcomes: VecDeque::from([Err(UffdOpError::Partial {
                bytes: 2 * DEFAULT_PAGE_SIZE,
            })]),
            ..ScriptedRaceOps::default()
        };

        let copy_res = resolve_fault_with_ops(&map, &bitmaps, &prng, &mut ops, &stats, BASE_A, 16)
            .expect("partial copy covering faulting page should succeed cleanly");
        assert_eq!(
            copy_res,
            FaultResolution::Copied {
                addr: BASE_A,
                pages: 3,
                page_size: DEFAULT_PAGE_SIZE,
            }
        );
        assert!(bitmaps[0].is_set(0));
        assert!(bitmaps[0].is_set(2));
        assert!(!bitmaps[0].is_set(3));

        let zero_src = ZeroPageSource {
            logical_bytes: 16 * 4096,
        };
        let zero_res = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &zero_src,
            &mut ops,
            &stats,
            BASE_A + 8 * 4096,
            8,
        )
        .expect("partial zeropage covering faulting page should succeed cleanly");
        assert_eq!(
            zero_res,
            FaultResolution::Zeroed {
                addr: BASE_A + 8 * 4096,
                pages: 2,
                page_size: DEFAULT_PAGE_SIZE,
            }
        );
        assert!(bitmaps[0].is_set(8));
        assert!(bitmaps[0].is_set(9));
        assert!(!bitmaps[0].is_set(10));

        let snap = stats.snapshot();
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.faults_total, 2);
        assert_eq!(snap.pages_copied, 3);
        assert_eq!(snap.pages_zeroed, 2);
        assert_eq!(snap.prefetch_pages, 3);
    }

    #[test]
    fn exhausted_eagain_retry_budget_counts_error_without_livelock() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 4 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: 4 * 4096,
        };
        let stats = UffdStats::new();
        let queue = Rc::new(RefCell::new(VecDeque::from([UffdReadStatus::Message(
            UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A, 0],
                ..UffdMsg::default()
            },
        )])));
        let mut ops = ScriptedRaceOps {
            zero_outcomes: (0..=MAX_EAGAIN_IDLE_RETRIES)
                .map(|_| Err(UffdOpError::RetryPendingEvents))
                .collect(),
            ..ScriptedRaceOps::default()
        };
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 4,
            scratch: &mut scratch,
        };
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::new(map.len());

        for expected_idle in 1..=MAX_EAGAIN_IDLE_RETRIES {
            let step = dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown);
            assert_eq!(step, DispatchStep::WaitForEvents);
            assert_eq!(dispatcher.front_idle_retries(), expected_idle);
        }

        // Next idle EAGAIN exceeds budget -> records one fault error and exits
        // cleanly so closing `uffd_fd` fails the guest instead of wedging vCPUs.
        let final_step = dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown);
        assert_eq!(final_step, DispatchStep::Exit);
        assert!(!dispatcher.has_pending_faults());
        let snap = stats.snapshot();
        assert_eq!(snap.errors, 1);
        assert_eq!(snap.faults_total, 1);

        // EOF terminates a fresh dispatcher cleanly without counting an error.
        let mut eof_dispatcher = UffdEventDispatcher::new(map.len());
        queue.borrow_mut().push_back(UffdReadStatus::Eof);
        assert_eq!(
            eof_dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::Exit
        );
        assert_eq!(stats.snapshot().errors, 1);
    }

    struct FlakyPageSource {
        logical_bytes: u64,
        fail_remaining: std::sync::atomic::AtomicUsize,
        kind: io::ErrorKind,
    }

    impl PageSource for FlakyPageSource {
        fn logical_bytes(&self) -> u64 {
            self.logical_bytes
        }

        fn read_range(&self, _offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
            let prev = self.fail_remaining.try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| cur.checked_sub(1),
            );
            if prev.is_ok() {
                return Err(io::Error::new(self.kind, "injected page source error"));
            }
            buf.fill(0xAB);
            Ok(PageContent::Data)
        }
    }

    #[test]
    fn dispatcher_retries_transient_io_errors_and_exits_on_permanent_or_exhausted_errors() {
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE_A,
            size: 4 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("valid mapping");
        let shutdown = AtomicBool::new(false);

        // 1) Transient TimedOut error recovers within bounded retry budget.
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = FlakyPageSource {
            logical_bytes: 4 * 4096,
            fail_remaining: std::sync::atomic::AtomicUsize::new(2),
            kind: io::ErrorKind::TimedOut,
        };
        let stats = UffdStats::new();
        let queue = Rc::new(RefCell::new(VecDeque::from([UffdReadStatus::Message(
            UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A, 0],
                ..UffdMsg::default()
            },
        )])));
        let mut ops = MockUffdOps::default();
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: None,
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 1,
            scratch: &mut scratch,
        };
        let mut dispatcher = UffdEventDispatcher::new(map.len());
        assert_eq!(
            dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::WaitForEvents
        );
        assert_eq!(
            dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::WaitForEvents
        );
        assert_eq!(
            dispatcher.step(|| Ok(pop_event(&queue)), &mut ctx, &mut ops, &shutdown),
            DispatchStep::Continue
        );
        assert!(bitmaps[0].is_set(0));
        assert_eq!(ops.copies.len(), 1);

        // 2) Permanent NotFound error immediately exits instead of silently dropping fault.
        let bitmaps2 = RegionBitmap::for_regions(&map);
        let perm_source = FlakyPageSource {
            logical_bytes: 4 * 4096,
            fail_remaining: std::sync::atomic::AtomicUsize::new(10),
            kind: io::ErrorKind::NotFound,
        };
        let stats2 = UffdStats::new();
        let queue2 = Rc::new(RefCell::new(VecDeque::from([UffdReadStatus::Message(
            UffdMsg {
                event: UFFD_EVENT_PAGEFAULT,
                arg: [0, BASE_A, 0],
                ..UffdMsg::default()
            },
        )])));
        let mut ops2 = MockUffdOps::default();
        let mut scratch2 = Vec::new();
        let mut ctx2 = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps2,
            removed_bitmaps: None,
            source: &perm_source,
            stats: &stats2,
            recorder: None,
            max_batch_pages: 1,
            scratch: &mut scratch2,
        };
        let mut dispatcher2 = UffdEventDispatcher::new(map.len());
        assert_eq!(
            dispatcher2.step(|| Ok(pop_event(&queue2)), &mut ctx2, &mut ops2, &shutdown),
            DispatchStep::Exit
        );
        assert_eq!(stats2.snapshot().errors, 1);
    }

    #[test]
    fn parses_large_hugepage_page_size_kib_without_1024x_underestimation() {
        // 4 MiB hugepages expressed as `page_size_kib: 4096`
        let four_mib_mapping: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 4194304, "size": 8388608, "offset": 0, "page_size_kib": 4096}"#,
        )
        .expect("4 MiB page_size_kib JSON should parse");
        assert_eq!(
            four_mib_mapping.effective_page_size_bytes(),
            4 * 1024 * 1024
        );

        // 1 GiB hugepages expressed as `page_size_kib: 1048576`
        let one_gib_mapping: GuestRegionUffdMapping = serde_json::from_str(
            r#"{"base_host_virt_addr": 1073741824, "size": 2147483648, "offset": 0, "page_size_kib": 1048576}"#,
        )
        .expect("1 GiB page_size_kib JSON should parse");
        assert_eq!(
            one_gib_mapping.effective_page_size_bytes(),
            1024 * 1024 * 1024
        );
    }

    struct VecPageSource(Vec<u8>);

    impl VecPageSource {
        fn new(data: Vec<u8>) -> Self {
            Self(data)
        }
    }

    impl PageSource for VecPageSource {
        fn logical_bytes(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
            let start = usize::try_from(offset).expect("usize");
            let slice = &self.0[start..start + buf.len()];
            buf.copy_from_slice(slice);
            if slice.iter().all(|&b| b == 0) {
                Ok(PageContent::Zero)
            } else {
                Ok(PageContent::Data)
            }
        }
    }

    #[test]
    fn working_set_recorder_tracks_first_access_order_deduplicates_and_enforces_budget() {
        const BASE: u64 = 0x7f00_0000_0000;
        let page = DEFAULT_PAGE_SIZE;
        let chunk_bytes: u32 = 256 * 1024; // 64 pages per chunk
        let total_pages = 64 * 10; // 10 chunks = 2.5 MiB
        let mut backing = vec![0_u8; total_pages * page];
        for p in 0..total_pages {
            backing[p * page] = u8::try_from((p % 251) + 1).expect("u8");
        }
        let source = VecPageSource::new(backing);
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE,
            size: total_pages * page,
            offset: 0,
            page_size: Some(page),
        }])
        .expect("region map");

        // 1) Disabled mode (`recorder = None`) resolves normally with zero recording state.
        let bitmaps_disabled = RegionBitmap::for_regions(&map);
        let stats_disabled = UffdStats::new();
        let mut ops_disabled = MockUffdOps::default();
        let res = super::resolve_fault_with_recorder_ops(
            &map,
            &bitmaps_disabled,
            None,
            &source,
            &mut ops_disabled,
            &stats_disabled,
            None,
            BASE + (5 * 64 + 3) * page as u64 + 123,
            1,
        )
        .expect("disabled resolve ok");
        assert!(matches!(res, FaultResolution::Copied { pages: 1, .. }));

        // 2) Enabled mode records unique 4 KiB pages + 256 KiB chunks in exact first-access order.
        // Budget = 512 KiB -> max 2 chunks (2 * 256 KiB), max 128 pages (128 * 4 KiB).
        let recorder = super::WorkingSetRecorder::new(512 * 1024, chunk_bytes);
        let bitmaps = RegionBitmap::for_regions(&map);
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        // Access order: chunk 7 (page 2), chunk 2 (page 0), chunk 7 again (page 5),
        // chunk 2 again (duplicate page 0), chunk 9 (exceeds 2-chunk budget!).
        let fault_pages = [
            (7 * 64 + 2) * page as u64 + 77, // chunk 7, page 450 (unaligned -> aligned down)
            (2 * 64) * page as u64,          // chunk 2, page 128
            (7 * 64 + 5) * page as u64,      // chunk 7 (dedup), page 453
            (2 * 64) * page as u64,          // already populated -> wake, not recorded again
            (9 * 64 + 1) * page as u64, // chunk 9 (over 2-chunk budget!), page 577 (within 128-page cap)
        ];
        for addr_rel in fault_pages {
            super::resolve_fault_with_recorder_ops(
                &map,
                &bitmaps,
                None,
                &source,
                &mut ops,
                &stats,
                Some(&recorder),
                BASE + addr_rel,
                1,
            )
            .expect("resolve fault ok");
        }

        let trace = recorder.snapshot();
        assert_eq!(trace.chunk_bytes, chunk_bytes);
        assert_eq!(trace.page_size, 4096);
        assert_eq!(
            trace.chunk_indices,
            vec![7, 2],
            "chunks must be deduplicated in exact first-access order and capped at budget"
        );
        assert_eq!(
            trace.page_offsets,
            vec![
                (7 * 64 + 2) * page as u64,
                (2 * 64) * page as u64,
                (7 * 64 + 5) * page as u64,
                (9 * 64 + 1) * page as u64,
            ]
        );

        // 3) Stopping the recorder immediately skips subsequent faults.
        recorder.stop();
        assert!(!recorder.is_active());
        super::resolve_fault_with_recorder_ops(
            &map,
            &bitmaps,
            None,
            &source,
            &mut ops,
            &stats,
            Some(&recorder),
            BASE + (3 * 64) * page as u64,
            1,
        )
        .expect("post-stop resolve ok");
        assert_eq!(recorder.snapshot().page_offsets, trace.page_offsets);
        assert_eq!(recorder.snapshot().chunk_indices, trace.chunk_indices);

        // 4) Strict page+chunk budget cap sets `budget_reached` and stops recording.
        let tight = super::WorkingSetRecorder::new(4096, 4096);
        tight.record_page(8192);
        assert!(tight.is_budget_reached());
        tight.record_page(16_384);
        let tight_trace = tight.snapshot();
        assert_eq!(tight_trace.page_offsets, vec![8192]);
        assert_eq!(tight_trace.chunk_indices, vec![2]);
        assert!(tight_trace.budget_reached);
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    fn working_set_replay_preempted_strictly_by_demand_faults_zero_deadlock_or_duplicate_copy() {
        const BASE_A: u64 = 0x7f10_0000_0000;
        const BASE_B: u64 = 0x7f20_0000_0000;
        let page = DEFAULT_PAGE_SIZE;
        let total_pages = 64;
        let mut backing = vec![0_u8; total_pages * page];
        for p in 0..total_pages {
            // Make every 4th page all-zero and others uniquely tagged non-zero.
            if p % 4 != 0 {
                backing[p * page..p * page + 4]
                    .copy_from_slice(&u32::try_from(p + 1000).expect("u32").to_le_bytes());
            }
        }
        let source = VecPageSource::new(backing);
        let map = UffdRegionMap::new(vec![
            GuestRegionUffdMapping {
                base_host_virt_addr: BASE_A,
                size: 32 * page,
                offset: 0,
                page_size: Some(page),
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: BASE_B,
                size: 32 * page,
                offset: (32 * page) as u64,
                page_size: Some(page),
            },
        ])
        .expect("region map");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let stats = UffdStats::new();

        // Schedule scattered pages across both regions with batch size 2 so
        // injected demand faults, EAGAIN, Partial, and REMOVE interleave mid-replay.
        let hot_pages: Vec<u64> = vec![
            (50 * page) as u64,
            (51 * page) as u64,
            (10 * page) as u64,
            (11 * page) as u64,
            (12 * page) as u64,
            (13 * page) as u64,
            (40 * page) as u64,
            (41 * page) as u64,
            (5 * page) as u64,
            (6 * page) as u64,
        ];
        let mut plan = super::WorkingSetReplayPlan::from_chunks_and_pages(0, &[], &hot_pages, page);
        plan.max_batch_pages = 2;

        // Track every copied/zeroed host VA and panic on any duplicate copy without an intervening REMOVE!
        struct StrictPreemptionOps {
            mapped: std::collections::HashSet<u64>,
            event_order: Vec<(&'static str, u64)>,
            copy_calls: usize,
            inject_partial_once: bool,
            inject_eagain_once: bool,
            queue: Rc<RefCell<VecDeque<UffdReadStatus>>>,
        }

        impl UffdOps for StrictPreemptionOps {
            fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
                self.copy_calls += 1;
                if self.copy_calls == 1 {
                    // Right after the first replay batch starts, inject a high-priority
                    // foreground demand fault on page 25 (region 0) AND page 11 (in replay plan)
                    // PLUS a REMOVE on page 41 (discarding it before replay reaches it!).
                    let mut q = self.queue.borrow_mut();
                    q.push_back(UffdReadStatus::Message(UffdMsg {
                        event: UFFD_EVENT_REMOVE,
                        arg: [
                            BASE_B + (9 * DEFAULT_PAGE_SIZE) as u64,  // page 41
                            BASE_B + (10 * DEFAULT_PAGE_SIZE) as u64, // excl
                            0,
                        ],
                        ..UffdMsg::default()
                    }));
                    q.push_back(UffdReadStatus::Message(UffdMsg {
                        event: UFFD_EVENT_PAGEFAULT,
                        arg: [0, BASE_A + (25 * DEFAULT_PAGE_SIZE) as u64, 0],
                        ..UffdMsg::default()
                    }));
                    q.push_back(UffdReadStatus::Message(UffdMsg {
                        event: UFFD_EVENT_PAGEFAULT,
                        arg: [0, BASE_A + (11 * DEFAULT_PAGE_SIZE) as u64, 0],
                        ..UffdMsg::default()
                    }));
                }
                if self.inject_partial_once && data.len() >= 2 * DEFAULT_PAGE_SIZE {
                    self.inject_partial_once = false;
                    assert!(
                        self.mapped.insert(dst),
                        "duplicate copy on partial page 0x{dst:x}"
                    );
                    self.event_order.push(("copy-partial", dst));
                    return Err(UffdOpError::Partial {
                        bytes: DEFAULT_PAGE_SIZE,
                    });
                }
                if self.inject_eagain_once {
                    self.inject_eagain_once = false;
                    return Err(UffdOpError::RetryPendingEvents);
                }
                let pages = data.len() / DEFAULT_PAGE_SIZE;
                for i in 0..pages {
                    let addr = dst + (i * DEFAULT_PAGE_SIZE) as u64;
                    assert!(
                        self.mapped.insert(addr),
                        "duplicate UFFDIO_COPY detected at 0x{addr:x}"
                    );
                    self.event_order.push(("copy", addr));
                }
                Ok(())
            }

            fn zero_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
                let pages = len / DEFAULT_PAGE_SIZE;
                for i in 0..pages {
                    let addr = dst + (i * DEFAULT_PAGE_SIZE) as u64;
                    assert!(
                        self.mapped.insert(addr),
                        "duplicate UFFDIO_ZEROPAGE detected at 0x{addr:x}"
                    );
                    self.event_order.push(("zero", addr));
                }
                Ok(())
            }

            fn wake_pages(&mut self, dst: u64, _len: usize) -> Result<(), UffdOpError> {
                self.event_order.push(("wake", dst));
                Ok(())
            }
        }

        let queue = Rc::new(RefCell::new(VecDeque::new()));
        let mut ops = StrictPreemptionOps {
            mapped: std::collections::HashSet::new(),
            event_order: Vec::new(),
            copy_calls: 0,
            inject_partial_once: true,
            inject_eagain_once: true,
            queue: Rc::clone(&queue),
        };
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: 1,
            scratch: &mut scratch,
        };
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::with_replay(map.len(), Some(plan));

        let mut steps = 0;
        loop {
            steps += 1;
            assert!(
                steps < 50,
                "dispatcher must converge cleanly with zero livelock"
            );
            let step = dispatcher.step(
                || {
                    Ok(queue
                        .borrow_mut()
                        .pop_front()
                        .unwrap_or(UffdReadStatus::WouldBlock))
                },
                &mut ctx,
                &mut ops,
                &shutdown,
            );
            assert_ne!(step, DispatchStep::Exit);
            if !dispatcher.has_remaining_replay() && !dispatcher.has_pending_faults() {
                break;
            }
        }

        let snap = stats.snapshot();
        assert!(
            snap.replay_preemptions >= 1,
            "foreground demand faults must preempt active replay: {snap:?}"
        );
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.remove_events, 1);

        // Verify foreground demand fault on page 25 was serviced BEFORE later replay pages (page 5/6)!
        let pos_demand_25 = ops
            .event_order
            .iter()
            .position(|&(_, addr)| addr == BASE_A + (25 * page) as u64)
            .expect("demand fault page 25 must be mapped");
        let pos_replay_5 = ops
            .event_order
            .iter()
            .position(|&(_, addr)| addr == BASE_A + (5 * page) as u64)
            .expect("replay page 5 must be mapped");
        assert!(
            pos_demand_25 < pos_replay_5,
            "demand fault on page 25 must preempt remaining replay pages (demand={pos_demand_25}, replay={pos_replay_5})"
        );

        // Verify removed page 41 was NEVER copied from stale snapshot bytes by replay!
        let removed_page_41_addr = BASE_B + (9 * page) as u64;
        assert!(
            !ops.mapped.contains(&removed_page_41_addr),
            "replay must never resurrect page 41 after UFFD_EVENT_REMOVE"
        );
        assert!(removed_bitmaps[1].is_set(9));

        // Every other hot page in the replay plan + demand fault page 25 is populated!
        assert!(bitmaps[0].is_set(25));
        assert!(bitmaps[0].is_set(11));
        assert!(bitmaps[0].is_set(5));
        assert!(bitmaps[1].is_set(18)); // page 50
        assert!(bitmaps[1].is_set(19)); // page 51
        assert!(bitmaps[1].is_set(8)); // page 40
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    fn working_set_replay_concurrent_cache_warmup_and_demand_preemption_multithreaded() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const BASE: u64 = 0x7f30_0000_0000;
        let page = DEFAULT_PAGE_SIZE;
        let total_pages = 32;

        // Progressive cache source: a background streamer warms pages 0..16 over
        // time while foreground demand faults read uncached pages directly.
        struct ProgressiveCachedSource {
            data: Vec<u8>,
            cached_pages: Vec<AtomicBool>,
            prefetch_active: AtomicBool,
            demand_reads: AtomicUsize,
        }

        impl PageSource for ProgressiveCachedSource {
            fn logical_bytes(&self) -> u64 {
                self.data.len() as u64
            }

            fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
                self.demand_reads.fetch_add(1, Ordering::Relaxed);
                let start = usize::try_from(offset).expect("usize");
                buf.copy_from_slice(&self.data[start..start + buf.len()]);
                let first_page = start / DEFAULT_PAGE_SIZE;
                let count = buf.len() / DEFAULT_PAGE_SIZE;
                for cached in self.cached_pages.iter().skip(first_page).take(count) {
                    cached.store(true, Ordering::Release);
                }
                Ok(PageContent::Data)
            }

            fn is_range_cached(&self, offset: u64, len: usize) -> bool {
                let start = usize::try_from(offset).expect("usize");
                let first_page = start / DEFAULT_PAGE_SIZE;
                let count = len.div_ceil(DEFAULT_PAGE_SIZE);
                (first_page..first_page + count)
                    .all(|p| self.cached_pages[p].load(Ordering::Acquire))
            }

            fn try_read_cached_range(
                &self,
                offset: u64,
                buf: &mut [u8],
            ) -> io::Result<Option<PageContent>> {
                if !self.is_range_cached(offset, buf.len()) {
                    return Ok(None);
                }
                let start = usize::try_from(offset).expect("usize");
                buf.copy_from_slice(&self.data[start..start + buf.len()]);
                Ok(Some(PageContent::Data))
            }

            fn is_prefetch_active(&self) -> bool {
                self.prefetch_active.load(Ordering::Acquire)
            }
        }

        let mut raw = vec![0x5A_u8; total_pages * page];
        for p in 0..total_pages {
            raw[p * page] = u8::try_from((p % 251) + 1).expect("u8");
        }
        let source = StdArc::new(ProgressiveCachedSource {
            data: raw,
            cached_pages: (0..total_pages).map(|_| AtomicBool::new(false)).collect(),
            prefetch_active: AtomicBool::new(true),
            demand_reads: AtomicUsize::new(0),
        });

        // Replay plan covers scattered pages [20, 4, 28, 12] (none cached initially!).
        let replay_pages = vec![
            (20 * page) as u64,
            (4 * page) as u64,
            (28 * page) as u64,
            (12 * page) as u64,
        ];
        let mut plan =
            super::WorkingSetReplayPlan::from_chunks_and_pages(0, &[], &replay_pages, page);
        plan.max_batch_pages = 1;

        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE,
            size: total_pages * page,
            offset: 0,
            page_size: Some(page),
        }])
        .expect("map");
        let bitmaps = RegionBitmap::for_regions(&map);
        let removed_bitmaps = RegionBitmap::for_regions(&map);
        let stats = UffdStats::new();
        let shutdown = AtomicBool::new(false);

        let shared_queue = StdArc::new(std::sync::Mutex::new(VecDeque::<UffdReadStatus>::new()));
        let bg_source = StdArc::clone(&source);
        let bg_queue = StdArc::clone(&shared_queue);

        // Background thread simulates WAN working-set streamer warming pages in
        // recorded order while concurrently injecting a demand fault on uncached page 2!
        let bg = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2));
            // Inject demand fault on page 2 while replay is waiting on uncached page 20!
            bg_queue
                .lock()
                .expect("lock")
                .push_back(UffdReadStatus::Message(UffdMsg {
                    event: UFFD_EVENT_PAGEFAULT,
                    arg: [0, BASE + (2 * page) as u64, 0],
                    ..UffdMsg::default()
                }));
            std::thread::sleep(Duration::from_millis(2));
            for &p in &[20_usize, 4, 28, 12] {
                bg_source.cached_pages[p].store(true, Ordering::Release);
                std::thread::sleep(Duration::from_millis(1));
            }
            bg_source.prefetch_active.store(false, Ordering::Release);
        });

        let mut ops = MockUffdOps::default();
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: source.as_ref(),
            stats: &stats,
            recorder: None,
            max_batch_pages: 1,
            scratch: &mut scratch,
        };
        let mut dispatcher = UffdEventDispatcher::with_replay(map.len(), Some(plan));
        let mut saw_wait_for_cache = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);

        while dispatcher.has_remaining_replay() || dispatcher.has_pending_faults() {
            assert!(
                std::time::Instant::now() < deadline,
                "concurrent replay + demand preemption timed out"
            );
            dispatcher.clear_replay_cache_wait();
            let step = dispatcher.step(
                || {
                    Ok(shared_queue
                        .lock()
                        .expect("lock")
                        .pop_front()
                        .unwrap_or(UffdReadStatus::WouldBlock))
                },
                &mut ctx,
                &mut ops,
                &shutdown,
            );
            assert_ne!(step, DispatchStep::Exit);
            if step == DispatchStep::WaitForCache {
                saw_wait_for_cache = true;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        bg.join().expect("bg thread ok");

        assert!(
            saw_wait_for_cache,
            "replay must yield WaitForCache while WAN streamer warms chunks"
        );
        // Demand fault on page 2 must have resolved FIRST, before replay pages arrived!
        assert!(bitmaps[0].is_set(2));
        for &p in &[20_usize, 4, 28, 12] {
            assert!(bitmaps[0].is_set(p), "replay page {p} must be populated");
        }
        // Zero duplicate copies across all 5 mapped pages (1 demand + 4 replay)!
        let unique_addrs: std::collections::HashSet<u64> =
            ops.copies.iter().map(|(addr, _)| *addr).collect();
        assert_eq!(unique_addrs.len(), 5);
        assert_eq!(ops.copies.len(), 5, "zero duplicate UFFDIO_COPY calls");
        assert_eq!(ops.copies[0].0, BASE + (2 * page) as u64);
        let snap = stats.snapshot();
        assert_eq!(snap.replay_pages_copied, 4);
        assert_eq!(snap.errors, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn batched_page_source_collapses_scattered_replay_and_preserves_demand_preemption() {
        use std::sync::atomic::{AtomicU64, Ordering};

        use crate::{WorkingSetReplayPlan, WorkingSetReplayRange};

        const BASE: u64 = 0x7000_0000;

        struct CountingBatchedSource {
            inner: VecPageSource,
            batch_calls: AtomicU64,
            batched_slices: AtomicU64,
        }

        impl PageSource for CountingBatchedSource {
            fn logical_bytes(&self) -> u64 {
                self.inner.logical_bytes()
            }

            fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
                self.inner.read_range(offset, buf)
            }

            fn supports_batched_cached_reads(&self) -> bool {
                true
            }

            fn try_read_cached_ranges_batch(
                &self,
                ops: &mut [(u64, &mut [u8])],
                out: &mut [Option<PageContent>],
            ) -> io::Result<()> {
                self.batch_calls.fetch_add(1, Ordering::Relaxed);
                self.batched_slices
                    .fetch_add(ops.len() as u64, Ordering::Relaxed);
                for ((offset, buf), slot) in ops.iter_mut().zip(out.iter_mut()) {
                    *slot = self.inner.try_read_cached_range(*offset, buf)?;
                }
                Ok(())
            }
        }

        let page = DEFAULT_PAGE_SIZE;
        let total_pages = 128_usize;
        let mut backing = vec![0_u8; total_pages * page];
        for p in 0..total_pages {
            if p % 2 == 1 {
                backing[p * page..(p + 1) * page].fill(u8::try_from((p % 250) + 1).unwrap_or(1));
            }
        }

        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE,
            size: total_pages * page,
            offset: 0,
            page_size: Some(page),
        }])
        .expect("region map");
        let bitmaps: Vec<RegionBitmap> = map
            .regions()
            .iter()
            .map(|r| RegionBitmap::new(r.page_count))
            .collect();
        let removed_bitmaps: Vec<RegionBitmap> = map
            .regions()
            .iter()
            .map(|r| RegionBitmap::new(r.page_count))
            .collect();
        // Mark page 10 (present in `i * 3 + 1` at i = 3) as UFFD_EVENT_REMOVE'd — replay MUST NOT
        // resurrect it!
        removed_bitmaps[0].set_range(10, 1);

        // 20 scattered non-contiguous 1-page working-set ranges: pages 1, 4, 7, 10, ..., 58.
        let ranges: Vec<WorkingSetReplayRange> = (0..20_usize)
            .map(|i| WorkingSetReplayRange {
                logical_offset: ((i * 3 + 1) * page) as u64,
                byte_len: page,
            })
            .collect();
        let plan = WorkingSetReplayPlan {
            ranges,
            max_batch_pages: 4,
        };

        let source = CountingBatchedSource {
            inner: VecPageSource(backing),
            batch_calls: AtomicU64::new(0),
            batched_slices: AtomicU64::new(0),
        };
        let stats = UffdStats::default();
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: Some(&removed_bitmaps),
            source: &source,
            max_batch_pages: 1,
            stats: &stats,
            scratch: &mut scratch,
            recorder: None,
        };
        let mut ops = MockUffdOps::default();
        let shutdown = AtomicBool::new(false);
        let mut dispatcher = UffdEventDispatcher::with_replay(map.len(), Some(plan));

        // Queue a foreground demand fault on page 7 (which is also inside the replay plan).
        let mut pending_msgs = VecDeque::from([UffdReadStatus::Message(UffdMsg {
            event: UFFD_EVENT_PAGEFAULT,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            arg: [0, BASE + (7 * page) as u64, 0],
        })]);
        while dispatcher.has_remaining_replay() || dispatcher.has_pending_faults() {
            let step = dispatcher.step(
                || {
                    Ok(pending_msgs
                        .pop_front()
                        .unwrap_or(UffdReadStatus::WouldBlock))
                },
                &mut ctx,
                &mut ops,
                &shutdown,
            );
            assert_ne!(step, DispatchStep::Exit);
        }

        // All 20 scattered ranges (minus page 7 already demand-resolved and page 10 removed = 18
        // slices) must have been fetched in ONE single batched I/O call!
        assert_eq!(source.batch_calls.load(Ordering::Relaxed), 1);
        assert_eq!(source.batched_slices.load(Ordering::Relaxed), 18);
        assert!(
            !bitmaps[0].is_set(10),
            "removed page 10 must never be resurrected"
        );
        assert!(
            bitmaps[0].is_set(7),
            "demand fault page 7 must be populated"
        );
        // Foreground demand fault on page 7 must have been injected FIRST!
        assert_eq!(ops.copies[0].0, BASE + (7 * page) as u64);
        assert_eq!(stats.snapshot().errors, 0);
    }

    #[test]
    fn hugepage_2m_zero_fault_uses_copy_never_zeropage_and_caps_prefetch_by_bytes() {
        use super::{
            DEFAULT_PREFETCH_PAGES, HUGEPAGE_SIZE_2M, effective_batch_pages_for_page_size,
        };

        const BASE: u64 = 0x4000_0000;
        let two_mib = HUGEPAGE_SIZE_2M;
        let total_pages = 16_usize; // 32 MiB region
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE,
            size: total_pages * two_mib,
            offset: 0,
            page_size: Some(two_mib),
        }])
        .expect("2 MiB region map");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: u64::try_from(total_pages * two_mib).expect("u64"),
        };
        let stats = UffdStats::new();
        let mut ops = MockUffdOps::default();

        // Even with max_batch_pages = 16 (32 MiB uncapped), byte-capping MUST
        // bound 2 MiB fault batches to 2 hugepages (4 MiB).
        assert_eq!(effective_batch_pages_for_page_size(16, two_mib), 2);
        assert_eq!(effective_batch_pages_for_page_size(1, two_mib), 1);
        assert_eq!(
            effective_batch_pages_for_page_size(16, DEFAULT_PAGE_SIZE),
            16
        );

        let plan = plan_fault_batch(
            &map,
            &bitmaps,
            BASE + 1234,
            DEFAULT_PREFETCH_PAGES,
            source.logical_bytes(),
        )
        .expect("plan 2 MiB batch");
        assert_eq!(plan.page_count, 2);
        assert_eq!(plan.byte_len(), 2 * two_mib);

        let resolution = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE + 1234,
            DEFAULT_PREFETCH_PAGES,
        )
        .expect("2 MiB zero fault should resolve via UFFDIO_COPY");
        assert_eq!(
            resolution,
            FaultResolution::Zeroed {
                addr: BASE,
                pages: 2,
                page_size: two_mib,
            }
        );
        assert!(
            ops.zeros.is_empty(),
            "hugetlbfs 2 MiB region must NEVER issue UFFDIO_ZEROPAGE"
        );
        assert_eq!(ops.copies.len(), 1);
        assert_eq!(ops.copies[0].0, BASE);
        assert_eq!(ops.copies[0].1.len(), 2 * two_mib);
        assert!(ops.copies[0].1.iter().all(|&b| b == 0));

        // EEXIST on a 2-page 2 MiB zero batch must retry single 2 MiB page via UFFDIO_COPY.
        ops.fail_copy_already_mapped_count = 1;
        let retry_res = resolve_fault_with_ops(
            &map,
            &bitmaps,
            &source,
            &mut ops,
            &stats,
            BASE + (2 * two_mib) as u64,
            DEFAULT_PREFETCH_PAGES,
        )
        .expect("EEXIST retry on 2 MiB zero batch should succeed");
        assert_eq!(
            retry_res,
            FaultResolution::Zeroed {
                addr: BASE + (2 * two_mib) as u64,
                pages: 1,
                page_size: two_mib,
            }
        );
        assert!(
            ops.zeros.is_empty(),
            "EEXIST fallback on 2 MiB hugetlbfs must also NEVER issue UFFDIO_ZEROPAGE"
        );
        assert_eq!(ops.copies.last().expect("single copy").1.len(), two_mib);
        let snap = stats.snapshot();
        assert_eq!(snap.pages_zeroed, 3);
        assert_eq!(snap.prefetch_pages, 1);
        assert_eq!(snap.errors, 0);
    }

    #[test]
    fn zeropage_einval_falls_back_to_copy_zero_pages_on_4k_region() {
        struct EinvalZeroOps {
            inner: MockUffdOps,
            zero_attempts: usize,
        }
        impl UffdOps for EinvalZeroOps {
            fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
                self.inner.copy_pages(dst, data)
            }
            fn zero_pages(&mut self, _dst: u64, _len: usize) -> Result<(), UffdOpError> {
                self.zero_attempts += 1;
                Err(UffdOpError::Io(io::Error::from(
                    io::ErrorKind::InvalidInput,
                )))
            }
            fn wake_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
                self.inner.wake_pages(dst, len)
            }
        }

        const BASE: u64 = 0x2000_0000;
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE,
            size: 4 * DEFAULT_PAGE_SIZE,
            offset: 0,
            page_size: Some(DEFAULT_PAGE_SIZE),
        }])
        .expect("4 KiB region map");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: (4 * DEFAULT_PAGE_SIZE) as u64,
        };
        let stats = UffdStats::new();
        let mut ops = EinvalZeroOps {
            inner: MockUffdOps::default(),
            zero_attempts: 0,
        };

        let res = resolve_fault_with_ops(&map, &bitmaps, &source, &mut ops, &stats, BASE, 2)
            .expect("EINVAL from UFFDIO_ZEROPAGE should fall back to UFFDIO_COPY");
        assert_eq!(
            res,
            FaultResolution::Zeroed {
                addr: BASE,
                pages: 2,
                page_size: DEFAULT_PAGE_SIZE,
            }
        );
        assert_eq!(ops.zero_attempts, 1);
        assert_eq!(ops.inner.copies.len(), 1);
        assert_eq!(ops.inner.copies[0].0, BASE);
        assert_eq!(ops.inner.copies[0].1.len(), 2 * DEFAULT_PAGE_SIZE);
        assert!(ops.inner.copies[0].1.iter().all(|&b| b == 0));
    }

    #[test]
    fn working_set_recorder_and_replay_support_2m_hugepages_without_zeropage() {
        use super::{
            DEFAULT_PREFETCH_PAGES, DEFAULT_WORKING_SET_CHUNK_BYTES, HUGEPAGE_SIZE_2M,
            WorkingSetRecorder, WorkingSetReplayPlan, WorkingSetReplayRange,
        };

        const BASE: u64 = 0x8000_0000;
        let two_mib = HUGEPAGE_SIZE_2M;
        let recorder = WorkingSetRecorder::with_page_size(
            64 * 1024 * 1024,
            DEFAULT_WORKING_SET_CHUNK_BYTES,
            u32::try_from(two_mib).expect("u32"),
        );
        // Touch inside 2 MiB page #1 (offset 2 MiB + 4096): must align page_offset to 2 MiB
        // and record all 8 underlying 256 KiB storage chunks [8..16).
        recorder.record_page((two_mib + 4096) as u64);
        let trace = recorder.snapshot();
        assert_eq!(trace.chunk_bytes, DEFAULT_WORKING_SET_CHUNK_BYTES);
        assert_eq!(trace.page_size, u32::try_from(two_mib).expect("u32"));
        assert_eq!(trace.page_offsets, vec![two_mib as u64]);
        assert_eq!(trace.chunk_indices, vec![8, 9, 10, 11, 12, 13, 14, 15]);

        // Replay an 8 MiB (4 x 2 MiB) all-zero working-set range on a 2 MiB hugetlbfs region:
        // must never invoke UFFDIO_ZEROPAGE and must cap each replay copy batch to <= 4 MiB.
        let map = UffdRegionMap::new(vec![GuestRegionUffdMapping {
            base_host_virt_addr: BASE,
            size: 8 * two_mib,
            offset: 0,
            page_size: Some(two_mib),
        }])
        .expect("2 MiB region map");
        let bitmaps = RegionBitmap::for_regions(&map);
        let source = ZeroPageSource {
            logical_bytes: (8 * two_mib) as u64,
        };
        let stats = UffdStats::new();
        let mut scratch = Vec::new();
        let mut ctx = FaultContext {
            region_map: &map,
            bitmaps: &bitmaps,
            removed_bitmaps: None,
            source: &source,
            stats: &stats,
            recorder: None,
            max_batch_pages: DEFAULT_PREFETCH_PAGES,
            scratch: &mut scratch,
        };
        let plan = WorkingSetReplayPlan {
            ranges: vec![WorkingSetReplayRange {
                logical_offset: 0,
                byte_len: 4 * two_mib,
            }],
            max_batch_pages: DEFAULT_PREFETCH_PAGES,
        };
        let mut dispatcher = UffdEventDispatcher::with_replay(map.len(), Some(plan));
        let mut ops = MockUffdOps::default();
        let shutdown = AtomicBool::new(false);
        while dispatcher.has_remaining_replay() {
            let step = dispatcher.step(
                || Ok(UffdReadStatus::WouldBlock),
                &mut ctx,
                &mut ops,
                &shutdown,
            );
            assert_ne!(step, DispatchStep::Exit);
        }
        assert!(
            ops.zeros.is_empty(),
            "2 MiB working-set replay must NEVER issue UFFDIO_ZEROPAGE"
        );
        assert_eq!(
            ops.copies.len(),
            2,
            "4 x 2 MiB range must split into 2 x 4 MiB batches"
        );
        assert!(ops.copies.iter().all(|(_, data)| data.len() == 2 * two_mib));
        assert_eq!(stats.snapshot().replay_pages_zeroed, 4);
    }

    #[test]
    fn relocate_socket_path_redirects_shutdown_unlink_to_tombstone() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-uffd-reloc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                % 1_000_000
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let canonical = dir.join("canonical.sock");
        let tombstone = dir.join("tombstone.sock");
        std::fs::write(&canonical, b"gen2").expect("write canonical");
        std::fs::write(&tombstone, b"gen1").expect("write tombstone");

        let mut handle = crate::UffdServerHandle {
            socket_path: canonical.clone(),
            shutdown: Arc::new(AtomicBool::new(false)),
            stats: Arc::new(UffdStats::default()),
            join_handle: None,
        };
        handle.relocate_socket_path(tombstone.clone());
        assert_eq!(handle.socket_path(), tombstone.as_path());
        handle.shutdown();
        assert!(
            canonical.exists(),
            "relocated UffdServerHandle::shutdown must preserve canonical gen 2 socket"
        );
        assert!(
            !tombstone.exists(),
            "relocated UffdServerHandle::shutdown must unlink tombstone socket"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
