//! Copy-on-Write (`CoW`) block device layered over either a node-wide shared
//! [`mabox_storage::LazyChunkedRootfs`] OR **any** read-only POSIX `.ext4` base
//! file (e.g., Lustre, CPFS, 3FS, `JuiceFS`, NFS, or a secondary cold local
//! disk), plus [`mabox_storage::WritableCloneBackend`] integration for
//! `mabox-ublk`.
//!
//! Each Firecracker microVM gets its own sparse per-sandbox `cow.overlay` file
//! on local `NVMe` and a compact 4 KiB dirty bitmap (64 KiB of RAM for a 2 GiB
//! rootfs):
//! - Clean 4 KiB blocks (`bitmap == 0`) are served lazily on demand from either
//!   the shared [`LazyChunkedRootfs`] (coalesced HTTP Range-GETs + local sparse
//!   write-through chunk cache, fail-closed per-chunk SHA-256) OR via read-only
//!   POSIX `pread` through a bounded node-local [`PosixBaseReadCache`] shared
//!   across concurrent sandboxes (zero bytes ever written to the base).
//! - Dirty or discarded 4 KiB blocks (`bitmap == 1`) are served directly from
//!   `cow.overlay` (sparse holes return exact zeros at 0 disk cost).
//! - On `snapshot()` / `pause()`, [`LazyCowRootfsDevice::export_dirty_extents`]
//!   yields the exact contiguous dirty byte ranges in `O(dirty blocks)` so
//!   `mabox-storage` can commit a compact [`DiskDeltaRef`] without downloading
//!   or copying the multi-GiB base rootfs image.
//! - [`UblkCowWritableCloneBackend`] plugs directly into
//!   [`mabox_storage::LayerStore::with_writable_clone_backend`] with automatic
//!   3-tier capability selection:
//!   1. Same-FS `FICLONE` / APFS `clonefile` O(1) reflink.
//!   2. Cross-FS (or non-reflink) + Linux `/dev/ublk-control` -> `mabox-ublk`
//!      `CoW` block device (`/dev/ublkb<id>`).
//!   3. Fallback when `/dev/ublk-control` is absent -> atomic local cached copy
//!      + O(1) local `FICLONE` reflink.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::ublk_gen_roll::{
    DEFAULT_MAX_SEALED_GENERATIONS, SealedGenExportPhase, StandbyOverlaySlot, UblkGenRollError,
    UblkGenRollEvent, UblkGenRollFsm, UblkGenRollState,
};
use mabox_storage::{
    BlobRef, CheckpointLocalCommit, DEFAULT_MEMORY_CHUNK_BYTES,
    DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES, DiskCloneMode, DiskCloneOutcome, DiskDeltaRef,
    LayerStore, LazyChunkedRootfs, LazyMemoryStatsSnapshot, LiveCowSnapshotSource,
    ReflinkWritableCloneBackend, RuntimeCompatFingerprint, StorageError, WorkingSetProfile,
    WritableCloneBackend, WritableCloneStrategy, WritableLayerHandle,
    select_writable_clone_strategy,
};
use serde::{Deserialize, Serialize};

use crate::linux_ublk::{LinuxUblkCowBackend, is_ublk_supported};

/// Granularity of the per-sandbox `CoW` dirty bitmap (4 KiB).
pub const COW_BLOCK_BYTES: usize = 4096;

/// Default page size for the shared node-local [`PosixBaseReadCache`] (64 KiB).
pub const DEFAULT_BASE_CACHE_PAGE_BYTES: usize = 64 * 1024;

/// Default total memory cap for the shared node-local [`PosixBaseReadCache`] (64 MiB).
pub const DEFAULT_BASE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default background export/compaction I/O bandwidth ceiling (64 MiB/s) so
/// throttled reads from immutable sealed overlay generations never starve live
/// guest `NVMe` IOPS.
pub const DEFAULT_BACKGROUND_IO_MAX_BYTES_PER_SEC: u64 = 64 * 1024 * 1024;

/// Configuration governing [`LazyCowRootfsDevice`] generation overlay rolling,
/// throttled background export, and bounded sealed-chain compaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationRollConfig {
    /// Hard upper bound on immutable sealed generations retained in the read
    /// chain before [`LazyCowRootfsDevice::roll_generation`] fails closed
    /// (default `3`, minimum `1`).
    pub max_sealed_generations: u8,
    /// Optional background I/O rate limit in bytes/sec for exporting dirty
    /// extents and compacting sealed generations (`None` or `Some(0)` disables
    /// pacing).
    pub background_io_max_bytes_per_sec: Option<u64>,
}

impl Default for GenerationRollConfig {
    fn default() -> Self {
        Self {
            max_sealed_generations: DEFAULT_MAX_SEALED_GENERATIONS,
            background_io_max_bytes_per_sec: Some(DEFAULT_BACKGROUND_IO_MAX_BYTES_PER_SEC),
        }
    }
}

/// Point-in-time telemetry snapshot for [`LazyCowRootfsDevice`] generation rolls
/// and background compaction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GenerationRollStats {
    pub active_gen_id: u64,
    pub sealed_depth: usize,
    pub max_sealed_generations: u8,
    pub standby_ready: bool,
    pub total_rolls: u64,
    pub total_compactions: u64,
    pub last_roll_duration_ns: u64,
    pub background_bytes_throttled: u64,
    pub background_throttle_sleeps: u64,
}

/// Default logical chunk granularity recorded by [`RootfsWorkingSetRecorder`] (256 KiB).
pub const DEFAULT_ROOTFS_WORKING_SET_CHUNK_BYTES: u32 = DEFAULT_MEMORY_CHUNK_BYTES;

/// Snapshot of unique accessed rootfs chunks captured by a
/// [`RootfsWorkingSetRecorder`] in exact first-access order (Issue #92).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RootfsWorkingSetTrace {
    /// Logical chunk granularity in bytes (typically 64 KiB or 256 KiB).
    pub chunk_bytes: u32,
    /// Unique accessed rootfs chunk indices in exact first-access order.
    pub chunk_indices: Vec<u32>,
    /// Total clean base-read operations observed while recording was active.
    pub total_reads_observed: u64,
    /// `true` when the recorder hit its configured working-set chunk cap.
    pub budget_reached: bool,
}

#[derive(Default)]
struct RootfsWorkingSetRecorderInner {
    seen_chunks: HashSet<u32>,
    chunk_indices: Vec<u32>,
    total_reads_observed: u64,
}

/// Bounded-budget, first-access-ordered rootfs block-access recorder attached
/// optionally to [`LazyCowRootfsDevice`] during Golden Snapshot probe windows.
///
/// Normal runtime restores leave `working_set_recorder = None`, incurring zero
/// allocation, lock, or atomic overhead.
pub struct RootfsWorkingSetRecorder {
    chunk_bytes: u32,
    max_chunks: usize,
    stopped: AtomicBool,
    budget_reached: AtomicBool,
    inner: Mutex<RootfsWorkingSetRecorderInner>,
}

impl fmt::Debug for RootfsWorkingSetRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootfsWorkingSetRecorder")
            .field("chunk_bytes", &self.chunk_bytes)
            .field("max_chunks", &self.max_chunks)
            .field("active", &self.is_active())
            .field("budget_reached", &self.is_budget_reached())
            .finish_non_exhaustive()
    }
}

impl RootfsWorkingSetRecorder {
    /// Creates a recorder bounded to `max_working_set_bytes` at `chunk_bytes`
    /// granularity (e.g., 64 KiB or 256 KiB).
    #[must_use]
    pub fn new(max_working_set_bytes: u64, chunk_bytes: u32) -> Self {
        let chunk_bytes = chunk_bytes.max(u32::try_from(COW_BLOCK_BYTES).unwrap_or(4096));
        let max_chunks =
            usize::try_from(max_working_set_bytes.div_ceil(u64::from(chunk_bytes))).unwrap_or(0);
        Self {
            chunk_bytes,
            max_chunks,
            stopped: AtomicBool::new(false),
            budget_reached: AtomicBool::new(max_chunks == 0),
            inner: Mutex::new(RootfsWorkingSetRecorderInner::default()),
        }
    }

    /// Creates a recorder with default 16 MiB budget and 256 KiB chunk granularity.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(
            DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES,
            DEFAULT_ROOTFS_WORKING_SET_CHUNK_BYTES,
        )
    }

    /// Records every chunk overlapping `[offset, offset + len)` in first-access order.
    #[inline]
    pub fn record_range(&self, offset: u64, len: u64) {
        if len == 0
            || self.stopped.load(Ordering::Acquire)
            || self.budget_reached.load(Ordering::Acquire)
        {
            return;
        }
        let Some(end) = offset.checked_add(len) else {
            return;
        };
        let chunk_size = u64::from(self.chunk_bytes);
        let first_chunk = offset / chunk_size;
        let last_chunk = (end - 1) / chunk_size;

        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.total_reads_observed = inner.total_reads_observed.saturating_add(1);
        for chunk_u64 in first_chunk..=last_chunk {
            if inner.chunk_indices.len() >= self.max_chunks {
                self.budget_reached.store(true, Ordering::Release);
                break;
            }
            if let Ok(ci) = u32::try_from(chunk_u64)
                && inner.seen_chunks.insert(ci)
            {
                inner.chunk_indices.push(ci);
                if inner.chunk_indices.len() >= self.max_chunks {
                    self.budget_reached.store(true, Ordering::Release);
                    break;
                }
            }
        }
    }

    /// Stops recording further rootfs accesses immediately.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    /// Returns `true` while recording has not been stopped.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
    }

    /// Returns `true` once the configured chunk budget has been reached.
    #[must_use]
    pub fn is_budget_reached(&self) -> bool {
        self.budget_reached.load(Ordering::Acquire)
    }

    /// Returns the configured chunk granularity in bytes.
    #[must_use]
    pub const fn chunk_bytes(&self) -> u32 {
        self.chunk_bytes
    }

    /// Captures a point-in-time [`RootfsWorkingSetTrace`] preserving exact first-access order.
    #[must_use]
    pub fn snapshot(&self) -> RootfsWorkingSetTrace {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        RootfsWorkingSetTrace {
            chunk_bytes: self.chunk_bytes,
            chunk_indices: inner.chunk_indices.clone(),
            total_reads_observed: inner.total_reads_observed,
            budget_reached: self.budget_reached.load(Ordering::Acquire),
        }
    }
}
/// Direct local file backing target for Linux 6.14+ `UBLK_F_SUPPORT_ZERO_COPY`
/// `IORING_OP_READ_FIXED` / `IORING_OP_WRITE_FIXED` transfers (0 userspace copies).
///
/// Holds an owned `Arc<File>` so the file descriptor stays live for the entire
/// duration of an in-flight `io_uring` operation even if background generation
/// rolling replaces the active overlay file concurrently.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct DirectBackingFile {
    pub file: Arc<File>,
    pub file_offset: u64,
}

/// Abstract read-write block device consumed by the Linux `ublk` (`io_uring`)
/// queue worker and cross-platform unit tests.
pub trait CowBlockDevice: Send + Sync {
    /// Total logical capacity of the block device in bytes.
    fn logical_bytes(&self) -> u64;

    /// Reads `buf.len()` bytes starting at byte `offset`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on out-of-bounds access, remote/base fetch failure,
    /// or local overlay read failure.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Writes `data` starting at byte `offset`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on out-of-bounds access, RMW base-block fetch
    /// failure, or local overlay write failure.
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Flushes dirty overlay writes to stable host storage.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `sync_data` fails.
    fn flush(&self) -> io::Result<()>;

    /// Discards / zeroes `[offset..offset + len)` in the `CoW` overlay.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on out-of-bounds access or overlay update failure.
    fn discard(&self, offset: u64, len: u64) -> io::Result<()>;

    /// Hints whether reading `[offset..offset + len)` is guaranteed to hit
    /// local storage (overlay or local POSIX base) without blocking on remote
    /// object-store I/O.
    fn is_local_fast_read(&self, _offset: u64, _len: usize) -> bool {
        false
    }

    /// Hints whether writing `[offset..offset + len)` can complete directly
    /// against the local overlay without fetching clean blocks from remote
    /// object storage for partial-block read-modify-write.
    fn is_local_fast_write(&self, _offset: u64, _len: usize) -> bool {
        false
    }

    /// Reports whether `[offset..offset + len)` is served entirely from a
    /// shared read-only local base file (zero dirty overlay blocks). Used by
    /// `mabox-ublk` to asynchronously evict duplicate `/dev/ublkb<id>` host
    /// block-device page cache pages while keeping the shared base file warm.
    fn is_shared_base_read(&self, _offset: u64, _len: usize) -> bool {
        false
    }

    /// Resolves a single contiguous local backing file covering `[offset..offset + len)`
    /// for Linux 6.14+ `UBLK_F_SUPPORT_ZERO_COPY` `IORING_OP_READ_FIXED` transfers.
    ///
    /// Returns `None` when the range spans multiple generations, requires remote
    /// object-store fetches, or cannot be served directly from a single local fd.
    #[cfg(unix)]
    fn direct_zero_copy_read_target(&self, _offset: u64, _len: usize) -> Option<DirectBackingFile> {
        None
    }

    /// Prepares a 4 KiB-aligned local overlay target for a Linux 6.14+
    /// `UBLK_F_SUPPORT_ZERO_COPY` `IORING_OP_WRITE_FIXED` transfer.
    ///
    /// Every `Some(...)` return MUST be paired with exactly one call to
    /// [`Self::complete_direct_zero_copy_write`] once the `io_uring` write finishes.
    #[cfg(unix)]
    fn prepare_direct_zero_copy_write_target(
        &self,
        _offset: u64,
        _len: usize,
    ) -> Option<DirectBackingFile> {
        None
    }

    /// Finalizes a zero-copy write started via
    /// [`Self::prepare_direct_zero_copy_write_target`], marking dirty blocks on
    /// success and releasing any generation-roll drain guard.
    fn complete_direct_zero_copy_write(&self, _offset: u64, _len: usize, _succeeded: bool) {}
}

/// Telemetry snapshot for [`PosixBaseReadCache`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PosixBaseReadCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub cached_pages: usize,
    pub cached_bytes: usize,
}

#[derive(Default)]
struct BaseReadCacheInner {
    pages: HashMap<Arc<str>, HashMap<u64, Arc<Vec<u8>>>>,
    order: VecDeque<(Arc<str>, u64)>,
    cached_pages: usize,
    cached_bytes: usize,
}

/// Bounded node-local read cache for immutable POSIX base `.ext4` files,
/// shared across concurrent sandboxes on the same worker node.
pub struct PosixBaseReadCache {
    page_bytes: usize,
    max_bytes: usize,
    inner: RwLock<BaseReadCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl fmt::Debug for PosixBaseReadCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PosixBaseReadCache")
            .field("page_bytes", &self.page_bytes)
            .field("max_bytes", &self.max_bytes)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl PosixBaseReadCache {
    /// Creates a bounded node-local read cache with custom `max_bytes` and `page_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize, page_bytes: usize) -> Self {
        let page_bytes = page_bytes.max(COW_BLOCK_BYTES);
        let max_bytes = max_bytes.max(page_bytes);
        Self {
            page_bytes,
            max_bytes,
            inner: RwLock::new(BaseReadCacheInner::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Creates a read cache with default page size (64 KiB) and capacity (64 MiB).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_BASE_CACHE_MAX_BYTES, DEFAULT_BASE_CACHE_PAGE_BYTES)
    }

    /// Returns a point-in-time snapshot of cache hit/miss/eviction metrics.
    #[must_use]
    pub fn stats(&self) -> PosixBaseReadCacheStats {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        PosixBaseReadCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            cached_pages: guard.cached_pages,
            cached_bytes: guard.cached_bytes,
        }
    }

    /// Reads `[offset..offset + buf.len())` from `file_id`, populating and
    /// serving aligned `page_bytes` chunks from the bounded shared cache.
    fn read_exact_at<F>(
        &self,
        file_id: &Arc<str>,
        logical_bytes: u64,
        offset: u64,
        buf: &mut [u8],
        mut read_raw: F,
    ) -> io::Result<()>
    where
        F: FnMut(u64, &mut [u8]) -> io::Result<()>,
    {
        let page_size = self.page_bytes as u64;
        let mut cursor = offset;
        let mut dst_pos = 0_usize;

        while dst_pos < buf.len() {
            let page_index = cursor / page_size;
            let page_start = page_index * page_size;
            let page_len = usize::try_from((logical_bytes - page_start).min(page_size))
                .unwrap_or(self.page_bytes);
            let in_page_off = usize::try_from(cursor - page_start).unwrap_or(0);
            let take = (page_len - in_page_off).min(buf.len() - dst_pos);

            // Shared read-lock hit path: zero key allocation and zero `Arc<str>`
            // refcount traffic across concurrent readers.
            let cached = {
                let guard = self
                    .inner
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard
                    .pages
                    .get(file_id.as_ref())
                    .and_then(|file_pages| file_pages.get(&page_index))
                    .cloned()
            };
            let page = if let Some(hit) = cached {
                self.hits.fetch_add(1, Ordering::Relaxed);
                hit
            } else {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let mut raw = vec![0_u8; page_len];
                read_raw(page_start, &mut raw)?;
                let arc = Arc::new(raw);
                let mut guard = self
                    .inner
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let already_present = guard
                    .pages
                    .get(file_id.as_ref())
                    .is_some_and(|file_pages| file_pages.contains_key(&page_index));
                if !already_present {
                    while guard.cached_bytes.saturating_add(page_len) > self.max_bytes
                        && let Some((evicted_file, evicted_page)) = guard.order.pop_front()
                    {
                        let removed_len = guard.pages.get_mut(&evicted_file).and_then(|m| {
                            let old = m.remove(&evicted_page)?;
                            Some((old.len(), m.is_empty()))
                        });
                        if let Some((old_len, empty)) = removed_len {
                            if empty {
                                guard.pages.remove(&evicted_file);
                            }
                            guard.cached_pages = guard.cached_pages.saturating_sub(1);
                            guard.cached_bytes = guard.cached_bytes.saturating_sub(old_len);
                            self.evictions.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    guard.cached_pages = guard.cached_pages.saturating_add(1);
                    guard.cached_bytes = guard.cached_bytes.saturating_add(page_len);
                    guard
                        .pages
                        .entry(Arc::clone(file_id))
                        .or_default()
                        .insert(page_index, Arc::clone(&arc));
                    guard.order.push_back((Arc::clone(file_id), page_index));
                }
                arc
            };

            buf[dst_pos..dst_pos + take].copy_from_slice(&page[in_page_off..in_page_off + take]);
            cursor += take as u64;
            dst_pos += take;
        }
        Ok(())
    }

    /// Warms up to `max_bytes` from the start of a read-only POSIX base file
    /// into this cache (e.g., ext4 superblock and metadata groups on prewarm).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening or reading `base_path` fails.
    pub fn warm_prefix(&self, base_path: &Path, max_bytes: usize) -> io::Result<usize> {
        let canonical = fs::canonicalize(base_path).unwrap_or_else(|_| base_path.to_path_buf());
        let file = File::open(&canonical)?;
        let meta = file.metadata()?;
        let logical_bytes = meta.len();
        if logical_bytes == 0 || max_bytes == 0 {
            return Ok(0);
        }
        let file_id: Arc<str> = Arc::from(format!("{}:{logical_bytes}", canonical.display()));
        let to_warm = usize::try_from(logical_bytes.min(max_bytes as u64)).unwrap_or(0);
        let mut scratch = vec![0_u8; to_warm];
        self.read_exact_at(&file_id, logical_bytes, 0, &mut scratch, |off, dst| {
            read_file_exact_at(&file, off, dst)
        })?;
        Ok(to_warm)
    }

    /// Warms recorded hot rootfs chunks from `base_path` into this cache in
    /// exact first-access order, bounded by `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening or reading `base_path` fails.
    pub fn warm_working_set(
        &self,
        base_path: &Path,
        chunk_bytes: u32,
        hot_chunk_indices: &[u32],
        max_bytes: usize,
    ) -> io::Result<usize> {
        if chunk_bytes == 0 || hot_chunk_indices.is_empty() || max_bytes == 0 {
            return Ok(0);
        }
        let canonical = fs::canonicalize(base_path).unwrap_or_else(|_| base_path.to_path_buf());
        let file = File::open(&canonical)?;
        let logical_bytes = file.metadata()?.len();
        if logical_bytes == 0 {
            return Ok(0);
        }
        let file_id: Arc<str> = Arc::from(format!("{}:{logical_bytes}", canonical.display()));
        let chunk_size = u64::from(chunk_bytes);
        let budget = max_bytes.min(self.max_bytes);
        let mut warmed = 0_usize;
        let mut scratch = Vec::new();
        for &ci in hot_chunk_indices {
            if warmed >= budget {
                break;
            }
            let Some(offset) = u64::from(ci).checked_mul(chunk_size) else {
                continue;
            };
            if offset >= logical_bytes {
                continue;
            }
            let chunk_len = usize::try_from((logical_bytes - offset).min(chunk_size))
                .unwrap_or(0)
                .min(budget.saturating_sub(warmed));
            if chunk_len == 0 {
                continue;
            }
            scratch.resize(chunk_len, 0);
            self.read_exact_at(
                &file_id,
                logical_bytes,
                offset,
                &mut scratch[..chunk_len],
                |off, dst| read_file_exact_at(&file, off, dst),
            )?;
            warmed = warmed.saturating_add(chunk_len);
        }
        Ok(warmed)
    }
}

fn read_file_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        let mut clone = file.try_clone()?;
        clone.seek(SeekFrom::Start(offset))?;
        clone.read_exact(buf)
    }
}

/// Telemetry snapshot for a [`LazyCowRootfsDevice`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LazyCowRootfsStats {
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub discards: u64,
    pub read_bytes_from_base: u64,
    pub read_bytes_from_overlay: u64,
    pub written_bytes: u64,
    pub dirty_blocks: u64,
    pub dirty_bytes: u64,
    pub base_lazy_stats: LazyMemoryStatsSnapshot,
}

struct LocalPosixBase {
    base_path: PathBuf,
    file_id: Arc<str>,
    logical_bytes: u64,
    #[cfg(unix)]
    file: Arc<File>,
    #[cfg(not(unix))]
    path: PathBuf,
    #[cfg(not(unix))]
    io_lock: Mutex<()>,
    read_cache: Option<Arc<PosixBaseReadCache>>,
}

impl LocalPosixBase {
    fn open(base_path: &Path, read_cache: Option<Arc<PosixBaseReadCache>>) -> io::Result<Self> {
        let canonical = fs::canonicalize(base_path).unwrap_or_else(|_| base_path.to_path_buf());
        // Strictly read-only open: NEVER opens with write permissions so a
        // shared POSIX mount (NFS/Lustre/CPFS/3FS/JuiceFS/cold disk) cannot be mutated.
        let file = File::open(&canonical)?;
        let logical_bytes = file.metadata()?.len();
        if logical_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CoW base rootfs image must be non-empty",
            ));
        }
        let file_id: Arc<str> = Arc::from(format!("{}:{logical_bytes}", canonical.display()));
        Ok(Self {
            base_path: base_path.to_path_buf(),
            file_id,
            logical_bytes,
            #[cfg(unix)]
            file: Arc::new(file),
            #[cfg(not(unix))]
            path: canonical,
            #[cfg(not(unix))]
            io_lock: Mutex::new(()),
            read_cache,
        })
    }

    fn read_raw_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            let _guard = self
                .io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut f = File::open(&self.path)?;
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(cache) = &self.read_cache {
            cache.read_exact_at(
                &self.file_id,
                self.logical_bytes,
                offset,
                buf,
                |off, dst| self.read_raw_exact_at(off, dst),
            )
        } else {
            self.read_raw_exact_at(offset, buf)
        }
    }
}

enum CowBaseSource {
    LazyRemote(Box<LazyChunkedRootfs>),
    LocalPosix(LocalPosixBase),
}

impl CowBaseSource {
    fn logical_bytes(&self) -> u64 {
        match self {
            Self::LazyRemote(lazy) => lazy.logical_bytes(),
            Self::LocalPosix(local) => local.logical_bytes,
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::LazyRemote(lazy) => lazy
                .read_exact_at(offset, buf)
                .map_err(|err| io::Error::other(err.to_string())),
            Self::LocalPosix(local) => local.read_exact_at(offset, buf),
        }
    }

    fn lazy_stats(&self) -> LazyMemoryStatsSnapshot {
        match self {
            Self::LazyRemote(lazy) => lazy.stats(),
            Self::LocalPosix(_) => LazyMemoryStatsSnapshot::default(),
        }
    }
}

/// Simple monotonic pacer for background sealed-overlay export and compaction
/// reads so background I/O respects `max_bytes_per_sec` without starving live
/// guest `NVMe` IOPS.
struct IoThrottle {
    max_bytes_per_sec: u64,
    started_at: Instant,
    bytes_processed: u64,
}

impl IoThrottle {
    fn new(max_bytes_per_sec: Option<u64>) -> Self {
        Self {
            max_bytes_per_sec: max_bytes_per_sec.unwrap_or(0),
            started_at: Instant::now(),
            bytes_processed: 0,
        }
    }

    fn pace(&mut self, bytes: u64, shared: &OverlayChainShared) {
        if self.max_bytes_per_sec == 0 || bytes == 0 {
            return;
        }
        self.bytes_processed = self.bytes_processed.saturating_add(bytes);
        shared
            .background_bytes_throttled
            .fetch_add(bytes, Ordering::Relaxed);
        let expected_ns = u128::from(self.bytes_processed).saturating_mul(1_000_000_000)
            / u128::from(self.max_bytes_per_sec);
        let elapsed_ns = self.started_at.elapsed().as_nanos();
        if expected_ns > elapsed_ns {
            let sleep_ns = u64::try_from(expected_ns - elapsed_ns).unwrap_or(u64::MAX);
            if sleep_ns > 0 {
                shared
                    .background_throttle_sleeps
                    .fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_nanos(sleep_ns));
            }
        }
    }
}

/// Reference-counted sparse overlay backing file.
///
/// Closes the file descriptor BEFORE optional `unlink_on_drop` cleanup so
/// unlinking replaced generations is safe across Linux, macOS, and Windows.
struct OverlayFile {
    path: PathBuf,
    file: Option<Arc<File>>,
    #[cfg(not(unix))]
    io_lock: Mutex<()>,
    unlink_on_drop: AtomicBool,
}

impl OverlayFile {
    fn create_sparse(path: PathBuf, logical_bytes: u64, unlink_on_drop: bool) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.set_len(logical_bytes)?;
        Ok(Self {
            path,
            file: Some(Arc::new(file)),
            #[cfg(not(unix))]
            io_lock: Mutex::new(()),
            unlink_on_drop: AtomicBool::new(unlink_on_drop),
        })
    }

    #[cfg(unix)]
    fn clone_file(&self) -> Option<Arc<File>> {
        self.file.as_ref().map(Arc::clone)
    }

    fn mark_unlink_on_drop(&self) {
        self.unlink_on_drop.store(true, Ordering::Release);
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| io::Error::other("overlay file closed"))?;
        #[cfg(unix)]
        {
            file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            let _guard = self
                .io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut f = file.as_ref();
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }

    fn write_all_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| io::Error::other("overlay file closed"))?;
        #[cfg(unix)]
        {
            file.write_all_at(data, offset)
        }
        #[cfg(not(unix))]
        {
            let _guard = self
                .io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut f = file.as_ref();
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(data)
        }
    }

    fn write_zeros_at(&self, offset: u64, len: u64) -> io::Result<()> {
        const ZERO_BUF_LEN: usize = 64 * 1024;
        static ZEROS: [u8; ZERO_BUF_LEN] = [0_u8; ZERO_BUF_LEN];
        let mut cursor = offset;
        let mut remaining = len;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(ZERO_BUF_LEN as u64)).unwrap_or(ZERO_BUF_LEN);
            self.write_all_at(cursor, &ZEROS[..chunk])?;
            cursor += chunk as u64;
            remaining -= chunk as u64;
        }
        Ok(())
    }

    fn punch_hole_or_zero(&self, offset: u64, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let file = self
                .file
                .as_ref()
                .ok_or_else(|| io::Error::other("overlay file closed"))?;
            match crate::linux_ublk::punch_hole(file, offset, len) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.kind() == io::ErrorKind::Unsupported
                        || matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) => {}
                Err(err) => return Err(err),
            }
        }
        self.write_zeros_at(offset, len)
    }

    fn sync_data(&self) -> io::Result<()> {
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| io::Error::other("overlay file closed"))?;
        file.sync_data()
    }
}

impl Drop for OverlayFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        if self.unlink_on_drop.load(Ordering::Acquire) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct SealedOverlayGen {
    gen_id: u64,
    file: Arc<OverlayFile>,
    dirty_bitmap: Vec<u64>,
}

struct ActiveOverlayGen {
    gen_id: u64,
    file: Arc<OverlayFile>,
    dirty_bitmap: Vec<u64>,
    dirty_blocks: u64,
}

struct StandbyOverlayGen {
    gen_id: u64,
    file: Arc<OverlayFile>,
    dirty_bitmap: Vec<u64>,
}

struct OverlayChainState {
    /// Authoritative pure Sans-I/O generation overlay roll FSM (`INV-S14`).
    fsm: UblkGenRollState,
    active: ActiveOverlayGen,
    sealed: Vec<Arc<SealedOverlayGen>>,
    standby: Option<StandbyOverlayGen>,
    bg_compacting: bool,
    total_rolls: u64,
    total_compactions: u64,
    last_roll_duration_ns: u64,
}

struct OverlayChainShared {
    base: CowBaseSource,
    logical_bytes: u64,
    total_blocks: usize,
    bitmap_words: usize,
    overlay_base_path: PathBuf,
    chain: RwLock<OverlayChainState>,
    bg_notify_lock: Mutex<()>,
    bg_cv: Condvar,
    shutdown: AtomicBool,
    background_io_max_bytes_per_sec: AtomicU64,
    background_bytes_throttled: AtomicU64,
    background_throttle_sleeps: AtomicU64,
    compact_seq: AtomicU64,
}

impl OverlayChainShared {
    fn generation_path(&self, gen_id: u64) -> PathBuf {
        if gen_id == 0 {
            return self.overlay_base_path.clone();
        }
        let mut os = self.overlay_base_path.as_os_str().to_os_string();
        os.push(format!(".gen{gen_id}"));
        PathBuf::from(os)
    }

    fn compacted_path(&self, target_gen_id: u64) -> PathBuf {
        let seq = self.compact_seq.fetch_add(1, Ordering::Relaxed);
        let mut os = self.overlay_base_path.as_os_str().to_os_string();
        os.push(format!(".compact{target_gen_id}-{seq}"));
        PathBuf::from(os)
    }

    fn background_rate_limit(&self) -> Option<u64> {
        let rate = self.background_io_max_bytes_per_sec.load(Ordering::Relaxed);
        (rate > 0).then_some(rate)
    }

    fn notify_bg(&self) {
        let _guard = self
            .bg_notify_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.bg_cv.notify_all();
    }

    fn block_len(&self, block: usize) -> usize {
        let start = (block as u64) * (COW_BLOCK_BYTES as u64);
        usize::try_from((self.logical_bytes - start).min(COW_BLOCK_BYTES as u64))
            .unwrap_or(COW_BLOCK_BYTES)
    }

    fn preallocate_standby_for(&self, gen_id: u64) -> io::Result<StandbyOverlayGen> {
        let path = self.generation_path(gen_id);
        let file = Arc::new(OverlayFile::create_sparse(path, self.logical_bytes, true)?);
        let dirty_bitmap = vec![0_u64; self.bitmap_words];
        Ok(StandbyOverlayGen {
            gen_id,
            file,
            dirty_bitmap,
        })
    }

    fn install_standby(&self, standby: StandbyOverlayGen) {
        let gen_id = standby.gen_id;
        let mut guard = self
            .chain
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(outcome) = UblkGenRollFsm::step(
            &guard.fsm,
            &UblkGenRollEvent::PrepareStandbyComplete { gen_id },
        ) {
            guard.fsm = outcome.state;
            guard.standby = Some(standby);
        }
        drop(guard);
        self.notify_bg();
    }

    #[allow(clippy::too_many_lines)]
    fn run_one_maintenance_step(&self) -> bool {
        // 1. Pre-allocate standby gen_{N+1} if requested.
        let need_standby = {
            let guard = self
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.fsm.standby {
                StandbyOverlaySlot::Allocating { gen_id } if guard.standby.is_none() => {
                    Some(gen_id)
                }
                _ => None,
            }
        };
        if let Some(gen_id) = need_standby {
            if let Ok(standby) = self.preallocate_standby_for(gen_id) {
                self.install_standby(standby);
            }
            return true;
        }

        // 2. Prune any unpinned empty exported sealed generation directly (O(1)).
        let pruned_any = {
            let mut guard = self
                .chain
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(empty_gen_id) = guard.fsm.prunable_empty_gen()
                && let Ok(outcome) = UblkGenRollFsm::step(
                    &guard.fsm,
                    &UblkGenRollEvent::PruneEmptySealed {
                        gen_id: empty_gen_id,
                    },
                )
            {
                guard.fsm = outcome.state;
                if let Some(pos) = guard.sealed.iter().position(|g| g.gen_id == empty_gen_id) {
                    let removed = guard.sealed.remove(pos);
                    removed.file.mark_unlink_on_drop();
                }
                guard.total_compactions = guard.total_compactions.saturating_add(1);
                true
            } else {
                false
            }
        };
        if pruned_any {
            self.notify_bg();
            return true;
        }

        // 3. Compact oldest adjacent unpinned exported pair [gen_a, gen_b] -> [merged]
        //    off the hot path with configurable background I/O throttling!
        let pair_to_merge: Option<(Arc<SealedOverlayGen>, Arc<SealedOverlayGen>)> = {
            let mut guard = self
                .chain
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((older_id, newer_id)) = guard.fsm.compactable_oldest_pair()
                && guard.sealed.len() >= 2
                && guard.sealed[0].gen_id == older_id
                && guard.sealed[1].gen_id == newer_id
            {
                // Temporarily pin both generations while merging outside the lock.
                if let Ok(p1) = UblkGenRollFsm::step(
                    &guard.fsm,
                    &UblkGenRollEvent::PinSealed { gen_id: older_id },
                ) && let Ok(p2) = UblkGenRollFsm::step(
                    &p1.state,
                    &UblkGenRollEvent::PinSealed { gen_id: newer_id },
                ) {
                    guard.fsm = p2.state;
                    guard.bg_compacting = true;
                    Some((Arc::clone(&guard.sealed[0]), Arc::clone(&guard.sealed[1])))
                } else {
                    None
                }
            } else {
                None
            }
        };

        let Some((older, newer)) = pair_to_merge else {
            return false;
        };

        // Perform throttled merge completely outside all locks so live guest
        // reads and writes on `active` experience zero stalls!
        let merged_result = self.merge_sealed_pair_off_hot_path(&older, &newer);

        let mut old_handles_to_drop: Vec<Arc<SealedOverlayGen>> = Vec::new();
        {
            let mut guard = self
                .chain
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.bg_compacting = false;
            // Release compactor's temporary pins first.
            if let Ok(u1) = UblkGenRollFsm::step(
                &guard.fsm,
                &UblkGenRollEvent::UnpinSealed {
                    gen_id: older.gen_id,
                },
            ) {
                guard.fsm = u1.state;
            }
            if let Ok(u2) = UblkGenRollFsm::step(
                &guard.fsm,
                &UblkGenRollEvent::UnpinSealed {
                    gen_id: newer.gen_id,
                },
            ) {
                guard.fsm = u2.state;
            }
            if let Ok(merged_gen) = merged_result
                && guard.sealed.len() >= 2
                && guard.sealed[0].gen_id == older.gen_id
                && guard.sealed[1].gen_id == newer.gen_id
                && let Ok(outcome) =
                    UblkGenRollFsm::step(&guard.fsm, &UblkGenRollEvent::CompactOldestPair)
            {
                guard.fsm = outcome.state;
                let removed_a = guard.sealed.remove(0);
                let removed_b = guard.sealed.remove(0);
                removed_a.file.mark_unlink_on_drop();
                removed_b.file.mark_unlink_on_drop();
                old_handles_to_drop.push(removed_a);
                old_handles_to_drop.push(removed_b);
                guard.sealed.insert(0, Arc::new(merged_gen));
                guard.total_compactions = guard.total_compactions.saturating_add(1);
            }
        }
        // Drop replaced handles outside the lock so file unlinks never hold chain.write().
        drop(old_handles_to_drop);
        drop(older);
        drop(newer);
        self.notify_bg();
        true
    }

    fn merge_sealed_pair_off_hot_path(
        &self,
        older: &SealedOverlayGen,
        newer: &SealedOverlayGen,
    ) -> io::Result<SealedOverlayGen> {
        let merged_path = self.compacted_path(newer.gen_id);
        let merged_file = Arc::new(OverlayFile::create_sparse(
            merged_path,
            self.logical_bytes,
            true,
        )?);
        let mut merged_bitmap = vec![0_u64; self.bitmap_words];
        let mut throttle = IoThrottle::new(self.background_rate_limit());
        let mut block_buf = [0_u8; COW_BLOCK_BYTES];

        for (word_idx, merged_slot) in merged_bitmap.iter_mut().enumerate().take(self.bitmap_words)
        {
            let old_w = older.dirty_bitmap.get(word_idx).copied().unwrap_or(0);
            let new_w = newer.dirty_bitmap.get(word_idx).copied().unwrap_or(0);
            let combined = old_w | new_w;
            *merged_slot = combined;
            if combined == 0 {
                continue;
            }
            let base_block = word_idx * 64;
            let limit = (base_block + 64).min(self.total_blocks);
            for block in base_block..limit {
                let bit = 1_u64 << (block - base_block);
                if (combined & bit) == 0 {
                    continue;
                }
                let block_offset = (block as u64) * (COW_BLOCK_BYTES as u64);
                let block_len = self.block_len(block);
                let slice = &mut block_buf[..block_len];
                if (new_w & bit) != 0 {
                    newer.file.read_exact_at(block_offset, slice)?;
                } else {
                    older.file.read_exact_at(block_offset, slice)?;
                }
                merged_file.write_all_at(block_offset, slice)?;
                throttle.pace(block_len as u64, self);
            }
        }
        // Keep merged file live until replaced or device removed.
        merged_file.unlink_on_drop.store(false, Ordering::Release);
        Ok(SealedOverlayGen {
            gen_id: newer.gen_id,
            file: merged_file,
            dirty_bitmap: merged_bitmap,
        })
    }

    fn maintenance_loop(shared: &Self) {
        loop {
            if shared.shutdown.load(Ordering::Acquire) {
                return;
            }
            if shared.run_one_maintenance_step() {
                continue;
            }
            let guard = shared
                .bg_notify_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if shared.shutdown.load(Ordering::Acquire) {
                return;
            }
            let _ = shared
                .bg_cv
                .wait_timeout(guard, Duration::from_millis(50))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Immutable point-in-time overlay snapshot produced by
/// [`LazyCowRootfsDevice::roll_generation`] in `< 10 µs` without pausing the
/// guest, invoking `FICLONE`, or calling `fsync`.
///
/// Holds reference-counted handles to the frozen sealed generation chain
/// `[gen_0 .. gen_N]` at cutover time so throttled background export can stream
/// compact `DiskDeltaRef` extents while concurrent guest writes land exclusively
/// in `gen_{N+1}`.
pub struct RolledOverlaySnapshot {
    gen_id: u64,
    layers: Vec<Arc<SealedOverlayGen>>,
    pinned_earlier_gen_ids: Vec<u64>,
    shared: Arc<OverlayChainShared>,
    cutover_duration_ns: u64,
    throttle: Mutex<IoThrottle>,
    finished: AtomicBool,
}

impl fmt::Debug for RolledOverlaySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RolledOverlaySnapshot")
            .field("gen_id", &self.gen_id)
            .field("layer_count", &self.layers.len())
            .field("cutover_duration_ns", &self.cutover_duration_ns)
            .field("finished", &self.finished.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl RolledOverlaySnapshot {
    /// Generation identifier of the newly sealed active overlay (`gen_N`).
    #[must_use]
    pub const fn gen_id(&self) -> u64 {
        self.gen_id
    }

    /// Number of immutable sealed overlay layers captured in this snapshot chain.
    #[must_use]
    pub fn layer_count(&self) -> usize {
        self.layers.len()
    }

    /// Measured atomic cutover barrier duration.
    #[must_use]
    pub const fn cutover_duration(&self) -> Duration {
        Duration::from_nanos(self.cutover_duration_ns)
    }

    /// Reads exact logical bytes `[offset..offset + buf.len())` from this
    /// point-in-time snapshot (checking sealed layers newest-to-oldest, falling
    /// back to the immutable base image for unmodified blocks) while pacing
    /// reads with the configured background I/O rate limit.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on out-of-bounds access or underlying read failure.
    pub fn read_logical_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "snapshot read offset overflow")
        })?;
        if end > self.shared.logical_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot read out of bounds",
            ));
        }

        let block_size = COW_BLOCK_BYTES as u64;
        let first_block = usize::try_from(offset / block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
        let last_block = usize::try_from((end - 1) / block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;

        let mut cursor = offset;
        let mut buf_pos = 0_usize;
        let mut block = first_block;
        while cursor < end && block <= last_block {
            let source = self.resolve_block_file(block);
            let run_start = cursor;
            while block <= last_block && option_arc_ptr_eq(self.resolve_block_file(block), source) {
                let block_end = (((block as u64) + 1) * block_size).min(end);
                cursor = block_end;
                block += 1;
            }
            let run_len = usize::try_from(cursor - run_start)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "run length overflow"))?;
            let dst = &mut buf[buf_pos..buf_pos + run_len];
            if let Some(overlay_file) = source {
                overlay_file.read_exact_at(run_start, dst)?;
            } else {
                self.shared.base.read_exact_at(run_start, dst)?;
            }
            {
                let mut throttle = self
                    .throttle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                throttle.pace(run_len as u64, &self.shared);
            }
            buf_pos += run_len;
        }
        Ok(())
    }

    fn resolve_block_file(&self, block: usize) -> Option<&Arc<OverlayFile>> {
        for layer in self.layers.iter().rev() {
            if is_bit_set(&layer.dirty_bitmap, block) {
                return Some(&layer.file);
            }
        }
        None
    }

    /// Exports this immutable rolled snapshot to `store` as a
    /// [`mabox_storage::CheckpointKind::DiskOnly`] checkpoint with caller
    /// `metadata`, pacing background reads according to the configured I/O
    /// rate limit and marking export complete on completion so background
    /// compaction keeps sealed chain depth bounded.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if extent packing or manifest persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub fn export_to_store(
        &self,
        store: &LayerStore,
        sandbox_id: &str,
        checkpoint_id: &str,
        base: &BlobRef,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        metadata: BTreeMap<String, String>,
        local_only: bool,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        let extents = self.dirty_extents();
        let res = store.commit_disk_only_checkpoint_from_extent_reader(
            sandbox_id,
            checkpoint_id,
            base,
            &extents,
            |offset, buf| self.read_extent_at(offset, buf),
            runtime_compat,
            metadata,
            local_only,
        );
        self.finish_export(res.is_ok());
        res
    }
}

impl LiveCowSnapshotSource for RolledOverlaySnapshot {
    fn logical_bytes(&self) -> u64 {
        self.shared.logical_bytes
    }

    fn dirty_extents(&self) -> Vec<(u64, u64)> {
        let mut union = vec![0_u64; self.shared.bitmap_words];
        for layer in &self.layers {
            for (dst, &src) in union.iter_mut().zip(layer.dirty_bitmap.iter()) {
                *dst |= src;
            }
        }
        coalesce_bitmap_extents(&union, self.shared.total_blocks, self.shared.logical_bytes)
    }

    fn read_extent_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read_logical_at(offset, buf)
    }

    fn finish_export(&self, succeeded: bool) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut guard = self
                .shared
                .chain
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(meta) = guard
                .fsm
                .sealed_chain
                .iter()
                .find(|m| m.gen_id == self.gen_id)
                .copied()
                && meta.export_phase == SealedGenExportPhase::PendingExport
                && let Ok(begun) = UblkGenRollFsm::step(
                    &guard.fsm,
                    &UblkGenRollEvent::BeginExport {
                        gen_id: self.gen_id,
                    },
                )
            {
                guard.fsm = begun.state;
            }
            if let Ok(done) = UblkGenRollFsm::step(
                &guard.fsm,
                &UblkGenRollEvent::CompleteExport {
                    gen_id: self.gen_id,
                    succeeded,
                },
            ) {
                guard.fsm = done.state;
            }
            if !succeeded
                && let Ok(abandoned) = UblkGenRollFsm::step(
                    &guard.fsm,
                    &UblkGenRollEvent::AbandonFailedExport {
                        gen_id: self.gen_id,
                    },
                )
            {
                guard.fsm = abandoned.state;
            }
            for &pinned_id in &self.pinned_earlier_gen_ids {
                if let Ok(unpinned) = UblkGenRollFsm::step(
                    &guard.fsm,
                    &UblkGenRollEvent::UnpinSealed { gen_id: pinned_id },
                ) {
                    guard.fsm = unpinned.state;
                }
            }
        }
        self.shared.notify_bg();
    }

    fn cutover_duration_ns(&self) -> u64 {
        self.cutover_duration_ns
    }
}

impl Drop for RolledOverlaySnapshot {
    fn drop(&mut self) {
        self.finish_export(false);
    }
}

#[inline]
fn option_arc_ptr_eq<T>(a: Option<&Arc<T>>, b: Option<&Arc<T>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

#[inline]
fn is_bit_set(bitmap: &[u64], block: usize) -> bool {
    let word = block / 64;
    let bit = 1_u64 << (block % 64);
    bitmap.get(word).is_some_and(|w| (*w & bit) != 0)
}

#[inline]
const fn word_bitmask(
    word_idx: usize,
    first_word: usize,
    last_word: usize,
    first_block: usize,
    last_block: usize,
) -> u64 {
    let start_bit = if word_idx == first_word {
        first_block % 64
    } else {
        0
    };
    let end_bit = if word_idx == last_word {
        last_block % 64
    } else {
        63
    };
    let width = end_bit - start_bit + 1;
    if width == 64 {
        u64::MAX
    } else {
        ((1_u64 << width) - 1) << start_bit
    }
}

fn all_blocks_dirty_in_chain_locked(
    guard: &OverlayChainState,
    first_block: usize,
    last_block: usize,
) -> bool {
    let first_word = first_block / 64;
    let last_word = last_block / 64;
    for word_idx in first_word..=last_word {
        let mask = word_bitmask(word_idx, first_word, last_word, first_block, last_block);
        let mut covered = guard
            .active
            .dirty_bitmap
            .get(word_idx)
            .copied()
            .unwrap_or(0);
        if (covered & mask) != mask {
            for layer in &guard.sealed {
                covered |= layer.dirty_bitmap.get(word_idx).copied().unwrap_or(0);
                if (covered & mask) == mask {
                    break;
                }
            }
        }
        if (covered & mask) != mask {
            return false;
        }
    }
    true
}

fn coalesce_bitmap_extents(
    bitmap: &[u64],
    total_blocks: usize,
    logical_bytes: u64,
) -> Vec<(u64, u64)> {
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut run_start_block: Option<usize> = None;

    for (word_idx, &word) in bitmap.iter().enumerate() {
        if word == 0 {
            if let Some(start) = run_start_block.take() {
                let end = word_idx * 64;
                push_clamped_extent(&mut extents, start, end, logical_bytes);
            }
            continue;
        }
        let base_block = word_idx * 64;
        let limit = (base_block + 64).min(total_blocks);
        for block in base_block..limit {
            let bit = 1_u64 << (block - base_block);
            if (word & bit) != 0 {
                if run_start_block.is_none() {
                    run_start_block = Some(block);
                }
            } else if let Some(start) = run_start_block.take() {
                push_clamped_extent(&mut extents, start, block, logical_bytes);
            }
        }
    }
    if let Some(start) = run_start_block.take() {
        push_clamped_extent(&mut extents, start, total_blocks, logical_bytes);
    }
    extents
}

/// Per-sandbox read-write `CoW` block device backed by a shared immutable
/// base ([`LazyChunkedRootfs`] or any read-only POSIX `.ext4` file) and a local
/// sparse `NVMe` generation overlay chain (`[gen_0 .. gen_{N-1}]` sealed +
/// active `gen_N` + pre-allocated standby `gen_{N+1}`) with 4 KiB dirty bitmaps.
pub struct LazyCowRootfsDevice {
    shared: Arc<OverlayChainShared>,
    /// Serializes writes, discards, and atomic generation roll cutovers.
    write_lock: Mutex<()>,
    /// Fence set by `roll_generation()` while draining in-flight zero-copy writes
    /// so `IORING_OP_WRITE_FIXED` never mutates a sealed generation.
    zc_write_fence: AtomicBool,
    in_flight_zc_writes: AtomicU64,
    bg_worker: Mutex<Option<JoinHandle<()>>>,
    dirty_block_count: AtomicU64,
    reads: AtomicU64,
    writes: AtomicU64,
    flushes: AtomicU64,
    discards: AtomicU64,
    read_bytes_from_base: AtomicU64,
    read_bytes_from_overlay: AtomicU64,
    written_bytes: AtomicU64,
    /// Optional probe-time working-set chunk access recorder (`None` on normal
    /// runtime restores for zero overhead).
    working_set_recorder: Option<Arc<RootfsWorkingSetRecorder>>,
}

impl fmt::Debug for LazyCowRootfsDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyCowRootfsDevice")
            .field("base_path", &self.base_path())
            .field("logical_bytes", &self.shared.logical_bytes)
            .field("total_blocks", &self.shared.total_blocks)
            .field("overlay_path", &self.shared.overlay_base_path)
            .field(
                "dirty_blocks",
                &self.dirty_block_count.load(Ordering::Relaxed),
            )
            .field("generation_stats", &self.generation_stats())
            .finish_non_exhaustive()
    }
}

impl Drop for LazyCowRootfsDevice {
    fn drop(&mut self) {
        self.shutdown_bg_worker();
    }
}

impl LazyCowRootfsDevice {
    /// Creates a new sparse per-sandbox `CoW` overlay at `overlay_path` layered
    /// over a remote [`LazyChunkedRootfs`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating or sizing `overlay_path` fails.
    pub fn new(base: LazyChunkedRootfs, overlay_path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::new_with_config(base, overlay_path, GenerationRollConfig::default())
    }

    /// Creates a new sparse per-sandbox `CoW` overlay layered over a remote
    /// [`LazyChunkedRootfs`] with explicit [`GenerationRollConfig`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating or sizing `overlay_path` fails.
    pub fn new_with_config(
        base: LazyChunkedRootfs,
        overlay_path: impl Into<PathBuf>,
        config: GenerationRollConfig,
    ) -> io::Result<Self> {
        Self::with_source_and_config(
            CowBaseSource::LazyRemote(Box::new(base)),
            overlay_path,
            config,
        )
    }

    /// Creates a new sparse per-sandbox `CoW` overlay layered over any read-only
    /// POSIX `.ext4` base file at `base_path`, writing guest deltas exclusively
    /// into sparse `overlay_path` on local `NVMe`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening `base_path` read-only or creating
    /// `overlay_path` fails.
    pub fn from_local_file(
        base_path: impl AsRef<Path>,
        overlay_path: impl Into<PathBuf>,
    ) -> io::Result<Self> {
        Self::from_local_file_cached(base_path, overlay_path, None)
    }

    /// Opens a read-write `CoW` block device over a read-only POSIX `.ext4`
    /// file with explicit [`GenerationRollConfig`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening `base_path` or creating overlays fails.
    pub fn from_local_file_with_config(
        base_path: impl AsRef<Path>,
        overlay_path: impl Into<PathBuf>,
        config: GenerationRollConfig,
    ) -> io::Result<Self> {
        Self::from_local_file_cached_with_config(base_path, overlay_path, None, config)
    }

    /// Opens a read-write `CoW` block device over any read-only POSIX `.ext4`
    /// file at `base_path` with an optional shared node-local [`PosixBaseReadCache`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `base_path` cannot be opened read-only or
    /// `overlay_path` cannot be created and sized sparsely.
    pub fn from_local_file_cached(
        base_path: impl AsRef<Path>,
        overlay_path: impl Into<PathBuf>,
        read_cache: Option<Arc<PosixBaseReadCache>>,
    ) -> io::Result<Self> {
        Self::from_local_file_cached_with_config(
            base_path,
            overlay_path,
            read_cache,
            GenerationRollConfig::default(),
        )
    }

    /// Opens a read-write `CoW` block device over a read-only POSIX `.ext4`
    /// file with an optional shared [`PosixBaseReadCache`] and explicit
    /// [`GenerationRollConfig`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `base_path` cannot be opened read-only or
    /// `overlay_path` cannot be created and sized sparsely.
    pub fn from_local_file_cached_with_config(
        base_path: impl AsRef<Path>,
        overlay_path: impl Into<PathBuf>,
        read_cache: Option<Arc<PosixBaseReadCache>>,
        config: GenerationRollConfig,
    ) -> io::Result<Self> {
        let base = LocalPosixBase::open(base_path.as_ref(), read_cache)?;
        Self::with_source_and_config(CowBaseSource::LocalPosix(base), overlay_path, config)
    }

    fn with_source_and_config(
        base: CowBaseSource,
        overlay_path: impl Into<PathBuf>,
        config: GenerationRollConfig,
    ) -> io::Result<Self> {
        let logical_bytes = base.logical_bytes();
        if logical_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "lazy rootfs logical_bytes must be non-zero",
            ));
        }
        let overlay_path = overlay_path.into();
        let total_blocks = usize::try_from(logical_bytes.div_ceil(COW_BLOCK_BYTES as u64))
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "rootfs block count overflow")
            })?;
        let bitmap_words = total_blocks.div_ceil(64);

        let active_file = Arc::new(OverlayFile::create_sparse(
            overlay_path.clone(),
            logical_bytes,
            false,
        )?);
        let mut standby_os = overlay_path.as_os_str().to_os_string();
        standby_os.push(".gen1");
        let standby_file = Arc::new(OverlayFile::create_sparse(
            PathBuf::from(standby_os),
            logical_bytes,
            true,
        )?);

        let max_sealed = config.max_sealed_generations.max(1);
        let chain = OverlayChainState {
            fsm: UblkGenRollState::new(max_sealed, true),
            active: ActiveOverlayGen {
                gen_id: 0,
                file: active_file,
                dirty_bitmap: vec![0_u64; bitmap_words],
                dirty_blocks: 0,
            },
            sealed: Vec::new(),
            standby: Some(StandbyOverlayGen {
                gen_id: 1,
                file: standby_file,
                dirty_bitmap: vec![0_u64; bitmap_words],
            }),
            bg_compacting: false,
            total_rolls: 0,
            total_compactions: 0,
            last_roll_duration_ns: 0,
        };
        let shared = Arc::new(OverlayChainShared {
            base,
            logical_bytes,
            total_blocks,
            bitmap_words,
            overlay_base_path: overlay_path,
            chain: RwLock::new(chain),
            bg_notify_lock: Mutex::new(()),
            bg_cv: Condvar::new(),
            shutdown: AtomicBool::new(false),
            background_io_max_bytes_per_sec: AtomicU64::new(
                config.background_io_max_bytes_per_sec.unwrap_or(0),
            ),
            background_bytes_throttled: AtomicU64::new(0),
            background_throttle_sleeps: AtomicU64::new(0),
            compact_seq: AtomicU64::new(1),
        });
        Ok(Self {
            shared,
            write_lock: Mutex::new(()),
            zc_write_fence: AtomicBool::new(false),
            in_flight_zc_writes: AtomicU64::new(0),
            bg_worker: Mutex::new(None),
            dirty_block_count: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
            discards: AtomicU64::new(0),
            read_bytes_from_base: AtomicU64::new(0),
            read_bytes_from_overlay: AtomicU64::new(0),
            written_bytes: AtomicU64::new(0),
            working_set_recorder: None,
        })
    }

    fn ensure_bg_worker_started(&self) {
        let mut slot = self
            .bg_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() && !self.shared.shutdown.load(Ordering::Acquire) {
            let shared = Arc::clone(&self.shared);
            if let Ok(handle) = thread::Builder::new()
                .name("mabox-ublk-gen-bg".to_owned())
                .spawn(move || OverlayChainShared::maintenance_loop(&shared))
            {
                *slot = Some(handle);
            }
        }
    }

    fn shutdown_bg_worker(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.notify_bg();
        let handle = self
            .bg_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    /// Updates the background export & compaction I/O bandwidth ceiling in
    /// bytes/sec (`None` or `Some(0)` disables throttling).
    pub fn set_background_io_max_bytes_per_sec(&self, max_bytes_per_sec: Option<u64>) {
        self.shared
            .background_io_max_bytes_per_sec
            .store(max_bytes_per_sec.unwrap_or(0), Ordering::Relaxed);
    }

    /// Waits until all in-flight zero-copy overlay writes complete, returning
    /// `TimedOut` if `timeout` elapses first so generation rolls never spin forever.
    fn drain_in_flight_zc_writes(&self, timeout: Duration) -> io::Result<()> {
        let start = Instant::now();
        while self.in_flight_zc_writes.load(Ordering::Acquire) != 0 {
            if start.elapsed().checked_sub(timeout).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for in-flight zero-copy writes to drain",
                ));
            }
            std::hint::spin_loop();
        }
        Ok(())
    }

    /// Atomically rolls the active writable overlay generation (`gen_N`) into
    /// the immutable sealed chain and swaps writes onto the pre-allocated empty
    /// standby overlay (`gen_{N+1}`) without pausing the guest, invoking
    /// `FICLONE`, or blocking on `fsync`.
    ///
    /// Immediately schedules asynchronous standby pre-allocation for `gen_{N+2}`
    /// off the hot path and returns an immutable [`RolledOverlaySnapshot`] ready
    /// for throttled background CAS export.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::WouldBlock`] if the sealed generation chain has
    /// already reached `max_sealed_generations` (fail closed), or an I/O error
    /// if standby preparation fails.
    #[allow(clippy::too_many_lines)]
    pub fn roll_generation(&self) -> io::Result<RolledOverlaySnapshot> {
        self.ensure_bg_worker_started();

        // Ensure standby is ready BEFORE entering the write barrier so file
        // creation and bitmap allocation NEVER happen under `write_lock`.
        let maybe_prepare_gen = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.standby.is_none() {
                guard.fsm.active_gen_id.checked_add(1)
            } else {
                None
            }
        };
        if let Some(gen_id) = maybe_prepare_gen {
            let standby = self.shared.preallocate_standby_for(gen_id)?;
            self.shared.install_standby(standby);
        }

        // Brief atomic write barrier: pure in-memory pointer & Arc swap ONLY!
        // Zero open(), zero set_len(), zero fsync(), zero FICLONE, zero bitmap alloc!
        let (sealed_gen_id, layers, pinned_earlier_gen_ids, cutover_ns) = {
            #[cfg(test)]
            const ZC_WRITE_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
            #[cfg(not(test))]
            const ZC_WRITE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
            struct ZcWriteFenceReset<'a>(&'a AtomicBool);
            impl Drop for ZcWriteFenceReset<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _write_guard = self
                .write_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.zc_write_fence.store(true, Ordering::SeqCst);
            let _zc_fence_reset = ZcWriteFenceReset(&self.zc_write_fence);
            self.drain_in_flight_zc_writes(ZC_WRITE_DRAIN_TIMEOUT)?;
            let barrier_start = Instant::now();
            let mut guard = self
                .shared
                .chain
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let active_has_dirty = guard.active.dirty_blocks > 0;
            let outcome = match UblkGenRollFsm::step(
                &guard.fsm,
                &UblkGenRollEvent::RollGeneration {
                    active_has_dirty_blocks: active_has_dirty,
                },
            ) {
                Ok(outcome) => outcome,
                Err(UblkGenRollError::MaxSealedDepthExceeded) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!(
                            "max sealed overlay generation depth ({}) exceeded; wait for background export/compaction",
                            guard.fsm.max_sealed_generations
                        ),
                    ));
                }
                Err(UblkGenRollError::StandbyNotReady) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "standby overlay generation is not ready",
                    ));
                }
                Err(err) => {
                    return Err(io::Error::other(format!(
                        "overlay generation roll rejected: {err:?}"
                    )));
                }
            };

            let Some(standby) = guard.standby.take() else {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "standby overlay slot unexpectedly empty",
                ));
            };
            // Promoted active file stays owned by the device until replaced or removed.
            standby.file.unlink_on_drop.store(false, Ordering::Release);

            let sealed_gen_id = guard.active.gen_id;
            let new_active = ActiveOverlayGen {
                gen_id: standby.gen_id,
                file: standby.file,
                dirty_bitmap: standby.dirty_bitmap,
                dirty_blocks: 0,
            };
            let prev_active = std::mem::replace(&mut guard.active, new_active);
            let sealed_gen = Arc::new(SealedOverlayGen {
                gen_id: prev_active.gen_id,
                file: prev_active.file,
                dirty_bitmap: prev_active.dirty_bitmap,
            });

            // Pin any pre-existing sealed layers so background compaction never
            // drops them before this snapshot's exporter finishes reading.
            let mut next_fsm = outcome.state;
            let mut pinned_earlier = Vec::with_capacity(guard.sealed.len());
            for existing in &guard.sealed {
                if let Ok(pinned) = UblkGenRollFsm::step(
                    &next_fsm,
                    &UblkGenRollEvent::PinSealed {
                        gen_id: existing.gen_id,
                    },
                ) {
                    next_fsm = pinned.state;
                    pinned_earlier.push(existing.gen_id);
                }
            }
            guard.sealed.push(sealed_gen);
            let layers = guard.sealed.clone();
            guard.fsm = next_fsm;

            let cutover_ns = u64::try_from(barrier_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            guard.total_rolls = guard.total_rolls.saturating_add(1);
            guard.last_roll_duration_ns = cutover_ns;
            (sealed_gen_id, layers, pinned_earlier, cutover_ns)
        };

        // Wake background maintenance thread to pre-allocate gen_{N+2} off hot path!
        self.shared.notify_bg();

        Ok(RolledOverlaySnapshot {
            gen_id: sealed_gen_id,
            layers,
            pinned_earlier_gen_ids,
            shared: Arc::clone(&self.shared),
            cutover_duration_ns: cutover_ns,
            throttle: Mutex::new(IoThrottle::new(self.shared.background_rate_limit())),
            finished: AtomicBool::new(false),
        })
    }

    /// Returns telemetry for the generation overlay roll chain.
    #[must_use]
    pub fn generation_stats(&self) -> GenerationRollStats {
        let guard = self
            .shared
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        GenerationRollStats {
            active_gen_id: guard.fsm.active_gen_id,
            sealed_depth: guard.fsm.sealed_depth(),
            max_sealed_generations: guard.fsm.max_sealed_generations,
            standby_ready: guard.fsm.is_standby_ready() && guard.standby.is_some(),
            total_rolls: guard.total_rolls,
            total_compactions: guard.total_compactions,
            last_roll_duration_ns: guard.last_roll_duration_ns,
            background_bytes_throttled: self
                .shared
                .background_bytes_throttled
                .load(Ordering::Relaxed),
            background_throttle_sleeps: self
                .shared
                .background_throttle_sleeps
                .load(Ordering::Relaxed),
        }
    }

    /// Runs pending background maintenance (standby pre-allocation and
    /// sealed-chain compaction) synchronously until idle or `timeout` expires.
    /// Returns `true` when standby is ready and no further compaction/pruning
    /// work is eligible.
    pub fn wait_background_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let idle = {
                let guard = self
                    .shared
                    .chain
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let standby_ok = guard.fsm.is_standby_ready() && guard.standby.is_some();
                let not_compacting = !guard.bg_compacting;
                let no_prune = guard.fsm.prunable_empty_gen().is_none();
                let no_compact = guard.fsm.compactable_oldest_pair().is_none();
                standby_ok && not_compacting && no_prune && no_compact
            };
            if idle {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            let bg_guard = self
                .shared
                .bg_notify_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_millis(10));
            let _ = self
                .shared
                .bg_cv
                .wait_timeout(bg_guard, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Attaches an optional probe-time [`RootfsWorkingSetRecorder`] to capture
    /// accessed base rootfs chunks in exact first-access order.
    #[must_use]
    pub fn with_working_set_recorder(mut self, recorder: Arc<RootfsWorkingSetRecorder>) -> Self {
        self.working_set_recorder = Some(recorder);
        self
    }

    /// Returns the attached [`RootfsWorkingSetRecorder`], if recording is enabled.
    #[must_use]
    pub fn working_set_recorder(&self) -> Option<&Arc<RootfsWorkingSetRecorder>> {
        self.working_set_recorder.as_ref()
    }

    /// Returns the underlying shared [`LazyChunkedRootfs`] when backed by a
    /// remote chunked rootfs (`None` for local/POSIX-file `CoW` mode).
    #[must_use]
    pub fn base(&self) -> Option<&LazyChunkedRootfs> {
        match &self.shared.base {
            CowBaseSource::LazyRemote(lazy) => Some(lazy),
            CowBaseSource::LocalPosix(_) => None,
        }
    }

    /// Returns the read-only POSIX base path when backed by a POSIX `.ext4`
    /// file (`None` for remote chunked rootfs mode).
    #[must_use]
    pub fn base_path(&self) -> Option<&Path> {
        match &self.shared.base {
            CowBaseSource::LazyRemote(_) => None,
            CowBaseSource::LocalPosix(local) => Some(local.base_path.as_path()),
        }
    }

    /// Triggers directed working-set replay prefetch when a
    /// [`WorkingSetProfile`] is attached on the backing [`LazyChunkedRootfs`],
    /// otherwise falls back to blind offset-`0` ext4 metadata prefetch (no-op
    /// for local/POSIX-file `CoW` mode).
    pub fn prefetch_ext4_metadata(&self, budget_bytes: u64) {
        if let CowBaseSource::LazyRemote(lazy) = &self.shared.base {
            lazy.prefetch_ext4_metadata(budget_bytes);
        }
    }

    /// Triggers directed working-set replay prefetch on a remote chunked base,
    /// returning `true` when a [`WorkingSetProfile`] was used and `false` when
    /// it fell back to blind offset-`0` prefetch (or local POSIX mode).
    #[must_use]
    pub fn prefetch_working_set(&self, budget_bytes: u64) -> bool {
        if let CowBaseSource::LazyRemote(lazy) = &self.shared.base {
            lazy.prefetch_working_set(budget_bytes)
        } else {
            false
        }
    }

    /// Pre-warms a local POSIX base's shared [`PosixBaseReadCache`] using
    /// recorded hot chunk indices from `profile` in exact first-access order.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading the base file fails.
    pub fn warm_local_working_set(
        &self,
        profile: &WorkingSetProfile,
        max_bytes: usize,
    ) -> io::Result<usize> {
        if let CowBaseSource::LocalPosix(local) = &self.shared.base
            && let Some(cache) = &local.read_cache
        {
            cache.warm_working_set(
                &local.base_path,
                profile.chunk_bytes,
                &profile.hot_chunk_indices,
                max_bytes,
            )
        } else {
            Ok(0)
        }
    }

    /// Returns the local per-sandbox base sparse overlay file path.
    #[must_use]
    pub fn overlay_path(&self) -> &Path {
        &self.shared.overlay_base_path
    }

    /// Replays a checkpoint's [`DiskDeltaRef`] directly into this sandbox's
    /// `CoW` overlay without touching or downloading the multi-GiB base rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if reading, verifying, or applying delta bytes fails.
    pub fn apply_disk_delta(
        &self,
        store: &LayerStore,
        delta: &DiskDeltaRef,
    ) -> Result<(), StorageError> {
        store.replay_disk_delta(delta, |offset, bytes| self.write_at(offset, bytes))
    }

    /// Replays an ancestor [`DiskDeltaRef`] and immediately seals it into an
    /// immutable read-only overlay generation so subsequent writes land on a
    /// clean `active` generation (ADR-024 Phase 2).
    ///
    /// Calling [`Self::export_active_dirty_extents`] after subsequent step writes
    /// exports ONLY the newly written 4 KiB blocks for the current build step
    /// instead of re-exporting all ancestor blocks.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if replaying or sealing the generation fails.
    pub fn apply_disk_delta_as_sealed_generation(
        &self,
        store: &LayerStore,
        delta: &DiskDeltaRef,
    ) -> Result<u64, StorageError> {
        self.apply_disk_delta(store, delta)?;
        let rolled = self.roll_generation().map_err(StorageError::Io)?;
        let gen_id = rolled.gen_id();
        drop(rolled);
        Ok(gen_id)
    }

    /// Exports ONLY the dirty 4 KiB blocks written in the current `active`
    /// overlay generation (excluding ancestor `sealed` generations), coalesced
    /// into sorted, non-overlapping `(offset_bytes, length_bytes)` extents
    /// clamped to `logical_bytes` (ADR-024 Phase 2).
    #[must_use]
    pub fn export_active_dirty_extents(&self) -> Vec<(u64, u64)> {
        let _write_guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let guard = self
            .shared
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        coalesce_bitmap_extents(
            &guard.active.dirty_bitmap,
            self.shared.total_blocks,
            self.shared.logical_bytes,
        )
    }

    /// Exports all dirty 4 KiB blocks across active and sealed generations,
    /// coalesced into sorted, non-overlapping `(offset_bytes, length_bytes)`
    /// extents clamped to `logical_bytes`.
    #[must_use]
    pub fn export_dirty_extents(&self) -> Vec<(u64, u64)> {
        let _write_guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.export_dirty_extents_locked()
    }

    fn flush_and_export_dirty_extents(&self) -> io::Result<Vec<(u64, u64)>> {
        let _write_guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.flush()?;
        Ok(self.export_dirty_extents_locked())
    }

    fn export_dirty_extents_locked(&self) -> Vec<(u64, u64)> {
        let guard = self
            .shared
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut union = guard.active.dirty_bitmap.clone();
        for layer in &guard.sealed {
            for (dst, &src) in union.iter_mut().zip(layer.dirty_bitmap.iter()) {
                *dst |= src;
            }
        }
        coalesce_bitmap_extents(&union, self.shared.total_blocks, self.shared.logical_bytes)
    }

    /// Returns a point-in-time telemetry snapshot for this `CoW` block device.
    #[must_use]
    pub fn stats(&self) -> LazyCowRootfsStats {
        let dirty_blocks = self.dirty_block_count.load(Ordering::Relaxed);
        LazyCowRootfsStats {
            reads: self.reads.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
            flushes: self.flushes.load(Ordering::Relaxed),
            discards: self.discards.load(Ordering::Relaxed),
            read_bytes_from_base: self.read_bytes_from_base.load(Ordering::Relaxed),
            read_bytes_from_overlay: self.read_bytes_from_overlay.load(Ordering::Relaxed),
            written_bytes: self.written_bytes.load(Ordering::Relaxed),
            dirty_blocks,
            dirty_bytes: dirty_blocks
                .saturating_mul(COW_BLOCK_BYTES as u64)
                .min(self.shared.logical_bytes),
            base_lazy_stats: self.shared.base.lazy_stats(),
        }
    }

    /// Shuts down background maintenance and removes all local sparse overlay
    /// generation files (`active`, `sealed`, and `standby`) from disk.
    pub fn remove_overlay_file(&self) {
        self.shutdown_bg_worker();
        let paths = {
            let mut guard = self
                .shared
                .chain
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut paths = vec![
                self.shared.overlay_base_path.clone(),
                guard.active.file.path.clone(),
            ];
            guard.active.file.mark_unlink_on_drop();
            for layer in &guard.sealed {
                layer.file.mark_unlink_on_drop();
                paths.push(layer.file.path.clone());
            }
            if let Some(standby) = guard.standby.take() {
                standby.file.mark_unlink_on_drop();
                paths.push(standby.file.path.clone());
            }
            paths
        };
        for path in paths {
            let _ = fs::remove_file(path);
        }
    }

    fn set_active_block_dirty(&self, block: usize) {
        self.set_active_blocks_dirty_range(block, block);
    }

    fn set_active_blocks_dirty_range(&self, first_block: usize, last_block: usize) {
        if first_block > last_block {
            return;
        }
        let mut guard = self
            .shared
            .chain
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first_word = first_block / 64;
        let last_word = last_block / 64;
        let mut added_active = 0_u64;
        let mut added_global = 0_u64;
        for word_idx in first_word..=last_word {
            let mask = word_bitmask(word_idx, first_word, last_word, first_block, last_block);
            let Some(old_active) = guard.active.dirty_bitmap.get(word_idx).copied() else {
                continue;
            };
            let newly_active = mask & !old_active;
            if newly_active == 0 {
                continue;
            }
            guard.active.dirty_bitmap[word_idx] = old_active | newly_active;
            added_active = added_active.saturating_add(u64::from(newly_active.count_ones()));
            let sealed_union = guard.sealed.iter().fold(0_u64, |acc, layer| {
                acc | layer.dirty_bitmap.get(word_idx).copied().unwrap_or(0)
            });
            let newly_global = newly_active & !sealed_union;
            added_global = added_global.saturating_add(u64::from(newly_global.count_ones()));
        }
        if added_active > 0 {
            guard.active.dirty_blocks = guard.active.dirty_blocks.saturating_add(added_active);
        }
        if added_global > 0 {
            self.dirty_block_count
                .fetch_add(added_global, Ordering::Relaxed);
        }
    }

    fn write_partial_block(
        &self,
        active_file: &OverlayFile,
        block: usize,
        in_block_off: usize,
        slice: &[u8],
    ) -> io::Result<()> {
        let block_start = (block as u64) * (COW_BLOCK_BYTES as u64);
        let block_len = self.block_len(block);
        let (already_dirty_in_active, sealed_source) = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let in_active = is_bit_set(&guard.active.dirty_bitmap, block);
            let sealed = if in_active {
                None
            } else {
                Self::resolve_sealed_block_locked(&guard, block)
            };
            (in_active, sealed)
        };

        if already_dirty_in_active {
            active_file.write_all_at(block_start + (in_block_off as u64), slice)?;
        } else {
            // Partial write into a block not yet dirty in active `gen_N`:
            // fetch full 4 KiB from the newest sealed generation covering
            // this block (or shared `base`), merge written slice, write full
            // 4 KiB to active `gen_N`, then flip active dirty bit.
            if sealed_source.is_none()
                && let Some(recorder) = &self.working_set_recorder
            {
                recorder.record_range(block_start, block_len as u64);
            }
            let mut merged = [0_u8; COW_BLOCK_BYTES];
            if let Some(sealed_file) = sealed_source {
                sealed_file.read_exact_at(block_start, &mut merged[..block_len])?;
            } else {
                self.shared
                    .base
                    .read_exact_at(block_start, &mut merged[..block_len])?;
            }
            merged[in_block_off..in_block_off + slice.len()].copy_from_slice(slice);
            active_file.write_all_at(block_start, &merged[..block_len])?;
            self.set_active_block_dirty(block);
        }
        Ok(())
    }

    fn discard_partial_block(
        &self,
        active_file: &OverlayFile,
        block: usize,
        in_block_off: usize,
        take: usize,
    ) -> io::Result<()> {
        let block_start = (block as u64) * (COW_BLOCK_BYTES as u64);
        let block_len = self.block_len(block);
        let (already_dirty_in_active, sealed_source) = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let in_active = is_bit_set(&guard.active.dirty_bitmap, block);
            let sealed = if in_active {
                None
            } else {
                Self::resolve_sealed_block_locked(&guard, block)
            };
            (in_active, sealed)
        };
        if already_dirty_in_active {
            let zeros = [0_u8; COW_BLOCK_BYTES];
            active_file.write_all_at(block_start + (in_block_off as u64), &zeros[..take])?;
        } else {
            if sealed_source.is_none()
                && let Some(recorder) = &self.working_set_recorder
            {
                recorder.record_range(block_start, block_len as u64);
            }
            let mut merged = [0_u8; COW_BLOCK_BYTES];
            if let Some(sealed_file) = sealed_source {
                sealed_file.read_exact_at(block_start, &mut merged[..block_len])?;
            } else {
                self.shared
                    .base
                    .read_exact_at(block_start, &mut merged[..block_len])?;
            }
            merged[in_block_off..in_block_off + take].fill(0);
            active_file.write_all_at(block_start, &merged[..block_len])?;
            self.set_active_block_dirty(block);
        }
        Ok(())
    }

    fn ensure_bounds(&self, offset: u64, len: u64) -> io::Result<u64> {
        let end = offset.checked_add(len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "block I/O offset overflow")
        })?;
        if end > self.shared.logical_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "block I/O [{offset}..{end}) exceeds logical size {}",
                    self.shared.logical_bytes
                ),
            ));
        }
        Ok(end)
    }

    fn block_len(&self, block: usize) -> usize {
        self.shared.block_len(block)
    }

    fn resolve_block_for_read_locked(
        guard: &OverlayChainState,
        block: usize,
    ) -> Option<Arc<OverlayFile>> {
        if is_bit_set(&guard.active.dirty_bitmap, block) {
            return Some(Arc::clone(&guard.active.file));
        }
        for layer in guard.sealed.iter().rev() {
            if is_bit_set(&layer.dirty_bitmap, block) {
                return Some(Arc::clone(&layer.file));
            }
        }
        None
    }

    fn resolve_sealed_block_locked(
        guard: &OverlayChainState,
        block: usize,
    ) -> Option<Arc<OverlayFile>> {
        for layer in guard.sealed.iter().rev() {
            if is_bit_set(&layer.dirty_bitmap, block) {
                return Some(Arc::clone(&layer.file));
            }
        }
        None
    }
}

fn push_clamped_extent(
    extents: &mut Vec<(u64, u64)>,
    start_block: usize,
    end_block: usize,
    logical_bytes: u64,
) {
    let offset = (start_block as u64) * (COW_BLOCK_BYTES as u64);
    if offset >= logical_bytes {
        return;
    }
    let end = ((end_block as u64) * (COW_BLOCK_BYTES as u64)).min(logical_bytes);
    if end > offset {
        extents.push((offset, end - offset));
    }
}

impl CowBlockDevice for LazyCowRootfsDevice {
    fn logical_bytes(&self) -> u64 {
        self.shared.logical_bytes
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = self.ensure_bounds(offset, buf.len() as u64)?;
        self.reads.fetch_add(1, Ordering::Relaxed);

        let block_size = COW_BLOCK_BYTES as u64;
        let first_block = usize::try_from(offset / block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
        let last_block = usize::try_from((end - 1) / block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;

        // Snapshot contiguous runs hitting the same overlay generation (or base)
        // under a brief read lock so disk/remote I/O NEVER holds the chain lock.
        let mut runs: Vec<(u64, usize, Option<Arc<OverlayFile>>)> = Vec::new();
        {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut cursor = offset;
            let mut block = first_block;
            while cursor < end && block <= last_block {
                let source = Self::resolve_block_for_read_locked(&guard, block);
                let run_start = cursor;
                while block <= last_block
                    && option_arc_ptr_eq(
                        Self::resolve_block_for_read_locked(&guard, block).as_ref(),
                        source.as_ref(),
                    )
                {
                    let block_end = (((block as u64) + 1) * block_size).min(end);
                    cursor = block_end;
                    block += 1;
                }
                let run_len = usize::try_from(cursor - run_start).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "run length overflow")
                })?;
                runs.push((run_start, run_len, source));
            }
        }

        let mut buf_pos = 0_usize;
        for (run_offset, run_len, source) in runs {
            let dst = &mut buf[buf_pos..buf_pos + run_len];
            if let Some(overlay_file) = source {
                overlay_file.read_exact_at(run_offset, dst)?;
                self.read_bytes_from_overlay
                    .fetch_add(run_len as u64, Ordering::Relaxed);
            } else {
                if let Some(recorder) = &self.working_set_recorder {
                    recorder.record_range(run_offset, run_len as u64);
                }
                self.shared.base.read_exact_at(run_offset, dst)?;
                self.read_bytes_from_base
                    .fetch_add(run_len as u64, Ordering::Relaxed);
            }
            buf_pos += run_len;
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = self.ensure_bounds(offset, data.len() as u64)?;
        let _write_guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let active_file = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard.active.file)
        };

        let block_size = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;
        let mut src_pos = 0_usize;

        // Phase 1: optional leading unaligned / sub-block partial write.
        let first_block = usize::try_from(cursor / block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
        let first_block_len = self.block_len(first_block);
        let first_in_block = usize::try_from(cursor % block_size).unwrap_or(0);
        let first_take = (first_block_len - first_in_block).min(data.len());
        if first_in_block != 0 || first_take < first_block_len {
            self.write_partial_block(
                &active_file,
                first_block,
                first_in_block,
                &data[..first_take],
            )?;
            cursor += first_take as u64;
            src_pos += first_take;
        }

        // Phase 2: coalesced contiguous full-block interior run (1 `pwrite64`
        // syscall + 1 word-level bitmap update instead of N per-4KiB loops).
        if cursor < end {
            let rem = end - cursor;
            let full_bytes = if end == self.shared.logical_bytes {
                rem
            } else {
                (rem / block_size) * block_size
            };
            if full_bytes > 0 {
                let full_usize = usize::try_from(full_bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "write length overflow")
                })?;
                let first_full = usize::try_from(cursor / block_size).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "block index overflow")
                })?;
                let last_full =
                    usize::try_from((cursor + full_bytes - 1) / block_size).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "block index overflow")
                    })?;
                active_file.write_all_at(cursor, &data[src_pos..src_pos + full_usize])?;
                self.set_active_blocks_dirty_range(first_full, last_full);
                cursor += full_bytes;
                src_pos += full_usize;
            }
        }

        // Phase 3: optional trailing sub-block partial write.
        if cursor < end {
            let tail_block = usize::try_from(cursor / block_size)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
            self.write_partial_block(&active_file, tail_block, 0, &data[src_pos..])?;
        }

        self.writes.fetch_add(1, Ordering::Relaxed);
        self.written_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        let active_file = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard.active.file)
        };
        active_file.sync_data()
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = self.ensure_bounds(offset, len)?;
        let _write_guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let active_file = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard.active.file)
        };

        let block_size = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;

        // Phase 1: optional leading sub-block partial discard.
        let first_block = usize::try_from(cursor / block_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
        let first_block_len = self.block_len(first_block);
        let first_in_block = usize::try_from(cursor % block_size).unwrap_or(0);
        let first_take = (first_block_len - first_in_block)
            .min(usize::try_from(end - cursor).unwrap_or(COW_BLOCK_BYTES));
        if first_in_block != 0 || first_take < first_block_len {
            self.discard_partial_block(&active_file, first_block, first_in_block, first_take)?;
            cursor += first_take as u64;
        }

        // Phase 2: coalesced contiguous full-block discard via sparse hole punch
        // (`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` on Linux) + 1 bitmap
        // range update so discarded blocks reclaim physical NVMe space while
        // still masking non-zero base blocks as exact zeros.
        if cursor < end {
            let rem = end - cursor;
            let full_bytes = if end == self.shared.logical_bytes {
                rem
            } else {
                (rem / block_size) * block_size
            };
            if full_bytes > 0 {
                let first_full = usize::try_from(cursor / block_size).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "block index overflow")
                })?;
                let last_full =
                    usize::try_from((cursor + full_bytes - 1) / block_size).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "block index overflow")
                    })?;
                active_file.punch_hole_or_zero(cursor, full_bytes)?;
                self.set_active_blocks_dirty_range(first_full, last_full);
                cursor += full_bytes;
            }
        }

        // Phase 3: optional trailing sub-block partial discard.
        if cursor < end {
            let tail_block = usize::try_from(cursor / block_size)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
            let tail_len = usize::try_from(end - cursor).unwrap_or(0);
            if tail_len > 0 {
                self.discard_partial_block(&active_file, tail_block, 0, tail_len)?;
            }
        }

        self.discards.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn is_local_fast_read(&self, offset: u64, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        if matches!(self.shared.base, CowBaseSource::LocalPosix(_)) {
            return true;
        }
        let Ok(end) = self.ensure_bounds(offset, len as u64) else {
            return false;
        };
        let block_size = COW_BLOCK_BYTES as u64;
        let Ok(first_block) = usize::try_from(offset / block_size) else {
            return false;
        };
        let Ok(last_block) = usize::try_from((end - 1) / block_size) else {
            return false;
        };
        let guard = self
            .shared
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        all_blocks_dirty_in_chain_locked(&guard, first_block, last_block)
    }

    fn is_local_fast_write(&self, offset: u64, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        if matches!(self.shared.base, CowBaseSource::LocalPosix(_)) {
            return true;
        }
        let Ok(end) = self.ensure_bounds(offset, len as u64) else {
            return false;
        };
        let block_size = COW_BLOCK_BYTES as u64;
        let aligned_start = offset.is_multiple_of(block_size);
        let aligned_end = end.is_multiple_of(block_size) || end == self.shared.logical_bytes;
        if aligned_start && aligned_end {
            return true;
        }
        let Ok(first_block) = usize::try_from(offset / block_size) else {
            return false;
        };
        let Ok(last_block) = usize::try_from((end - 1) / block_size) else {
            return false;
        };
        let guard = self
            .shared
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        all_blocks_dirty_in_chain_locked(&guard, first_block, last_block)
    }

    fn is_shared_base_read(&self, offset: u64, len: usize) -> bool {
        if len == 0 || !matches!(self.shared.base, CowBaseSource::LocalPosix(_)) {
            return false;
        }
        let Ok(end) = self.ensure_bounds(offset, len as u64) else {
            return false;
        };
        let block_size = COW_BLOCK_BYTES as u64;
        let Ok(first_block) = usize::try_from(offset / block_size) else {
            return false;
        };
        let Ok(last_block) = usize::try_from((end - 1) / block_size) else {
            return false;
        };
        let guard = self
            .shared
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (first_block..=last_block)
            .all(|block| Self::resolve_block_for_read_locked(&guard, block).is_none())
    }

    #[cfg(unix)]
    fn direct_zero_copy_read_target(&self, offset: u64, len: usize) -> Option<DirectBackingFile> {
        if len == 0 {
            return None;
        }
        let end = self.ensure_bounds(offset, len as u64).ok()?;
        let block_size = COW_BLOCK_BYTES as u64;
        let first_block = usize::try_from(offset / block_size).ok()?;
        let last_block = usize::try_from((end - 1) / block_size).ok()?;

        let uniform_source = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut blocks = first_block..=last_block;
            let first = Self::resolve_block_for_read_locked(&guard, blocks.next()?);
            for block in blocks {
                let next = Self::resolve_block_for_read_locked(&guard, block);
                if !option_arc_ptr_eq(first.as_ref(), next.as_ref()) {
                    return None;
                }
            }
            first
        };

        if let Some(overlay_file) = uniform_source {
            let file = overlay_file.clone_file()?;
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.read_bytes_from_overlay
                .fetch_add(len as u64, Ordering::Relaxed);
            return Some(DirectBackingFile {
                file,
                file_offset: offset,
            });
        }

        if let CowBaseSource::LocalPosix(local) = &self.shared.base {
            if let Some(recorder) = &self.working_set_recorder {
                recorder.record_range(offset, len as u64);
            }
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.read_bytes_from_base
                .fetch_add(len as u64, Ordering::Relaxed);
            return Some(DirectBackingFile {
                file: Arc::clone(&local.file),
                file_offset: offset,
            });
        }

        None
    }

    #[cfg(unix)]
    fn prepare_direct_zero_copy_write_target(
        &self,
        offset: u64,
        len: usize,
    ) -> Option<DirectBackingFile> {
        if len == 0 {
            return None;
        }
        let end = self.ensure_bounds(offset, len as u64).ok()?;
        let block_size = COW_BLOCK_BYTES as u64;
        let aligned_start = offset.is_multiple_of(block_size);
        let aligned_end = end.is_multiple_of(block_size) || end == self.shared.logical_bytes;
        if !aligned_start || !aligned_end {
            return None;
        }
        self.in_flight_zc_writes.fetch_add(1, Ordering::SeqCst);
        if self.zc_write_fence.load(Ordering::SeqCst) {
            self.in_flight_zc_writes.fetch_sub(1, Ordering::Release);
            return None;
        }
        let active_file = {
            let guard = self
                .shared
                .chain
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active.file.clone_file()
        };
        if let Some(file) = active_file {
            Some(DirectBackingFile {
                file,
                file_offset: offset,
            })
        } else {
            self.in_flight_zc_writes.fetch_sub(1, Ordering::Release);
            None
        }
    }

    fn complete_direct_zero_copy_write(&self, offset: u64, len: usize, succeeded: bool) {
        if succeeded
            && len > 0
            && let Ok(end) = self.ensure_bounds(offset, len as u64)
        {
            let block_size = COW_BLOCK_BYTES as u64;
            if let (Ok(first_block), Ok(last_block)) = (
                usize::try_from(offset / block_size),
                usize::try_from((end - 1) / block_size),
            ) {
                self.set_active_blocks_dirty_range(first_block, last_block);
                self.writes.fetch_add(1, Ordering::Relaxed);
                self.written_bytes.fetch_add(len as u64, Ordering::Relaxed);
            }
        }
        self.in_flight_zc_writes.fetch_sub(1, Ordering::Release);
    }
}

/// Lifecycle handle for one mounted `CoW` block device (real Linux `ublk`
/// device or injectable mock mount for portable tests).
pub trait MountedCowBlockDevice: Send + Sync {
    fn block_path(&self) -> &Path;
    fn shutdown(&mut self);
}

impl MountedCowBlockDevice for LinuxUblkCowBackend {
    fn block_path(&self) -> &Path {
        LinuxUblkCowBackend::block_path(self)
    }

    fn shutdown(&mut self) {
        LinuxUblkCowBackend::shutdown(self);
    }
}

type CowMountFn = Arc<
    dyn Fn(Arc<LazyCowRootfsDevice>) -> Result<Box<dyn MountedCowBlockDevice>, String>
        + Send
        + Sync,
>;

type StrategyResolverFn = Arc<dyn Fn(&Path, &Path, bool) -> WritableCloneStrategy + Send + Sync>;

struct ActiveCowLease {
    device: Arc<LazyCowRootfsDevice>,
    mounted: Box<dyn MountedCowBlockDevice>,
}

/// [`WritableCloneBackend`] with automatic 3-tier capability selection:
/// 1. Same-FS `FICLONE` / APFS `clonefile` O(1) reflink.
/// 2. Cross-FS (or non-reflink ext4) + Linux `/dev/ublk-control` -> `mabox-ublk`
///    read-write `CoW` block device over read-only POSIX `pread` + shared
///    [`PosixBaseReadCache`] + per-sandbox sparse `NVMe` `cow.overlay`.
/// 3. Fallback when `/dev/ublk-control` is absent -> atomic cached local copy +
///    O(1) local `FICLONE` reflink.
pub struct UblkCowWritableCloneBackend {
    overlay_root: PathBuf,
    read_cache: Arc<PosixBaseReadCache>,
    fallback: ReflinkWritableCloneBackend,
    ublk_probe: Arc<dyn Fn() -> bool + Send + Sync>,
    mounter: CowMountFn,
    strategy_resolver: StrategyResolverFn,
    active_leases: Mutex<HashMap<PathBuf, ActiveCowLease>>,
}

impl fmt::Debug for UblkCowWritableCloneBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UblkCowWritableCloneBackend")
            .field("overlay_root", &self.overlay_root)
            .field("active_devices", &self.active_cow_device_count())
            .field("read_cache", &self.read_cache)
            .finish_non_exhaustive()
    }
}

impl UblkCowWritableCloneBackend {
    /// Creates a production `UblkCowWritableCloneBackend` storing per-sandbox
    /// sparse overlays under `<storage_root>/cow-overlays` and cross-FS fallback
    /// copies under `<storage_root>/cross-fs-cache`.
    #[must_use]
    pub fn new(storage_root: impl AsRef<Path>, read_cache_bytes: usize) -> Self {
        let root = storage_root.as_ref();
        Self {
            overlay_root: root.join("cow-overlays"),
            read_cache: Arc::new(PosixBaseReadCache::new(
                read_cache_bytes.max(DEFAULT_BASE_CACHE_PAGE_BYTES),
                DEFAULT_BASE_CACHE_PAGE_BYTES,
            )),
            fallback: ReflinkWritableCloneBackend::with_cross_fs_cache_dir(
                root.join("cross-fs-cache"),
            ),
            ublk_probe: Arc::new(is_ublk_supported),
            mounter: Arc::new(|dev| {
                let cow: Arc<dyn CowBlockDevice> = dev;
                LinuxUblkCowBackend::start(cow)
                    .map(|b| Box::new(b) as Box<dyn MountedCowBlockDevice>)
                    .map_err(|err| err.to_string())
            }),
            strategy_resolver: Arc::new(select_writable_clone_strategy),
            active_leases: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a configurable instance for portable cross-FS tests (injecting a
    /// mock `/dev/ublk-control` availability probe, block-device mounter, and
    /// filesystem-boundary strategy resolver).
    #[must_use]
    pub fn with_hooks(
        storage_root: impl AsRef<Path>,
        read_cache: Arc<PosixBaseReadCache>,
        ublk_probe: Arc<dyn Fn() -> bool + Send + Sync>,
        mounter: CowMountFn,
        strategy_resolver: StrategyResolverFn,
    ) -> Self {
        let root = storage_root.as_ref();
        Self {
            overlay_root: root.join("cow-overlays"),
            read_cache,
            fallback: ReflinkWritableCloneBackend::with_cross_fs_cache_dir(
                root.join("cross-fs-cache"),
            ),
            ublk_probe,
            mounter,
            strategy_resolver,
            active_leases: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the shared node-local [`PosixBaseReadCache`].
    #[must_use]
    pub fn read_cache(&self) -> Arc<PosixBaseReadCache> {
        Arc::clone(&self.read_cache)
    }

    /// Looks up the live [`LazyCowRootfsDevice`] for a mounted block path (useful
    /// for telemetry inspection or portable tests).
    #[must_use]
    pub fn get_cow_device(&self, writable_path: &Path) -> Option<Arc<LazyCowRootfsDevice>> {
        let guard = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(writable_path)
            .map(|lease| Arc::clone(&lease.device))
    }

    fn mount_cow_device(
        &self,
        sandbox_id: &str,
        base_source: &Path,
    ) -> Result<WritableLayerHandle, StorageError> {
        let overlay_path = self.overlay_root.join(cow_overlay_filename(sandbox_id));
        let dev = Arc::new(
            LazyCowRootfsDevice::from_local_file_cached(
                base_source,
                &overlay_path,
                Some(Arc::clone(&self.read_cache)),
            )
            .map_err(StorageError::Io)?,
        );
        let logical_bytes = dev.logical_bytes();
        let mounted = match (self.mounter)(Arc::clone(&dev)) {
            Ok(mounted) => mounted,
            Err(err) => {
                dev.remove_overlay_file();
                return Err(StorageError::Backend(format!(
                    "mabox-ublk CoW mount failed: {err}"
                )));
            }
        };
        let block_path = mounted.block_path().to_path_buf();
        let mut guard = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut prev) = guard.insert(
            block_path.clone(),
            ActiveCowLease {
                device: dev,
                mounted,
            },
        ) {
            prev.mounted.shutdown();
            prev.device.remove_overlay_file();
        }
        Ok(WritableLayerHandle {
            path: block_path,
            outcome: DiskCloneOutcome {
                mode: DiskCloneMode::UblkCow,
                bytes: logical_bytes,
            },
            cow_overlay_path: Some(overlay_path),
            cow_base_path: Some(base_source.to_path_buf()),
        })
    }
}

impl Drop for UblkCowWritableCloneBackend {
    fn drop(&mut self) {
        let mut guard = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, mut lease) in guard.drain() {
            lease.mounted.shutdown();
            lease.device.remove_overlay_file();
        }
    }
}

impl WritableCloneBackend for UblkCowWritableCloneBackend {
    fn clone_writable(
        &self,
        base_source: &Path,
        destination: &Path,
        sync: bool,
    ) -> Result<DiskCloneOutcome, StorageError> {
        self.fallback.clone_writable(base_source, destination, sync)
    }

    fn clone_writable_for_sandbox(
        &self,
        sandbox_id: &str,
        base_source: &Path,
        destination: &Path,
        sync: bool,
    ) -> Result<WritableLayerHandle, StorageError> {
        let ublk_ok = (self.ublk_probe)();
        let strategy = (self.strategy_resolver)(base_source, destination, ublk_ok);
        match strategy {
            WritableCloneStrategy::UblkCow => {
                if let Ok(handle) = self.mount_cow_device(sandbox_id, base_source) {
                    return Ok(handle);
                }
                // Transparent graceful fallback if mounting ublk fails at runtime.
                let outcome = self
                    .fallback
                    .clone_writable(base_source, destination, sync)?;
                Ok(WritableLayerHandle {
                    path: destination.to_path_buf(),
                    outcome,
                    cow_overlay_path: None,
                    cow_base_path: None,
                })
            }
            WritableCloneStrategy::Reflink => {
                if let Some(outcome) =
                    mabox_storage::try_reflink_only(base_source, destination, sync)?
                {
                    return Ok(WritableLayerHandle {
                        path: destination.to_path_buf(),
                        outcome,
                        cow_overlay_path: None,
                        cow_base_path: None,
                    });
                }
                // Non-reflink local filesystem (e.g., ext4): prefer ublk CoW over full copy!
                if ublk_ok && let Ok(handle) = self.mount_cow_device(sandbox_id, base_source) {
                    return Ok(handle);
                }
                let outcome = self
                    .fallback
                    .clone_writable(base_source, destination, sync)?;
                Ok(WritableLayerHandle {
                    path: destination.to_path_buf(),
                    outcome,
                    cow_overlay_path: None,
                    cow_base_path: None,
                })
            }
            WritableCloneStrategy::CachedCopyThenReflink => {
                let outcome = self
                    .fallback
                    .clone_writable(base_source, destination, sync)?;
                Ok(WritableLayerHandle {
                    path: destination.to_path_buf(),
                    outcome,
                    cow_overlay_path: None,
                    cow_base_path: None,
                })
            }
        }
    }

    fn export_cow_dirty_extents(&self, writable_path: &Path) -> Option<(PathBuf, Vec<(u64, u64)>)> {
        let device = {
            let guard = self
                .active_leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard.get(writable_path)?.device)
        };
        let extents = device.flush_and_export_dirty_extents().ok()?;
        Some((device.overlay_path().to_path_buf(), extents))
    }

    fn roll_cow_generation(
        &self,
        writable_path: &Path,
    ) -> Result<Option<Box<dyn LiveCowSnapshotSource>>, StorageError> {
        let device = {
            let guard = self
                .active_leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get(writable_path)
                .map(|lease| Arc::clone(&lease.device))
        };
        let Some(device) = device else {
            return Ok(None);
        };
        let rolled = device.roll_generation().map_err(StorageError::Io)?;
        Ok(Some(Box::new(rolled)))
    }

    fn read_cow_device_at(
        &self,
        writable_path: &Path,
        offset: u64,
        buf: &mut [u8],
    ) -> Option<io::Result<()>> {
        let device = {
            let guard = self
                .active_leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard.get(writable_path)?.device)
        };
        Some(device.read_at(offset, buf))
    }

    fn release_cow_device(&self, writable_path: &Path) -> bool {
        let lease = {
            let mut guard = self
                .active_leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(writable_path)
        };
        if let Some(mut lease) = lease {
            lease.mounted.shutdown();
            lease.device.remove_overlay_file();
            true
        } else {
            false
        }
    }

    fn active_cow_device_count(&self) -> usize {
        self.active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

fn cow_overlay_filename(sandbox_id: &str) -> String {
    let safe_id: String = sandbox_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    // FNV-1a 64-bit hash of the raw `sandbox_id` ensures distinct IDs that
    // sanitize identically (e.g. `"a/b"` vs `"a:b"`) never collide and
    // truncate each other's live `.cow.overlay`.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in sandbox_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{safe_id}-{hash:016x}.cow.overlay")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use mabox_storage::{
        ArtifactBackend, BlobRef, CompressedObjectStore, Digest, DiskCloneMode,
        FilesystemObjectStore, LayerStore, LayerStoreConfig, LiveCowSnapshotSource,
        ObjectArtifactBackend, WritableCloneBackend, WritableCloneStrategy,
    };

    use super::{
        COW_BLOCK_BYTES, CowBlockDevice, GenerationRollConfig, LazyCowRootfsDevice,
        MountedCowBlockDevice, PosixBaseReadCache, UblkCowWritableCloneBackend,
    };

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "mabox-ublk-cow-{label}-{}-{seq}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("mkdir test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockMountedDevice {
        block_path: PathBuf,
        shutdown_called: Arc<AtomicBool>,
    }

    impl MountedCowBlockDevice for MockMountedDevice {
        fn block_path(&self) -> &Path {
            &self.block_path
        }

        fn shutdown(&mut self) {
            self.shutdown_called.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lazy_cow_rootfs_read_write_partial_rmw_discard_isolation_and_delta_roundtrip() {
        let dir = TestDir::new("remote-chunked-cow");
        let root = dir.path();
        let remote_root = root.join("remote");
        let compressed =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        // Node 1 publishes a 1 MiB rootfs with distinct patterns + zero holes.
        let node1 = LayerStore::with_backend(
            root.join("node-1"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(64 * 1024);

        let mut base_bytes = vec![0_u8; 1024 * 1024];
        for (idx, b) in base_bytes[0..8192].iter_mut().enumerate() {
            *b = u8::try_from((idx % 251) + 1).expect("u8");
        }
        base_bytes[524_288..532_480].fill(0x7E); // 2 x 4 KiB blocks at 512 KiB
        let rootfs_src = root.join("base.ext4");
        fs::write(&rootfs_src, &base_bytes).expect("write base");
        let base_blob = node1.put_file(&rootfs_src).expect("put base");
        let idx = node1
            .build_and_publish_rootfs_chunk_index(&base_blob.digest)
            .expect("publish rootfs chunk index")
            .expect("index created");
        assert_eq!(idx.logical_bytes, 1024 * 1024);

        // Cold Node 2 opens shared LazyChunkedRootfs (never downloads full 1 MiB base).
        let node2 = LayerStore::with_backend(
            root.join("node-2"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let lazy_a = node2
            .open_lazy_rootfs(&base_blob.digest)
            .expect("open lazy a")
            .expect("some lazy a");
        let lazy_b = node2
            .open_lazy_rootfs(&base_blob.digest)
            .expect("open lazy b")
            .expect("some lazy b");
        assert!(!node2.has_local_blob(&base_blob.digest));

        let dev_a = LazyCowRootfsDevice::new(lazy_a, root.join("sb-a/cow.overlay")).expect("dev a");
        let dev_b = LazyCowRootfsDevice::new(lazy_b, root.join("sb-b/cow.overlay")).expect("dev b");

        // 1. Partial 4 KiB RMW in Sandbox A at offset 512..1536 (ext4 superblock-style write!).
        let mut expected_a = base_bytes.clone();
        let patch_sb = vec![0xAA_u8; 1024];
        dev_a.write_at(512, &patch_sb).expect("partial RMW write");
        expected_a[512..1536].copy_from_slice(&patch_sb);

        // 2. Multi-block write spanning clean & dirty blocks (offset 3072..10240).
        let patch_span = vec![0x55_u8; 7168];
        dev_a
            .write_at(3072, &patch_span)
            .expect("multi-block write");
        expected_a[3072..10_240].copy_from_slice(&patch_span);

        // 3. Discard full 4 KiB block at 524_288 (must read back as zeros, NOT base 0x7E!).
        dev_a
            .discard(524_288, COW_BLOCK_BYTES as u64)
            .expect("discard 4 KiB");
        expected_a[524_288..524_288 + COW_BLOCK_BYTES].fill(0);
        dev_a.flush().expect("flush a");

        // Verify full 1 MiB byte-exact read on Sandbox A AND complete isolation on Sandbox B!
        let mut read_a = vec![0_u8; 1024 * 1024];
        dev_a.read_at(0, &mut read_a).expect("read full a");
        assert_eq!(read_a, expected_a);

        let mut read_b = vec![0_u8; 1024 * 1024];
        dev_b.read_at(0, &mut read_b).expect("read full b");
        assert_eq!(
            read_b, base_bytes,
            "Sandbox B must remain 100% isolated from Sandbox A"
        );

        // 4. Snapshot Sandbox A from dirty extents WITHOUT downloading base rootfs!
        let extents = dev_a.export_dirty_extents();
        assert_eq!(
            extents,
            vec![(0, 12_288), (524_288, 4096)],
            "coalesced dirty extents must cover blocks 0..3 and block 128"
        );
        let vmstate = root.join("snap.vmstate");
        let mem = root.join("snap.mem");
        fs::write(&vmstate, b"vmstate-cow-a").expect("vmstate");
        fs::write(&mem, vec![0_u8; 64 * 1024]).expect("mem");

        let commit = node2
            .commit_checkpoint_from_cow_extents_local_with_compat(
                "sb-a",
                "cp-cow-1",
                &base_blob,
                dev_a.overlay_path(),
                &extents,
                &vmstate,
                &mem,
                None,
            )
            .expect("commit from cow extents");
        let published = node2
            .publish_checkpoint_remote("sb-a", "cp-cow-1")
            .expect("publish remote");
        assert!(!node2.has_local_blob(&base_blob.digest));
        let delta = published
            .writable_delta
            .as_ref()
            .expect("writable_delta present");
        assert_eq!(commit.manifest.writable_delta.as_ref(), Some(delta));

        // 5. Cold Node 3 restores from `sb-a/cp-cow-1` via lazy rootfs + `apply_disk_delta`
        //    and verifies 100% byte-for-byte parity across the entire 1 MiB disk!
        let node3 = LayerStore::with_backend(
            root.join("node-3"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep3 = node3
            .prepare_checkpoint_for_lazy_restore("sb-c", "sb-a", "cp-cow-1", true, true)
            .expect("prepare node3");
        let lazy_c = prep3.lazy_rootfs.expect("lazy_c");
        let dev_c = LazyCowRootfsDevice::new(lazy_c, root.join("sb-c/cow.overlay")).expect("dev c");
        dev_c
            .apply_disk_delta(&node3, delta)
            .expect("apply disk delta onto dev c");

        let mut read_c = vec![0_u8; 1024 * 1024];
        dev_c.read_at(0, &mut read_c).expect("read full c");
        assert_eq!(
            read_c, expected_a,
            "restored cold-node CoW device must match Sandbox A byte-for-byte"
        );
        assert!(!node3.has_local_blob(&base_blob.digest));

        dev_a.remove_overlay_file();
        dev_b.remove_overlay_file();
        dev_c.remove_overlay_file();
    }

    #[test]
    fn local_file_cow_device_isolates_writes_and_exports_dirty_extents() {
        let dir = TestDir::new("local-cow");
        let root = dir.path();
        let base_path = root.join("base.ext4");
        let mut base_bytes = vec![0x22_u8; 64 * 1024];
        base_bytes[0..4096].fill(0x11);
        fs::write(&base_path, &base_bytes).expect("write base");

        let dev = LazyCowRootfsDevice::from_local_file(&base_path, root.join("cow.overlay"))
            .expect("dev");
        assert!(dev.base().is_none());
        dev.write_at(1024, b"LOCAL-COW-WRITE").expect("write");
        let mut probe = vec![0_u8; 15];
        dev.read_at(1024, &mut probe).expect("read");
        assert_eq!(&probe, b"LOCAL-COW-WRITE");
        assert_eq!(dev.export_dirty_extents(), vec![(0, 4096)]);
        // Base file must remain 100% untouched!
        assert_eq!(fs::read(&base_path).expect("read base"), base_bytes);
        dev.remove_overlay_file();
    }

    #[test]
    fn readonly_posix_base_cow_writes_zero_bytes_to_base_and_isolates_concurrent_sandboxes() {
        let dir = TestDir::new("readonly-isolation");
        let base_path = dir.path().join("readonly-shared.ext4");
        let total_size = 512 * 1024; // 512 KiB
        let mut base_bytes = vec![0_u8; total_size];
        for (i, byte) in base_bytes.iter_mut().enumerate() {
            *byte = u8::try_from((i * 31 + 7) % 251).unwrap_or(0);
        }
        fs::write(&base_path, &base_bytes).expect("write base");

        // Enforce strictly read-only file permissions (0o444) to prove CoW never
        // opens the shared POSIX mount for writing!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&base_path).expect("meta").permissions();
            perms.set_mode(0o444);
            fs::set_permissions(&base_path, perms).expect("chmod 0444");
        }

        let shared_cache = Arc::new(PosixBaseReadCache::new(128 * 1024, 64 * 1024));
        let warm_bytes = shared_cache
            .warm_prefix(&base_path, 64 * 1024)
            .expect("warm prefix");
        assert_eq!(warm_bytes, 64 * 1024);

        // Spawn 4 concurrent sandboxes sharing the same read-only base & shared read cache.
        let mut handles = Vec::new();
        for sb_idx in 0..4_usize {
            let bp = base_path.clone();
            let ov = dir.path().join(format!("sb-{sb_idx}.cow.overlay"));
            let cache = Arc::clone(&shared_cache);
            let base_ref = base_bytes.clone();
            handles.push(thread::spawn(move || {
                let dev = LazyCowRootfsDevice::from_local_file_cached(&bp, &ov, Some(cache))
                    .expect("open cow dev");
                let mut expected = base_ref;

                // Partial unaligned RMW write in block 0.
                let partial = vec![u8::try_from(0xA0 + sb_idx).unwrap_or(0); 1024];
                dev.write_at(512, &partial).expect("partial write");
                expected[512..1536].copy_from_slice(&partial);

                // Multi-block write spanning clean & dirty blocks unique per sandbox.
                let span_offset = 65_536 + (sb_idx as u64) * 16_384;
                let span_data = vec![u8::try_from(0x40 + sb_idx).unwrap_or(0); 9_000];
                dev.write_at(span_offset, &span_data).expect("span write");
                let start = usize::try_from(span_offset).expect("start");
                expected[start..start + span_data.len()].copy_from_slice(&span_data);

                // Discard a full 4 KiB block -> must read back exact zeros, NOT base bytes.
                let discard_off = 262_144 + (sb_idx as u64) * 4096;
                dev.discard(discard_off, COW_BLOCK_BYTES as u64)
                    .expect("discard");
                let dstart = usize::try_from(discard_off).expect("dstart");
                expected[dstart..dstart + COW_BLOCK_BYTES].fill(0);

                dev.flush().expect("flush");

                let mut actual = vec![0_u8; expected.len()];
                dev.read_at(0, &mut actual).expect("full read");
                assert_eq!(
                    actual, expected,
                    "sandbox {sb_idx} must observe its own writes bit-exact and remain isolated"
                );
                let stats = dev.stats();
                assert!(stats.dirty_blocks >= 4);
                assert!(stats.read_bytes_from_overlay > 0);
                assert!(stats.read_bytes_from_base > 0);
                dev.remove_overlay_file();
                assert!(!ov.exists());
            }));
        }
        for h in handles {
            h.join().expect("sandbox thread ok");
        }

        // Shared node-local read cache served hits across concurrent sandboxes and
        // respected its bounded 128 KiB byte ceiling!
        let cache_stats = shared_cache.stats();
        assert!(
            cache_stats.hits >= 4,
            "concurrent sandboxes must hit shared base read cache: {cache_stats:?}"
        );
        assert!(
            cache_stats.cached_bytes <= 128 * 1024,
            "bounded read cache exceeded limit: {cache_stats:?}"
        );

        // Read-only base file on POSIX mount is 100% bit-for-bit untouched!
        assert_eq!(fs::read(&base_path).expect("read base"), base_bytes);
    }

    #[test]
    fn cow_dirty_extents_snapshot_export_and_delta_replay_match_bit_exact() {
        let dir = TestDir::new("snapshot-delta");
        let base_path = dir.path().join("shared-base.ext4");
        let base_bytes = vec![0x3C_u8; 256 * 1024];
        fs::write(&base_path, &base_bytes).expect("write base");

        let dev_a = LazyCowRootfsDevice::from_local_file(&base_path, dir.path().join("a.overlay"))
            .expect("dev a");
        let mut expected = base_bytes.clone();
        dev_a
            .write_at(1024, b"RL-AGENT-CHECKPOINT-DELTA")
            .expect("write");
        expected[1024..1024 + 25].copy_from_slice(b"RL-AGENT-CHECKPOINT-DELTA");
        dev_a.discard(131_072, 4096).expect("discard");
        expected[131_072..131_072 + 4096].fill(0);
        dev_a.flush().expect("flush");

        let extents = dev_a.export_dirty_extents();
        assert_eq!(extents, vec![(0, 4096), (131_072, 4096)]);

        let store = LayerStore::new(dir.path().join("store"));
        let vmstate = dir.path().join("vm.state");
        let mem = dir.path().join("vm.mem");
        fs::write(&vmstate, b"vmstate").expect("vmstate");
        fs::write(&mem, vec![0x55_u8; 16 * 1024]).expect("mem");
        let fake_base_ref = BlobRef {
            digest: Digest::parse("a".repeat(64)).expect("digest"),
            bytes: u64::try_from(base_bytes.len()).expect("len"),
        };

        let commit = store
            .commit_checkpoint_from_cow_extents_with_options(
                "sb-cow-1",
                "cp-cow-1",
                &fake_base_ref,
                dev_a.overlay_path(),
                &extents,
                &vmstate,
                &mem,
                None,
                true,
            )
            .expect("commit cow checkpoint");
        let delta = commit
            .manifest
            .writable_delta
            .as_ref()
            .expect("writable_delta present");
        assert!(
            delta.packed_blob.as_ref().is_some_and(|b| b.bytes == 8192),
            "packed delta must contain ONLY the 8 KiB of dirty blocks, not 256 KiB base"
        );

        // Replay delta onto a fresh CoW device over the same read-only base!
        let dev_b = LazyCowRootfsDevice::from_local_file(&base_path, dir.path().join("b.overlay"))
            .expect("dev b");
        dev_b
            .apply_disk_delta(&store, delta)
            .expect("replay disk delta");
        let mut actual_b = vec![0_u8; expected.len()];
        dev_b.read_at(0, &mut actual_b).expect("read b");
        assert_eq!(actual_b, expected);

        dev_a.remove_overlay_file();
        dev_b.remove_overlay_file();
    }

    #[test]
    fn ublk_writable_clone_backend_selects_cow_cross_fs_and_falls_back_cleanly_without_ublk() {
        let dir = TestDir::new("capability-selection");
        let base_path = dir.path().join("remote-mount-base.ext4");
        let base_bytes = vec![0x5A_u8; 128 * 1024];
        fs::write(&base_path, &base_bytes).expect("write base");

        // 1. Cross-FS with `/dev/ublk-control` available -> mounts `UblkCow` with ZERO copy!
        let ublk_available = Arc::new(AtomicBool::new(true));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let probe_flag = Arc::clone(&ublk_available);
        let sh_flag = Arc::clone(&shutdown_flag);
        let cnt = Arc::clone(&counter);
        let backend = Arc::new(UblkCowWritableCloneBackend::with_hooks(
            dir.path().join("store-ublk"),
            Arc::new(PosixBaseReadCache::with_defaults()),
            Arc::new(move || probe_flag.load(Ordering::SeqCst)),
            Arc::new(move |_dev| {
                let id = cnt.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(MockMountedDevice {
                    block_path: PathBuf::from(format!("/dev/ublkb-mock-{id}")),
                    shutdown_called: Arc::clone(&sh_flag),
                }))
            }),
            Arc::new(|_src, _dst, ublk_ok| {
                if ublk_ok {
                    WritableCloneStrategy::UblkCow
                } else {
                    WritableCloneStrategy::CachedCopyThenReflink
                }
            }),
        ));

        let store =
            LayerStore::with_config(dir.path().join("store-ublk"), LayerStoreConfig::default())
                .with_writable_clone_backend(Arc::clone(&backend) as Arc<dyn WritableCloneBackend>);

        let handle = store
            .create_writable_layer_from_path("sb-cross-1", &base_path, false)
            .expect("mount cross-fs ublk cow");
        assert_eq!(handle.outcome.mode, DiskCloneMode::UblkCow);
        assert_eq!(handle.path, PathBuf::from("/dev/ublkb-mock-0"));
        assert_eq!(store.active_cow_device_count(), 1);
        assert_eq!(store.disk_clone_stats().ublk_cow_hits, 1);

        // Write through mounted CoW device, verify dirty extents exported, then release cleanly!
        let cow_dev = backend
            .get_cow_device(&handle.path)
            .expect("live cow device");
        cow_dev.write_at(4096, b"hello-ublk-cow").expect("write");
        let (ov_path, extents) = store
            .export_cow_dirty_extents(&handle.path)
            .expect("dirty extents");
        assert!(ov_path.is_file());
        assert_eq!(extents, vec![(4096, 4096)]);

        assert!(store.release_writable_layer(&handle.path));
        assert!(shutdown_flag.load(Ordering::SeqCst));
        assert_eq!(store.active_cow_device_count(), 0);
        assert!(!ov_path.exists(), "overlay must be reclaimed on release");

        // 2. Graceful fallback when `/dev/ublk-control` is ABSENT -> local cached copy + reflink!
        ublk_available.store(false, Ordering::SeqCst);
        let fallback_handle = store
            .create_writable_layer_from_path("sb-fallback-1", &base_path, false)
            .expect("fallback clone without ublk");
        assert_ne!(fallback_handle.outcome.mode, DiskCloneMode::UblkCow);
        assert!(fallback_handle.path.is_file());
        assert_eq!(
            fs::read(&fallback_handle.path).expect("read fallback"),
            base_bytes
        );
        assert_eq!(store.active_cow_device_count(), 0);
    }

    #[test]
    fn distinct_sandbox_ids_with_same_sanitized_prefix_get_unique_overlays() {
        let dir = TestDir::new("overlay-hash-collision");
        let base_path = dir.path().join("base.ext4");
        fs::write(&base_path, vec![0x11_u8; 64 * 1024]).expect("write base");

        let counter = Arc::new(AtomicU64::new(0));
        let cnt = Arc::clone(&counter);
        let backend = Arc::new(UblkCowWritableCloneBackend::with_hooks(
            dir.path().join("store"),
            Arc::new(PosixBaseReadCache::with_defaults()),
            Arc::new(|| true),
            Arc::new(move |_dev| {
                let id = cnt.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(MockMountedDevice {
                    block_path: PathBuf::from(format!("/dev/ublkb-hash-{id}")),
                    shutdown_called: Arc::new(AtomicBool::new(false)),
                }))
            }),
            Arc::new(|_src, _dst, _| WritableCloneStrategy::UblkCow),
        ));

        let store = LayerStore::with_config(dir.path().join("store"), LayerStoreConfig::default())
            .with_writable_clone_backend(Arc::clone(&backend) as Arc<dyn WritableCloneBackend>);

        let h1 = store
            .create_writable_layer_from_path("sb:1", &base_path, false)
            .expect("mount sb:1");
        let dev1 = backend.get_cow_device(&h1.path).expect("dev1");
        dev1.write_at(0, b"FIRST-SANDBOX").expect("write 1");

        let h2 = store
            .create_writable_layer_from_path("sb_1", &base_path, false)
            .expect("mount sb_1");
        let dev2 = backend.get_cow_device(&h2.path).expect("dev2");
        dev2.write_at(0, b"SECOND-SANDBOX").expect("write 2");

        assert_ne!(
            h1.cow_overlay_path, h2.cow_overlay_path,
            "sandboxes `sb:1` and `sb_1` must not share or truncate the same overlay file"
        );
        let mut buf1 = [0_u8; 13];
        dev1.read_at(0, &mut buf1).expect("read 1");
        assert_eq!(&buf1, b"FIRST-SANDBOX");

        let mut buf2 = [0_u8; 14];
        dev2.read_at(0, &mut buf2).expect("read 2");
        assert_eq!(&buf2, b"SECOND-SANDBOX");
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
    fn generation_roll_sub_millisecond_cutover_under_active_4k_random_write_load() {
        let dir = TestDir::new("gen-roll-latency-stress");
        let base_path = dir.path().join("base.ext4");
        let logical_size = 2 * 1024 * 1024_usize; // 2 MiB = 512 x 4 KiB blocks
        let mut base_bytes = vec![0_u8; logical_size];
        for (idx, chunk) in base_bytes.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
            chunk.fill(u8::try_from(idx & 0xFF).unwrap_or(0));
        }
        fs::write(&base_path, &base_bytes).expect("write base");

        let store = LayerStore::new(dir.path().join("cas"));
        let base_ref = store.put_file(&base_path).expect("put base");

        let overlay_path = dir.path().join("cow.overlay");
        let roll_cfg = GenerationRollConfig {
            max_sealed_generations: 3,
            background_io_max_bytes_per_sec: None,
        };
        let device = Arc::new(
            LazyCowRootfsDevice::from_local_file_with_config(&base_path, &overlay_path, roll_cfg)
                .expect("create cow device"),
        );

        // Pre-seed a partial-block pattern across generation 0 before starting load.
        device.write_at(0, &[0xAB; 4096]).expect("seed block 0");
        device.write_at(8192, &[0xCD; 4096]).expect("seed block 2");

        // Concurrent writer hammering random 4 KiB blocks + sub-block partial writes.
        let writer_dev = Arc::clone(&device);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = Arc::clone(&stop);
        let writes_done = Arc::new(AtomicU64::new(0));
        let writes_counter = Arc::clone(&writes_done);
        let writer = std::thread::spawn(move || {
            let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
            let mut block_buf = [0_u8; 4096];
            while !stop_writer.load(Ordering::Relaxed) {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let block_idx = (rng % 512) as usize;
                let seq = writes_counter.fetch_add(1, Ordering::Relaxed);
                let tag = u8::try_from((seq % 251) + 1).unwrap_or(1);
                if seq.is_multiple_of(5) {
                    // Sub-block partial write exercising sealed-gen RMW path!
                    let partial = [tag; 512];
                    writer_dev
                        .write_at((block_idx * 4096 + 1024) as u64, &partial)
                        .expect("concurrent partial write");
                } else {
                    block_buf.fill(tag);
                    writer_dev
                        .write_at((block_idx * 4096) as u64, &block_buf)
                        .expect("concurrent 4k write");
                }
            }
        });

        // Wait until writer has completed a few hundred writes.
        while writes_done.load(Ordering::Relaxed) < 200 {
            std::thread::yield_now();
        }

        let mut cutover_nanos = Vec::with_capacity(24);
        for roll_idx in 0..24_u32 {
            // Let standby pre-allocation finish between rolls (steady state).
            assert!(
                device.wait_background_idle(Duration::from_secs(5)),
                "background worker should finish standby/compaction promptly"
            );
            let rolled = device.roll_generation().expect("roll generation");
            cutover_nanos.push(rolled.cutover_duration_ns());

            let stats_mid = device.generation_stats();
            assert!(
                stats_mid.sealed_depth <= 3,
                "sealed chain depth {} exceeded bound 3",
                stats_mid.sealed_depth
            );

            let mut meta = std::collections::BTreeMap::new();
            meta.insert("roll".to_owned(), roll_idx.to_string());
            let commit = rolled
                .export_to_store(
                    &store,
                    "sb-stress",
                    &format!("cp-{roll_idx}"),
                    &base_ref,
                    None,
                    meta,
                    true,
                )
                .expect("export rolled snapshot to CAS");
            assert!(commit.manifest.is_disk_only());
            assert_eq!(
                commit.manifest.metadata.get("roll").map(String::as_str),
                Some(roll_idx.to_string().as_str())
            );
        }

        stop.store(true, Ordering::Relaxed);
        writer.join().expect("writer join");
        assert!(
            device.wait_background_idle(Duration::from_secs(5)),
            "background compaction must settle"
        );

        let final_stats = device.generation_stats();
        assert_eq!(final_stats.total_rolls, 24);
        assert!(
            final_stats.sealed_depth <= 1,
            "compaction must bound steady-state sealed depth <= 1; got {}",
            final_stats.sealed_depth
        );
        assert!(
            final_stats.total_compactions > 0,
            "expected async pair compactions across 24 rolls"
        );

        cutover_nanos.sort_unstable();
        let median_us = cutover_nanos[cutover_nanos.len() / 2] as f64 / 1000.0;
        let p99_idx = ((cutover_nanos.len() * 99) / 100).min(cutover_nanos.len() - 1);
        let p99_nanos = cutover_nanos[p99_idx];
        let p99_us = p99_nanos as f64 / 1000.0;
        let max_us = *cutover_nanos.last().unwrap_or(&0) as f64 / 1000.0;
        eprintln!(
            "mabox_ublk_gen_roll_latency rolls=24 concurrent_writes={} p50_us={median_us:.2} p99_us={p99_us:.2} max_us={max_us:.2}",
            writes_done.load(Ordering::Relaxed)
        );
        assert!(
            p99_nanos < 1_000_000,
            "P99 cutover latency {p99_us:.2} us exceeded 1 ms budget (max={max_us:.2} us)"
        );

        // Verify the latest exported snapshot restores cleanly with valid size.
        let restored = store
            .prepare_checkpoint_disk_only("sb-stress-restore", "sb-stress", "cp-23", false)
            .expect("restore latest disk-only snapshot");
        assert_eq!(
            fs::metadata(&restored.writable_rootfs)
                .expect("stat restored")
                .len(),
            logical_size as u64
        );
    }

    #[test]
    fn rootfs_working_set_recorder_tracks_first_access_order_dedup_and_budget_64k_and_256k() {
        let dir = TestDir::new("rootfs-ws-recorder");
        let base_path = dir.path().join("base.ext4");
        let mut base = vec![0_u8; 2 * 1024 * 1024]; // 2 MiB = 32 x 64 KiB = 8 x 256 KiB
        for (idx, byte) in base.iter_mut().enumerate() {
            *byte = u8::try_from((idx % 251) + 1).expect("u8");
        }
        fs::write(&base_path, &base).expect("write base");

        // 1) Disabled mode (`working_set_recorder() == None`) has zero recorder state.
        let dev_disabled =
            LazyCowRootfsDevice::from_local_file(&base_path, dir.path().join("disabled.overlay"))
                .expect("disabled dev");
        assert!(dev_disabled.working_set_recorder().is_none());
        let mut tmp = vec![0_u8; 4096];
        dev_disabled.read_at(512 * 1024, &mut tmp).expect("read");
        dev_disabled.remove_overlay_file();

        // 2) 64 KiB granularity with 192 KiB (3-chunk) budget: deduplicated first-access order.
        let rec_64k = Arc::new(super::RootfsWorkingSetRecorder::new(192 * 1024, 64 * 1024));
        let dev_64k =
            LazyCowRootfsDevice::from_local_file(&base_path, dir.path().join("rec64k.overlay"))
                .expect("dev 64k")
                .with_working_set_recorder(Arc::clone(&rec_64k));
        // Read chunk 20, chunk 5, chunk 20 again (dedup), partial-block RMW in chunk 11,
        // then chunk 3 (exceeds 3-chunk budget -> skipped!).
        dev_64k
            .read_at(20 * 64 * 1024 + 4096, &mut tmp)
            .expect("r1");
        dev_64k.read_at(5 * 64 * 1024, &mut tmp).expect("r2");
        dev_64k.read_at(20 * 64 * 1024, &mut tmp).expect("r3");
        dev_64k
            .write_at(11 * 64 * 1024 + 512, b"rmw-touch")
            .expect("rmw");
        dev_64k.read_at(3 * 64 * 1024, &mut tmp).expect("r4");

        let trace_64k = rec_64k.snapshot();
        assert_eq!(trace_64k.chunk_bytes, 64 * 1024);
        assert_eq!(trace_64k.chunk_indices, vec![20, 5, 11]);
        assert!(trace_64k.budget_reached);
        dev_64k.remove_overlay_file();

        // 3) 256 KiB granularity + explicit `stop()` halts recording immediately.
        let rec_256k = Arc::new(super::RootfsWorkingSetRecorder::new(
            1024 * 1024,
            256 * 1024,
        ));
        let dev_256k =
            LazyCowRootfsDevice::from_local_file(&base_path, dir.path().join("rec256k.overlay"))
                .expect("dev 256k")
                .with_working_set_recorder(Arc::clone(&rec_256k));
        dev_256k.read_at(6 * 256 * 1024, &mut tmp).expect("r1");
        dev_256k.read_at(2 * 256 * 1024, &mut tmp).expect("r2");
        rec_256k.stop();
        assert!(!rec_256k.is_active());
        dev_256k.read_at(4 * 256 * 1024, &mut tmp).expect("r3");
        let trace_256k = rec_256k.snapshot();
        assert_eq!(trace_256k.chunk_bytes, 256 * 1024);
        assert_eq!(trace_256k.chunk_indices, vec![6, 2]);
        assert!(!trace_256k.budget_reached);
        dev_256k.remove_overlay_file();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn generation_roll_point_in_time_isolation_partial_rmw_and_compaction_integrity() {
        let dir = TestDir::new("gen-roll-pit-integrity");
        let base_path = dir.path().join("base.ext4");
        let logical_size = 256 * 1024_usize; // 64 x 4 KiB blocks
        let base_bytes = vec![0x10_u8; logical_size];
        fs::write(&base_path, &base_bytes).expect("write base");

        let store = LayerStore::new(dir.path().join("cas"));
        let base_ref = store.put_file(&base_path).expect("put base");

        let overlay_path = dir.path().join("cow.overlay");
        let device = LazyCowRootfsDevice::from_local_file_with_config(
            &base_path,
            &overlay_path,
            GenerationRollConfig {
                max_sealed_generations: 3,
                background_io_max_bytes_per_sec: None,
            },
        )
        .expect("create cow device");

        let mut oracle = base_bytes.clone();

        // Gen 0 writes: blocks 0, 1, 2
        device.write_at(0, &[0x21; 4096]).expect("write b0");
        oracle[0..4096].fill(0x21);
        device.write_at(4096, &[0x22; 4096]).expect("write b1");
        oracle[4096..8192].fill(0x22);
        device.write_at(8192, &[0x23; 4096]).expect("write b2");
        oracle[8192..12288].fill(0x23);

        let snap0_oracle = oracle.clone();
        let rolled0 = device.roll_generation().expect("roll 0");

        // Post-cutover writes in Gen 1:
        // - overwrite block 0 fully
        // - partial sub-block write into middle of block 1 (RMW must preserve 0x22 edges!)
        // - leave block 2 untouched (lives only in sealed gen 0!)
        device.write_at(0, &[0x31; 4096]).expect("overwrite b0");
        oracle[0..4096].fill(0x31);
        device
            .write_at(4096 + 512, &[0x99; 1024])
            .expect("partial rmw b1");
        oracle[4096 + 512..4096 + 1536].fill(0x99);

        // Export snap0 AFTER Gen 1 writes already landed: snap0 must match pre-cutover oracle!
        rolled0
            .export_to_store(
                &store,
                "sb-pit",
                "cp-0",
                &base_ref,
                None,
                std::collections::BTreeMap::new(),
                true,
            )
            .expect("export cp-0");
        let restored0 = store
            .prepare_checkpoint_disk_only("sb-pit-r0", "sb-pit", "cp-0", false)
            .expect("restore cp-0");
        assert_eq!(
            fs::read(&restored0.writable_rootfs).expect("read r0"),
            snap0_oracle,
            "sealed snapshot 0 must be completely isolated from post-cutover writes"
        );

        // Run 8 more rolls with distinct block updates + compactions, verifying
        // live reads AND exported snapshots match oracle byte-for-byte after every roll!
        for step in 1..=8_usize {
            assert!(device.wait_background_idle(Duration::from_secs(5)));
            let blk = (step + 3) * 4096;
            let fill = u8::try_from(0x40 + step).unwrap_or(0x40);
            device.write_at(blk as u64, &[fill; 4096]).expect("write");
            oracle[blk..blk + 4096].fill(fill);

            let expected_disk = oracle.clone();
            let rolled = device.roll_generation().expect("roll step");
            rolled
                .export_to_store(
                    &store,
                    "sb-pit",
                    &format!("cp-{step}"),
                    &base_ref,
                    None,
                    std::collections::BTreeMap::new(),
                    true,
                )
                .expect("export step");
            let r = store
                .prepare_checkpoint_disk_only(
                    &format!("sb-pit-r{step}"),
                    "sb-pit",
                    &format!("cp-{step}"),
                    false,
                )
                .expect("restore step");
            assert_eq!(
                fs::read(&r.writable_rootfs).expect("read step"),
                expected_disk,
                "snapshot cp-{step} must equal cumulative point-in-time oracle"
            );
        }

        assert!(device.wait_background_idle(Duration::from_secs(5)));
        let stats = device.generation_stats();
        assert!(stats.sealed_depth <= 1);

        // Verify live device reads across compacted sealed + active + base match oracle!
        let mut live_read = vec![0_u8; logical_size];
        device.read_at(0, &mut live_read).expect("read full live");
        assert_eq!(
            live_read, oracle,
            "live reads after compaction must preserve every sealed and active block"
        );

        // Verify full Pause/Snapshot AFTER LiveDiskSnapshot captures all generations via extent reader!
        let vm_path = dir.path().join("vm.state");
        let mem_path = dir.path().join("mem.bin");
        fs::write(&vm_path, b"vmstate").expect("write vm");
        fs::write(&mem_path, vec![0xEE; 16 * 1024]).expect("write mem");
        let dirty = device.export_dirty_extents();
        let full_commit = store
            .commit_checkpoint_from_extent_reader_with_options(
                "sb-pit",
                "cp-full-after-live",
                &base_ref,
                &dirty,
                |offset, buf| device.read_at(offset, buf),
                &vm_path,
                &mem_path,
                None,
                true,
            )
            .expect("commit full snapshot after live disk snapshots");
        assert!(!full_commit.manifest.is_disk_only());
        let prepared = store
            .prepare_checkpoint_as("sb-pit-full-r", "sb-pit", "cp-full-after-live")
            .expect("prepare full");
        let materialized = store
            .finish_prepared_checkpoint(prepared)
            .expect("finish full");
        assert_eq!(
            fs::read(&materialized.writable_rootfs).expect("read full rootfs"),
            oracle,
            "full snapshot after multiple live rolls must include blocks from sealed+compacted+active gens"
        );
    }

    #[test]
    fn generation_roll_throttled_background_export_and_bounded_depth_rejection() {
        let dir = TestDir::new("gen-roll-throttle-and-bound");
        let base_path = dir.path().join("base.ext4");
        let logical_size = 512 * 1024_usize;
        fs::write(&base_path, vec![0_u8; logical_size]).expect("write base");

        let store = LayerStore::new(dir.path().join("cas"));
        let base_ref = store.put_file(&base_path).expect("put base");

        let overlay_path = dir.path().join("cow.overlay");
        let device = LazyCowRootfsDevice::from_local_file_with_config(
            &base_path,
            &overlay_path,
            GenerationRollConfig {
                max_sealed_generations: 2,
                // Throttle background export to 1 MiB/s so 256 KiB takes ~250 ms.
                background_io_max_bytes_per_sec: Some(1024 * 1024),
            },
        )
        .expect("create cow device");

        // Write 256 KiB of dirty data and verify throttled export enforces rate ceiling.
        device
            .write_at(0, &vec![0x5A; 256 * 1024])
            .expect("write 256k");
        let rolled = device.roll_generation().expect("roll throttled");
        let started = std::time::Instant::now();
        rolled
            .export_to_store(
                &store,
                "sb-throttle",
                "cp-throttled",
                &base_ref,
                None,
                std::collections::BTreeMap::new(),
                true,
            )
            .expect("export throttled");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(120),
            "throttled export of 256 KiB at 1 MiB/s completed too fast ({elapsed:?})"
        );

        // Disable throttle for fast bounded-depth rejection check.
        device.set_background_io_max_bytes_per_sec(None);
        assert!(device.wait_background_idle(Duration::from_secs(5)));

        // Pin up to max_sealed_generations (2): remember compaction keeps at most 1
        // already-exported gen, so 1 more pinned roll fills depth=2, and the next fails closed!
        device.write_at(0, &[0x11; 4096]).expect("write p1");
        let pinned1 = device.roll_generation().expect("pinned roll 1");
        // Now depth is 2 (1 compacted + 1 newly sealed) -> next roll MUST fail closed with WouldBlock!
        let err = device
            .roll_generation()
            .expect_err("must reject roll when sealed chain reaches max_sealed_generations=2");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Complete export of pinned1, let compaction merge [gen_0, gen_1] -> [merged] (depth=1),
        // then verify rolling succeeds again!
        pinned1
            .export_to_store(
                &store,
                "sb-throttle",
                "cp-p1",
                &base_ref,
                None,
                std::collections::BTreeMap::new(),
                true,
            )
            .expect("export p1");
        assert!(device.wait_background_idle(Duration::from_secs(5)));
        assert_eq!(device.generation_stats().sealed_depth, 1);

        let rolled_after = device
            .roll_generation()
            .expect("roll must succeed once compaction freed a slot");
        rolled_after.finish_export(true);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rootfs_working_set_directed_replay_prefetch_warms_scattered_hot_chunks_and_posix_cache() {
        let dir = TestDir::new("rootfs-ws-replay");
        let root = dir.path();
        let remote_root = root.join("remote");
        let compressed =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        // Node 1 builds a 4 MiB rootfs (16 x 256 KiB chunks) and publishes RootfsChunkIndex.
        let node1 = LayerStore::with_backend(
            root.join("node-1"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(256 * 1024);

        let mut base_bytes = vec![0_u8; 4 * 1024 * 1024];
        for chunk in 0..16_usize {
            let start = chunk * 256 * 1024;
            base_bytes[start..start + 4096].fill(u8::try_from(chunk + 0x20).expect("u8"));
        }
        let base_path = root.join("base.ext4");
        fs::write(&base_path, &base_bytes).expect("write base");
        let base_blob = node1.put_file(&base_path).expect("put base");
        let _idx = node1
            .build_and_publish_rootfs_chunk_index(&base_blob.digest)
            .expect("publish rootfs chunk index")
            .expect("some index");

        // Record scattered rootfs chunks [14, 9, 12] via RootfsWorkingSetRecorder on a probe device.
        let rec = Arc::new(super::RootfsWorkingSetRecorder::new(
            2 * 1024 * 1024,
            256 * 1024,
        ));
        let probe_dev =
            LazyCowRootfsDevice::from_local_file(&base_path, root.join("probe.overlay"))
                .expect("probe dev")
                .with_working_set_recorder(Arc::clone(&rec));
        let mut probe_buf = vec![0_u8; 4096];
        for &ci in &[14_u64, 9, 12] {
            probe_dev
                .read_at(ci * 256 * 1024, &mut probe_buf)
                .expect("probe read");
        }
        rec.stop();
        probe_dev.remove_overlay_file();
        let trace = rec.snapshot();
        assert_eq!(trace.chunk_indices, vec![14, 9, 12]);

        // Pack & attach contiguous rootfs working set onto RootfsChunkIndex.
        let updated_idx = node1
            .pack_and_attach_rootfs_working_set(
                &base_blob.digest,
                &trace.chunk_indices,
                2 * 1024 * 1024,
            )
            .expect("pack rootfs working set");
        let ws = updated_idx
            .effective_working_set()
            .expect("rootfs working set attached");
        assert!(ws.packed_blob.is_some());

        // Cold Node 2 opens LazyChunkedRootfs -> streams working set automatically in 1 fetch!
        let node2 = LayerStore::with_backend(
            root.join("node-2"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let lazy2 = node2
            .open_lazy_rootfs(&base_blob.digest)
            .expect("open lazy2")
            .expect("some lazy2");
        assert!(lazy2.wait_for_prefetch_idle(std::time::Duration::from_secs(5)));
        let dev2 = LazyCowRootfsDevice::new(lazy2.clone(), root.join("sb2.overlay")).expect("dev2");
        assert!(dev2.prefetch_working_set(2 * 1024 * 1024));

        // All 3 scattered hot chunks [14, 9, 12] are already cached -> ZERO demand Range-GETs!
        for &ci in &[14_u64, 9, 12] {
            let mut got = vec![0_u8; 4096];
            dev2.read_at(ci * 256 * 1024, &mut got).expect("hot read");
            assert_eq!(got, vec![u8::try_from(ci + 0x20).expect("u8"); 4096]);
        }
        let stats2 = dev2.stats().base_lazy_stats;
        assert_eq!(
            stats2.demand_range_fetches, 0,
            "directed rootfs working-set replay must eliminate all demand misses on hot chunks: {stats2:?}"
        );
        assert_eq!(stats2.working_set_chunks_loaded, 3);
        assert_eq!(stats2.working_set_blob_fetches, 1);
        dev2.remove_overlay_file();

        // Also verify PosixBaseReadCache::warm_working_set warms only hot chunks on local POSIX CoW!
        let posix_cache = Arc::new(PosixBaseReadCache::new(2 * 1024 * 1024, 64 * 1024));
        let local_dev = LazyCowRootfsDevice::from_local_file_cached(
            &base_path,
            root.join("local.overlay"),
            Some(Arc::clone(&posix_cache)),
        )
        .expect("local dev");
        let warmed = local_dev
            .warm_local_working_set(ws, 2 * 1024 * 1024)
            .expect("warm local working set");
        assert_eq!(warmed, 3 * 256 * 1024);
        let before_misses = posix_cache.stats().misses;
        for &ci in &[14_u64, 9, 12] {
            let mut got = vec![0_u8; 4096];
            local_dev
                .read_at(ci * 256 * 1024, &mut got)
                .expect("warmed local read");
            assert_eq!(got, vec![u8::try_from(ci + 0x20).expect("u8"); 4096]);
        }
        assert_eq!(
            posix_cache.stats().misses,
            before_misses,
            "warmed local POSIX base cache must serve all hot rootfs chunks with 0 misses"
        );
        local_dev.remove_overlay_file();
    }

    #[test]
    fn coalesced_write_and_discard_preserve_unaligned_and_sub_block_tail_semantics() {
        let dir = TestDir::new("mabox-ublk-coalesce-write-discard");
        let root = dir.path();
        // Non-4KiB-multiple logical size: 70 full blocks + 1808-byte tail block (288,528 B).
        let logical_bytes = 70 * COW_BLOCK_BYTES + 1808;
        let mut expected = vec![0xA5_u8; logical_bytes];
        let base_path = root.join("base.ext4");
        fs::write(&base_path, &expected).expect("write base");

        let dev = LazyCowRootfsDevice::from_local_file(&base_path, root.join("cow.overlay"))
            .expect("create cow device");
        assert!(dev.is_local_fast_read(0, 64 * 1024));
        assert!(dev.is_local_fast_write(0, 64 * 1024));

        // 1. Unaligned write spanning leading partial block (0), 65 full interior
        //    blocks (1..=65, crossing a 64-bit bitmap word boundary!), and
        //    trailing partial block (66) -> 67 dirty blocks total.
        let write_off = 1234_usize;
        let write_len = 66 * COW_BLOCK_BYTES + 500;
        let payload: Vec<u8> = (0..write_len)
            .map(|i| u8::try_from((i * 7 + 3) % 251).expect("u8"))
            .collect();
        dev.write_at(write_off as u64, &payload)
            .expect("unaligned multi-word write");
        expected[write_off..write_off + write_len].copy_from_slice(&payload);
        assert_eq!(dev.stats().dirty_blocks, 67);

        // 2. Aligned write reaching the exact sub-4KiB tail of the file (blocks 68..=70;
        //    block 67 remains clean in base -> 70 dirty blocks total).
        let tail_off = 68 * COW_BLOCK_BYTES;
        let tail_payload = vec![0x5C_u8; logical_bytes - tail_off];
        dev.write_at(tail_off as u64, &tail_payload)
            .expect("aligned write to sub-block tail");
        expected[tail_off..].copy_from_slice(&tail_payload);
        assert_eq!(dev.stats().dirty_blocks, 70);

        let mut got = vec![0_u8; logical_bytes];
        dev.read_at(0, &mut got).expect("read after writes");
        assert_eq!(got, expected);

        // 3. Unaligned discard covering partial block 2, full blocks 3..=67
        //    (including block 67 which was still clean in base with 0xA5!), and
        //    partial block 68.
        let discard_off = 2 * COW_BLOCK_BYTES + 777;
        let discard_len = 66 * COW_BLOCK_BYTES;
        dev.discard(discard_off as u64, discard_len as u64)
            .expect("coalesced unaligned discard");
        expected[discard_off..discard_off + discard_len].fill(0);

        dev.read_at(0, &mut got).expect("read after discard");
        assert_eq!(got, expected);
        assert_eq!(dev.stats().dirty_blocks, 71);

        // 4. Full-block discard over the remaining sub-4KiB tail block masks base bytes cleanly.
        let tail_discard_off = 69 * COW_BLOCK_BYTES;
        dev.discard(
            tail_discard_off as u64,
            (logical_bytes - tail_discard_off) as u64,
        )
        .expect("tail discard");
        expected[tail_discard_off..].fill(0);
        dev.read_at(0, &mut got).expect("read after tail discard");
        assert_eq!(got, expected);

        dev.remove_overlay_file();
    }

    #[test]
    fn posix_base_read_cache_handles_concurrent_shared_reads_and_eviction() {
        let dir = TestDir::new("mabox-ublk-posix-cache-rwlock");
        let root = dir.path();
        let base_path = root.join("base.ext4");
        // 8 pages of 64 KiB = 512 KiB; cache bounded to 4 pages (256 KiB).
        let mut data = vec![0_u8; 8 * 64 * 1024];
        for page in 0..8_usize {
            let start = page * 64 * 1024;
            data[start..start + 64 * 1024].fill(u8::try_from(page + 1).expect("u8"));
        }
        fs::write(&base_path, &data).expect("write base");

        let cache = Arc::new(PosixBaseReadCache::new(4 * 64 * 1024, 64 * 1024));
        let dev = Arc::new(
            LazyCowRootfsDevice::from_local_file_cached(
                &base_path,
                root.join("cow.overlay"),
                Some(Arc::clone(&cache)),
            )
            .expect("cached dev"),
        );

        // Warm first 4 pages so concurrent readers hit the shared RwLock read path.
        let mut warm_buf = vec![0_u8; 4 * 64 * 1024];
        dev.read_at(0, &mut warm_buf).expect("warm read");
        assert_eq!(cache.stats().cached_pages, 4);
        let misses_after_warm = cache.stats().misses;

        let mut threads = Vec::new();
        for tid in 0..8_usize {
            let d = Arc::clone(&dev);
            threads.push(std::thread::spawn(move || {
                let mut buf = vec![0_u8; 4096];
                for iter in 0..32_usize {
                    let page = (tid + iter) % 4;
                    d.read_at((page * 64 * 1024 + 512) as u64, &mut buf)
                        .expect("concurrent warm read");
                    assert_eq!(buf, vec![u8::try_from(page + 1).expect("u8"); 4096]);
                }
            }));
        }
        for handle in threads {
            handle.join().expect("reader thread");
        }
        assert_eq!(cache.stats().misses, misses_after_warm);
        assert!(cache.stats().hits >= 8 * 32);

        // Reading pages 4..8 triggers FIFO eviction and maintains exact byte/page caps.
        let mut cold_buf = vec![0_u8; 4 * 64 * 1024];
        dev.read_at(4 * 64 * 1024, &mut cold_buf)
            .expect("evicting read");
        assert_eq!(cold_buf, data[4 * 64 * 1024..]);
        let stats = cache.stats();
        assert_eq!(stats.cached_pages, 4);
        assert_eq!(stats.cached_bytes, 4 * 64 * 1024);
        assert_eq!(stats.evictions, 4);

        dev.remove_overlay_file();
    }

    #[test]
    fn coalesced_dirty_range_dedups_sealed_blocks_and_remote_fast_hints_gate_clean_reads() {
        let dir = TestDir::new("mabox-ublk-sealed-dedup-hints");
        let root = dir.path();
        let remote_dir = root.join("remote");
        let store_dir = root.join("store");
        fs::create_dir_all(&remote_dir).expect("mkdir remote");
        fs::create_dir_all(&store_dir).expect("mkdir store");

        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(&remote_dir),
        ));
        let store = LayerStore::with_backend(
            &store_dir,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(256 * 1024);
        let base_bytes = vec![0x33_u8; 512 * 1024];
        let base_path = root.join("base.ext4");
        fs::write(&base_path, &base_bytes).expect("write base");
        let base_blob = store.put_file(&base_path).expect("put base");
        let _idx = store
            .build_and_publish_rootfs_chunk_index(&base_blob.digest)
            .expect("publish rootfs index")
            .expect("some index");

        let lazy = store
            .open_lazy_rootfs(&base_blob.digest)
            .expect("open lazy")
            .expect("some lazy");
        let dev = LazyCowRootfsDevice::new(lazy, root.join("sb.overlay")).expect("create lazy cow");

        // Clean remote blocks are NOT local fast reads, while aligned full-block
        // writes ARE local fast writes (zero remote RMW required).
        assert!(!dev.is_local_fast_read(0, 16 * 1024));
        assert!(dev.is_local_fast_write(0, 16 * 1024));
        assert!(!dev.is_local_fast_write(512, 1024));

        // Write blocks 0..16 (64 KiB), roll generation -> blocks 0..16 become sealed.
        dev.write_at(0, &vec![0x77_u8; 16 * COW_BLOCK_BYTES])
            .expect("write gen0");
        assert_eq!(dev.stats().dirty_blocks, 16);
        assert!(dev.is_local_fast_read(0, 16 * COW_BLOCK_BYTES));
        assert!(!dev.is_local_fast_read(0, 17 * COW_BLOCK_BYTES));

        let _rolled = dev.roll_generation().expect("roll gen0");
        assert!(dev.is_local_fast_read(0, 16 * COW_BLOCK_BYTES));

        // Overlapping coalesced write across sealed blocks 8..16 + fresh blocks 16..24
        // must only add 8 newly-dirty global blocks (total 24, never 32!).
        dev.write_at(
            (8 * COW_BLOCK_BYTES) as u64,
            &vec![0x88_u8; 16 * COW_BLOCK_BYTES],
        )
        .expect("overlapping write gen1");
        assert_eq!(dev.stats().dirty_blocks, 24);
        assert!(dev.is_local_fast_read(0, 24 * COW_BLOCK_BYTES));

        let mut verify = vec![0_u8; 24 * COW_BLOCK_BYTES];
        dev.read_at(0, &mut verify).expect("verify merged chain");
        assert_eq!(
            &verify[..8 * COW_BLOCK_BYTES],
            &vec![0x77_u8; 8 * COW_BLOCK_BYTES]
        );
        assert_eq!(
            &verify[8 * COW_BLOCK_BYTES..],
            &vec![0x88_u8; 16 * COW_BLOCK_BYTES]
        );

        dev.remove_overlay_file();
    }

    #[test]
    fn sealed_generation_exports_only_active_step_dirty_extents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let store = LayerStore::new(root.join("cas"));
        let base_bytes = vec![0x11_u8; 256 * 1024];
        let base_path = root.join("base.ext4");
        fs::write(&base_path, &base_bytes).expect("write base");
        let base_blob = store.put_file(&base_path).expect("put base");

        // Build a parent DiskDeltaRef covering block 0 (4 KiB).
        let parent_dev =
            LazyCowRootfsDevice::from_local_file(&base_path, root.join("parent.overlay"))
                .expect("parent dev");
        parent_dev
            .write_at(0, &vec![0xAA_u8; COW_BLOCK_BYTES])
            .expect("write parent block 0");
        let parent_extents = parent_dev.export_dirty_extents();
        assert_eq!(parent_extents, vec![(0, COW_BLOCK_BYTES as u64)]);
        let parent_commit = store
            .commit_disk_only_checkpoint_from_extent_reader(
                "sb-parent",
                "cp-step-1",
                &base_blob,
                &parent_extents,
                |offset, buf| parent_dev.read_at(offset, buf),
                None,
                std::collections::BTreeMap::new(),
                true,
            )
            .expect("commit parent disk-only delta");
        let parent_delta = parent_commit
            .manifest
            .writable_delta
            .clone()
            .expect("parent delta");
        assert_eq!(base_blob.bytes, 256 * 1024);

        // Child replays parent delta into a sealed generation, then writes only block 4.
        let child_dev =
            LazyCowRootfsDevice::from_local_file(&base_path, root.join("child.overlay"))
                .expect("child dev");
        let sealed_gen = child_dev
            .apply_disk_delta_as_sealed_generation(&store, &parent_delta)
            .expect("seal parent delta");
        assert_eq!(sealed_gen, 0);
        assert!(
            child_dev.export_active_dirty_extents().is_empty(),
            "active generation must be clean immediately after sealing ancestor delta"
        );

        let step_offset = (4 * COW_BLOCK_BYTES) as u64;
        child_dev
            .write_at(step_offset, &vec![0xBB_u8; COW_BLOCK_BYTES])
            .expect("write child step block 4");

        // Active-only export returns ONLY block 4 (not parent's block 0!).
        assert_eq!(
            child_dev.export_active_dirty_extents(),
            vec![(step_offset, COW_BLOCK_BYTES as u64)]
        );
        // Full export still returns the union (block 0 + block 4) for checkpoint compatibility.
        assert_eq!(
            child_dev.export_dirty_extents(),
            vec![
                (0, COW_BLOCK_BYTES as u64),
                (step_offset, COW_BLOCK_BYTES as u64)
            ]
        );
        // Reads see BOTH sealed parent block 0 AND active child block 4!
        let mut b0 = vec![0_u8; COW_BLOCK_BYTES];
        let mut b4 = vec![0_u8; COW_BLOCK_BYTES];
        child_dev.read_at(0, &mut b0).expect("read block 0");
        child_dev
            .read_at(step_offset, &mut b4)
            .expect("read block 4");
        assert_eq!(b0, vec![0xAA_u8; COW_BLOCK_BYTES]);
        assert_eq!(b4, vec![0xBB_u8; COW_BLOCK_BYTES]);

        parent_dev.remove_overlay_file();
        child_dev.remove_overlay_file();
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn direct_zero_copy_targets_handle_clean_dirty_mixed_aligned_unaligned_and_fence() {
        use std::os::unix::fs::FileExt as _;

        let td = TestDir::new("zc-targets");
        let base_path = td.path().join("base.ext4");
        let mut base_bytes = vec![0x11_u8; 64 * 1024];
        base_bytes[0..COW_BLOCK_BYTES].fill(0x22);
        fs::write(&base_path, &base_bytes).expect("write base");

        let dev = LazyCowRootfsDevice::from_local_file(&base_path, td.path().join("cow.overlay"))
            .expect("open dev");

        // 1) Clean local POSIX base read returns direct backing target at exact offset.
        assert!(dev.direct_zero_copy_read_target(0, 0).is_none());
        let clean_read = dev
            .direct_zero_copy_read_target(COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES)
            .expect("clean POSIX base must resolve direct zero-copy read target");
        assert_eq!(clean_read.file_offset, COW_BLOCK_BYTES as u64);
        let mut verify = vec![0_u8; COW_BLOCK_BYTES];
        clean_read
            .file
            .read_exact_at(&mut verify, clean_read.file_offset)
            .expect("read base fd");
        assert_eq!(verify, vec![0x11_u8; COW_BLOCK_BYTES]);

        // 2) Unaligned write returns None; 4 KiB-aligned write returns active overlay target.
        assert!(dev.prepare_direct_zero_copy_write_target(0, 0).is_none());
        assert!(
            dev.prepare_direct_zero_copy_write_target(512, 4096)
                .is_none()
        );
        assert!(dev.prepare_direct_zero_copy_write_target(0, 512).is_none());

        let zc_write = dev
            .prepare_direct_zero_copy_write_target(0, COW_BLOCK_BYTES)
            .expect("aligned write must resolve active overlay target");
        assert_eq!(zc_write.file_offset, 0);
        zc_write
            .file
            .write_all_at(&vec![0xDD_u8; COW_BLOCK_BYTES], 0)
            .expect("write overlay fd");
        // Failed completion leaves bitmap clean and decrements in_flight_zc_writes.
        dev.complete_direct_zero_copy_write(0, COW_BLOCK_BYTES, false);
        assert_eq!(dev.export_dirty_extents(), Vec::new());
        assert_eq!(dev.in_flight_zc_writes.load(Ordering::Acquire), 0);

        let zc_write_ok = dev
            .prepare_direct_zero_copy_write_target(0, COW_BLOCK_BYTES)
            .expect("second aligned write");
        zc_write_ok
            .file
            .write_all_at(&vec![0xEE_u8; COW_BLOCK_BYTES], 0)
            .expect("write overlay fd");
        dev.complete_direct_zero_copy_write(0, COW_BLOCK_BYTES, true);
        assert_eq!(
            dev.export_dirty_extents(),
            vec![(0, COW_BLOCK_BYTES as u64)]
        );
        assert_eq!(dev.in_flight_zc_writes.load(Ordering::Acquire), 0);

        // 3) Dirty block 0 reads directly from overlay; mixed span [0..8KiB] returns None!
        let dirty_read = dev
            .direct_zero_copy_read_target(0, COW_BLOCK_BYTES)
            .expect("dirty block must resolve overlay target");
        dirty_read
            .file
            .read_exact_at(&mut verify, 0)
            .expect("read overlay fd");
        assert_eq!(verify, vec![0xEE_u8; COW_BLOCK_BYTES]);
        assert!(
            dev.direct_zero_copy_read_target(0, 2 * COW_BLOCK_BYTES)
                .is_none(),
            "mixed dirty+clean span must return None for safe fallback"
        );

        // Multi-block aligned write at non-zero block offset [4096..12288] (blocks 1..=2)
        // kills block-index division/subtraction/range mutants in both read and complete paths.
        let multi_w = dev
            .prepare_direct_zero_copy_write_target(COW_BLOCK_BYTES as u64, 2 * COW_BLOCK_BYTES)
            .expect("2-block aligned write at offset 4096");
        assert_eq!(multi_w.file_offset, COW_BLOCK_BYTES as u64);
        multi_w
            .file
            .write_all_at(&vec![0xCC_u8; 2 * COW_BLOCK_BYTES], multi_w.file_offset)
            .expect("write 2 blocks");
        // Zero-length completion with `succeeded=true` must be a safe no-op (only decrements counter,
        // never bumps write stats or underflows offset=0).
        let writes_before_zero_len = dev.stats().writes;
        dev.in_flight_zc_writes.fetch_add(1, Ordering::SeqCst);
        dev.complete_direct_zero_copy_write(3 * COW_BLOCK_BYTES as u64, 0, true);
        dev.in_flight_zc_writes.fetch_add(1, Ordering::SeqCst);
        dev.complete_direct_zero_copy_write(0, 0, true);
        assert_eq!(dev.stats().writes, writes_before_zero_len);
        assert_eq!(
            dev.export_dirty_extents(),
            vec![(0, COW_BLOCK_BYTES as u64)]
        );

        dev.complete_direct_zero_copy_write(COW_BLOCK_BYTES as u64, 2 * COW_BLOCK_BYTES, true);
        assert_eq!(
            dev.export_dirty_extents(),
            vec![(0, 3 * COW_BLOCK_BYTES as u64)]
        );

        // Uniform 2-block dirty read [4096..12288] succeeds; clean block 3 [12288..16384] succeeds
        // from base (killing `offset / block_size` -> `%`); mixed [8192..16384] returns None;
        // unaligned sub-block clean read [12288+100..12288+200] succeeds from base.
        let multi_dirty = dev
            .direct_zero_copy_read_target(COW_BLOCK_BYTES as u64, 2 * COW_BLOCK_BYTES)
            .expect("uniform 2-block dirty read");
        let mut two_blocks = vec![0_u8; 2 * COW_BLOCK_BYTES];
        multi_dirty
            .file
            .read_exact_at(&mut two_blocks, multi_dirty.file_offset)
            .expect("read 2 dirty blocks");
        assert_eq!(two_blocks, vec![0xCC_u8; 2 * COW_BLOCK_BYTES]);
        let clean_block3 = dev
            .direct_zero_copy_read_target(3 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES)
            .expect("clean block 3 while block 0 is dirty must resolve base target");
        clean_block3
            .file
            .read_exact_at(&mut verify, clean_block3.file_offset)
            .expect("read clean block 3");
        assert_eq!(verify, vec![0x11_u8; COW_BLOCK_BYTES]);
        assert!(
            dev.direct_zero_copy_read_target(2 * COW_BLOCK_BYTES as u64, 2 * COW_BLOCK_BYTES)
                .is_none(),
            "mixed dirty block 2 + clean block 3 must return None"
        );
        let sub_clean = dev
            .direct_zero_copy_read_target(3 * COW_BLOCK_BYTES as u64 + 100, 100)
            .expect("sub-block clean read");
        assert_eq!(sub_clean.file_offset, 3 * COW_BLOCK_BYTES as u64 + 100);
        assert!(
            dev.direct_zero_copy_read_target(64 * 1024, COW_BLOCK_BYTES)
                .is_none(),
            "out-of-bounds read must return None"
        );

        // 4) Non-block-multiple logical size: aligned-start partial-tail EOF write MUST succeed,
        //    while non-EOF unaligned end MUST still return None!
        let odd_base = td.path().join("odd-base.ext4");
        fs::write(&odd_base, vec![0x33_u8; COW_BLOCK_BYTES + 512]).expect("write odd base");
        let odd_dev =
            LazyCowRootfsDevice::from_local_file(&odd_base, td.path().join("odd.overlay"))
                .expect("open odd dev");
        assert!(
            odd_dev
                .prepare_direct_zero_copy_write_target(0, 512)
                .is_none(),
            "non-EOF unaligned end must return None"
        );
        let eof_tail = odd_dev
            .prepare_direct_zero_copy_write_target(COW_BLOCK_BYTES as u64, 512)
            .expect("aligned start + exact EOF tail must resolve zero-copy target");
        assert_eq!(eof_tail.file_offset, COW_BLOCK_BYTES as u64);
        odd_dev.complete_direct_zero_copy_write(COW_BLOCK_BYTES as u64, 512, true);
        assert_eq!(
            odd_dev.export_dirty_extents(),
            vec![(COW_BLOCK_BYTES as u64, 512)]
        );
        odd_dev.remove_overlay_file();

        // 5) Active generation-roll fence blocks new zero-copy writes cleanly AND
        //    `roll_generation()` drains an in-flight zero-copy write before sealing!
        dev.zc_write_fence.store(true, Ordering::SeqCst);
        assert!(
            dev.prepare_direct_zero_copy_write_target(0, COW_BLOCK_BYTES)
                .is_none()
        );
        assert_eq!(dev.in_flight_zc_writes.load(Ordering::Acquire), 0);
        dev.zc_write_fence.store(false, Ordering::SeqCst);

        let dev = Arc::new(dev);
        let in_flight_target = dev
            .prepare_direct_zero_copy_write_target(4 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES)
            .expect("start in-flight zero-copy write before generation roll");
        assert_eq!(dev.in_flight_zc_writes.load(Ordering::Acquire), 1);
        let drain_err = dev
            .drain_in_flight_zc_writes(Duration::from_millis(5))
            .expect_err("drain must time out when an in-flight zero-copy write never completes");
        assert_eq!(drain_err.kind(), io::ErrorKind::TimedOut);

        let roller_dev = Arc::clone(&dev);
        let roll_finished = Arc::new(AtomicBool::new(false));
        let roll_finished_clone = Arc::clone(&roll_finished);
        let roll_thread = thread::spawn(move || {
            let snap = roller_dev
                .roll_generation()
                .expect("roll after zero-copy write drains");
            roll_finished_clone.store(true, Ordering::SeqCst);
            snap
        });

        // Give `roll_generation()` time to raise `zc_write_fence` and spin on `in_flight_zc_writes`.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !dev.zc_write_fence.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            dev.zc_write_fence.load(Ordering::Acquire),
            "roll_generation must raise zc_write_fence while waiting"
        );
        thread::sleep(Duration::from_millis(15));
        assert!(
            !roll_finished.load(Ordering::SeqCst),
            "roll_generation must wait until in_flight_zc_writes drains to 0"
        );

        // Complete the in-flight write: `roll_generation()` must now complete and reset the fence!
        in_flight_target
            .file
            .write_all_at(
                &vec![0xAB_u8; COW_BLOCK_BYTES],
                in_flight_target.file_offset,
            )
            .expect("write block 4");
        dev.complete_direct_zero_copy_write(4 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES, true);

        let rolled = roll_thread.join().expect("join roller");
        assert_eq!(rolled.gen_id, 0);
        assert!(
            !dev.zc_write_fence.load(Ordering::Acquire),
            "ZcWriteFenceReset::drop must clear zc_write_fence after roll_generation"
        );
        // Subsequent zero-copy write after roll must succeed cleanly (proving fence was reset).
        let after_roll = dev
            .prepare_direct_zero_copy_write_target(5 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES)
            .expect("zero-copy write must resume after roll_generation");
        dev.complete_direct_zero_copy_write(5 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES, false);
        drop(after_roll);

        dev.remove_overlay_file();
    }

    #[test]
    fn is_shared_base_read_distinguishes_clean_dirty_remote_and_bounds() {
        struct DefaultTraitCow;
        impl CowBlockDevice for DefaultTraitCow {
            fn logical_bytes(&self) -> u64 {
                8 * COW_BLOCK_BYTES as u64
            }
            fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<()> {
                Ok(())
            }
            fn write_at(&self, _offset: u64, _data: &[u8]) -> io::Result<()> {
                Ok(())
            }
            fn flush(&self) -> io::Result<()> {
                Ok(())
            }
            fn discard(&self, _offset: u64, _len: u64) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(
            !DefaultTraitCow.is_shared_base_read(0, COW_BLOCK_BYTES),
            "default CowBlockDevice::is_shared_base_read must fail closed (false)"
        );

        let root_dir = tempfile::tempdir().expect("tempdir");
        let root = root_dir.path();
        let base_path = root.join("base.ext4");
        fs::write(&base_path, vec![0x42_u8; 8 * COW_BLOCK_BYTES]).expect("write base");

        // Case A: LocalPosix base with block 1 dirty, blocks 0 and 2..8 clean.
        let dev_a = LazyCowRootfsDevice::from_local_file(&base_path, root.join("a.overlay"))
            .expect("open dev_a");
        assert!(!dev_a.is_shared_base_read(0, 0), "empty len must be false");
        assert!(
            !dev_a.is_shared_base_read(8 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES),
            "out-of-bounds read must be false"
        );
        dev_a
            .write_at(COW_BLOCK_BYTES as u64, &vec![0xAA_u8; COW_BLOCK_BYTES])
            .expect("dirty block 1");
        // Block 0 clean, block 1 dirty: kills `(end - 1) / block_size` arithmetic mutants.
        assert!(dev_a.is_shared_base_read(0, COW_BLOCK_BYTES));
        // Block 1 dirty at non-zero offset: kills `offset / block_size` `*` mutant.
        assert!(!dev_a.is_shared_base_read(COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES));
        assert!(!dev_a.is_shared_base_read(0, 2 * COW_BLOCK_BYTES));
        // Block 2 clean right after dirty block 1.
        assert!(dev_a.is_shared_base_read(2 * COW_BLOCK_BYTES as u64, 2 * COW_BLOCK_BYTES));
        dev_a.remove_overlay_file();

        // Case B: LocalPosix base with block 0 dirty, block 1 clean -> kills `offset / block_size` `%` mutant.
        let dev_b = LazyCowRootfsDevice::from_local_file(&base_path, root.join("b.overlay"))
            .expect("open dev_b");
        dev_b
            .write_at(0, &vec![0xBB_u8; COW_BLOCK_BYTES])
            .expect("dirty block 0");
        assert!(!dev_b.is_shared_base_read(0, COW_BLOCK_BYTES));
        assert!(dev_b.is_shared_base_read(COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES));
        dev_b.remove_overlay_file();

        // Case C: LazyRemote base must NEVER claim `is_shared_base_read` even on clean in-bounds reads.
        let remote_dir = root.join("remote");
        let store_dir = root.join("store");
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(&remote_dir),
        ));
        let store = LayerStore::with_backend(
            &store_dir,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(256 * 1024);
        let remote_base = root.join("remote-base.ext4");
        fs::write(&remote_base, vec![0x33_u8; 512 * 1024]).expect("write remote base");
        let blob = store.put_file(&remote_base).expect("put remote base");
        let _idx = store
            .build_and_publish_rootfs_chunk_index(&blob.digest)
            .expect("publish index")
            .expect("some index");
        let lazy = store
            .open_lazy_rootfs(&blob.digest)
            .expect("open lazy")
            .expect("some lazy");
        let dev_remote =
            LazyCowRootfsDevice::new(lazy, root.join("remote.overlay")).expect("create lazy cow");
        assert!(
            !dev_remote.is_shared_base_read(0, COW_BLOCK_BYTES),
            "LazyRemote base must return false for is_shared_base_read"
        );
        dev_remote.remove_overlay_file();
    }
}
