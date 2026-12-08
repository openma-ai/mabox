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

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use mabox_storage::{
    DEFAULT_MEMORY_CHUNK_BYTES, DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES, DiskCloneMode,
    DiskCloneOutcome, DiskDeltaRef, LayerStore, LazyChunkedRootfs, LazyMemoryStatsSnapshot,
    ReflinkWritableCloneBackend, StorageError, WorkingSetProfile, WritableCloneBackend,
    WritableCloneStrategy, WritableLayerHandle, select_writable_clone_strategy,
};
use serde::{Deserialize, Serialize};

use crate::linux_ublk::{LinuxUblkCowBackend, is_ublk_supported};

/// Granularity of the per-sandbox `CoW` dirty bitmap (4 KiB).
pub const COW_BLOCK_BYTES: usize = 4096;

/// Default page size for the shared node-local [`PosixBaseReadCache`] (64 KiB).
pub const DEFAULT_BASE_CACHE_PAGE_BYTES: usize = 64 * 1024;

/// Default total memory cap for the shared node-local [`PosixBaseReadCache`] (64 MiB).
pub const DEFAULT_BASE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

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

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct BaseCacheKey {
    file_id: String,
    page_index: u64,
}

#[derive(Default)]
struct BaseReadCacheInner {
    pages: HashMap<BaseCacheKey, Arc<Vec<u8>>>,
    order: VecDeque<BaseCacheKey>,
    cached_bytes: usize,
}

/// Bounded node-local read cache for immutable POSIX base `.ext4` files,
/// shared across concurrent sandboxes on the same worker node.
pub struct PosixBaseReadCache {
    page_bytes: usize,
    max_bytes: usize,
    inner: Mutex<BaseReadCacheInner>,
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
            inner: Mutex::new(BaseReadCacheInner::default()),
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
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        PosixBaseReadCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            cached_pages: guard.pages.len(),
            cached_bytes: guard.cached_bytes,
        }
    }

    /// Reads `[offset..offset + buf.len())` from `file_id`, populating and
    /// serving aligned `page_bytes` chunks from the bounded shared cache.
    fn read_exact_at<F>(
        &self,
        file_id: &str,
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

            let key = BaseCacheKey {
                file_id: file_id.to_owned(),
                page_index,
            };
            let cached = {
                let guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.pages.get(&key).cloned()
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
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !guard.pages.contains_key(&key) {
                    while guard.cached_bytes.saturating_add(page_len) > self.max_bytes
                        && let Some(evicted_key) = guard.order.pop_front()
                    {
                        if let Some(old) = guard.pages.remove(&evicted_key) {
                            guard.cached_bytes = guard.cached_bytes.saturating_sub(old.len());
                            self.evictions.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    guard.cached_bytes = guard.cached_bytes.saturating_add(page_len);
                    guard.pages.insert(key.clone(), Arc::clone(&arc));
                    guard.order.push_back(key);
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
        let file_id = format!("{}:{logical_bytes}", canonical.display());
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
        let file_id = format!("{}:{logical_bytes}", canonical.display());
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
    file_id: String,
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
        let file_id = format!("{}:{logical_bytes}", canonical.display());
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

/// Per-sandbox read-write `CoW` block device backed by a shared immutable
/// base ([`LazyChunkedRootfs`] or any read-only POSIX `.ext4` file) and a local
/// sparse `NVMe` `cow.overlay` file with a compact 4 KiB dirty bitmap (64 KiB
/// of RAM per 2 GiB rootfs).
pub struct LazyCowRootfsDevice {
    base: CowBaseSource,
    logical_bytes: u64,
    total_blocks: usize,
    overlay_path: PathBuf,
    overlay_file: File,
    /// 1 bit per 4 KiB block: `0` = read from shared `base`, `1` = read from `overlay_file`.
    dirty_bitmap: RwLock<Vec<u64>>,
    /// Serializes writes and partial-4K read-modify-write transitions atomically.
    write_lock: Mutex<()>,
    #[cfg(not(unix))]
    overlay_io_lock: Mutex<()>,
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
            .field("logical_bytes", &self.logical_bytes)
            .field("total_blocks", &self.total_blocks)
            .field("overlay_path", &self.overlay_path)
            .field(
                "dirty_blocks",
                &self.dirty_block_count.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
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
        Self::with_source(CowBaseSource::LazyRemote(Box::new(base)), overlay_path)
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
        let base = LocalPosixBase::open(base_path.as_ref(), read_cache)?;
        Self::with_source(CowBaseSource::LocalPosix(base), overlay_path)
    }

    fn with_source(base: CowBaseSource, overlay_path: impl Into<PathBuf>) -> io::Result<Self> {
        let logical_bytes = base.logical_bytes();
        if logical_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "lazy rootfs logical_bytes must be non-zero",
            ));
        }
        let overlay_path = overlay_path.into();
        if let Some(parent) = overlay_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let overlay_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&overlay_path)?;
        overlay_file.set_len(logical_bytes)?;

        let total_blocks = usize::try_from(logical_bytes.div_ceil(COW_BLOCK_BYTES as u64))
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "rootfs block count overflow")
            })?;
        let words = total_blocks.div_ceil(64);
        Ok(Self {
            base,
            logical_bytes,
            total_blocks,
            overlay_path,
            overlay_file,
            dirty_bitmap: RwLock::new(vec![0_u64; words]),
            write_lock: Mutex::new(()),
            #[cfg(not(unix))]
            overlay_io_lock: Mutex::new(()),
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
        match &self.base {
            CowBaseSource::LazyRemote(lazy) => Some(lazy),
            CowBaseSource::LocalPosix(_) => None,
        }
    }

    /// Returns the read-only POSIX base path when backed by a POSIX `.ext4`
    /// file (`None` for remote chunked rootfs mode).
    #[must_use]
    pub fn base_path(&self) -> Option<&Path> {
        match &self.base {
            CowBaseSource::LazyRemote(_) => None,
            CowBaseSource::LocalPosix(local) => Some(local.base_path.as_path()),
        }
    }

    /// Triggers directed working-set replay prefetch when a
    /// [`WorkingSetProfile`] is attached on the backing [`LazyChunkedRootfs`],
    /// otherwise falls back to blind offset-`0` ext4 metadata prefetch (no-op
    /// for local/POSIX-file `CoW` mode).
    pub fn prefetch_ext4_metadata(&self, budget_bytes: u64) {
        if let CowBaseSource::LazyRemote(lazy) = &self.base {
            lazy.prefetch_ext4_metadata(budget_bytes);
        }
    }

    /// Triggers directed working-set replay prefetch on a remote chunked base,
    /// returning `true` when a [`WorkingSetProfile`] was used and `false` when
    /// it fell back to blind offset-`0` prefetch (or local POSIX mode).
    #[must_use]
    pub fn prefetch_working_set(&self, budget_bytes: u64) -> bool {
        if let CowBaseSource::LazyRemote(lazy) = &self.base {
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
        if let CowBaseSource::LocalPosix(local) = &self.base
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

    /// Returns the local per-sandbox sparse overlay file path.
    #[must_use]
    pub fn overlay_path(&self) -> &Path {
        &self.overlay_path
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

    /// Exports all dirty 4 KiB blocks coalesced into sorted, non-overlapping
    /// `(offset_bytes, length_bytes)` extents clamped to `logical_bytes`.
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
        let bitmap = self
            .dirty_bitmap
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut extents: Vec<(u64, u64)> = Vec::new();
        let mut run_start_block: Option<usize> = None;

        for (word_idx, &word) in bitmap.iter().enumerate() {
            if word == 0 {
                if let Some(start) = run_start_block.take() {
                    let end = word_idx * 64;
                    push_clamped_extent(&mut extents, start, end, self.logical_bytes);
                }
                continue;
            }
            let base_block = word_idx * 64;
            let limit = (base_block + 64).min(self.total_blocks);
            for block in base_block..limit {
                let bit = 1_u64 << (block - base_block);
                if (word & bit) != 0 {
                    if run_start_block.is_none() {
                        run_start_block = Some(block);
                    }
                } else if let Some(start) = run_start_block.take() {
                    push_clamped_extent(&mut extents, start, block, self.logical_bytes);
                }
            }
        }
        if let Some(start) = run_start_block.take() {
            push_clamped_extent(&mut extents, start, self.total_blocks, self.logical_bytes);
        }
        extents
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
                .min(self.logical_bytes),
            base_lazy_stats: self.base.lazy_stats(),
        }
    }

    /// Removes the local sparse `cow.overlay` file from disk.
    pub fn remove_overlay_file(&self) {
        let _ = fs::remove_file(&self.overlay_path);
    }

    #[inline]
    fn is_block_dirty_locked(bitmap: &[u64], block: usize) -> bool {
        let word = block / 64;
        let bit = 1_u64 << (block % 64);
        bitmap.get(word).is_some_and(|w| (*w & bit) != 0)
    }

    fn set_block_dirty(&self, block: usize) {
        let mut bitmap = self
            .dirty_bitmap
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let word = block / 64;
        let bit = 1_u64 << (block % 64);
        if let Some(slot) = bitmap.get_mut(word)
            && (*slot & bit) == 0
        {
            *slot |= bit;
            self.dirty_block_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn read_overlay_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.overlay_file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            let _guard = self
                .overlay_io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut f = &self.overlay_file;
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }

    fn write_overlay_all_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.overlay_file.write_all_at(data, offset)
        }
        #[cfg(not(unix))]
        {
            let _guard = self
                .overlay_io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut f = &self.overlay_file;
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(data)
        }
    }

    fn zero_overlay_block(&self, block: usize) -> io::Result<()> {
        let offset = (block as u64) * (COW_BLOCK_BYTES as u64);
        let len = (self.logical_bytes - offset).min(COW_BLOCK_BYTES as u64);
        let len_usize = usize::try_from(len).unwrap_or(COW_BLOCK_BYTES);
        let zeros = [0_u8; COW_BLOCK_BYTES];
        self.write_overlay_all_at(offset, &zeros[..len_usize])
    }

    fn ensure_bounds(&self, offset: u64, len: u64) -> io::Result<u64> {
        let end = offset.checked_add(len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "block I/O offset overflow")
        })?;
        if end > self.logical_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "block I/O [{offset}..{end}) exceeds logical size {}",
                    self.logical_bytes
                ),
            ));
        }
        Ok(end)
    }

    fn block_len(&self, block: usize) -> usize {
        let start = (block as u64) * (COW_BLOCK_BYTES as u64);
        usize::try_from((self.logical_bytes - start).min(COW_BLOCK_BYTES as u64))
            .unwrap_or(COW_BLOCK_BYTES)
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
        self.logical_bytes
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

        // Snapshot contiguous clean/dirty runs under a brief read lock so
        // remote Range-GETs or POSIX base reads never hold the bitmap lock.
        let mut runs: Vec<(u64, usize, bool)> = Vec::new();
        {
            let bitmap = self
                .dirty_bitmap
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut cursor = offset;
            let mut block = first_block;
            while cursor < end && block <= last_block {
                let dirty = Self::is_block_dirty_locked(&bitmap, block);
                let run_start = cursor;
                while block <= last_block && Self::is_block_dirty_locked(&bitmap, block) == dirty {
                    let block_end = (((block as u64) + 1) * block_size).min(end);
                    cursor = block_end;
                    block += 1;
                }
                let run_len = usize::try_from(cursor - run_start).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "run length overflow")
                })?;
                runs.push((run_start, run_len, dirty));
            }
        }

        let mut buf_pos = 0_usize;
        for (run_offset, run_len, dirty) in runs {
            let dst = &mut buf[buf_pos..buf_pos + run_len];
            if dirty {
                self.read_overlay_exact_at(run_offset, dst)?;
                self.read_bytes_from_overlay
                    .fetch_add(run_len as u64, Ordering::Relaxed);
            } else {
                if let Some(recorder) = &self.working_set_recorder {
                    recorder.record_range(run_offset, run_len as u64);
                }
                self.base.read_exact_at(run_offset, dst)?;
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

        let block_size = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;
        let mut src_pos = 0_usize;

        while cursor < end {
            let block = usize::try_from(cursor / block_size)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
            let block_start = (block as u64) * block_size;
            let block_len = self.block_len(block);
            let in_block_off = usize::try_from(cursor - block_start).unwrap_or(0);
            let take = (block_len - in_block_off).min(data.len() - src_pos);
            let is_full_block = in_block_off == 0 && take == block_len;

            let already_dirty = {
                let bitmap = self
                    .dirty_bitmap
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Self::is_block_dirty_locked(&bitmap, block)
            };

            if is_full_block || already_dirty {
                self.write_overlay_all_at(cursor, &data[src_pos..src_pos + take])?;
            } else {
                // Partial write into a clean 4 KiB block: fetch base 4 KiB,
                // merge written slice, write full 4 KiB to overlay, then flip
                // dirty bit so readers never observe half-initialized bytes.
                if let Some(recorder) = &self.working_set_recorder {
                    recorder.record_range(block_start, block_len as u64);
                }
                let mut merged = [0_u8; COW_BLOCK_BYTES];
                self.base
                    .read_exact_at(block_start, &mut merged[..block_len])?;
                merged[in_block_off..in_block_off + take]
                    .copy_from_slice(&data[src_pos..src_pos + take]);
                self.write_overlay_all_at(block_start, &merged[..block_len])?;
            }
            if !already_dirty {
                self.set_block_dirty(block);
            }
            cursor += take as u64;
            src_pos += take;
        }

        self.writes.fetch_add(1, Ordering::Relaxed);
        self.written_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        self.overlay_file.sync_data()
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

        let block_size = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;
        while cursor < end {
            let block = usize::try_from(cursor / block_size)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block index overflow"))?;
            let block_start = (block as u64) * block_size;
            let block_len = self.block_len(block);
            let in_block_off = usize::try_from(cursor - block_start).unwrap_or(0);
            let take = (block_len - in_block_off)
                .min(usize::try_from(end - cursor).unwrap_or(COW_BLOCK_BYTES));
            let is_full_block = in_block_off == 0 && take == block_len;

            if is_full_block {
                self.zero_overlay_block(block)?;
                self.set_block_dirty(block);
            } else {
                let already_dirty = {
                    let bitmap = self
                        .dirty_bitmap
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Self::is_block_dirty_locked(&bitmap, block)
                };
                if already_dirty {
                    let zeros = [0_u8; COW_BLOCK_BYTES];
                    self.write_overlay_all_at(cursor, &zeros[..take])?;
                } else {
                    if let Some(recorder) = &self.working_set_recorder {
                        recorder.record_range(block_start, block_len as u64);
                    }
                    let mut merged = [0_u8; COW_BLOCK_BYTES];
                    self.base
                        .read_exact_at(block_start, &mut merged[..block_len])?;
                    merged[in_block_off..in_block_off + take].fill(0);
                    self.write_overlay_all_at(block_start, &merged[..block_len])?;
                    self.set_block_dirty(block);
                }
            }
            cursor += take as u64;
        }
        self.discards.fetch_add(1, Ordering::Relaxed);
        Ok(())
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
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use mabox_storage::{
        ArtifactBackend, BlobRef, CompressedObjectStore, Digest, DiskCloneMode,
        FilesystemObjectStore, LayerStore, LayerStoreConfig, ObjectArtifactBackend,
        WritableCloneBackend, WritableCloneStrategy,
    };

    use super::{
        COW_BLOCK_BYTES, CowBlockDevice, LazyCowRootfsDevice, MountedCowBlockDevice,
        PosixBaseReadCache, UblkCowWritableCloneBackend,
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
}
