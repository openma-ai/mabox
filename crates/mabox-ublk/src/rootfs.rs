//! Copy-on-Write (`CoW`) block device layered over a node-wide shared
//! [`mabox_storage::LazyChunkedRootfs`].
//!
//! Each Firecracker microVM gets its own sparse per-sandbox `cow.overlay` file
//! and a compact 4 KiB dirty bitmap (64 KiB of RAM for a 2 GiB rootfs):
//! - Clean 4 KiB blocks (`bitmap == 0`) are served lazily on demand from the
//!   shared [`LazyChunkedRootfs`] (coalesced HTTP Range-GETs + local sparse
//!   write-through chunk cache, fail-closed per-chunk SHA-256).
//! - Dirty or discarded 4 KiB blocks (`bitmap == 1`) are served directly from
//!   `cow.overlay` (sparse holes return exact zeros at 0 disk cost).
//! - On `snapshot()` / `pause()`, [`LazyCowRootfsDevice::export_dirty_extents`]
//!   yields the exact contiguous dirty byte ranges in `O(dirty blocks)` so
//!   `mabox-storage` can commit a compact [`mabox_storage::DiskDeltaRef`]
//!   without ever downloading the multi-GiB base rootfs image.

use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use mabox_storage::{
    DiskDeltaRef, LayerStore, LazyChunkedRootfs, LazyMemoryStatsSnapshot, StorageError,
};

/// Granularity of the per-sandbox `CoW` dirty bitmap (4 KiB).
pub const COW_BLOCK_BYTES: usize = 4096;

/// Abstract read-write block device consumed by the Linux `ublk` (`io_uring`)
/// queue worker and cross-platform unit tests.
pub trait CowBlockDevice: Send + Sync {
    /// Total logical capacity of the block device in bytes.
    fn logical_bytes(&self) -> u64;

    /// Reads `buf.len()` bytes starting at byte `offset`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on out-of-bounds access, remote fetch/integrity
    /// failure, or local overlay read failure.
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

enum CowBaseSource {
    LazyRemote(LazyChunkedRootfs),
    LocalFile {
        logical_bytes: u64,
        #[cfg(unix)]
        file: Arc<File>,
        #[cfg(not(unix))]
        path: PathBuf,
        #[cfg(not(unix))]
        io_lock: Mutex<()>,
    },
}

impl CowBaseSource {
    fn logical_bytes(&self) -> u64 {
        match self {
            Self::LazyRemote(lazy) => lazy.logical_bytes(),
            Self::LocalFile { logical_bytes, .. } => *logical_bytes,
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::LazyRemote(lazy) => lazy
                .read_exact_at(offset, buf)
                .map_err(|err| io::Error::other(err.to_string())),
            Self::LocalFile {
                #[cfg(unix)]
                file,
                #[cfg(not(unix))]
                path,
                #[cfg(not(unix))]
                io_lock,
                ..
            } => {
                if buf.is_empty() {
                    return Ok(());
                }
                #[cfg(unix)]
                {
                    file.read_exact_at(buf, offset)
                }
                #[cfg(not(unix))]
                {
                    let _guard = io_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut f = File::open(path)?;
                    f.seek(SeekFrom::Start(offset))?;
                    f.read_exact(buf)
                }
            }
        }
    }

    fn lazy_stats(&self) -> LazyMemoryStatsSnapshot {
        match self {
            Self::LazyRemote(lazy) => lazy.stats(),
            Self::LocalFile { .. } => LazyMemoryStatsSnapshot::default(),
        }
    }
}

/// Per-sandbox read-write `CoW` block device backed by a shared immutable
/// base ([`LazyChunkedRootfs`] or local immutable CAS file) and a local sparse
/// `cow.overlay` file.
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
}

impl std::fmt::Debug for LazyCowRootfsDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyCowRootfsDevice")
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
    /// over `base`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating or sizing `overlay_path` fails.
    pub fn new(base: LazyChunkedRootfs, overlay_path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::with_source(CowBaseSource::LazyRemote(base), overlay_path)
    }

    /// Creates a new sparse per-sandbox `CoW` overlay layered over an immutable
    /// local base rootfs file (providing O(1) zero-copy rootfs cloning even on
    /// host filesystems without `FICLONE` reflinks, such as `ext4`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening `base_path` or creating `overlay_path` fails.
    pub fn from_local_file(base_path: &Path, overlay_path: impl Into<PathBuf>) -> io::Result<Self> {
        let file = File::open(base_path)?;
        let logical_bytes = file.metadata()?.len();
        let source = CowBaseSource::LocalFile {
            logical_bytes,
            #[cfg(unix)]
            file: Arc::new(file),
            #[cfg(not(unix))]
            path: base_path.to_owned(),
            #[cfg(not(unix))]
            io_lock: Mutex::new(()),
        };
        Self::with_source(source, overlay_path)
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
        })
    }

    /// Returns the underlying shared [`LazyChunkedRootfs`] when backed by a
    /// remote chunked rootfs (`None` for local-file `CoW` mode).
    #[must_use]
    pub fn base(&self) -> Option<&LazyChunkedRootfs> {
        match &self.base {
            CowBaseSource::LazyRemote(lazy) => Some(lazy),
            CowBaseSource::LocalFile { .. } => None,
        }
    }

    /// Triggers background ext4 metadata prefetch when backed by remote chunks
    /// (no-op for local-file `CoW` mode).
    pub fn prefetch_ext4_metadata(&self, budget_bytes: u64) {
        if let CowBaseSource::LazyRemote(lazy) = &self.base {
            lazy.prefetch_ext4_metadata(budget_bytes);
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
        // remote Range-GETs never hold the bitmap lock.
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use mabox_storage::{
        ArtifactBackend, CompressedObjectStore, FilesystemObjectStore, LayerStore,
        LayerStoreConfig, ObjectArtifactBackend,
    };

    use super::{COW_BLOCK_BYTES, CowBlockDevice, LazyCowRootfsDevice};

    fn unique_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lazy_cow_rootfs_read_write_partial_rmw_discard_isolation_and_delta_roundtrip() {
        let root = unique_dir("mabox-ublk-cow-rootfs");
        fs::create_dir_all(&root).expect("mkdir root");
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
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn local_file_cow_device_isolates_writes_and_exports_dirty_extents() {
        let root = unique_dir("mabox-ublk-local-cow");
        fs::create_dir_all(&root).expect("mkdir root");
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
        let _ = fs::remove_dir_all(&root);
    }
}
