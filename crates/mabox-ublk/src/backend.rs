//! Pluggable read-only shared memory backends (`ublk` & shared read-only page-cache file)
//! and bounded shared chunk cache over [`mabox_storage::MemorySnapshotView`].

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use mabox_core::cache::AdmissionCache;
use mabox_core::fsm::checkpoint::{
    InFlightFetchEffect, InFlightFetchEvent, InFlightFetchFsm, InFlightFetchPhase,
};
use mabox_storage::{MemoryReadKind, MemorySnapshotView};

use crate::UblkError;
use crate::lease::UblkProviderStats;

/// Page-cache chunk granularity (64 KiB = 16 guest 4 KiB pages).
pub const SHARED_CACHE_CHUNK_BYTES: usize = 64 * 1024;

/// Default maximum in-memory shared chunk cache per active template graph (64 MiB).
pub const DEFAULT_GRAPH_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Backend selection policy for `mabox-ublk-daemon`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BackendMode {
    /// Automatically selects a deduplicated read-only shared page-cache file
    /// (`0o444`, `MAP_PRIVATE`), which works natively with Firecracker
    /// `mem_backend: File` (`fstat().st_size == logical_bytes`, zero per-fault
    /// userspace `io_uring` hop). Native `/dev/ublkb<id>` block devices report
    /// `st_size == 0` under `stat(2)` and are rejected by Firecracker `vm-memory`
    /// with `Total sum of memory regions exceeds largest possible file offset`;
    /// pass `BackendMode::Ublk` explicitly only for block-device consumers.
    #[default]
    Auto,
    /// Strictly requires native Linux `/dev/ublk-control` + `io_uring` block devices.
    Ublk,
    /// Always uses deduplicated read-only page-cache files under the cache directory.
    SharedFile,
}

impl BackendMode {
    /// Parses `MABOX_UBLK_BACKEND` (`auto`, `ublk`, `shared-file`).
    ///
    /// # Errors
    ///
    /// Returns an error for unrecognized backend names.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "ublk" | "linux-ublk" => Ok(Self::Ublk),
            "shared-file" | "shared_file" | "file" => Ok(Self::SharedFile),
            other => Err(format!(
                "invalid ublk backend mode {other:?}; expected auto, ublk, or shared-file"
            )),
        }
    }

    /// Stable display label for status reports and Prometheus labels.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ublk => "ublk",
            Self::SharedFile => "shared-file",
        }
    }
}

/// Active read-only shared memory backend owned by [`crate::lease::LeaseManager`].
pub trait SharedMemoryBackend: Send + Sync {
    /// Backend type identifier (`"ublk"` or `"shared-file"`).
    fn backend_kind(&self) -> &'static str;
    /// Absolute path opened by Firecracker as a read-only file-backed memory source.
    fn backend_path(&self) -> &Path;
    /// Kernel ublk device ID (or synthetic negative ID for non-ublk backends).
    fn device_id(&self) -> i32;
    /// Logical guest memory length in bytes.
    fn logical_bytes(&self) -> u64;
    /// Tears down the device or unlinks the cached read-only file.
    fn shutdown(&mut self);
}

/// Factory creating one [`SharedMemoryBackend`] per deduplicated template graph digest.
pub trait MemoryBackendFactory: Send + Sync {
    /// Effective mode label.
    fn mode(&self) -> BackendMode;

    /// Materializes or attaches a read-only shared backend for `graph_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`UblkError`] if device registration or file preparation fails.
    fn create(
        &self,
        graph_digest: &str,
        cache: Arc<SharedPageCache>,
    ) -> Result<Box<dyn SharedMemoryBackend>, UblkError>;
}

#[derive(Clone)]
enum CachedChunk {
    Zero,
    Data(Arc<[u8]>),
}

struct ChunkLruState {
    entries: AdmissionCache<u64, CachedChunk>,
    bytes_used: usize,
}

struct ChunkLoad {
    state: Mutex<ChunkLoadState>,
    ready: Condvar,
}

enum ChunkLoadState {
    Pending,
    Ready(CachedChunk),
    Failed(String),
}

/// Thread-safe bounded page-cache over a [`MemorySnapshotView`] shared by all
/// sandboxes attached to the same template graph digest.
pub struct SharedPageCache {
    view: Arc<MemorySnapshotView>,
    stats: Arc<UblkProviderStats>,
    state: Mutex<ChunkLruState>,
    in_flight: Mutex<HashMap<u64, Arc<ChunkLoad>>>,
    last_remote_fetches: AtomicU64,
}

impl SharedPageCache {
    /// Creates a new shared page cache over `view` capped at `max_bytes`.
    #[must_use]
    pub fn new(
        view: Arc<MemorySnapshotView>,
        stats: Arc<UblkProviderStats>,
        max_bytes: usize,
    ) -> Self {
        let initial_remote = view.lazy_stats().remote_range_fetches;
        Self {
            view,
            stats,
            state: Mutex::new(ChunkLruState {
                entries: AdmissionCache::new(
                    max_bytes.max(SHARED_CACHE_CHUNK_BYTES) / SHARED_CACHE_CHUNK_BYTES,
                ),
                bytes_used: 0,
            }),
            in_flight: Mutex::new(HashMap::new()),
            last_remote_fetches: AtomicU64::new(initial_remote),
        }
    }

    /// Logical guest memory size in bytes.
    #[must_use]
    pub fn logical_bytes(&self) -> u64 {
        self.view.logical_bytes()
    }

    /// Current resident cache bytes allocated in this daemon's chunk cache.
    #[must_use]
    pub fn cached_bytes(&self) -> usize {
        self.state.lock().map_or(0, |guard| guard.bytes_used)
    }

    /// Attempts a non-blocking, RAM-only read from the already-resident chunk
    /// cache.
    ///
    /// Returns `Some(kind)` iff every chunk overlapping `[offset..offset + buf.len())`
    /// is currently hot in memory (serving the read without touching disk or
    /// remote object storage). Returns `None` without modifying `buf` or cache
    /// counters if any chunk must be loaded, allowing `ublk` queue loops to
    /// offload cold misses to background worker threads while serving warm hits
    /// inline with zero thread-hop overhead.
    pub fn try_read_cached_at(&self, offset: u64, buf: &mut [u8]) -> Option<MemoryReadKind> {
        const MAX_INLINE_CHUNKS: usize = 8;

        let logical = self.view.logical_bytes();
        if buf.is_empty() || offset >= logical {
            self.stats.record_read_op(buf.len());
            buf.fill(0);
            self.stats.inc_zero_read();
            return Some(MemoryReadKind::Zero);
        }

        let chunk_sz = SHARED_CACHE_CHUNK_BYTES as u64;
        let end = offset.saturating_add(buf.len() as u64).min(logical);
        let first_chunk = offset / chunk_sz;
        let last_chunk = (end - 1) / chunk_sz;
        let chunk_count = usize::try_from(last_chunk - first_chunk + 1).ok()?;
        if chunk_count > MAX_INLINE_CHUNKS {
            return None;
        }

        let mut chunks: [Option<CachedChunk>; MAX_INLINE_CHUNKS] =
            [const { None }; MAX_INLINE_CHUNKS];
        {
            let mut guard = self.state.lock().ok()?;
            for ci in first_chunk..=last_chunk {
                guard.entries.peek(&ci)?;
            }
            for (slot, ci) in chunks.iter_mut().zip(first_chunk..=last_chunk) {
                *slot = guard.entries.get(&ci).cloned();
            }
        }

        self.stats.record_read_op(buf.len());
        let mut cur_offset = offset;
        let mut dst_pos = 0_usize;
        let mut all_zero = true;

        for chunk in chunks.into_iter().take(chunk_count) {
            if cur_offset >= logical || dst_pos >= buf.len() {
                break;
            }
            let Some(chunk) = chunk else {
                break;
            };
            let chunk_idx = cur_offset / chunk_sz;
            let chunk_start = chunk_idx * chunk_sz;
            let in_chunk = usize::try_from(cur_offset - chunk_start).unwrap_or(0);
            let chunk_logical_len =
                usize::try_from((logical - chunk_start).min(chunk_sz)).unwrap_or(0);
            let avail = chunk_logical_len.saturating_sub(in_chunk);
            let take = avail.min(buf.len() - dst_pos);
            if take == 0 {
                break;
            }
            self.stats.inc_cache_hit();
            match chunk {
                CachedChunk::Zero => {
                    buf[dst_pos..dst_pos + take].fill(0);
                }
                CachedChunk::Data(bytes) => {
                    let slice = &bytes[in_chunk..in_chunk + take];
                    buf[dst_pos..dst_pos + take].copy_from_slice(slice);
                    if slice.iter().any(|&b| b != 0) {
                        all_zero = false;
                    }
                }
            }
            cur_offset += u64::try_from(take).unwrap_or(0);
            dst_pos += take;
        }
        if dst_pos < buf.len() {
            buf[dst_pos..].fill(0);
        }

        if all_zero {
            self.stats.inc_zero_read();
            Some(MemoryReadKind::Zero)
        } else {
            Some(MemoryReadKind::Data)
        }
    }

    /// Reads `buf.len()` bytes starting at `offset` through the shared chunk cache.
    ///
    /// Out-of-bounds tail bytes beyond `logical_bytes()` (for 4 KiB sector-aligned
    /// block reads) are zero-filled cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`UblkError`] if reading from the underlying CAS or remote Range-GET fails.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<MemoryReadKind, UblkError> {
        self.stats.record_read_op(buf.len());
        let logical = self.view.logical_bytes();
        if buf.is_empty() || offset >= logical {
            buf.fill(0);
            self.stats.inc_zero_read();
            return Ok(MemoryReadKind::Zero);
        }

        let chunk_sz = SHARED_CACHE_CHUNK_BYTES as u64;
        let mut cur_offset = offset;
        let mut dst_pos = 0_usize;
        let mut all_zero = true;

        while dst_pos < buf.len() {
            if cur_offset >= logical {
                buf[dst_pos..].fill(0);
                break;
            }
            let chunk_idx = cur_offset / chunk_sz;
            let chunk_start = chunk_idx * chunk_sz;
            let in_chunk = usize::try_from(cur_offset - chunk_start).unwrap_or(0);
            let chunk_logical_len =
                usize::try_from((logical - chunk_start).min(chunk_sz)).unwrap_or(0);
            let avail = chunk_logical_len.saturating_sub(in_chunk);
            let take = avail.min(buf.len() - dst_pos);
            if take == 0 {
                buf[dst_pos..].fill(0);
                break;
            }

            let chunk = self.get_or_load_chunk(chunk_idx, chunk_start, chunk_logical_len)?;
            match chunk {
                CachedChunk::Zero => {
                    buf[dst_pos..dst_pos + take].fill(0);
                }
                CachedChunk::Data(bytes) => {
                    let slice = &bytes[in_chunk..in_chunk + take];
                    buf[dst_pos..dst_pos + take].copy_from_slice(slice);
                    if slice.iter().any(|&b| b != 0) {
                        all_zero = false;
                    }
                }
            }
            cur_offset += u64::try_from(take).unwrap_or(0);
            dst_pos += take;
        }

        if all_zero {
            self.stats.inc_zero_read();
            Ok(MemoryReadKind::Zero)
        } else {
            Ok(MemoryReadKind::Data)
        }
    }

    /// Reads `[offset..offset + len)` directly into a newly allocated hard-capped Tier-1
    /// Pinned DMA/RDMA slab from `tier1_ram`, avoiding pageable-memory bounce copies during
    /// GPU `PCIe` DMA staging or `BulkMemory` Peer transfers (Issue #231).
    ///
    /// # Errors
    ///
    /// Returns [`UblkError`] if the pinned slab cap is exceeded or reading the snapshot fails.
    pub fn read_into_pinned_slab(
        &self,
        tier1_ram: &Arc<crate::tier1_ram::Tier1RamManager>,
        offset: u64,
        len: usize,
    ) -> Result<(crate::tier1_ram::PinnedSlabGuard, MemoryReadKind), UblkError> {
        let mut slab = tier1_ram
            .alloc_pinned(len)
            .map_err(|err| UblkError::InvalidRequest(err.to_string()))?;
        let kind = self.read_at(offset, &mut slab)?;
        Ok((slab, kind))
    }

    fn get_or_load_chunk(
        &self,
        chunk_idx: u64,
        chunk_start: u64,
        chunk_len: usize,
    ) -> Result<CachedChunk, UblkError> {
        if let Ok(mut guard) = self.state.lock()
            && let Some(chunk) = guard.entries.get(&chunk_idx).cloned()
        {
            self.stats.inc_cache_hit();
            return Ok(chunk);
        }

        let (flight, leader) = {
            let mut flights = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(flight) = flights.get(&chunk_idx) {
                (Arc::clone(flight), false)
            } else {
                let flight = Arc::new(ChunkLoad {
                    state: Mutex::new(ChunkLoadState::Pending),
                    ready: Condvar::new(),
                });
                flights.insert(chunk_idx, Arc::clone(&flight));
                (flight, true)
            }
        };

        if !leader {
            let mut state = flight
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while matches!(*state, ChunkLoadState::Pending) {
                state = flight
                    .ready
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            return match &*state {
                ChunkLoadState::Ready(chunk) => {
                    let chunk = chunk.clone();
                    drop(state);
                    self.stats.inc_cache_hit();
                    Ok(chunk)
                }
                ChunkLoadState::Failed(msg) => Err(UblkError::Backend(msg.clone())),
                ChunkLoadState::Pending => unreachable!("condvar loop exits only when settled"),
            };
        }

        // Guard driven by pure Sans-I/O `InFlightFetchFsm` guarantees `in_flight`
        // removal precedes terminal publication and waiters are always woken even
        // if reading from storage fails or unwinds.
        let mut flight_guard = ChunkLoadGuard {
            cache: self,
            chunk_idx,
            flight,
            fsm: InFlightFetchPhase::Pending,
            result: None,
            error: None,
        };

        // A prior leader may have completed between our first cache lookup and
        // publication of this flight. Peek without double-counting frequency.
        if let Ok(guard) = self.state.lock()
            && let Some(chunk) = guard.entries.peek(&chunk_idx).cloned()
        {
            flight_guard.set_ready(chunk.clone());
            self.stats.inc_cache_hit();
            return Ok(chunk);
        }

        self.stats.inc_cache_miss();
        let mut raw = vec![0_u8; chunk_len];
        let kind = match self.view.read_at(chunk_start, &mut raw) {
            Ok(kind) => kind,
            Err(err) => {
                flight_guard.set_error(err.to_string());
                return Err(UblkError::Storage(err));
            }
        };
        let remote_now = self.view.lazy_stats().remote_range_fetches;
        let prev = self.last_remote_fetches.swap(remote_now, Ordering::Relaxed);
        if remote_now > prev {
            self.stats.add_remote_misses(remote_now - prev);
        }

        let entry = match kind {
            MemoryReadKind::Zero => CachedChunk::Zero,
            MemoryReadKind::Data => CachedChunk::Data(Arc::from(raw.into_boxed_slice())),
        };
        let entry_bytes = cached_chunk_bytes(&entry);

        if let Ok(mut guard) = self.state.lock()
            && !guard.entries.contains_key(&chunk_idx)
        {
            if let Some((_, evicted)) = guard.entries.insert(chunk_idx, entry.clone()) {
                guard.bytes_used = guard
                    .bytes_used
                    .saturating_sub(cached_chunk_bytes(&evicted));
            }
            if guard.entries.contains_key(&chunk_idx) {
                guard.bytes_used = guard.bytes_used.saturating_add(entry_bytes);
            }
        }

        flight_guard.set_ready(entry.clone());
        Ok(entry)
    }

    fn finish_chunk_load(&self, chunk_idx: u64, flight: &Arc<ChunkLoad>, terminal: ChunkLoadState) {
        // Remove from `in_flight` BEFORE publishing terminal state and waking
        // followers so no arriving reader or woken waiter can ever observe a
        // settled flight still registered in `in_flight`.
        {
            let mut flights = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if flights
                .get(&chunk_idx)
                .is_some_and(|current| Arc::ptr_eq(current, flight))
            {
                flights.remove(&chunk_idx);
            }
        }
        {
            let mut state = flight
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *state = terminal;
        }
        flight.ready.notify_all();
    }
}

struct ChunkLoadGuard<'a> {
    cache: &'a SharedPageCache,
    chunk_idx: u64,
    flight: Arc<ChunkLoad>,
    fsm: InFlightFetchPhase,
    result: Option<CachedChunk>,
    error: Option<String>,
}

impl ChunkLoadGuard<'_> {
    fn set_ready(&mut self, chunk: CachedChunk) {
        let (next, _) = InFlightFetchFsm::transition(self.fsm, InFlightFetchEvent::SetReady);
        self.fsm = next;
        self.result = Some(chunk);
    }

    fn set_error(&mut self, msg: String) {
        self.error = Some(msg);
    }
}

impl Drop for ChunkLoadGuard<'_> {
    fn drop(&mut self) {
        let (next, effect) = InFlightFetchFsm::transition(self.fsm, InFlightFetchEvent::DropLeader);
        self.fsm = next;
        let Some(effect) = effect else {
            return;
        };
        let terminal = match effect {
            InFlightFetchEffect::RemoveAndPublishReady => self.result.take().map_or_else(
                || ChunkLoadState::Failed("shared page cache missing ready chunk".to_owned()),
                ChunkLoadState::Ready,
            ),
            InFlightFetchEffect::RemoveAndPublishFailed => {
                ChunkLoadState::Failed(self.error.take().unwrap_or_else(|| {
                    "shared page cache chunk loader aborted before completing".to_owned()
                }))
            }
        };
        self.cache
            .finish_chunk_load(self.chunk_idx, &self.flight, terminal);
    }
}

fn cached_chunk_bytes(chunk: &CachedChunk) -> usize {
    match chunk {
        CachedChunk::Zero => 0,
        CachedChunk::Data(bytes) => bytes.len(),
    }
}

/// Deduplicated read-only page-cache file backend (`0o444`) shared across all
/// sandboxes referencing the same immutable template memory graph.
pub struct SharedFileBackend {
    device_id: i32,
    logical_bytes: u64,
    path: PathBuf,
}

impl SharedFileBackend {
    fn materialize(
        cache_dir: &Path,
        graph_digest: &str,
        device_id: i32,
        cache: &SharedPageCache,
    ) -> Result<Self, UblkError> {
        fs::create_dir_all(cache_dir).map_err(UblkError::Io)?;
        let logical_bytes = cache.logical_bytes();
        let final_path = cache_dir.join(format!("graph-{graph_digest}.mem"));
        let tmp_path = cache_dir.join(format!(
            ".graph-{graph_digest}.{}.{}.tmp",
            std::process::id(),
            device_id.unsigned_abs()
        ));

        let mut file = File::create(&tmp_path).map_err(UblkError::Io)?;
        let mut buf = vec![0_u8; SHARED_CACHE_CHUNK_BYTES];
        let mut offset = 0_u64;
        while offset < logical_bytes {
            let chunk = usize::try_from((logical_bytes - offset).min(buf.len() as u64))
                .unwrap_or(buf.len());
            let _ = cache.read_at(offset, &mut buf[..chunk])?;
            file.write_all(&buf[..chunk]).map_err(UblkError::Io)?;
            offset += u64::try_from(chunk).unwrap_or(0);
        }
        file.flush().map_err(UblkError::Io)?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
        }
        fs::rename(&tmp_path, &final_path).map_err(UblkError::Io)?;
        let canonical = fs::canonicalize(&final_path).unwrap_or(final_path);

        Ok(Self {
            device_id,
            logical_bytes,
            path: canonical,
        })
    }
}

impl SharedMemoryBackend for SharedFileBackend {
    fn backend_kind(&self) -> &'static str {
        "shared-file"
    }

    fn backend_path(&self) -> &Path {
        &self.path
    }

    fn device_id(&self) -> i32 {
        self.device_id
    }

    fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    fn shutdown(&mut self) {
        let _ = remove_readonly_file(&self.path);
    }
}

impl Drop for SharedFileBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn remove_readonly_file(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
    fs::remove_file(path)
}

/// Default backend factory supporting `Auto`, `Ublk`, and `SharedFile`.
pub struct AutoBackendFactory {
    mode: BackendMode,
    cache_dir: PathBuf,
    next_virtual_id: AtomicI32,
}

impl AutoBackendFactory {
    /// Creates a new factory using `mode` and storing fallback shared files in `cache_dir`.
    #[must_use]
    pub fn new(mode: BackendMode, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            mode,
            cache_dir: cache_dir.into(),
            next_virtual_id: AtomicI32::new(-1),
        }
    }
}

impl MemoryBackendFactory for AutoBackendFactory {
    fn mode(&self) -> BackendMode {
        self.mode
    }

    fn create(
        &self,
        graph_digest: &str,
        cache: Arc<SharedPageCache>,
    ) -> Result<Box<dyn SharedMemoryBackend>, UblkError> {
        // Firecracker `vm-memory` validates `fstat(fd).st_size` on `mem_backend: File`,
        // which is always 0 for Linux block devices (`/dev/ublkb<id>`). Auto mode
        // therefore selects the deduplicated read-only `SharedFileBackend` regular file
        // (native Linux page-cache `MAP_PRIVATE` sharing without per-fault io_uring hops),
        // reserving `BackendMode::Ublk` for explicit block-device opt-in.
        let use_ublk = matches!(self.mode, BackendMode::Ublk);

        if use_ublk {
            #[cfg(target_os = "linux")]
            {
                let backend = crate::linux_ublk::linux_impl::LinuxUblkBackend::start(cache)?;
                return Ok(Box::new(backend));
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(UblkError::Unsupported(
                    "native /dev/ublk-control requires Linux 6.0+ with ublk_drv and io_uring"
                        .to_owned(),
                ));
            }
        }

        let dev_id = self.next_virtual_id.fetch_sub(1, Ordering::Relaxed);
        let backend =
            SharedFileBackend::materialize(&self.cache_dir, graph_digest, dev_id, &cache)?;
        Ok(Box::new(backend))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use mabox_core::fsm::checkpoint::InFlightFetchPhase;
    use mabox_storage::{
        ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, Digest, LayerStore,
        LayerStoreConfig, StorageError,
    };

    use super::{
        ChunkLoad, ChunkLoadGuard, ChunkLoadState, DEFAULT_GRAPH_CACHE_BYTES,
        SHARED_CACHE_CHUNK_BYTES, SharedPageCache,
    };
    use crate::UblkError;
    use crate::lease::UblkProviderStats;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path =
                std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).expect("mkdir");
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct ControlledRangeBackend {
        inner: LayerStore,
        fail_ranges: Arc<AtomicBool>,
        range_calls: Arc<AtomicUsize>,
        leader_entered: Arc<(Mutex<bool>, Condvar)>,
        release_leader: Arc<(Mutex<bool>, Condvar)>,
    }

    impl ArtifactBackend for ControlledRangeBackend {
        fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
            self.inner.publish_blob(digest, source)
        }
        fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
            self.inner.publish_manifest(manifest)
        }
        fn publish_checkpoint(
            &self,
            manifest: &CheckpointManifest,
            blobs: &[BlobUpload],
        ) -> Result<(), StorageError> {
            self.inner.publish_checkpoint(manifest, blobs)
        }
        fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
            self.inner.fetch_blob(digest, destination)
        }
        fn fetch_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<CheckpointManifest, StorageError> {
            self.inner.fetch_manifest(sandbox_id, checkpoint_id)
        }
        fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
            self.inner.list_manifests()
        }
        fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
            self.inner.list_blobs()
        }
        fn remove_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<(), StorageError> {
            self.inner.remove_manifest(sandbox_id, checkpoint_id)
        }
        fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
            self.inner.remove_blob(digest)
        }
        fn supports_range_fetch(&self) -> bool {
            true
        }
        fn fetch_blob_range(
            &self,
            digest: &Digest,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StorageError> {
            self.range_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_ranges.load(Ordering::SeqCst) {
                {
                    let mut entered = self.leader_entered.0.lock().expect("lock");
                    *entered = true;
                    self.leader_entered.1.notify_all();
                }
                let mut released = self.release_leader.0.lock().expect("lock");
                while !*released {
                    released = self.release_leader.1.wait(released).expect("wait");
                }
                return Err(StorageError::Backend(
                    "injected remote range failure".to_owned(),
                ));
            }
            self.inner.fetch_blob_range(digest, offset, length)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn single_flight_failure_propagates_to_all_waiters_without_cascading_retries() {
        let dir = TestDir::new("mabox-ublk-single-flight-fail");
        let remote_store = LayerStore::new(dir.0.join("remote"));
        let fail_ranges = Arc::new(AtomicBool::new(false));
        let range_calls = Arc::new(AtomicUsize::new(0));
        let leader_entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release_leader = Arc::new((Mutex::new(false), Condvar::new()));

        let backend: Arc<dyn ArtifactBackend> = Arc::new(ControlledRangeBackend {
            inner: remote_store,
            fail_ranges: Arc::clone(&fail_ranges),
            range_calls: Arc::clone(&range_calls),
            leader_entered: Arc::clone(&leader_entered),
            release_leader: Arc::clone(&release_leader),
        });

        let writer = LayerStore::with_backend(
            dir.0.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_memory_chunk_bytes(u32::try_from(SHARED_CACHE_CHUNK_BYTES).expect("u32"));

        let base = writer.put_bytes(&vec![0x11_u8; 4096]).expect("base");
        let writable = writer
            .create_writable_layer("sb-sf", &base.digest)
            .expect("writable");
        let vmstate_path = dir.0.join("vm.state");
        fs::write(&vmstate_path, b"vmstate").expect("write vmstate");
        let mem_bytes = vec![0xAB_u8; SHARED_CACHE_CHUNK_BYTES * 2];
        let mem_path = dir.0.join("guest.mem");
        fs::write(&mem_path, &mem_bytes).expect("write mem");

        let manifest = writer
            .commit_checkpoint(
                "sb-sf",
                "cp-0",
                &base.digest,
                &writable.path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit checkpoint");
        assert!(manifest.memory_chunk_index.is_some());

        // Reader node has no local copy -> chunk reads hit remote `fetch_blob_range`.
        let reader = LayerStore::with_backend(
            dir.0.join("reader"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true);
        let view = Arc::new(
            reader
                .open_memory_snapshot_view(&manifest)
                .expect("open lazy view"),
        );
        let stats = Arc::new(UblkProviderStats::new());
        let cache = Arc::new(SharedPageCache::new(view, stats, DEFAULT_GRAPH_CACHE_BYTES));

        // Enable injected range failure and spawn 1 leader + 7 concurrent followers.
        fail_ranges.store(true, Ordering::SeqCst);
        let leader_cache = Arc::clone(&cache);
        let leader_handle = thread::spawn(move || {
            let mut buf = vec![0_u8; 4096];
            leader_cache.read_at(0, &mut buf)
        });

        // Wait until the leader has entered the remote range fetch and registered `in_flight`.
        {
            let mut entered = leader_entered.0.lock().expect("lock");
            while !*entered {
                entered = leader_entered.1.wait(entered).expect("wait");
            }
        }

        let mut followers = Vec::new();
        for _ in 0..7 {
            let c = Arc::clone(&cache);
            followers.push(thread::spawn(move || {
                let mut buf = vec![0_u8; 4096];
                c.read_at(0, &mut buf)
            }));
        }

        // Wait briefly so all 7 followers enter the `in_flight` wait queue before leader fails.
        thread::sleep(Duration::from_millis(40));
        {
            let mut released = release_leader.0.lock().expect("lock");
            *released = true;
            release_leader.1.notify_all();
        }

        assert!(leader_handle.join().expect("leader").is_err());
        for follower in followers {
            assert!(
                follower.join().expect("follower").is_err(),
                "coalesced follower must receive error without cascading retries"
            );
        }
        assert_eq!(
            range_calls.load(Ordering::SeqCst),
            1,
            "Bug #27 regression: N concurrent waiters on a failing chunk must trigger only 1 storage fetch, not O(N) cascading retries"
        );
        assert_eq!(
            cache.in_flight.lock().expect("lock").len(),
            0,
            "in_flight map must be empty after failed flight completes"
        );

        // Once the transient storage outage resolves, a fresh read succeeds cleanly.
        fail_ranges.store(false, Ordering::SeqCst);
        let mut recovered = vec![0_u8; 4096];
        cache
            .read_at(0, &mut recovered)
            .expect("read succeeds after recovery");
        assert_eq!(recovered, vec![0xAB_u8; 4096]);
    }

    #[test]
    fn single_flight_leader_drop_removes_inflight_before_waking_followers() {
        let dir = TestDir::new("mabox-ublk-leader-drop");
        let store = LayerStore::new(dir.0.join("store"));
        let base = store.put_bytes(&vec![0x22_u8; 4096]).expect("base");
        let writable = store
            .create_writable_layer("sb-drop", &base.digest)
            .expect("writable");
        let vmstate_path = dir.0.join("vm.state");
        fs::write(&vmstate_path, b"vmstate").expect("write vmstate");
        let mem_path = dir.0.join("guest.mem");
        fs::write(&mem_path, vec![0xCD_u8; SHARED_CACHE_CHUNK_BYTES]).expect("write mem");
        let manifest = store
            .commit_checkpoint(
                "sb-drop",
                "cp-0",
                &base.digest,
                &writable.path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit");
        let view = Arc::new(
            store
                .open_memory_snapshot_view(&manifest)
                .expect("open view"),
        );
        let cache = Arc::new(SharedPageCache::new(
            view,
            Arc::new(UblkProviderStats::new()),
            DEFAULT_GRAPH_CACHE_BYTES,
        ));

        let flight = Arc::new(ChunkLoad {
            state: Mutex::new(ChunkLoadState::Pending),
            ready: Condvar::new(),
        });
        cache
            .in_flight
            .lock()
            .expect("lock")
            .insert(0, Arc::clone(&flight));

        let follower_cache = Arc::clone(&cache);
        let follower = thread::spawn(move || {
            let mut buf = vec![0_u8; 4096];
            let res = follower_cache.read_at(0, &mut buf);
            let still_present = follower_cache
                .in_flight
                .lock()
                .expect("lock")
                .contains_key(&0);
            (res, still_present)
        });

        thread::sleep(Duration::from_millis(20));
        {
            // Dropping guard in Pending state simulates leader panic/unwind.
            let _guard = ChunkLoadGuard {
                cache: &cache,
                chunk_idx: 0,
                flight,
                fsm: InFlightFetchPhase::Pending,
                result: None,
                error: None,
            };
        }

        let (res, still_present) = follower.join().expect("follower join");
        assert!(
            matches!(res, Err(UblkError::Backend(_))),
            "dropped pending leader must wake follower with error: {res:?}"
        );
        assert!(
            !still_present,
            "Bug #27 regression: settled flight must be removed from in_flight BEFORE waking followers"
        );
    }

    #[test]
    fn try_read_cached_at_returns_none_on_miss_and_serves_warm_multi_chunk_hits() {
        let dir = TestDir::new("mabox-ublk-try-read-cached");
        let store = LayerStore::new(dir.0.join("store"));
        let base = store.put_bytes(&vec![0x11_u8; 4096]).expect("base");
        let writable = store
            .create_writable_layer("sb-try-cached", &base.digest)
            .expect("writable");
        let vmstate_path = dir.0.join("vm.state");
        fs::write(&vmstate_path, b"vmstate").expect("write vmstate");
        let mem_path = dir.0.join("guest.mem");
        let mut mem_data = vec![0_u8; 3 * SHARED_CACHE_CHUNK_BYTES];
        mem_data[..SHARED_CACHE_CHUNK_BYTES].fill(0xA5);
        // Second chunk stays all-zero (CachedChunk::Zero).
        mem_data[2 * SHARED_CACHE_CHUNK_BYTES..].fill(0x5A);
        fs::write(&mem_path, &mem_data).expect("write mem");
        let manifest = store
            .commit_checkpoint(
                "sb-try-cached",
                "cp-0",
                &base.digest,
                &writable.path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit");
        let view = Arc::new(
            store
                .open_memory_snapshot_view(&manifest)
                .expect("open view"),
        );
        let stats = Arc::new(UblkProviderStats::new());
        let cache = SharedPageCache::new(view, Arc::clone(&stats), DEFAULT_GRAPH_CACHE_BYTES);

        // Cold read returns None without touching buf or stats counters.
        let mut buf = vec![0xEE_u8; 8192];
        assert!(cache.try_read_cached_at(0, &mut buf).is_none());
        assert_eq!(buf, vec![0xEE_u8; 8192]);
        assert_eq!(stats.read_ops_total(), 0);
        assert_eq!(stats.cache_hits_total(), 0);

        // Warm all 3 chunks via normal read_at.
        let mut full = vec![0_u8; mem_data.len()];
        cache.read_at(0, &mut full).expect("warm read_at");
        assert_eq!(full, mem_data);

        // Warm span across chunks 0..=2 succeeds inline with exact bytes and stats.
        let hits_before = stats.cache_hits_total();
        let ops_before = stats.read_ops_total();
        let mut span = vec![0_u8; 2 * SHARED_CACHE_CHUNK_BYTES + 1024];
        let kind = cache
            .try_read_cached_at(4096, &mut span)
            .expect("warm multi-chunk hit");
        assert_eq!(kind, super::MemoryReadKind::Data);
        assert_eq!(span, mem_data[4096..4096 + span.len()]);
        assert_eq!(stats.read_ops_total(), ops_before + 1);
        assert_eq!(stats.cache_hits_total(), hits_before + 3);

        // Pure zero chunk returns MemoryReadKind::Zero.
        let mut zero_buf = vec![0xFF_u8; 4096];
        let zero_kind = cache
            .try_read_cached_at(SHARED_CACHE_CHUNK_BYTES as u64, &mut zero_buf)
            .expect("warm zero hit");
        assert_eq!(zero_kind, super::MemoryReadKind::Zero);
        assert_eq!(zero_buf, vec![0_u8; 4096]);
    }

    #[test]
    fn auto_backend_factory_selects_firecracker_compatible_shared_file() {
        use super::{AutoBackendFactory, BackendMode, MemoryBackendFactory};

        let dir = TestDir::new("auto-shared-file");
        let store = mabox_storage::LayerStore::new(dir.0.join("storage"));
        let rootfs = dir.0.join("rootfs.ext4");
        fs::write(&rootfs, vec![0x11_u8; 8192]).expect("write rootfs");
        let base = store.put_file(&rootfs).expect("put base");
        let writable = store
            .create_writable_layer("sb-auto-fc", &base.digest)
            .expect("writable");
        let vmstate_path = dir.0.join("vm.state");
        fs::write(&vmstate_path, b"vmstate").expect("write vmstate");
        let mem_path = dir.0.join("guest.mem");
        let mem_data = vec![0x42_u8; SHARED_CACHE_CHUNK_BYTES];
        fs::write(&mem_path, &mem_data).expect("write mem");
        let manifest = store
            .commit_checkpoint(
                "sb-auto-fc",
                "cp-0",
                &base.digest,
                &writable.path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit");
        let view = Arc::new(
            store
                .open_memory_snapshot_view(&manifest)
                .expect("open view"),
        );
        let stats = Arc::new(UblkProviderStats::new());
        let cache = Arc::new(SharedPageCache::new(view, stats, DEFAULT_GRAPH_CACHE_BYTES));
        let factory = AutoBackendFactory::new(BackendMode::Auto, dir.0.join("cache"));
        let backend = factory
            .create("digest-auto-test", cache)
            .expect("create auto backend");
        assert_eq!(backend.backend_kind(), "shared-file");
        let meta = fs::metadata(backend.backend_path()).expect("stat shared file");
        assert!(
            meta.is_file(),
            "Firecracker File backend requires a regular file"
        );
        assert_eq!(
            meta.len(),
            mem_data.len() as u64,
            "Firecracker vm-memory requires non-zero st_size matching guest memory"
        );
    }
}
