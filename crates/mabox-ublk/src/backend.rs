//! Pluggable read-only shared memory backends (`ublk` & shared read-only page-cache file)
//! and bounded shared chunk cache over [`mabox_storage::MemorySnapshotView`].

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mabox_storage::{MemoryReadKind, MemorySnapshotView};

use crate::UblkError;
use crate::lease::UblkProviderStats;
use crate::linux_ublk::is_ublk_supported;

/// Page-cache chunk granularity (64 KiB = 16 guest 4 KiB pages).
pub const SHARED_CACHE_CHUNK_BYTES: usize = 64 * 1024;

/// Default maximum in-memory shared chunk cache per active template graph (64 MiB).
pub const DEFAULT_GRAPH_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Backend selection policy for `mabox-ublk-daemon`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BackendMode {
    /// Uses native Linux `/dev/ublk-control` when available, otherwise falls back
    /// to a shared read-only page-cache file (`0o444`) deduplicated per graph digest.
    #[default]
    Auto,
    /// Strictly requires native Linux `/dev/ublk-control` + `io_uring`.
    Ublk,
    /// Always uses deduplicated read-only page-cache files under the cache directory
    /// (ideal for non-ublk kernels, CI, and macOS integration tests).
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
    entries: HashMap<u64, (CachedChunk, u64)>,
    bytes_used: usize,
    tick: u64,
}

/// Thread-safe bounded page-cache over a [`MemorySnapshotView`] shared by all
/// sandboxes attached to the same template graph digest.
pub struct SharedPageCache {
    view: Arc<MemorySnapshotView>,
    stats: Arc<UblkProviderStats>,
    max_bytes: usize,
    state: Mutex<ChunkLruState>,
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
            max_bytes: max_bytes.max(SHARED_CACHE_CHUNK_BYTES),
            state: Mutex::new(ChunkLruState {
                entries: HashMap::new(),
                bytes_used: 0,
                tick: 0,
            }),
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

    fn get_or_load_chunk(
        &self,
        chunk_idx: u64,
        chunk_start: u64,
        chunk_len: usize,
    ) -> Result<CachedChunk, UblkError> {
        if let Ok(mut guard) = self.state.lock() {
            let next_tick = guard.tick.wrapping_add(1);
            if let Some((chunk, last_tick)) = guard.entries.get_mut(&chunk_idx) {
                let cloned = chunk.clone();
                *last_tick = next_tick;
                guard.tick = next_tick;
                self.stats.inc_cache_hit();
                return Ok(cloned);
            }
        }

        self.stats.inc_cache_miss();
        let mut raw = vec![0_u8; chunk_len];
        let kind = self
            .view
            .read_at(chunk_start, &mut raw)
            .map_err(UblkError::Storage)?;
        let remote_now = self.view.lazy_stats().remote_range_fetches;
        let prev = self.last_remote_fetches.swap(remote_now, Ordering::Relaxed);
        if remote_now > prev {
            self.stats.add_remote_misses(remote_now - prev);
        }

        let entry = match kind {
            MemoryReadKind::Zero => CachedChunk::Zero,
            MemoryReadKind::Data => CachedChunk::Data(Arc::from(raw.into_boxed_slice())),
        };
        let entry_bytes = match &entry {
            CachedChunk::Zero => 0,
            CachedChunk::Data(data) => data.len(),
        };

        if let Ok(mut guard) = self.state.lock()
            && !guard.entries.contains_key(&chunk_idx)
        {
            while guard.bytes_used.saturating_add(entry_bytes) > self.max_bytes
                && !guard.entries.is_empty()
            {
                let Some((&oldest_key, _)) =
                    guard.entries.iter().min_by_key(|(_, (_, tick))| *tick)
                else {
                    break;
                };
                if let Some((evicted, _)) = guard.entries.remove(&oldest_key)
                    && let CachedChunk::Data(buf) = evicted
                {
                    guard.bytes_used = guard.bytes_used.saturating_sub(buf.len());
                }
            }
            guard.tick = guard.tick.wrapping_add(1);
            let t = guard.tick;
            guard.bytes_used = guard.bytes_used.saturating_add(entry_bytes);
            guard.entries.insert(chunk_idx, (entry.clone(), t));
        }

        Ok(entry)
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
        let use_ublk = match self.mode {
            BackendMode::Ublk => true,
            BackendMode::SharedFile => false,
            BackendMode::Auto => is_ublk_supported(),
        };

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
