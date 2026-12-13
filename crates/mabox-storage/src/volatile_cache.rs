//! Tier-2 `VolatileCache` Mode (`R = 1`, zero WAL fsync, skip LAN hot-path SHA-256,
//! bounded LRU ring, `Pin(key, lease_ttl)`, `EvictByTag(tag)`, and optional non-blocking
//! cold Tier-3 OSS spillover, Issue #231).
//!
//! Complements [`crate::writeback::Tier2WriteBackStore`] (`ADR-023` durable write-back):
//! - Hot writes skip WAL fsync and skip mandatory SHA-256 on trusted AZ LAN (optional fast
//!   CRC32C header/payload check on untrusted links).
//! - Default `R = 0` cold (no OSS archival); pure bounded LRU ring eviction.
//! - First-class lifecycle ops:
//!   - `pin(key, lease_ttl)`: reference-counted protection (`INV-S32`: entries with
//!     `pin_refs > 0 && now < lease_deadline` are NEVER LRU-evicted).
//!   - `evict_by_tag(tag)`: `O(1)` logical generation/tag invalidation (stale-tag entries
//!     immediately stop serving hits and unpinned entries are reclaimed without scanning
//!     unrelated tags).
//! - Optional non-blocking cold spillover to Tier-3 OSS (`Arc<dyn ArtifactBackend>`): queued
//!   into a bounded channel via `try_send` so hot writes NEVER block on OSS latency or errors.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mabox_core::fsm::checkpoint::volatile_cache::evaluate_volatile_eviction_guard;

use crate::{ArtifactBackend, Digest};

/// Default Tier-2 `VolatileCache` capacity (1 GiB).
pub const DEFAULT_VOLATILE_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Default maximum bounded background cold-spillover queue depth.
pub const DEFAULT_SPILLOVER_QUEUE_CAPACITY: usize = 256;
/// Default max pin reference count per key.
pub const DEFAULT_MAX_PIN_REFS_PER_KEY: u32 = 1024;

/// Configuration for [`Tier2VolatileCacheStore`].
#[derive(Clone)]
pub struct VolatileCacheConfig {
    /// Local `NVMe` directory storing volatile cache payload files.
    pub root_dir: PathBuf,
    /// Hard upper bound on resident `NVMe` bytes before LRU eviction runs.
    pub max_bytes: u64,
    /// Optional fast CRC32C checksum verification on write/read (false on trusted AZ LAN).
    pub verify_crc32c: bool,
    /// Optional non-blocking cold Tier-3 OSS backend for ultra-cold spillover.
    pub cold_spillover_backend: Option<Arc<dyn ArtifactBackend>>,
    /// Bounded queue capacity for non-blocking cold spillover (`try_send` drops on full).
    pub spillover_queue_capacity: usize,
}

impl fmt::Debug for VolatileCacheConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolatileCacheConfig")
            .field("root_dir", &self.root_dir)
            .field("max_bytes", &self.max_bytes)
            .field("verify_crc32c", &self.verify_crc32c)
            .field("has_cold_spillover", &self.cold_spillover_backend.is_some())
            .field("spillover_queue_capacity", &self.spillover_queue_capacity)
            .finish()
    }
}

impl VolatileCacheConfig {
    /// Creates a zero-config local `NVMe` `VolatileCache` config with no OSS archival.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            root_dir: root_dir.into(),
            max_bytes: max_bytes.max(1),
            verify_crc32c: false,
            cold_spillover_backend: None,
            spillover_queue_capacity: DEFAULT_SPILLOVER_QUEUE_CAPACITY,
        }
    }
}

/// Errors returned by [`Tier2VolatileCacheStore`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VolatileCacheError {
    /// Key was empty or contained invalid path/control characters.
    InvalidKey(String),
    /// Entry exceeds total cache capacity or all resident entries are actively pinned.
    CapacityExhausted {
        requested: u64,
        resident: u64,
        max_bytes: u64,
    },
    /// Target key was not found (or was invalidated by `EvictByTag`).
    NotFound(String),
    /// Pin reference count reached ceiling or underflowed.
    PinLimit(String),
    /// CRC32C integrity check failed on read.
    ChecksumMismatch {
        key: String,
        expected: u32,
        actual: u32,
    },
    /// Underlying local `NVMe` filesystem I/O failure.
    Io(String),
}

impl fmt::Display for VolatileCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(k) => write!(f, "invalid volatile cache key: {k}"),
            Self::CapacityExhausted {
                requested,
                resident,
                max_bytes,
            } => write!(
                f,
                "volatile cache capacity exhausted (all remaining entries pinned): requested={requested}, resident={resident}, max_bytes={max_bytes}"
            ),
            Self::NotFound(k) => write!(f, "volatile cache key not found: {k}"),
            Self::PinLimit(m) => write!(f, "volatile cache pin error: {m}"),
            Self::ChecksumMismatch {
                key,
                expected,
                actual,
            } => write!(
                f,
                "volatile cache CRC32C mismatch for {key}: expected={expected:#010x}, actual={actual:#010x}"
            ),
            Self::Io(m) => write!(f, "volatile cache I/O error: {m}"),
        }
    }
}

impl std::error::Error for VolatileCacheError {}

/// Receipt returned by [`Tier2VolatileCacheStore::pin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinReceipt {
    pub pin_refs: u32,
    pub lease_ttl_ms: u64,
}

/// Summary returned by [`Tier2VolatileCacheStore::evict_by_tag`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EvictByTagReport {
    /// Monotonic generation stamped on this tag after invalidation.
    pub new_tag_gen: u64,
    /// Number of unpinned/expired entries immediately reclaimed from `NVMe`.
    pub reclaimed_entries: u64,
    /// Bytes immediately reclaimed from `NVMe`.
    pub reclaimed_bytes: u64,
    /// Number of actively pinned entries marked obsolete (invisible to reads, reclaimed on unpin/expiry).
    pub deferred_pinned_entries: u64,
}

/// Point-in-time metrics snapshot for [`Tier2VolatileCacheStore`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VolatileCacheMetricsSnapshot {
    pub resident_entries: u64,
    pub resident_bytes: u64,
    pub pinned_entries: u64,
    pub puts_total: u64,
    pub gets_hit: u64,
    pub gets_miss: u64,
    pub gets_stale_tag_miss: u64,
    pub lru_evictions: u64,
    pub tag_evictions: u64,
    pub spillover_queued: u64,
    pub spillover_dropped_backpressure: u64,
    pub spillover_succeeded: u64,
    pub spillover_failed_isolated: u64,
}

#[derive(Debug, Default)]
struct VolatileCacheCounters {
    puts_total: AtomicU64,
    gets_hit: AtomicU64,
    gets_miss: AtomicU64,
    gets_stale_tag_miss: AtomicU64,
    lru_evictions: AtomicU64,
    tag_evictions: AtomicU64,
    spillover_queued: AtomicU64,
    spillover_dropped_backpressure: AtomicU64,
    spillover_succeeded: AtomicU64,
    spillover_failed_isolated: AtomicU64,
}

struct VolatileEntry {
    file_name: String,
    bytes: u64,
    tag: Option<u64>,
    tag_gen: u64,
    pin_refs: u32,
    pin_deadline: Option<Instant>,
    crc32c: Option<u32>,
    lru_seq: u64,
}

impl VolatileEntry {
    fn is_actively_pinned(&self, now: Instant) -> bool {
        let lease_expired = self.pin_deadline.is_none_or(|deadline| now >= deadline);
        !evaluate_volatile_eviction_guard(self.pin_refs, lease_expired)
    }
}

struct VolatileCacheInner {
    entries: HashMap<String, VolatileEntry>,
    /// Per-tag current valid generation (`O(1)` lookup on read & `O(1)` bump on `EvictByTag`).
    tag_generations: HashMap<u64, u64>,
    /// Secondary index `tag -> keys` so `evict_by_tag` reclaims only entries belonging to `tag`.
    tag_keys: HashMap<u64, HashSet<String>>,
    /// Lazy LRU order queue `(key, lru_seq)`.
    lru_queue: VecDeque<(String, u64)>,
    next_lru_seq: u64,
    next_file_seq: u64,
    resident_bytes: u64,
}

impl VolatileCacheInner {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            tag_generations: HashMap::new(),
            tag_keys: HashMap::new(),
            lru_queue: VecDeque::new(),
            next_lru_seq: 1,
            next_file_seq: 1,
            resident_bytes: 0,
        }
    }

    fn current_tag_gen(&self, tag: u64) -> u64 {
        self.tag_generations.get(&tag).copied().unwrap_or(1)
    }

    fn is_entry_tag_valid(&self, entry: &VolatileEntry) -> bool {
        match entry.tag {
            Some(tag) => entry.tag_gen == self.current_tag_gen(tag),
            None => true,
        }
    }

    fn remove_entry_record(&mut self, key: &str) -> Option<VolatileEntry> {
        let entry = self.entries.remove(key)?;
        self.resident_bytes = self.resident_bytes.saturating_sub(entry.bytes);
        if let Some(tag) = entry.tag
            && let Some(keys) = self.tag_keys.get_mut(&tag)
        {
            keys.remove(key);
            if keys.is_empty() {
                self.tag_keys.remove(&tag);
            }
        }
        Some(entry)
    }
}

struct SpilloverJob {
    digest: Digest,
    spill_path: PathBuf,
}

/// Bounded Tier-2 `NVMe` `VolatileCache` store (`INV-S32`, `INV-L19`).
pub struct Tier2VolatileCacheStore {
    config: VolatileCacheConfig,
    inner: Mutex<VolatileCacheInner>,
    counters: Arc<VolatileCacheCounters>,
    spillover_tx: Option<SyncSender<SpilloverJob>>,
    shutdown: Arc<AtomicBool>,
    spillover_worker: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for Tier2VolatileCacheStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier2VolatileCacheStore")
            .field("config", &self.config)
            .field("metrics", &self.metrics())
            .finish_non_exhaustive()
    }
}

impl Tier2VolatileCacheStore {
    /// Creates a new [`Tier2VolatileCacheStore`] rooted at `config.root_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`VolatileCacheError::Io`] if `root_dir` cannot be created.
    pub fn open(config: VolatileCacheConfig) -> Result<Arc<Self>, VolatileCacheError> {
        fs::create_dir_all(&config.root_dir)
            .map_err(|e| VolatileCacheError::Io(format!("create_dir_all failed: {e}")))?;

        let counters = Arc::new(VolatileCacheCounters::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let (spillover_tx, worker_handle) =
            if let Some(backend) = config.cold_spillover_backend.clone() {
                let cap = config.spillover_queue_capacity.max(1);
                let (tx, rx) = mpsc::sync_channel::<SpilloverJob>(cap);
                let counters_bg = Arc::clone(&counters);
                let shutdown_bg = Arc::clone(&shutdown);
                let handle = thread::Builder::new()
                    .name("mabox-volatile-spillover".to_owned())
                    .spawn(move || {
                        while let Ok(job) = rx.recv() {
                            if shutdown_bg.load(Ordering::Acquire) {
                                break;
                            }
                            match backend.publish_blob(&job.digest, &job.spill_path) {
                                Ok(_) => {
                                    counters_bg
                                        .spillover_succeeded
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) => {
                                    // Strictly isolated failure: NEVER impacts local cache.
                                    counters_bg
                                        .spillover_failed_isolated
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            let _ = fs::remove_file(&job.spill_path);
                        }
                    })
                    .map_err(|e| {
                        VolatileCacheError::Io(format!("spawn spillover worker failed: {e}"))
                    })?;
                (Some(tx), Some(handle))
            } else {
                (None, None)
            };

        Ok(Arc::new(Self {
            config,
            inner: Mutex::new(VolatileCacheInner::new()),
            counters,
            spillover_tx,
            shutdown,
            spillover_worker: Mutex::new(worker_handle),
        }))
    }

    /// Returns the root `NVMe` directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.config.root_dir
    }

    /// Captures a point-in-time metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> VolatileCacheMetricsSnapshot {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pinned_entries = guard
            .entries
            .values()
            .filter(|e| e.is_actively_pinned(now))
            .count() as u64;
        VolatileCacheMetricsSnapshot {
            resident_entries: guard.entries.len() as u64,
            resident_bytes: guard.resident_bytes,
            pinned_entries,
            puts_total: self.counters.puts_total.load(Ordering::Relaxed),
            gets_hit: self.counters.gets_hit.load(Ordering::Relaxed),
            gets_miss: self.counters.gets_miss.load(Ordering::Relaxed),
            gets_stale_tag_miss: self.counters.gets_stale_tag_miss.load(Ordering::Relaxed),
            lru_evictions: self.counters.lru_evictions.load(Ordering::Relaxed),
            tag_evictions: self.counters.tag_evictions.load(Ordering::Relaxed),
            spillover_queued: self.counters.spillover_queued.load(Ordering::Relaxed),
            spillover_dropped_backpressure: self
                .counters
                .spillover_dropped_backpressure
                .load(Ordering::Relaxed),
            spillover_succeeded: self.counters.spillover_succeeded.load(Ordering::Relaxed),
            spillover_failed_isolated: self
                .counters
                .spillover_failed_isolated
                .load(Ordering::Relaxed),
        }
    }

    /// Stores `payload` under `key` with optional `tag` (for `O(1)` `evict_by_tag`) and
    /// optional initial `pin_lease_ttl` (zero WAL fsync, zero mandatory SHA-256).
    ///
    /// # Errors
    ///
    /// Returns [`VolatileCacheError::CapacityExhausted`] if `payload.len() > max_bytes` or
    /// all resident entries are actively pinned and cannot be evicted.
    #[allow(clippy::too_many_lines)]
    pub fn put(
        &self,
        key: &str,
        payload: &[u8],
        tag: Option<u64>,
        pin_lease_ttl: Option<Duration>,
    ) -> Result<(), VolatileCacheError> {
        validate_cache_key(key)?;
        let len_u64 = u64::try_from(payload.len())
            .map_err(|_| VolatileCacheError::Io("payload length overflows u64".to_owned()))?;
        if len_u64 > self.config.max_bytes {
            return Err(VolatileCacheError::CapacityExhausted {
                requested: len_u64,
                resident: 0,
                max_bytes: self.config.max_bytes,
            });
        }

        let crc32c = self
            .config
            .verify_crc32c
            .then(|| crc32c_castagnoli(payload));
        let now = Instant::now();

        // Allocate unique file name and write without fsync (volatile cache mode).
        let file_name = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let seq = guard.next_file_seq;
            guard.next_file_seq = guard.next_file_seq.wrapping_add(1);
            format!("vc-{seq:016x}.bin")
        };
        let file_path = self.config.root_dir.join(&file_name);
        {
            let mut file = File::create(&file_path)
                .map_err(|e| VolatileCacheError::Io(format!("create {file_name} failed: {e}")))?;
            file.write_all(payload)
                .map_err(|e| VolatileCacheError::Io(format!("write {file_name} failed: {e}")))?;
        }

        let mut files_to_unlink = Vec::new();
        let mut evicted_count = 0_u64;

        let commit_res = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            // Reject overwriting an actively pinned key with a different payload while pinned.
            if let Some(existing) = guard.entries.get(key)
                && existing.is_actively_pinned(now)
                && guard.is_entry_tag_valid(existing)
            {
                let old_bytes = existing.bytes;
                let net_add = len_u64.saturating_sub(old_bytes);
                if guard.resident_bytes.saturating_add(net_add) > self.config.max_bytes {
                    // Try evicting other unpinned entries first.
                    let (reclaimed_files, count) =
                        self.evict_for_space_locked(&mut guard, net_add, Some(key), now);
                    files_to_unlink.extend(reclaimed_files);
                    evicted_count += count;
                    if guard.resident_bytes.saturating_add(net_add) > self.config.max_bytes {
                        Err(VolatileCacheError::CapacityExhausted {
                            requested: len_u64,
                            resident: guard.resident_bytes,
                            max_bytes: self.config.max_bytes,
                        })
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            } else {
                let existing_bytes = guard.entries.get(key).map_or(0, |e| e.bytes);
                let needed = len_u64.saturating_sub(existing_bytes);
                if guard.resident_bytes.saturating_add(needed) > self.config.max_bytes {
                    let (reclaimed_files, count) =
                        self.evict_for_space_locked(&mut guard, needed, Some(key), now);
                    files_to_unlink.extend(reclaimed_files);
                    evicted_count += count;
                }
                if guard.resident_bytes.saturating_add(needed) > self.config.max_bytes {
                    Err(VolatileCacheError::CapacityExhausted {
                        requested: len_u64,
                        resident: guard.resident_bytes,
                        max_bytes: self.config.max_bytes,
                    })
                } else {
                    Ok(())
                }
            }
            .map(|()| {
                let preserved_pin = guard.entries.get(key).and_then(|e| {
                    if e.is_actively_pinned(now) && guard.is_entry_tag_valid(e) {
                        Some((e.pin_refs, e.pin_deadline))
                    } else {
                        None
                    }
                });
                if let Some(old) = guard.remove_entry_record(key) {
                    files_to_unlink.push(old.file_name);
                }

                let tag_gen = tag.map_or(0, |t| guard.current_tag_gen(t));
                let lru_seq = guard.next_lru_seq;
                guard.next_lru_seq = guard.next_lru_seq.wrapping_add(1);

                let (pin_refs, pin_deadline) = match (preserved_pin, pin_lease_ttl) {
                    (Some((refs, deadline)), Some(ttl)) => {
                        let next_deadline = now.checked_add(ttl);
                        (refs, next_deadline.max(deadline))
                    }
                    (Some((refs, deadline)), None) => (refs, deadline),
                    (None, Some(ttl)) => (1, now.checked_add(ttl)),
                    (None, None) => (0, None),
                };

                guard.entries.insert(
                    key.to_owned(),
                    VolatileEntry {
                        file_name: file_name.clone(),
                        bytes: len_u64,
                        tag,
                        tag_gen,
                        pin_refs,
                        pin_deadline,
                        crc32c,
                        lru_seq,
                    },
                );
                guard.resident_bytes = guard.resident_bytes.saturating_add(len_u64);
                guard.lru_queue.push_back((key.to_owned(), lru_seq));
                if let Some(t) = tag {
                    guard.tag_keys.entry(t).or_default().insert(key.to_owned());
                }
            })
        };

        for old_file in files_to_unlink {
            let _ = fs::remove_file(self.config.root_dir.join(old_file));
        }
        if evicted_count > 0 {
            self.counters
                .lru_evictions
                .fetch_add(evicted_count, Ordering::Relaxed);
        }

        if let Err(err) = commit_res {
            let _ = fs::remove_file(&file_path);
            return Err(err);
        }

        self.counters.puts_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Reads `key` from Tier-2 `VolatileCache`, returning `Ok(None)` on miss or stale tag.
    ///
    /// # Errors
    ///
    /// Returns [`VolatileCacheError::ChecksumMismatch`] if `verify_crc32c` detects corruption,
    /// or [`VolatileCacheError::Io`] on local `NVMe` read failure.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, VolatileCacheError> {
        validate_cache_key(key)?;
        let lookup = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.entries.get(key) else {
                self.counters.gets_miss.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            };
            if !guard.is_entry_tag_valid(entry) {
                self.counters
                    .gets_stale_tag_miss
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            let file_name = entry.file_name.clone();
            let expected_crc = entry.crc32c;
            let next_seq = guard.next_lru_seq;
            guard.next_lru_seq = guard.next_lru_seq.wrapping_add(1);
            if let Some(mut_entry) = guard.entries.get_mut(key) {
                mut_entry.lru_seq = next_seq;
            }
            guard.lru_queue.push_back((key.to_owned(), next_seq));
            (file_name, expected_crc)
        };

        let mut buf = Vec::new();
        let path = self.config.root_dir.join(&lookup.0);
        match File::open(&path) {
            Ok(mut f) => {
                f.read_to_end(&mut buf).map_err(|e| {
                    VolatileCacheError::Io(format!("read {} failed: {e}", lookup.0))
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.counters.gets_miss.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            Err(e) => {
                return Err(VolatileCacheError::Io(format!(
                    "open {} failed: {e}",
                    lookup.0
                )));
            }
        }

        if let Some(expected) = lookup.1 {
            let actual = crc32c_castagnoli(&buf);
            if actual != expected {
                return Err(VolatileCacheError::ChecksumMismatch {
                    key: key.to_owned(),
                    expected,
                    actual,
                });
            }
        }

        self.counters.gets_hit.fetch_add(1, Ordering::Relaxed);
        Ok(Some(buf))
    }

    /// Returns `true` iff `key` is resident and its tag generation has not been invalidated.
    #[must_use]
    pub fn exists(&self, key: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .get(key)
            .is_some_and(|e| guard.is_entry_tag_valid(e))
    }

    /// Acquires a reference-counted pin on `key` for `lease_ttl`, protecting it from LRU eviction.
    ///
    /// # Errors
    ///
    /// Returns [`VolatileCacheError::NotFound`] if `key` is absent or invalidated by `EvictByTag`,
    /// or [`VolatileCacheError::PinLimit`] if `pin_refs` reached `DEFAULT_MAX_PIN_REFS_PER_KEY`.
    pub fn pin(&self, key: &str, lease_ttl: Duration) -> Result<PinReceipt, VolatileCacheError> {
        validate_cache_key(key)?;
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_valid = guard
            .entries
            .get(key)
            .is_some_and(|e| guard.is_entry_tag_valid(e));
        if !is_valid {
            return Err(VolatileCacheError::NotFound(key.to_owned()));
        }
        let entry = guard
            .entries
            .get_mut(key)
            .ok_or_else(|| VolatileCacheError::NotFound(key.to_owned()))?;
        if entry.pin_refs >= DEFAULT_MAX_PIN_REFS_PER_KEY {
            return Err(VolatileCacheError::PinLimit(format!(
                "pin_refs ceiling ({DEFAULT_MAX_PIN_REFS_PER_KEY}) reached for {key}"
            )));
        }
        entry.pin_refs += 1;
        entry.pin_deadline = now.checked_add(lease_ttl);
        Ok(PinReceipt {
            pin_refs: entry.pin_refs,
            lease_ttl_ms: u64::try_from(lease_ttl.as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// Releases one pin reference on `key`, returning the remaining `pin_refs`.
    ///
    /// If `key` was already invalidated by `EvictByTag` and its final pin drops to `0`,
    /// its backing `NVMe` file is reclaimed immediately.
    ///
    /// # Errors
    ///
    /// Returns [`VolatileCacheError::NotFound`] or [`VolatileCacheError::PinLimit`] on underflow.
    pub fn unpin(&self, key: &str) -> Result<u32, VolatileCacheError> {
        validate_cache_key(key)?;
        let mut file_to_unlink = None;
        let remaining = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let is_valid = guard
                .entries
                .get(key)
                .is_some_and(|e| guard.is_entry_tag_valid(e));
            let entry = guard
                .entries
                .get_mut(key)
                .ok_or_else(|| VolatileCacheError::NotFound(key.to_owned()))?;
            if entry.pin_refs == 0 {
                return Err(VolatileCacheError::PinLimit(format!(
                    "pin_refs underflow for {key}"
                )));
            }
            entry.pin_refs -= 1;
            if entry.pin_refs == 0 {
                entry.pin_deadline = None;
            }
            let rem = entry.pin_refs;
            if rem == 0
                && !is_valid
                && let Some(removed) = guard.remove_entry_record(key)
            {
                file_to_unlink = Some(removed.file_name);
            }
            rem
        };

        if let Some(fname) = file_to_unlink {
            let _ = fs::remove_file(self.config.root_dir.join(fname));
        }
        Ok(remaining)
    }

    /// `O(1)` generation invalidation for `tag`: advances the tag generation so stale entries
    /// immediately stop serving hits, and reclaims all unpinned/expired entries under `tag`.
    #[must_use]
    pub fn evict_by_tag(&self, tag: u64) -> EvictByTagReport {
        let now = Instant::now();
        let mut files_to_unlink = Vec::new();
        let report = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let next_gen = guard.current_tag_gen(tag).saturating_add(1);
            guard.tag_generations.insert(tag, next_gen);

            let keys: Vec<String> = guard
                .tag_keys
                .get(&tag)
                .map_or_default(|set| set.iter().cloned().collect());

            let mut reclaimed_entries = 0_u64;
            let mut reclaimed_bytes = 0_u64;
            let mut deferred_pinned_entries = 0_u64;

            for key in keys {
                let can_reclaim = guard.entries.get(&key).is_some_and(|e| {
                    e.tag == Some(tag) && e.tag_gen < next_gen && !e.is_actively_pinned(now)
                });
                if can_reclaim {
                    if let Some(removed) = guard.remove_entry_record(&key) {
                        reclaimed_entries += 1;
                        reclaimed_bytes = reclaimed_bytes.saturating_add(removed.bytes);
                        files_to_unlink.push(removed.file_name);
                    }
                } else if guard
                    .entries
                    .get(&key)
                    .is_some_and(|e| e.tag == Some(tag) && e.tag_gen < next_gen)
                {
                    deferred_pinned_entries += 1;
                }
            }

            EvictByTagReport {
                new_tag_gen: next_gen,
                reclaimed_entries,
                reclaimed_bytes,
                deferred_pinned_entries,
            }
        };

        for fname in files_to_unlink {
            let _ = fs::remove_file(self.config.root_dir.join(fname));
        }
        if report.reclaimed_entries > 0 {
            self.counters
                .tag_evictions
                .fetch_add(report.reclaimed_entries, Ordering::Relaxed);
        }
        report
    }

    /// Enqueues a strictly non-blocking cold Tier-3 OSS spillover for `key` (returns `true` if
    /// queued, `false` if disabled, missing, or backpressured — NEVER blocks hot callers).
    #[must_use]
    pub fn try_spillover_to_cold(&self, key: &str, digest: Digest) -> bool {
        let Some(tx) = &self.spillover_tx else {
            return false;
        };
        let (src_path, spill_path) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.entries.get(key) else {
                return false;
            };
            if !guard.is_entry_tag_valid(entry) {
                return false;
            }
            let src_name = entry.file_name.clone();
            let seq = guard.next_file_seq;
            guard.next_file_seq = guard.next_file_seq.wrapping_add(1);
            (
                self.config.root_dir.join(src_name),
                self.config
                    .root_dir
                    .join(format!("vc-spill-{seq:016x}.tmp")),
            )
        };
        if fs::hard_link(&src_path, &spill_path).is_err()
            && fs::copy(&src_path, &spill_path).is_err()
        {
            return false;
        }
        match tx.try_send(SpilloverJob {
            digest,
            spill_path: spill_path.clone(),
        }) {
            Ok(()) => {
                self.counters
                    .spillover_queued
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                let _ = fs::remove_file(&spill_path);
                self.counters
                    .spillover_dropped_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    fn evict_for_space_locked(
        &self,
        guard: &mut VolatileCacheInner,
        needed_bytes: u64,
        protected_key: Option<&str>,
        now: Instant,
    ) -> (Vec<String>, u64) {
        let mut files = Vec::new();
        let mut count = 0_u64;
        let mut requeue = Vec::new();

        while guard.resident_bytes.saturating_add(needed_bytes) > self.config.max_bytes {
            let Some((candidate_key, candidate_seq)) = guard.lru_queue.pop_front() else {
                break;
            };
            if protected_key == Some(candidate_key.as_str()) {
                requeue.push((candidate_key, candidate_seq));
                continue;
            }
            let Some(entry) = guard.entries.get(&candidate_key) else {
                continue;
            };
            if entry.lru_seq != candidate_seq {
                // Stale LRU queue node superseded by a newer touch/put.
                continue;
            }
            if entry.is_actively_pinned(now) {
                // INV-S32: NEVER LRU-evict an actively pinned entry before lease expiry.
                requeue.push((candidate_key, candidate_seq));
                continue;
            }
            if let Some(removed) = guard.remove_entry_record(&candidate_key) {
                files.push(removed.file_name);
                count += 1;
            }
        }

        for item in requeue {
            guard.lru_queue.push_back(item);
        }

        (files, count)
    }
}

impl Drop for Tier2VolatileCacheStore {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.spillover_tx = None;
        if let Ok(mut slot) = self.spillover_worker.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

fn validate_cache_key(key: &str) -> Result<(), VolatileCacheError> {
    if key.is_empty() || key.len() > 256 || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(VolatileCacheError::InvalidKey(key.to_owned()));
    }
    Ok(())
}

/// Fast zero-dependency IEEE/Castagnoli CRC32C (`0x82F63B78` reflected polynomial).
#[must_use]
pub fn crc32c_castagnoli(bytes: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::{BlobRef, CheckpointManifest, StorageError};

    #[derive(Debug)]
    struct FailingArtifactBackend {
        calls: AtomicUsize,
        fail: bool,
    }

    impl ArtifactBackend for FailingArtifactBackend {
        fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail {
                Err(StorageError::Backend(
                    "simulated tier-3 OSS outage".to_owned(),
                ))
            } else {
                let bytes = fs::metadata(source).map_or(0, |m| m.len());
                Ok(BlobRef {
                    digest: digest.clone(),
                    bytes,
                })
            }
        }

        fn fetch_blob(
            &self,
            _digest: &Digest,
            _destination: &Path,
        ) -> Result<BlobRef, StorageError> {
            Err(StorageError::Backend("unused in test".to_owned()))
        }

        fn publish_manifest(&self, _manifest: &CheckpointManifest) -> Result<(), StorageError> {
            Ok(())
        }

        fn fetch_manifest(
            &self,
            _sandbox_id: &str,
            _checkpoint_id: &str,
        ) -> Result<CheckpointManifest, StorageError> {
            Err(StorageError::Backend("unused in test".to_owned()))
        }

        fn remove_manifest(
            &self,
            _sandbox_id: &str,
            _checkpoint_id: &str,
        ) -> Result<(), StorageError> {
            Ok(())
        }

        fn remove_blob(&self, _digest: &Digest) -> Result<(), StorageError> {
            Ok(())
        }

        fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
            Ok(Vec::new())
        }

        fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
            Ok(Vec::new())
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("mabox-vc-test-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test dir");
            Self(path)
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

    #[test]
    fn pin_protects_from_lru_eviction_and_lease_expiry_allows_reclaim() {
        let dir = TestDir::new("pin-lru");
        let cfg = VolatileCacheConfig::new(dir.path(), 200);
        let store = Tier2VolatileCacheStore::open(cfg).expect("open");

        store.put("k1", &[1_u8; 100], None, None).expect("put k1");
        store.put("k2", &[2_u8; 100], None, None).expect("put k2");
        let receipt = store.pin("k1", Duration::from_secs(30)).expect("pin k1");
        assert_eq!(receipt.pin_refs, 1);

        // Inserting k3 (100B) MUST evict unpinned k2, NOT pinned k1.
        store.put("k3", &[3_u8; 100], None, None).expect("put k3");
        assert!(store.exists("k1"));
        assert!(!store.exists("k2"));
        assert!(store.exists("k3"));
        assert_eq!(store.metrics().lru_evictions, 1);

        // Pin k3 too -> now all 200B are actively pinned; k4 MUST fail closed.
        store.pin("k3", Duration::from_secs(30)).expect("pin k3");
        let err = store.put("k4", &[4_u8; 100], None, None).unwrap_err();
        assert!(matches!(err, VolatileCacheError::CapacityExhausted { .. }));

        // Unpin k1 -> now k4 succeeds by evicting k1.
        assert_eq!(store.unpin("k1").expect("unpin k1"), 0);
        store.put("k4", &[4_u8; 100], None, None).expect("put k4");
        assert!(!store.exists("k1"));
        assert!(store.exists("k3"));
        assert!(store.exists("k4"));

        // Short pin lease expires -> entry becomes evictable without explicit unpin.
        store
            .put("k5", &[5_u8; 100], None, Some(Duration::from_millis(5)))
            .expect("put k5 replacing k4");
        thread::sleep(Duration::from_millis(20));
        store
            .put("k6", &[6_u8; 100], None, None)
            .expect("evict expired k5");
        assert!(!store.exists("k5"));
        assert!(store.exists("k6"));
    }

    #[test]
    fn evict_by_tag_invalidates_in_o1_and_defers_pinned_until_unpin() {
        let dir = TestDir::new("evict-tag");
        let cfg = VolatileCacheConfig::new(dir.path(), 1024);
        let store = Tier2VolatileCacheStore::open(cfg).expect("open");

        store
            .put("rl-1", b"policy-v1-a", Some(7), None)
            .expect("put rl-1");
        store
            .put(
                "rl-2",
                b"policy-v1-b",
                Some(7),
                Some(Duration::from_secs(30)),
            )
            .expect("put rl-2 pinned");
        store
            .put("other", b"keep-me", Some(9), None)
            .expect("put other");

        let report = store.evict_by_tag(7);
        assert_eq!(report.new_tag_gen, 2);
        assert_eq!(report.reclaimed_entries, 1);
        assert_eq!(report.deferred_pinned_entries, 1);

        // Unrelated tag 9 is untouched; invalidated tag 7 returns miss even while rl-2 is pinned.
        assert_eq!(
            store.get("other").expect("get other").as_deref(),
            Some(b"keep-me".as_slice())
        );
        assert_eq!(store.get("rl-1").expect("get rl-1"), None);
        assert_eq!(store.get("rl-2").expect("get rl-2 stale"), None);
        assert_eq!(store.metrics().gets_stale_tag_miss, 1);

        // Once rl-2 unpins, its obsolete backing file is immediately reclaimed.
        assert_eq!(store.unpin("rl-2").expect("unpin rl-2"), 0);
        assert_eq!(store.metrics().resident_entries, 1);
    }

    #[test]
    fn cold_spillover_failure_is_non_blocking_and_isolated() {
        let dir = TestDir::new("spillover");
        let backend = Arc::new(FailingArtifactBackend {
            calls: AtomicUsize::new(0),
            fail: true,
        });
        let mut cfg = VolatileCacheConfig::new(dir.path(), 4096);
        cfg.verify_crc32c = true;
        cfg.cold_spillover_backend = Some(backend.clone());
        let store = Tier2VolatileCacheStore::open(cfg).expect("open");

        let payload = b"ultra-cold-kv-block-payload";
        store.put("kv-1", payload, None, None).expect("put kv-1");
        let digest = Digest::from_bytes(payload);
        assert!(store.try_spillover_to_cold("kv-1", digest));

        // Wait briefly for background worker to observe failing backend.
        let deadline = Instant::now() + Duration::from_secs(2);
        while store.metrics().spillover_failed_isolated == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(store.metrics().spillover_failed_isolated, 1);
        // Local VolatileCache entry remains completely intact and verifiable.
        assert_eq!(
            store.get("kv-1").expect("get kv-1").as_deref(),
            Some(payload.as_slice())
        );
    }
}
