//! Tenant-isolated `NVMe` chunk read cache, metadata cache, and negative dentry
//! cache (ADR-015 §4.1).
//!
//! Private bucket cache keys strictly hash
//! `(tenant_id, endpoint_hash, bucket, key, etag, chunk_idx)` via SHA-256 and
//! require prior backend authorization verification before any cached chunk can
//! be served to a tenant.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use mabox_control::fsm::vfs::{
    IndexedLruQueue, TenantChunkLruState, TenantScopeAuthTable, is_metadata_cache_fresh,
};
use mabox_control::{NvmeCacheDomain, SharedNvmeCacheBudget};
use ring::digest::{Context as Sha256Context, SHA256};
use serde::{Deserialize, Serialize};

use crate::VfsError;
use crate::backend::ListPage;

static CHUNK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Minimum permitted read cache chunk size (`4 KiB`, prevents zero/sub-page chunking).
pub const MIN_CACHE_CHUNK_BYTES: usize = 4 * 1024;
/// Default read cache chunk size (`256 KiB`, aligned with `mabox-storage`).
pub const DEFAULT_CACHE_CHUNK_BYTES: usize = 256 * 1024;
/// Default `NVMe` chunk cache byte ceiling (`1 GiB`).
pub const DEFAULT_CACHE_MAX_DISK_BYTES: u64 = 1024 * 1024 * 1024;
/// Default maximum cached metadata / negative-dentry entries retained in host RAM.
pub const DEFAULT_MAX_METADATA_ENTRIES: usize = 65_536;

/// Configuration for [`TenantReadCache`].
#[derive(Clone, Debug)]
pub struct VfsCacheConfig {
    pub cache_dir: PathBuf,
    pub chunk_size_bytes: usize,
    pub max_disk_bytes: u64,
    pub metadata_ttl: Duration,
    /// Maximum positive/negative metadata entries retained in host RAM before
    /// FIFO eviction prevents negative-dentry storms from exhausting host RAM.
    pub max_metadata_entries: usize,
    /// Optional unified host `NVMe` cache budget shared with `mabox-storage::LayerStore`
    /// (Issue #85). When attached, `TenantReadCache` dynamically shares the full
    /// host `NVMe` ceiling without static capacity partitioning.
    pub nvme_budget: Option<Arc<SharedNvmeCacheBudget>>,
}

impl VfsCacheConfig {
    /// Creates a cache configuration rooted at `cache_dir`.
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            chunk_size_bytes: DEFAULT_CACHE_CHUNK_BYTES,
            max_disk_bytes: DEFAULT_CACHE_MAX_DISK_BYTES,
            metadata_ttl: Duration::from_secs(5),
            max_metadata_entries: DEFAULT_MAX_METADATA_ENTRIES,
            nvme_budget: None,
        }
    }

    /// Attaches a unified host `NVMe` cache budget and raises `max_disk_bytes` to
    /// the shared pool ceiling so idle domains never strand `NVMe` headroom.
    #[must_use]
    pub fn with_shared_nvme_budget(mut self, budget: Arc<SharedNvmeCacheBudget>) -> Self {
        self.max_disk_bytes = budget.total_capacity_bytes();
        self.nvme_budget = Some(budget);
        self
    }
}

/// Deterministic tenant-isolated cache key tuple for one object chunk.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TenantChunkKey {
    pub tenant_id: String,
    pub endpoint_hash: String,
    pub bucket: String,
    pub object_key: String,
    pub etag: String,
    pub chunk_idx: u64,
}

impl TenantChunkKey {
    /// Computes the cryptographic SHA-256 hex digest of the full tenant-scoped tuple.
    #[must_use]
    pub fn digest_hex(&self) -> String {
        let mut ctx = Sha256Context::new(&SHA256);
        for field in [
            self.tenant_id.as_bytes(),
            self.endpoint_hash.as_bytes(),
            self.bucket.as_bytes(),
            self.object_key.as_bytes(),
            self.etag.as_bytes(),
        ] {
            ctx.update(&(field.len() as u64).to_le_bytes());
            ctx.update(field);
        }
        ctx.update(&self.chunk_idx.to_le_bytes());
        hex_encode(ctx.finish().as_ref())
    }
}

/// Computes a stable short hex digest of an endpoint URL for cache namespacing.
#[must_use]
pub fn hash_endpoint(endpoint: &str) -> String {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(endpoint.trim().to_ascii_lowercase().as_bytes());
    hex_encode(ctx.finish().as_ref())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Cached metadata entry (either positive object/directory metadata or a
/// bounded negative dentry cache hit eliminating repeated 404 `HEAD` storms).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CachedMetadata {
    Object {
        size_bytes: u64,
        etag: String,
        mtime_secs: u64,
    },
    Directory,
    Negative,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum MetadataCacheKey {
    Object {
        tenant_id: String,
        endpoint_hash: String,
        bucket: String,
        object_key: String,
    },
    ListPage {
        tenant_id: String,
        endpoint_hash: String,
        bucket: String,
        prefix: String,
        continuation_token: Option<String>,
    },
}

#[derive(Clone, Debug)]
enum MetadataCacheValue {
    Entry(CachedMetadata),
    ListPage(ListPage),
}

#[derive(Clone, Debug)]
struct TimedMetadata {
    value: MetadataCacheValue,
    inserted_at: Instant,
}

#[derive(Debug)]
struct ChunkIndexEntry {
    digest: String,
    tenant_id: String,
    endpoint_hash: String,
    bucket: String,
    object_key: String,
    disk_path: PathBuf,
}

#[derive(Debug)]
struct CacheState {
    /// Pure Sans-I/O tenant/prefix authorization table (`INV-SEC1`).
    auth: TenantScopeAuthTable,
    /// Unified metadata cache (`ObjectMeta` HEAD, negative dentries, and `ListPage` responses).
    metadata: HashMap<MetadataCacheKey, TimedMetadata>,
    /// Unified `O(log N)` LRU queue bounding ALL metadata entries under `max_metadata_entries`.
    metadata_lru: IndexedLruQueue<MetadataCacheKey>,
    max_metadata_entries: usize,
    /// `digest_hex` -> chunk disk record.
    chunks: HashMap<String, ChunkIndexEntry>,
    /// Pure Sans-I/O bounded-capacity LRU & exact disk-byte accounting FSM.
    lru_index: TenantChunkLruState<String>,
}

impl CacheState {
    fn new(max_disk_bytes: u64, max_metadata_entries: usize) -> Self {
        Self {
            auth: TenantScopeAuthTable::default(),
            metadata: HashMap::new(),
            metadata_lru: IndexedLruQueue::new(),
            max_metadata_entries: max_metadata_entries.max(1),
            chunks: HashMap::new(),
            lru_index: TenantChunkLruState::new(max_disk_bytes),
        }
    }
}

/// Optional host-side peer CAS chunk fetcher consulted by [`crate::MaboxVfsEngine`]
/// on a local `NVMe` 256 KiB chunk cache miss for immutable objects
/// (`Local NVMe -> Same-Pool Peer NVMe -> OSS`, Issue #84).
///
/// Implementations MUST treat `chunk_key` as strictly tenant-scoped and MUST
/// return `Ok(None)` when no peer hint or immutable CAS digest mapping exists
/// so the engine falls back transparently to the origin [`crate::VfsObjectStore`].
pub trait PeerChunkFetcher: Send + Sync + std::fmt::Debug {
    /// Attempts to fetch `fetch_len` bytes starting at `chunk_start` for an
    /// immutable object chunk from a same-pool peer node.
    ///
    /// Returning `Ok(None)` or `Err(_)` causes [`crate::MaboxVfsEngine`] to
    /// fall back transparently to the origin object store.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on transport, timeout, throttle, or integrity mismatch.
    fn fetch_immutable_chunk(
        &self,
        chunk_key: &TenantChunkKey,
        chunk_start: u64,
        fetch_len: usize,
        cas_digest_hint: Option<&str>,
    ) -> Result<Option<Vec<u8>>, VfsError>;
}

/// Optional host-side same-AZ Tier-2 HRW metadata & `ListPage` fetcher consulted
/// by [`crate::MaboxVfsEngine`] on local metadata cache misses before falling back
/// to origin OSS (Issue #143 Phase 3, reuses #85 `NodeRole::CacheOnly` nodes).
///
/// Implementations MUST enforce strict tenant isolation (`INV-SEC1`) and MUST
/// return `Ok(None)` or `Err(_)` on peer loss, timeout, or `429` throttling so
/// callers transparently fall back to origin OSS without surfacing peer errors.
pub trait PeerMetadataFetcher: Send + Sync + std::fmt::Debug {
    /// Attempts to fetch cached `HEAD` metadata or negative dentry for a single
    /// object key from a deterministic same-AZ HRW Tier-2 cache peer.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on peer timeout, throttle (`429`), or transport error.
    fn fetch_metadata(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
        ttl: Duration,
    ) -> Result<Option<CachedMetadata>, VfsError>;

    /// Attempts to fetch one cached `ListObjectsV2` page from a deterministic
    /// same-AZ HRW Tier-2 cache peer.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on peer timeout, throttle (`429`), or transport error.
    fn fetch_list_page(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        ttl: Duration,
    ) -> Result<Option<ListPage>, VfsError>;
}

/// Telemetry counters for peer chunk & metadata read-through on [`TenantReadCache`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerCacheStatsSnapshot {
    pub peer_chunk_hits: u64,
    pub peer_chunk_fallbacks: u64,
    pub peer_metadata_hits: u64,
    pub peer_metadata_fallbacks: u64,
}

/// Shared host-side `NVMe` chunk + metadata + negative-dentry + `ListPage` cache
/// with strict per-tenant isolation and mandatory authorization gating.
#[derive(Debug)]
pub struct TenantReadCache {
    config: VfsCacheConfig,
    state: Arc<Mutex<CacheState>>,
    nvme_budget: Option<Arc<SharedNvmeCacheBudget>>,
    peer_fetcher: Mutex<Option<Arc<dyn PeerChunkFetcher>>>,
    peer_metadata_fetcher: Mutex<Option<Arc<dyn PeerMetadataFetcher>>>,
    peer_chunk_hits: AtomicU64,
    peer_chunk_fallbacks: AtomicU64,
    peer_metadata_hits: AtomicU64,
    peer_metadata_fallbacks: AtomicU64,
}

impl TenantReadCache {
    /// Initializes a [`TenantReadCache`] under `config.cache_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if the cache directory cannot be created.
    pub fn new(mut config: VfsCacheConfig) -> Result<Self, VfsError> {
        config.chunk_size_bytes = config.chunk_size_bytes.max(MIN_CACHE_CHUNK_BYTES);
        config.max_metadata_entries = config.max_metadata_entries.max(1);
        fs::create_dir_all(&config.cache_dir)?;
        let nvme_budget = config.nvme_budget.clone();
        let max_disk_bytes = nvme_budget
            .as_ref()
            .map_or(config.max_disk_bytes, |b| b.total_capacity_bytes());
        let state = Arc::new(Mutex::new(CacheState::new(
            max_disk_bytes,
            config.max_metadata_entries,
        )));
        if let Some(budget) = &nvme_budget {
            let weak_state = Arc::downgrade(&state);
            budget.register_reclaimer(
                NvmeCacheDomain::VfsChunks,
                Arc::new(move |reclaim_bytes| {
                    let state = weak_state.upgrade()?;
                    let (evicted_paths, remaining_bytes) = {
                        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                        let target_limit = guard
                            .lru_index
                            .total_disk_bytes
                            .saturating_sub(reclaim_bytes);
                        let mut paths = Vec::new();
                        for evicted_digest in guard.lru_index.evict_to_limit(target_limit) {
                            if let Some(entry) = guard.chunks.remove(&evicted_digest) {
                                paths.push(entry.disk_path);
                            }
                        }
                        (paths, guard.lru_index.total_disk_bytes)
                    };
                    for path in evicted_paths {
                        let _ = fs::remove_file(&path);
                    }
                    Some(remaining_bytes)
                }),
            );
            budget.set_usage_only(NvmeCacheDomain::VfsChunks, 0);
        }
        Ok(Self {
            config,
            state,
            nvme_budget,
            peer_fetcher: Mutex::new(None),
            peer_metadata_fetcher: Mutex::new(None),
            peer_chunk_hits: AtomicU64::new(0),
            peer_chunk_fallbacks: AtomicU64::new(0),
            peer_metadata_hits: AtomicU64::new(0),
            peer_metadata_fallbacks: AtomicU64::new(0),
        })
    }

    /// Initializes a [`TenantReadCache`] wired into a unified host
    /// [`SharedNvmeCacheBudget`] (Issue #85).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if the cache directory cannot be created.
    pub fn new_with_shared_budget(
        config: VfsCacheConfig,
        budget: Arc<SharedNvmeCacheBudget>,
    ) -> Result<Self, VfsError> {
        Self::new(config.with_shared_nvme_budget(budget))
    }

    /// Returns the attached unified host `NVMe` cache budget, if configured.
    #[must_use]
    pub fn shared_nvme_budget(&self) -> Option<Arc<SharedNvmeCacheBudget>> {
        self.nvme_budget.clone()
    }

    /// Attaches or clears an optional host-side [`PeerChunkFetcher`] consulted
    /// on local `NVMe` 256 KiB chunk misses for immutable objects.
    pub fn set_peer_fetcher(&self, fetcher: Option<Arc<dyn PeerChunkFetcher>>) {
        *self
            .peer_fetcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fetcher;
    }

    /// Returns the currently attached [`PeerChunkFetcher`], if any.
    #[must_use]
    pub fn peer_fetcher(&self) -> Option<Arc<dyn PeerChunkFetcher>> {
        self.peer_fetcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears an optional same-AZ Tier-2 HRW [`PeerMetadataFetcher`].
    pub fn set_peer_metadata_fetcher(&self, fetcher: Option<Arc<dyn PeerMetadataFetcher>>) {
        *self
            .peer_metadata_fetcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fetcher;
    }

    /// Returns the currently attached [`PeerMetadataFetcher`], if any.
    #[must_use]
    pub fn peer_metadata_fetcher(&self) -> Option<Arc<dyn PeerMetadataFetcher>> {
        self.peer_metadata_fetcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns peer chunk & metadata read-through telemetry counters.
    #[must_use]
    pub fn peer_stats(&self) -> PeerCacheStatsSnapshot {
        PeerCacheStatsSnapshot {
            peer_chunk_hits: self.peer_chunk_hits.load(Ordering::Relaxed),
            peer_chunk_fallbacks: self.peer_chunk_fallbacks.load(Ordering::Relaxed),
            peer_metadata_hits: self.peer_metadata_hits.load(Ordering::Relaxed),
            peer_metadata_fallbacks: self.peer_metadata_fallbacks.load(Ordering::Relaxed),
        }
    }

    /// Configured chunk size in bytes (default `256 KiB`).
    #[must_use]
    pub const fn chunk_size_bytes(&self) -> usize {
        self.config.chunk_size_bytes
    }

    /// Records that `tenant_id` has passed backend credential authorization for
    /// `(endpoint_hash, bucket)` at the bucket root so subsequent private cache
    /// hits are permitted.
    pub fn mark_scope_authorized(&self, tenant_id: &str, endpoint_hash: &str, bucket: &str) {
        self.mark_prefix_scope_authorized(tenant_id, endpoint_hash, bucket, "");
    }

    /// Records that `tenant_id` has passed backend credential authorization for
    /// `(endpoint_hash, bucket, prefix)` so cached reads are permitted ONLY for
    /// object keys under `prefix` (never sibling prefixes in the same bucket).
    pub fn mark_prefix_scope_authorized(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .auth
            .authorize_prefix(tenant_id, endpoint_hash, bucket, prefix);
    }

    /// Returns `true` if `tenant_id` has verified bucket-root authorization for
    /// `(endpoint_hash, bucket)`.
    #[must_use]
    pub fn is_scope_authorized(&self, tenant_id: &str, endpoint_hash: &str, bucket: &str) -> bool {
        self.is_prefix_scope_authorized(tenant_id, endpoint_hash, bucket, "")
    }

    /// Returns `true` if `tenant_id` has verified authorization covering
    /// `object_key_or_prefix` inside `(endpoint_hash, bucket)`.
    #[must_use]
    pub fn is_prefix_scope_authorized(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key_or_prefix: &str,
    ) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .auth
            .is_authorized(tenant_id, endpoint_hash, bucket, object_key_or_prefix)
    }

    /// Reads a cached metadata or negative-dentry entry if unexpired under the
    /// cache's default TTL.
    #[must_use]
    pub fn get_metadata(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
    ) -> Option<CachedMetadata> {
        self.get_metadata_with_ttl(
            tenant_id,
            endpoint_hash,
            bucket,
            object_key,
            self.config.metadata_ttl,
        )
    }

    /// Reads a cached metadata or negative-dentry entry if unexpired under an
    /// explicit per-mount `ttl` (`Duration::ZERO` always bypasses cached metadata
    /// so external bucket mutations are observed immediately).
    #[must_use]
    pub fn get_metadata_with_ttl(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
        ttl: Duration,
    ) -> Option<CachedMetadata> {
        if ttl.is_zero() {
            return None;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key = MetadataCacheKey::Object {
            tenant_id: tenant_id.to_owned(),
            endpoint_hash: endpoint_hash.to_owned(),
            bucket: bucket.to_owned(),
            object_key: object_key.to_owned(),
        };
        if let Some(entry) = guard.metadata.get(&key) {
            if is_metadata_cache_fresh(entry.inserted_at.elapsed().as_nanos(), ttl.as_nanos()) {
                if let MetadataCacheValue::Entry(ref meta) = entry.value {
                    let result = meta.clone();
                    guard.metadata_lru.move_to_back(&key);
                    return Some(result);
                }
            } else {
                guard.metadata.remove(&key);
                guard.metadata_lru.remove_key(&key);
            }
        }
        None
    }

    /// Inserts or refreshes a metadata / negative-dentry cache entry under the
    /// unified bounded LRU ceiling (`max_metadata_entries`).
    pub fn put_metadata(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
        value: CachedMetadata,
    ) {
        let key = MetadataCacheKey::Object {
            tenant_id: tenant_id.to_owned(),
            endpoint_hash: endpoint_hash.to_owned(),
            bucket: bucket.to_owned(),
            object_key: object_key.to_owned(),
        };
        self.insert_metadata_entry(key, MetadataCacheValue::Entry(value));
    }

    /// Reads a cached `ListObjectsV2` page if unexpired under `ttl`.
    #[must_use]
    pub fn get_list_page_with_ttl(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        ttl: Duration,
    ) -> Option<ListPage> {
        if ttl.is_zero() {
            return None;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key = MetadataCacheKey::ListPage {
            tenant_id: tenant_id.to_owned(),
            endpoint_hash: endpoint_hash.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
            continuation_token: continuation_token.map(ToOwned::to_owned),
        };
        if let Some(entry) = guard.metadata.get(&key) {
            if is_metadata_cache_fresh(entry.inserted_at.elapsed().as_nanos(), ttl.as_nanos()) {
                if let MetadataCacheValue::ListPage(ref page) = entry.value {
                    let result = page.clone();
                    guard.metadata_lru.move_to_back(&key);
                    return Some(result);
                }
            } else {
                guard.metadata.remove(&key);
                guard.metadata_lru.remove_key(&key);
            }
        }
        None
    }

    /// Caches one `ListObjectsV2` page under the unified bounded LRU ceiling
    /// shared with `ObjectMeta` (`HEAD`) and negative 404 dentries.
    pub fn put_list_page(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        page: ListPage,
    ) {
        let key = MetadataCacheKey::ListPage {
            tenant_id: tenant_id.to_owned(),
            endpoint_hash: endpoint_hash.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
            continuation_token: continuation_token.map(ToOwned::to_owned),
        };
        self.insert_metadata_entry(key, MetadataCacheValue::ListPage(page));
    }

    /// Invalidates all cached `ListPage` entries for a single directory listing
    /// prefix (called immediately on create/unlink/rename/mkdir/rmdir mutations).
    pub fn invalidate_list_pages_for_prefix(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        list_prefix: &str,
    ) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let to_remove: Vec<MetadataCacheKey> = guard
            .metadata
            .keys()
            .filter(|k| match k {
                MetadataCacheKey::ListPage {
                    tenant_id: t,
                    endpoint_hash: ep,
                    bucket: b,
                    prefix: p,
                    ..
                } => t == tenant_id && ep == endpoint_hash && b == bucket && p == list_prefix,
                MetadataCacheKey::Object { .. } => false,
            })
            .cloned()
            .collect();
        let count = u64::try_from(to_remove.len()).unwrap_or(u64::MAX);
        for key in to_remove {
            guard.metadata.remove(&key);
            guard.metadata_lru.remove_key(&key);
        }
        count
    }

    /// Returns the total number of unified metadata entries (`HEAD`, negative
    /// dentries, and `ListPage` entries) currently resident in RAM.
    #[must_use]
    pub fn metadata_entry_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.metadata.len()
    }

    fn insert_metadata_entry(&self, key: MetadataCacheKey, value: MetadataCacheValue) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.metadata.insert(
            key.clone(),
            TimedMetadata {
                value,
                inserted_at: Instant::now(),
            },
        );
        guard.metadata_lru.touch_or_push_back(key);
        while guard.metadata.len() > guard.max_metadata_entries {
            let Some(oldest) = guard.metadata_lru.pop_front() else {
                break;
            };
            guard.metadata.remove(&oldest);
        }
    }

    /// Attempts to satisfy a local `HEAD` metadata cache miss from the attached
    /// same-AZ Tier-2 HRW [`PeerMetadataFetcher`] (`INV-SEC1` auth-gated).
    #[must_use]
    pub fn try_fetch_peer_metadata(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
        ttl: Duration,
        require_auth: bool,
    ) -> Option<CachedMetadata> {
        if ttl.is_zero() {
            return None;
        }
        if require_auth
            && !self.is_prefix_scope_authorized(tenant_id, endpoint_hash, bucket, object_key)
        {
            return None;
        }
        let fetcher = self.peer_metadata_fetcher()?;
        if let Ok(Some(meta)) =
            fetcher.fetch_metadata(tenant_id, endpoint_hash, bucket, object_key, ttl)
        {
            self.peer_metadata_hits.fetch_add(1, Ordering::Relaxed);
            self.put_metadata(tenant_id, endpoint_hash, bucket, object_key, meta.clone());
            Some(meta)
        } else {
            self.peer_metadata_fallbacks.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Attempts to satisfy a local `ListPage` cache miss from the attached
    /// same-AZ Tier-2 HRW [`PeerMetadataFetcher`] (`INV-SEC1` auth-gated).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn try_fetch_peer_list_page(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        ttl: Duration,
        require_auth: bool,
    ) -> Option<ListPage> {
        if ttl.is_zero() {
            return None;
        }
        if require_auth
            && !self.is_prefix_scope_authorized(tenant_id, endpoint_hash, bucket, prefix)
        {
            return None;
        }
        let fetcher = self.peer_metadata_fetcher()?;
        if let Ok(Some(page)) = fetcher.fetch_list_page(
            tenant_id,
            endpoint_hash,
            bucket,
            prefix,
            continuation_token,
            ttl,
        ) {
            self.peer_metadata_hits.fetch_add(1, Ordering::Relaxed);
            self.put_list_page(
                tenant_id,
                endpoint_hash,
                bucket,
                prefix,
                continuation_token,
                page.clone(),
            );
            Some(page)
        } else {
            self.peer_metadata_fallbacks.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    fn prune_missing_chunk(&self, digest: &str, missing_path: &Path) {
        let updated_bytes = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let still_same_entry = guard
                .chunks
                .get(digest)
                .is_some_and(|entry| entry.disk_path == missing_path);
            if !still_same_entry {
                return;
            }
            let _ = guard.chunks.remove(digest);
            let _ = guard.lru_index.remove(&digest.to_owned());
            guard.lru_index.total_disk_bytes
        };
        if let Some(budget) = &self.nvme_budget {
            budget.set_usage_only(NvmeCacheDomain::VfsChunks, updated_bytes);
        }
    }

    /// Reads a cached chunk from local `NVMe` if present AND (when `require_auth`
    /// is `true`) the tenant's authorization for `(endpoint_hash, bucket)` has
    /// already been verified.
    #[must_use]
    pub fn get_chunk(&self, key: &TenantChunkKey, require_auth: bool) -> Option<Vec<u8>> {
        let digest = key.digest_hex();
        let disk_path = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if require_auth
                && !guard.auth.is_authorized(
                    &key.tenant_id,
                    &key.endpoint_hash,
                    &key.bucket,
                    &key.object_key,
                )
            {
                return None;
            }
            let disk_path = guard.chunks.get(&digest)?.disk_path.clone();
            let _ = guard.lru_index.touch(&digest);
            disk_path
        };
        match fs::read(&disk_path) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.prune_missing_chunk(&digest, &disk_path);
                None
            }
            Err(_) => None,
        }
    }

    /// Attempts to satisfy a local `NVMe` 256 KiB chunk cache miss from the
    /// attached same-pool [`PeerChunkFetcher`] before falling back to origin OSS.
    ///
    /// Enforces the exact same fail-closed tenant authorization gate (`INV-SEC1`)
    /// as [`Self::get_chunk`]: unauthorized tenants never consult the peer tier.
    /// On a verified peer hit, writes the chunk into local `NVMe` cache so
    /// subsequent reads hit local storage directly.
    #[must_use]
    pub fn try_fetch_peer_chunk(
        &self,
        key: &TenantChunkKey,
        chunk_start: u64,
        fetch_len: usize,
        cas_digest_hint: Option<&str>,
        require_auth: bool,
    ) -> Option<Vec<u8>> {
        if fetch_len == 0 {
            return None;
        }
        if require_auth
            && !self.is_prefix_scope_authorized(
                &key.tenant_id,
                &key.endpoint_hash,
                &key.bucket,
                &key.object_key,
            )
        {
            return None;
        }
        if cas_digest_hint.is_none() && key.etag.is_empty() {
            return None;
        }
        let fetcher = self.peer_fetcher()?;
        if let Ok(Some(bytes)) =
            fetcher.fetch_immutable_chunk(key, chunk_start, fetch_len, cas_digest_hint)
        {
            self.peer_chunk_hits.fetch_add(1, Ordering::Relaxed);
            let _ = self.put_chunk(key, &bytes);
            Some(bytes)
        } else {
            self.peer_chunk_fallbacks.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Returns the local `NVMe` file path of a cached chunk if authorized and present
    /// (used by Linux 6.9+ `FUSE_PASSTHROUGH` backing-fd attachment).
    #[must_use]
    pub fn chunk_path_if_authorized(
        &self,
        key: &TenantChunkKey,
        require_auth: bool,
    ) -> Option<PathBuf> {
        let digest = key.digest_hex();
        let disk_path = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if require_auth
                && !guard.auth.is_authorized(
                    &key.tenant_id,
                    &key.endpoint_hash,
                    &key.bucket,
                    &key.object_key,
                )
            {
                return None;
            }
            let disk_path = guard.chunks.get(&digest)?.disk_path.clone();
            let _ = guard.lru_index.touch(&digest);
            disk_path
        };
        if !disk_path.is_file() {
            self.prune_missing_chunk(&digest, &disk_path);
            return None;
        }
        Some(disk_path)
    }

    /// Looks up a locally cached immutable VFS chunk file strictly by its full
    /// 64-char SHA-256 [`TenantChunkKey::digest_hex`] for cluster-authenticated
    /// Peer CAS serving (`GET /v1/peer/blobs/{digest}`, Issue #85).
    ///
    /// Because the digest cryptographically commits to
    /// `(tenant_id, endpoint_hash, bucket, object_key, etag, chunk_idx)` and
    /// requesting peers gate peer lookup on verified tenant authorization
    /// (`INV-SEC1`), cross-tenant collisions or unauthorized reads are impossible.
    #[must_use]
    pub fn local_chunk_path_by_digest(&self, digest_hex: &str) -> Option<PathBuf> {
        if digest_hex.len() != 64 || !digest_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let normalized = digest_hex.to_ascii_lowercase();
        let disk_path = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let disk_path = guard.chunks.get(&normalized)?.disk_path.clone();
            let _ = guard.lru_index.touch(&normalized);
            disk_path
        };
        if !disk_path.is_file() {
            self.prune_missing_chunk(&normalized, &disk_path);
            return None;
        }
        Some(disk_path)
    }

    /// Stores one chunk atomically on `NVMe` and enforces `max_disk_bytes` LRU eviction.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] on disk write failure.
    pub fn put_chunk(&self, key: &TenantChunkKey, data: &[u8]) -> Result<PathBuf, VfsError> {
        let digest = key.digest_hex();
        let shard = &digest[..2];
        let shard_dir = self.config.cache_dir.join(shard);
        fs::create_dir_all(&shard_dir)?;
        let seq = CHUNK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        // Unique per-generation chunk path prevents lock-free `unlink(2)` after
        // eviction from ever racing with a concurrent re-insertion of the same digest.
        let disk_path = shard_dir.join(format!("{digest}.{}.{seq}.chunk", std::process::id()));
        let tmp_path = shard_dir.join(format!("{digest}.{}.{seq}.tmp", std::process::id()));
        if let Err(err) = fs::write(&tmp_path, data) {
            let _ = fs::remove_file(&tmp_path);
            return Err(VfsError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp_path, &disk_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(VfsError::Io(err));
        }

        let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let (used_after_put, evicted_paths) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut paths = Vec::new();
            if let Some(prev) = guard.chunks.insert(
                digest.clone(),
                ChunkIndexEntry {
                    digest: digest.clone(),
                    tenant_id: key.tenant_id.clone(),
                    endpoint_hash: key.endpoint_hash.clone(),
                    bucket: key.bucket.clone(),
                    object_key: key.object_key.clone(),
                    disk_path: disk_path.clone(),
                },
            ) {
                paths.push(prev.disk_path);
            }
            for oldest in guard.lru_index.put(digest, size_bytes) {
                if let Some(evicted) = guard.chunks.remove(&oldest) {
                    paths.push(evicted.disk_path);
                }
            }
            (guard.lru_index.total_disk_bytes, paths)
        };
        for path in evicted_paths {
            let _ = fs::remove_file(&path);
        }
        if let Some(budget) = &self.nvme_budget {
            let effective_limit =
                budget.record_usage_and_reclaim(NvmeCacheDomain::VfsChunks, used_after_put);
            if used_after_put > effective_limit {
                let (updated_bytes, budget_evicted_paths) = {
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut paths = Vec::new();
                    for oldest in guard.lru_index.evict_to_limit(effective_limit) {
                        if let Some(evicted) = guard.chunks.remove(&oldest) {
                            paths.push(evicted.disk_path);
                        }
                    }
                    (guard.lru_index.total_disk_bytes, paths)
                };
                for path in budget_evicted_paths {
                    let _ = fs::remove_file(&path);
                }
                budget.set_usage_only(NvmeCacheDomain::VfsChunks, updated_bytes);
            }
        }
        Ok(disk_path)
    }

    /// Evicts cached metadata and chunks matching `(tenant_id, endpoint_hash, bucket)`
    /// and optional `prefix` (`None` evicts the entire mount scope).
    ///
    /// Returns `(evicted_metadata_entries, evicted_chunk_entries)`.
    #[must_use]
    pub fn invalidate_prefix(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: Option<&str>,
    ) -> (u64, u64) {
        let norm_prefix = prefix.map_or("", |p| p.trim_start_matches('/'));
        let (evicted_meta, evicted_chunks, evicted_paths, updated_bytes) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);

            let meta_to_evict: Vec<MetadataCacheKey> = guard
                .metadata
                .keys()
                .filter(|k| match k {
                    MetadataCacheKey::Object {
                        tenant_id: t,
                        endpoint_hash: ep,
                        bucket: b,
                        object_key: key,
                    } => {
                        t == tenant_id
                            && ep == endpoint_hash
                            && b == bucket
                            && (norm_prefix.is_empty() || key.starts_with(norm_prefix))
                    }
                    MetadataCacheKey::ListPage {
                        tenant_id: t,
                        endpoint_hash: ep,
                        bucket: b,
                        prefix: p,
                        ..
                    } => {
                        t == tenant_id
                            && ep == endpoint_hash
                            && b == bucket
                            && (norm_prefix.is_empty()
                                || p.starts_with(norm_prefix)
                                || norm_prefix.starts_with(p.as_str()))
                    }
                })
                .cloned()
                .collect();
            let evicted_meta = u64::try_from(meta_to_evict.len()).unwrap_or(u64::MAX);
            for key in meta_to_evict {
                guard.metadata.remove(&key);
                guard.metadata_lru.remove_key(&key);
            }

            let to_evict: Vec<String> = guard
                .chunks
                .values()
                .filter(|entry| {
                    entry.tenant_id == tenant_id
                        && entry.endpoint_hash == endpoint_hash
                        && entry.bucket == bucket
                        && (norm_prefix.is_empty() || entry.object_key.starts_with(norm_prefix))
                })
                .map(|entry| entry.digest.clone())
                .collect();
            let mut evicted_chunks = 0_u64;
            let mut paths = Vec::with_capacity(to_evict.len());
            for digest in to_evict {
                let _ = guard.lru_index.remove(&digest);
                if let Some(entry) = guard.chunks.remove(&digest) {
                    paths.push(entry.disk_path);
                    evicted_chunks = evicted_chunks.saturating_add(1);
                }
            }
            (
                evicted_meta,
                evicted_chunks,
                paths,
                guard.lru_index.total_disk_bytes,
            )
        };
        for path in evicted_paths {
            let _ = fs::remove_file(&path);
        }
        if let Some(budget) = &self.nvme_budget {
            budget.set_usage_only(NvmeCacheDomain::VfsChunks, updated_bytes);
        }
        (evicted_meta, evicted_chunks)
    }

    /// Returns the total `NVMe` bytes currently tracked by this cache.
    #[must_use]
    pub fn total_disk_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lru_index
            .total_disk_bytes
    }

    /// Returns the cache root directory.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.config.cache_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mabox-vfs-cache-test-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn tenant_isolation_and_auth_gate_prevent_cross_tenant_cache_hits() {
        let dir = temp_cache_dir("isolation");
        let cache = TenantReadCache::new(VfsCacheConfig::new(&dir)).unwrap();
        let ep_hash = hash_endpoint("https://oss.example.com");

        let key_a = TenantChunkKey {
            tenant_id: "tenant-a".into(),
            endpoint_hash: ep_hash.clone(),
            bucket: "shared-name".into(),
            object_key: "secret.txt".into(),
            etag: "\"etag-1\"".into(),
            chunk_idx: 0,
        };
        let key_b = TenantChunkKey {
            tenant_id: "tenant-b".into(),
            ..key_a.clone()
        };
        assert_ne!(key_a.digest_hex(), key_b.digest_hex());

        cache.put_chunk(&key_a, b"secret-for-a").unwrap();

        // Auth gate blocks private read until tenant-a is verified.
        assert!(cache.get_chunk(&key_a, true).is_none());
        cache.mark_scope_authorized("tenant-a", &ep_hash, "shared-name");
        assert_eq!(cache.get_chunk(&key_a, true).unwrap(), b"secret-for-a");

        // Even if tenant-b is authorized on its own bucket, it cannot read tenant-a's key.
        cache.mark_scope_authorized("tenant-b", &ep_hash, "shared-name");
        assert!(cache.get_chunk(&key_b, true).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lru_eviction_and_prefix_invalidation_work() {
        let dir = temp_cache_dir("lru");
        let mut cfg = VfsCacheConfig::new(&dir);
        cfg.max_disk_bytes = 12;
        let cache = TenantReadCache::new(cfg).unwrap();
        let ep_hash = hash_endpoint("https://s3.example.com");
        cache.mark_scope_authorized("t1", &ep_hash, "b1");

        let k1 = TenantChunkKey {
            tenant_id: "t1".into(),
            endpoint_hash: ep_hash.clone(),
            bucket: "b1".into(),
            object_key: "dir/a.txt".into(),
            etag: "e1".into(),
            chunk_idx: 0,
        };
        let k2 = TenantChunkKey {
            object_key: "dir/b.txt".into(),
            ..k1.clone()
        };
        let k3 = TenantChunkKey {
            object_key: "other/c.txt".into(),
            ..k1.clone()
        };

        cache.put_chunk(&k1, b"123456").unwrap();
        cache.put_chunk(&k2, b"abcdef").unwrap();
        assert_eq!(cache.total_disk_bytes(), 12);
        // Putting k3 evicts oldest (k1).
        cache.put_chunk(&k3, b"xyz123").unwrap();
        assert!(cache.get_chunk(&k1, true).is_none());
        assert!(cache.get_chunk(&k2, true).is_some());
        assert!(cache.get_chunk(&k3, true).is_some());

        cache.put_metadata("t1", &ep_hash, "b1", "dir/b.txt", CachedMetadata::Negative);
        cache.put_metadata(
            "t1",
            &ep_hash,
            "b1",
            "other/c.txt",
            CachedMetadata::Directory,
        );

        let (evicted_meta, evicted_chunks) =
            cache.invalidate_prefix("t1", &ep_hash, "b1", Some("dir/"));
        assert_eq!(evicted_meta, 1);
        assert_eq!(evicted_chunks, 1);
        assert!(
            cache
                .get_metadata("t1", &ep_hash, "b1", "dir/b.txt")
                .is_none()
        );
        assert!(
            cache
                .get_metadata("t1", &ep_hash, "b1", "other/c.txt")
                .is_some()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefix_scoped_authorization_blocks_sibling_prefixes() {
        let dir = temp_cache_dir("prefix-scope");
        let cache = TenantReadCache::new(VfsCacheConfig::new(&dir)).unwrap();
        let ep_hash = hash_endpoint("https://s3.example.com");

        let public_key = TenantChunkKey {
            tenant_id: "t1".into(),
            endpoint_hash: ep_hash.clone(),
            bucket: "shared-bucket".into(),
            object_key: "public/readme.txt".into(),
            etag: "e-pub".into(),
            chunk_idx: 0,
        };
        let secret_key = TenantChunkKey {
            object_key: "secret/keys.txt".into(),
            etag: "e-sec".into(),
            ..public_key.clone()
        };
        let sneaky_prefix_key = TenantChunkKey {
            object_key: "public2/leak.txt".into(),
            etag: "e-leak".into(),
            ..public_key.clone()
        };

        cache.put_chunk(&public_key, b"public-data").unwrap();
        cache.put_chunk(&secret_key, b"secret-data").unwrap();
        cache.put_chunk(&sneaky_prefix_key, b"leak-data").unwrap();

        cache.mark_prefix_scope_authorized("t1", &ep_hash, "shared-bucket", "public");

        assert_eq!(cache.get_chunk(&public_key, true).unwrap(), b"public-data");
        assert!(cache.get_chunk(&secret_key, true).is_none());
        assert!(cache.get_chunk(&sneaky_prefix_key, true).is_none());
        assert!(cache.is_prefix_scope_authorized("t1", &ep_hash, "shared-bucket", "public/a"));
        assert!(!cache.is_prefix_scope_authorized("t1", &ep_hash, "shared-bucket", "secret/a"));
        assert!(!cache.is_scope_authorized("t1", &ep_hash, "shared-bucket"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_chunk_file_cleans_lru_index_without_zombie_entries() {
        let dir = temp_cache_dir("missing-file-lru");
        let cache = TenantReadCache::new(VfsCacheConfig::new(&dir)).unwrap();
        let ep_hash = hash_endpoint("https://s3.example.com");
        cache.mark_scope_authorized("t1", &ep_hash, "b1");

        let k1 = TenantChunkKey {
            tenant_id: "t1".into(),
            endpoint_hash: ep_hash,
            bucket: "b1".into(),
            object_key: "file.bin".into(),
            etag: "e1".into(),
            chunk_idx: 0,
        };
        let path = cache.put_chunk(&k1, b"123456").unwrap();
        assert_eq!(cache.total_disk_bytes(), 6);

        // Simulate out-of-band file deletion on NVMe; subsequent read must clean
        // BOTH `chunks` and `lru_index` so zero zombie LRU entries remain.
        fs::remove_file(&path).unwrap();
        assert!(cache.get_chunk(&k1, true).is_none());
        assert_eq!(cache.total_disk_bytes(), 0);
        let guard = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(guard.chunks.is_empty());
        assert!(guard.lru_index.lru.is_empty());
        assert!(guard.lru_index.check_invariants().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_size_zero_is_clamped_and_metadata_cache_is_bounded() {
        let dir = temp_cache_dir("bounds");
        let mut cfg = VfsCacheConfig::new(&dir);
        cfg.chunk_size_bytes = 0;
        cfg.max_metadata_entries = 16;
        let cache = TenantReadCache::new(cfg).unwrap();
        assert_eq!(cache.chunk_size_bytes(), MIN_CACHE_CHUNK_BYTES);

        let ep_hash = hash_endpoint("https://s3.example.com");
        for i in 0..64_u32 {
            cache.put_metadata(
                "t1",
                &ep_hash,
                "b1",
                &format!("missing-{i}.txt"),
                CachedMetadata::Negative,
            );
        }
        let guard = cache.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            guard.metadata.len() <= 16,
            "metadata map must stay bounded at max_metadata_entries=16, got {}",
            guard.metadata.len()
        );
        drop(guard);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn indexed_lru_scales_sublinearly_at_10k_entries() {
        let mut lru = TenantChunkLruState::<String>::new(u64::MAX);
        let keys: Vec<String> = (0..10_000_u32).map(|i| format!("{i:064x}")).collect();
        let started = Instant::now();
        for key in &keys {
            let evicted = lru.put(key.clone(), 4096);
            assert_eq!(evicted.len(), 0);
        }
        for key in &keys {
            assert!(lru.touch(key));
        }
        let elapsed = started.elapsed();
        assert_eq!(lru.lru.len(), 10_000);
        assert_eq!(lru.total_disk_bytes, 10_000 * 4096);
        assert_eq!(lru.lru.front(), Some(&keys[0]));
        assert_eq!(lru.lru.back(), Some(&keys[9_999]));
        assert!(lru.check_invariants().is_ok());
        assert!(
            elapsed < Duration::from_secs(2),
            "10k put + 10k touch must complete far faster than O(N^2), took {elapsed:?}"
        );
        eprintln!(
            "[wave1-bench] TenantChunkLruState 10k put + 10k touch: {:.2} ms",
            elapsed.as_secs_f64() * 1000.0
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unified_metadata_lru_bounds_head_negative_and_list_pages_with_invalidation() {
        let dir = temp_cache_dir("unified-meta-lru");
        let mut cfg = VfsCacheConfig::new(&dir);
        cfg.max_metadata_entries = 4;
        let cache = TenantReadCache::new(cfg).unwrap();
        let ep_hash = hash_endpoint("https://s3.example.com");
        let ttl = Duration::from_secs(60);

        // Insert 2 HEAD entries, 1 negative 404 dentry, and 1 ListPage (fills cap = 4).
        cache.put_metadata(
            "t1",
            &ep_hash,
            "b1",
            "dir/a.txt",
            CachedMetadata::Object {
                size_bytes: 10,
                etag: "e1".into(),
                mtime_secs: 1,
            },
        );
        cache.put_metadata(
            "t1",
            &ep_hash,
            "b1",
            "dir/missing.txt",
            CachedMetadata::Negative,
        );
        cache.put_list_page(
            "t1",
            &ep_hash,
            "b1",
            "dir/",
            None,
            ListPage {
                objects: Vec::new(),
                common_prefixes: Vec::new(),
                next_continuation_token: Some("tok-1".into()),
            },
        );
        cache.put_list_page(
            "t1",
            &ep_hash,
            "b1",
            "dir/",
            Some("tok-1"),
            ListPage {
                objects: Vec::new(),
                common_prefixes: Vec::new(),
                next_continuation_token: None,
            },
        );
        assert_eq!(cache.metadata_entry_count(), 4);

        // Touch `dir/a.txt` so `dir/missing.txt` becomes the oldest untouched entry.
        assert!(
            cache
                .get_metadata_with_ttl("t1", &ep_hash, "b1", "dir/a.txt", ttl)
                .is_some()
        );

        // Inserting a 5th entry (another ListPage under `other/`) MUST evict `dir/missing.txt` (LRU).
        cache.put_list_page(
            "t1",
            &ep_hash,
            "b1",
            "other/",
            None,
            ListPage {
                objects: Vec::new(),
                common_prefixes: Vec::new(),
                next_continuation_token: None,
            },
        );
        assert_eq!(cache.metadata_entry_count(), 4);
        assert!(
            cache
                .get_metadata_with_ttl("t1", &ep_hash, "b1", "dir/missing.txt", ttl)
                .is_none()
        );
        assert!(
            cache
                .get_metadata_with_ttl("t1", &ep_hash, "b1", "dir/a.txt", ttl)
                .is_some()
        );

        // `invalidate_list_pages_for_prefix` clears both pages of `dir/` while leaving `other/` and `dir/a.txt`.
        let evicted_pages = cache.invalidate_list_pages_for_prefix("t1", &ep_hash, "b1", "dir/");
        assert_eq!(evicted_pages, 2);
        assert!(
            cache
                .get_list_page_with_ttl("t1", &ep_hash, "b1", "dir/", None, ttl)
                .is_none()
        );
        assert!(
            cache
                .get_list_page_with_ttl("t1", &ep_hash, "b1", "other/", None, ttl)
                .is_some()
        );
        assert!(
            cache
                .get_metadata_with_ttl("t1", &ep_hash, "b1", "dir/a.txt", ttl)
                .is_some()
        );

        // `invalidate_prefix` clears matching ListPages as well.
        let (evicted_meta, _) = cache.invalidate_prefix("t1", &ep_hash, "b1", Some("other/"));
        assert_eq!(evicted_meta, 1);
        assert!(
            cache
                .get_list_page_with_ttl("t1", &ep_hash, "b1", "other/", None, ttl)
                .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
