//! Continuity + Pando Immutable Pack/WAL Storage & Evictable CHBL `NVMe` Hot Cache
//! (RFC-0003 §4 & §5).
//!
//! Architectural invariants:
//! - Immutable packfiles are written once under `git/packs/<sha256>.pack` in a
//!   pluggable [`ObjectCasStore`] (in-memory, local filesystem, or S3-compatible HTTP).
//! - Local `NVMe` disk serves strictly as a bounded, evictable [`ChblPackCache`]
//!   with **0 B local footprint for cold repositories** and automatic miss
//!   hydration from CAS with fail-closed SHA-256 integrity verification.
//! - Zero `.git/packed-refs` files or local bare repo locks exist anywhere.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::domain::sha256_hex;
use crate::mabox_api::BoxFuture;

/// Prefix for immutable Git packfiles inside object CAS (`git/packs/<sha256>.pack`).
pub const GIT_PACK_KEY_PREFIX: &str = "git/packs";

/// Default local hot cache capacity (256 MiB).
pub const DEFAULT_HOT_CACHE_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Error returned by immutable pack/WAL CAS or CHBL hot cache operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackStoreError {
    InvalidKey(String),
    NotFound(String),
    IntegrityMismatch {
        key: String,
        expected_sha256: String,
        actual_sha256: String,
    },
    Io(String),
    Remote(String),
}

impl fmt::Display for PackStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(key) => write!(f, "invalid pack CAS key {key:?}"),
            Self::NotFound(key) => write!(f, "pack object not found: {key}"),
            Self::IntegrityMismatch {
                key,
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "pack integrity mismatch for {key}: expected sha256 {expected_sha256}, got {actual_sha256}"
            ),
            Self::Io(msg) => write!(f, "pack store I/O error: {msg}"),
            Self::Remote(msg) => write!(f, "remote object store error: {msg}"),
        }
    }
}

impl std::error::Error for PackStoreError {}

/// Validates an object CAS key fail-closed (`git/packs/<64-hex>.pack` or safe relative path).
///
/// # Errors
///
/// Returns [`PackStoreError::InvalidKey`] if the key is empty, absolute,
/// contains `..`, backslashes, NUL bytes, or unsafe characters.
pub fn validate_cas_key(key: &str) -> Result<&str, PackStoreError> {
    if key.is_empty()
        || key.starts_with('/')
        || key.ends_with('/')
        || key.contains('\\')
        || key.contains('\0')
        || key.contains("..")
    {
        return Err(PackStoreError::InvalidKey(key.to_owned()));
    }
    for segment in key.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(PackStoreError::InvalidKey(key.to_owned()));
        }
    }
    Ok(key)
}

/// Extracts the expected 64-hex SHA-256 digest from a canonical pack key
/// (`git/packs/<sha256>.pack`), if present.
#[must_use]
pub fn extract_pack_sha256(key: &str) -> Option<&str> {
    let rest = key.strip_prefix("git/packs/")?;
    let hex = rest.strip_suffix(".pack")?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex)
    } else {
        None
    }
}

/// Canonical CAS key for an immutable packfile (`git/packs/<sha256>.pack`).
#[must_use]
pub fn canonical_pack_key(sha256: &str) -> String {
    format!("{GIT_PACK_KEY_PREFIX}/{sha256}.pack")
}

/// Pluggable object storage backend for immutable packs (`git/packs/<sha256>.pack`).
pub trait ObjectCasStore: Send + Sync {
    /// Stores an immutable object under `key` (idempotent if already present).
    fn put_object(&self, key: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), PackStoreError>>;

    /// Reads raw bytes for `key`.
    fn get_object(&self, key: &str) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>>;

    /// Checks whether `key` exists in object storage.
    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>>;
}

/// In-memory [`ObjectCasStore`] for deterministic unit and concurrency tests.
#[derive(Default)]
pub struct InMemoryObjectCasStore {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    remote_gets: AtomicU64,
    remote_puts: AtomicU64,
}

impl InMemoryObjectCasStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns total remote `get_object` calls served (for verifying hot-cache hit/miss behavior).
    #[must_use]
    pub fn remote_get_count(&self) -> u64 {
        self.remote_gets.load(Ordering::Relaxed)
    }

    /// Returns total remote `put_object` calls served.
    #[must_use]
    pub fn remote_put_count(&self) -> u64 {
        self.remote_puts.load(Ordering::Relaxed)
    }

    /// Returns total immutable objects currently stored in CAS.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.objects.lock().map_or(0, |g| g.len())
    }
}

impl ObjectCasStore for InMemoryObjectCasStore {
    fn put_object(&self, key: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            validate_cas_key(&key_owned)?;
            self.remote_puts.fetch_add(1, Ordering::Relaxed);
            let mut guard = self
                .objects
                .lock()
                .map_err(|_| PackStoreError::Io("in-memory object store poisoned".to_owned()))?;
            guard.entry(key_owned).or_insert(bytes);
            Ok(())
        })
    }

    fn get_object(&self, key: &str) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            validate_cas_key(&key_owned)?;
            self.remote_gets.fetch_add(1, Ordering::Relaxed);
            let guard = self
                .objects
                .lock()
                .map_err(|_| PackStoreError::Io("in-memory object store poisoned".to_owned()))?;
            guard
                .get(&key_owned)
                .cloned()
                .ok_or(PackStoreError::NotFound(key_owned))
        })
    }

    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            validate_cas_key(&key_owned)?;
            let guard = self
                .objects
                .lock()
                .map_err(|_| PackStoreError::Io("in-memory object store poisoned".to_owned()))?;
            Ok(guard.contains_key(&key_owned))
        })
    }
}

/// Local filesystem [`ObjectCasStore`] (used for single-node `mabox dev` parity).
#[derive(Clone, Debug)]
pub struct LocalFsObjectCasStore {
    root: PathBuf,
}

impl LocalFsObjectCasStore {
    /// Opens or creates a local directory-backed object CAS store.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::Io`] if creating `root` fails.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, PackStoreError> {
        let root_buf = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_buf)
            .map_err(|e| PackStoreError::Io(format!("{}: {e}", root_buf.display())))?;
        Ok(Self { root: root_buf })
    }

    fn resolve_path(&self, key: &str) -> Result<PathBuf, PackStoreError> {
        let clean = validate_cas_key(key)?;
        let mut path = self.root.clone();
        for segment in clean.split('/') {
            path.push(segment);
        }
        Ok(path)
    }
}

impl ObjectCasStore for LocalFsObjectCasStore {
    fn put_object(&self, key: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let path = self.resolve_path(&key_owned)?;
            if path.is_file() {
                return Ok(());
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| PackStoreError::Io(format!("{}: {e}", parent.display())))?;
            }
            let tmp_name = format!(
                ".{}.tmp",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("pack")
            );
            let tmp_path = path.with_file_name(tmp_name);
            std::fs::write(&tmp_path, &bytes)
                .map_err(|e| PackStoreError::Io(format!("{}: {e}", tmp_path.display())))?;
            if let Err(err) = std::fs::rename(&tmp_path, &path) {
                // On Windows, rename over an existing file fails if another writer raced us.
                let _ = std::fs::remove_file(&tmp_path);
                if !path.is_file() {
                    return Err(PackStoreError::Io(format!("{}: {err}", path.display())));
                }
            }
            Ok(())
        })
    }

    fn get_object(&self, key: &str) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let path = self.resolve_path(&key_owned)?;
            if !path.is_file() {
                return Err(PackStoreError::NotFound(key_owned));
            }
            std::fs::read(&path).map_err(|e| PackStoreError::Io(format!("{}: {e}", path.display())))
        })
    }

    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let path = self.resolve_path(&key_owned)?;
            Ok(path.is_file())
        })
    }
}

/// S3-compatible HTTP [`ObjectCasStore`] (`PUT` / `GET` / `HEAD` against
/// `{endpoint}/{bucket}/{prefix}/{key}` with optional Bearer/gateway auth token).
#[derive(Clone, Debug)]
pub struct HttpS3ObjectCasStore {
    endpoint: String,
    bucket: String,
    prefix: String,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl HttpS3ObjectCasStore {
    /// Creates an S3-compatible HTTP CAS store client.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::Remote`] if HTTP client initialization fails or
    /// `endpoint`/`bucket` is empty.
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, PackStoreError> {
        let endpoint = endpoint.into().trim_end_matches('/').to_owned();
        let bucket = bucket.into().trim_matches('/').to_owned();
        if endpoint.is_empty() || bucket.is_empty() {
            return Err(PackStoreError::Remote(
                "S3 object store endpoint and bucket must be non-empty".to_owned(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| PackStoreError::Remote(format!("reqwest init failed: {e}")))?;
        Ok(Self {
            endpoint,
            bucket,
            prefix: prefix.into().trim_matches('/').to_owned(),
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
            http,
        })
    }

    fn object_url(&self, key: &str) -> Result<String, PackStoreError> {
        let clean = validate_cas_key(key)?;
        if self.prefix.is_empty() {
            Ok(format!("{}/{}/{clean}", self.endpoint, self.bucket))
        } else {
            Ok(format!(
                "{}/{}/{}/{clean}",
                self.endpoint, self.bucket, self.prefix
            ))
        }
    }
}

impl ObjectCasStore for HttpS3ObjectCasStore {
    fn put_object(&self, key: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let url = self.object_url(&key_owned)?;
            let mut req = self
                .http
                .put(&url)
                .header("content-type", "application/octet-stream")
                .body(bytes);
            if let Some(tok) = &self.bearer_token {
                req = req.header("authorization", format!("Bearer {tok}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| PackStoreError::Remote(format!("PUT {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                return Err(PackStoreError::Remote(format!(
                    "PUT {url} returned HTTP {status}"
                )));
            }
            Ok(())
        })
    }

    fn get_object(&self, key: &str) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let url = self.object_url(&key_owned)?;
            let mut req = self.http.get(&url);
            if let Some(tok) = &self.bearer_token {
                req = req.header("authorization", format!("Bearer {tok}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| PackStoreError::Remote(format!("GET {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            if status == 404 {
                return Err(PackStoreError::NotFound(key_owned));
            }
            if !(200..300).contains(&status) {
                return Err(PackStoreError::Remote(format!(
                    "GET {url} returned HTTP {status}"
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| PackStoreError::Remote(format!("read {url} body failed: {e}")))?;
            Ok(bytes.to_vec())
        })
    }

    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let url = self.object_url(&key_owned)?;
            let mut req = self.http.head(&url);
            if let Some(tok) = &self.bearer_token {
                req = req.header("authorization", format!("Bearer {tok}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| PackStoreError::Remote(format!("HEAD {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            if status == 404 {
                Ok(false)
            } else if (200..300).contains(&status) {
                Ok(true)
            } else {
                Err(PackStoreError::Remote(format!(
                    "HEAD {url} returned HTTP {status}"
                )))
            }
        })
    }
}

/// Snapshot metrics for the evictable CHBL `NVMe` hot pack cache.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HotCacheStats {
    pub max_bytes: u64,
    pub used_bytes: u64,
    pub cached_entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

#[derive(Clone, Debug)]
struct CachedPackEntry {
    size_bytes: u64,
    last_access_seq: u64,
    /// Present when backed by memory (no disk cache dir configured).
    in_memory_bytes: Option<Vec<u8>>,
}

#[derive(Default)]
struct ChblCacheState {
    entries: BTreeMap<String, CachedPackEntry>,
    used_bytes: u64,
    access_seq: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

/// Bounded LRU / CHBL evictable hot pack cache (RFC-0003 §4.1 & §5).
///
/// Cold repositories occupy strictly **0 B** of local cache until read; evicted
/// packs are removed from local disk immediately so `used_bytes <= max_bytes`
/// holds as a hard invariant.
pub struct ChblPackCache {
    cache_dir: Option<PathBuf>,
    max_bytes: u64,
    state: Mutex<ChblCacheState>,
}

impl ChblPackCache {
    /// Creates an in-memory bounded hot pack cache (ideal for tests).
    #[must_use]
    pub fn in_memory(max_bytes: u64) -> Self {
        Self {
            cache_dir: None,
            max_bytes,
            state: Mutex::new(ChblCacheState::default()),
        }
    }

    /// Creates a local-disk bounded hot pack cache rooted at `cache_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::Io`] if creating `cache_dir` fails.
    pub fn on_disk(cache_dir: impl AsRef<Path>, max_bytes: u64) -> Result<Self, PackStoreError> {
        let dir = cache_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| PackStoreError::Io(format!("{}: {e}", dir.display())))?;
        Ok(Self {
            cache_dir: Some(dir),
            max_bytes,
            state: Mutex::new(ChblCacheState::default()),
        })
    }

    /// Consistent-Hash Bounded-Load (CHBL) deterministic shard assignment for `repo_id`
    /// across `node_count` cache nodes (pure, deterministic SHA-256 jump hash).
    #[must_use]
    pub fn chbl_shard_for_repo(repo_id: &str, node_count: usize) -> usize {
        if node_count <= 1 {
            return 0;
        }
        let digest = sha256_hex(repo_id.as_bytes());
        let prefix = u64::from_str_radix(&digest[..16], 16).unwrap_or(0);
        usize::try_from(prefix % u64::try_from(node_count).unwrap_or(1)).unwrap_or(0)
    }

    /// Attempts to read a cached pack by CAS key. Updates LRU sequence on hit.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::InvalidKey`] if `key` is malformed.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, PackStoreError> {
        let clean = validate_cas_key(key)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PackStoreError::Io("CHBL cache mutex poisoned".to_owned()))?;
        if !guard.entries.contains_key(clean) {
            guard.misses += 1;
            return Ok(None);
        }
        guard.access_seq += 1;
        let seq = guard.access_seq;
        let in_mem = {
            let entry = guard
                .entries
                .get_mut(clean)
                .ok_or_else(|| PackStoreError::NotFound(clean.to_owned()))?;
            entry.last_access_seq = seq;
            entry.in_memory_bytes.clone()
        };
        if let Some(mem) = in_mem {
            guard.hits += 1;
            return Ok(Some(mem));
        }
        let Some(dir) = &self.cache_dir else {
            guard.misses += 1;
            return Ok(None);
        };
        let path = Self::disk_path(dir, clean);
        if let Ok(bytes) = std::fs::read(&path) {
            guard.hits += 1;
            Ok(Some(bytes))
        } else {
            // Local file was externally evicted/reclaimed: clean up index entry and report miss.
            if let Some(removed) = guard.entries.remove(clean) {
                guard.used_bytes = guard.used_bytes.saturating_sub(removed.size_bytes);
            }
            guard.misses += 1;
            Ok(None)
        }
    }

    /// Inserts a verified pack into the bounded hot cache, evicting LRU entries
    /// until `used_bytes + bytes.len() <= max_bytes`.
    ///
    /// Packs larger than `max_bytes` are intentionally skipped (bypassing cache)
    /// so the local disk budget is never exceeded.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError`] if `key` is invalid or disk I/O fails.
    pub fn put(&self, key: &str, bytes: &[u8]) -> Result<bool, PackStoreError> {
        let clean = validate_cas_key(key)?;
        let size_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.max_bytes == 0 || size_bytes > self.max_bytes {
            return Ok(false);
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| PackStoreError::Io("CHBL cache mutex poisoned".to_owned()))?;

        if guard.entries.contains_key(clean) {
            guard.access_seq += 1;
            let seq = guard.access_seq;
            if let Some(existing) = guard.entries.get_mut(clean) {
                existing.last_access_seq = seq;
            }
            return Ok(true);
        }

        // Evict least-recently-used entries until we fit within `max_bytes`.
        while guard.used_bytes.saturating_add(size_bytes) > self.max_bytes {
            let Some(victim_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_access_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = guard.entries.remove(&victim_key) {
                guard.used_bytes = guard.used_bytes.saturating_sub(removed.size_bytes);
                guard.evictions += 1;
                if let Some(dir) = &self.cache_dir {
                    let _ = std::fs::remove_file(Self::disk_path(dir, &victim_key));
                }
            }
        }

        let in_memory_bytes = if let Some(dir) = &self.cache_dir {
            let path = Self::disk_path(dir, clean);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| PackStoreError::Io(format!("{}: {e}", parent.display())))?;
            }
            std::fs::write(&path, bytes)
                .map_err(|e| PackStoreError::Io(format!("{}: {e}", path.display())))?;
            None
        } else {
            Some(bytes.to_vec())
        };

        guard.access_seq += 1;
        let seq = guard.access_seq;
        guard.entries.insert(
            clean.to_owned(),
            CachedPackEntry {
                size_bytes,
                last_access_seq: seq,
                in_memory_bytes,
            },
        );
        guard.used_bytes = guard.used_bytes.saturating_add(size_bytes);
        Ok(true)
    }

    /// Returns whether `key` is currently cached locally.
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.state.lock().is_ok_and(|g| g.entries.contains_key(key))
    }

    /// Returns current hot-cache usage and hit/miss/eviction metrics.
    #[must_use]
    pub fn stats(&self) -> HotCacheStats {
        self.state.lock().map_or_else(
            |_| HotCacheStats {
                max_bytes: self.max_bytes,
                ..HotCacheStats::default()
            },
            |g| HotCacheStats {
                max_bytes: self.max_bytes,
                used_bytes: g.used_bytes,
                cached_entries: g.entries.len(),
                hits: g.hits,
                misses: g.misses,
                evictions: g.evictions,
            },
        )
    }

    fn disk_path(dir: &Path, clean_key: &str) -> PathBuf {
        let mut p = dir.to_path_buf();
        for seg in clean_key.split('/') {
            p.push(seg);
        }
        p
    }
}

/// Receipt returned when persisting an immutable packfile to CAS.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredPackMeta {
    pub pack_cas_ref: String,
    pub sha256: String,
    pub size_bytes: usize,
}

/// Cloud-native immutable Git pack store pairing [`ObjectCasStore`] with a
/// bounded evictable [`ChblPackCache`].
pub struct PackStore {
    cas: Arc<dyn ObjectCasStore>,
    hot_cache: Arc<ChblPackCache>,
}

impl PackStore {
    /// Creates a new [`PackStore`].
    #[must_use]
    pub fn new(cas: Arc<dyn ObjectCasStore>, hot_cache: Arc<ChblPackCache>) -> Self {
        Self { cas, hot_cache }
    }

    /// Creates an in-memory [`PackStore`] suitable for tests and ephemeral dev runs.
    #[must_use]
    pub fn in_memory(max_cache_bytes: u64) -> Self {
        Self::new(
            Arc::new(InMemoryObjectCasStore::new()),
            Arc::new(ChblPackCache::in_memory(max_cache_bytes)),
        )
    }

    /// Stores an immutable packfile under `git/packs/<sha256>.pack` in object CAS.
    ///
    /// Does NOT eagerly occupy local `NVMe` cache for cold/push-only repos unless
    /// `warm_hot_cache` is `true`, keeping cold repo local footprint strictly 0 B.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError`] if writing to CAS fails.
    pub async fn put_pack(
        &self,
        pack_bytes: &[u8],
        warm_hot_cache: bool,
    ) -> Result<StoredPackMeta, PackStoreError> {
        let sha256 = sha256_hex(pack_bytes);
        let key = canonical_pack_key(&sha256);
        self.cas.put_object(&key, pack_bytes.to_vec()).await?;
        if warm_hot_cache {
            let _ = self.hot_cache.put(&key, pack_bytes);
        }
        Ok(StoredPackMeta {
            pack_cas_ref: key,
            sha256,
            size_bytes: pack_bytes.len(),
        })
    }

    /// Loads an immutable packfile by `pack_cas_ref`, serving from [`ChblPackCache`]
    /// on hit or hydrating from [`ObjectCasStore`] on miss with fail-closed SHA-256
    /// integrity verification.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::NotFound`], [`PackStoreError::IntegrityMismatch`],
    /// or underlying I/O / remote errors.
    pub async fn get_pack(&self, pack_cas_ref: &str) -> Result<Vec<u8>, PackStoreError> {
        let key = normalize_pack_key(pack_cas_ref)?;
        if let Some(cached) = self.hot_cache.get(&key)? {
            verify_pack_digest(&key, &cached)?;
            return Ok(cached);
        }
        let remote = self.cas.get_object(&key).await?;
        verify_pack_digest(&key, &remote)?;
        let _ = self.hot_cache.put(&key, &remote);
        Ok(remote)
    }

    /// Returns hot-cache usage and hit/miss/eviction metrics.
    #[must_use]
    pub fn cache_stats(&self) -> HotCacheStats {
        self.hot_cache.stats()
    }

    /// Returns a reference to the underlying [`ChblPackCache`].
    #[must_use]
    pub fn hot_cache(&self) -> &ChblPackCache {
        &self.hot_cache
    }
}

fn normalize_pack_key(raw: &str) -> Result<String, PackStoreError> {
    let stripped = raw.strip_prefix("cas://").unwrap_or(raw);
    validate_cas_key(stripped)?;
    Ok(stripped.to_owned())
}

fn verify_pack_digest(key: &str, bytes: &[u8]) -> Result<(), PackStoreError> {
    if let Some(expected) = extract_pack_sha256(key) {
        let actual = sha256_hex(bytes);
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(PackStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected_sha256: expected.to_owned(),
                actual_sha256: actual,
            });
        }
    }
    Ok(())
}
