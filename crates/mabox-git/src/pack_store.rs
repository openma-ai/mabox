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
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use mabox_core::NvmeCacheDomain;
pub use mabox_core::cache::{
    FrequencySketch, SharedNvmeCacheBudget, hrw_chunk_score, hrw_score, rank_cache_nodes_hrw,
};
pub use mabox_storage::{
    CdnReadConfig, CdnReadThroughObjectStore, FilesystemObjectStore, GcsObjectStore, ObjectStore,
    OssBdpPolicy, OssBdpSnapshot, OssBdpTelemetry, PackCompactionDecision, PackCompactionPolicy,
    PackTtlCohort, S3ObjectStore, StorageError, evaluate_pack_compaction,
};
use serde::{Deserialize, Serialize};

use crate::domain::sha256_hex;
use crate::mabox_api::BoxFuture;

static TEMP_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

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
/// (`git/packs/<sha256>.pack`, `git/packs/ephemeral/<sha256>.pack`, or
/// `git/packs/session/<sha256>.pack`), if present.
#[must_use]
pub fn extract_pack_sha256(key: &str) -> Option<&str> {
    let rest = key.strip_prefix("git/packs/")?;
    let rest = rest
        .strip_prefix("ephemeral/")
        .or_else(|| rest.strip_prefix("session/"))
        .or_else(|| rest.strip_prefix("long-lived/"))
        .unwrap_or(rest);
    let hex = rest.strip_suffix(".pack")?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex)
    } else {
        None
    }
}

/// Canonical CAS key for an immutable long-lived packfile (`git/packs/<sha256>.pack`).
#[must_use]
pub fn canonical_pack_key(sha256: &str) -> String {
    canonical_pack_key_for_cohort(sha256, PackTtlCohort::LongLived)
}

/// Canonical CAS key for an immutable packfile scoped to an ADR-021 generational
/// [`PackTtlCohort`] (`Ephemeral1h` → `git/packs/ephemeral/<sha256>.pack`,
/// `Session24h` → `git/packs/session/<sha256>.pack`, `LongLived` → `git/packs/<sha256>.pack`).
#[must_use]
pub fn canonical_pack_key_for_cohort(sha256: &str, cohort: PackTtlCohort) -> String {
    match cohort {
        PackTtlCohort::LongLived => format!("{GIT_PACK_KEY_PREFIX}/{sha256}.pack"),
        PackTtlCohort::Session24h => format!("{GIT_PACK_KEY_PREFIX}/session/{sha256}.pack"),
        PackTtlCohort::Ephemeral1h => format!("{GIT_PACK_KEY_PREFIX}/ephemeral/{sha256}.pack"),
    }
}

/// Infers the generational [`PackTtlCohort`] from a canonical pack CAS key.
#[must_use]
pub fn pack_cohort_from_key(key: &str) -> PackTtlCohort {
    let stripped = key.strip_prefix("cas://").unwrap_or(key);
    if stripped.starts_with("git/packs/ephemeral/") {
        PackTtlCohort::Ephemeral1h
    } else if stripped.starts_with("git/packs/session/") {
        PackTtlCohort::Session24h
    } else {
        PackTtlCohort::LongLived
    }
}

/// Pluggable object storage backend for immutable packs (`git/packs/...`).
pub trait ObjectCasStore: Send + Sync {
    /// Stores an immutable object under `key` (idempotent if already present).
    fn put_object(&self, key: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), PackStoreError>>;

    /// Reads raw bytes for `key`.
    fn get_object(&self, key: &str) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>>;

    /// Reads `length` bytes starting at `offset` from immutable object `key`
    /// without downloading the full packfile when supported by the backend.
    fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let full = self.get_object(&key_owned).await?;
            slice_checked(&full, offset, length, &key_owned)
        })
    }

    /// Checks whether `key` exists in object storage.
    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>>;

    /// Deletes a batch of immutable objects (used by safe generational GC /
    /// compaction after grace window expiry).
    fn delete_batch(&self, keys: &[String]) -> BoxFuture<'_, Result<usize, PackStoreError>> {
        let _ = keys;
        Box::pin(async { Ok(0) })
    }
}

fn slice_checked(
    bytes: &[u8],
    offset: u64,
    length: u64,
    key: &str,
) -> Result<Vec<u8>, PackStoreError> {
    let start = usize::try_from(offset)
        .map_err(|_| PackStoreError::Io(format!("range offset overflow for {key}")))?;
    let len = usize::try_from(length)
        .map_err(|_| PackStoreError::Io(format!("range length overflow for {key}")))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| PackStoreError::Io(format!("range end overflow for {key}")))?;
    let slice = bytes.get(start..end).ok_or_else(|| {
        PackStoreError::Io(format!(
            "range [{start}..{end}) exceeds object length {} for {key}",
            bytes.len()
        ))
    })?;
    Ok(slice.to_vec())
}

/// In-memory [`ObjectCasStore`] for deterministic unit and concurrency tests.
#[derive(Default)]
pub struct InMemoryObjectCasStore {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    remote_gets: AtomicU64,
    remote_range_gets: AtomicU64,
    remote_puts: AtomicU64,
}

impl InMemoryObjectCasStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns total remote full `get_object` calls served (for verifying hot-cache / Range-GET bypass).
    #[must_use]
    pub fn remote_get_count(&self) -> u64 {
        self.remote_gets.load(Ordering::Relaxed)
    }

    /// Returns total remote `get_range` calls served.
    #[must_use]
    pub fn remote_range_get_count(&self) -> u64 {
        self.remote_range_gets.load(Ordering::Relaxed)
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

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            validate_cas_key(&key_owned)?;
            self.remote_range_gets.fetch_add(1, Ordering::Relaxed);
            let guard = self
                .objects
                .lock()
                .map_err(|_| PackStoreError::Io("in-memory object store poisoned".to_owned()))?;
            let bytes = guard
                .get(&key_owned)
                .ok_or_else(|| PackStoreError::NotFound(key_owned.clone()))?;
            slice_checked(bytes, offset, length, &key_owned)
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

    fn delete_batch(&self, keys: &[String]) -> BoxFuture<'_, Result<usize, PackStoreError>> {
        let keys_owned = keys.to_vec();
        Box::pin(async move {
            let mut guard = self
                .objects
                .lock()
                .map_err(|_| PackStoreError::Io("in-memory object store poisoned".to_owned()))?;
            let mut removed = 0_usize;
            for k in &keys_owned {
                if guard.remove(k).is_some() {
                    removed += 1;
                }
            }
            Ok(removed)
        })
    }
}

/// Unidirectional adapter running `mabox-git` pack storage directly over any
/// [`mabox_storage::ObjectStore`] (`FilesystemObjectStore`, `S3ObjectStore`,
/// `GcsObjectStore`, or `CdnReadThroughObjectStore`), inheriting ADR-021
/// verified `Range-GET`, SigV4/GCS auth, CDN read-through, and 1,000-key batch
/// deletion with zero core kernel coupling.
pub struct MaboxStorageObjectCasStore {
    inner: Arc<dyn ObjectStore>,
    prefix: String,
    staging_dir: PathBuf,
}

impl MaboxStorageObjectCasStore {
    /// Wraps any [`mabox_storage::ObjectStore`] with an optional key prefix.
    #[must_use]
    pub fn new(inner: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Self {
        let staging_dir = std::env::temp_dir().join("mabox-git-storage-stage");
        Self {
            inner,
            prefix: prefix.into().trim_matches('/').to_owned(),
            staging_dir,
        }
    }

    /// Creates a local fast [`FilesystemObjectStore`]-backed store at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::Io`] if creating `root` fails.
    pub fn local_fs(root: impl AsRef<Path>) -> Result<Self, PackStoreError> {
        let root_buf = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_buf)
            .map_err(|e| PackStoreError::Io(format!("{}: {e}", root_buf.display())))?;
        let store = Arc::new(FilesystemObjectStore::new_local_fast(&root_buf));
        let mut adapter = Self::new(store, "");
        adapter.staging_dir = root_buf.join(".stage");
        Ok(adapter)
    }

    /// Creates a production S3-compatible [`S3ObjectStore`] adapter (real AWS
    /// `SigV4`, R2, Alibaba OSS, `MinIO`, S3 Express One Zone, multipart, Range-GET,
    /// and 1,000-key `DeleteObjects`), optionally accelerated by Edge CDN
    /// Read-Through when `cdn_base_url` is provided.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::Remote`] if initializing [`S3ObjectStore`] fails.
    #[allow(clippy::too_many_arguments)]
    pub fn s3(
        endpoint: &str,
        bucket: &str,
        region: &str,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        session_token: Option<&str>,
        prefix: impl Into<String>,
        cdn_base_url: Option<&str>,
    ) -> Result<Self, PackStoreError> {
        let store = S3ObjectStore::new(
            endpoint,
            bucket,
            region,
            access_key,
            secret_key,
            session_token,
        )
        .map_err(|e| PackStoreError::Remote(e.to_string()))?;
        if let Some(cdn) = cdn_base_url.filter(|u| !u.trim().is_empty()) {
            Ok(Self::with_cdn_read_through(store, cdn, prefix))
        } else {
            Ok(Self::new(Arc::new(store), prefix))
        }
    }

    /// Creates a native Google Cloud Storage [`GcsObjectStore`] adapter using
    /// ADC, optionally accelerated by Edge CDN Read-Through when `cdn_base_url`
    /// is provided.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::Remote`] if initializing [`GcsObjectStore`] fails.
    pub fn gcs(
        endpoint: &str,
        bucket: &str,
        prefix: impl Into<String>,
        cdn_base_url: Option<&str>,
    ) -> Result<Self, PackStoreError> {
        let store = GcsObjectStore::new(endpoint, bucket)
            .map_err(|e| PackStoreError::Remote(e.to_string()))?;
        if let Some(cdn) = cdn_base_url.filter(|u| !u.trim().is_empty()) {
            Ok(Self::with_cdn_read_through(store, cdn, prefix))
        } else {
            Ok(Self::new(Arc::new(store), prefix))
        }
    }

    /// Wraps any authoritative [`ObjectStore`] with ADR-021 read-only Edge CDN
    /// Read-Through acceleration (e.g., Cloudflare R2 Custom Domain).
    #[must_use]
    pub fn with_cdn_read_through<S: ObjectStore + 'static>(
        inner: S,
        cdn_base_url: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        let cdn = CdnReadThroughObjectStore::new(inner, CdnReadConfig::new(cdn_base_url));
        Self::new(Arc::new(cdn), prefix)
    }

    fn scoped_key(&self, key: &str) -> Result<String, PackStoreError> {
        let clean = validate_cas_key(key)?;
        if self.prefix.is_empty() {
            Ok(clean.to_owned())
        } else {
            Ok(format!("{}/{clean}", self.prefix))
        }
    }
}

fn map_storage_error(key: &str, err: StorageError) -> PackStoreError {
    match err {
        StorageError::ObjectNotFound(_) => PackStoreError::NotFound(key.to_owned()),
        StorageError::Io(e) => PackStoreError::Io(e.to_string()),
        other => PackStoreError::Remote(other.to_string()),
    }
}

impl ObjectCasStore for MaboxStorageObjectCasStore {
    fn put_object(&self, key: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), PackStoreError>> {
        let key_owned = key.to_owned();
        let scoped = self.scoped_key(&key_owned);
        let inner = Arc::clone(&self.inner);
        let staging_dir = self.staging_dir.clone();
        Box::pin(async move {
            let scoped_key = scoped?;
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(&staging_dir)
                    .map_err(|e| PackStoreError::Io(e.to_string()))?;
                let seq = TEMP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp = staging_dir.join(format!("put-{}-{seq}.tmp", std::process::id()));
                let write_res = std::fs::write(&tmp, &bytes)
                    .map_err(|e| PackStoreError::Io(e.to_string()))
                    .and_then(|()| {
                        inner
                            .put_raw_if_absent(&scoped_key, &tmp)
                            .map(|_| ())
                            .map_err(|e| map_storage_error(&key_owned, e))
                    });
                let _ = std::fs::remove_file(&tmp);
                write_res
            })
            .await
            .map_err(|e| PackStoreError::Io(format!("storage put task failed: {e}")))?
        })
    }

    fn get_object(&self, key: &str) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        let scoped = self.scoped_key(&key_owned);
        let inner = Arc::clone(&self.inner);
        let staging_dir = self.staging_dir.clone();
        Box::pin(async move {
            let scoped_key = scoped?;
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(&staging_dir)
                    .map_err(|e| PackStoreError::Io(e.to_string()))?;
                let seq = TEMP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp = staging_dir.join(format!("get-{}-{seq}.tmp", std::process::id()));
                let res = inner
                    .get(&scoped_key, &tmp)
                    .map_err(|e| map_storage_error(&key_owned, e))
                    .and_then(|_| {
                        std::fs::read(&tmp).map_err(|e| PackStoreError::Io(e.to_string()))
                    });
                let _ = std::fs::remove_file(&tmp);
                res
            })
            .await
            .map_err(|e| PackStoreError::Io(format!("storage get task failed: {e}")))?
        })
    }

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        let scoped = self.scoped_key(&key_owned);
        let inner = Arc::clone(&self.inner);
        let staging_dir = self.staging_dir.clone();
        Box::pin(async move {
            let scoped_key = scoped?;
            tokio::task::spawn_blocking(move || {
                if inner.supports_range_get() {
                    return inner
                        .get_range(&scoped_key, offset, length)
                        .map_err(|e| map_storage_error(&key_owned, e));
                }
                std::fs::create_dir_all(&staging_dir)
                    .map_err(|e| PackStoreError::Io(e.to_string()))?;
                let seq = TEMP_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp = staging_dir.join(format!("rng-{}-{seq}.tmp", std::process::id()));
                let res = inner
                    .get(&scoped_key, &tmp)
                    .map_err(|e| map_storage_error(&key_owned, e))
                    .and_then(|_| {
                        std::fs::read(&tmp)
                            .map_err(|e| PackStoreError::Io(e.to_string()))
                            .and_then(|full| slice_checked(&full, offset, length, &key_owned))
                    });
                let _ = std::fs::remove_file(&tmp);
                res
            })
            .await
            .map_err(|e| PackStoreError::Io(format!("storage get_range task failed: {e}")))?
        })
    }

    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>> {
        let key_owned = key.to_owned();
        let scoped = self.scoped_key(&key_owned);
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let scoped_key = scoped?;
            tokio::task::spawn_blocking(move || {
                inner
                    .contains(&scoped_key)
                    .map_err(|e| map_storage_error(&key_owned, e))
            })
            .await
            .map_err(|e| PackStoreError::Io(format!("storage exists task failed: {e}")))?
        })
    }

    fn delete_batch(&self, keys: &[String]) -> BoxFuture<'_, Result<usize, PackStoreError>> {
        let scoped_res: Result<Vec<String>, PackStoreError> =
            keys.iter().map(|k| self.scoped_key(k)).collect();
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let scoped_keys = scoped_res?;
            if scoped_keys.is_empty() {
                return Ok(0);
            }
            tokio::task::spawn_blocking(move || {
                inner
                    .delete_batch(&scoped_keys)
                    .map_err(|e| PackStoreError::Remote(e.to_string()))
            })
            .await
            .map_err(|e| PackStoreError::Io(format!("storage delete_batch task failed: {e}")))?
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

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let path = self.resolve_path(&key_owned)?;
            if !path.is_file() {
                return Err(PackStoreError::NotFound(key_owned));
            }
            read_file_range(&path, offset, length)
        })
    }

    fn exists(&self, key: &str) -> BoxFuture<'_, Result<bool, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            let path = self.resolve_path(&key_owned)?;
            Ok(path.is_file())
        })
    }

    fn delete_batch(&self, keys: &[String]) -> BoxFuture<'_, Result<usize, PackStoreError>> {
        let keys_owned = keys.to_vec();
        Box::pin(async move {
            let mut deleted = 0_usize;
            for k in &keys_owned {
                let path = self.resolve_path(k)?;
                if path.is_file() {
                    std::fs::remove_file(&path)
                        .map_err(|e| PackStoreError::Io(format!("{}: {e}", path.display())))?;
                    deleted += 1;
                }
            }
            Ok(deleted)
        })
    }
}

fn read_file_range(path: &Path, offset: u64, length: u64) -> Result<Vec<u8>, PackStoreError> {
    let mut file =
        File::open(path).map_err(|e| PackStoreError::Io(format!("{}: {e}", path.display())))?;
    let expected = usize::try_from(length)
        .map_err(|_| PackStoreError::Io(format!("range length overflow for {}", path.display())))?;
    let mut buf = vec![0_u8; expected];
    if expected > 0 {
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| PackStoreError::Io(format!("{}: {e}", path.display())))?;
        file.read_exact(&mut buf)
            .map_err(|e| PackStoreError::Io(format!("{}: {e}", path.display())))?;
    }
    Ok(buf)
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

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> BoxFuture<'_, Result<Vec<u8>, PackStoreError>> {
        let key_owned = key.to_owned();
        Box::pin(async move {
            if length == 0 {
                return Ok(Vec::new());
            }
            let end_inclusive = offset
                .checked_add(length)
                .and_then(|end| end.checked_sub(1))
                .ok_or_else(|| PackStoreError::Io(format!("range overflow for {key_owned}")))?;
            let url = self.object_url(&key_owned)?;
            let mut req = self
                .http
                .get(&url)
                .header("range", format!("bytes={offset}-{end_inclusive}"));
            if let Some(tok) = &self.bearer_token {
                req = req.header("authorization", format!("Bearer {tok}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| PackStoreError::Remote(format!("Range GET {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            if status == 404 {
                return Err(PackStoreError::NotFound(key_owned));
            }
            if status != 206 && !(200..300).contains(&status) {
                return Err(PackStoreError::Remote(format!(
                    "Range GET {url} returned HTTP {status}"
                )));
            }
            let bytes = resp.bytes().await.map_err(|e| {
                PackStoreError::Remote(format!("read {url} range body failed: {e}"))
            })?;
            if status == 200 {
                slice_checked(&bytes, offset, length, &key_owned)
            } else {
                Ok(bytes.to_vec())
            }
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

/// Minimum `FrequencySketch` counter required on an LRU victim before
/// W-TinyLFU scan resistance rejects a cold one-hit candidate from evicting it.
const TINYLFU_HOT_VICTIM_MIN_FREQ: u8 = 3;

/// Snapshot metrics for the evictable CHBL + W-TinyLFU `NVMe` hot pack cache.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HotCacheStats {
    pub max_bytes: u64,
    pub used_bytes: u64,
    pub cached_entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    /// Cold scan candidates rejected by `mabox_core::cache::FrequencySketch`
    /// W-TinyLFU admission control to protect hot resident packs.
    #[serde(default)]
    pub rejected_admissions: u64,
}

#[derive(Clone, Debug)]
struct CachedPackEntry {
    size_bytes: u64,
    last_access_seq: u64,
    /// Present when backed by memory (no disk cache dir configured).
    in_memory_bytes: Option<Vec<u8>>,
}

struct ChblCacheState {
    entries: BTreeMap<String, CachedPackEntry>,
    used_bytes: u64,
    access_seq: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    rejected_admissions: u64,
    sketch: FrequencySketch,
}

impl Default for ChblCacheState {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            used_bytes: 0,
            access_seq: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            rejected_admissions: 0,
            sketch: FrequencySketch::new(1024),
        }
    }
}

/// Bounded W-TinyLFU / HRW evictable hot pack cache (RFC-0003 §4.1 & §5) backed
/// by `mabox_core::cache::{FrequencySketch, rank_cache_nodes_hrw, SharedNvmeCacheBudget}`.
///
/// Cold repositories occupy strictly **0 B** of local cache until read; evicted
/// packs are removed from local disk immediately so `used_bytes <= max_bytes`
/// holds as a hard invariant, while hot resident packs resist cold full-clone scans.
pub struct ChblPackCache {
    cache_dir: Option<PathBuf>,
    max_bytes: u64,
    shared_budget: Option<Arc<SharedNvmeCacheBudget>>,
    state: Mutex<ChblCacheState>,
}

impl ChblPackCache {
    /// Creates an in-memory bounded hot pack cache (ideal for tests).
    #[must_use]
    pub fn in_memory(max_bytes: u64) -> Self {
        Self {
            cache_dir: None,
            max_bytes,
            shared_budget: None,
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
            shared_budget: None,
            state: Mutex::new(ChblCacheState::default()),
        })
    }

    /// Attaches a host-wide [`SharedNvmeCacheBudget`] (`mabox-core::cache`) so
    /// pack cache usage coordinates cleanly with sandbox & VFS `NVMe` domains.
    #[must_use]
    pub fn with_shared_nvme_budget(mut self, budget: Arc<SharedNvmeCacheBudget>) -> Self {
        self.shared_budget = Some(budget);
        self
    }

    /// Highest-Random-Weight (Rendezvous Hashing) deterministic shard assignment
    /// for `repo_id` across `node_count` cache nodes via `mabox_core::cache::hrw_score`.
    #[must_use]
    pub fn chbl_shard_for_repo(repo_id: &str, node_count: usize) -> usize {
        if node_count <= 1 {
            return 0;
        }
        (0..node_count)
            .max_by_key(|&idx| hrw_score(repo_id, &format!("node-{idx}")))
            .unwrap_or(0)
    }

    /// Ranks cache node identifiers in deterministic descending Rendezvous (HRW)
    /// order for `repo_id` using `mabox_core::cache::rank_cache_nodes_hrw`.
    #[must_use]
    pub fn rank_nodes_for_repo<'a>(repo_id: &str, node_ids: &'a [String]) -> Vec<&'a String> {
        rank_cache_nodes_hrw(repo_id, 0, node_ids, String::as_str)
    }

    /// Attempts to read a cached pack by CAS key. Updates W-TinyLFU frequency
    /// sketch (on both hit and miss) and LRU recency on hit.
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
        guard.sketch.record(clean);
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
                self.sync_shared_budget(guard.used_bytes);
            }
            guard.misses += 1;
            Ok(None)
        }
    }

    /// Attempts to read a byte range `[offset, offset + length)` directly from a
    /// cached pack without reading the full packfile into memory.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::InvalidKey`] if `key` is malformed or I/O fails.
    pub fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: u64,
    ) -> Result<Option<Vec<u8>>, PackStoreError> {
        let clean = validate_cas_key(key)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PackStoreError::Io("CHBL cache mutex poisoned".to_owned()))?;
        guard.sketch.record(clean);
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
            return slice_checked(&mem, offset, length, clean).map(Some);
        }
        let Some(dir) = &self.cache_dir else {
            guard.misses += 1;
            return Ok(None);
        };
        let path = Self::disk_path(dir, clean);
        if let Ok(slice) = read_file_range(&path, offset, length) {
            guard.hits += 1;
            Ok(Some(slice))
        } else {
            if let Some(removed) = guard.entries.remove(clean) {
                guard.used_bytes = guard.used_bytes.saturating_sub(removed.size_bytes);
                self.sync_shared_budget(guard.used_bytes);
            }
            guard.misses += 1;
            Ok(None)
        }
    }

    /// Removes `key` from the local hot cache and deletes its disk copy if present.
    pub fn remove(&self, key: &str) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(removed) = guard.entries.remove(key)
        {
            guard.used_bytes = guard.used_bytes.saturating_sub(removed.size_bytes);
            if let Some(dir) = &self.cache_dir {
                let _ = std::fs::remove_file(Self::disk_path(dir, key));
            }
            self.sync_shared_budget(guard.used_bytes);
        }
    }

    /// Evicts up to `target_free_bytes` least-recently-used cached packs (used by
    /// host-wide [`SharedNvmeCacheBudget`] reclaim callbacks) and returns the
    /// authoritative remaining cached byte usage.
    #[must_use]
    pub fn evict_bytes(&self, target_free_bytes: u64) -> u64 {
        let Ok(mut guard) = self.state.lock() else {
            return 0;
        };
        let mut freed = 0_u64;
        while freed < target_free_bytes {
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
                freed = freed.saturating_add(removed.size_bytes);
                if let Some(dir) = &self.cache_dir {
                    let _ = std::fs::remove_file(Self::disk_path(dir, &victim_key));
                }
            }
        }
        self.sync_shared_budget(guard.used_bytes);
        guard.used_bytes
    }

    /// Inserts a verified pack into the bounded hot cache with W-TinyLFU
    /// scan-resistant admission control (`mabox_core::cache::FrequencySketch`),
    /// evicting LRU entries until `used_bytes + bytes.len() <= effective_max_bytes`.
    ///
    /// Packs larger than `effective_max_bytes` or cold scan candidates rejected
    /// by W-TinyLFU bypass local cache cleanly so hot repos stay resident.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError`] if `key` is invalid or disk I/O fails.
    pub fn put(&self, key: &str, bytes: &[u8]) -> Result<bool, PackStoreError> {
        let clean = validate_cas_key(key)?;
        let size_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let effective_max = self.effective_max_bytes();
        if effective_max == 0 || size_bytes > effective_max {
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

        // W-TinyLFU scan-resistance gate: if inserting `clean` requires evicting a
        // genuinely hot resident pack (`victim_freq >= 3 && victim_freq > candidate_freq`),
        // reject the cold one-hit candidate instead of trashing the working set!
        if guard.used_bytes.saturating_add(size_bytes) > effective_max {
            let candidate_freq = guard.sketch.estimate(clean);
            if let Some(victim_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_access_seq)
                .map(|(k, _)| k.as_str())
            {
                let victim_freq = guard.sketch.estimate(victim_key);
                if victim_freq >= TINYLFU_HOT_VICTIM_MIN_FREQ && victim_freq > candidate_freq {
                    guard.rejected_admissions += 1;
                    return Ok(false);
                }
            }
        }

        // Evict least-recently-used entries until we fit within `effective_max`.
        while guard.used_bytes.saturating_add(size_bytes) > effective_max {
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
        self.sync_shared_budget(guard.used_bytes);
        Ok(true)
    }

    fn effective_max_bytes(&self) -> u64 {
        match &self.shared_budget {
            Some(budget) => self
                .max_bytes
                .min(budget.effective_limit_for(NvmeCacheDomain::LayerStore)),
            None => self.max_bytes,
        }
    }

    fn sync_shared_budget(&self, used_bytes: u64) {
        if let Some(budget) = &self.shared_budget {
            budget.set_usage_only(NvmeCacheDomain::LayerStore, used_bytes);
        }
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
                rejected_admissions: g.rejected_admissions,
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

/// Cloud-native immutable Git pack store pairing [`ObjectCasStore`] (including
/// [`MaboxStorageObjectCasStore`] over ADR-021 `mabox-storage`), a bounded
/// evictable [`ChblPackCache`], and live [`OssBdpTelemetry`].
pub struct PackStore {
    cas: Arc<dyn ObjectCasStore>,
    hot_cache: Arc<ChblPackCache>,
    bdp: Arc<OssBdpTelemetry>,
    full_reads: AtomicU64,
    range_reads: AtomicU64,
}

impl PackStore {
    /// Creates a new [`PackStore`].
    #[must_use]
    pub fn new(cas: Arc<dyn ObjectCasStore>, hot_cache: Arc<ChblPackCache>) -> Self {
        Self {
            cas,
            hot_cache,
            bdp: Arc::new(OssBdpTelemetry::new()),
            full_reads: AtomicU64::new(0),
            range_reads: AtomicU64::new(0),
        }
    }

    /// Creates a [`PackStore`] backed directly by any [`mabox_storage::ObjectStore`]
    /// (`FilesystemObjectStore`, `S3ObjectStore`, `GcsObjectStore`, or
    /// `CdnReadThroughObjectStore`) with ADR-021 BDP telemetry enabled.
    #[must_use]
    pub fn with_mabox_storage(
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        hot_cache: Arc<ChblPackCache>,
    ) -> Self {
        Self::new(
            Arc::new(MaboxStorageObjectCasStore::new(store, prefix)),
            hot_cache,
        )
    }

    /// Creates an in-memory [`PackStore`] suitable for tests and ephemeral dev runs.
    #[must_use]
    pub fn in_memory(max_cache_bytes: u64) -> Self {
        Self::new(
            Arc::new(InMemoryObjectCasStore::new()),
            Arc::new(ChblPackCache::in_memory(max_cache_bytes)),
        )
    }

    /// Stores an immutable long-lived packfile under `git/packs/<sha256>.pack` in object CAS.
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
        self.put_pack_with_cohort(pack_bytes, PackTtlCohort::LongLived, warm_hot_cache)
            .await
    }

    /// Stores an immutable packfile under an ADR-021 generational [`PackTtlCohort`]
    /// prefix (`ephemeral/`, `session/`, or canonical `long-lived` `git/packs/`).
    ///
    /// Separating short-lived Agent exploration attempts (`Ephemeral1h`) from
    /// merged `main` packs (`LongLived`) eliminates GC pinning and allows `$0`
    /// bucket lifecycle expiration with zero compaction write amplification.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError`] if writing to CAS fails.
    pub async fn put_pack_with_cohort(
        &self,
        pack_bytes: &[u8],
        cohort: PackTtlCohort,
        warm_hot_cache: bool,
    ) -> Result<StoredPackMeta, PackStoreError> {
        let sha256 = sha256_hex(pack_bytes);
        let key = canonical_pack_key_for_cohort(&sha256, cohort);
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
    /// integrity verification and ADR-021 BDP transfer telemetry.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::NotFound`], [`PackStoreError::IntegrityMismatch`],
    /// or underlying I/O / remote errors.
    pub async fn get_pack(&self, pack_cas_ref: &str) -> Result<Vec<u8>, PackStoreError> {
        self.full_reads.fetch_add(1, Ordering::Relaxed);
        let key = normalize_pack_key(pack_cas_ref)?;
        if let Some(cached) = self.hot_cache.get(&key)? {
            verify_pack_digest(&key, &cached)?;
            return Ok(cached);
        }
        let started = Instant::now();
        let remote = self.cas.get_object(&key).await?;
        self.bdp.record_transfer(
            u64::try_from(remote.len()).unwrap_or(u64::MAX),
            started.elapsed(),
        );
        verify_pack_digest(&key, &remote)?;
        let _ = self.hot_cache.put(&key, &remote);
        Ok(remote)
    }

    /// Reads a single indexed byte range `[offset, offset + length)` directly
    /// from an immutable packfile via hot-cache `pread` or backend `Range-GET`,
    /// avoiding full-pack downloads and recording ADR-021 BDP telemetry.
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError::NotFound`] or underlying range read errors.
    pub async fn get_pack_range(
        &self,
        pack_cas_ref: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, PackStoreError> {
        self.range_reads.fetch_add(1, Ordering::Relaxed);
        let key = normalize_pack_key(pack_cas_ref)?;
        if let Some(slice) = self.hot_cache.get_range(&key, offset, length)? {
            return Ok(slice);
        }
        let started = Instant::now();
        let slice = self.cas.get_range(&key, offset, length).await?;
        self.bdp.record_transfer(
            u64::try_from(slice.len()).unwrap_or(u64::MAX),
            started.elapsed(),
        );
        Ok(slice)
    }

    /// Deletes a batch of superseded packfiles from both local hot cache and
    /// underlying object storage (using S3/R2 1,000-key `DeleteObjects` when
    /// backed by `mabox-storage`).
    ///
    /// # Errors
    ///
    /// Returns [`PackStoreError`] if key validation or backend deletion fails.
    pub async fn delete_packs(&self, pack_cas_refs: &[String]) -> Result<usize, PackStoreError> {
        let mut normalized = Vec::with_capacity(pack_cas_refs.len());
        for raw in pack_cas_refs {
            let key = normalize_pack_key(raw)?;
            self.hot_cache.remove(&key);
            normalized.push(key);
        }
        self.cas.delete_batch(&normalized).await
    }

    /// Returns a live ADR-021 [`OssBdpSnapshot`] measured from remote pack transfers.
    #[must_use]
    pub fn bdp_snapshot(&self) -> OssBdpSnapshot {
        self.bdp.snapshot()
    }

    /// Returns total full-pack `get_pack` calls executed through this store.
    #[must_use]
    pub fn full_read_count(&self) -> u64 {
        self.full_reads.load(Ordering::Relaxed)
    }

    /// Returns total indexed `get_pack_range` calls executed through this store.
    #[must_use]
    pub fn range_read_count(&self) -> u64 {
        self.range_reads.load(Ordering::Relaxed)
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
