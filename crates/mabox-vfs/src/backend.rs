//! Object-store backend abstraction for `mabox-vfs` plus a deterministic,
//! fault-injectable [`InMemoryObjectStore`] for offline testing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::digest::{Context as Sha256Context, SHA256};
use serde::{Deserialize, Serialize};

use crate::VfsError;

/// Metadata for one object stored in an external object store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size_bytes: u64,
    pub etag: String,
    pub last_modified_unix_secs: u64,
}

/// One paginated directory/prefix listing response (`ListObjectsV2` semantics).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListPage {
    pub objects: Vec<ObjectMeta>,
    /// Virtual subdirectory prefixes returned by delimiter-grouped listing
    /// (including trailing `/`, e.g. `"prefix/subdir/"`).
    pub common_prefixes: Vec<String>,
    pub next_continuation_token: Option<String>,
}

/// Active multipart upload handle returned by [`VfsObjectStore::start_multipart`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultipartUploadHandle {
    pub key: String,
    pub upload_id: String,
}

/// Receipt for one uploaded multipart chunk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UploadedPart {
    pub part_number: u32,
    pub etag: String,
}

/// Unified object storage interface backing [`crate::MaboxVfsEngine`].
pub trait VfsObjectStore: Send + Sync {
    /// Stable identifier of the backing endpoint URL (used for tenant cache isolation).
    fn endpoint_id(&self) -> &str;

    /// Target bucket name.
    fn bucket_name(&self) -> &str;

    /// Returns `true` when this backend accesses a private bucket requiring
    /// explicit credential verification before serving cached chunks.
    fn requires_auth_gate(&self) -> bool {
        true
    }

    /// Optional immutable SHA-256 CAS blob digest backing `key`, when known
    /// (for example content-addressed pack blobs or immutable CAS objects).
    /// Enables `mabox-vfs` 256 KiB chunk cache misses to consult same-pool
    /// Peer CAS (`Local NVMe -> Same-Pool Peer NVMe -> OSS`).
    fn immutable_cas_digest(&self, _key: &str) -> Option<String> {
        None
    }

    /// Optional immutable local `NVMe` file path backing the complete object
    /// `key` (for example an unpacked content-addressed OCI layer file).
    ///
    /// When present, Linux 6.9+ `FUSE_PASSTHROUGH` attaches this backing file
    /// directly on first read-only open for arbitrary file sizes (0 user-space
    /// `FUSE_READ` calls).
    fn local_backing_path(&self, _key: &str) -> Option<PathBuf> {
        None
    }

    /// Verifies that the tenant's configured credentials can access this bucket/prefix.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PermissionDenied`] or [`VfsError::BackendIo`].
    fn verify_access(&self, prefix: &str) -> Result<(), VfsError>;

    /// Fetches object metadata via `HEAD`, returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`] or [`VfsError::PermissionDenied`].
    fn head_object(&self, key: &str) -> Result<Option<ObjectMeta>, VfsError>;

    /// Lists objects and virtual `CommonPrefixes` under `prefix` using `/` delimiter.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`] or [`VfsError::PermissionDenied`].
    fn list_prefix(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, VfsError>;

    /// Reads byte range `[offset, offset + len)` from `key`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] or [`VfsError::BackendIo`].
    fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ObjectMeta), VfsError>;

    /// Atomically writes a complete object (used for files <= multipart threshold).
    ///
    /// When `if_match` is `Some(etag)`, fails with [`VfsError::PreconditionFailed`]
    /// if the remote object's current `ETag` differs.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PreconditionFailed`] or [`VfsError::BackendIo`].
    fn put_object(
        &self,
        key: &str,
        data: &[u8],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError>;

    /// Initiates a streaming multipart upload for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`].
    fn start_multipart(&self, key: &str) -> Result<MultipartUploadHandle, VfsError>;

    /// Uploads one part (`1`-based `part_number`) to an in-flight multipart upload.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`].
    fn upload_part(
        &self,
        handle: &MultipartUploadHandle,
        part_number: u32,
        data: Vec<u8>,
    ) -> Result<UploadedPart, VfsError>;

    /// Finalizes a multipart upload, optionally checking `if_match`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PreconditionFailed`] or [`VfsError::BackendIo`].
    fn complete_multipart(
        &self,
        handle: &MultipartUploadHandle,
        parts: &[UploadedPart],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError>;

    /// Aborts an in-flight multipart upload and releases remote staging parts.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`].
    fn abort_multipart(&self, handle: &MultipartUploadHandle) -> Result<(), VfsError>;

    /// Server-side copies `src_key` to `dst_key`, optionally enforcing `if_match` on `dst_key`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::PreconditionFailed`], or [`VfsError::BackendIo`].
    fn copy_object(
        &self,
        src_key: &str,
        dst_key: &str,
        if_match_dst: Option<&str>,
    ) -> Result<ObjectMeta, VfsError>;

    /// Deletes `key`, optionally enforcing `if_match`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PreconditionFailed`] or [`VfsError::BackendIo`].
    fn delete_object(&self, key: &str, if_match: Option<&str>) -> Result<(), VfsError>;
}

/// Telemetry counters exposed by [`InMemoryObjectStore`] for test assertions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InMemoryStoreStats {
    pub verify_calls: u64,
    pub head_calls: u64,
    pub list_calls: u64,
    pub get_range_calls: u64,
    pub put_calls: u64,
    pub multipart_starts: u64,
    pub multipart_parts: u64,
    pub multipart_completes: u64,
    pub multipart_aborts: u64,
    pub copy_calls: u64,
    pub delete_calls: u64,
    pub total_uploaded_bytes: u64,
}

#[derive(Clone, Debug)]
struct StoredObject {
    data: Vec<u8>,
    etag: String,
    mtime_secs: u64,
    cas_digest: Option<String>,
}

type MultipartPartsMap = BTreeMap<u32, (String, Vec<u8>)>;
type ActiveMultipartMap = HashMap<String, (String, MultipartPartsMap)>;

#[derive(Debug, Default)]
struct InMemoryState {
    objects: BTreeMap<String, StoredObject>,
    multipart: ActiveMultipartMap,
    stats: InMemoryStoreStats,
}

/// Thread-safe, fault-injectable in-memory implementation of [`VfsObjectStore`]
/// supporting `ETags`, `If-Match`, `CommonPrefixes`, paginated listing, and
/// streaming Multipart uploads.
#[derive(Debug)]
pub struct InMemoryObjectStore {
    endpoint: String,
    bucket: String,
    offline: AtomicBool,
    auth_denied: AtomicBool,
    next_upload_id: AtomicU64,
    state: Mutex<InMemoryState>,
}

impl InMemoryObjectStore {
    /// Creates an empty in-memory object store for `endpoint` / `bucket`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, bucket: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            offline: AtomicBool::new(false),
            auth_denied: AtomicBool::new(false),
            next_upload_id: AtomicU64::new(1),
            state: Mutex::new(InMemoryState::default()),
        }
    }

    /// Simulates total network loss (all remote operations return [`VfsError::BackendIo`] / `-EIO`).
    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    /// Simulates invalid credentials (auth verification returns [`VfsError::PermissionDenied`]).
    pub fn set_auth_denied(&self, denied: bool) {
        self.auth_denied.store(denied, Ordering::SeqCst);
    }

    /// Seeds an object directly into the store without incrementing upload counters.
    pub fn seed_object(&self, key: impl Into<String>, data: impl Into<Vec<u8>>) -> ObjectMeta {
        self.seed_object_with_cas_digest(key, data, None)
    }

    /// Seeds an immutable object tagged with an explicit SHA-256 CAS blob digest
    /// so [`VfsObjectStore::immutable_cas_digest`] enables Peer CAS read-through.
    pub fn seed_object_with_cas_digest(
        &self,
        key: impl Into<String>,
        data: impl Into<Vec<u8>>,
        cas_digest: Option<String>,
    ) -> ObjectMeta {
        let key = key.into();
        let data = data.into();
        let etag = compute_etag(&data);
        let mtime_secs = unix_now_secs();
        let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.objects.insert(
            key.clone(),
            StoredObject {
                data,
                etag: etag.clone(),
                mtime_secs,
                cas_digest,
            },
        );
        ObjectMeta {
            key,
            size_bytes,
            etag,
            last_modified_unix_secs: mtime_secs,
        }
    }

    /// Returns a snapshot of an object's raw bytes if present.
    #[must_use]
    pub fn get_raw(&self, key: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .objects
            .get(key)
            .map(|obj| obj.data.clone())
    }

    /// Lists all keys currently stored in this in-memory bucket.
    #[must_use]
    pub fn all_keys(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .objects
            .keys()
            .cloned()
            .collect()
    }

    /// Returns a snapshot of call and upload byte counters.
    #[must_use]
    pub fn stats(&self) -> InMemoryStoreStats {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats
            .clone()
    }

    fn check_online(&self) -> Result<(), VfsError> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(VfsError::BackendIo(
                "simulated object store network outage".into(),
            ));
        }
        if self.auth_denied.load(Ordering::SeqCst) {
            return Err(VfsError::PermissionDenied(
                "simulated object store credential rejection".into(),
            ));
        }
        Ok(())
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn compute_etag(data: &[u8]) -> String {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(data);
    let digest = ctx.finish();
    let mut hex = String::with_capacity(34);
    hex.push('"');
    for byte in &digest.as_ref()[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex.push('"');
    hex
}

impl VfsObjectStore for InMemoryObjectStore {
    fn endpoint_id(&self) -> &str {
        &self.endpoint
    }

    fn bucket_name(&self) -> &str {
        &self.bucket
    }

    fn immutable_cas_digest(&self, key: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .objects
            .get(key)
            .and_then(|obj| obj.cas_digest.clone())
    }

    fn verify_access(&self, _prefix: &str) -> Result<(), VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.stats.verify_calls = guard.stats.verify_calls.saturating_add(1);
        Ok(())
    }

    fn head_object(&self, key: &str) -> Result<Option<ObjectMeta>, VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.stats.head_calls = guard.stats.head_calls.saturating_add(1);
        Ok(guard.objects.get(key).map(|obj| ObjectMeta {
            key: key.to_owned(),
            size_bytes: u64::try_from(obj.data.len()).unwrap_or(u64::MAX),
            etag: obj.etag.clone(),
            last_modified_unix_secs: obj.mtime_secs,
        }))
    }

    fn list_prefix(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, VfsError> {
        #[derive(Clone)]
        enum Item {
            Obj(ObjectMeta),
            Prefix(String),
        }
        impl Item {
            fn sort_key(&self) -> &str {
                match self {
                    Self::Obj(m) => &m.key,
                    Self::Prefix(p) => p,
                }
            }
        }

        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.stats.list_calls = guard.stats.list_calls.saturating_add(1);
        let limit = max_keys.max(1);

        // Build deterministic sorted union of matching objects and common prefixes.
        let mut objects = Vec::new();
        let mut prefixes = BTreeSet::new();
        for (key, obj) in &guard.objects {
            if !key.starts_with(prefix) {
                continue;
            }
            let suffix = &key[prefix.len()..];
            if let Some(delim) = delimiter
                && !delim.is_empty()
                && let Some(pos) = suffix.find(delim)
            {
                let cp = format!("{}{}{delim}", prefix, &suffix[..pos]);
                prefixes.insert(cp);
                continue;
            }
            objects.push(ObjectMeta {
                key: key.clone(),
                size_bytes: u64::try_from(obj.data.len()).unwrap_or(u64::MAX),
                etag: obj.etag.clone(),
                last_modified_unix_secs: obj.mtime_secs,
            });
        }

        // Apply simple deterministic continuation token pagination over combined keys.
        let mut combined: Vec<Item> = objects
            .into_iter()
            .map(Item::Obj)
            .chain(prefixes.into_iter().map(Item::Prefix))
            .collect();
        combined.sort_by(|a, b| a.sort_key().cmp(b.sort_key()));

        let start_idx = continuation_token.map_or(0, |tok| {
            combined
                .iter()
                .position(|item| item.sort_key() > tok)
                .unwrap_or(combined.len())
        });
        let slice = &combined[start_idx..];
        let take_len = slice.len().min(limit);
        let has_more = slice.len() > limit;

        let mut page = ListPage::default();
        let mut last_key: Option<String> = None;
        for item in &slice[..take_len] {
            last_key = Some(item.sort_key().to_owned());
            match item {
                Item::Obj(meta) => page.objects.push(meta.clone()),
                Item::Prefix(cp) => page.common_prefixes.push(cp.clone()),
            }
        }
        if has_more {
            page.next_continuation_token = last_key;
        }
        Ok(page)
    }

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ObjectMeta), VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.stats.get_range_calls = guard.stats.get_range_calls.saturating_add(1);
        let obj = guard
            .objects
            .get(key)
            .ok_or_else(|| VfsError::NotFound(key.to_owned()))?;
        let meta = ObjectMeta {
            key: key.to_owned(),
            size_bytes: u64::try_from(obj.data.len()).unwrap_or(u64::MAX),
            etag: obj.etag.clone(),
            last_modified_unix_secs: obj.mtime_secs,
        };
        let start = usize::try_from(offset)
            .unwrap_or(obj.data.len())
            .min(obj.data.len());
        let end = start.saturating_add(len).min(obj.data.len());
        Ok((obj.data[start..end].to_vec(), meta))
    }

    fn put_object(
        &self,
        key: &str,
        data: &[u8],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(expected_etag) = if_match {
            match guard.objects.get(key) {
                Some(existing) if existing.etag == expected_etag => {}
                Some(existing) => {
                    return Err(VfsError::PreconditionFailed(format!(
                        "key {key:?} ETag mismatch: expected {expected_etag}, found {}",
                        existing.etag
                    )));
                }
                None => {
                    return Err(VfsError::PreconditionFailed(format!(
                        "key {key:?} disappeared before conditional put (expected {expected_etag})"
                    )));
                }
            }
        }
        let etag = compute_etag(data);
        let mtime_secs = unix_now_secs();
        let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        guard.objects.insert(
            key.to_owned(),
            StoredObject {
                data: data.to_vec(),
                etag: etag.clone(),
                mtime_secs,
                cas_digest: None,
            },
        );
        guard.stats.put_calls = guard.stats.put_calls.saturating_add(1);
        guard.stats.total_uploaded_bytes =
            guard.stats.total_uploaded_bytes.saturating_add(size_bytes);
        Ok(ObjectMeta {
            key: key.to_owned(),
            size_bytes,
            etag,
            last_modified_unix_secs: mtime_secs,
        })
    }

    fn start_multipart(&self, key: &str) -> Result<MultipartUploadHandle, VfsError> {
        self.check_online()?;
        let id = format!(
            "mpu-{}",
            self.next_upload_id.fetch_add(1, Ordering::Relaxed)
        );
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .multipart
            .insert(id.clone(), (key.to_owned(), BTreeMap::new()));
        guard.stats.multipart_starts = guard.stats.multipart_starts.saturating_add(1);
        Ok(MultipartUploadHandle {
            key: key.to_owned(),
            upload_id: id,
        })
    }

    fn upload_part(
        &self,
        handle: &MultipartUploadHandle,
        part_number: u32,
        data: Vec<u8>,
    ) -> Result<UploadedPart, VfsError> {
        self.check_online()?;
        let etag = compute_etag(&data);
        let byte_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, parts) = guard.multipart.get_mut(&handle.upload_id).ok_or_else(|| {
            VfsError::BackendIo(format!("unknown multipart upload {}", handle.upload_id))
        })?;
        parts.insert(part_number, (etag.clone(), data));
        guard.stats.multipart_parts = guard.stats.multipart_parts.saturating_add(1);
        guard.stats.total_uploaded_bytes =
            guard.stats.total_uploaded_bytes.saturating_add(byte_len);
        Ok(UploadedPart { part_number, etag })
    }

    fn complete_multipart(
        &self,
        handle: &MultipartUploadHandle,
        parts: &[UploadedPart],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(expected_etag) = if_match {
            let current_etag = guard.objects.get(&handle.key).map(|o| o.etag.clone());
            if current_etag.as_deref() != Some(expected_etag) {
                let _ = guard.multipart.remove(&handle.upload_id);
                return Err(VfsError::PreconditionFailed(format!(
                    "multipart complete key {:?} ETag mismatch: expected {expected_etag}, found {current_etag:?}",
                    handle.key,
                )));
            }
        }
        let (key, stored_parts) = guard.multipart.remove(&handle.upload_id).ok_or_else(|| {
            VfsError::BackendIo(format!("unknown multipart upload {}", handle.upload_id))
        })?;
        let mut combined = Vec::new();
        for part in parts {
            let (stored_etag, bytes) = stored_parts.get(&part.part_number).ok_or_else(|| {
                VfsError::BackendIo(format!("missing part {} for {}", part.part_number, key))
            })?;
            if stored_etag != &part.etag {
                return Err(VfsError::BackendIo(format!(
                    "etag mismatch on part {} for {}",
                    part.part_number, key
                )));
            }
            combined.extend_from_slice(bytes);
        }
        let etag = compute_etag(&combined);
        let mtime_secs = unix_now_secs();
        let size_bytes = u64::try_from(combined.len()).unwrap_or(u64::MAX);
        guard.objects.insert(
            key.clone(),
            StoredObject {
                data: combined,
                etag: etag.clone(),
                mtime_secs,
                cas_digest: None,
            },
        );
        guard.stats.multipart_completes = guard.stats.multipart_completes.saturating_add(1);
        Ok(ObjectMeta {
            key,
            size_bytes,
            etag,
            last_modified_unix_secs: mtime_secs,
        })
    }

    fn abort_multipart(&self, handle: &MultipartUploadHandle) -> Result<(), VfsError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.multipart.remove(&handle.upload_id);
        guard.stats.multipart_aborts = guard.stats.multipart_aborts.saturating_add(1);
        Ok(())
    }

    fn copy_object(
        &self,
        src_key: &str,
        dst_key: &str,
        if_match_dst: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(expected_etag) = if_match_dst {
            match guard.objects.get(dst_key) {
                Some(existing) if existing.etag == expected_etag => {}
                other => {
                    return Err(VfsError::PreconditionFailed(format!(
                        "copy_object target {dst_key:?} ETag mismatch: expected {expected_etag}, found {:?}",
                        other.map(|o| o.etag.as_str())
                    )));
                }
            }
        }
        let src = guard
            .objects
            .get(src_key)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(src_key.to_owned()))?;
        let mtime_secs = unix_now_secs();
        let size_bytes = u64::try_from(src.data.len()).unwrap_or(u64::MAX);
        let etag = src.etag.clone();
        guard.objects.insert(
            dst_key.to_owned(),
            StoredObject {
                data: src.data,
                etag: etag.clone(),
                mtime_secs,
                cas_digest: src.cas_digest,
            },
        );
        guard.stats.copy_calls = guard.stats.copy_calls.saturating_add(1);
        Ok(ObjectMeta {
            key: dst_key.to_owned(),
            size_bytes,
            etag,
            last_modified_unix_secs: mtime_secs,
        })
    }

    fn delete_object(&self, key: &str, if_match: Option<&str>) -> Result<(), VfsError> {
        self.check_online()?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(expected_etag) = if_match
            && let Some(existing) = guard.objects.get(key)
            && existing.etag != expected_etag
        {
            return Err(VfsError::PreconditionFailed(format!(
                "delete_object {key:?} ETag mismatch: expected {expected_etag}, found {}",
                existing.etag
            )));
        }
        guard.objects.remove(key);
        guard.stats.delete_calls = guard.stats.delete_calls.saturating_add(1);
        Ok(())
    }
}
