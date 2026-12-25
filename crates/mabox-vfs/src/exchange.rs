//! Zero-credential VFS plugins for coalesced cross-sandbox artifact exchanges
//! (Issue #84).
//!
//! Provides two composable [`VirtualFsPlugin`] implementations mounted through
//! the existing `mabox-vfs` transports (Dormant, host `/dev/fuse`,
//! `FUSE-over-vsock`, and `gVisor` `lisafs`) without ever exposing object-store
//! credentials inside guest sandboxes:
//! - [`ExchangeSinkVirtualFsPlugin`]: write/append or `BarrierSync` batch target
//!   routing guest writes `<partition_key>/<item_key>` (or `<item_key>` under a
//!   default partition) directly into a host-local [`ExchangeSinkTarget`].
//! - [`SealedPackVirtualFsPlugin`]: strictly read-only (`-EROFS`) view over
//!   sealed CAS pack ranges discovered from the control plane, supporting
//!   single-item verified `206 Range` reads and whole-partition single-Range
//!   batch prefetch via [`SealedPackRangeReader`].

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::fsm::vfs::IndexedLruQueue;
use mabox_control::{MountSpec, ObjectStoreMountConfig, ObjectStorePermissions, VfsSyncMode};
use mabox_protocol::exchange::{
    ExchangePartitionRangeEntry, ExchangeRangeEntry, ExchangeRangesResponse,
};
use ring::digest::{Context as Sha256Context, SHA256};

use crate::VfsError;
use crate::virtual_fs::{VirtualFsEntryMeta, VirtualFsPlugin};

/// Default partition name when a guest writes a top-level `<item_key>` without
/// a `<partition_key>/` directory prefix into [`ExchangeSinkVirtualFsPlugin`].
pub const DEFAULT_EXCHANGE_PARTITION_KEY: &str = "default";

/// Host-side coalesced exchange sink abstraction implemented by `mabox-node`
/// over `mabox-storage::CoalescedPackSink`.
pub trait ExchangeSinkTarget: Send + Sync + std::fmt::Debug {
    /// Stages one complete sequential item into `(tenant_id, exchange_id)`
    /// under `writer_fence`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NoSpace`] when host `NVMe` staging quotas are exceeded,
    /// [`VfsError::PermissionDenied`] on tenant/fence violation, or
    /// [`VfsError::BackendIo`] on host storage error.
    #[allow(clippy::too_many_arguments)]
    fn stage_item(
        &self,
        tenant_id: &str,
        exchange_id: &str,
        writer_fence: u64,
        partition_key: &str,
        item_key: &str,
        data: &[u8],
        producer_sandbox: Option<&str>,
    ) -> Result<(), VfsError>;
}

/// Host-side Range reader for immutable sealed CAS pack blobs, implemented by
/// `mabox-node` over `mabox-storage::PeerFallbackBackend` (Local `NVMe` -> Peer
/// HTTP `206 Range` -> OSS failover with SHA-256 verification).
pub trait SealedPackRangeReader: Send + Sync + std::fmt::Debug {
    /// Fetches and SHA-256-verifies a single item byte range `[offset..offset+len)`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`] on transport/verification failure or
    /// [`VfsError::NotFound`] when unavailable from all tiers.
    fn read_item_range(
        &self,
        pack_digest: &str,
        offset: u64,
        len: u64,
        expected_item_sha256: &str,
        peer_hints: &[String],
    ) -> Result<Vec<u8>, VfsError>;

    /// Fetches an entire contiguous partition span in a single verified
    /// Range request and slices + SHA-256-verifies every item inside it.
    ///
    /// Returns `(item_key, verified_bytes)` pairs in pack order.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`] on transport/verification failure.
    fn read_partition_span(
        &self,
        pack_digest: &str,
        partition: &ExchangePartitionRangeEntry,
        items: &[ExchangeRangeEntry],
    ) -> Result<Vec<(String, Vec<u8>)>, VfsError>;
}

/// Zero-credential writable VFS plugin staging guest outputs into a host-local
/// coalesced pack sink.
///
/// Works identically under `VfsSyncMode::WriteThrough` (each closed file stages
/// immediately into the host sink) and `VfsSyncMode::BarrierSync` (files buffer
/// inside `MaboxVfsEngine` until `flush(fence_token)` stages the whole batch).
#[derive(Debug)]
pub struct ExchangeSinkVirtualFsPlugin {
    plugin_id: String,
    tenant_id: String,
    exchange_id: String,
    writer_fence: u64,
    default_partition_key: String,
    producer_sandbox: Option<String>,
    target: Arc<dyn ExchangeSinkTarget>,
    staged_entries: Mutex<BTreeMap<String, VirtualFsEntryMeta>>,
}

impl ExchangeSinkVirtualFsPlugin {
    /// Creates a new writable exchange sink VFS plugin for `(tenant_id, exchange_id)`.
    #[must_use]
    pub fn new(
        tenant_id: impl Into<String>,
        exchange_id: impl Into<String>,
        writer_fence: u64,
        producer_sandbox: Option<String>,
        target: Arc<dyn ExchangeSinkTarget>,
    ) -> Self {
        let tenant_id = tenant_id.into();
        let exchange_id = exchange_id.into();
        let plugin_id = format!(
            "exchange-sink:{tenant_id}:{exchange_id}:{}",
            producer_sandbox.as_deref().unwrap_or("shared")
        );
        Self {
            plugin_id,
            tenant_id,
            exchange_id,
            writer_fence,
            default_partition_key: DEFAULT_EXCHANGE_PARTITION_KEY.to_owned(),
            producer_sandbox,
            target,
            staged_entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Overrides the default partition key used when a guest writes a file at
    /// the mount root without a `<partition_key>/` directory prefix.
    #[must_use]
    pub fn with_default_partition(mut self, partition_key: impl Into<String>) -> Self {
        let pk = partition_key.into();
        if !pk.trim().is_empty() {
            self.default_partition_key = pk;
        }
        self
    }

    /// Returns the bound tenant identifier.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Returns the bound exchange identifier.
    #[must_use]
    pub fn exchange_id(&self) -> &str {
        &self.exchange_id
    }

    /// Returns the writer fence token stamped on staged writes.
    #[must_use]
    pub const fn writer_fence(&self) -> u64 {
        self.writer_fence
    }

    fn split_partition_and_item<'a>(
        &'a self,
        rel_path: &'a str,
    ) -> Result<(&'a str, &'a str), VfsError> {
        let norm = rel_path.trim_matches('/');
        if norm.is_empty()
            || norm.chars().any(char::is_control)
            || norm
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(VfsError::InvalidInput(format!(
                "invalid exchange sink path {rel_path:?}"
            )));
        }
        if let Some((partition_key, item_key)) = norm.split_once('/') {
            if partition_key.is_empty() || item_key.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "exchange sink path {rel_path:?} requires non-empty partition and item key"
                )));
            }
            Ok((partition_key, item_key))
        } else {
            Ok((self.default_partition_key.as_str(), norm))
        }
    }
}

impl VirtualFsPlugin for ExchangeSinkVirtualFsPlugin {
    fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    fn plugin_name(&self) -> &'static str {
        "exchange_sink"
    }

    fn stat(&self, path: &str) -> Result<Option<VirtualFsEntryMeta>, VfsError> {
        let key = path.trim_matches('/');
        Ok(self
            .staged_entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned())
    }

    fn list(&self, prefix: &str) -> Result<Vec<VirtualFsEntryMeta>, VfsError> {
        let norm = prefix.trim_start_matches('/');
        let guard = self
            .staged_entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .iter()
            .filter(|(k, _)| k.starts_with(norm))
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn read(&self, path: &str, _offset: u64, _len: usize) -> Result<Vec<u8>, VfsError> {
        Err(VfsError::NotSupported(format!(
            "exchange sink mount {:?} is write-only (cannot read {path:?}; mount sealed packs read-only)",
            self.exchange_id
        )))
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<VirtualFsEntryMeta, VfsError> {
        let norm = path.trim_matches('/');
        let (partition_key, item_key) = self.split_partition_and_item(norm)?;
        self.target.stage_item(
            &self.tenant_id,
            &self.exchange_id,
            self.writer_fence,
            partition_key,
            item_key,
            data,
            self.producer_sandbox.as_deref(),
        )?;
        let meta = VirtualFsEntryMeta {
            path: norm.to_owned(),
            size_bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
            etag: sha256_hex(data),
            last_modified_unix_secs: unix_now_secs(),
        };
        self.staged_entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(norm.to_owned(), meta.clone());
        Ok(meta)
    }

    fn delete(&self, _path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnlyFs(format!(
            "exchange sink mount {:?} does not allow deletes",
            self.exchange_id
        )))
    }
}

/// Builds the [`ObjectStoreMountConfig`] for mounting an
/// [`ExchangeSinkVirtualFsPlugin`] inside [`crate::MaboxVfsEngine`] with zero
/// object-store credentials exposed inside the guest.
#[must_use]
pub fn exchange_sink_engine_config(
    _mount: &MountSpec,
    exchange_id: &str,
    sync_mode: VfsSyncMode,
) -> ObjectStoreMountConfig {
    ObjectStoreMountConfig {
        endpoint: format!("exchange-sink://{exchange_id}"),
        bucket: exchange_id.to_owned(),
        prefix: String::new(),
        permissions: ObjectStorePermissions {
            allow_create: true,
            allow_overwrite: false,
            allow_delete: false,
            max_append_bytes: 0,
        },
        sync_mode,
        cache_ttl_ms: 0,
        ..ObjectStoreMountConfig::default()
    }
}

type PartitionSpanGroup = Vec<(
    ExchangePartitionRangeEntry,
    Vec<(String, ExchangeRangeEntry)>,
)>;

/// Default maximum host RAM retained by [`SealedPackVirtualFsPlugin`]'s
/// in-memory verified item cache (`128 MiB`).
pub const DEFAULT_SEALED_PACK_PREFETCH_MAX_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug)]
struct BoundedPrefetchCache {
    entries: HashMap<String, Arc<[u8]>>,
    lru: IndexedLruQueue<String>,
    total_bytes: usize,
    max_bytes: usize,
}

impl BoundedPrefetchCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru: IndexedLruQueue::new(),
            total_bytes: 0,
            max_bytes,
        }
    }

    fn get(&mut self, key: &str) -> Option<Arc<[u8]>> {
        let val = self.entries.get(key).map(Arc::clone)?;
        let key_owned = key.to_owned();
        self.lru.move_to_back(&key_owned);
        Some(val)
    }

    fn insert(&mut self, key: String, bytes: Arc<[u8]>) {
        let len = bytes.len();
        if self.max_bytes == 0 || len > self.max_bytes {
            return;
        }
        if let Some(prev) = self.entries.insert(key.clone(), bytes) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.len());
        }
        self.lru.touch_or_push_back(key);
        self.total_bytes = self.total_bytes.saturating_add(len);
        while self.total_bytes > self.max_bytes {
            let Some(oldest) = self.lru.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
    }
}

/// Strictly read-only (`-EROFS`) zero-credential VFS plugin presenting sealed
/// CAS pack partitions into downstream sandboxes via verified Range-GETs.
///
/// - When `partition_filter` is `Some("p0")`, files appear at `/<item_key>`.
/// - When `partition_filter` is `None`, files appear at `/<partition_key>/<item_key>`.
/// - Calling [`Self::prefetch_partition`] pulls an entire contiguous partition
///   in a single HTTP `206 Range` call per pack blob and caches verified items
///   as zero-copy `Arc<[u8]>` buffers under a bounded byte cap for zero-RTT guest reads.
#[derive(Debug)]
pub struct SealedPackVirtualFsPlugin {
    plugin_id: String,
    tenant_id: String,
    exchange_id: String,
    partition_filter: Option<String>,
    items: BTreeMap<String, ExchangeRangeEntry>,
    partitions: BTreeMap<String, PartitionSpanGroup>,
    reader: Arc<dyn SealedPackRangeReader>,
    prefetched: Mutex<BoundedPrefetchCache>,
}

impl SealedPackVirtualFsPlugin {
    /// Constructs a read-only sealed pack VFS view from a control-plane
    /// [`ExchangeRangesResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::InvalidInput`] if an item key contains unsafe path segments.
    pub fn new(
        ranges: &ExchangeRangesResponse,
        reader: Arc<dyn SealedPackRangeReader>,
        partition_filter: Option<&str>,
    ) -> Result<Self, VfsError> {
        let filter_owned = partition_filter
            .map(|p| p.trim_matches('/').to_owned())
            .filter(|p| !p.is_empty());

        let mut items = BTreeMap::new();
        let mut items_by_pack_partition: BTreeMap<
            (String, String),
            Vec<(String, ExchangeRangeEntry)>,
        > = BTreeMap::new();

        for entry in &ranges.ranges {
            if let Some(ref want) = filter_owned
                && entry.partition_key != *want
            {
                continue;
            }
            let clean_part = entry.partition_key.trim_matches('/');
            let clean_item = entry.item_key.trim_matches('/');
            if clean_item.is_empty()
                || clean_item
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err(VfsError::InvalidInput(format!(
                    "unsafe sealed pack item_key {:?}",
                    entry.item_key
                )));
            }
            let virtual_path = if filter_owned.is_some() || clean_part.is_empty() {
                clean_item.to_owned()
            } else {
                format!("{clean_part}/{clean_item}")
            };
            items_by_pack_partition
                .entry((entry.pack_digest.clone(), entry.partition_key.clone()))
                .or_default()
                .push((virtual_path.clone(), entry.clone()));
            items.insert(virtual_path, entry.clone());
        }

        let mut partitions: BTreeMap<String, PartitionSpanGroup> = BTreeMap::new();
        for part in &ranges.partitions {
            if let Some(ref want) = filter_owned
                && part.partition_key != *want
            {
                continue;
            }
            let part_items = items_by_pack_partition
                .remove(&(part.pack_digest.clone(), part.partition_key.clone()))
                .unwrap_or_default();
            partitions
                .entry(part.partition_key.clone())
                .or_default()
                .push((part.clone(), part_items));
        }

        let plugin_id = format!(
            "sealed-pack:{}:{}:{}",
            ranges.tenant,
            ranges.exchange_id,
            filter_owned.as_deref().unwrap_or("*")
        );

        Ok(Self {
            plugin_id,
            tenant_id: ranges.tenant.clone(),
            exchange_id: ranges.exchange_id.clone(),
            partition_filter: filter_owned,
            items,
            partitions,
            reader,
            prefetched: Mutex::new(BoundedPrefetchCache::new(
                DEFAULT_SEALED_PACK_PREFETCH_MAX_BYTES,
            )),
        })
    }

    /// Overrides the maximum in-memory prefetch cache byte ceiling for this mount.
    #[must_use]
    pub fn with_max_prefetched_bytes(self, max_bytes: usize) -> Self {
        {
            let mut cache = self
                .prefetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.max_bytes = max_bytes;
            while cache.total_bytes > cache.max_bytes {
                let Some(oldest) = cache.lru.pop_front() else {
                    break;
                };
                if let Some(removed) = cache.entries.remove(&oldest) {
                    cache.total_bytes = cache.total_bytes.saturating_sub(removed.len());
                }
            }
        }
        self
    }

    /// Returns the bound tenant identifier.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Returns the bound exchange identifier.
    #[must_use]
    pub fn exchange_id(&self) -> &str {
        &self.exchange_id
    }

    /// Returns the active partition filter, if single-partition mounted.
    #[must_use]
    pub fn partition_filter(&self) -> Option<&str> {
        self.partition_filter.as_deref()
    }

    /// Number of readable items exposed by this mount.
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    /// Prefetches an entire contiguous partition in ONE Range-GET per pack blob
    /// (verifying every item's SHA-256) and caches the verified items for
    /// immediate zero-RTT reads through the VFS mount.
    ///
    /// Returns the number of verified items loaded.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if `partition_key` is absent from this
    /// mount, or [`VfsError::BackendIo`] on transport/verification failure.
    pub fn prefetch_partition(&self, partition_key: &str) -> Result<usize, VfsError> {
        let Some(groups) = self.partitions.get(partition_key) else {
            return Err(VfsError::NotFound(format!(
                "partition {partition_key:?} not found in sealed pack mount {:?}",
                self.exchange_id
            )));
        };

        let mut loaded = 0_usize;
        for (span, virtual_entries) in groups {
            let raw_entries: Vec<ExchangeRangeEntry> =
                virtual_entries.iter().map(|(_, e)| e.clone()).collect();
            let verified =
                self.reader
                    .read_partition_span(&span.pack_digest, span, &raw_entries)?;
            let mut by_item_key: HashMap<String, Vec<u8>> = verified.into_iter().collect();
            let mut cache = self
                .prefetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (vpath, entry) in virtual_entries {
                if let Some(bytes) = by_item_key.remove(&entry.item_key) {
                    cache.insert(vpath.clone(), Arc::<[u8]>::from(bytes));
                    loaded = loaded.saturating_add(1);
                }
            }
        }
        Ok(loaded)
    }
}

impl VirtualFsPlugin for SealedPackVirtualFsPlugin {
    fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    fn plugin_name(&self) -> &'static str {
        "sealed_pack"
    }

    fn stat(&self, path: &str) -> Result<Option<VirtualFsEntryMeta>, VfsError> {
        let key = path.trim_matches('/');
        Ok(self.items.get(key).map(|entry| VirtualFsEntryMeta {
            path: key.to_owned(),
            size_bytes: entry.len,
            etag: entry.item_sha256.clone(),
            last_modified_unix_secs: 0,
        }))
    }

    fn list(&self, prefix: &str) -> Result<Vec<VirtualFsEntryMeta>, VfsError> {
        let norm = prefix.trim_start_matches('/');
        Ok(self
            .items
            .iter()
            .filter(|(k, _)| k.starts_with(norm))
            .map(|(k, entry)| VirtualFsEntryMeta {
                path: k.clone(),
                size_bytes: entry.len,
                etag: entry.item_sha256.clone(),
                last_modified_unix_secs: 0,
            })
            .collect())
    }

    fn read(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let key = path.trim_matches('/');
        if len == 0 {
            if self.items.contains_key(key) {
                return Ok(Vec::new());
            }
            return Err(VfsError::NotFound(format!(
                "sealed pack item not found: {key}"
            )));
        }
        // Fast path: already verified via `prefetch_partition` or prior read.
        // Clones only an `Arc<[u8]>` handle (O(1), zero full-file copy).
        if let Some(cached) = self
            .prefetched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
        {
            return Ok(slice_bytes(&cached, offset, len));
        }

        let Some(entry) = self.items.get(key) else {
            return Err(VfsError::NotFound(format!(
                "sealed pack item not found: {key}"
            )));
        };
        let verified = self.reader.read_item_range(
            &entry.pack_digest,
            entry.offset,
            entry.len,
            &entry.item_sha256,
            &entry.peer_hints,
        )?;
        let out = slice_bytes(&verified, offset, len);
        self.prefetched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), Arc::<[u8]>::from(verified));
        Ok(out)
    }

    fn write(&self, _path: &str, _data: &[u8]) -> Result<VirtualFsEntryMeta, VfsError> {
        Err(VfsError::ReadOnlyFs(format!(
            "sealed pack mount {:?} is strictly read-only",
            self.exchange_id
        )))
    }

    fn delete(&self, _path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnlyFs(format!(
            "sealed pack mount {:?} is strictly read-only",
            self.exchange_id
        )))
    }
}

/// Builds the strictly read-only [`ObjectStoreMountConfig`] for mounting a
/// [`SealedPackVirtualFsPlugin`] inside [`crate::MaboxVfsEngine`].
#[must_use]
pub fn sealed_pack_engine_config(_mount: &MountSpec, exchange_id: &str) -> ObjectStoreMountConfig {
    ObjectStoreMountConfig {
        endpoint: format!("exchange-pack://{exchange_id}"),
        bucket: exchange_id.to_owned(),
        prefix: String::new(),
        permissions: ObjectStorePermissions::default(),
        sync_mode: VfsSyncMode::WriteThrough,
        cache_ttl_ms: 300_000,
        ..ObjectStoreMountConfig::default()
    }
}

fn slice_bytes(bytes: &[u8], offset: u64, len: usize) -> Vec<u8> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= bytes.len() || len == 0 {
        return Vec::new();
    }
    let end = start.saturating_add(len).min(bytes.len());
    bytes[start..end].to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(data);
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use mabox_control::{MountKind, MountWriteMode};
    use mabox_protocol::exchange::ExchangeDurabilityMode;

    use crate::{
        InMemoryObjectStore, MaboxVfsEngine, OpenFlags, OutboundEndpointPolicy, PeerChunkFetcher,
        SandboxVfsManager, TenantChunkKey, VfsEngineOptions,
    };

    type StagedRecord = (String, String, u64, String, String, Vec<u8>, Option<String>);

    #[derive(Debug, Default)]
    struct MockSinkTarget {
        staged: Mutex<Vec<StagedRecord>>,
    }

    impl ExchangeSinkTarget for MockSinkTarget {
        fn stage_item(
            &self,
            tenant_id: &str,
            exchange_id: &str,
            writer_fence: u64,
            partition_key: &str,
            item_key: &str,
            data: &[u8],
            producer_sandbox: Option<&str>,
        ) -> Result<(), VfsError> {
            self.staged
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((
                    tenant_id.to_owned(),
                    exchange_id.to_owned(),
                    writer_fence,
                    partition_key.to_owned(),
                    item_key.to_owned(),
                    data.to_vec(),
                    producer_sandbox.map(ToOwned::to_owned),
                ));
            Ok(())
        }
    }

    #[derive(Debug)]
    struct MockPackReader {
        blob: Vec<u8>,
        item_range_calls: AtomicU64,
        partition_span_calls: AtomicU64,
    }

    impl SealedPackRangeReader for MockPackReader {
        fn read_item_range(
            &self,
            _pack_digest: &str,
            offset: u64,
            len: u64,
            expected_item_sha256: &str,
            _peer_hints: &[String],
        ) -> Result<Vec<u8>, VfsError> {
            self.item_range_calls.fetch_add(1, Ordering::SeqCst);
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let end = start.saturating_add(usize::try_from(len).unwrap_or(0));
            let slice = self
                .blob
                .get(start..end)
                .ok_or_else(|| VfsError::BackendIo("range out of bounds".into()))?;
            assert_eq!(sha256_hex(slice), expected_item_sha256);
            Ok(slice.to_vec())
        }

        fn read_partition_span(
            &self,
            _pack_digest: &str,
            partition: &ExchangePartitionRangeEntry,
            items: &[ExchangeRangeEntry],
        ) -> Result<Vec<(String, Vec<u8>)>, VfsError> {
            self.partition_span_calls.fetch_add(1, Ordering::SeqCst);
            let p_start = usize::try_from(partition.offset).unwrap_or(0);
            let p_end = p_start.saturating_add(usize::try_from(partition.len).unwrap_or(0));
            let p_slice = &self.blob[p_start..p_end];
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let rel_start = usize::try_from(item.offset - partition.offset).unwrap_or(0);
                let rel_end = rel_start + usize::try_from(item.len).unwrap_or(0);
                let bytes = p_slice[rel_start..rel_end].to_vec();
                assert_eq!(sha256_hex(&bytes), item.item_sha256);
                out.push((item.item_key.clone(), bytes));
            }
            Ok(out)
        }
    }

    #[derive(Debug)]
    struct MockPeerChunkFetcher {
        data: Vec<u8>,
        expected_digest: String,
        calls: AtomicU64,
    }

    impl PeerChunkFetcher for MockPeerChunkFetcher {
        fn fetch_immutable_chunk(
            &self,
            _chunk_key: &TenantChunkKey,
            chunk_start: u64,
            fetch_len: usize,
            cas_digest_hint: Option<&str>,
        ) -> Result<Option<Vec<u8>>, VfsError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if cas_digest_hint != Some(self.expected_digest.as_str()) {
                return Ok(None);
            }
            let start = usize::try_from(chunk_start).unwrap_or(usize::MAX);
            let end = start.saturating_add(fetch_len).min(self.data.len());
            Ok(Some(self.data[start..end].to_vec()))
        }
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mabox-vfs-exchange-{label}-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn exchange_sink_stages_in_write_through_and_barrier_sync_modes() {
        let dir = temp_dir("sink");
        let mgr = SandboxVfsManager::new(&dir, OutboundEndpointPolicy::default()).unwrap();
        let target = Arc::new(MockSinkTarget::default());

        // WriteThrough mount
        let wt_mount = MountSpec {
            name: "out-wt".to_owned(),
            kind: MountKind::VirtualFs,
            mount_path: "/mnt/out".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            ..MountSpec::default()
        };
        let wt_plugin = Arc::new(ExchangeSinkVirtualFsPlugin::new(
            "tenant-a",
            "ex-1",
            2,
            Some("sb-wt".to_owned()),
            Arc::clone(&target) as Arc<dyn ExchangeSinkTarget>,
        ));
        mgr.attach_exchange_sink(
            "sb-wt",
            "tenant-a",
            2,
            &wt_mount,
            wt_plugin,
            VfsSyncMode::WriteThrough,
            false,
        )
        .unwrap();

        let (wt_eng, rel) = mgr
            .resolve_mount_for_path("sb-wt", "/mnt/out/p0/a.bin")
            .unwrap();
        assert_eq!(rel, "p0/a.bin");
        let write_flags = OpenFlags {
            write: true,
            create: true,
            truncate: true,
            ..OpenFlags::default()
        };
        let opened = wt_eng.open_file(&rel, write_flags).unwrap();
        wt_eng.write(opened.fh, 0, b"wt-payload").unwrap();
        wt_eng.finalize_handle(opened.fh, true).unwrap();
        assert_eq!(target.staged.lock().unwrap().len(), 1);
        assert_eq!(target.staged.lock().unwrap()[0].3, "p0");
        assert_eq!(target.staged.lock().unwrap()[0].4, "a.bin");

        // BarrierSync mount buffers until flush(fence_token).
        let bs_mount = MountSpec {
            name: "out-bs".to_owned(),
            kind: MountKind::VirtualFs,
            mount_path: "/mnt/out".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            ..MountSpec::default()
        };
        let bs_plugin = Arc::new(ExchangeSinkVirtualFsPlugin::new(
            "tenant-a",
            "ex-1",
            2,
            Some("sb-bs".to_owned()),
            Arc::clone(&target) as Arc<dyn ExchangeSinkTarget>,
        ));
        mgr.attach_exchange_sink(
            "sb-bs",
            "tenant-a",
            2,
            &bs_mount,
            bs_plugin,
            VfsSyncMode::BarrierSync,
            false,
        )
        .unwrap();
        let (bs_eng, rel_b) = mgr
            .resolve_mount_for_path("sb-bs", "/mnt/out/p1/b.bin")
            .unwrap();
        let fh_b = bs_eng.open_file(&rel_b, write_flags).unwrap().fh;
        bs_eng.write(fh_b, 0, b"bs-payload").unwrap();
        bs_eng.finalize_handle(fh_b, true).unwrap();
        // Not staged into host sink yet until BarrierSync flush!
        assert_eq!(target.staged.lock().unwrap().len(), 1);
        let flush_report = bs_eng.flush(2).unwrap();
        assert_eq!(flush_report.uploaded_files, 1);
        assert_eq!(target.staged.lock().unwrap().len(), 2);
        assert_eq!(target.staged.lock().unwrap()[1].3, "p1");
        assert_eq!(target.staged.lock().unwrap()[1].4, "b.bin");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sealed_pack_mount_supports_single_item_whole_partition_and_enforces_erofs() {
        let dir = temp_dir("pack");
        let mgr = SandboxVfsManager::new(&dir, OutboundEndpointPolicy::default()).unwrap();

        let item0 = b"hello-partition-0-item-0";
        let item1 = b"hello-partition-0-item-1";
        let item2 = b"hello-partition-1-item-0";
        let mut blob = Vec::new();
        blob.extend_from_slice(item0);
        blob.extend_from_slice(item1);
        blob.extend_from_slice(item2);
        let pack_digest = sha256_hex(&blob);

        let ranges = ExchangeRangesResponse {
            tenant: "tenant-a".to_owned(),
            exchange_id: "ex-read".to_owned(),
            durability: ExchangeDurabilityMode::Durable,
            writer_fence: 1,
            ranges: vec![
                ExchangeRangeEntry {
                    pack_id: "pack-1".to_owned(),
                    pack_digest: pack_digest.clone(),
                    partition_key: "p0".to_owned(),
                    item_key: "i0.txt".to_owned(),
                    offset: 0,
                    len: item0.len() as u64,
                    item_sha256: sha256_hex(item0),
                    producer_sandbox: Some("sb-0".to_owned()),
                    peer_hints: vec!["http://127.0.0.1:9201".to_owned()],
                },
                ExchangeRangeEntry {
                    pack_id: "pack-1".to_owned(),
                    pack_digest: pack_digest.clone(),
                    partition_key: "p0".to_owned(),
                    item_key: "i1.txt".to_owned(),
                    offset: item0.len() as u64,
                    len: item1.len() as u64,
                    item_sha256: sha256_hex(item1),
                    producer_sandbox: Some("sb-1".to_owned()),
                    peer_hints: vec!["http://127.0.0.1:9201".to_owned()],
                },
                ExchangeRangeEntry {
                    pack_id: "pack-1".to_owned(),
                    pack_digest: pack_digest.clone(),
                    partition_key: "p1".to_owned(),
                    item_key: "j0.txt".to_owned(),
                    offset: (item0.len() + item1.len()) as u64,
                    len: item2.len() as u64,
                    item_sha256: sha256_hex(item2),
                    producer_sandbox: Some("sb-2".to_owned()),
                    peer_hints: vec!["http://127.0.0.1:9201".to_owned()],
                },
            ],
            partitions: vec![
                ExchangePartitionRangeEntry {
                    pack_id: "pack-1".to_owned(),
                    pack_digest: pack_digest.clone(),
                    partition_key: "p0".to_owned(),
                    offset: 0,
                    len: (item0.len() + item1.len()) as u64,
                    item_count: 2,
                    partition_sha256: Some(sha256_hex(&blob[..item0.len() + item1.len()])),
                    peer_hints: vec!["http://127.0.0.1:9201".to_owned()],
                },
                ExchangePartitionRangeEntry {
                    pack_id: "pack-1".to_owned(),
                    pack_digest,
                    partition_key: "p1".to_owned(),
                    offset: (item0.len() + item1.len()) as u64,
                    len: item2.len() as u64,
                    item_count: 1,
                    partition_sha256: Some(sha256_hex(item2)),
                    peer_hints: vec!["http://127.0.0.1:9201".to_owned()],
                },
            ],
        };

        let reader = Arc::new(MockPackReader {
            blob,
            item_range_calls: AtomicU64::new(0),
            partition_span_calls: AtomicU64::new(0),
        });
        let plugin = Arc::new(
            SealedPackVirtualFsPlugin::new(
                &ranges,
                Arc::clone(&reader) as Arc<dyn SealedPackRangeReader>,
                None,
            )
            .unwrap(),
        );
        let mount = MountSpec {
            name: "in-packs".to_owned(),
            kind: MountKind::VirtualFs,
            mount_path: "/mnt/in".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadOnly,
            ..MountSpec::default()
        };
        mgr.attach_sealed_pack(
            "sb-reader",
            "tenant-a",
            1,
            &mount,
            Arc::clone(&plugin),
            false,
        )
        .unwrap();

        // Point read of p1/j0.txt hits single-item range reader once.
        let (eng, rel) = mgr
            .resolve_mount_for_path("sb-reader", "/mnt/in/p1/j0.txt")
            .unwrap();
        assert_eq!(eng.read_range_by_path(&rel, 0, 1024).unwrap(), item2);
        assert_eq!(reader.item_range_calls.load(Ordering::SeqCst), 1);

        // Whole-partition prefetch of p0 uses 1 partition span read for both items.
        assert_eq!(plugin.prefetch_partition("p0").unwrap(), 2);
        assert_eq!(reader.partition_span_calls.load(Ordering::SeqCst), 1);
        assert_eq!(eng.read_range_by_path("p0/i0.txt", 0, 1024).unwrap(), item0);
        assert_eq!(eng.read_range_by_path("p0/i1.txt", 0, 1024).unwrap(), item1);
        assert_eq!(reader.item_range_calls.load(Ordering::SeqCst), 1);

        // Strictly read-only (-EROFS).
        let err = eng
            .open_file(
                "p0/new.txt",
                OpenFlags {
                    write: true,
                    create: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, VfsError::ReadOnlyFs(_)));

        // Bounded prefetch cache (`Arc<[u8]>`) evicts oldest entries cleanly and
        // serves repeated sliced reads without redundant origin range reads.
        let bounded_plugin = SealedPackVirtualFsPlugin::new(
            &ranges,
            Arc::clone(&reader) as Arc<dyn SealedPackRangeReader>,
            None,
        )
        .unwrap()
        .with_max_prefetched_bytes(item0.len() + item1.len());
        assert_eq!(bounded_plugin.prefetch_partition("p0").unwrap(), 2);
        let calls_before = reader.item_range_calls.load(Ordering::SeqCst);
        for offset in (0..item0.len()).step_by(4) {
            let chunk = bounded_plugin
                .read("p0/i0.txt", offset as u64, 4)
                .expect("cached sliced read");
            assert_eq!(chunk, &item0[offset..(offset + 4).min(item0.len())]);
        }
        assert_eq!(
            reader.item_range_calls.load(Ordering::SeqCst),
            calls_before,
            "repeated sliced reads of prefetched item must hit Arc<[u8]> cache with 0 origin reads"
        );
        // Reading p1/j0.txt exceeds the tight byte cap and evicts older cached entries.
        assert_eq!(bounded_plugin.read("p1/j0.txt", 0, 1024).unwrap(), item2);
        let cache_guard = bounded_plugin
            .prefetched
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(cache_guard.total_bytes <= item0.len() + item1.len());
        drop(cache_guard);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_cache_miss_consults_peer_fetcher_with_fail_closed_tenant_auth_gate() {
        let dir = temp_dir("peer-chunk");
        let mgr = SandboxVfsManager::new(&dir, OutboundEndpointPolicy::default()).unwrap();

        let payload = vec![0x5a_u8; 32 * 1024];
        let digest = sha256_hex(&payload);
        let peer_fetcher = Arc::new(MockPeerChunkFetcher {
            data: payload.clone(),
            expected_digest: digest.clone(),
            calls: AtomicU64::new(0),
        });
        mgr.set_peer_chunk_fetcher(Some(Arc::clone(&peer_fetcher) as Arc<dyn PeerChunkFetcher>));

        // Private object store with CAS digest hint.
        let backend = Arc::new(InMemoryObjectStore::new(
            "https://s3.example.test",
            "models",
        ));
        backend.seed_object_with_cas_digest("weights.bin", payload.clone(), Some(digest.clone()));

        let cfg = ObjectStoreMountConfig {
            endpoint: "https://s3.example.test".to_owned(),
            bucket: "models".to_owned(),
            ..ObjectStoreMountConfig::default()
        };
        let opts = VfsEngineOptions::new(
            "models",
            "tenant-auth",
            "/mnt/models",
            dir.join("staging"),
            1,
            cfg,
        );
        let engine = MaboxVfsEngine::new(
            opts,
            Arc::clone(&backend) as Arc<dyn crate::VfsObjectStore>,
            Arc::clone(mgr.read_cache()),
        )
        .unwrap();

        // Authorize tenant-auth and read -> MUST hit peer fetcher with ZERO OSS get_range calls!
        let got = engine
            .read_range_by_path("weights.bin", 0, payload.len())
            .unwrap();
        assert_eq!(got, payload);
        assert_eq!(peer_fetcher.calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.stats().get_range_calls, 0);
        assert_eq!(mgr.read_cache().peer_stats().peer_chunk_hits, 1);

        // Unauthorized tenant MUST NOT consult peer fetcher (INV-SEC1 fail-closed).
        let unauth_key = TenantChunkKey {
            tenant_id: "tenant-unauth".to_owned(),
            endpoint_hash: crate::hash_endpoint("https://s3.example.test"),
            bucket: "models".to_owned(),
            object_key: "weights.bin".to_owned(),
            etag: "etag-1".to_owned(),
            chunk_idx: 0,
        };
        assert!(
            mgr.read_cache()
                .try_fetch_peer_chunk(&unauth_key, 0, 1024, Some(&digest), true)
                .is_none()
        );
        // Peer fetcher call count MUST remain 1 (never called for unauthorized tenant).
        assert_eq!(peer_fetcher.calls.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_prefetch_cache_evicts_coldest_via_lru_promotion_issue_145() {
        let mut cache = BoundedPrefetchCache::new(10);
        cache.insert("k1".to_owned(), Arc::from(&b"12345"[..]));
        cache.insert("k2".to_owned(), Arc::from(&b"67890"[..]));
        // Promote k1 so k2 becomes the LRU cold victim.
        assert_eq!(cache.get("k1").as_deref(), Some(&b"12345"[..]));
        cache.insert("k3".to_owned(), Arc::from(&b"abcde"[..]));
        assert!(
            cache.get("k1").is_some(),
            "hot k1 must survive LRU eviction"
        );
        assert!(cache.get("k2").is_none(), "cold k2 must be evicted first");
        assert!(cache.get("k3").is_some());
        assert_eq!(cache.total_bytes, 10);

        // Also exercise SealedPackVirtualFsPlugin::with_max_prefetched_bytes exact shrink boundary.
        let ranges = ExchangeRangesResponse {
            tenant: "acme".to_owned(),
            exchange_id: "ex-lru".to_owned(),
            durability: ExchangeDurabilityMode::Durable,
            writer_fence: 1,
            ranges: Vec::new(),
            partitions: Vec::new(),
        };
        let reader = Arc::new(MockPackReader {
            blob: Vec::new(),
            item_range_calls: AtomicU64::new(0),
            partition_span_calls: AtomicU64::new(0),
        });
        let plugin =
            SealedPackVirtualFsPlugin::new(&ranges, reader as Arc<dyn SealedPackRangeReader>, None)
                .expect("plugin");
        {
            let mut guard = plugin.prefetched.lock().unwrap();
            guard.insert("a".to_owned(), Arc::from(&b"12345"[..]));
            guard.insert("b".to_owned(), Arc::from(&b"67890"[..]));
            assert_eq!(guard.total_bytes, 10);
        }
        // Shrink ceiling to 5 -> evicts oldest ("a"), retains "b" at exact boundary 5 == 5.
        let plugin = plugin.with_max_prefetched_bytes(5);
        {
            let mut guard = plugin.prefetched.lock().unwrap();
            assert_eq!(guard.total_bytes, 5);
            assert!(guard.get("a").is_none());
            assert!(guard.get("b").is_some());
        }
        // Re-applying ceiling == total_bytes (5 == 5) must NOT evict "b".
        let plugin = plugin.with_max_prefetched_bytes(5);
        assert_eq!(plugin.prefetched.lock().unwrap().total_bytes, 5);
    }
}
