//! Node-side bridge connecting `mabox-storage` (`CoalescedPackSink`,
//! `LayerStore`, `PeerFallbackBackend`) with `mabox-vfs` (`SandboxVfsManager`,
//! `ExchangeSinkVirtualFsPlugin`, `SealedPackVirtualFsPlugin`, and
//! `TenantReadCache` peer chunk read-through) — Issue #84.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, PoisonError};

use mabox_control::{
    ExchangePackItem, ExchangePackPartition, ExchangePartitionRangeEntry, ExchangeRangeEntry,
    ExchangeRangesResponse, SealPackRequest,
};
use mabox_storage::pack::{
    CoalescedPackSink, PackItemEntry, PackManifest, PackPartitionSpan, SealedPack,
    read_pack_item_verified, read_partition_span_verified,
};
use mabox_storage::{Digest, LayerStore, PeerFallbackBackend, StorageError};
use mabox_vfs::{
    ExchangeSinkTarget, PeerChunkFetcher, SealedPackRangeReader, TenantChunkKey, VfsError,
};

/// Maps a host [`StorageError`] from [`CoalescedPackSink`] into a POSIX-accurate
/// [`VfsError`] (`-ENOSPC`, `-EACCES`, `-ENOENT`, or `-EIO`).
fn map_sink_storage_error(err: StorageError) -> VfsError {
    match err {
        StorageError::Io(io_err) => VfsError::Io(io_err),
        StorageError::BlobNotFound(d) => VfsError::NotFound(format!("pack blob {d} not found")),
        StorageError::ObjectNotFound(msg) => VfsError::NotFound(msg),
        StorageError::Backend(msg) => {
            if msg.contains("quota") {
                VfsError::NoSpace(msg)
            } else if msg.contains("cross-tenant") || msg.contains("stale exchange writer_fence") {
                VfsError::PermissionDenied(msg)
            } else {
                VfsError::BackendIo(msg)
            }
        }
        other => VfsError::BackendIo(other.to_string()),
    }
}

/// Bridges [`mabox_vfs::ExchangeSinkVirtualFsPlugin`] writes from guest
/// sandboxes directly into a host-local [`CoalescedPackSink`].
///
/// Any packs auto-sealed by `max_pack_bytes` / `max_pack_items` thresholds
/// during guest writes are queued for control-plane registration via
/// [`Self::drain_auto_sealed_packs`].
#[derive(Debug)]
pub struct HostCoalescedSinkTarget {
    sink: Arc<CoalescedPackSink>,
    auto_sealed: Mutex<Vec<SealedPack>>,
}

impl HostCoalescedSinkTarget {
    /// Creates a new VFS sink target backed by `sink`.
    #[must_use]
    pub fn new(sink: Arc<CoalescedPackSink>) -> Self {
        Self {
            sink,
            auto_sealed: Mutex::new(Vec::new()),
        }
    }

    /// Returns the underlying host [`CoalescedPackSink`].
    #[must_use]
    pub const fn sink(&self) -> &Arc<CoalescedPackSink> {
        &self.sink
    }

    /// Drains all packs that were auto-sealed during staged guest writes.
    #[must_use]
    pub fn drain_auto_sealed_packs(&self) -> Vec<SealedPack> {
        let mut guard = self
            .auto_sealed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }
}

impl ExchangeSinkTarget for HostCoalescedSinkTarget {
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
        let outcome = self
            .sink
            .stage_item(
                tenant_id,
                exchange_id,
                writer_fence,
                partition_key,
                item_key,
                data,
                producer_sandbox,
            )
            .map_err(map_sink_storage_error)?;
        if let Some(pack) = outcome.auto_sealed {
            self.auto_sealed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(pack);
        }
        Ok(())
    }
}

/// Bridges [`mabox_vfs::SealedPackVirtualFsPlugin`] Range reads into local
/// [`LayerStore`] `NVMe` and [`PeerFallbackBackend`] (`Local NVMe -> Peer HTTP
/// 206 Range -> OSS` with SHA-256 verification and automatic failover).
#[derive(Debug)]
pub struct PeerPackRangeReader {
    local_store: Option<LayerStore>,
    backend: Arc<PeerFallbackBackend>,
}

impl PeerPackRangeReader {
    /// Creates a new verified pack range reader backed by optional local
    /// [`LayerStore`] and [`PeerFallbackBackend`].
    #[must_use]
    pub const fn new(local_store: Option<LayerStore>, backend: Arc<PeerFallbackBackend>) -> Self {
        Self {
            local_store,
            backend,
        }
    }

    /// Returns the underlying [`PeerFallbackBackend`].
    #[must_use]
    pub const fn backend(&self) -> &Arc<PeerFallbackBackend> {
        &self.backend
    }

    /// Registers all live `peer_hints` from an [`ExchangeRangesResponse`] into
    /// the [`PeerFallbackBackend`]'s hint directory so subsequent Range reads
    /// target warm same-pool peers first.
    pub fn register_exchange_peer_hints(&self, ranges: &ExchangeRangesResponse) {
        let hints = self.backend.hints();
        for entry in &ranges.ranges {
            if !entry.peer_hints.is_empty()
                && let Ok(digest) = Digest::parse(&entry.pack_digest)
            {
                hints.register_blob_peers(&digest, &entry.peer_hints);
            }
        }
        for part in &ranges.partitions {
            if !part.peer_hints.is_empty()
                && let Ok(digest) = Digest::parse(&part.pack_digest)
            {
                hints.register_blob_peers(&digest, &part.peer_hints);
            }
        }
    }
}

impl SealedPackRangeReader for PeerPackRangeReader {
    fn read_item_range(
        &self,
        pack_digest: &str,
        offset: u64,
        len: u64,
        expected_item_sha256: &str,
        peer_hints: &[String],
    ) -> Result<Vec<u8>, VfsError> {
        let digest = Digest::parse(pack_digest)
            .map_err(|e| VfsError::InvalidInput(format!("invalid pack_digest: {e}")))?;
        let item_sha256 = Digest::parse(expected_item_sha256)
            .map_err(|e| VfsError::InvalidInput(format!("invalid item_sha256: {e}")))?;
        if !peer_hints.is_empty() {
            self.backend
                .hints()
                .register_blob_peers(&digest, peer_hints);
        }
        let entry = PackItemEntry {
            partition_key: String::new(),
            item_key: String::new(),
            offset,
            len,
            item_sha256,
            producer_sandbox: None,
            external_ref: None,
        };
        read_pack_item_verified(
            self.local_store.as_ref(),
            self.backend.as_ref(),
            &digest,
            &entry,
        )
        .map_err(map_sink_storage_error)
    }

    fn read_partition_span(
        &self,
        pack_digest: &str,
        partition: &ExchangePartitionRangeEntry,
        items: &[ExchangeRangeEntry],
    ) -> Result<Vec<(String, Vec<u8>)>, VfsError> {
        let digest = Digest::parse(pack_digest)
            .map_err(|e| VfsError::InvalidInput(format!("invalid pack_digest: {e}")))?;
        if !partition.peer_hints.is_empty() {
            self.backend
                .hints()
                .register_blob_peers(&digest, &partition.peer_hints);
        }
        let partition_sha256 = partition
            .partition_sha256
            .as_deref()
            .map(Digest::parse)
            .transpose()
            .map_err(|e| VfsError::InvalidInput(format!("invalid partition_sha256: {e}")))?;
        let span = PackPartitionSpan {
            partition_key: partition.partition_key.clone(),
            offset: partition.offset,
            len: partition.len,
            item_count: partition.item_count,
            partition_sha256,
        };
        let mut pack_items = Vec::with_capacity(items.len());
        for item in items {
            let item_sha256 = Digest::parse(&item.item_sha256)
                .map_err(|e| VfsError::InvalidInput(format!("invalid item_sha256: {e}")))?;
            pack_items.push(PackItemEntry {
                partition_key: item.partition_key.clone(),
                item_key: item.item_key.clone(),
                offset: item.offset,
                len: item.len,
                item_sha256,
                producer_sandbox: item.producer_sandbox.clone(),
                external_ref: None,
            });
        }
        let fetched = read_partition_span_verified(
            self.local_store.as_ref(),
            self.backend.as_ref(),
            &digest,
            &span,
            &pack_items,
        )
        .map_err(map_sink_storage_error)?;
        Ok(fetched
            .into_iter()
            .map(|(meta, bytes)| (meta.item_key, bytes))
            .collect())
    }
}

type ImmutableObjectKey = (String, String, String, String);

/// Host-side [`PeerChunkFetcher`] implementation wiring `mabox-vfs` 256 KiB
/// chunk cache misses into `Local NVMe CAS -> Same-Pool Peer NVMe -> OSS`.
#[derive(Debug)]
pub struct PeerCasChunkFetcher {
    local_store: Option<LayerStore>,
    backend: Arc<PeerFallbackBackend>,
    object_digests: Mutex<HashMap<ImmutableObjectKey, Digest>>,
}

impl PeerCasChunkFetcher {
    /// Creates a new peer CAS chunk fetcher for `TenantReadCache`.
    #[must_use]
    pub fn new(local_store: Option<LayerStore>, backend: Arc<PeerFallbackBackend>) -> Self {
        Self {
            local_store,
            backend,
            object_digests: Mutex::new(HashMap::new()),
        }
    }

    /// Registers an immutable object's SHA-256 CAS blob digest and candidate
    /// same-pool `peer_hints` so chunk misses for
    /// `(endpoint_hash, bucket, object_key, etag)` read through Peer CAS.
    pub fn register_immutable_object(
        &self,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
        etag: &str,
        digest: Digest,
        peer_hints: &[String],
    ) {
        if !peer_hints.is_empty() {
            self.backend
                .hints()
                .register_blob_peers(&digest, peer_hints);
        }
        self.object_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                (
                    endpoint_hash.to_owned(),
                    bucket.to_owned(),
                    object_key.to_owned(),
                    etag.to_owned(),
                ),
                digest,
            );
    }

    fn resolve_digest(
        &self,
        key: &TenantChunkKey,
        cas_digest_hint: Option<&str>,
    ) -> Option<Digest> {
        if let Some(raw) = cas_digest_hint
            && let Ok(digest) = Digest::parse(raw)
        {
            return Some(digest);
        }
        self.object_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(
                key.endpoint_hash.clone(),
                key.bucket.clone(),
                key.object_key.clone(),
                key.etag.clone(),
            ))
            .cloned()
    }
}

impl PeerChunkFetcher for PeerCasChunkFetcher {
    fn fetch_immutable_chunk(
        &self,
        chunk_key: &TenantChunkKey,
        chunk_start: u64,
        fetch_len: usize,
        cas_digest_hint: Option<&str>,
    ) -> Result<Option<Vec<u8>>, VfsError> {
        let fetch_len_u64 = u64::try_from(fetch_len)
            .map_err(|_| VfsError::InvalidInput("chunk fetch length exceeds u64".into()))?;
        if let Some(digest) = self.resolve_digest(chunk_key, cas_digest_hint) {
            // Tier 1: Local NVMe LayerStore CAS hit.
            if let Some(store) = &self.local_store
                && let Some(local_path) = store.local_object_path(&digest)
                && let Ok(mut file) = File::open(&local_path)
                && file.seek(SeekFrom::Start(chunk_start)).is_ok()
            {
                let mut buf = vec![0_u8; fetch_len];
                if file.read_exact(&mut buf).is_ok() {
                    return Ok(Some(buf));
                }
            }
            // Tier 2: Same-AZ Peer NVMe / HRW Tier-2 Cache HTTP 206 Range hit
            // (returns Ok(None) on peer miss/throttle/loss so `MaboxVfsEngine`
            // falls back cleanly to OSS).
            return self
                .backend
                .fetch_blob_range_peers_only_for_chunk(
                    &digest,
                    chunk_key.chunk_idx,
                    chunk_start,
                    fetch_len_u64,
                    &mut |_| Ok(()),
                )
                .map_err(map_sink_storage_error);
        }

        // Tier 2 fallback for immutable ObjectStore / OCI chunks keyed by
        // `SHA-256(tenant_id, endpoint_hash, bucket, object_key, etag, chunk_idx)`.
        // `TenantReadCache::try_fetch_peer_chunk` has already enforced mandatory
        // tenant authorization (`INV-SEC1`) and verified `etag` is non-empty.
        if !chunk_key.etag.is_empty()
            && self.backend.hints().has_any_peers_or_cache_nodes()
            && let Ok(chunk_digest) = Digest::parse(chunk_key.digest_hex())
        {
            return self
                .backend
                .fetch_blob_range_peers_only_for_chunk(
                    &chunk_digest,
                    chunk_key.chunk_idx,
                    0,
                    fetch_len_u64,
                    &mut |_| Ok(()),
                )
                .map_err(map_sink_storage_error);
        }

        Ok(None)
    }
}

/// Converts a sealed [`PackManifest`] from `mabox-storage` into a control-plane
/// [`SealPackRequest`] ready for `ControlRepository::seal_exchange_pack` or
/// `POST /v1/exchanges/{id}/packs`.
#[must_use]
pub fn pack_manifest_to_seal_request(
    manifest: &PackManifest,
    host_node_id: Option<String>,
    barrier_id: Option<String>,
    idempotency_key: Option<String>,
    now_unix_ms: u64,
) -> SealPackRequest {
    SealPackRequest {
        tenant: manifest.tenant_id.clone(),
        exchange_id: manifest.exchange_id.clone(),
        pack_id: manifest.pack_id.clone(),
        pack_digest: manifest.pack_digest.as_str().to_owned(),
        total_bytes: manifest.total_bytes,
        writer_fence: manifest.writer_fence,
        host_node_id,
        barrier_id,
        idempotency_key,
        partitions: manifest
            .partitions
            .values()
            .map(|p| ExchangePackPartition {
                partition_key: p.partition_key.clone(),
                offset: p.offset,
                len: p.len,
                item_count: p.item_count,
                partition_sha256: p.partition_sha256.as_ref().map(|d| d.as_str().to_owned()),
            })
            .collect(),
        items: manifest
            .items
            .iter()
            .map(|i| ExchangePackItem {
                partition_key: i.partition_key.clone(),
                item_key: i.item_key.clone(),
                offset: i.offset,
                len: i.len,
                item_sha256: i.item_sha256.as_str().to_owned(),
                producer_sandbox: i.producer_sandbox.clone(),
            })
            .collect(),
        now_unix_ms,
    }
}
