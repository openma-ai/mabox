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

const MAX_PEER_VFS_META_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PEER_VFS_META_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HRW Tier-2 candidates probed per miss before transparently failing
/// over to direct OSS (primary owner + at most one secondary fallback on peer
/// loss, timeout, or HTTP `429`).
const MAX_HRW_METADATA_ATTEMPTS: usize = 2;

/// Client-side masterless Rendezvous Hashing (HRW) same-AZ Tier-2 metadata and
/// `ListPage` fetcher (Issue #143 Phase 3).
///
/// Reuses `#85` `NodeRole::CacheOnly` endpoints from [`mabox_storage::PeerHintDirectory`]:
/// - Computes deterministic tenant-scoped HRW routing via [`mabox_core::rank_cache_nodes_hrw`]
///   with zero coordinator/master and `~1/N` key churn on node membership changes.
/// - Enforces strict `INV-SEC1` tenant scoping (every request includes `tenant_id`
///   and `TenantReadCache` gates calls on tenant prefix authorization).
/// - Fails over transparently (`Ok(None)`) to direct OSS on empty cache ring,
///   node loss, connect/read timeout, HTTP `429`, HTTP `404`, or `5xx`.
#[derive(Clone, Debug)]
pub struct PeerHrwMetadataFetcher {
    hints: mabox_storage::PeerHintDirectory,
    config: mabox_storage::PeerClientConfig,
}

impl PeerHrwMetadataFetcher {
    /// Creates a new same-AZ HRW Tier-2 metadata fetcher using the shared
    /// [`mabox_storage::PeerHintDirectory`] and [`mabox_storage::PeerClientConfig`].
    #[must_use]
    pub const fn new(
        hints: mabox_storage::PeerHintDirectory,
        config: mabox_storage::PeerClientConfig,
    ) -> Self {
        Self { hints, config }
    }

    /// Computes the deterministic tenant-scoped HRW key for one `HEAD` entry.
    #[must_use]
    pub fn metadata_hrw_key(
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
    ) -> String {
        format!("vfs-meta:{tenant_id}:{endpoint_hash}:{bucket}:{object_key}")
    }

    /// Computes the deterministic tenant-scoped HRW key for one `ListPage` entry.
    #[must_use]
    pub fn list_page_hrw_key(
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
    ) -> String {
        format!(
            "vfs-list:{tenant_id}:{endpoint_hash}:{bucket}:{prefix}:{}",
            continuation_token.unwrap_or("")
        )
    }

    /// Deterministically ranks healthy Tier-2 `CacheOnly` nodes for a metadata
    /// HRW key using [`mabox_core::rank_cache_nodes_hrw`].
    #[must_use]
    pub fn rank_nodes_for_key(&self, hrw_key: &str) -> Vec<mabox_storage::CacheNodeEndpoint> {
        let nodes = self.hints.cache_nodes();
        if nodes.is_empty() {
            return Vec::new();
        }
        mabox_core::rank_cache_nodes_hrw(hrw_key, 0, &nodes, |n| n.node_id.as_str())
            .into_iter()
            .cloned()
            .collect()
    }

    fn post_json_peer<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        hrw_key: &str,
        path: &str,
        body_req: &Req,
    ) -> Option<Resp> {
        let ranked = self.rank_nodes_for_key(hrw_key);
        if ranked.is_empty() {
            return None;
        }
        let body = serde_json::to_vec(body_req).ok()?;
        for candidate in ranked.into_iter().take(MAX_HRW_METADATA_ATTEMPTS) {
            match self.send_http_post_json(&candidate.peer_url, path, &body) {
                Ok(PeerJsonPostResult::Hit(resp_bytes)) => {
                    if let Ok(parsed) = serde_json::from_slice::<Resp>(&resp_bytes) {
                        return Some(parsed);
                    }
                    // Malformed response: fail over to next candidate or OSS.
                }
                Ok(PeerJsonPostResult::Miss) => {
                    // Primary HRW owner explicitly reported cache miss (404);
                    // do not fan out to non-owners, fall back directly to OSS.
                    return None;
                }
                Ok(PeerJsonPostResult::RetryableFailure) | Err(()) => {
                    // Node loss, timeout, 429, or 5xx: try secondary HRW node
                    // or transparently fail over to direct OSS.
                }
            }
        }
        None
    }

    fn send_http_post_json(
        &self,
        peer_url: &str,
        path: &str,
        body: &[u8],
    ) -> Result<PeerJsonPostResult, ()> {
        let (is_tls, host_port) = if let Some(rest) = peer_url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = peer_url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(());
        };
        let host_only = host_port
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']').map(|(h, _)| h))
            .or_else(|| host_port.rsplit_once(':').map(|(h, _)| h))
            .unwrap_or(host_port);

        let mut addrs = std::net::ToSocketAddrs::to_socket_addrs(host_port).map_err(|_| ())?;
        let mut connected = None;
        for addr in addrs.by_ref() {
            if let Ok(stream) =
                std::net::TcpStream::connect_timeout(&addr, self.config.connect_timeout)
            {
                connected = Some(stream);
                break;
            }
        }
        let stream = connected.ok_or(())?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(self.config.read_timeout));
        let _ = stream.set_write_timeout(Some(self.config.read_timeout));

        let mut req_buf = Vec::with_capacity(256 + body.len());
        req_buf.extend_from_slice(
            format!(
                "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            )
            .as_bytes(),
        );
        if let Some(token) = self.config.auth_token.as_deref() {
            req_buf.extend_from_slice(format!("Authorization: Bearer {token}\r\n").as_bytes());
        }
        req_buf.extend_from_slice(b"\r\n");
        req_buf.extend_from_slice(body);

        if is_tls {
            let tls_cfg = self.config.tls_client_config.as_ref().ok_or(())?;
            let server_name =
                rustls::pki_types::ServerName::try_from(host_only.to_owned()).map_err(|_| ())?;
            let conn =
                rustls::ClientConnection::new(Arc::clone(tls_cfg), server_name).map_err(|_| ())?;
            let mut tls_stream = rustls::StreamOwned::new(conn, stream);
            write_and_read_peer_json_response(&mut tls_stream, &req_buf)
        } else {
            let mut tcp = stream;
            write_and_read_peer_json_response(&mut tcp, &req_buf)
        }
    }
}

enum PeerJsonPostResult {
    Hit(Vec<u8>),
    Miss,
    RetryableFailure,
}

fn write_and_read_peer_json_response<S: Read + std::io::Write>(
    stream: &mut S,
    req_bytes: &[u8],
) -> Result<PeerJsonPostResult, ()> {
    stream.write_all(req_bytes).map_err(|_| ())?;
    stream.flush().map_err(|_| ())?;

    let mut reader = std::io::BufReader::new(stream);
    let mut status_line = String::new();
    let mut header_bytes = 0usize;
    let mut line_buf = Vec::new();
    let read_status =
        std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf).map_err(|_| ())?;
    if read_status == 0 || line_buf.len() > MAX_PEER_VFS_META_HEADER_BYTES {
        return Err(());
    }
    header_bytes += line_buf.len();
    status_line.push_str(std::str::from_utf8(&line_buf).map_err(|_| ())?);
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(())?;

    let mut content_length: Option<usize> = None;
    loop {
        line_buf.clear();
        let n = std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > MAX_PEER_VFS_META_HEADER_BYTES {
            return Err(());
        }
        let trimmed = std::str::from_utf8(&line_buf)
            .map_err(|_| ())?
            .trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().ok();
        }
    }

    match status_code {
        200 => {
            if let Some(len) = content_length {
                if len > MAX_PEER_VFS_META_RESPONSE_BYTES {
                    return Err(());
                }
                let mut body = vec![0_u8; len];
                reader.read_exact(&mut body).map_err(|_| ())?;
                Ok(PeerJsonPostResult::Hit(body))
            } else {
                let mut body = Vec::new();
                reader
                    .take((MAX_PEER_VFS_META_RESPONSE_BYTES + 1) as u64)
                    .read_to_end(&mut body)
                    .map_err(|_| ())?;
                if body.len() > MAX_PEER_VFS_META_RESPONSE_BYTES {
                    return Err(());
                }
                Ok(PeerJsonPostResult::Hit(body))
            }
        }
        404 => Ok(PeerJsonPostResult::Miss),
        429 | 500..=599 => Ok(PeerJsonPostResult::RetryableFailure),
        _ => Err(()),
    }
}

impl mabox_vfs::PeerMetadataFetcher for PeerHrwMetadataFetcher {
    fn fetch_metadata(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
        ttl: std::time::Duration,
    ) -> Result<Option<mabox_vfs::CachedMetadata>, VfsError> {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        if ttl_ms == 0 {
            return Ok(None);
        }
        let hrw_key = Self::metadata_hrw_key(tenant_id, endpoint_hash, bucket, object_key);
        let req = crate::peer_server::PeerVfsMetadataRequest {
            tenant_id: tenant_id.to_owned(),
            endpoint_hash: endpoint_hash.to_owned(),
            bucket: bucket.to_owned(),
            object_key: object_key.to_owned(),
            ttl_ms,
        };
        Ok(self.post_json_peer(&hrw_key, "/v1/peer/vfs/metadata", &req))
    }

    fn fetch_list_page(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        ttl: std::time::Duration,
    ) -> Result<Option<mabox_vfs::ListPage>, VfsError> {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        if ttl_ms == 0 {
            return Ok(None);
        }
        let hrw_key =
            Self::list_page_hrw_key(tenant_id, endpoint_hash, bucket, prefix, continuation_token);
        let req = crate::peer_server::PeerVfsListPageRequest {
            tenant_id: tenant_id.to_owned(),
            endpoint_hash: endpoint_hash.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
            continuation_token: continuation_token.map(ToOwned::to_owned),
            ttl_ms,
        };
        Ok(self.post_json_peer(&hrw_key, "/v1/peer/vfs/list-page", &req))
    }
}
