//! Intra-cluster peer artifact transfer client (`Local NVMe -> Peer -> Remote`).
//!
//! [`PeerFallbackBackend`] implements [`ArtifactBackend`] by attempting read-only
//! HTTP/HTTPS peer fetches (`GET /v1/peer/blobs/{digest}` with `Range` support and
//! `GET /v1/peer/manifests/{sandbox_id}/{checkpoint_id}`) from same-pool worker
//! peers advertised by the control plane before falling back to an optional
//! remote [`ArtifactBackend`] (OSS/S3/GCS or shared POSIX).
//!
//! Security & integrity invariants:
//! - Every full blob fetched from a peer is streamed to a temporary sibling file
//!   and SHA-256 verified against the requested [`Digest`] before entering local CAS.
//! - Every byte-range fetch (`fetch_blob_range_verified`) runs the caller's
//!   integrity validator (e.g., per-chunk SHA-256 verification in `LazyChunkedMemory`)
//!   and automatically fails over to the next peer or remote backend on corruption,
//!   HTTP `429 Too Many Requests`, timeouts, or transport errors.
//! - Concurrent cold fetches for the same blob digest on one worker coalesce into
//!   a single network download via an in-flight table.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use mabox_core::fsm::checkpoint::tier2_writeback::WriteBackReplication;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::writeback::{FileWriteBackOutcome, stream_file_to_tier2_writeback};
use crate::{
    ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, Digest, Sha256, StorageError,
    blob_key, hex_encode, manifest_digests, temp_sibling, validate_component, validate_manifest,
};

const DEFAULT_PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_PEER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_HINT_ENTRIES: usize = 2048;
const MAX_PEER_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const MAX_PEER_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const STREAM_COPY_BUFFER_BYTES: usize = 64 * 1024;
const PEER_POOL_MAX_IDLE_PER_HOST: usize = 16;
const PEER_POOL_MAX_HOSTS: usize = 64;
const PEER_POOL_IDLE_TTL: Duration = Duration::from_secs(30);

/// Default chunk granularity (256 KiB) used when deriving a Rendezvous Hashing
/// (HRW) `chunk_idx` from a byte-range `offset` (Issue #85 Phase 2).
pub const DEFAULT_PEER_SHARD_CHUNK_BYTES: u64 = 256 * 1024;

/// Healthy same-AZ Tier-2 `CacheOnly` node advertised by the control plane for
/// Rendezvous Hashing (HRW) chunk sharding (Issue #85 Phase 2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CacheNodeEndpoint {
    pub node_id: String,
    pub peer_url: String,
}

/// Configuration for [`PeerFallbackBackend`] outbound HTTP/HTTPS peer reads.
#[derive(Clone, Debug)]
pub struct PeerClientConfig {
    /// Optional Bearer token sent in `Authorization: Bearer <token>` on peer requests.
    pub auth_token: Option<String>,
    /// Optional `rustls` client configuration for `https://` / mTLS peer endpoints.
    pub tls_client_config: Option<Arc<ClientConfig>>,
    /// TCP connect timeout per peer attempt.
    pub connect_timeout: Duration,
    /// Socket read/write timeout per peer attempt.
    pub read_timeout: Duration,
    /// Maximum number of artifact-specific hint entries retained in [`PeerHintDirectory`].
    pub max_hint_entries: usize,
}

impl Default for PeerClientConfig {
    fn default() -> Self {
        Self {
            auth_token: None,
            tls_client_config: None,
            connect_timeout: DEFAULT_PEER_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_PEER_READ_TIMEOUT,
            max_hint_entries: DEFAULT_MAX_HINT_ENTRIES,
        }
    }
}

/// Validates and normalizes a peer base URL (`http://host:port` or `https://host:port`).
///
/// Rejects embedded credentials (`@`), query strings, fragments, non-root paths,
/// and control/whitespace characters so untrusted strings can never hijack URL
/// routing or inject HTTP headers.
#[must_use]
pub fn normalize_peer_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http://", rest)
    } else {
        let rest = trimmed.strip_prefix("https://")?;
        ("https://", rest)
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!("{scheme}{rest}"))
}

#[derive(Debug, Default)]
struct PeerHintState {
    default_peers: Vec<String>,
    cache_nodes: Vec<CacheNodeEndpoint>,
    artifact_peers: HashMap<String, Vec<String>>,
    artifact_order: VecDeque<String>,
}

/// Thread-safe, bounded directory mapping artifact keys (`cas:<sha256>`,
/// `cp:<sandbox>/<id>`) to candidate same-pool peer base URLs.
#[derive(Clone, Debug)]
pub struct PeerHintDirectory {
    state: Arc<RwLock<PeerHintState>>,
    max_entries: usize,
}

impl Default for PeerHintDirectory {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HINT_ENTRIES)
    }
}

impl PeerHintDirectory {
    /// Creates an empty peer hint directory with bounded artifact entry count.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            state: Arc::new(RwLock::new(PeerHintState::default())),
            max_entries: max_entries.max(16),
        }
    }

    /// Replaces the fallback list of default same-pool peer base URLs.
    pub fn set_default_peers(&self, peers: &[String]) {
        let normalized = dedup_normalized_peers(peers);
        if let Ok(mut guard) = self.state.write() {
            guard.default_peers = normalized;
        }
    }

    /// Appends one default same-pool peer base URL if valid and not already present.
    pub fn add_default_peer(&self, peer: &str) {
        let Some(norm) = normalize_peer_url(peer) else {
            return;
        };
        if let Ok(mut guard) = self.state.write()
            && !guard.default_peers.iter().any(|existing| existing == &norm)
        {
            guard.default_peers.push(norm);
        }
    }

    /// Records candidate peers for an arbitrary affinity key (`cas:<hex>` or `cp:<sb>/<id>`).
    pub fn register_artifact_peers(&self, artifact_key: &str, peers: &[String]) {
        let key = artifact_key.trim();
        if key.is_empty() {
            return;
        }
        let normalized = dedup_normalized_peers(peers);
        if normalized.is_empty() {
            return;
        }
        let Ok(mut guard) = self.state.write() else {
            return;
        };
        if let Some(existing) = guard.artifact_peers.get_mut(key) {
            // Put freshest hints at the front while keeping prior distinct peers as backups.
            let mut merged = normalized;
            for old in existing.iter() {
                if !merged.iter().any(|p| p == old) {
                    merged.push(old.clone());
                }
            }
            merged.truncate(8);
            *existing = merged;
            return;
        }
        while guard.artifact_peers.len() >= self.max_entries {
            if let Some(evicted) = guard.artifact_order.pop_front() {
                guard.artifact_peers.remove(&evicted);
            } else {
                break;
            }
        }
        guard.artifact_peers.insert(key.to_owned(), normalized);
        guard.artifact_order.push_back(key.to_owned());
    }

    /// Records candidate peers holding CAS blob `digest`.
    pub fn register_blob_peers(&self, digest: &Digest, peers: &[String]) {
        self.register_artifact_peers(&format!("cas:{}", digest.as_str()), peers);
    }

    /// Records candidate peers holding checkpoint `(sandbox_id, checkpoint_id)`.
    pub fn register_checkpoint_peers(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        peers: &[String],
    ) {
        self.register_artifact_peers(&format!("cp:{sandbox_id}/{checkpoint_id}"), peers);
    }

    /// Associates `peer_url` with every CAS blob digest referenced by `manifest`
    /// so subsequent blob and lazy UFFD range fetches target the serving peer first.
    pub fn record_manifest_blob_peers(&self, manifest: &CheckpointManifest, peer_url: &str) {
        let Some(norm) = normalize_peer_url(peer_url) else {
            return;
        };
        let peer_slice = [norm];
        self.register_checkpoint_peers(&manifest.sandbox_id, &manifest.checkpoint_id, &peer_slice);
        for digest in manifest_digests(manifest) {
            self.register_blob_peers(&digest, &peer_slice);
        }
    }

    /// Replaces the healthy same-AZ Tier-2 `CacheOnly` node ring advertised by
    /// the control plane for Rendezvous Hashing (HRW) chunk routing (Issue #85 Phase 2).
    pub fn set_cache_nodes(&self, nodes: &[CacheNodeEndpoint]) {
        let mut normalized: Vec<CacheNodeEndpoint> = Vec::with_capacity(nodes.len());
        for entry in nodes {
            let node_id = entry.node_id.trim();
            if node_id.is_empty() {
                continue;
            }
            let Some(peer_url) = normalize_peer_url(&entry.peer_url) else {
                continue;
            };
            if !normalized
                .iter()
                .any(|existing| existing.node_id == node_id)
            {
                normalized.push(CacheNodeEndpoint {
                    node_id: node_id.to_owned(),
                    peer_url,
                });
            }
        }
        normalized.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        if let Ok(mut guard) = self.state.write() {
            guard.cache_nodes = normalized;
        }
    }

    /// Returns the currently registered same-AZ Tier-2 `CacheOnly` nodes.
    #[must_use]
    pub fn cache_nodes(&self) -> Vec<CacheNodeEndpoint> {
        self.state
            .read()
            .map_or_else(|_| Vec::new(), |guard| guard.cache_nodes.clone())
    }

    /// Synchronizes the Tier-2 `CacheOnly` node ring from a Layer-1 [`crate::ClusterRingDiscovery`]
    /// source. If discovery fails, preserves the previously known ring (fail-closed static stability).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `discovery.discover_cache_nodes()` fails.
    pub fn sync_from_discovery(
        &self,
        discovery: &dyn crate::ClusterRingDiscovery,
    ) -> Result<usize, StorageError> {
        let nodes = discovery.discover_cache_nodes()?;
        self.set_cache_nodes(&nodes);
        Ok(self.cache_nodes().len())
    }

    /// Returns whether any default peers, artifact peer hints, or Tier-2 cache
    /// nodes are currently registered.
    #[must_use]
    pub fn has_any_peers_or_cache_nodes(&self) -> bool {
        self.state.read().is_ok_and(|guard| {
            !guard.default_peers.is_empty()
                || !guard.cache_nodes.is_empty()
                || !guard.artifact_peers.is_empty()
        })
    }

    /// Returns whether `peer_url` matches one of the currently registered Tier-2
    /// `CacheOnly` nodes.
    #[must_use]
    pub fn is_cache_node_url(&self, peer_url: &str) -> bool {
        let Some(norm) = normalize_peer_url(peer_url) else {
            return false;
        };
        self.state
            .read()
            .is_ok_and(|guard| guard.cache_nodes.iter().any(|n| n.peer_url == norm))
    }

    /// Deterministically ranks all registered same-AZ Tier-2 `CacheOnly` nodes
    /// for `(digest, chunk_idx)` using Rendezvous Hashing (HRW).
    #[must_use]
    pub fn rank_cache_nodes_for_chunk(
        &self,
        digest: &Digest,
        chunk_idx: u64,
    ) -> Vec<CacheNodeEndpoint> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        rank_cache_endpoints(&guard.cache_nodes, digest.as_str(), chunk_idx)
    }

    /// Selects the single primary same-AZ Tier-2 `CacheOnly` owner for
    /// `(digest, chunk_idx)` via Rendezvous Hashing (HRW) so each hot chunk is
    /// cached once per AZ with `~1/N` churn on membership changes.
    #[must_use]
    pub fn select_cache_node_for_chunk(
        &self,
        digest: &Digest,
        chunk_idx: u64,
    ) -> Option<CacheNodeEndpoint> {
        self.rank_cache_nodes_for_chunk(digest, chunk_idx)
            .into_iter()
            .next()
    }

    /// Returns ordered, deduplicated peer URLs for fetching CAS blob `digest`
    /// at `chunk_idx`:
    /// 1. Explicit `artifact_peers` hints (fresh `LocalOnly` checkpoints & `#84` Pack Blobs).
    /// 2. Primary Rendezvous-Hashed (HRW) same-AZ `CacheOnly` node for `(digest, chunk_idx)`.
    /// 3. Fallback `default_peers`.
    #[must_use]
    pub fn peers_for_blob_chunk(&self, digest: &Digest, chunk_idx: u64) -> Vec<String> {
        let key = format!("cas:{}", digest.as_str());
        self.peers_for_key_with_hrw(&key, digest.as_str(), chunk_idx)
    }

    /// Returns ordered, deduplicated peer URLs for fetching CAS blob `digest`.
    #[must_use]
    pub fn peers_for_blob(&self, digest: &Digest) -> Vec<String> {
        self.peers_for_blob_chunk(digest, 0)
    }

    /// Returns ordered, deduplicated peer URLs for fetching checkpoint `(sandbox_id, checkpoint_id)`.
    #[must_use]
    pub fn peers_for_checkpoint(&self, sandbox_id: &str, checkpoint_id: &str) -> Vec<String> {
        let key = format!("cp:{sandbox_id}/{checkpoint_id}");
        self.peers_for_key_with_hrw(&key, &key, 0)
    }

    fn peers_for_key_with_hrw(
        &self,
        key: &str,
        hrw_object_key: &str,
        chunk_idx: u64,
    ) -> Vec<String> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(specific) = guard.artifact_peers.get(key) {
            for peer in specific {
                if !out.iter().any(|p| p == peer) {
                    out.push(peer.clone());
                }
            }
        }
        if let Some(primary_cache) =
            select_primary_cache_endpoint(&guard.cache_nodes, hrw_object_key, chunk_idx)
            && !out.iter().any(|p| p == &primary_cache.peer_url)
        {
            out.push(primary_cache.peer_url);
        }
        for peer in &guard.default_peers {
            if !out.iter().any(|p| p == peer) {
                out.push(peer.clone());
            }
        }
        out
    }
}

fn rank_cache_endpoints(
    cache_nodes: &[CacheNodeEndpoint],
    object_key: &str,
    chunk_idx: u64,
) -> Vec<CacheNodeEndpoint> {
    if cache_nodes.is_empty() {
        return Vec::new();
    }
    mabox_core::rank_cache_nodes_hrw(object_key, chunk_idx, cache_nodes, |n| n.node_id.as_str())
        .into_iter()
        .cloned()
        .collect()
}

fn select_primary_cache_endpoint(
    cache_nodes: &[CacheNodeEndpoint],
    object_key: &str,
    chunk_idx: u64,
) -> Option<CacheNodeEndpoint> {
    rank_cache_endpoints(cache_nodes, object_key, chunk_idx)
        .into_iter()
        .next()
}

fn dedup_normalized_peers(peers: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(peers.len());
    for raw in peers {
        if let Some(norm) = normalize_peer_url(raw)
            && !out.iter().any(|existing| existing == &norm)
        {
            out.push(norm);
        }
    }
    out
}

/// Lock-free telemetry snapshot for [`PeerFallbackBackend`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerTransferStatsSnapshot {
    pub peer_blob_hits: u64,
    pub peer_range_hits: u64,
    pub peer_manifest_hits: u64,
    pub peer_bytes_fetched: u64,
    pub peer_error_failovers: u64,
    pub peer_corrupt_failovers: u64,
    pub peer_throttle_failovers: u64,
    pub remote_fallback_hits: u64,
    pub coalesced_blob_waits: u64,
    pub peer_connection_reuses: u64,
    pub tier2_writeback_publishes: u64,
}

#[derive(Debug, Default)]
struct PeerTransferStats {
    peer_blob_hits: AtomicU64,
    peer_range_hits: AtomicU64,
    peer_manifest_hits: AtomicU64,
    peer_bytes_fetched: AtomicU64,
    peer_error_failovers: AtomicU64,
    peer_corrupt_failovers: AtomicU64,
    peer_throttle_failovers: AtomicU64,
    remote_fallback_hits: AtomicU64,
    coalesced_blob_waits: AtomicU64,
    peer_connection_reuses: AtomicU64,
    tier2_writeback_publishes: AtomicU64,
}

impl PeerTransferStats {
    fn snapshot(&self) -> PeerTransferStatsSnapshot {
        PeerTransferStatsSnapshot {
            peer_blob_hits: self.peer_blob_hits.load(Ordering::Relaxed),
            peer_range_hits: self.peer_range_hits.load(Ordering::Relaxed),
            peer_manifest_hits: self.peer_manifest_hits.load(Ordering::Relaxed),
            peer_bytes_fetched: self.peer_bytes_fetched.load(Ordering::Relaxed),
            peer_error_failovers: self.peer_error_failovers.load(Ordering::Relaxed),
            peer_corrupt_failovers: self.peer_corrupt_failovers.load(Ordering::Relaxed),
            peer_throttle_failovers: self.peer_throttle_failovers.load(Ordering::Relaxed),
            remote_fallback_hits: self.remote_fallback_hits.load(Ordering::Relaxed),
            coalesced_blob_waits: self.coalesced_blob_waits.load(Ordering::Relaxed),
            peer_connection_reuses: self.peer_connection_reuses.load(Ordering::Relaxed),
            tier2_writeback_publishes: self.tier2_writeback_publishes.load(Ordering::Relaxed),
        }
    }
}

struct PooledPeerConn {
    reader: BufReader<PeerStream>,
    last_used: Instant,
}

#[derive(Default)]
struct PeerConnectionPool {
    idle: Mutex<HashMap<String, Vec<PooledPeerConn>>>,
}

impl fmt::Debug for PeerConnectionPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let idle_conns = self
            .idle
            .lock()
            .map_or(0, |guard| guard.values().map(Vec::len).sum());
        f.debug_struct("PeerConnectionPool")
            .field("idle_conns", &idle_conns)
            .finish()
    }
}

impl PeerConnectionPool {
    fn checkout(&self, peer_url: &str) -> Option<BufReader<PeerStream>> {
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = guard.get_mut(peer_url)?;
        let now = Instant::now();
        while let Some(conn) = list.pop() {
            if now.saturating_duration_since(conn.last_used) <= PEER_POOL_IDLE_TTL {
                if list.is_empty() {
                    guard.remove(peer_url);
                }
                return Some(conn.reader);
            }
        }
        guard.remove(peer_url);
        None
    }

    fn checkin(&self, peer_url: &str, reader: BufReader<PeerStream>) {
        if !reader.buffer().is_empty() {
            return;
        }
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if !guard.contains_key(peer_url) && guard.len() >= PEER_POOL_MAX_HOSTS {
            guard.retain(|_, list| {
                list.retain(|conn| {
                    now.saturating_duration_since(conn.last_used) <= PEER_POOL_IDLE_TTL
                });
                !list.is_empty()
            });
            if guard.len() >= PEER_POOL_MAX_HOSTS {
                return;
            }
        }
        let list = guard.entry(peer_url.to_owned()).or_default();
        list.retain(|conn| now.saturating_duration_since(conn.last_used) <= PEER_POOL_IDLE_TTL);
        if list.len() < PEER_POOL_MAX_IDLE_PER_HOST {
            list.push(PooledPeerConn {
                reader,
                last_used: now,
            });
        }
    }
}

#[derive(Debug)]
enum InFlightBlobState {
    Pending,
    Ready { file: Arc<File>, blob: BlobRef },
    Failed,
}

#[derive(Debug)]
struct InFlightBlob {
    state: Mutex<InFlightBlobState>,
    cv: Condvar,
}

struct InFlightLeaderGuard<'a> {
    in_flight_blobs: &'a Mutex<HashMap<Digest, Arc<InFlightBlob>>>,
    digest: Digest,
    entry: Arc<InFlightBlob>,
    fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase,
    outcome: Option<InFlightBlobState>,
}

impl InFlightLeaderGuard<'_> {
    fn set_ready(&mut self, file: Arc<File>, blob: BlobRef) {
        let (next, _) = mabox_core::fsm::checkpoint::InFlightFetchFsm::transition(
            self.fsm,
            mabox_core::fsm::checkpoint::InFlightFetchEvent::SetReady,
        );
        self.fsm = next;
        self.outcome = Some(InFlightBlobState::Ready { file, blob });
    }
}

impl Drop for InFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        let (next, effect) = mabox_core::fsm::checkpoint::InFlightFetchFsm::transition(
            self.fsm,
            mabox_core::fsm::checkpoint::InFlightFetchEvent::DropLeader,
        );
        self.fsm = next;
        let Some(effect) = effect else {
            return;
        };
        {
            let mut map = self
                .in_flight_blobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map
                .get(&self.digest)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.entry))
            {
                map.remove(&self.digest);
            }
        }
        let mut guard = self
            .entry
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = match effect {
            mabox_core::fsm::checkpoint::InFlightFetchEffect::RemoveAndPublishReady => {
                self.outcome.take().unwrap_or(InFlightBlobState::Failed)
            }
            mabox_core::fsm::checkpoint::InFlightFetchEffect::RemoveAndPublishFailed => {
                InFlightBlobState::Failed
            }
        };
        self.entry.cv.notify_all();
    }
}

impl InFlightBlob {
    fn new() -> Self {
        Self {
            state: Mutex::new(InFlightBlobState::Pending),
            cv: Condvar::new(),
        }
    }
}

/// 3-tier [`ArtifactBackend`] wrapper (`Local NVMe -> Peer -> Optional Remote`).
///
/// When `remote` is `None` (OSS-free `local` storage mode), `supports_remote_writes()`
/// returns `false` so [`crate::LayerStore`] performs zero remote uploads while still
/// serving cross-node template launches, `fork`s, and chunked UFFD `Range` restores
/// transparently over intra-cluster peers.
#[derive(Clone, Debug)]
pub struct PeerFallbackBackend {
    remote: Option<Arc<dyn ArtifactBackend>>,
    hints: PeerHintDirectory,
    config: PeerClientConfig,
    writeback_replication: WriteBackReplication,
    writeback_unsupported_peers: Arc<Mutex<HashSet<String>>>,
    stats: Arc<PeerTransferStats>,
    in_flight_blobs: Arc<Mutex<HashMap<Digest, Arc<InFlightBlob>>>>,
    conn_pool: Arc<PeerConnectionPool>,
}

impl PeerFallbackBackend {
    /// Creates a new peer-fallback backend wrapping an optional durable remote backend.
    ///
    /// When Tier-2 `CacheOnly` nodes with write-back enabled are registered in `hints`,
    /// immutable blob publishes (`publish_blob` / `publish_verified_blob` / `publish_raw_blob`)
    /// automatically promote to Tier-2 `NVMe` write-back (`R = 1` default, ADR-023) for ~13x
    /// faster burst absorption and immediate cross-node `1->50` Fork fan-out without waiting on
    /// Layer-0 OSS archival. Read-only `CacheOnly` peers (`405`) transparently fall back to
    /// `remote` and are cached so subsequent publishes incur zero probe overhead.
    #[must_use]
    pub fn new(
        remote: Option<Arc<dyn ArtifactBackend>>,
        hints: PeerHintDirectory,
        config: PeerClientConfig,
    ) -> Self {
        Self {
            remote,
            hints,
            config,
            writeback_replication: WriteBackReplication::Single,
            writeback_unsupported_peers: Arc::new(Mutex::new(HashSet::new())),
            stats: Arc::new(PeerTransferStats::default()),
            in_flight_blobs: Arc::new(Mutex::new(HashMap::new())),
            conn_pool: Arc::new(PeerConnectionPool::default()),
        }
    }

    /// Overrides the Tier-2 write-back replication policy (`Single` `R = 1` default, or
    /// `Chained { replicas: 2..=3 }` for cross-node `RPO = 0` burst write-back).
    #[must_use]
    pub const fn with_writeback_replication(mut self, replication: WriteBackReplication) -> Self {
        self.writeback_replication = replication;
        self
    }

    /// Attempts to stream `source` directly into HRW-ranked Tier-2 write-back `NVMe` node(s).
    ///
    /// Returns:
    /// - `Ok(Some(blob_ref))` when committed & dirty-pinned on Tier-2 `NVMe`.
    /// - `Ok(None)` when no Tier-2 write-back-capable node is available (caller falls back to
    ///   `self.remote`).
    /// - `Err(_)` when chained `R = 2/3` replication was explicitly requested and cannot be
    ///   satisfied (fail-closed, never silently downgrades cross-node redundancy).
    fn try_publish_via_tier2_writeback(
        &self,
        digest: &Digest,
        source: &Path,
    ) -> Result<Option<BlobRef>, StorageError> {
        let ranked = self.hints.rank_cache_nodes_for_chunk(digest, 0);
        if ranked.is_empty() {
            return Ok(None);
        }
        let head_url = &ranked[0].peer_url;
        if self
            .writeback_unsupported_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(head_url)
        {
            return Ok(None);
        }

        let target = usize::from(self.writeback_replication.target_replicas());
        if target > 1 && ranked.len() < target {
            return Err(StorageError::Backend(format!(
                "tier2 write-back replication R={target} requires at least {target} cache nodes, got {}",
                ranked.len()
            )));
        }

        match stream_file_to_tier2_writeback(
            &ranked,
            digest,
            source,
            self.writeback_replication,
            self.config.auth_token.as_deref(),
            self.config.tls_client_config.as_deref(),
            self.config.read_timeout,
        ) {
            Ok(FileWriteBackOutcome::Committed {
                bytes,
                replica_peers,
                ..
            }) => {
                self.hints.register_blob_peers(digest, &replica_peers);
                self.stats
                    .tier2_writeback_publishes
                    .fetch_add(1, Ordering::Relaxed);
                Ok(Some(BlobRef {
                    digest: digest.clone(),
                    bytes,
                }))
            }
            Ok(FileWriteBackOutcome::UnsupportedByPeer { peer_url }) => {
                self.writeback_unsupported_peers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(peer_url);
                Ok(None)
            }
            Err(err) => {
                if target > 1 || self.remote.is_none() {
                    return Err(err);
                }
                self.stats
                    .peer_error_failovers
                    .fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        }
    }

    /// Returns the shared [`PeerHintDirectory`] used to register peer hints from
    /// control-plane dispatches.
    #[must_use]
    pub fn hints(&self) -> &PeerHintDirectory {
        &self.hints
    }

    /// Returns a lock-free snapshot of peer hit, failover, coalescing, and remote
    /// fallback counters.
    #[must_use]
    pub fn stats(&self) -> PeerTransferStatsSnapshot {
        self.stats.snapshot()
    }

    fn fetch_blob_uncached(
        &self,
        digest: &Digest,
        destination: &Path,
    ) -> Result<BlobRef, StorageError> {
        let peers = self.hints.peers_for_blob(digest);
        let path = format!("/v1/peer/blobs/{}", digest.as_str());
        let mut last_error: Option<StorageError> = None;

        for peer in peers {
            match self.http_get_to_verified_blob(&peer, &path, digest, destination) {
                Ok(blob_ref) => {
                    self.stats.peer_blob_hits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .peer_bytes_fetched
                        .fetch_add(blob_ref.bytes, Ordering::Relaxed);
                    return Ok(blob_ref);
                }
                Err(PeerAttemptError::Corrupt(err)) => {
                    self.stats
                        .peer_corrupt_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
                Err(PeerAttemptError::Throttled(err)) => {
                    self.stats
                        .peer_throttle_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
                Err(PeerAttemptError::Other(err)) => {
                    self.stats
                        .peer_error_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
            }
        }

        if let Some(remote) = &self.remote {
            let blob = remote.fetch_blob(digest, destination)?;
            self.stats
                .remote_fallback_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(blob);
        }

        Err(last_error.unwrap_or_else(|| StorageError::ObjectNotFound(blob_key(digest))))
    }

    fn send_and_read_head(
        &self,
        peer_url: &str,
        request_path: &str,
        range_header: Option<&str>,
    ) -> Result<(BufReader<PeerStream>, HttpResponseHead), PeerAttemptError> {
        if let Some(mut reader) = self.conn_pool.checkout(peer_url) {
            let attempt = send_http_get(
                reader.get_mut(),
                peer_url,
                request_path,
                self.config.auth_token.as_deref(),
                range_header,
                true,
            )
            .and_then(|()| read_http_response_head(&mut reader));
            if let Ok(head) = attempt {
                self.stats
                    .peer_connection_reuses
                    .fetch_add(1, Ordering::Relaxed);
                return Ok((reader, head));
            }
            // Stale idle keep-alive socket (server timeout / reset): fall through
            // transparently and dial one fresh connection.
        }

        let mut stream = connect_peer_stream(peer_url, &self.config)?;
        send_http_get(
            &mut stream,
            peer_url,
            request_path,
            self.config.auth_token.as_deref(),
            range_header,
            true,
        )?;
        let mut reader = BufReader::new(stream);
        let head = read_http_response_head(&mut reader)?;
        Ok((reader, head))
    }

    fn http_get_to_verified_blob(
        &self,
        peer_url: &str,
        request_path: &str,
        expected_digest: &Digest,
        destination: &Path,
    ) -> Result<BlobRef, PeerAttemptError> {
        let (mut reader, head) = self.send_and_read_head(peer_url, request_path, None)?;
        match head.status {
            200 => {}
            429 => {
                return Err(PeerAttemptError::Throttled(StorageError::Backend(format!(
                    "peer {peer_url} throttled blob {} (HTTP 429)",
                    expected_digest.as_str()
                ))));
            }
            404 => {
                return Err(PeerAttemptError::Other(StorageError::ObjectNotFound(
                    blob_key(expected_digest),
                )));
            }
            other => {
                return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                    "peer {peer_url} returned HTTP {other} for blob {}",
                    expected_digest.as_str()
                ))));
            }
        }

        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
        }
        let temp_path = temp_sibling(destination);
        let write_result = (|| -> Result<BlobRef, PeerAttemptError> {
            let file = File::create(&temp_path)
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            let mut out =
                HashingWriter::new(BufWriter::with_capacity(STREAM_COPY_BUFFER_BYTES, file));
            let written = copy_http_body(&mut reader, &head, &mut out, None)?;
            if let Some(expected_len) = head.content_length
                && written != expected_len
            {
                return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                    "peer {peer_url} truncated blob {}: got {written} of {expected_len} bytes",
                    expected_digest.as_str()
                ))));
            }
            if head.keep_alive && reader.buffer().is_empty() {
                self.conn_pool.checkin(peer_url, reader);
            }
            out.flush()
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            let actual_digest = out.finalize_digest();
            if actual_digest != *expected_digest {
                return Err(PeerAttemptError::Corrupt(StorageError::CorruptBlob {
                    expected: expected_digest.clone(),
                    actual: actual_digest,
                }));
            }
            fs::rename(&temp_path, destination)
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            Ok(BlobRef {
                digest: actual_digest,
                bytes: written,
            })
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }

    fn http_get_bytes(
        &self,
        peer_url: &str,
        request_path: &str,
        range_header: Option<&str>,
        max_bytes: usize,
        expected_statuses: &[u16],
    ) -> Result<(u16, Vec<u8>), PeerAttemptError> {
        let (mut reader, head) = self.send_and_read_head(peer_url, request_path, range_header)?;
        if head.status == 429 {
            return Err(PeerAttemptError::Throttled(StorageError::Backend(format!(
                "peer {peer_url} throttled {request_path} (HTTP 429)"
            ))));
        }
        if head.status == 404 {
            return Err(PeerAttemptError::Other(StorageError::ObjectNotFound(
                request_path.to_owned(),
            )));
        }
        if !expected_statuses.contains(&head.status) {
            return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                "peer {peer_url} returned HTTP {} for {request_path}",
                head.status
            ))));
        }
        let mut buf = Vec::new();
        if let Some(len) = head.content_length {
            let cap = usize::try_from(len)
                .unwrap_or(max_bytes)
                .min(max_bytes)
                .min(64 * 1024);
            buf.reserve(cap);
        }
        let written = copy_http_body(&mut reader, &head, &mut buf, Some(max_bytes as u64))?;
        if let Some(expected_len) = head.content_length
            && written != expected_len
        {
            return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                "peer {peer_url} truncated response for {request_path}: got {written} of {expected_len} bytes"
            ))));
        }
        if head.keep_alive && reader.buffer().is_empty() {
            self.conn_pool.checkin(peer_url, reader);
        }
        Ok((head.status, buf))
    }
    /// Attempts to fetch byte range `[offset, offset + length)` from same-pool
    /// peers ONLY (never consulting the upstream remote store), verifying the
    /// payload via `verify` before returning `Ok(Some(bytes))`.
    ///
    /// Returns `Ok(None)` when no peer hints are registered or every peer fails
    /// / throttles, allowing callers (such as `mabox-vfs` 256 KiB chunk cache
    /// read-through) to fall back to their own origin object store.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on offset/length arithmetic overflow.
    pub fn fetch_blob_range_peers_only(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let chunk_idx = offset / DEFAULT_PEER_SHARD_CHUNK_BYTES;
        self.fetch_blob_range_peers_only_for_chunk(digest, chunk_idx, offset, length, verify)
    }

    /// Attempts to fetch byte range `[offset, offset + length)` from same-pool /
    /// same-AZ peers ONLY using an explicit `chunk_idx` for Rendezvous Hashing
    /// (HRW) sharding across Tier-2 `CacheOnly` nodes (Issue #85 Phase 2).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on offset/length arithmetic overflow.
    pub fn fetch_blob_range_peers_only_for_chunk(
        &self,
        digest: &Digest,
        chunk_idx: u64,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let (result, _last_err) =
            self.try_peers_blob_range_verified_with_err(digest, chunk_idx, offset, length, verify)?;
        Ok(result)
    }

    fn try_peers_blob_range_verified_with_err(
        &self,
        digest: &Digest,
        chunk_idx: u64,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<(Option<Vec<u8>>, Option<StorageError>), StorageError> {
        if length == 0 {
            verify(&[])?;
            return Ok((Some(Vec::new()), None));
        }
        let end_inclusive = offset
            .checked_add(length - 1)
            .ok_or_else(|| StorageError::Backend("peer range offset overflow".into()))?;
        let max_bytes = usize::try_from(length)
            .map_err(|_| StorageError::Backend("peer range length exceeds usize".into()))?;
        let range_header = format!("bytes={offset}-{end_inclusive}");
        let path = format!("/v1/peer/blobs/{}", digest.as_str());
        let peers = self.hints.peers_for_blob_chunk(digest, chunk_idx);
        let mut last_error: Option<StorageError> = None;

        for peer in peers {
            match self.http_get_bytes(&peer, &path, Some(&range_header), max_bytes, &[206, 200]) {
                Ok((status, bytes)) => {
                    if status == 200 && offset != 0 {
                        self.stats
                            .peer_error_failovers
                            .fetch_add(1, Ordering::Relaxed);
                        last_error = Some(StorageError::Backend(format!(
                            "peer {peer} ignored Range header and returned HTTP 200 for non-zero offset {offset}"
                        )));
                        continue;
                    }
                    if bytes.len() != max_bytes {
                        self.stats
                            .peer_corrupt_failovers
                            .fetch_add(1, Ordering::Relaxed);
                        last_error = Some(StorageError::Backend(format!(
                            "peer {peer} returned {} range bytes, expected {max_bytes}",
                            bytes.len()
                        )));
                        continue;
                    }
                    if let Err(err) = verify(&bytes) {
                        self.stats
                            .peer_corrupt_failovers
                            .fetch_add(1, Ordering::Relaxed);
                        last_error = Some(err);
                        continue;
                    }
                    self.stats.peer_range_hits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .peer_bytes_fetched
                        .fetch_add(length, Ordering::Relaxed);
                    return Ok((Some(bytes), None));
                }
                Err(PeerAttemptError::Corrupt(err)) => {
                    self.stats
                        .peer_corrupt_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
                Err(PeerAttemptError::Throttled(err)) => {
                    self.stats
                        .peer_throttle_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
                Err(PeerAttemptError::Other(err)) => {
                    self.stats
                        .peer_error_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
            }
        }
        Ok((None, last_error))
    }
}

impl ArtifactBackend for PeerFallbackBackend {
    fn supports_remote_writes(&self) -> bool {
        self.remote
            .as_ref()
            .is_some_and(|remote| remote.supports_remote_writes())
    }

    fn contains_blob(&self, digest: &Digest) -> Result<bool, StorageError> {
        self.remote
            .as_ref()
            .map_or(Ok(false), |remote| remote.contains_blob(digest))
    }

    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        if let Some(blob_ref) = self.try_publish_via_tier2_writeback(digest, source)? {
            return Ok(blob_ref);
        }
        let Some(remote) = &self.remote else {
            return Err(StorageError::Backend(
                "peer-only backend has no upstream remote store for publish_blob".into(),
            ));
        };
        remote.publish_blob(digest, source)
    }

    fn publish_verified_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        if let Some(blob_ref) = self.try_publish_via_tier2_writeback(digest, source)? {
            return Ok(blob_ref);
        }
        let Some(remote) = &self.remote else {
            return Err(StorageError::Backend(
                "peer-only backend has no upstream remote store for publish_verified_blob".into(),
            ));
        };
        remote.publish_verified_blob(digest, source, expected_bytes)
    }

    fn publish_raw_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        if let Some(blob_ref) = self.try_publish_via_tier2_writeback(digest, source)? {
            return Ok(blob_ref);
        }
        let Some(remote) = &self.remote else {
            return Err(StorageError::Backend(
                "peer-only backend has no upstream remote store for publish_raw_blob".into(),
            ));
        };
        remote.publish_raw_blob(digest, source, expected_bytes)
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
        // Coalesce concurrent cold fetches for the same immutable CAS digest on
        // this worker so only one peer/remote network GET executes.
        let (entry, is_leader) = {
            let mut map = self
                .in_flight_blobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = map.get(digest) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(InFlightBlob::new());
                map.insert(digest.clone(), Arc::clone(&created));
                (created, true)
            }
        };

        if !is_leader {
            let mut guard = entry
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while matches!(*guard, InFlightBlobState::Pending) {
                guard = entry
                    .cv
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if let InFlightBlobState::Ready { file, blob } = &*guard {
                let file = Arc::clone(file);
                let blob = blob.clone();
                drop(guard);
                copy_open_file_to_destination(&file, destination)?;
                self.stats
                    .coalesced_blob_waits
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(blob);
            }
            drop(guard);
            // Leader failed; retry independently.
            return self.fetch_blob_uncached(digest, destination);
        }

        let mut leader_guard = InFlightLeaderGuard {
            in_flight_blobs: &self.in_flight_blobs,
            digest: digest.clone(),
            entry,
            fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase::Pending,
            outcome: None,
        };
        let result = self.fetch_blob_uncached(digest, destination);
        if let Ok(blob) = &result
            && let Ok(file) = File::open(destination)
        {
            leader_guard.set_ready(Arc::new(file), blob.clone());
        }
        drop(leader_guard);
        result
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
        self.fetch_blob_range_verified(digest, offset, length, &mut |_| Ok(()))
    }

    fn fetch_blob_range_verified(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Vec<u8>, StorageError> {
        let chunk_idx = offset / DEFAULT_PEER_SHARD_CHUNK_BYTES;
        let (peer_hit, last_error) =
            self.try_peers_blob_range_verified_with_err(digest, chunk_idx, offset, length, verify)?;
        if let Some(bytes) = peer_hit {
            return Ok(bytes);
        }

        if let Some(remote) = &self.remote
            && remote.supports_range_fetch()
        {
            let bytes = remote.fetch_blob_range_verified(digest, offset, length, verify)?;
            self.stats
                .remote_fallback_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(bytes);
        }

        Err(last_error.unwrap_or_else(|| StorageError::ObjectNotFound(blob_key(digest))))
    }

    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Err(StorageError::Backend(
                "peer-only backend has no upstream remote store for publish_manifest".into(),
            ));
        };
        remote.publish_manifest(manifest)
    }

    fn precompressed_minimum_bytes(&self) -> Option<u64> {
        self.remote
            .as_ref()
            .and_then(|remote| remote.precompressed_minimum_bytes())
    }

    fn precompressed_level(&self) -> i32 {
        self.remote
            .as_ref()
            .map_or(crate::DEFAULT_COMPRESSION_LEVEL, |remote| {
                remote.precompressed_level()
            })
    }

    fn precompressed_streaming(&self) -> bool {
        self.remote
            .as_ref()
            .is_some_and(|remote| remote.precompressed_streaming())
    }

    fn publish_checkpoint(
        &self,
        manifest: &CheckpointManifest,
        blobs: &[BlobUpload],
    ) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Err(StorageError::Backend(
                "peer-only backend has no upstream remote store for publish_checkpoint".into(),
            ));
        };
        if self
            .hints
            .rank_cache_nodes_for_chunk(&manifest.base_layer.digest, 0)
            .is_empty()
        {
            return remote.publish_checkpoint(manifest, blobs);
        }
        let mut fallback_blobs: Vec<BlobUpload> = Vec::new();
        for upload in blobs {
            if self
                .try_publish_via_tier2_writeback(&upload.digest, &upload.source)?
                .is_none()
            {
                fallback_blobs.push(upload.clone());
            }
        }
        if fallback_blobs.is_empty() {
            return remote.publish_manifest(manifest);
        }
        remote.publish_checkpoint(manifest, &fallback_blobs)
    }

    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let peers = self.hints.peers_for_checkpoint(sandbox_id, checkpoint_id);
        let path = format!("/v1/peer/manifests/{sandbox_id}/{checkpoint_id}");
        let mut last_error: Option<StorageError> = None;

        for peer in peers {
            match self.http_get_bytes(&peer, &path, None, MAX_PEER_MANIFEST_BYTES, &[200]) {
                Ok((_, bytes)) => {
                    let parsed: CheckpointManifest = match serde_json::from_slice(&bytes) {
                        Ok(manifest) => manifest,
                        Err(err) => {
                            self.stats
                                .peer_corrupt_failovers
                                .fetch_add(1, Ordering::Relaxed);
                            last_error = Some(StorageError::Json(err));
                            continue;
                        }
                    };
                    if let Err(err) =
                        validate_manifest(&parsed, sandbox_id, checkpoint_id, Path::new(&path))
                    {
                        self.stats
                            .peer_corrupt_failovers
                            .fetch_add(1, Ordering::Relaxed);
                        last_error = Some(err);
                        continue;
                    }
                    if !self.hints.is_cache_node_url(&peer) {
                        self.hints.record_manifest_blob_peers(&parsed, &peer);
                    }
                    self.stats
                        .peer_manifest_hits
                        .fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .peer_bytes_fetched
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    return Ok(parsed);
                }
                Err(PeerAttemptError::Corrupt(err)) => {
                    self.stats
                        .peer_corrupt_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
                Err(PeerAttemptError::Throttled(err)) => {
                    self.stats
                        .peer_throttle_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
                Err(PeerAttemptError::Other(err)) => {
                    self.stats
                        .peer_error_failovers
                        .fetch_add(1, Ordering::Relaxed);
                    last_error = Some(err);
                }
            }
        }

        if let Some(remote) = &self.remote {
            let manifest = remote.fetch_manifest(sandbox_id, checkpoint_id)?;
            self.stats
                .remote_fallback_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(manifest);
        }

        Err(last_error.unwrap_or_else(|| {
            StorageError::ObjectNotFound(format!("manifests/{sandbox_id}/{checkpoint_id}.json"))
        }))
    }

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        remote.remove_manifest(sandbox_id, checkpoint_id)
    }

    fn publish_rootfs_chunk_index(
        &self,
        index: &crate::RootfsChunkIndex,
    ) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        remote.publish_rootfs_chunk_index(index)
    }

    fn fetch_rootfs_chunk_index(
        &self,
        rootfs_digest: &Digest,
    ) -> Result<Option<crate::RootfsChunkIndex>, StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(None);
        };
        remote.fetch_rootfs_chunk_index(rootfs_digest)
    }

    fn publish_oci_prefix_entry(
        &self,
        entry: &crate::OciPrefixIndexEntry,
    ) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        remote.publish_oci_prefix_entry(entry)
    }

    fn fetch_oci_prefix_entry(
        &self,
        prefix_key: &str,
    ) -> Result<Option<crate::OciPrefixIndexEntry>, StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(None);
        };
        remote.fetch_oci_prefix_entry(prefix_key)
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        remote.remove_blob(digest)
    }

    fn remove_blobs_batch(&self, digests: &[Digest]) -> Result<usize, StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(0);
        };
        remote.remove_blobs_batch(digests)
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        match &self.remote {
            Some(remote) => remote.list_blobs(),
            None => Ok(Vec::new()),
        }
    }

    fn list_blobs_with_metadata(&self) -> Result<Vec<crate::BlobMeta>, StorageError> {
        match &self.remote {
            Some(remote) => remote.list_blobs_with_metadata(),
            None => Ok(Vec::new()),
        }
    }

    fn publish_raw_blob_stream(
        &self,
        digest: &Digest,
        reader: Box<dyn std::io::Read + Send>,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        let Some(remote) = &self.remote else {
            return Err(StorageError::Backend(
                "peer-only backend has no upstream remote store for publish_raw_blob_stream".into(),
            ));
        };
        remote.publish_raw_blob_stream(digest, reader, expected_bytes)
    }

    fn list_pending_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        match &self.remote {
            Some(remote) => remote.list_pending_manifests(),
            None => Ok(Vec::new()),
        }
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        match &self.remote {
            Some(remote) => remote.list_manifests(),
            None => Ok(Vec::new()),
        }
    }
}

fn copy_open_file_to_destination(source: &File, destination: &Path) -> Result<(), StorageError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
    }
    let temp = temp_sibling(destination);
    let res = (|| -> Result<(), StorageError> {
        let mut out = File::create(&temp).map_err(StorageError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            let len = source.metadata().map_err(StorageError::Io)?.len();
            let mut buf = vec![0_u8; STREAM_COPY_BUFFER_BYTES];
            let mut offset = 0_u64;
            while offset < len {
                let to_read = usize::try_from((len - offset).min(buf.len() as u64)).unwrap_or(0);
                source
                    .read_exact_at(&mut buf[..to_read], offset)
                    .map_err(StorageError::Io)?;
                out.write_all(&buf[..to_read]).map_err(StorageError::Io)?;
                offset += to_read as u64;
            }
        }
        #[cfg(not(unix))]
        {
            let mut cloned = source.try_clone().map_err(StorageError::Io)?;
            use std::io::{Seek as _, SeekFrom};
            cloned.seek(SeekFrom::Start(0)).map_err(StorageError::Io)?;
            io::copy(&mut cloned, &mut out).map_err(StorageError::Io)?;
        }
        out.flush().map_err(StorageError::Io)?;
        drop(out);
        fs::rename(&temp, destination).map_err(StorageError::Io)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    res
}

enum PeerAttemptError {
    Corrupt(StorageError),
    Throttled(StorageError),
    Other(StorageError),
}

enum PeerStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for PeerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for PeerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

struct ParsedPeerEndpoint<'a> {
    https: bool,
    host_header: &'a str,
    host_only: &'a str,
    port: u16,
}

fn parse_peer_endpoint(peer_url: &str) -> Result<ParsedPeerEndpoint<'_>, PeerAttemptError> {
    let (https, authority, default_port) = if let Some(rest) = peer_url.strip_prefix("https://") {
        (true, rest, 443_u16)
    } else if let Some(rest) = peer_url.strip_prefix("http://") {
        (false, rest, 80_u16)
    } else {
        return Err(PeerAttemptError::Other(StorageError::Backend(format!(
            "unsupported peer URL scheme: {peer_url:?}"
        ))));
    };
    let (host_only, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = stripped.split_once(']') else {
            return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                "invalid IPv6 peer URL {peer_url:?}"
            ))));
        };
        let port = if let Some(port_str) = tail.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|_| {
                PeerAttemptError::Other(StorageError::Backend(format!(
                    "invalid port in peer URL {peer_url:?}"
                )))
            })?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                "invalid trailing authority in peer URL {peer_url:?}"
            ))));
        };
        (ipv6, port)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().map_err(|_| {
            PeerAttemptError::Other(StorageError::Backend(format!(
                "invalid port in peer URL {peer_url:?}"
            )))
        })?;
        (host, port)
    } else {
        (authority, default_port)
    };
    Ok(ParsedPeerEndpoint {
        https,
        host_header: authority,
        host_only,
        port,
    })
}

fn connect_peer_stream(
    peer_url: &str,
    config: &PeerClientConfig,
) -> Result<PeerStream, PeerAttemptError> {
    let parsed = parse_peer_endpoint(peer_url)?;
    let addrs: Vec<SocketAddr> = (parsed.host_only, parsed.port)
        .to_socket_addrs()
        .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?
        .collect();
    if addrs.is_empty() {
        return Err(PeerAttemptError::Other(StorageError::Backend(format!(
            "peer host {peer_url} resolved to zero addresses"
        ))));
    }
    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, config.connect_timeout) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let tcp = connected.ok_or_else(|| {
        PeerAttemptError::Other(StorageError::Io(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "failed to connect to peer")
        })))
    })?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(config.read_timeout));
    let _ = tcp.set_write_timeout(Some(config.read_timeout));

    if !parsed.https {
        return Ok(PeerStream::Plain(tcp));
    }

    let Some(tls_cfg) = &config.tls_client_config else {
        return Err(PeerAttemptError::Other(StorageError::Backend(format!(
            "https peer URL {peer_url} requires PeerClientConfig::tls_client_config"
        ))));
    };
    let server_name = ServerName::try_from(parsed.host_only.to_owned()).map_err(|_| {
        PeerAttemptError::Other(StorageError::Backend(format!(
            "invalid TLS server name in peer URL {peer_url}"
        )))
    })?;
    let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name)
        .map_err(|e| PeerAttemptError::Other(StorageError::Backend(format!("TLS error: {e}"))))?;
    Ok(PeerStream::Tls(Box::new(StreamOwned::new(conn, tcp))))
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finalize_digest(self) -> Digest {
        drop(self.inner);
        Digest(hex_encode(&self.hasher.finalize()))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn send_http_get(
    stream: &mut PeerStream,
    peer_url: &str,
    request_path: &str,
    auth_token: Option<&str>,
    range_header: Option<&str>,
    keep_alive: bool,
) -> Result<(), PeerAttemptError> {
    let parsed = parse_peer_endpoint(peer_url)?;
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let mut req = format!(
        "GET {request_path} HTTP/1.1\r\nHost: {}\r\nConnection: {connection}\r\n",
        parsed.host_header
    );
    if let Some(token) = auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        req.push_str("Authorization: Bearer ");
        req.push_str(token);
        req.push_str("\r\n");
    }
    if let Some(range) = range_header {
        req.push_str("Range: ");
        req.push_str(range);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
    stream
        .flush()
        .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
    Ok(())
}

struct HttpResponseHead {
    status: u16,
    content_length: Option<u64>,
    chunked: bool,
    keep_alive: bool,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
    limit_message: &str,
) -> Result<usize, PeerAttemptError> {
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let n = reader
        .by_ref()
        .take(cap)
        .read_line(out)
        .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
    if n > max_bytes {
        return Err(PeerAttemptError::Other(StorageError::Backend(
            limit_message.to_owned(),
        )));
    }
    Ok(n)
}

#[allow(clippy::too_many_lines)]
fn read_http_response_head<R: BufRead>(
    reader: &mut R,
) -> Result<HttpResponseHead, PeerAttemptError> {
    let mut total_header_bytes = 0_usize;
    let mut status_line = String::new();
    let n = read_bounded_line(
        reader,
        &mut status_line,
        MAX_PEER_RESPONSE_HEADER_BYTES,
        "peer HTTP response headers exceed limit",
    )?;
    if n == 0 {
        return Err(PeerAttemptError::Other(StorageError::Backend(
            "peer closed connection before HTTP status line".into(),
        )));
    }
    total_header_bytes += n;
    let mut parts = status_line.split_whitespace();
    let http_ver = parts.next().unwrap_or("");
    let is_http_1_0 = http_ver.eq_ignore_ascii_case("HTTP/1.0");
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            PeerAttemptError::Other(StorageError::Backend(format!(
                "invalid HTTP status line from peer: {:?}",
                status_line.trim()
            )))
        })?;

    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    loop {
        let mut line = String::new();
        let remaining = MAX_PEER_RESPONSE_HEADER_BYTES.saturating_sub(total_header_bytes);
        let read = read_bounded_line(
            reader,
            &mut line,
            remaining,
            "peer HTTP response headers exceed limit",
        )?;
        if read == 0 {
            return Err(PeerAttemptError::Other(StorageError::Backend(
                "peer closed connection inside HTTP headers".into(),
            )));
        }
        total_header_bytes = total_header_bytes.saturating_add(read);
        if total_header_bytes > MAX_PEER_RESPONSE_HEADER_BYTES {
            return Err(PeerAttemptError::Other(StorageError::Backend(
                "peer HTTP response headers exceed limit".into(),
            )));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim();
            let val = value.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed = val.parse::<u64>().map_err(|_| {
                    PeerAttemptError::Other(StorageError::Backend(format!(
                        "invalid Content-Length header from peer: {val:?}"
                    )))
                })?;
                if let Some(existing) = content_length
                    && existing != parsed
                {
                    return Err(PeerAttemptError::Other(StorageError::Backend(
                        "conflicting Content-Length headers from peer".into(),
                    )));
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                let tokens: Vec<&str> = val.split(',').map(str::trim).collect();
                if chunked || tokens.len() != 1 || !tokens[0].eq_ignore_ascii_case("chunked") {
                    return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                        "unsupported Transfer-Encoding from peer: {val:?}"
                    ))));
                }
                chunked = true;
            } else if key.eq_ignore_ascii_case("connection") {
                for token in val.split(',').map(str::trim) {
                    if token.eq_ignore_ascii_case("close") {
                        connection_close = true;
                    } else if token.eq_ignore_ascii_case("keep-alive") {
                        connection_keep_alive = true;
                    }
                }
            }
        }
    }

    if chunked && content_length.is_some() {
        return Err(PeerAttemptError::Other(StorageError::Backend(
            "conflicting Transfer-Encoding and Content-Length headers from peer".into(),
        )));
    }

    let keep_alive = !connection_close
        && (!is_http_1_0 || connection_keep_alive)
        && (content_length.is_some() || chunked);

    Ok(HttpResponseHead {
        status,
        content_length,
        chunked,
        keep_alive,
    })
}

/// Validates and parses an HTTP response head from raw bytes (exposed for
/// Ring-4 Bolero fuzzing and framing regression verification).
///
/// # Errors
///
/// Returns [`StorageError`] on malformed status lines, conflicting
/// `Content-Length`, or unsupported/conflicting `Transfer-Encoding`.
pub fn parse_peer_http_response_head_bytes(
    raw: &[u8],
) -> Result<(u16, Option<u64>, bool), StorageError> {
    let mut cursor = io::Cursor::new(raw);
    match read_http_response_head(&mut cursor) {
        Ok(head) => Ok((head.status, head.content_length, head.chunked)),
        Err(
            PeerAttemptError::Corrupt(err)
            | PeerAttemptError::Throttled(err)
            | PeerAttemptError::Other(err),
        ) => Err(err),
    }
}

/// Decodes a chunked peer HTTP response body from raw bytes (exposed for
/// Ring-4 Bolero fuzzing and framing regression verification).
///
/// # Errors
///
/// Returns [`StorageError`] on malformed chunk sizes, missing CRLF, or size limits.
pub fn decode_peer_chunked_body_bytes(
    raw: &[u8],
    max_bytes: Option<u64>,
) -> Result<Vec<u8>, StorageError> {
    let mut cursor = io::Cursor::new(raw);
    let mut out = Vec::new();
    match copy_chunked_body(&mut cursor, &mut out, max_bytes) {
        Ok(_) => Ok(out),
        Err(
            PeerAttemptError::Corrupt(err)
            | PeerAttemptError::Throttled(err)
            | PeerAttemptError::Other(err),
        ) => Err(err),
    }
}

fn copy_http_body<W: Write>(
    reader: &mut BufReader<PeerStream>,
    head: &HttpResponseHead,
    out: &mut W,
    max_bytes: Option<u64>,
) -> Result<u64, PeerAttemptError> {
    if head.chunked {
        return copy_chunked_body(reader, out, max_bytes);
    }
    let mut total = 0_u64;
    let mut buf = vec![0_u8; STREAM_COPY_BUFFER_BYTES];
    if let Some(expected) = head.content_length {
        if let Some(limit) = max_bytes
            && expected > limit
        {
            return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                "peer response Content-Length {expected} exceeds max {limit}"
            ))));
        }
        let mut remaining = expected;
        while remaining > 0 {
            let chunk_cap = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(0);
            let n = reader
                .read(&mut buf[..chunk_cap])
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            total += n as u64;
            remaining -= n as u64;
        }
        return Ok(total);
    }
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if let Some(limit) = max_bytes
            && total > limit
        {
            return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                "peer response body exceeds max {limit} bytes"
            ))));
        }
        out.write_all(&buf[..n])
            .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
    }
    Ok(total)
}

fn copy_chunked_body<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    max_bytes: Option<u64>,
) -> Result<u64, PeerAttemptError> {
    let mut total = 0_u64;
    let mut buf = vec![0_u8; STREAM_COPY_BUFFER_BYTES];
    loop {
        let mut size_line = String::new();
        let n = read_bounded_line(
            reader,
            &mut size_line,
            MAX_PEER_RESPONSE_HEADER_BYTES,
            "peer HTTP chunk size line exceeds limit",
        )?;
        if n == 0 {
            return Err(PeerAttemptError::Other(StorageError::Backend(
                "unexpected EOF reading chunked peer body".into(),
            )));
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = u64::from_str_radix(hex, 16).map_err(|_| {
            PeerAttemptError::Other(StorageError::Backend(format!(
                "invalid chunk size from peer: {hex:?}"
            )))
        })?;
        if chunk_len == 0 {
            break;
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(0);
            reader
                .read_exact(&mut buf[..to_read])
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            total = total.saturating_add(to_read as u64);
            if let Some(limit) = max_bytes
                && total > limit
            {
                return Err(PeerAttemptError::Other(StorageError::Backend(format!(
                    "chunked peer response exceeds max {limit} bytes"
                ))));
            }
            out.write_all(&buf[..to_read])
                .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
            remaining -= to_read as u64;
        }
        let mut crlf = [0_u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| PeerAttemptError::Other(StorageError::Io(e)))?;
        if &crlf != b"\r\n" {
            return Err(PeerAttemptError::Other(StorageError::Backend(
                "missing CRLF after chunked peer payload".into(),
            )));
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::{PeerHintDirectory, normalize_peer_url};
    use crate::Digest;

    #[test]
    fn normalize_peer_url_validates_scheme_and_rejects_smuggling() {
        assert_eq!(
            normalize_peer_url("http://10.0.0.5:9201/").as_deref(),
            Some("http://10.0.0.5:9201")
        );
        assert_eq!(
            normalize_peer_url("https://worker-1.internal:9201///").as_deref(),
            Some("https://worker-1.internal:9201")
        );
        assert_eq!(
            normalize_peer_url("http://[::1]:9201").as_deref(),
            Some("http://[::1]:9201")
        );
        assert!(normalize_peer_url("").is_none());
        assert!(normalize_peer_url("ftp://10.0.0.5:9201").is_none());
        assert!(normalize_peer_url("http://user:pass@10.0.0.5:9201").is_none());
        assert!(normalize_peer_url("http://10.0.0.5:9201/extra").is_none());
        assert!(normalize_peer_url("http://10.0.0.5:9201?q=1").is_none());
        assert!(normalize_peer_url("http://10.0.0.5:9201\r\nX-Evil: 1").is_none());
    }

    #[test]
    fn peer_hint_directory_deduplicates_orders_and_bounds_entries() {
        let dir = PeerHintDirectory::new(2);
        let d1 = Digest::parse("1".repeat(64)).expect("d1");
        let d2 = Digest::parse("2".repeat(64)).expect("d2");
        let d3 = Digest::parse("3".repeat(64)).expect("d3");

        dir.register_blob_peers(
            &d1,
            &[
                "http://10.0.0.1:9201/".to_owned(),
                "http://10.0.0.1:9201".to_owned(),
                "http://bad@host:9201".to_owned(),
                "http://10.0.0.2:9201".to_owned(),
            ],
        );
        assert_eq!(
            dir.peers_for_blob(&d1),
            vec![
                "http://10.0.0.1:9201".to_owned(),
                "http://10.0.0.2:9201".to_owned()
            ]
        );

        dir.register_blob_peers(&d2, &["http://10.0.0.3:9201".to_owned()]);
        dir.register_blob_peers(&d3, &["http://10.0.0.4:9201".to_owned()]);
        // Bound max_entries = 2 keeps most recently inserted entries cleanly.
        assert_eq!(
            dir.peers_for_blob(&d3),
            vec!["http://10.0.0.4:9201".to_owned()]
        );
    }

    #[test]
    fn bounded_http_line_reads_reject_oversized_status_header_and_chunk_lines() {
        use std::io::Cursor;

        use super::{MAX_PEER_RESPONSE_HEADER_BYTES, copy_chunked_body, read_http_response_head};

        let oversized_status = format!(
            "HTTP/1.1 200 {}\r\n\r\n",
            "A".repeat(MAX_PEER_RESPONSE_HEADER_BYTES + 64)
        );
        let mut status_reader = Cursor::new(oversized_status.as_bytes());
        assert!(read_http_response_head(&mut status_reader).is_err());

        let oversized_header = format!(
            "HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n",
            "B".repeat(MAX_PEER_RESPONSE_HEADER_BYTES + 64)
        );
        let mut header_reader = Cursor::new(oversized_header.as_bytes());
        assert!(read_http_response_head(&mut header_reader).is_err());

        let oversized_chunk = format!("{}\r\n", "0".repeat(MAX_PEER_RESPONSE_HEADER_BYTES + 64));
        let mut chunk_reader = Cursor::new(oversized_chunk.as_bytes());
        let mut out = Vec::new();
        assert!(copy_chunked_body(&mut chunk_reader, &mut out, Some(1024)).is_err());
    }

    #[test]
    fn in_flight_leader_drop_guard_wakes_followers_on_panic() {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        use super::{InFlightBlob, InFlightBlobState, InFlightLeaderGuard};

        let map = Arc::new(Mutex::new(HashMap::new()));
        let digest = Digest::parse("a".repeat(64)).expect("digest");
        let entry = Arc::new(InFlightBlob::new());
        map.lock()
            .expect("lock")
            .insert(digest.clone(), Arc::clone(&entry));

        let follower_entry = Arc::clone(&entry);
        let follower = std::thread::spawn(move || {
            let mut guard = follower_entry.state.lock().expect("state");
            while matches!(*guard, InFlightBlobState::Pending) {
                guard = follower_entry.cv.wait(guard).expect("wait");
            }
            matches!(*guard, InFlightBlobState::Failed)
        });

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _leader_guard = InFlightLeaderGuard {
                in_flight_blobs: &map,
                digest: digest.clone(),
                entry: Arc::clone(&entry),
                fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase::Pending,
                outcome: None,
            };
            panic!("simulated backend panic");
        }));
        assert!(panic_res.is_err());
        assert!(
            follower.join().expect("follower joined"),
            "follower must wake with Failed state instead of deadlocking"
        );
        assert!(!map.lock().expect("lock").contains_key(&digest));
    }

    #[test]
    fn hrw_cache_nodes_shard_chunks_deterministically_with_minimal_churn() {
        use super::{CacheNodeEndpoint, PeerHintDirectory};

        let dir = PeerHintDirectory::default();
        let three_nodes = vec![
            CacheNodeEndpoint {
                node_id: "cache-a1".to_owned(),
                peer_url: "http://10.85.1.1:9201".to_owned(),
            },
            CacheNodeEndpoint {
                node_id: "cache-a2".to_owned(),
                peer_url: "http://10.85.1.2:9201".to_owned(),
            },
            CacheNodeEndpoint {
                node_id: "cache-a3".to_owned(),
                peer_url: "http://10.85.1.3:9201".to_owned(),
            },
        ];
        dir.set_cache_nodes(&three_nodes);

        let digest = Digest::parse("a".repeat(64)).expect("digest");
        let mut counts = std::collections::HashMap::<String, usize>::new();
        let mut assignments_3 = Vec::with_capacity(600);
        for chunk_idx in 0..600_u64 {
            let winner = dir
                .select_cache_node_for_chunk(&digest, chunk_idx)
                .expect("winner");
            // Determinism check: repeated selection returns identical node.
            assert_eq!(
                dir.select_cache_node_for_chunk(&digest, chunk_idx)
                    .expect("repeat"),
                winner
            );
            *counts.entry(winner.node_id.clone()).or_insert(0) += 1;
            assignments_3.push(winner.node_id);
        }
        // Every node receives a roughly balanced share (~200/600).
        for node in &three_nodes {
            let share = counts.get(&node.node_id).copied().unwrap_or(0);
            assert!(
                (140..=260).contains(&share),
                "expected balanced HRW share for {}, got {share}/600",
                node.node_id
            );
        }

        // Adding a 4th node remaps only ~1/4 of chunks (never reassigning between old nodes).
        let mut four_nodes = three_nodes.clone();
        four_nodes.push(CacheNodeEndpoint {
            node_id: "cache-a4".to_owned(),
            peer_url: "http://10.85.1.4:9201".to_owned(),
        });
        dir.set_cache_nodes(&four_nodes);
        let mut moved = 0_usize;
        for (idx, old_owner) in assignments_3.iter().enumerate() {
            let new_owner = dir
                .select_cache_node_for_chunk(&digest, idx as u64)
                .expect("winner 4")
                .node_id;
            if &new_owner != old_owner {
                assert_eq!(
                    new_owner, "cache-a4",
                    "HRW addition must only move keys onto the newly added node"
                );
                moved += 1;
            }
        }
        assert!(
            (100..=200).contains(&moved),
            "expected ~1/4 (~150/600) HRW churn on 3->4 scale-out, got {moved}"
        );

        // Explicit artifact peer_hints ALWAYS rank ahead of the HRW cache node.
        dir.register_blob_peers(&digest, &["http://10.85.1.99:9201".to_owned()]);
        let peers = dir.peers_for_blob_chunk(&digest, 7);
        assert_eq!(peers[0], "http://10.85.1.99:9201");
        assert_eq!(
            peers.len(),
            2,
            "should yield explicit peer hint + single primary HRW cache node"
        );
    }

    #[test]
    fn peer_cas_backend_delegates_oci_prefix_entries_to_upstream() {
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        use super::{PeerClientConfig, PeerFallbackBackend};
        use crate::{ArtifactBackend, FilesystemObjectStore, ObjectArtifactBackend};

        let root = std::env::temp_dir().join(format!(
            "mabox-peer-oci-prefix-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let upstream: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(root.join("remote")),
        ));
        let peer_backend = PeerFallbackBackend::new(
            Some(Arc::clone(&upstream)),
            PeerHintDirectory::new(64),
            PeerClientConfig::default(),
        );
        let entry = crate::OciPrefixIndexEntry {
            schema_version: crate::OCI_PREFIX_INDEX_SCHEMA_VERSION,
            prefix_key: "0123456789abcdef".to_owned(),
            diff_ids: vec!["sha256:l0".to_owned()],
            rootfs_digest: Digest::parse("a".repeat(64)).expect("digest"),
            logical_bytes: 1024 * 1024,
            chain_depth: 0,
            accumulated_dead_bytes: 0,
            updated_unix_ms: 42,
        };
        peer_backend
            .publish_oci_prefix_entry(&entry)
            .expect("publish via peer backend");
        assert_eq!(
            peer_backend
                .fetch_oci_prefix_entry("0123456789abcdef")
                .expect("fetch via peer backend"),
            Some(entry)
        );
        assert_eq!(
            peer_backend
                .fetch_oci_prefix_entry("ffffffffffffffff")
                .expect("missing via peer backend"),
            None
        );
        let no_upstream = PeerFallbackBackend::new(
            None,
            PeerHintDirectory::new(64),
            PeerClientConfig::default(),
        );
        assert_eq!(
            no_upstream
                .fetch_oci_prefix_entry("0123456789abcdef")
                .expect("no upstream fetch"),
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
