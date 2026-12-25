//! Authenticated read-only intra-cluster Peer CAS HTTP/HTTPS server for `mabox-node`.
//!
//! Serves locally cached immutable CAS blobs (with HTTP `Range` support for
//! chunked lazy UFFD page-fault restores) and checkpoint manifests to sibling
//! worker nodes in the same pool:
//! - `GET /v1/peer/blobs/{digest}` (full `200 OK` or partial `206 Partial Content`)
//! - `GET /v1/peer/manifests/{sandbox_id}/{checkpoint_id}` (`200 OK` JSON)
//! - `GET /healthz` (`200 OK`)
//!
//! The server strictly reads from this node's local `NVMe` storage and never
//! triggers upstream remote fetches, preventing cascading fetch amplification.
//! Bounded concurrency (`429 Too Many Requests` when saturated) and optional
//! global outbound bandwidth pacing ensure peer transfers never starve live
//! sandboxes on the serving host.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::constant_time_eq;
use mabox_storage::{
    Digest, HEADER_CHAIN_NEXT, HEADER_CHAIN_ROLE, HEADER_OSS_ARCHIVED, HEADER_REPLICAS_COMMITTED,
    HEADER_REPLICATION, LayerStore, StorageError, Tier2WriteBackStore, WriteBackReplication,
};
use mabox_vfs::TenantReadCache;

/// Default maximum concurrent peer artifact transfers per worker node.
pub const DEFAULT_PEER_MAX_CONCURRENCY: usize = 16;
const DEFAULT_PEER_IO_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_HEADERS: usize = 64;
const MAX_KEEP_ALIVE_REQUESTS_PER_CONN: usize = 1024;
const MAX_ACCEPT_THREADS_FLOOR: usize = 32;
const MAX_ACCEPT_THREADS_CEIL: usize = 1024;

const MAX_VFS_META_REQUEST_BYTES: usize = 16 * 1024;

/// JSON request payload for `POST /v1/peer/vfs/metadata` on same-AZ Tier-2
/// `CacheOnly` nodes (Issue #143 Phase 3).
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PeerVfsMetadataRequest {
    pub tenant_id: String,
    pub endpoint_hash: String,
    pub bucket: String,
    pub object_key: String,
    #[serde(default)]
    pub ttl_ms: u64,
}

/// JSON request payload for `POST /v1/peer/vfs/list-page` on same-AZ Tier-2
/// `CacheOnly` nodes (Issue #143 Phase 3).
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PeerVfsListPageRequest {
    pub tenant_id: String,
    pub endpoint_hash: String,
    pub bucket: String,
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation_token: Option<String>,
    #[serde(default)]
    pub ttl_ms: u64,
}

/// Optional upstream object-store metadata resolver attached strictly to
/// dedicated Tier-2 `NodeRole::CacheOnly` nodes (`allow_upstream_fetch == true`)
/// for per-key `singleflight`-coalesced `HEAD` and `ListObjectsV2` page fills.
///
/// Every call is strictly scoped by `tenant_id` (`INV-SEC1`) so two tenants can
/// never share cached metadata or coalesce across tenant boundaries.
pub trait VfsMetadataUpstream: Send + Sync {
    /// Fetches fresh `HEAD` metadata (or [`mabox_vfs::CachedMetadata::Negative`] on 404).
    ///
    /// # Errors
    ///
    /// Returns an error description when upstream OSS is unavailable.
    fn fetch_metadata(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key: &str,
    ) -> Result<mabox_vfs::CachedMetadata, String>;

    /// Fetches one fresh `ListObjectsV2` page for `(prefix, continuation_token)`.
    ///
    /// # Errors
    ///
    /// Returns an error description when upstream OSS is unavailable.
    fn fetch_list_page(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
    ) -> Result<mabox_vfs::ListPage, String>;
}

/// Configuration for the node-local read-only Peer CAS HTTP/HTTPS server.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct PeerServerConfig {
    /// Socket address to bind (e.g. `"0.0.0.0:9201"` or `"127.0.0.1:0"`).
    pub listen_addr: String,
    /// Shared intra-cluster Bearer token checked with constant-time equality.
    pub auth_token: Option<String>,
    /// Optional rustls TLS/mTLS server configuration.
    pub tls_server_config: Option<Arc<rustls::ServerConfig>>,
    /// Set `true` ONLY when `tls_server_config` enforces verified mTLS client
    /// certificates so TLS alone counts as authentication without a Bearer token.
    pub tls_client_auth_required: bool,
    /// Explicitly allow unauthenticated requests (intended only for local dev/tests).
    pub allow_insecure_no_auth: bool,
    /// When `true` (ONLY enabled on dedicated Tier-2 `NodeRole::CacheOnly` nodes),
    /// cache misses on `GET /v1/peer/blobs/{digest}` and
    /// `GET /v1/peer/manifests/{sandbox}/{checkpoint}` trigger a singleflight-coalesced
    /// upstream fetch from the configured object store and cache the result on `NVMe`.
    ///
    /// Strictly `false` by default on compute worker nodes to prevent fetch
    /// amplification on live sandbox hosts (Issue #85 Phase 1).
    pub allow_upstream_fetch: bool,
    /// When `true` (ONLY enabled on dedicated Tier-2 `NodeRole::CacheOnly` nodes),
    /// enables `PUT /v1/peer/writeback/blobs/{digest}` and
    /// `DELETE /v1/peer/writeback/replicas/{digest}` backed by `writeback_store`
    /// (Issue #148, ADR-023).
    ///
    /// Strictly `false` by default on compute worker nodes (fail-closed `405`).
    pub allow_writeback: bool,
    /// Optional Tier-2 [`Tier2WriteBackStore`] attached when `allow_writeback == true`.
    pub writeback_store: Option<Arc<Tier2WriteBackStore>>,
    /// Optional binary persistent `BulkMemory` state multiplexed on the same Peer CAS port
    /// whenever an incoming connection starts with magic bytes `b"MBBM"` (Issue #231).
    pub bulk_memory: Option<Arc<crate::bulk_memory::SharedBulkMemoryState>>,
    /// Optional node-local [`TenantReadCache`] exposing locally cached immutable
    /// VFS chunks by their full tenant-scoped SHA-256 [`mabox_vfs::TenantChunkKey::digest_hex`]
    /// for same-AZ peer read acceleration (Issue #85).
    pub vfs_read_cache: Option<Arc<TenantReadCache>>,
    /// Optional upstream VFS metadata resolver attached strictly on dedicated
    /// Tier-2 `NodeRole::CacheOnly` nodes (`allow_upstream_fetch == true`) for
    /// singleflight-coalesced `HEAD` and `ListObjectsV2` page caching.
    pub vfs_metadata_upstream: Option<Arc<dyn VfsMetadataUpstream>>,
    /// Maximum concurrent in-flight blob/manifest transfers before returning `429`.
    pub max_concurrent_transfers: usize,
    /// Optional global outbound bandwidth ceiling across all peer transfers (bytes/sec).
    pub max_bandwidth_bytes_per_sec: Option<u64>,
    /// Read/write socket timeout per peer request.
    pub io_timeout: Duration,
}

impl Default for PeerServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:9201".to_owned(),
            auth_token: None,
            tls_server_config: None,
            tls_client_auth_required: false,
            allow_insecure_no_auth: false,
            allow_upstream_fetch: false,
            allow_writeback: false,
            writeback_store: None,
            bulk_memory: None,
            vfs_read_cache: None,
            vfs_metadata_upstream: None,
            max_concurrent_transfers: DEFAULT_PEER_MAX_CONCURRENCY,
            max_bandwidth_bytes_per_sec: None,
            io_timeout: DEFAULT_PEER_IO_TIMEOUT,
        }
    }
}

/// Snapshot of [`PeerServerMetrics`] counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerServerMetricsSnapshot {
    pub requests_total: u64,
    pub blobs_served: u64,
    pub ranges_served: u64,
    pub manifests_served: u64,
    pub bytes_sent: u64,
    pub auth_rejected: u64,
    pub throttled_429: u64,
    pub active_transfers: usize,
    pub upstream_fetches: u64,
    pub upstream_coalesced_waits: u64,
    pub range_cache_hits: u64,
    pub connections_accepted: u64,
    pub active_connections: usize,
    pub writeback_puts: u64,
    pub writeback_prunes: u64,
    pub zero_copy_bytes_sent: u64,
    pub vfs_metadata_served: u64,
    pub vfs_list_pages_served: u64,
}

/// Lock-free runtime counters for the Peer CAS server.
#[derive(Debug, Default)]
pub struct PeerServerMetrics {
    requests_total: AtomicU64,
    blobs_served: AtomicU64,
    ranges_served: AtomicU64,
    manifests_served: AtomicU64,
    bytes_sent: AtomicU64,
    auth_rejected: AtomicU64,
    throttled_429: AtomicU64,
    active_transfers: AtomicUsize,
    upstream_fetches: AtomicU64,
    upstream_coalesced_waits: AtomicU64,
    range_cache_hits: AtomicU64,
    connections_accepted: AtomicU64,
    active_connections: AtomicUsize,
    writeback_puts: AtomicU64,
    writeback_prunes: AtomicU64,
    zero_copy_bytes_sent: AtomicU64,
    vfs_metadata_served: AtomicU64,
    vfs_list_pages_served: AtomicU64,
}

impl PeerServerMetrics {
    /// Captures a consistent snapshot of all peer server counters.
    #[must_use]
    pub fn snapshot(&self) -> PeerServerMetricsSnapshot {
        PeerServerMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            blobs_served: self.blobs_served.load(Ordering::Relaxed),
            ranges_served: self.ranges_served.load(Ordering::Relaxed),
            manifests_served: self.manifests_served.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            auth_rejected: self.auth_rejected.load(Ordering::Relaxed),
            throttled_429: self.throttled_429.load(Ordering::Relaxed),
            active_transfers: self.active_transfers.load(Ordering::Relaxed),
            upstream_fetches: self.upstream_fetches.load(Ordering::Relaxed),
            upstream_coalesced_waits: self.upstream_coalesced_waits.load(Ordering::Relaxed),
            range_cache_hits: self.range_cache_hits.load(Ordering::Relaxed),
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            writeback_puts: self.writeback_puts.load(Ordering::Relaxed),
            writeback_prunes: self.writeback_prunes.load(Ordering::Relaxed),
            zero_copy_bytes_sent: self.zero_copy_bytes_sent.load(Ordering::Relaxed),
            vfs_metadata_served: self.vfs_metadata_served.load(Ordering::Relaxed),
            vfs_list_pages_served: self.vfs_list_pages_served.load(Ordering::Relaxed),
        }
    }
}

/// Running handle to a background Peer CAS server.
pub struct PeerArtifactServerHandle {
    addr: SocketAddr,
    scheme: &'static str,
    metrics: Arc<PeerServerMetrics>,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl PeerArtifactServerHandle {
    /// Bound local socket address of this peer server.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL (`http(s)://ip:port`) pointing to this peer server.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.addr)
    }

    /// Returns a handle to the server's live metrics counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<PeerServerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Gracefully stops accepting new peer connections and waits for the listener thread.
    pub fn shutdown(&mut self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            let wake_addr = if self.addr.ip().is_unspecified() {
                SocketAddr::from(([127, 0, 0, 1], self.addr.port()))
            } else {
                self.addr
            };
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PeerArtifactServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum UpstreamFetchKey {
    FullBlob(Digest),
    BlobRange {
        digest: Digest,
        start: u64,
        end_inclusive: u64,
    },
    Manifest {
        sandbox_id: String,
        checkpoint_id: String,
    },
    VfsMetadata {
        tenant_id: String,
        endpoint_hash: String,
        bucket: String,
        object_key: String,
    },
    VfsListPage {
        tenant_id: String,
        endpoint_hash: String,
        bucket: String,
        prefix: String,
        continuation_token: Option<String>,
    },
}

#[derive(Clone, Debug)]
enum UpstreamFetchOutcome {
    BlobPath(PathBuf),
    RangeBytes(Vec<u8>),
    ManifestBytes(Vec<u8>),
    VfsMetadataJson(Vec<u8>),
    VfsListPageJson(Vec<u8>),
    NotFound,
    Failed,
}

struct InFlightUpstreamSlot {
    outcome: Mutex<Option<UpstreamFetchOutcome>>,
    cv: Condvar,
}

impl InFlightUpstreamSlot {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            cv: Condvar::new(),
        }
    }
}

struct UpstreamLeaderGuard<'a> {
    table: &'a Mutex<HashMap<UpstreamFetchKey, Arc<InFlightUpstreamSlot>>>,
    key: UpstreamFetchKey,
    slot: Arc<InFlightUpstreamSlot>,
    fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase,
    outcome: Option<UpstreamFetchOutcome>,
}

impl UpstreamLeaderGuard<'_> {
    fn set_ready(&mut self, outcome: UpstreamFetchOutcome) {
        let (next, _) = mabox_core::fsm::checkpoint::InFlightFetchFsm::transition(
            self.fsm,
            mabox_core::fsm::checkpoint::InFlightFetchEvent::SetReady,
        );
        self.fsm = next;
        self.outcome = Some(outcome);
    }
}

impl Drop for UpstreamLeaderGuard<'_> {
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
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map
                .get(&self.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
            {
                map.remove(&self.key);
            }
        }
        let published = match effect {
            mabox_core::fsm::checkpoint::InFlightFetchEffect::RemoveAndPublishReady => {
                self.outcome.take().unwrap_or(UpstreamFetchOutcome::Failed)
            }
            mabox_core::fsm::checkpoint::InFlightFetchEffect::RemoveAndPublishFailed => {
                UpstreamFetchOutcome::Failed
            }
        };
        let mut guard = self
            .slot
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(published);
        self.slot.cv.notify_all();
    }
}

#[allow(clippy::struct_excessive_bools)]
struct SharedPeerServerState {
    storage: Arc<LayerStore>,
    vfs_read_cache: Option<Arc<TenantReadCache>>,
    vfs_metadata_upstream: Option<Arc<dyn VfsMetadataUpstream>>,
    auth_token: Option<String>,
    tls_server_config: Option<Arc<rustls::ServerConfig>>,
    tls_client_auth_required: bool,
    allow_insecure_no_auth: bool,
    allow_upstream_fetch: bool,
    allow_writeback: bool,
    writeback_store: Option<Arc<Tier2WriteBackStore>>,
    bulk_memory: Option<Arc<crate::bulk_memory::SharedBulkMemoryState>>,
    max_concurrent_transfers: usize,
    max_connections: usize,
    io_timeout: Duration,
    bandwidth_limiter: Option<BandwidthLimiter>,
    metrics: Arc<PeerServerMetrics>,
    shutdown: Arc<AtomicBool>,
    in_flight_upstream: Mutex<HashMap<UpstreamFetchKey, Arc<InFlightUpstreamSlot>>>,
}

const MAX_BANDWIDTH_SLEEP_SLICE: Duration = Duration::from_millis(50);
const MAX_BANDWIDTH_ACQUIRE_WAIT: Duration = Duration::from_secs(2);

struct BandwidthLimiter {
    bytes_per_sec: f64,
    burst_bytes: f64,
    shutdown: Arc<AtomicBool>,
    state: Mutex<(f64, Instant)>,
}

impl BandwidthLimiter {
    fn new(bytes_per_sec: u64, shutdown: Arc<AtomicBool>) -> Self {
        #[allow(clippy::cast_precision_loss)]
        let rate = bytes_per_sec.max(1) as f64;
        // Allow up to 100 ms burst (minimum 64 KiB) so small chunks flow smoothly.
        let burst = (rate * 0.1).max(65_536.0);
        Self {
            bytes_per_sec: rate,
            burst_bytes: burst,
            shutdown,
            state: Mutex::new((burst, Instant::now())),
        }
    }

    fn from_optional_rate(rate: Option<u64>, shutdown: Arc<AtomicBool>) -> Option<Self> {
        rate.filter(|&bps| bps > 0)
            .map(|bps| Self::new(bps, shutdown))
    }

    fn compute_wait_duration(&self, bytes: usize, now: Instant) -> Duration {
        if bytes == 0 || self.shutdown.load(Ordering::Acquire) {
            return Duration::ZERO;
        }
        #[allow(clippy::cast_precision_loss)]
        let needed = bytes as f64;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elapsed = now.saturating_duration_since(guard.1).as_secs_f64();
        let refilled = (guard.0 + elapsed * self.bytes_per_sec).min(self.burst_bytes);
        // Cap negative debt at 4x burst so a large spike never stalls subsequent
        // transfers for unbounded durations (Issue #145).
        let min_debt = -(self.burst_bytes * 4.0);
        let remaining = (refilled - needed).max(min_debt);
        guard.0 = remaining;
        guard.1 = now;
        let deficit = (-remaining).max(0.0);
        let secs = (deficit / self.bytes_per_sec).min(MAX_BANDWIDTH_ACQUIRE_WAIT.as_secs_f64());
        Duration::from_secs_f64(secs)
    }

    fn acquire(&self, bytes: usize) {
        let mut remaining_wait = self.compute_wait_duration(bytes, Instant::now());
        while !remaining_wait.is_zero() {
            if self.shutdown.load(Ordering::Acquire) {
                break;
            }
            let slice = remaining_wait.min(MAX_BANDWIDTH_SLEEP_SLICE);
            thread::sleep(slice);
            remaining_wait = remaining_wait.saturating_sub(slice);
        }
    }
}

struct TransferPermit {
    metrics: Arc<PeerServerMetrics>,
}

impl TransferPermit {
    fn try_acquire(metrics: &Arc<PeerServerMetrics>, limit: usize) -> Option<Self> {
        let mut current = metrics.active_transfers.load(Ordering::Acquire);
        loop {
            if current >= limit {
                metrics.throttled_429.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match metrics.active_transfers.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        metrics: Arc::clone(metrics),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for TransferPermit {
    fn drop(&mut self) {
        self.metrics.active_transfers.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ConnectionPermit {
    metrics: Arc<PeerServerMetrics>,
}

impl ConnectionPermit {
    fn try_acquire(metrics: &Arc<PeerServerMetrics>, limit: usize) -> Option<Self> {
        let mut current = metrics.active_connections.load(Ordering::Acquire);
        loop {
            if current >= limit {
                metrics.throttled_429.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match metrics.active_connections.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    metrics.connections_accepted.fetch_add(1, Ordering::Relaxed);
                    return Some(Self {
                        metrics: Arc::clone(metrics),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// Starts the background read-only Peer CAS HTTP/HTTPS server serving `storage`.
///
/// Fails closed if neither `auth_token` nor `tls_server_config` is configured
/// unless `allow_insecure_no_auth` is explicitly `true`.
///
/// # Errors
///
/// Returns an [`io::Error`] if auth configuration is invalid or the TCP socket
/// cannot be bound.
pub fn start_peer_artifact_server(
    storage: Arc<LayerStore>,
    config: PeerServerConfig,
) -> io::Result<PeerArtifactServerHandle> {
    let auth_token = config
        .auth_token
        .map(|raw| raw.trim().to_owned())
        .filter(|s| !s.is_empty());
    let has_mtls = config.tls_server_config.is_some() && config.tls_client_auth_required;
    if auth_token.is_none() && !has_mtls && !config.allow_insecure_no_auth {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "peer artifact server requires auth_token or mTLS (tls_client_auth_required) unless allow_insecure_no_auth is set",
        ));
    }
    let listener = TcpListener::bind(&config.listen_addr)?;
    let addr = listener.local_addr()?;
    let scheme = if config.tls_server_config.is_some() {
        "https"
    } else {
        "http"
    };
    let max_concurrent_transfers = config.max_concurrent_transfers.max(1);
    let max_connections = max_concurrent_transfers
        .saturating_mul(4)
        .clamp(MAX_ACCEPT_THREADS_FLOOR, MAX_ACCEPT_THREADS_CEIL)
        .max(max_concurrent_transfers);
    let metrics = Arc::new(PeerServerMetrics::default());
    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(SharedPeerServerState {
        storage,
        vfs_read_cache: config.vfs_read_cache,
        vfs_metadata_upstream: config.vfs_metadata_upstream,
        auth_token,
        tls_server_config: config.tls_server_config,
        tls_client_auth_required: config.tls_client_auth_required,
        allow_insecure_no_auth: config.allow_insecure_no_auth,
        allow_upstream_fetch: config.allow_upstream_fetch,
        allow_writeback: config.allow_writeback,
        writeback_store: config.writeback_store,
        bulk_memory: config.bulk_memory,
        max_concurrent_transfers,
        max_connections,
        io_timeout: config.io_timeout.max(Duration::from_millis(100)),
        bandwidth_limiter: BandwidthLimiter::from_optional_rate(
            config.max_bandwidth_bytes_per_sec,
            Arc::clone(&shutdown),
        ),
        metrics: Arc::clone(&metrics),
        shutdown: Arc::clone(&shutdown),
        in_flight_upstream: Mutex::new(HashMap::new()),
    });

    let accept_shutdown = Arc::clone(&shutdown);
    let join = thread::Builder::new()
        .name("mabox-peer-cas".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if accept_shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                // Enforce bounded OS thread admission BEFORE spawning so connection
                // floods can never exhaust host threads (Issue #149 Wave 1).
                let Some(conn_permit) =
                    ConnectionPermit::try_acquire(&shared.metrics, shared.max_connections)
                else {
                    if shared.tls_server_config.is_none() {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
                        let _ = write_throttled_response(&mut stream);
                    }
                    drop(stream);
                    continue;
                };
                let state = Arc::clone(&shared);
                if thread::Builder::new()
                    .name("mabox-peer-conn".to_owned())
                    .spawn(move || {
                        let _permit = conn_permit;
                        let _ = handle_connection(stream, &state);
                    })
                    .is_err()
                {
                    // `conn_permit` is dropped automatically when spawn fails.
                }
            }
        })?;

    Ok(PeerArtifactServerHandle {
        addr,
        scheme,
        metrics,
        shutdown,
        join: Some(join),
    })
}

fn handle_connection(stream: TcpStream, state: &SharedPeerServerState) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(state.io_timeout));
    let _ = stream.set_write_timeout(Some(state.io_timeout));

    if let Some(tls_cfg) = &state.tls_server_config {
        let conn = rustls::ServerConnection::new(Arc::clone(tls_cfg))
            .map_err(|err| io::Error::other(format!("peer TLS server init failed: {err}")))?;
        let tls_stream = rustls::StreamOwned::new(conn, stream);
        handle_http_connection(tls_stream, state, true)
    } else {
        if let Some(bulk_state) = &state.bulk_memory {
            let mut magic = [0_u8; 4];
            if stream.peek(&mut magic).is_ok_and(|n| n == 4)
                && &magic == crate::bulk_memory::BULK_MEMORY_MAGIC
            {
                return crate::bulk_memory::handle_bulk_tcp_connection(stream, bulk_state);
            }
        }
        handle_http_connection(stream, state, false)
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    range: Option<String>,
    content_length: Option<u64>,
    chain_next: Option<String>,
    replication: Option<u8>,
    chain_role: Option<String>,
    oss_archived: bool,
    keep_alive: bool,
}

fn read_http_request<R: BufRead>(reader: &mut R) -> io::Result<Option<ParsedHttpRequest>> {
    let mut request_line = String::new();
    let mut total_bytes = 0_usize;

    let n = read_bounded_line(reader, &mut request_line, MAX_REQUEST_HEADER_BYTES)?;
    if n == 0 {
        return Ok(None);
    }
    total_bytes += n;

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_owned();
    let raw_target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?;
    let http_version = parts.next().unwrap_or("HTTP/1.1");
    let is_http_1_0 = http_version.eq_ignore_ascii_case("HTTP/1.0");
    let path = raw_target
        .split_once('?')
        .map_or(raw_target, |(path_only, _)| path_only)
        .to_owned();

    let mut authorization = None;
    let mut range = None;
    let mut content_length = None;
    let mut chain_next = None;
    let mut replication = None;
    let mut chain_role = None;
    let mut oss_archived = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    for _ in 0..MAX_REQUEST_HEADERS {
        let mut line = String::new();
        let remaining = MAX_REQUEST_HEADER_BYTES.saturating_sub(total_bytes);
        let read = read_bounded_line(reader, &mut line, remaining)?;
        if read == 0 {
            break;
        }
        total_bytes += read;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim();
            let val = value.trim();
            if key.eq_ignore_ascii_case("authorization") {
                authorization = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("range") {
                range = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<u64>().ok();
            } else if key.eq_ignore_ascii_case(HEADER_CHAIN_NEXT) {
                chain_next = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case(HEADER_REPLICATION) {
                replication = val.parse::<u8>().ok();
            } else if key.eq_ignore_ascii_case(HEADER_CHAIN_ROLE) {
                chain_role = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case(HEADER_OSS_ARCHIVED) {
                oss_archived = val.eq_ignore_ascii_case("true") || val == "1";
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

    let keep_alive = !connection_close && (!is_http_1_0 || connection_keep_alive);

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        authorization,
        range,
        content_length,
        chain_next,
        replication,
        chain_role,
        oss_archived,
        keep_alive,
    }))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP request header too large",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if buf.len() + take > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request header too large",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(take);
    }
    let len = buf.len();
    let text = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))?;
    out.push_str(&text);
    Ok(len)
}

trait PeerStreamIo: Read + Write {
    fn try_raw_tcp_fd(&self) -> Option<i32> {
        None
    }
}

impl PeerStreamIo for TcpStream {
    #[cfg(target_os = "linux")]
    fn try_raw_tcp_fd(&self) -> Option<i32> {
        use std::os::fd::AsRawFd;
        Some(self.as_raw_fd())
    }
}

impl PeerStreamIo for rustls::StreamOwned<rustls::ServerConnection, TcpStream> {}

/// Disk payload threshold below which header + body are coalesced into a single `write_all`
/// syscall (eliminating `sendfile(2)` setup and split 2-packet header sends on `TCP_NODELAY`).
const SMALL_FILE_INLINE_MAX_BYTES: u64 = 16 * 1024;
/// In-memory payload threshold at or above which Linux `IORING_OP_SEND_ZC` (with `MSG_MORE`
/// header coalescing) is auto-promoted instead of user-space copy.
const LARGE_MEMORY_SEND_ZC_MIN_BYTES: usize = 64 * 1024;

fn peer_zero_copy_enabled() -> bool {
    mabox_ublk::is_zero_copy_sendfile_supported()
        && !std::env::var("MABOX_PEER_DISABLE_ZERO_COPY")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn handle_http_connection<S: PeerStreamIo>(
    stream: S,
    state: &SharedPeerServerState,
    is_tls: bool,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    for req_idx in 0..MAX_KEEP_ALIVE_REQUESTS_PER_CONN {
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }
        let req = match read_http_request(&mut reader) {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(err) => return Err(err),
        };
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }
        let keep_alive = req.keep_alive
            && req_idx + 1 < MAX_KEEP_ALIVE_REQUESTS_PER_CONN
            && !state.shutdown.load(Ordering::Acquire);
        let continue_conn = handle_parsed_request(&mut reader, &req, state, is_tls, keep_alive)?;
        if !continue_conn {
            break;
        }
    }
    Ok(())
}

fn handle_parsed_request<S: PeerStreamIo>(
    reader: &mut BufReader<S>,
    req: &ParsedHttpRequest,
    state: &SharedPeerServerState,
    is_tls: bool,
    keep_alive: bool,
) -> io::Result<bool> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    if req.path == "/healthz" {
        if req.method != "GET" {
            write_simple_response(
                reader.get_mut(),
                405,
                "Method Not Allowed",
                "method not allowed",
                false,
            )?;
            return Ok(false);
        }
        write_json_response(
            reader.get_mut(),
            200,
            "OK",
            br#"{"status":"ok"}"#,
            keep_alive,
        )?;
        return Ok(keep_alive);
    }

    let is_writeback_method = matches!(req.method.as_str(), "PUT" | "DELETE");
    let is_vfs_meta_post = req.method == "POST"
        && matches!(
            req.path.as_str(),
            "/v1/peer/vfs/metadata" | "/v1/peer/vfs/list-page"
        );
    if req.method != "GET"
        && !is_vfs_meta_post
        && (!is_writeback_method || !state.allow_writeback || state.writeback_store.is_none())
    {
        write_simple_response(
            reader.get_mut(),
            405,
            "Method Not Allowed",
            "peer CAS endpoint is strictly read-only",
            false,
        )?;
        return Ok(false);
    }

    if !is_authorized(req, state, is_tls) {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        write_simple_response(reader.get_mut(), 401, "Unauthorized", "unauthorized", false)?;
        return Ok(false);
    }

    if req.method == "PUT"
        && let Some(raw_digest) = req.path.strip_prefix("/v1/peer/writeback/blobs/")
    {
        return handle_writeback_put_request(reader, state, req, raw_digest);
    }

    if req.method == "DELETE"
        && let Some(raw_digest) = req.path.strip_prefix("/v1/peer/writeback/replicas/")
    {
        return handle_writeback_prune_request(
            reader.get_mut(),
            state,
            req,
            raw_digest,
            keep_alive,
        );
    }

    if req.method == "POST" && req.path == "/v1/peer/vfs/metadata" {
        return handle_vfs_metadata_request(reader, state, req, keep_alive);
    }
    if req.method == "POST" && req.path == "/v1/peer/vfs/list-page" {
        return handle_vfs_list_page_request(reader, state, req, keep_alive);
    }

    if req.method != "GET" {
        write_simple_response(reader.get_mut(), 404, "Not Found", "not found", false)?;
        return Ok(false);
    }

    if let Some(raw_digest) = req.path.strip_prefix("/v1/peer/blobs/") {
        return handle_blob_request(
            reader.get_mut(),
            state,
            raw_digest,
            req.range.as_deref(),
            keep_alive,
        );
    }

    if let Some(rest) = req.path.strip_prefix("/v1/peer/manifests/") {
        return handle_manifest_request(reader.get_mut(), state, rest, keep_alive);
    }

    write_simple_response(reader.get_mut(), 404, "Not Found", "not found", keep_alive)?;
    Ok(keep_alive)
}

fn handle_writeback_put_request<S: Read + Write>(
    reader: &mut BufReader<S>,
    state: &SharedPeerServerState,
    req: &ParsedHttpRequest,
    raw_digest: &str,
) -> io::Result<bool> {
    let Some(store) = state.writeback_store.as_ref() else {
        write_simple_response(
            reader.get_mut(),
            405,
            "Method Not Allowed",
            "tier2 write-back disabled",
            false,
        )?;
        return Ok(false);
    };
    let Ok(digest) = Digest::parse(raw_digest) else {
        write_simple_response(
            reader.get_mut(),
            400,
            "Bad Request",
            "invalid digest",
            false,
        )?;
        return Ok(false);
    };
    let Some(content_length) = req.content_length else {
        write_simple_response(
            reader.get_mut(),
            411,
            "Length Required",
            "Content-Length header is required",
            false,
        )?;
        return Ok(false);
    };
    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        write_throttled_response(reader.get_mut())?;
        return Ok(false);
    };

    let replication = match req.replication.unwrap_or(1) {
        0 | 1 => WriteBackReplication::Single,
        r => WriteBackReplication::Chained { replicas: r },
    };
    let chain_next: Vec<String> = req.chain_next.as_deref().map_or_default(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    });
    let is_chain_head = !req
        .chain_role
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case("replica"));

    match store.accept_writeback_stream(
        &digest,
        content_length,
        replication,
        &chain_next,
        is_chain_head,
        reader,
    ) {
        Ok(receipt) => {
            state.metrics.writeback_puts.fetch_add(1, Ordering::Relaxed);
            let body = format!(
                r#"{{"digest":"{}","bytes":{},"replicas_committed":{},"idempotent_hit":{}}}"#,
                receipt.digest.as_str(),
                receipt.bytes,
                receipt.replicas_committed,
                receipt.idempotent_hit
            );
            let header = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{HEADER_REPLICAS_COMMITTED}: {}\r\nConnection: close\r\n\r\n",
                body.len(),
                receipt.replicas_committed
            );
            let out = reader.get_mut();
            out.write_all(header.as_bytes())?;
            out.write_all(body.as_bytes())?;
            out.flush()?;
            Ok(false)
        }
        Err(err) => {
            let (code, reason) = err.http_status();
            write_simple_response(reader.get_mut(), code, reason, &err.to_string(), false)?;
            Ok(false)
        }
    }
}

fn handle_writeback_prune_request<S: Write>(
    stream: &mut S,
    state: &SharedPeerServerState,
    req: &ParsedHttpRequest,
    raw_digest: &str,
    keep_alive: bool,
) -> io::Result<bool> {
    let Some(store) = state.writeback_store.as_ref() else {
        write_simple_response(
            stream,
            405,
            "Method Not Allowed",
            "tier2 write-back disabled",
            false,
        )?;
        return Ok(false);
    };
    let Ok(digest) = Digest::parse(raw_digest) else {
        write_simple_response(stream, 400, "Bad Request", "invalid digest", keep_alive)?;
        return Ok(keep_alive);
    };
    match store.handle_prune_replica(&digest, req.oss_archived) {
        Ok(pruned) => {
            state
                .metrics
                .writeback_prunes
                .fetch_add(1, Ordering::Relaxed);
            let body = format!(r#"{{"pruned":{pruned}}}"#);
            write_json_response(stream, 200, "OK", body.as_bytes(), keep_alive)?;
            Ok(keep_alive)
        }
        Err(err) => {
            let (code, reason) = err.http_status();
            write_simple_response(stream, code, reason, &err.to_string(), keep_alive)?;
            Ok(keep_alive)
        }
    }
}

fn is_authorized(req: &ParsedHttpRequest, state: &SharedPeerServerState, is_tls: bool) -> bool {
    if let Some(expected) = &state.auth_token {
        let Some(header) = req.authorization.as_deref() else {
            return false;
        };
        let Some(provided) = header.strip_prefix("Bearer ") else {
            return false;
        };
        return constant_time_eq(provided.as_bytes(), expected.as_bytes());
    }
    if state.tls_server_config.is_some() && state.tls_client_auth_required {
        return is_tls;
    }
    state.allow_insecure_no_auth
}

fn read_bounded_json_body<S: Read + Write, T: serde::de::DeserializeOwned>(
    reader: &mut BufReader<S>,
    req: &ParsedHttpRequest,
) -> io::Result<Option<T>> {
    let Some(content_length) = req.content_length else {
        write_simple_response(
            reader.get_mut(),
            411,
            "Length Required",
            "Content-Length header is required",
            false,
        )?;
        return Ok(None);
    };
    let Ok(len) = usize::try_from(content_length) else {
        write_simple_response(
            reader.get_mut(),
            413,
            "Payload Too Large",
            "metadata request payload too large",
            false,
        )?;
        return Ok(None);
    };
    if len == 0 || len > MAX_VFS_META_REQUEST_BYTES {
        write_simple_response(
            reader.get_mut(),
            if len == 0 { 400 } else { 413 },
            if len == 0 {
                "Bad Request"
            } else {
                "Payload Too Large"
            },
            "invalid metadata request length",
            false,
        )?;
        return Ok(None);
    }
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body)?;
    if let Ok(parsed) = serde_json::from_slice::<T>(&body) {
        Ok(Some(parsed))
    } else {
        write_simple_response(
            reader.get_mut(),
            400,
            "Bad Request",
            "invalid metadata request JSON",
            false,
        )?;
        Ok(None)
    }
}

fn is_valid_tenant_scope_fields(tenant_id: &str, endpoint_hash: &str, bucket: &str) -> bool {
    !tenant_id.trim().is_empty() && !endpoint_hash.trim().is_empty() && !bucket.trim().is_empty()
}

#[allow(clippy::too_many_lines)]
fn handle_vfs_metadata_request<S: Read + Write>(
    reader: &mut BufReader<S>,
    state: &SharedPeerServerState,
    req: &ParsedHttpRequest,
    keep_alive: bool,
) -> io::Result<bool> {
    let Some(payload) = read_bounded_json_body::<S, PeerVfsMetadataRequest>(reader, req)? else {
        return Ok(false);
    };
    if !is_valid_tenant_scope_fields(&payload.tenant_id, &payload.endpoint_hash, &payload.bucket)
        || payload.object_key.is_empty()
    {
        write_simple_response(
            reader.get_mut(),
            400,
            "Bad Request",
            "tenant_id, endpoint_hash, bucket, and object_key are required",
            false,
        )?;
        return Ok(false);
    }
    if payload.ttl_ms == 0 {
        write_simple_response(
            reader.get_mut(),
            404,
            "Not Found",
            "zero ttl bypasses tier2 metadata cache",
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        write_throttled_response(reader.get_mut())?;
        return Ok(false);
    };

    let ttl = Duration::from_millis(payload.ttl_ms);
    if let Some(vfs_cache) = &state.vfs_read_cache
        && let Some(cached) = vfs_cache.get_metadata_with_ttl(
            &payload.tenant_id,
            &payload.endpoint_hash,
            &payload.bucket,
            &payload.object_key,
            ttl,
        )
        && let Ok(bytes) = serde_json::to_vec(&cached)
    {
        state
            .metrics
            .vfs_metadata_served
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .bytes_sent
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        write_json_response(reader.get_mut(), 200, "OK", &bytes, keep_alive)?;
        return Ok(keep_alive);
    }

    if !state.allow_upstream_fetch {
        write_simple_response(
            reader.get_mut(),
            404,
            "Not Found",
            "metadata not present on peer",
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    let Some(upstream) = state.vfs_metadata_upstream.as_ref() else {
        write_simple_response(
            reader.get_mut(),
            404,
            "Not Found",
            "metadata not present on peer",
            keep_alive,
        )?;
        return Ok(keep_alive);
    };

    let key = UpstreamFetchKey::VfsMetadata {
        tenant_id: payload.tenant_id.clone(),
        endpoint_hash: payload.endpoint_hash.clone(),
        bucket: payload.bucket.clone(),
        object_key: payload.object_key.clone(),
    };
    let outcome = coalesced_upstream_fetch(state, key, || {
        match upstream.fetch_metadata(
            &payload.tenant_id,
            &payload.endpoint_hash,
            &payload.bucket,
            &payload.object_key,
        ) {
            Ok(meta) => {
                if let Some(vfs_cache) = &state.vfs_read_cache {
                    vfs_cache.put_metadata(
                        &payload.tenant_id,
                        &payload.endpoint_hash,
                        &payload.bucket,
                        &payload.object_key,
                        meta.clone(),
                    );
                }
                match serde_json::to_vec(&meta) {
                    Ok(bytes) => UpstreamFetchOutcome::VfsMetadataJson(bytes),
                    Err(_) => UpstreamFetchOutcome::Failed,
                }
            }
            Err(_) => UpstreamFetchOutcome::Failed,
        }
    });
    match outcome {
        UpstreamFetchOutcome::VfsMetadataJson(bytes) => {
            state
                .metrics
                .vfs_metadata_served
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .bytes_sent
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            write_json_response(reader.get_mut(), 200, "OK", &bytes, keep_alive)?;
            Ok(keep_alive)
        }
        UpstreamFetchOutcome::NotFound => {
            write_simple_response(
                reader.get_mut(),
                404,
                "Not Found",
                "metadata not found upstream",
                keep_alive,
            )?;
            Ok(keep_alive)
        }
        _ => {
            write_simple_response(
                reader.get_mut(),
                502,
                "Bad Gateway",
                "upstream vfs metadata fetch failed",
                false,
            )?;
            Ok(false)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_vfs_list_page_request<S: Read + Write>(
    reader: &mut BufReader<S>,
    state: &SharedPeerServerState,
    req: &ParsedHttpRequest,
    keep_alive: bool,
) -> io::Result<bool> {
    let Some(payload) = read_bounded_json_body::<S, PeerVfsListPageRequest>(reader, req)? else {
        return Ok(false);
    };
    if !is_valid_tenant_scope_fields(&payload.tenant_id, &payload.endpoint_hash, &payload.bucket) {
        write_simple_response(
            reader.get_mut(),
            400,
            "Bad Request",
            "tenant_id, endpoint_hash, and bucket are required",
            false,
        )?;
        return Ok(false);
    }
    if payload.ttl_ms == 0 {
        write_simple_response(
            reader.get_mut(),
            404,
            "Not Found",
            "zero ttl bypasses tier2 list-page cache",
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        write_throttled_response(reader.get_mut())?;
        return Ok(false);
    };

    let ttl = Duration::from_millis(payload.ttl_ms);
    if let Some(vfs_cache) = &state.vfs_read_cache
        && let Some(page) = vfs_cache.get_list_page_with_ttl(
            &payload.tenant_id,
            &payload.endpoint_hash,
            &payload.bucket,
            &payload.prefix,
            payload.continuation_token.as_deref(),
            ttl,
        )
        && let Ok(bytes) = serde_json::to_vec(&page)
    {
        state
            .metrics
            .vfs_list_pages_served
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .bytes_sent
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        write_json_response(reader.get_mut(), 200, "OK", &bytes, keep_alive)?;
        return Ok(keep_alive);
    }

    if !state.allow_upstream_fetch {
        write_simple_response(
            reader.get_mut(),
            404,
            "Not Found",
            "list page not present on peer",
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    let Some(upstream) = state.vfs_metadata_upstream.as_ref() else {
        write_simple_response(
            reader.get_mut(),
            404,
            "Not Found",
            "list page not present on peer",
            keep_alive,
        )?;
        return Ok(keep_alive);
    };

    let key = UpstreamFetchKey::VfsListPage {
        tenant_id: payload.tenant_id.clone(),
        endpoint_hash: payload.endpoint_hash.clone(),
        bucket: payload.bucket.clone(),
        prefix: payload.prefix.clone(),
        continuation_token: payload.continuation_token.clone(),
    };
    let outcome = coalesced_upstream_fetch(state, key, || {
        match upstream.fetch_list_page(
            &payload.tenant_id,
            &payload.endpoint_hash,
            &payload.bucket,
            &payload.prefix,
            payload.continuation_token.as_deref(),
        ) {
            Ok(page) => {
                if let Some(vfs_cache) = &state.vfs_read_cache {
                    vfs_cache.put_list_page(
                        &payload.tenant_id,
                        &payload.endpoint_hash,
                        &payload.bucket,
                        &payload.prefix,
                        payload.continuation_token.as_deref(),
                        page.clone(),
                    );
                }
                match serde_json::to_vec(&page) {
                    Ok(bytes) => UpstreamFetchOutcome::VfsListPageJson(bytes),
                    Err(_) => UpstreamFetchOutcome::Failed,
                }
            }
            Err(_) => UpstreamFetchOutcome::Failed,
        }
    });
    match outcome {
        UpstreamFetchOutcome::VfsListPageJson(bytes) => {
            state
                .metrics
                .vfs_list_pages_served
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .bytes_sent
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            write_json_response(reader.get_mut(), 200, "OK", &bytes, keep_alive)?;
            Ok(keep_alive)
        }
        UpstreamFetchOutcome::NotFound => {
            write_simple_response(
                reader.get_mut(),
                404,
                "Not Found",
                "list page not found upstream",
                keep_alive,
            )?;
            Ok(keep_alive)
        }
        _ => {
            write_simple_response(
                reader.get_mut(),
                502,
                "Bad Gateway",
                "upstream vfs list-page fetch failed",
                false,
            )?;
            Ok(false)
        }
    }
}

fn coalesced_upstream_fetch<F>(
    state: &SharedPeerServerState,
    key: UpstreamFetchKey,
    fetch_fn: F,
) -> UpstreamFetchOutcome
where
    F: FnOnce() -> UpstreamFetchOutcome,
{
    let (slot, is_leader) = {
        let mut map = state
            .in_flight_upstream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = map.get(&key) {
            (Arc::clone(existing), false)
        } else {
            let fresh = Arc::new(InFlightUpstreamSlot::new());
            map.insert(key.clone(), Arc::clone(&fresh));
            (fresh, true)
        }
    };

    if !is_leader {
        state
            .metrics
            .upstream_coalesced_waits
            .fetch_add(1, Ordering::Relaxed);
        let mut guard = slot
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.is_none() {
            guard = slot
                .cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        return guard.clone().unwrap_or(UpstreamFetchOutcome::Failed);
    }

    let mut leader_guard = UpstreamLeaderGuard {
        table: &state.in_flight_upstream,
        key,
        slot,
        fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase::Pending,
        outcome: None,
    };
    state
        .metrics
        .upstream_fetches
        .fetch_add(1, Ordering::Relaxed);
    let outcome = fetch_fn();
    leader_guard.set_ready(outcome.clone());
    drop(leader_guard);
    outcome
}

fn connection_header_value(keep_alive: bool) -> &'static str {
    if keep_alive { "keep-alive" } else { "close" }
}

fn send_file_range_hybrid<S: PeerStreamIo>(
    stream: &mut S,
    state: &SharedPeerServerState,
    file: &mut File,
    header: &[u8],
    start: u64,
    length: u64,
    allow_zc: bool,
) -> io::Result<u64> {
    if state.bandwidth_limiter.is_none() && length < SMALL_FILE_INLINE_MAX_BYTES {
        let len_usize = usize::try_from(length).unwrap_or(0);
        let mut frame = Vec::with_capacity(header.len() + len_usize);
        frame.extend_from_slice(header);
        let hdr_len = frame.len();
        frame.resize(hdr_len + len_usize, 0);
        if start > 0 {
            file.seek(SeekFrom::Start(start))?;
        }
        file.read_exact(&mut frame[hdr_len..])?;
        stream.write_all(&frame)?;
        return Ok(length);
    }
    if allow_zc
        && length >= SMALL_FILE_INLINE_MAX_BYTES
        && let Some(tcp_fd) = stream.try_raw_tcp_fd()
    {
        stream.flush()?;
        if mabox_ublk::send_tcp_header_more(tcp_fd, header).is_ok() {
            if let Ok(n) = mabox_ublk::zero_copy_send_file_range(file, tcp_fd, start, length) {
                state
                    .metrics
                    .zero_copy_bytes_sent
                    .fetch_add(n, Ordering::Relaxed);
                return Ok(n);
            }
            if start > 0 {
                file.seek(SeekFrom::Start(start))?;
            }
            return stream_file_bytes(file, stream, length, None);
        }
    }
    stream.write_all(header)?;
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    stream_file_bytes(file, stream, length, state.bandwidth_limiter.as_ref())
}

fn serve_file_response<S: PeerStreamIo>(
    stream: &mut S,
    state: &SharedPeerServerState,
    path: &Path,
    range_header: Option<&str>,
    keep_alive: bool,
) -> io::Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            write_simple_response(
                stream,
                404,
                "Not Found",
                "blob not present on peer",
                keep_alive,
            )?;
            return Ok(keep_alive);
        }
        Err(err) => return Err(err),
    };
    let file_len = file.metadata()?.len();
    let conn = connection_header_value(keep_alive);
    let allow_zc = state.bandwidth_limiter.is_none() && peer_zero_copy_enabled();

    if let Some(raw_range) = range_header {
        let Some((start, end_inclusive)) = parse_byte_range(raw_range, file_len) else {
            write_range_not_satisfiable(stream, file_len, keep_alive)?;
            return Ok(keep_alive);
        };
        let length = end_inclusive - start + 1;
        let header = format!(
            "HTTP/1.1 206 Partial Content\r\n\
             Content-Type: application/octet-stream\r\n\
             Accept-Ranges: bytes\r\n\
             Content-Range: bytes {start}-{end_inclusive}/{file_len}\r\n\
             Content-Length: {length}\r\n\
             Connection: {conn}\r\n\r\n"
        );
        let sent = send_file_range_hybrid(
            stream,
            state,
            &mut file,
            header.as_bytes(),
            start,
            length,
            allow_zc,
        )?;
        stream.flush()?;
        state.metrics.ranges_served.fetch_add(1, Ordering::Relaxed);
        state.metrics.bytes_sent.fetch_add(sent, Ordering::Relaxed);
        return Ok(keep_alive);
    }

    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Length: {file_len}\r\n\
         Connection: {conn}\r\n\r\n"
    );
    let sent = send_file_range_hybrid(
        stream,
        state,
        &mut file,
        header.as_bytes(),
        0,
        file_len,
        allow_zc,
    )?;
    stream.flush()?;
    state.metrics.blobs_served.fetch_add(1, Ordering::Relaxed);
    state.metrics.bytes_sent.fetch_add(sent, Ordering::Relaxed);
    Ok(keep_alive)
}

fn serve_range_slice_bytes<S: PeerStreamIo>(
    stream: &mut S,
    state: &SharedPeerServerState,
    start: u64,
    bytes: &[u8],
    keep_alive: bool,
) -> io::Result<bool> {
    let length = bytes.len() as u64;
    if length == 0 {
        write_range_not_satisfiable(stream, 0, keep_alive)?;
        return Ok(keep_alive);
    }
    let end_inclusive = start.saturating_add(length - 1);
    let conn = connection_header_value(keep_alive);
    let header = format!(
        "HTTP/1.1 206 Partial Content\r\n\
         Content-Type: application/octet-stream\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Range: bytes {start}-{end_inclusive}/*\r\n\
         Content-Length: {length}\r\n\
         Connection: {conn}\r\n\r\n"
    );
    let allow_zc = state.bandwidth_limiter.is_none() && peer_zero_copy_enabled();
    let sent = if state.bandwidth_limiter.is_none() && bytes.len() < LARGE_MEMORY_SEND_ZC_MIN_BYTES
    {
        write_coalesced_header_and_body(stream, header.as_bytes(), bytes)?;
        length
    } else if allow_zc
        && bytes.len() >= LARGE_MEMORY_SEND_ZC_MIN_BYTES
        && let Some(tcp_fd) = stream.try_raw_tcp_fd()
    {
        stream.flush()?;
        if mabox_ublk::send_tcp_header_more(tcp_fd, header.as_bytes()).is_ok() {
            if let Ok(n) = mabox_ublk::zero_copy_send_memory_slice(tcp_fd, bytes) {
                let n_u64 = n as u64;
                state
                    .metrics
                    .zero_copy_bytes_sent
                    .fetch_add(n_u64, Ordering::Relaxed);
                n_u64
            } else {
                stream.write_all(bytes)?;
                length
            }
        } else {
            stream.write_all(header.as_bytes())?;
            stream.write_all(bytes)?;
            length
        }
    } else {
        stream.write_all(header.as_bytes())?;
        let mut cursor = io::Cursor::new(bytes);
        stream_file_bytes(
            &mut cursor,
            stream,
            length,
            state.bandwidth_limiter.as_ref(),
        )?
    };
    stream.flush()?;
    state.metrics.ranges_served.fetch_add(1, Ordering::Relaxed);
    state.metrics.bytes_sent.fetch_add(sent, Ordering::Relaxed);
    Ok(keep_alive)
}

fn parse_requested_finite_range(raw: &str) -> Option<(u64, u64)> {
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    if start_str.is_empty() || end_str.is_empty() {
        return None;
    }
    let start: u64 = start_str.parse().ok()?;
    let end_inclusive: u64 = end_str.parse().ok()?;
    (end_inclusive >= start).then_some((start, end_inclusive))
}

#[allow(clippy::too_many_lines)]
fn handle_blob_request<S: PeerStreamIo>(
    stream: &mut S,
    state: &SharedPeerServerState,
    raw_digest: &str,
    range_header: Option<&str>,
    keep_alive: bool,
) -> io::Result<bool> {
    let Ok(digest) = Digest::parse(raw_digest) else {
        write_simple_response(stream, 400, "Bad Request", "invalid blob digest", false)?;
        return Ok(false);
    };

    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        write_throttled_response(stream)?;
        return Ok(false);
    };

    // 1. Local full CAS object hit.
    if let Some(path) = state.storage.local_object_path(&digest) {
        return serve_file_response(stream, state, &path, range_header, keep_alive);
    }

    // 2. Local cached peer byte-range hit (Tier-2 `CacheOnly` range cache).
    let finite_range = range_header.and_then(parse_requested_finite_range);
    if let Some((start, end_inclusive)) = finite_range
        && let Some(range_path) = state
            .storage
            .local_peer_range_path(&digest, start, end_inclusive)
        && let Ok(bytes) = std::fs::read(&range_path)
    {
        state
            .metrics
            .range_cache_hits
            .fetch_add(1, Ordering::Relaxed);
        return serve_range_slice_bytes(stream, state, start, &bytes, keep_alive);
    }

    // 3. Local tenant-scoped VFS chunk cache hit (`SHA-256(tenant_id, endpoint_hash, ...)`).
    if let Some(vfs_cache) = &state.vfs_read_cache
        && let Some(chunk_path) = vfs_cache.local_chunk_path_by_digest(digest.as_str())
    {
        state
            .metrics
            .range_cache_hits
            .fetch_add(1, Ordering::Relaxed);
        return serve_file_response(stream, state, &chunk_path, range_header, keep_alive);
    }

    // 4. Compute workers strictly fail closed on local miss (never amplify upstream fetches).
    if !state.allow_upstream_fetch {
        write_simple_response(
            stream,
            404,
            "Not Found",
            "blob not present on peer",
            keep_alive,
        )?;
        return Ok(keep_alive);
    }

    // 5. Tier-2 `CacheOnly` singleflight-coalesced upstream fetch.
    if let Some((start, end_inclusive)) = finite_range
        && state.storage.remote_supports_range_fetch()
    {
        let length = end_inclusive
            .checked_sub(start)
            .and_then(|d| d.checked_add(1));
        let Some(length) = length else {
            write_range_not_satisfiable(stream, 0, keep_alive)?;
            return Ok(keep_alive);
        };
        let key = UpstreamFetchKey::BlobRange {
            digest: digest.clone(),
            start,
            end_inclusive,
        };
        let outcome = coalesced_upstream_fetch(state, key, || {
            match state
                .storage
                .fetch_and_cache_peer_range(&digest, start, length)
            {
                Ok((bytes, _)) => UpstreamFetchOutcome::RangeBytes(bytes),
                Err(StorageError::BlobNotFound(_) | StorageError::ObjectNotFound(_)) => {
                    UpstreamFetchOutcome::NotFound
                }
                Err(_) => UpstreamFetchOutcome::Failed,
            }
        });
        return match outcome {
            UpstreamFetchOutcome::RangeBytes(bytes) => {
                serve_range_slice_bytes(stream, state, start, &bytes, keep_alive)
            }
            UpstreamFetchOutcome::NotFound => {
                write_simple_response(
                    stream,
                    404,
                    "Not Found",
                    "blob not found upstream",
                    keep_alive,
                )?;
                Ok(keep_alive)
            }
            UpstreamFetchOutcome::Failed
            | UpstreamFetchOutcome::BlobPath(_)
            | UpstreamFetchOutcome::ManifestBytes(_)
            | UpstreamFetchOutcome::VfsMetadataJson(_)
            | UpstreamFetchOutcome::VfsListPageJson(_) => {
                write_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    "upstream peer range fetch failed",
                    false,
                )?;
                Ok(false)
            }
        };
    }

    let key = UpstreamFetchKey::FullBlob(digest.clone());
    let outcome = coalesced_upstream_fetch(state, key, || {
        match state.storage.ensure_blob_local(&digest) {
            Ok((_, path)) => UpstreamFetchOutcome::BlobPath(path),
            Err(StorageError::BlobNotFound(_) | StorageError::ObjectNotFound(_)) => {
                UpstreamFetchOutcome::NotFound
            }
            Err(_) => UpstreamFetchOutcome::Failed,
        }
    });
    match outcome {
        UpstreamFetchOutcome::BlobPath(path) => {
            serve_file_response(stream, state, &path, range_header, keep_alive)
        }
        UpstreamFetchOutcome::NotFound => {
            write_simple_response(
                stream,
                404,
                "Not Found",
                "blob not found upstream",
                keep_alive,
            )?;
            Ok(keep_alive)
        }
        UpstreamFetchOutcome::Failed
        | UpstreamFetchOutcome::RangeBytes(_)
        | UpstreamFetchOutcome::ManifestBytes(_)
        | UpstreamFetchOutcome::VfsMetadataJson(_)
        | UpstreamFetchOutcome::VfsListPageJson(_) => {
            write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "upstream peer blob fetch failed",
                false,
            )?;
            Ok(false)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_manifest_request<S: Write>(
    stream: &mut S,
    state: &SharedPeerServerState,
    rest: &str,
    keep_alive: bool,
) -> io::Result<bool> {
    let Some((sandbox_id, checkpoint_id)) = rest.split_once('/') else {
        write_simple_response(stream, 400, "Bad Request", "invalid manifest path", false)?;
        return Ok(false);
    };
    if !is_safe_path_component(sandbox_id) || !is_safe_path_component(checkpoint_id) {
        write_simple_response(
            stream,
            400,
            "Bad Request",
            "invalid manifest component",
            false,
        )?;
        return Ok(false);
    }

    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        write_throttled_response(stream)?;
        return Ok(false);
    };

    match state
        .storage
        .load_local_manifest_bytes(sandbox_id, checkpoint_id)
    {
        Ok(Some(bytes)) => {
            if let Some(limiter) = &state.bandwidth_limiter {
                limiter.acquire(bytes.len());
            }
            write_json_response(stream, 200, "OK", &bytes, keep_alive)?;
            state
                .metrics
                .manifests_served
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .bytes_sent
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            Ok(keep_alive)
        }
        Ok(None) if state.allow_upstream_fetch => {
            let key = UpstreamFetchKey::Manifest {
                sandbox_id: sandbox_id.to_owned(),
                checkpoint_id: checkpoint_id.to_owned(),
            };
            let outcome = coalesced_upstream_fetch(state, key, || {
                match state
                    .storage
                    .load_or_fetch_manifest_bytes(sandbox_id, checkpoint_id)
                {
                    Ok(Some(bytes)) => UpstreamFetchOutcome::ManifestBytes(bytes),
                    Ok(None) => UpstreamFetchOutcome::NotFound,
                    Err(_) => UpstreamFetchOutcome::Failed,
                }
            });
            match outcome {
                UpstreamFetchOutcome::ManifestBytes(bytes) => {
                    if let Some(limiter) = &state.bandwidth_limiter {
                        limiter.acquire(bytes.len());
                    }
                    write_json_response(stream, 200, "OK", &bytes, keep_alive)?;
                    state
                        .metrics
                        .manifests_served
                        .fetch_add(1, Ordering::Relaxed);
                    state
                        .metrics
                        .bytes_sent
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    Ok(keep_alive)
                }
                UpstreamFetchOutcome::NotFound => {
                    write_simple_response(
                        stream,
                        404,
                        "Not Found",
                        "manifest not found upstream",
                        keep_alive,
                    )?;
                    Ok(keep_alive)
                }
                UpstreamFetchOutcome::Failed
                | UpstreamFetchOutcome::BlobPath(_)
                | UpstreamFetchOutcome::RangeBytes(_)
                | UpstreamFetchOutcome::VfsMetadataJson(_)
                | UpstreamFetchOutcome::VfsListPageJson(_) => {
                    write_simple_response(
                        stream,
                        502,
                        "Bad Gateway",
                        "upstream peer manifest fetch failed",
                        false,
                    )?;
                    Ok(false)
                }
            }
        }
        Ok(None) => {
            write_simple_response(
                stream,
                404,
                "Not Found",
                "manifest not present on peer",
                keep_alive,
            )?;
            Ok(keep_alive)
        }
        Err(StorageError::InvalidPathComponent(_)) => {
            write_simple_response(
                stream,
                400,
                "Bad Request",
                "invalid manifest identifier",
                false,
            )?;
            Ok(false)
        }
        Err(_) => {
            write_simple_response(
                stream,
                500,
                "Internal Server Error",
                "failed to read local manifest",
                false,
            )?;
            Ok(false)
        }
    }
}

fn is_safe_path_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_byte_range(raw: &str, file_len: u64) -> Option<(u64, u64)> {
    if file_len == 0 {
        return None;
    }
    let spec = raw.trim().strip_prefix("bytes=")?;
    // Reject multi-range requests (comma-separated).
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    if start_str.is_empty() {
        return None;
    }
    let start: u64 = start_str.parse().ok()?;
    if start >= file_len {
        return None;
    }
    let end_inclusive = if end_str.is_empty() {
        file_len - 1
    } else {
        let parsed: u64 = end_str.parse().ok()?;
        if parsed < start {
            return None;
        }
        parsed.min(file_len - 1)
    };
    Some((start, end_inclusive))
}

fn stream_file_bytes<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    limiter: Option<&BandwidthLimiter>,
) -> io::Result<u64> {
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut total_sent = 0_u64;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = reader.read(&mut buf[..to_read])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "local CAS blob truncated during peer streaming",
            ));
        }
        if let Some(limiter) = limiter {
            limiter.acquire(read);
        }
        writer.write_all(&buf[..read])?;
        remaining -= read as u64;
        total_sent += read as u64;
    }
    Ok(total_sent)
}

fn write_coalesced_header_and_body<W: Write>(
    writer: &mut W,
    header: &[u8],
    body: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(header);
    frame.extend_from_slice(body);
    writer.write_all(&frame)?;
    writer.flush()
}

fn write_simple_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    message: &str,
    keep_alive: bool,
) -> io::Result<()> {
    let body = format!("{message}\n");
    let conn = connection_header_value(keep_alive);
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\r\n",
        body.len()
    );
    write_coalesced_header_and_body(writer, header.as_bytes(), body.as_bytes())
}

fn write_throttled_response<W: Write>(writer: &mut W) -> io::Result<()> {
    let body = b"peer concurrency limit reached\n";
    let header = format!(
        "HTTP/1.1 429 Too Many Requests\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Retry-After: 1\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    write_coalesced_header_and_body(writer, header.as_bytes(), body)
}

fn write_range_not_satisfiable<W: Write>(
    writer: &mut W,
    file_len: u64,
    keep_alive: bool,
) -> io::Result<()> {
    let body = b"range not satisfiable\n";
    let conn = connection_header_value(keep_alive);
    let header = format!(
        "HTTP/1.1 416 Range Not Satisfiable\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Range: bytes */{file_len}\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\r\n",
        body.len()
    );
    write_coalesced_header_and_body(writer, header.as_bytes(), body)
}

fn write_json_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &[u8],
    keep_alive: bool,
) -> io::Result<()> {
    let conn = connection_header_value(keep_alive);
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\r\n",
        body.len()
    );
    write_coalesced_header_and_body(writer, header.as_bytes(), body)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use mabox_storage::{
        ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, Digest, FilesystemObjectStore,
        LayerStore, LayerStoreConfig, ObjectArtifactBackend, PeerClientConfig, PeerFallbackBackend,
        PeerHintDirectory, StorageError,
    };

    use super::{PeerServerConfig, start_peer_artifact_server};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mabox-peer-{prefix}-{nanos}-{id}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn send_raw_http(addr: std::net::SocketAddr, raw_req: &str) -> (u16, String, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).expect("connect peer server");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        stream.write_all(raw_req.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read response");
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let headers = String::from_utf8_lossy(&buf[..split]).to_string();
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("HTTP status code");
        (status, headers, buf[split + 4..].to_vec())
    }

    #[derive(Debug)]
    struct CountingRemoteBackend {
        inner: ObjectArtifactBackend<FilesystemObjectStore>,
        blob_fetches: AtomicU64,
        range_fetches: AtomicU64,
        manifest_fetches: AtomicU64,
        puts: AtomicU64,
        fetch_delay: Duration,
    }

    impl CountingRemoteBackend {
        fn new(root: PathBuf, fetch_delay: Duration) -> Self {
            Self {
                inner: ObjectArtifactBackend::new(FilesystemObjectStore::new(root)),
                blob_fetches: AtomicU64::new(0),
                range_fetches: AtomicU64::new(0),
                manifest_fetches: AtomicU64::new(0),
                puts: AtomicU64::new(0),
                fetch_delay,
            }
        }
    }

    impl ArtifactBackend for CountingRemoteBackend {
        fn contains_blob(&self, digest: &Digest) -> Result<bool, StorageError> {
            self.inner.contains_blob(digest)
        }

        fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.publish_blob(digest, source)
        }

        fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
            self.blob_fetches.fetch_add(1, Ordering::Relaxed);
            if !self.fetch_delay.is_zero() {
                thread::sleep(self.fetch_delay);
            }
            self.inner.fetch_blob(digest, destination)
        }

        fn supports_range_fetch(&self) -> bool {
            self.inner.supports_range_fetch()
        }

        fn fetch_blob_range(
            &self,
            digest: &Digest,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StorageError> {
            self.range_fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch_blob_range(digest, offset, length)
        }

        fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.publish_manifest(manifest)
        }

        fn publish_checkpoint(
            &self,
            manifest: &CheckpointManifest,
            blobs: &[BlobUpload],
        ) -> Result<(), StorageError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.publish_checkpoint(manifest, blobs)
        }

        fn fetch_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<CheckpointManifest, StorageError> {
            self.manifest_fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch_manifest(sandbox_id, checkpoint_id)
        }

        fn remove_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<(), StorageError> {
            self.inner.remove_manifest(sandbox_id, checkpoint_id)
        }

        fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
            self.inner.remove_blob(digest)
        }

        fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
            self.inner.list_blobs()
        }

        fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
            self.inner.list_manifests()
        }
    }

    fn spawn_mock_corrupt_peer(corrupt_body: Vec<u8>, status_line: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
        let addr = listener.local_addr().expect("mock addr");
        thread::spawn(move || {
            for incoming in listener.incoming().take(12) {
                let Ok(mut stream) = incoming else {
                    break;
                };
                let mut req_buf = [0_u8; 2048];
                let read_len = stream.read(&mut req_buf).unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..read_len]);
                let body = if status_line.starts_with("206") {
                    let range_len = req_text
                        .lines()
                        .find_map(|line| {
                            let (hdr_name, hdr_val) = line.split_once(':')?;
                            if !hdr_name.eq_ignore_ascii_case("range") {
                                return None;
                            }
                            let spec = hdr_val.trim().strip_prefix("bytes=")?;
                            let (start_str, end_str) = spec.split_once('-')?;
                            let start: usize = start_str.parse().ok()?;
                            let end: usize = end_str.parse().ok()?;
                            end.checked_sub(start)?.checked_add(1)
                        })
                        .unwrap_or(corrupt_body.len());
                    vec![0xfe_u8; range_len]
                } else {
                    corrupt_body.clone()
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn peer_server_rejects_missing_auth_config_and_enforces_token_and_path_safety() {
        let dir = temp_dir("auth");
        let store = Arc::new(LayerStore::new(dir.join("node-a")));

        // Fail closed when neither auth_token nor mTLS is set.
        let err = start_peer_artifact_server(
            Arc::clone(&store),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                ..PeerServerConfig::default()
            },
        )
        .err()
        .expect("must fail closed without auth");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let mut server = start_peer_artifact_server(
            Arc::clone(&store),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("cluster-secret-token".to_owned()),
                max_concurrent_transfers: 4,
                ..PeerServerConfig::default()
            },
        )
        .expect("start authenticated peer server");
        let addr = server.addr();

        let blob_src = dir.join("blob.bin");
        fs::write(&blob_src, b"hello peer cas").expect("write blob");
        let blob = store.put_file_local_only(&blob_src).expect("ingest");

        // Unauthenticated -> 401
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 401);

        // Wrong token -> 401
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 401);

        // Write method rejected -> 405
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "PUT /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 405);

        // Path traversal on blob and manifest rejected -> 400
        let (status, _, _) = send_raw_http(
            addr,
            "GET /v1/peer/blobs/../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 400);
        let (status, _, _) = send_raw_http(
            addr,
            "GET /v1/peer/manifests/../secret/cp-1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 400);

        // Valid authenticated GET + Range
        let (status, headers, body) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nRange: bytes=6-9\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 206);
        assert!(headers.contains("Content-Range: bytes 6-9/14"));
        assert_eq!(body, b"peer");

        // Out-of-bounds Range -> 416
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nRange: bytes=99-120\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 416);

        let snap = wait_for_peer_metrics(&server, |s| {
            s.auth_rejected == 2 && s.ranges_served == 1 && s.bytes_sent == 4
        });
        assert_eq!(snap.auth_rejected, 2);
        assert_eq!(snap.ranges_served, 1);
        assert_eq!(snap.bytes_sent, 4);

        server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_server_enforces_concurrency_cap_under_load() {
        let dir = temp_dir("load");
        let store = Arc::new(LayerStore::new(dir.join("node-a")));
        // 512 KiB blob paced at 1 MiB/s (~500 ms per transfer) with cap=2 guarantees overlap.
        let payload = vec![0x5a_u8; 512 * 1024];
        let blob_src = dir.join("big.bin");
        fs::write(&blob_src, &payload).expect("write big blob");
        let blob = store.put_file_local_only(&blob_src).expect("ingest");

        let mut server = start_peer_artifact_server(
            Arc::clone(&store),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("load-token".to_owned()),
                max_concurrent_transfers: 2,
                max_bandwidth_bytes_per_sec: Some(1024 * 1024),
                ..PeerServerConfig::default()
            },
        )
        .expect("start server");
        let addr = server.addr();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let digest = blob.digest.as_str().to_owned();
            handles.push(thread::spawn(move || {
                send_raw_http(
                    addr,
                    &format!(
                        "GET /v1/peer/blobs/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer load-token\r\nConnection: close\r\n\r\n"
                    ),
                )
            }));
        }

        let mut ok_count = 0_usize;
        let mut throttled_count = 0_usize;
        for handle in handles {
            let (status, _, body) = handle.join().expect("client thread");
            match status {
                200 => {
                    assert_eq!(body.len(), payload.len());
                    ok_count += 1;
                }
                429 => throttled_count += 1,
                other => panic!("unexpected peer status under load: {other}"),
            }
        }
        assert!(ok_count >= 2, "at least 2 active transfers should succeed");
        assert!(
            throttled_count >= 1,
            "excess concurrent requests should receive 429 Too Many Requests"
        );
        assert!(server.metrics().snapshot().throttled_429 >= 1);

        server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn oss_free_two_node_peer_launch_fork_and_uffd_range_lazy_restore() {
        let dir = temp_dir("oss-free-2node");
        // Node A: pure local storage with chunked lazy memory enabled, ZERO remote store.
        let store_a = Arc::new(
            LayerStore::new(dir.join("node-a"))
                .with_chunked_lazy_memory(true)
                .with_remote_prefetch_chunks(2)
                .with_remote_eager_prefetch_mib(0),
        );
        assert!(!store_a.has_remote());

        let mut server_a = start_peer_artifact_server(
            Arc::clone(&store_a),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("peer-cluster-key".to_owned()),
                max_concurrent_transfers: 8,
                ..PeerServerConfig::default()
            },
        )
        .expect("start node A peer server");

        // 1. Node A builds a template rootfs blob & commits a LocalOnly checkpoint (with memory chunks).
        let template_src = dir.join("template.ext4");
        let template_bytes = b"oss-free-template-rootfs-payload-v1".repeat(256);
        fs::write(&template_src, &template_bytes).expect("write template");
        let template_blob = store_a
            .put_file_local_only(&template_src)
            .expect("ingest template");

        let rootfs_a = dir.join("sb-a.ext4");
        fs::write(&rootfs_a, b"checkpoint-rootfs-state-from-node-a").expect("write rootfs");
        let vmstate_a = dir.join("sb-a.vmstate");
        fs::write(&vmstate_a, b"firecracker-vmstate-v1").expect("write vmstate");
        let mem_a = dir.join("sb-a.mem");
        // 512 KiB guest memory with distinct page patterns across chunks.
        let mut mem_bytes = vec![0_u8; 512 * 1024];
        for (page_idx, page) in mem_bytes.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
            let tag = u8::try_from((page_idx * 17 + 3) & 0xff).unwrap_or(0);
            page.fill(tag);
            page[0..4].copy_from_slice(&u32::try_from(page_idx).unwrap_or(0).to_le_bytes());
        }
        fs::write(&mem_a, &mem_bytes).expect("write mem");

        let cp_commit = store_a
            .commit_checkpoint_local_only_with_compat(
                "sb-origin",
                "cp-local-1",
                &template_blob.digest,
                &rootfs_a,
                &vmstate_a,
                &mem_a,
                None,
            )
            .expect("commit local-only checkpoint on node A");
        assert!(
            cp_commit.manifest.memory_chunk_index.is_some(),
            "local-only commit with chunked_lazy_memory should build chunk index locally for peer UFFD"
        );

        // 2. Node B: OSS-free PeerFallbackBackend (remote = None) pointing to Node A via peer_hints.
        let hints_b = PeerHintDirectory::default();
        hints_b.register_blob_peers(&template_blob.digest, &[server_a.base_url()]);
        hints_b.register_checkpoint_peers("sb-origin", "cp-local-1", &[server_a.base_url()]);
        let peer_backend_b = Arc::new(PeerFallbackBackend::new(
            None,
            hints_b,
            PeerClientConfig {
                auth_token: Some("peer-cluster-key".to_owned()),
                ..PeerClientConfig::default()
            },
        ));
        let store_b = LayerStore::with_backend(
            dir.join("node-b"),
            LayerStoreConfig::default(),
            peer_backend_b.clone() as Arc<dyn ArtifactBackend>,
        )
        .with_chunked_lazy_memory(true)
        .with_remote_prefetch_chunks(1)
        .with_remote_eager_prefetch_mib(0);
        // Peer-only backend must still report `has_remote() == false` (zero remote writes).
        assert!(!store_b.has_remote());

        // 2a. Launch from template blob built on Node A over peer HTTP.
        let launched_layer = store_b
            .create_writable_layer("sb-b-launch", &template_blob.digest)
            .expect("launch from peer template blob");
        assert_eq!(
            fs::read(&launched_layer.path).expect("read launched"),
            template_bytes
        );

        // 2b. Fork + lazy-restore Node A's LocalOnly checkpoint on Node B via UFFD Range fetches!
        let prepared = store_b
            .prepare_checkpoint_for_lazy_uffd("sb-b-fork", "sb-origin", "cp-local-1")
            .expect("fork/restore checkpoint over peer");
        assert_eq!(
            fs::read(&prepared.writable_rootfs).expect("read forked rootfs"),
            b"checkpoint-rootfs-state-from-node-a"
        );
        assert_eq!(
            fs::read(&prepared.snapshot_path).expect("read forked vmstate"),
            b"firecracker-vmstate-v1"
        );

        let lazy_mem = store_b
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy memory on node B");
        // Read pages at start, middle, and tail — verified bit-exact against Node A's memory!
        for page_idx in [0_usize, 37, 95, 127] {
            let offset = (page_idx * 4096) as u64;
            let mut page = vec![0_u8; 4096];
            lazy_mem
                .read_at(offset, &mut page)
                .expect("read UFFD lazy page over peer Range");
            assert_eq!(
                &page[..],
                &mem_bytes[page_idx * 4096..(page_idx + 1) * 4096],
                "page {page_idx} must match Node A memory bit-for-bit"
            );
        }
        assert!(lazy_mem.lazy_stats().remote_range_fetches >= 1);

        let stats_b = peer_backend_b.stats();
        assert!(stats_b.peer_manifest_hits >= 1);
        assert!(stats_b.peer_blob_hits >= 3);
        assert!(stats_b.peer_range_hits >= 1);
        assert_eq!(stats_b.remote_fallback_hits, 0);

        // Server worker increments served counters immediately after flushing the TCP
        // response; wait briefly so loopback client read completion cannot race the bump.
        let srv_stats = wait_for_peer_metrics(&server_a, |s| {
            s.manifests_served >= 1 && s.blobs_served >= 3 && s.ranges_served >= 1
        });
        assert!(srv_stats.manifests_served >= 1);
        assert!(srv_stats.blobs_served >= 3);
        assert!(srv_stats.ranges_served >= 1);

        server_a.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    fn wait_for_peer_metrics<F>(
        server: &super::PeerArtifactServerHandle,
        predicate: F,
    ) -> super::PeerServerMetricsSnapshot
    where
        F: Fn(&super::PeerServerMetricsSnapshot) -> bool,
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let snap = server.metrics().snapshot();
            if predicate(&snap) || std::time::Instant::now() >= deadline {
                return snap;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn peer_sha256_corrupt_throttled_and_dead_peers_fail_over_cleanly() {
        let dir = temp_dir("failover");
        let store_good = Arc::new(
            LayerStore::new(dir.join("good-peer"))
                .with_chunked_lazy_memory(true)
                .with_remote_eager_prefetch_mib(0),
        );
        let mut good_server = start_peer_artifact_server(
            Arc::clone(&store_good),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("tok".to_owned()),
                ..PeerServerConfig::default()
            },
        )
        .expect("good server");

        let base_file = dir.join("base.ext4");
        fs::write(&base_file, b"valid-base-rootfs-bytes").expect("base");
        let base_blob = store_good
            .put_file_local_only(&base_file)
            .expect("put base");

        let rootfs = dir.join("r.ext4");
        fs::write(&rootfs, b"valid-rootfs-bytes").expect("rootfs");
        let vmstate = dir.join("v.vmstate");
        fs::write(&vmstate, b"valid-vmstate").expect("vmstate");
        let mem = dir.join("m.mem");
        let mem_bytes = vec![0xab_u8; 256 * 1024];
        fs::write(&mem, &mem_bytes).expect("mem");
        let commit = store_good
            .commit_checkpoint_local_only_with_compat(
                "sb-f",
                "cp-f",
                &base_blob.digest,
                &rootfs,
                &vmstate,
                &mem,
                None,
            )
            .expect("commit");
        let manifest = commit.manifest;

        let extra_file = dir.join("extra.ext4");
        fs::write(&extra_file, b"standalone-sha256-verified-blob").expect("extra");
        let extra_blob = store_good
            .put_file_local_only(&extra_file)
            .expect("put extra");

        // Dead port (bound and immediately dropped)
        let dead_addr = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind dead");
            format!("http://{}", l.local_addr().expect("dead addr"))
        };
        let throttled_peer = spawn_mock_corrupt_peer(b"busy".to_vec(), "429 Too Many Requests");
        let corrupt_peer = spawn_mock_corrupt_peer(vec![0xff_u8; 4096], "200 OK");
        let corrupt_range_peer = spawn_mock_corrupt_peer(vec![0xfe_u8; 64], "206 Partial Content");

        // Register bad peers BEFORE the healthy peer for checkpoint manifest & standalone blob.
        let hints = PeerHintDirectory::default();
        hints.register_checkpoint_peers(
            "sb-f",
            "cp-f",
            &[
                dead_addr.clone(),
                throttled_peer.clone(),
                corrupt_peer.clone(),
                good_server.base_url(),
            ],
        );
        hints.register_blob_peers(
            &extra_blob.digest,
            &[
                dead_addr,
                throttled_peer,
                corrupt_peer,
                good_server.base_url(),
            ],
        );

        let backend = Arc::new(PeerFallbackBackend::new(
            None,
            hints.clone(),
            PeerClientConfig {
                auth_token: Some("tok".to_owned()),
                connect_timeout: Duration::from_secs(2),
                read_timeout: Duration::from_secs(3),
                ..PeerClientConfig::default()
            },
        ));
        let store_consumer = LayerStore::with_backend(
            dir.join("consumer"),
            LayerStoreConfig::default(),
            backend.clone() as Arc<dyn ArtifactBackend>,
        )
        .with_chunked_lazy_memory(true)
        .with_remote_prefetch_chunks(1)
        .with_remote_eager_prefetch_mib(0);

        // Standalone full-blob SHA-256 verification failover past dead + 429 + corrupt peers.
        let extra_layer = store_consumer
            .create_writable_layer("sb-extra", &extra_blob.digest)
            .expect("full blob must fail over past corrupt peer");
        assert_eq!(
            fs::read(&extra_layer.path).expect("extra read"),
            b"standalone-sha256-verified-blob"
        );

        // Manifest + checkpoint restore failover past dead + 429 + corrupt peers onto good_server.
        let prepared = store_consumer
            .prepare_checkpoint_for_lazy_uffd("sb-f-child", "sb-f", "cp-f")
            .expect("fail over to healthy peer");
        assert_eq!(
            fs::read(&prepared.writable_rootfs).expect("rootfs"),
            b"valid-rootfs-bytes"
        );

        // Now force corrupt range peer FIRST for the chunked memory blob and verify
        // LazyChunkedMemory's per-chunk SHA-256 verification catches corruption and fails over!
        let chunked_digest = &manifest
            .memory_chunk_index
            .as_ref()
            .expect("chunk index")
            .chunked_blob
            .digest;
        hints.register_blob_peers(
            chunked_digest,
            &[corrupt_range_peer, good_server.base_url()],
        );
        let lazy = store_consumer
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy");
        let mut page = vec![0_u8; 4096];
        lazy.read_at(0, &mut page)
            .expect("corrupt chunk range must fail over to healthy peer");
        assert_eq!(page, vec![0xab_u8; 4096]);

        let stats = backend.stats();
        assert!(stats.peer_error_failovers >= 2);
        assert!(stats.peer_throttle_failovers >= 2);
        assert!(stats.peer_corrupt_failovers >= 3);
        assert!(stats.peer_blob_hits >= 3);
        assert!(stats.peer_range_hits >= 1);

        good_server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oss_backed_multi_node_fanout_and_single_flight_coalescing_reduce_remote_gets() {
        let dir = temp_dir("oss-fanout");
        let remote = Arc::new(CountingRemoteBackend::new(
            dir.join("remote-oss"),
            Duration::from_millis(60),
        ));

        // Publish a shared artifact into the remote OSS backend.
        let src_blob = dir.join("shared.ext4");
        let payload = vec![0x42_u8; 128 * 1024];
        fs::write(&src_blob, &payload).expect("write shared");
        let digest = mabox_storage::compute_file_sha256(&src_blob).expect("sha256");
        remote.publish_blob(&digest, &src_blob).expect("put remote");

        // 1. Single-flight coalescing on Node A: 6 concurrent cold restores of the SAME
        // digest must trigger only 1 remote GET (the other 5 coalesce onto the leader).
        let backend_a = Arc::new(PeerFallbackBackend::new(
            Some(remote.clone() as Arc<dyn ArtifactBackend>),
            PeerHintDirectory::default(),
            PeerClientConfig::default(),
        ));
        let store_a = Arc::new(LayerStore::with_backend(
            dir.join("node-a"),
            LayerStoreConfig::default(),
            backend_a.clone() as Arc<dyn ArtifactBackend>,
        ));

        let mut threads = Vec::new();
        for idx in 0..6 {
            let b = Arc::clone(&backend_a);
            let d = digest.clone();
            let dst = dir.join(format!("coalesce-{idx}.bin"));
            threads.push(thread::spawn(move || {
                b.fetch_blob(&d, &dst).expect("coalesced fetch");
                assert_eq!(fs::read(&dst).expect("read"), vec![0x42_u8; 128 * 1024]);
            }));
        }
        for handle in threads {
            handle.join().expect("join coalesce");
        }
        assert_eq!(
            remote.blob_fetches.load(Ordering::Relaxed),
            1,
            "6 concurrent cold fetches on Node A must coalesce into 1 remote GET"
        );
        assert_eq!(backend_a.stats().coalesced_blob_waits, 5);

        // Warm Node A's local CAS & start Node A's Peer CAS server.
        let _ = store_a
            .create_writable_layer("sb-a-warm", &digest)
            .expect("warm node A");
        let remote_gets_after_a = remote.blob_fetches.load(Ordering::Relaxed);

        let mut server_a = start_peer_artifact_server(
            Arc::clone(&store_a),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("oss-peer-tok".to_owned()),
                ..PeerServerConfig::default()
            },
        )
        .expect("server A");

        // 2. Nodes B and C restore the same artifact with peer_hints = [Node A]:
        // ZERO additional remote OSS GETs!
        for node_name in ["node-b", "node-c"] {
            let hints = PeerHintDirectory::default();
            hints.register_blob_peers(&digest, &[server_a.base_url()]);
            let peer_backend = Arc::new(PeerFallbackBackend::new(
                Some(remote.clone() as Arc<dyn ArtifactBackend>),
                hints,
                PeerClientConfig {
                    auth_token: Some("oss-peer-tok".to_owned()),
                    ..PeerClientConfig::default()
                },
            ));
            let store = LayerStore::with_backend(
                dir.join(node_name),
                LayerStoreConfig::default(),
                peer_backend.clone() as Arc<dyn ArtifactBackend>,
            );
            let cloned = store
                .create_writable_layer(&format!("sb-{node_name}"), &digest)
                .expect("peer restore");
            assert_eq!(fs::read(&cloned.path).expect("read"), payload);
            assert_eq!(peer_backend.stats().peer_blob_hits, 1);
            assert_eq!(peer_backend.stats().remote_fallback_hits, 0);
        }

        assert_eq!(
            remote.blob_fetches.load(Ordering::Relaxed),
            remote_gets_after_a,
            "Nodes B and C must fan out from Node A with zero additional remote GETs"
        );

        server_a.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_http_keep_alive_reuses_connections_and_inline_sha256_verifies() {
        let dir = temp_dir("keep-alive-pool");
        let store_server = Arc::new(LayerStore::new(dir.join("server")));
        let payload: Vec<u8> = (0..(2 * 1024 * 1024))
            .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap_or(0))
            .collect();
        let src = dir.join("blob-2m.bin");
        fs::write(&src, &payload).expect("write 2m blob");
        let blob = store_server.put_file_local_only(&src).expect("put blob");

        let mut server = start_peer_artifact_server(
            Arc::clone(&store_server),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("ka-tok".to_owned()),
                ..PeerServerConfig::default()
            },
        )
        .expect("start peer server");

        let hints = PeerHintDirectory::default();
        hints.register_blob_peers(&blob.digest, &[server.base_url()]);
        let backend = PeerFallbackBackend::new(
            None,
            hints,
            PeerClientConfig {
                auth_token: Some("ka-tok".to_owned()),
                ..PeerClientConfig::default()
            },
        );

        // 32 consecutive 64 KiB Range-GETs should reuse 1 persistent HTTP/1.1 connection.
        for chunk_idx in 0..32_u64 {
            let offset = chunk_idx * (64 * 1024);
            let expected = &payload
                [usize::try_from(offset).unwrap()..usize::try_from(offset + 64 * 1024).unwrap()];
            let got = backend
                .fetch_blob_range_verified(&blob.digest, offset, 64 * 1024, &mut |bytes| {
                    if bytes == expected {
                        Ok(())
                    } else {
                        Err(StorageError::Backend("range byte mismatch".into()))
                    }
                })
                .expect("range fetch");
            assert_eq!(got, expected);
        }

        // Full blob fetch also reuses the pooled connection and verifies SHA-256 inline.
        let full_dst = dir.join("fetched-2m.bin");
        let fetched = backend
            .fetch_blob(&blob.digest, &full_dst)
            .expect("full blob fetch");
        assert_eq!(fetched.digest, blob.digest);
        assert_eq!(fetched.bytes, payload.len() as u64);
        assert_eq!(fs::read(&full_dst).expect("read fetched"), payload);

        let client_stats = backend.stats();
        let server_stats = server.metrics().snapshot();
        assert!(
            client_stats.peer_connection_reuses >= 31,
            "expected >= 31 keep-alive reuses across 33 requests, got {}",
            client_stats.peer_connection_reuses
        );
        assert!(
            server_stats.connections_accepted <= 2,
            "expected <= 2 TCP connections accepted for 33 sequential keep-alive requests, got {}",
            server_stats.connections_accepted
        );
        assert_eq!(server_stats.requests_total, 33);

        server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn peer_fallback_backend_auto_promotes_tier2_r1_writeback_and_fails_closed_on_underreplicated_r2()
     {
        use mabox_core::fsm::checkpoint::tier2_writeback::WriteBackReplication;
        use mabox_storage::{CacheNodeEndpoint, Tier2WriteBackConfig, Tier2WriteBackStore};

        let dir = temp_dir("tier2-wb-wiring");
        let remote_root = dir.join("remote-oss");
        let remote = Arc::new(CountingRemoteBackend::new(
            remote_root,
            Duration::from_millis(0),
        ));

        // 1. Start a Tier-2 CacheOnly PeerArtifactServer with write-back enabled (auto_archive=false
        //    initially so we prove 0 remote OSS puts happen on the foreground publish hot path!).
        let tier2_storage = Arc::new(LayerStore::with_backend(
            dir.join("tier2-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote) as Arc<dyn ArtifactBackend>,
        ));
        let wb_store = Tier2WriteBackStore::open(
            Arc::clone(&tier2_storage),
            Tier2WriteBackConfig {
                default_replication: WriteBackReplication::Single,
                auto_archive_enabled: false,
                peer_auth_token: Some("wb-secret".to_owned()),
                ..Tier2WriteBackConfig::default()
            },
        )
        .expect("open tier2 write-back store");
        let mut tier2_server = start_peer_artifact_server(
            Arc::clone(&tier2_storage),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("wb-secret".to_owned()),
                allow_writeback: true,
                writeback_store: Some(Arc::clone(&wb_store)),
                ..PeerServerConfig::default()
            },
        )
        .expect("start tier2 writeback server");

        // 2. Compute node A registers the Tier-2 CacheOnly node in PeerHintDirectory (zero extra
        //    config -> defaults to R=1 write-back!).
        let hints_a = PeerHintDirectory::new(128);
        hints_a.set_cache_nodes(&[CacheNodeEndpoint {
            node_id: "t2-1".to_owned(),
            peer_url: tier2_server.base_url(),
        }]);
        let backend_a = Arc::new(PeerFallbackBackend::new(
            Some(Arc::clone(&remote) as Arc<dyn ArtifactBackend>),
            hints_a,
            PeerClientConfig {
                auth_token: Some("wb-secret".to_owned()),
                ..PeerClientConfig::default()
            },
        ));
        let store_a = LayerStore::with_backend(
            dir.join("node-a-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&backend_a) as Arc<dyn ArtifactBackend>,
        );

        let base_src = dir.join("base.ext4");
        let writable_src = dir.join("writable.ext4");
        let vmstate_src = dir.join("vmstate.bin");
        let mem_src = dir.join("mem.bin");
        fs::write(&base_src, vec![0x11_u8; 8192]).expect("write base");
        fs::write(&writable_src, vec![0x22_u8; 8192]).expect("write writable");
        fs::write(&vmstate_src, vec![0x33_u8; 4096]).expect("write vmstate");
        fs::write(&mem_src, vec![0x44_u8; 128 * 1024]).expect("write mem");

        let base_ref = store_a.put_file(&base_src).expect("put base");
        let manifest = store_a
            .commit_checkpoint(
                "sb-wb-1",
                "cp-wb-1",
                &base_ref.digest,
                &writable_src,
                &vmstate_src,
                &mem_src,
            )
            .expect("commit checkpoint via R=1 Tier-2 write-back");

        // Foreground commit MUST have promoted blobs straight to Tier-2 NVMe (0 direct remote puts)!
        assert!(
            backend_a.stats().tier2_writeback_publishes >= 3,
            "expected >=3 tier2 writeback publishes, got {}",
            backend_a.stats().tier2_writeback_publishes
        );
        let mem_digest = &manifest.memory.as_ref().expect("memory ref").digest;
        assert_eq!(
            remote.puts.load(Ordering::Relaxed),
            1,
            "only the manifest JSON should hit Layer-0 remote on foreground commit"
        );
        assert!(
            !remote.contains_blob(mem_digest).expect("contains_blob"),
            "memory blob must stay solely on Tier-2 NVMe until background archival"
        );
        assert!(wb_store.metrics().dirty_pinned_bytes >= 128 * 1024);

        // 3. Compute node B immediately fetches the memory blob from Tier-2 BEFORE OSS archival!
        let hints_b = PeerHintDirectory::new(128);
        hints_b.set_cache_nodes(&[CacheNodeEndpoint {
            node_id: "t2-1".to_owned(),
            peer_url: tier2_server.base_url(),
        }]);
        let backend_b = PeerFallbackBackend::new(
            Some(Arc::clone(&remote) as Arc<dyn ArtifactBackend>),
            hints_b,
            PeerClientConfig {
                auth_token: Some("wb-secret".to_owned()),
                ..PeerClientConfig::default()
            },
        );
        let fetched_mem = dir.join("node-b-mem.bin");
        let fetched_ref = backend_b
            .fetch_blob(mem_digest, &fetched_mem)
            .expect("node B fetches dirty-pinned blob directly from Tier-2");
        assert_eq!(fetched_ref.bytes, 128 * 1024);
        assert_eq!(backend_b.stats().peer_blob_hits, 1);
        assert_eq!(remote.blob_fetches.load(Ordering::Relaxed), 0);

        // 4. Explicit R=2 with only 1 Tier-2 node MUST fail closed (never silently downgrade to R=1)!
        let backend_r2 =
            backend_b.with_writeback_replication(WriteBackReplication::Chained { replicas: 2 });
        let err = backend_r2
            .publish_blob(mem_digest, &mem_src)
            .expect_err("R=2 with only 1 Tier-2 node must fail closed");
        assert!(
            err.to_string().contains("requires at least 2 cache nodes"),
            "unexpected error: {err}"
        );

        // 5. Trigger Tier-2 background OSS archival and verify blob lands in Layer-0 OSS & dirty pin drains!
        wb_store
            .archive_all_dirty_now()
            .expect("archive dirty chunks to OSS");
        assert!(
            remote
                .contains_blob(mem_digest)
                .expect("archived in remote")
        );
        assert_eq!(wb_store.metrics().dirty_pinned_bytes, 0);

        tier2_server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tier2_hrw_metadata_and_list_page_caching_singleflight_tenant_isolation_and_oss_failover() {
        use std::sync::Barrier;

        use mabox_control::ObjectStoreMountConfig;
        use mabox_storage::CacheNodeEndpoint;
        use mabox_vfs::{
            CachedMetadata, InMemoryObjectStore, ListPage, MaboxVfsEngine, ObjectMeta,
            TenantReadCache, VfsCacheConfig, VfsEngineOptions, hash_endpoint,
        };

        struct CountingVfsUpstream {
            head_calls: AtomicU64,
            list_calls: AtomicU64,
            delay: Duration,
        }

        use super::VfsMetadataUpstream;

        impl VfsMetadataUpstream for CountingVfsUpstream {
            fn fetch_metadata(
                &self,
                tenant_id: &str,
                _endpoint_hash: &str,
                _bucket: &str,
                object_key: &str,
            ) -> Result<CachedMetadata, String> {
                self.head_calls.fetch_add(1, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    thread::sleep(self.delay);
                }
                if object_key.contains("missing") {
                    Ok(CachedMetadata::Negative)
                } else {
                    Ok(CachedMetadata::Object {
                        size_bytes: if tenant_id == "tenant-a" { 111 } else { 222 },
                        etag: format!("etag-{tenant_id}-{object_key}"),
                        mtime_secs: 1_700_000_000,
                    })
                }
            }

            fn fetch_list_page(
                &self,
                tenant_id: &str,
                _endpoint_hash: &str,
                _bucket: &str,
                prefix: &str,
                continuation_token: Option<&str>,
            ) -> Result<ListPage, String> {
                self.list_calls.fetch_add(1, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    thread::sleep(self.delay);
                }
                Ok(ListPage {
                    objects: vec![ObjectMeta {
                        key: format!("{prefix}{tenant_id}-file.bin"),
                        size_bytes: 42,
                        etag: format!("e-{tenant_id}"),
                        last_modified_unix_secs: 1_700_000_000,
                    }],
                    common_prefixes: Vec::new(),
                    next_continuation_token: if continuation_token.is_none() {
                        None
                    } else {
                        Some("unexpected".to_owned())
                    },
                })
            }
        }

        let dir = temp_dir("tier2-hrw-vfs-meta");
        let upstream = Arc::new(CountingVfsUpstream {
            head_calls: AtomicU64::new(0),
            list_calls: AtomicU64::new(0),
            delay: Duration::from_millis(80),
        });

        // Start 3 masterless same-AZ Tier-2 CacheOnly nodes.
        let mut servers = Vec::new();
        let mut ring = Vec::new();
        for idx in 0..3 {
            let store = Arc::new(LayerStore::new(dir.join(format!("t2-store-{idx}"))));
            let vfs_cache = Arc::new(
                TenantReadCache::new(VfsCacheConfig::new(dir.join(format!("t2-vfs-{idx}"))))
                    .expect("tier2 vfs cache"),
            );
            let srv = start_peer_artifact_server(
                store,
                PeerServerConfig {
                    listen_addr: "127.0.0.1:0".to_owned(),
                    auth_token: Some("tier2-meta-tok".to_owned()),
                    allow_upstream_fetch: true,
                    vfs_read_cache: Some(vfs_cache),
                    vfs_metadata_upstream: Some(
                        Arc::clone(&upstream) as Arc<dyn VfsMetadataUpstream>
                    ),
                    max_concurrent_transfers: 32,
                    ..PeerServerConfig::default()
                },
            )
            .expect("start tier2 node");
            ring.push(CacheNodeEndpoint {
                node_id: format!("cache-az1-{idx}"),
                peer_url: srv.base_url(),
            });
            servers.push(srv);
        }

        let hints = PeerHintDirectory::new(64);
        hints.set_cache_nodes(&ring);
        let client_cfg = PeerClientConfig {
            auth_token: Some("tier2-meta-tok".to_owned()),
            connect_timeout: Duration::from_millis(500),
            read_timeout: Duration::from_secs(5),
            ..PeerClientConfig::default()
        };
        let fetcher = Arc::new(crate::PeerHrwMetadataFetcher::new(
            hints.clone(),
            client_cfg.clone(),
        ));

        // 1) HRW determinism & ~1/N minimal movement when 1 of 3 nodes leaves.
        let mut moved = 0usize;
        let sample_count = 300usize;
        let hints_two = PeerHintDirectory::new(64);
        hints_two.set_cache_nodes(&ring[..2]);
        let fetcher_two = crate::PeerHrwMetadataFetcher::new(hints_two, client_cfg.clone());
        for i in 0..sample_count {
            let k = crate::PeerHrwMetadataFetcher::metadata_hrw_key(
                "tenant-a",
                "ep",
                "bkt",
                &format!("k-{i}"),
            );
            let n3 = fetcher.rank_nodes_for_key(&k);
            let n2 = fetcher_two.rank_nodes_for_key(&k);
            assert_eq!(n3.len(), 3);
            assert_eq!(n2.len(), 2);
            if n3[0].node_id != n2[0].node_id {
                moved += 1;
            }
        }
        assert!(
            (50..=160).contains(&moved),
            "expected ~1/3 (~100/300) HRW key movement when 1 of 3 nodes leaves, got {moved}"
        );

        // 2) Singleflight coalescing: 10 concurrent HEAD misses for the same hot key
        //    must trigger EXACTLY 1 upstream call on the primary HRW owner!
        let ep = "https://s3.example.test";
        let ep_hash = hash_endpoint(ep);
        let barrier = Arc::new(Barrier::new(10));
        let mut handles = Vec::new();
        for _ in 0..10 {
            let b = Arc::clone(&barrier);
            let f = Arc::clone(&fetcher);
            let eh = ep_hash.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                mabox_vfs::PeerMetadataFetcher::fetch_metadata(
                    f.as_ref(),
                    "tenant-a",
                    &eh,
                    "models",
                    "hot.safetensors",
                    Duration::from_secs(30),
                )
                .unwrap()
            }));
        }
        for h in handles {
            let res = h.join().unwrap();
            assert!(matches!(
                res,
                Some(CachedMetadata::Object {
                    size_bytes: 111,
                    ..
                })
            ));
        }
        assert_eq!(
            upstream.head_calls.load(Ordering::SeqCst),
            1,
            "10 concurrent HEAD misses for the same hot key must coalesce into 1 upstream call"
        );
        let total_coalesced_waits: u64 = servers
            .iter()
            .map(|s| s.metrics().snapshot().upstream_coalesced_waits)
            .sum();
        assert!(
            total_coalesced_waits >= 1,
            "expected >= 1 singleflight coalesced wait"
        );

        // Repeat lookup hits Tier-2 RAM cache directly (0 additional upstream calls).
        let cached_again = mabox_vfs::PeerMetadataFetcher::fetch_metadata(
            fetcher.as_ref(),
            "tenant-a",
            &ep_hash,
            "models",
            "hot.safetensors",
            Duration::from_secs(30),
        )
        .unwrap();
        assert!(matches!(
            cached_again,
            Some(CachedMetadata::Object {
                size_bytes: 111,
                ..
            })
        ));
        assert_eq!(upstream.head_calls.load(Ordering::SeqCst), 1);

        // 3) Singleflight coalescing for ListPage + negative 404 dentry caching.
        let barrier_lp = Arc::new(Barrier::new(8));
        let mut lp_handles = Vec::new();
        for _ in 0..8 {
            let b = Arc::clone(&barrier_lp);
            let f = Arc::clone(&fetcher);
            let eh = ep_hash.clone();
            lp_handles.push(thread::spawn(move || {
                b.wait();
                mabox_vfs::PeerMetadataFetcher::fetch_list_page(
                    f.as_ref(),
                    "tenant-a",
                    &eh,
                    "models",
                    "shard/",
                    None,
                    Duration::from_secs(30),
                )
                .unwrap()
            }));
        }
        for h in lp_handles {
            let page = h.join().unwrap().expect("list page hit");
            assert_eq!(page.objects[0].key, "shard/tenant-a-file.bin");
        }
        assert_eq!(upstream.list_calls.load(Ordering::SeqCst), 1);

        let neg = mabox_vfs::PeerMetadataFetcher::fetch_metadata(
            fetcher.as_ref(),
            "tenant-a",
            &ep_hash,
            "models",
            "missing.bin",
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(neg, Some(CachedMetadata::Negative));

        // 4) Strict INV-SEC1 tenant isolation:
        //    Tenant B MUST NOT receive Tenant A's cached metadata (size=111) or ListPage!
        let local_cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(dir.join("compute-vfs"))).unwrap());
        local_cache.set_peer_metadata_fetcher(Some(
            Arc::clone(&fetcher) as Arc<dyn mabox_vfs::PeerMetadataFetcher>
        ));
        // Unverified tenant-b MUST be blocked by local auth gate (zero peer calls!).
        let calls_before_unauth = upstream.head_calls.load(Ordering::SeqCst);
        assert!(
            local_cache
                .try_fetch_peer_metadata(
                    "tenant-b",
                    &ep_hash,
                    "models",
                    "hot.safetensors",
                    Duration::from_secs(30),
                    true,
                )
                .is_none()
        );
        assert_eq!(
            upstream.head_calls.load(Ordering::SeqCst),
            calls_before_unauth
        );

        // Authorized tenant-b gets tenant-b's isolated entry (size=222, NEVER tenant-a's 111!).
        local_cache.mark_scope_authorized("tenant-b", &ep_hash, "models");
        let meta_b = local_cache
            .try_fetch_peer_metadata(
                "tenant-b",
                &ep_hash,
                "models",
                "hot.safetensors",
                Duration::from_secs(30),
                true,
            )
            .expect("tenant-b isolated metadata");
        assert!(matches!(
            meta_b,
            CachedMetadata::Object {
                size_bytes: 222,
                ..
            }
        ));

        // 4b) Zero-TTL (`cache_ttl_ms = 0`) strictly bypasses Tier-2 peer cache.
        let calls_before_zero_ttl = upstream.head_calls.load(Ordering::SeqCst);
        assert!(
            local_cache
                .try_fetch_peer_metadata(
                    "tenant-a",
                    &ep_hash,
                    "models",
                    "zero-ttl.bin",
                    Duration::ZERO,
                    false,
                )
                .is_none()
        );
        assert_eq!(
            upstream.head_calls.load(Ordering::SeqCst),
            calls_before_zero_ttl
        );

        // 5) Transparent OSS failover when ALL Tier-2 nodes die (zero VFS errors!).
        for srv in &mut servers {
            srv.shutdown();
        }
        let origin_store = Arc::new(InMemoryObjectStore::new(ep, "models"));
        origin_store.seed_object("fallback.txt", b"direct-from-oss".to_vec());
        let compute_cache = Arc::new(
            TenantReadCache::new(VfsCacheConfig::new(dir.join("compute-failover"))).unwrap(),
        );
        compute_cache.set_peer_metadata_fetcher(Some(
            Arc::clone(&fetcher) as Arc<dyn mabox_vfs::PeerMetadataFetcher>
        ));
        let engine = MaboxVfsEngine::new(
            VfsEngineOptions::new(
                "models",
                "tenant-a",
                "/mnt/models",
                dir.join("stage-failover"),
                1,
                ObjectStoreMountConfig {
                    endpoint: ep.to_owned(),
                    bucket: "models".to_owned(),
                    cache_ttl_ms: 30_000,
                    ..ObjectStoreMountConfig::default()
                },
            ),
            origin_store.clone(),
            Arc::clone(&compute_cache),
        )
        .unwrap();

        let attr = engine
            .getattr_by_path("fallback.txt")
            .expect("transparent OSS failover on dead Tier-2");
        assert_eq!(attr.size, 15);
        let entries = engine
            .readdir_by_path("")
            .expect("transparent OSS list failover on dead Tier-2");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "fallback.txt");
        assert!(
            compute_cache.peer_stats().peer_metadata_fallbacks >= 2,
            "expected >= 2 transparent OSS fallbacks on dead Tier-2 nodes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bandwidth_limiter_caps_negative_debt_and_wakes_on_shutdown_issue_145() {
        use std::sync::atomic::AtomicBool;
        use std::time::Instant;

        use super::{BandwidthLimiter, MAX_BANDWIDTH_ACQUIRE_WAIT};

        let shutdown = Arc::new(AtomicBool::new(false));
        assert!(BandwidthLimiter::from_optional_rate(None, Arc::clone(&shutdown)).is_none());
        assert!(BandwidthLimiter::from_optional_rate(Some(0), Arc::clone(&shutdown)).is_none());
        assert!(BandwidthLimiter::from_optional_rate(Some(1), Arc::clone(&shutdown)).is_some());
        // 1_000_000 B/s => burst = 100_000 B, min_debt = -400_000 B => max wait from cap = 0.4s.
        let limiter = BandwidthLimiter::new(1_000_000, Arc::clone(&shutdown));
        let t0 = Instant::now();

        // Zero bytes -> zero wait.
        assert_eq!(limiter.compute_wait_duration(0, t0), Duration::ZERO);

        // Consume exact burst (100_000 B) -> remaining == 0.0 -> zero wait.
        assert_eq!(limiter.compute_wait_duration(100_000, t0), Duration::ZERO);

        // Refill over 50 ms adds 50_000 B; consuming 50_000 B leaves 0.0 -> zero wait.
        let t1 = t0 + Duration::from_millis(50);
        assert_eq!(limiter.compute_wait_duration(50_000, t1), Duration::ZERO);

        // Consuming 50_000 B immediately with 0 tokens puts remaining = -50_000 => ~50 ms wait.
        let wait_50 = limiter.compute_wait_duration(50_000, t1);
        assert!(
            wait_50 >= Duration::from_millis(45) && wait_50 <= Duration::from_millis(55),
            "expected ~50ms wait, got {wait_50:?}"
        );

        // Huge burst spike: negative debt must be capped at -4x burst (-400_000 B => 400 ms),
        // well below the 100s unbounded wait and <= MAX_BANDWIDTH_ACQUIRE_WAIT.
        let wait_cap = limiter.compute_wait_duration(100 * 1024 * 1024, t1);
        assert!(
            wait_cap >= Duration::from_millis(390) && wait_cap <= Duration::from_millis(410),
            "expected ~400ms debt-capped wait, got {wait_cap:?}"
        );
        assert!(wait_cap <= MAX_BANDWIDTH_ACQUIRE_WAIT);

        // Non-shutdown acquire sleeps at least the computed wait (~25ms for 25_000 B over burst).
        let fast_limiter = BandwidthLimiter::new(10_000_000, Arc::clone(&shutdown));
        // burst = 1_000_000 B; requesting 1_300_000 B => 30 ms wait.
        let t_acq = Instant::now();
        fast_limiter.acquire(1_300_000);
        assert!(
            t_acq.elapsed() >= Duration::from_millis(20),
            "acquire must actually pace when shutdown is false"
        );

        // Shutdown flag immediately zeroes wait duration and exits `acquire` without blocking.
        shutdown.store(true, Ordering::Release);
        assert_eq!(
            limiter.compute_wait_duration(10 * 1024 * 1024, t1),
            Duration::ZERO
        );
        let started = Instant::now();
        limiter.acquire(10 * 1024 * 1024);
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
