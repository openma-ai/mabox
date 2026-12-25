//! Serverless Service routing, concurrency-aware P2C / Least-Inflight load
//! balancing, authoritative `BUSY`/`DRAINING` pre-first-byte retry, and
//! tenant-scoped upstream Keep-Alive connection pooling (ADR-014 §3.3).
//!
//! Works seamlessly alongside existing `mabox-edge-proxy` Sandbox preview
//! routes while enforcing:
//!
//! 1. **Weighted Revision Sampling**: routes traffic across immutable revisions
//!    according to atomic `TrafficTarget` weights summing to 100.
//! 2. **Concurrency-Aware Local Soft Cap + Worker Hard Authority**: tracks
//!    local in-flight requests per replica with `AtomicU32` and distributes via
//!    Power-of-Two-Choices (P2C) / Least-Inflight against
//!    `local_soft_cap = ceil(target_concurrency / active_edge_count)`, while
//!    passing `hard_concurrency` in `MaboxMux` `FRAME_OPEN` so the hosting
//!    worker authoritatively rejects overflow (`BUSY:`) before any request byte
//!    is written.
//! 3. **Millisecond Drain Invalidation**: reacts immediately to worker-pushed
//!    `FRAME_REPLICA_DRAINING` events, marking the replica non-routable and
//!    evicting its idle Keep-Alive sockets without waiting for the 2s route
//!    cache TTL.
//! 4. **Strict Tenant-Scoped Keep-Alive Pool**: upstream idle sockets are keyed
//!    strictly by `(tenant, revision_id, sandbox_id)` so connections can never
//!    leak across tenant or revision boundaries.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use mabox_core::cache::ShardedAdmissionCache;
pub use mabox_core::fsm::service::{
    AFFINITY_KEY_HEADER, AffinityRoutingDecision, ServiceTenancyMode, TENANT_CACHE_SALT_HEADER,
    evaluate_bounded_affinity_route, validate_shared_tenancy_cache_salt,
};
use papaya::HashMap as ConcurrentHashMap;
use serde::{Deserialize, Serialize};

use crate::ProxyError;
use crate::ingress_tunnel::{
    EdgeTunnelRegistry, MuxStream, is_pre_first_byte_retryable_open_error,
};

/// Default TTL for cached `GET /v1/ingress/service-route` entries on Edge.
pub const DEFAULT_SERVICE_ROUTE_CACHE_TTL: Duration = Duration::from_secs(2);
/// Default shard count for [`ServiceRouter`]'s route cache.
pub const DEFAULT_SERVICE_ROUTE_CACHE_SHARDS: usize = 16;
/// Default entry capacity for [`ServiceRouter`]'s route cache.
pub const DEFAULT_SERVICE_ROUTE_CACHE_CAPACITY: usize = 16_384;
/// Default maximum idle Keep-Alive connections retained per `(tenant, revision, sandbox)`.
pub const DEFAULT_MAX_IDLE_PER_REPLICA: usize = 16;
/// Default maximum idle age for pooled upstream Keep-Alive connections.
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default TTL for per-replica draining tombstones retained in [`ServiceRouter`]
/// before reaping `draining`, `pool`'s draining set, and zero-count `inflight` entries.
pub const DEFAULT_DRAINING_TOMBSTONE_TTL: Duration = Duration::from_secs(300);
/// Opportunistic threshold above which `ServiceRouter` sweeps zero-count idle
/// `inflight` replica counters for vanished ephemeral replicas (Issue #145).
const DEFAULT_INFLIGHT_PRUNE_THRESHOLD: usize = 1_024;

const fn default_active_edge_count() -> u32 {
    1
}

/// Wire representation of `ServiceTrafficTarget` returned by `mabox-control`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceTrafficTarget {
    pub revision_id: String,
    pub weight: u8,
}

/// Wire representation of one replica endpoint returned by `GET /v1/ingress/service-route`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceReplicaTarget {
    pub sandbox_id: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub isolation_class: String,
    #[serde(default)]
    pub health_state: String,
    #[serde(default)]
    pub last_active_unix_ms: u64,
}

impl ServiceReplicaTarget {
    /// Returns `true` when the replica is reported `"ready"` and has an assigned worker node.
    #[must_use]
    pub fn is_routable(&self) -> bool {
        self.health_state.eq_ignore_ascii_case("ready") && self.node_id.is_some()
    }
}

/// Wire representation of one revision route returned by `GET /v1/ingress/service-route`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRevisionTarget {
    pub revision_id: String,
    pub port: u16,
    pub target_concurrency: u32,
    pub hard_concurrency: u32,
    #[serde(default)]
    pub min_replicas: u32,
    #[serde(default)]
    pub max_replicas: u32,
    #[serde(default)]
    pub cold_start_timeout_ms: u64,
    #[serde(default)]
    pub request_timeout_ms: u64,
    #[serde(default)]
    pub connection_parking: mabox_core::ConnectionParkingConfig,
    #[serde(default)]
    pub replicas: Vec<ServiceReplicaTarget>,
}

/// Wire representation of `ServiceRouteSnapshot` returned by `GET /v1/ingress/service-route`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRouteInfo {
    pub tenant: String,
    pub service_id: String,
    pub pool: String,
    pub host: String,
    pub route_version: u64,
    pub auth_mode: String,
    #[serde(default)]
    pub traffic: Vec<ServiceTrafficTarget>,
    #[serde(default)]
    pub revisions: Vec<ServiceRevisionTarget>,
    /// Multi-tenant sharing posture (`dedicated` default vs `shared`, `INV-S37`).
    #[serde(default)]
    pub tenancy_mode: ServiceTenancyMode,
    /// Gateway-injected 256-bit hex per-tenant cache salt for `Shared` services (`INV-S37`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_cache_salt: Option<String>,
    /// Number of currently healthy active-active Edge proxies serving this pool
    /// (`local_soft_cap = ceil(target / active_edge_count)`, Issue #145).
    #[serde(default = "default_active_edge_count")]
    pub active_edge_count: u32,
}

/// Derives a deterministic 256-bit (64 lowercase hex chars) per-tenant
/// `cache_salt` using HMAC-SHA256 for `ServiceTenancyMode::Shared` KV-cache
/// isolation (`INV-S37`, Issue #233).
///
/// # Errors
///
/// Returns [`ProxyError::Runtime`] if `master_secret`, `tenant`, or `service_id`
/// is empty or if HMAC signing fails.
pub fn derive_tenant_cache_salt(
    master_secret: &[u8],
    tenant: &str,
    service_id: &str,
) -> Result<String, ProxyError> {
    let tenant_trimmed = tenant.trim();
    let service_trimmed = service_id.trim();
    if master_secret.is_empty() || tenant_trimmed.is_empty() || service_trimmed.is_empty() {
        return Err(ProxyError::Runtime(
            "derive_tenant_cache_salt requires non-empty master_secret, tenant, and service_id"
                .to_owned(),
        ));
    }
    let pkey = openssl::pkey::PKey::hmac(master_secret)
        .map_err(|err| ProxyError::Runtime(format!("failed to initialize HMAC key: {err}")))?;
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &pkey)
        .map_err(|err| {
            ProxyError::Runtime(format!("failed to initialize HMAC-SHA256 signer: {err}"))
        })?;
    let mut payload = Vec::with_capacity(tenant_trimmed.len() + 1 + service_trimmed.len());
    payload.extend_from_slice(tenant_trimmed.as_bytes());
    payload.push(0);
    payload.extend_from_slice(service_trimmed.as_bytes());
    signer
        .update(&payload)
        .map_err(|err| ProxyError::Runtime(format!("HMAC update failed: {err}")))?;
    let digest = signer
        .sign_to_vec()
        .map_err(|err| ProxyError::Runtime(format!("HMAC sign failed: {err}")))?;
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

impl ServiceRouteInfo {
    /// Returns the effective active Edge count (`>= 1`) for `local_soft_cap`
    /// calculation across active-active Edge deployments.
    #[must_use]
    pub const fn active_edge_count(&self) -> u32 {
        if self.active_edge_count == 0 {
            1
        } else {
            self.active_edge_count
        }
    }

    /// Finds a revision entry by `revision_id`.
    #[must_use]
    pub fn revision(&self, revision_id: &str) -> Option<&ServiceRevisionTarget> {
        self.revisions
            .iter()
            .find(|rev| rev.revision_id == revision_id)
    }
}

/// Selects a target `revision_id` from weighted `targets` given a uniform
/// sample `bucket` in `0..100` (modulo 100).
#[must_use]
pub fn select_revision_by_weight(targets: &[ServiceTrafficTarget], bucket: u8) -> Option<&str> {
    let weights: Vec<u8> = targets.iter().map(|t| t.weight).collect();
    mabox_core::fsm::service::select_weighted_revision_index(&weights, bucket)
        .map(|idx| targets[idx].revision_id.as_str())
}

/// Computes this Edge's soft per-replica concurrency cap when `active_edge_count`
/// stateless Edges share traffic without Redis (`ceil(target / edges)`).
#[must_use]
pub const fn compute_local_soft_cap(target_concurrency: u32, active_edge_count: u32) -> u32 {
    mabox_core::fsm::service::compute_local_soft_cap(target_concurrency, active_edge_count)
}

/// RAII lease decrementing a replica's local in-flight request counter on drop.
#[derive(Debug)]
pub struct ReplicaLeaseGuard {
    counter: Arc<AtomicU32>,
}

impl Drop for ReplicaLeaseGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Result of attempting to choose a replica for one incoming Service request.
#[derive(Debug)]
pub enum ReplicaSelectionOutcome {
    Selected {
        replica: ServiceReplicaTarget,
        lease: ReplicaLeaseGuard,
        guest_port: u16,
        hard_concurrency: u32,
    },
    NeedScaleUp {
        revision_id: String,
        reason: ScaleUpReason,
    },
}

/// Why [`ServiceRouter::select_replica`] requested scale-up / wake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScaleUpReason {
    ZeroReadyReplicas,
    AllReplicasSaturated,
}

#[derive(Clone)]
struct CachedServiceRoute {
    info: Arc<ServiceRouteInfo>,
    cached_at: Instant,
}

/// Strictly tenant- and revision-isolated upstream Keep-Alive connection key
/// (ADR-014 §3.3 — prevents any cross-tenant HTTP/1.1 or HTTP/2 connection reuse).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct TenantPoolKey {
    pub tenant: String,
    pub revision_id: String,
    pub sandbox_id: String,
}

impl TenantPoolKey {
    /// Creates a strictly scoped upstream Keep-Alive pool key.
    #[must_use]
    pub fn new(
        tenant: impl Into<String>,
        revision_id: impl Into<String>,
        sandbox_id: impl Into<String>,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            revision_id: revision_id.into(),
            sandbox_id: sandbox_id.into(),
        }
    }
}

struct PoolInner<S> {
    /// Authoritative pure Sans-I/O tenant-scoped idle pool & drain registry
    /// (`mabox_core::fsm::service::TenantKeepAlivePoolFsm`).
    fsm: mabox_core::fsm::service::TenantKeepAlivePoolState<String, u64>,
    streams: HashMap<u64, S>,
    next_conn_id: u64,
    epoch: Instant,
}

impl<S> PoolInner<S> {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn to_fsm_pool_key(key: &TenantPoolKey) -> mabox_core::fsm::service::KeepAlivePoolKey<String> {
    mabox_core::fsm::service::KeepAlivePoolKey::new(
        key.tenant.clone(),
        key.revision_id.clone(),
        key.sandbox_id.clone(),
    )
}

/// Generic upstream Keep-Alive connection pool keyed strictly by
/// [`TenantPoolKey`] (`(tenant, revision_id, sandbox_id)`), with instant
/// per-sandbox eviction on `FRAME_REPLICA_DRAINING`.
pub struct TenantKeepAlivePool<S> {
    inner: Mutex<PoolInner<S>>,
    hits: AtomicU64,
    checkins: AtomicU64,
}

impl<S> Default for TenantKeepAlivePool<S> {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_IDLE_PER_REPLICA, DEFAULT_POOL_IDLE_TIMEOUT)
    }
}

impl<S> TenantKeepAlivePool<S> {
    /// Creates a tenant-scoped Keep-Alive pool with per-replica idle limit and TTL.
    #[must_use]
    pub fn new(max_idle_per_key: usize, idle_timeout: Duration) -> Self {
        let idle_timeout_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
        Self {
            inner: Mutex::new(PoolInner {
                fsm: mabox_core::fsm::service::TenantKeepAlivePoolState::new(
                    max_idle_per_key,
                    idle_timeout_ms,
                ),
                streams: HashMap::new(),
                next_conn_id: 1,
                epoch: Instant::now(),
            }),
            hits: AtomicU64::new(0),
            checkins: AtomicU64::new(0),
        }
    }

    /// Checks out a fresh idle connection matching the exact `(tenant, revision_id, sandbox_id)`.
    #[must_use]
    pub fn checkout(&self, key: &TenantPoolKey) -> Option<S> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now_ms = guard.now_ms();
        let fsm_key = to_fsm_pool_key(key);
        let (selected, expired) = guard.fsm.checkout(&fsm_key, now_ms);
        for id in expired {
            guard.streams.remove(&id);
        }
        let stream = selected.and_then(|id| guard.streams.remove(&id));
        if stream.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        stream
    }

    /// Returns a healthy Keep-Alive connection to its tenant-scoped bucket.
    /// Drops the stream immediately if the replica is draining, or drops the
    /// oldest idle connection when the per-replica cap is exceeded.
    pub fn checkin(&self, key: TenantPoolKey, stream: S) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now_ms = guard.now_ms();
        let conn_id = guard.next_conn_id;
        guard.next_conn_id = guard.next_conn_id.wrapping_add(1);
        let fsm_key = mabox_core::fsm::service::KeepAlivePoolKey::new(
            key.tenant,
            key.revision_id,
            key.sandbox_id,
        );
        let (accepted, dropped) = guard.fsm.checkin(fsm_key, conn_id, now_ms);
        for id in dropped {
            guard.streams.remove(&id);
        }
        if accepted {
            guard.streams.insert(conn_id, stream);
            self.checkins.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Marks `sandbox_id` draining (rejecting any subsequent checkins/checkouts)
    /// and immediately evicts all currently parked idle connections for it.
    pub fn mark_draining(&self, sandbox_id: &str) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let evicted = guard.fsm.mark_draining(sandbox_id.to_owned());
        for id in &evicted {
            guard.streams.remove(id);
        }
        evicted.len()
    }

    /// Clears a draining mark on `sandbox_id`.
    pub fn clear_draining(&self, sandbox_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.fsm.clear_draining(&sandbox_id.to_owned());
    }

    /// Immediately evicts and drops all idle connections belonging to `sandbox_id`
    /// (called upon receiving `FRAME_REPLICA_DRAINING` from a worker).
    pub fn evict_sandbox(&self, sandbox_id: &str) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let evicted = guard.fsm.evict_sandbox(&sandbox_id.to_owned());
        for id in &evicted {
            guard.streams.remove(id);
        }
        evicted.len()
    }

    /// Total number of currently parked idle connections across all tenants.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.fsm.idle_count()
    }

    /// Total successful keep-alive pool checkouts.
    #[must_use]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Total healthy connections parked into the pool.
    #[must_use]
    pub fn checkins(&self) -> u64 {
        self.checkins.load(Ordering::Relaxed)
    }
}

/// Lock-free Edge Service router combining `ShardedAdmissionCache`, weighted
/// revision sampling, P2C / Least-Inflight concurrency tracking, instant drain
/// invalidation, and a tenant-scoped upstream Keep-Alive pool.
pub struct ServiceRouter {
    route_cache: ShardedAdmissionCache<String, CachedServiceRoute>,
    route_ttl: Duration,
    inflight: ConcurrentHashMap<String, Arc<AtomicU32>>,
    draining: ConcurrentHashMap<String, Instant>,
    pool: TenantKeepAlivePool<MuxStream>,
    p2c_cursor: AtomicU64,
}

impl Default for ServiceRouter {
    fn default() -> Self {
        Self::new(
            DEFAULT_SERVICE_ROUTE_CACHE_TTL,
            DEFAULT_SERVICE_ROUTE_CACHE_CAPACITY,
        )
    }
}

impl ServiceRouter {
    /// Creates a new [`ServiceRouter`] with bounded sharded cache capacity and TTL.
    #[must_use]
    pub fn new(route_ttl: Duration, capacity: usize) -> Self {
        Self {
            route_cache: ShardedAdmissionCache::new(
                capacity.max(DEFAULT_SERVICE_ROUTE_CACHE_SHARDS),
                DEFAULT_SERVICE_ROUTE_CACHE_SHARDS,
            ),
            route_ttl,
            inflight: ConcurrentHashMap::new(),
            draining: ConcurrentHashMap::new(),
            pool: TenantKeepAlivePool::default(),
            p2c_cursor: AtomicU64::new(1),
        }
    }

    /// Inserts or refreshes a cached [`ServiceRouteInfo`] by lowercase hostname.
    pub fn put_route(&self, info: ServiceRouteInfo) {
        let key = info.host.to_ascii_lowercase();
        let entry = CachedServiceRoute {
            info: Arc::new(info),
            cached_at: Instant::now(),
        };
        let _ = self.route_cache.insert(key, entry);
        if self.inflight.pin().len() > DEFAULT_INFLIGHT_PRUNE_THRESHOLD {
            let _ = self.prune_idle_inflight();
        }
    }

    /// Looks up a fresh cached [`ServiceRouteInfo`] for `host` (stripping `:port`).
    #[must_use]
    pub fn get_cached_route(&self, raw_host: &str) -> Option<Arc<ServiceRouteInfo>> {
        let key = normalize_host_header(raw_host);
        let entry = self.route_cache.get_cloned(&key)?;
        if entry.cached_at.elapsed() <= self.route_ttl {
            Some(entry.info)
        } else {
            self.route_cache.remove(&key);
            None
        }
    }

    /// Immediately invalidates the cached route for `host`.
    pub fn invalidate_host(&self, raw_host: &str) {
        let key = normalize_host_header(raw_host);
        self.route_cache.remove(&key);
    }

    /// Marks `sandbox_id` draining (typically upon receiving
    /// `FRAME_REPLICA_DRAINING` from `EdgeTunnelRegistry`) and immediately
    /// evicts all parked Keep-Alive connections to that sandbox.
    pub fn mark_replica_draining(&self, sandbox_id: &str) -> usize {
        let _ = self.prune_expired_draining(DEFAULT_DRAINING_TOMBSTONE_TTL);
        self.draining
            .pin()
            .insert(sandbox_id.to_owned(), Instant::now());
        self.pool.mark_draining(sandbox_id)
    }

    /// Returns `true` if `sandbox_id` was marked draining locally within
    /// [`DEFAULT_DRAINING_TOMBSTONE_TTL`].
    #[must_use]
    pub fn is_replica_draining(&self, sandbox_id: &str) -> bool {
        self.draining
            .pin()
            .get(sandbox_id)
            .is_some_and(|marked_at| marked_at.elapsed() < DEFAULT_DRAINING_TOMBSTONE_TTL)
    }

    /// Clears a drain mark for `sandbox_id` and reclaims any zero-count idle
    /// `inflight` entry when no active lease holds a reference.
    pub fn clear_replica_draining(&self, sandbox_id: &str) {
        self.draining.pin().remove(sandbox_id);
        self.pool.clear_draining(sandbox_id);
        let _ = self
            .inflight
            .pin()
            .compute(sandbox_id.to_owned(), |entry| match entry {
                Some((_, counter))
                    if counter.load(Ordering::Acquire) == 0 && Arc::strong_count(counter) == 1 =>
                {
                    papaya::Operation::Remove
                }
                _ => papaya::Operation::Abort(()),
            });
    }

    /// Reaps draining replica tombstones older than `max_age` from `draining`,
    /// `pool`'s draining set, and zero-count unreferenced `inflight` entries so
    /// long-running Serverless Edge proxies stay bounded across ephemeral replicas.
    pub fn prune_expired_draining(&self, max_age: Duration) -> usize {
        let draining_guard = self.draining.pin();
        let expired: Vec<String> = draining_guard
            .iter()
            .filter(|(_, marked_at)| marked_at.elapsed() >= max_age)
            .map(|(id, _)| id.clone())
            .collect();
        let inflight_guard = self.inflight.pin();
        let mut pruned = 0;
        for id in expired {
            if matches!(
                draining_guard.compute(id.clone(), |entry| match entry {
                    Some((_, marked_at)) if marked_at.elapsed() >= max_age => {
                        papaya::Operation::Remove
                    }
                    _ => papaya::Operation::Abort(()),
                }),
                papaya::Compute::Removed(_, _)
            ) {
                self.pool.clear_draining(&id);
                let _ = inflight_guard.compute(id, |entry| match entry {
                    Some((_, counter))
                        if counter.load(Ordering::Acquire) == 0
                            && Arc::strong_count(counter) == 1 =>
                    {
                        papaya::Operation::Remove
                    }
                    _ => papaya::Operation::Abort(()),
                });
                pruned += 1;
            }
        }
        pruned
    }

    fn is_inflight_counter_idle(counter: &Arc<AtomicU32>) -> bool {
        counter.load(Ordering::Acquire) == 0 && Arc::strong_count(counter) == 1
    }

    /// Reaps stale zero-count, unreferenced entries from `inflight` across all
    /// replicas (even ones that vanished without a `FRAME_REPLICA_DRAINING`
    /// tombstone) so long-running Edge proxies never leak replica IDs (Issue #145).
    pub fn prune_idle_inflight(&self) -> usize {
        let inflight_guard = self.inflight.pin();
        let candidates: Vec<String> = inflight_guard
            .iter()
            .filter(|(_, counter)| Self::is_inflight_counter_idle(counter))
            .map(|(id, _)| id.clone())
            .collect();
        let mut removed = 0;
        for id in candidates {
            if matches!(
                inflight_guard.compute(id, |entry| match entry {
                    Some((_, counter)) if Self::is_inflight_counter_idle(counter) => {
                        papaya::Operation::Remove
                    }
                    _ => papaya::Operation::Abort(()),
                }),
                papaya::Compute::Removed(_, _)
            ) {
                removed += 1;
            }
        }
        removed
    }

    /// Number of currently stored draining replica tombstones.
    #[must_use]
    pub fn draining_entries_len(&self) -> usize {
        self.draining.pin().len()
    }

    /// Number of currently tracked replica entries in the local `inflight` map.
    #[must_use]
    pub fn inflight_entries_len(&self) -> usize {
        self.inflight.pin().len()
    }

    /// Returns current local in-flight request count for `sandbox_id`.
    #[must_use]
    pub fn replica_inflight(&self, sandbox_id: &str) -> u32 {
        self.inflight
            .pin()
            .get(sandbox_id)
            .map_or(0, |counter| counter.load(Ordering::Acquire))
    }

    /// Returns whether this revision should emit live activity/demand heartbeats
    /// for `(active_non_parked, waking)` connections via the pure
    /// `mabox_core::fsm::tunnel::should_emit_activity_heartbeat` gate.
    ///
    /// Parked connections are strictly excluded so backend sandboxes can
    /// transition cleanly to `SandboxState::Paused`.
    #[must_use]
    pub const fn should_report_active_demand(active_non_parked: u32, waking: u32) -> bool {
        mabox_core::fsm::tunnel::should_emit_activity_heartbeat(
            active_non_parked as u64,
            waking as u64,
        )
    }

    /// Returns a reference to the strictly tenant-scoped upstream Keep-Alive pool.
    #[must_use]
    pub const fn keep_alive_pool(&self) -> &TenantKeepAlivePool<MuxStream> {
        &self.pool
    }

    /// Selects a healthy, non-draining replica for `revision` using
    /// concurrency-aware Power-of-Two-Choices (P2C) / Least-Inflight against
    /// `local_soft_cap = ceil(target_concurrency / active_edge_count)`.
    pub fn select_replica<S: std::hash::BuildHasher>(
        &self,
        revision: &ServiceRevisionTarget,
        active_edge_count: u32,
        excluded_sandboxes: &HashSet<String, S>,
    ) -> ReplicaSelectionOutcome {
        self.select_replica_with_affinity(revision, active_edge_count, excluded_sandboxes, None)
    }

    /// Selects a healthy, non-draining replica using **bounded affinity-first**
    /// routing when `affinity_key` (`X-Mabox-Affinity-Key`) is provided,
    /// converging onto the Rendezvous (HRW) consistent-hash replica while its
    /// load is strictly below `local_soft_cap` (and `hard_cap`) and
    /// automatically spilling over to P2C / Least-Inflight peers otherwise
    /// (`INV-S37`, Issue #233).
    #[allow(clippy::too_many_lines)]
    pub fn select_replica_with_affinity<S: std::hash::BuildHasher>(
        &self,
        revision: &ServiceRevisionTarget,
        active_edge_count: u32,
        excluded_sandboxes: &HashSet<String, S>,
        affinity_key: Option<&str>,
    ) -> ReplicaSelectionOutcome {
        let candidates: Vec<&ServiceReplicaTarget> = revision
            .replicas
            .iter()
            .filter(|rep| {
                rep.is_routable()
                    && !self.is_replica_draining(&rep.sandbox_id)
                    && !excluded_sandboxes.contains(&rep.sandbox_id)
            })
            .collect();

        if candidates.is_empty() {
            return ReplicaSelectionOutcome::NeedScaleUp {
                revision_id: revision.revision_id.clone(),
                reason: ScaleUpReason::ZeroReadyReplicas,
            };
        }

        let soft_cap = compute_local_soft_cap(revision.target_concurrency, active_edge_count);
        let hard_cap = revision.hard_concurrency.max(1);

        // Bounded affinity-first fast path: if `affinity_key` hashes to a healthy
        // replica strictly below `soft_cap` and `hard_cap`, CAS-reserve it under
        // the bounded soft cap; if saturated or contended, spill over cleanly to P2C.
        if let Some(key) = affinity_key {
            let load_snapshot: Vec<(&str, u32)> = candidates
                .iter()
                .map(|rep| {
                    (
                        rep.sandbox_id.as_str(),
                        self.replica_inflight(&rep.sandbox_id),
                    )
                })
                .collect();
            if let AffinityRoutingDecision::AffinityHit { index } =
                evaluate_bounded_affinity_route(Some(key), &load_snapshot, soft_cap, hard_cap)
            {
                let preferred = candidates[index];
                let bounded_limit = soft_cap.min(hard_cap).max(1);
                let counter = self
                    .inflight
                    .pin()
                    .get_or_insert_with(preferred.sandbox_id.clone(), || {
                        Arc::new(AtomicU32::new(0))
                    })
                    .clone();
                let mut cur = counter.load(Ordering::Acquire);
                while cur < bounded_limit {
                    match counter.compare_exchange_weak(
                        cur,
                        cur + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            return ReplicaSelectionOutcome::Selected {
                                replica: preferred.clone(),
                                lease: ReplicaLeaseGuard { counter },
                                guest_port: revision.port,
                                hard_concurrency: hard_cap,
                            };
                        }
                        Err(actual) => cur = actual,
                    }
                }
            }
        }

        // Pick the best candidate using P2C when >2 replicas exist, or exact
        // Least-Inflight when <=2 replicas exist, preferring replicas under soft_cap.
        // Reserve the concurrency slot via CAS so concurrent callers can NEVER
        // overshoot `hard_cap`.
        let mut saturated: HashSet<&str> = HashSet::new();
        loop {
            let mut under_soft: Vec<(&ServiceReplicaTarget, u32)> = Vec::new();
            let mut under_hard: Vec<(&ServiceReplicaTarget, u32)> = Vec::new();
            for &rep in &candidates {
                if saturated.contains(rep.sandbox_id.as_str()) {
                    continue;
                }
                let load = self.replica_inflight(&rep.sandbox_id);
                if load < soft_cap && load < hard_cap {
                    under_soft.push((rep, load));
                } else if load < hard_cap {
                    under_hard.push((rep, load));
                }
            }

            let chosen = if !under_soft.is_empty() {
                self.pick_p2c(&under_soft)
            } else if !under_hard.is_empty() {
                self.pick_p2c(&under_hard)
            } else {
                return ReplicaSelectionOutcome::NeedScaleUp {
                    revision_id: revision.revision_id.clone(),
                    reason: ScaleUpReason::AllReplicasSaturated,
                };
            };

            let counter = self
                .inflight
                .pin()
                .get_or_insert_with(chosen.sandbox_id.clone(), || Arc::new(AtomicU32::new(0)))
                .clone();

            let mut acquired = false;
            let mut cur = counter.load(Ordering::Acquire);
            while cur < hard_cap {
                match counter.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        acquired = true;
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
            if acquired {
                return ReplicaSelectionOutcome::Selected {
                    replica: chosen.clone(),
                    lease: ReplicaLeaseGuard { counter },
                    guest_port: revision.port,
                    hard_concurrency: hard_cap,
                };
            }
            saturated.insert(chosen.sandbox_id.as_str());
        }
    }

    /// Opens an upstream stream to a healthy replica in `revision`, enforcing
    /// worker-side authoritative `hard_concurrency` and retrying ONLY on
    /// pre-first-byte `BUSY:` / `DRAINING:` rejections (ADR-014 §3.3).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if no healthy/non-saturated replica can accept the
    /// stream or if a non-retryable transport error occurs.
    pub async fn open_service_stream_with_retry(
        &self,
        tunnels: &EdgeTunnelRegistry,
        tenant: &str,
        revision: &ServiceRevisionTarget,
        active_edge_count: u32,
        max_attempts: usize,
    ) -> Result<(MuxStream, ServiceReplicaTarget, ReplicaLeaseGuard), ProxyError> {
        let (stream, replica, lease, _reused) = self
            .open_service_stream_with_retry_pooled(
                tunnels,
                tenant,
                revision,
                active_edge_count,
                max_attempts,
                true,
            )
            .await?;
        Ok((stream, replica, lease))
    }

    /// Opens an upstream stream to a healthy replica in `revision`, optionally
    /// checking out an idle tenant-scoped Keep-Alive connection first and
    /// reporting whether the returned stream was reused from the pool.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if no healthy/non-saturated replica can accept the
    /// stream or if a non-retryable transport error occurs.
    pub async fn open_service_stream_with_retry_pooled(
        &self,
        tunnels: &EdgeTunnelRegistry,
        tenant: &str,
        revision: &ServiceRevisionTarget,
        active_edge_count: u32,
        max_attempts: usize,
        allow_pool: bool,
    ) -> Result<(MuxStream, ServiceReplicaTarget, ReplicaLeaseGuard, bool), ProxyError> {
        self.open_service_stream_with_retry_affinity(
            tunnels,
            tenant,
            revision,
            active_edge_count,
            max_attempts,
            allow_pool,
            None,
        )
        .await
    }

    /// Opens an upstream stream to a healthy replica in `revision` using
    /// bounded affinity-first routing (`X-Mabox-Affinity-Key`) with automatic
    /// spillover and pre-first-byte `BUSY:`/`DRAINING:` retry onto peer replicas
    /// (`INV-S37`, Issue #233).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if no healthy/non-saturated replica can accept the
    /// stream or if a non-retryable transport error occurs.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_service_stream_with_retry_affinity(
        &self,
        tunnels: &EdgeTunnelRegistry,
        tenant: &str,
        revision: &ServiceRevisionTarget,
        active_edge_count: u32,
        max_attempts: usize,
        allow_pool: bool,
        affinity_key: Option<&str>,
    ) -> Result<(MuxStream, ServiceReplicaTarget, ReplicaLeaseGuard, bool), ProxyError> {
        let attempts = max_attempts.max(1);
        let mut excluded: HashSet<String> = HashSet::new();

        for _ in 0..attempts {
            match self.select_replica_with_affinity(
                revision,
                active_edge_count,
                &excluded,
                affinity_key,
            ) {
                ReplicaSelectionOutcome::Selected {
                    replica,
                    lease,
                    guest_port,
                    hard_concurrency,
                } => {
                    if allow_pool {
                        let pool_key = TenantPoolKey::new(
                            tenant.to_owned(),
                            revision.revision_id.clone(),
                            replica.sandbox_id.clone(),
                        );
                        if let Some(reused) = self.pool.checkout(&pool_key) {
                            return Ok((reused, replica, lease, true));
                        }
                    }
                    let Some(node_id) = replica.node_id.as_deref() else {
                        excluded.insert(replica.sandbox_id);
                        continue;
                    };
                    match tunnels
                        .open_sandbox_stream_with_limit(
                            node_id,
                            &replica.sandbox_id,
                            guest_port,
                            Some(hard_concurrency),
                        )
                        .await
                    {
                        Ok(stream) => return Ok((stream, replica, lease, false)),
                        Err(err) if is_pre_first_byte_retryable_open_error(&err) => {
                            if matches!(&err, ProxyError::Handshake(m) if m.contains("DRAINING:")) {
                                self.mark_replica_draining(&replica.sandbox_id);
                            }
                            excluded.insert(replica.sandbox_id);
                        }
                        Err(err) => return Err(err),
                    }
                }
                ReplicaSelectionOutcome::NeedScaleUp { reason, .. } => {
                    return Err(ProxyError::Runtime(format!(
                        "revision {} requires scale-up ({reason:?})",
                        revision.revision_id
                    )));
                }
            }
        }

        Err(ProxyError::Runtime(format!(
            "all candidate replicas for revision {} were busy or draining",
            revision.revision_id
        )))
    }

    fn pick_p2c<'a>(&self, pool: &[(&'a ServiceReplicaTarget, u32)]) -> &'a ServiceReplicaTarget {
        if pool.len() == 1 {
            return pool[0].0;
        }
        if pool.len() == 2 {
            return if pool[0].1 <= pool[1].1 {
                pool[0].0
            } else {
                pool[1].0
            };
        }
        let seq = self.p2c_cursor.fetch_add(1, Ordering::Relaxed);
        let len = pool.len() as u64;
        #[allow(clippy::cast_possible_truncation)]
        let idx_a = (seq % len) as usize;
        #[allow(clippy::cast_possible_truncation)]
        let idx_b = ((seq.wrapping_mul(2_654_435_761).wrapping_add(1)) % len) as usize;
        let idx_b = if idx_b == idx_a {
            (idx_a + 1) % pool.len()
        } else {
            idx_b
        };
        if pool[idx_a].1 <= pool[idx_b].1 {
            pool[idx_a].0
        } else {
            pool[idx_b].0
        }
    }
}

fn normalize_host_header(raw_host: &str) -> String {
    let lower = raw_host.trim().to_ascii_lowercase();
    lower
        .split_once(':')
        .map_or(lower.as_str(), |(host, _)| host)
        .trim_end_matches('.')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress_tunnel::{
        SandboxIngressTarget, WorkerIngressRegistry, serve_worker_tunnel_connection,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    #[test]
    fn weighted_revision_sampling_and_soft_cap_math() {
        let targets = vec![
            ServiceTrafficTarget {
                revision_id: "rev-1".to_owned(),
                weight: 80,
            },
            ServiceTrafficTarget {
                revision_id: "rev-2".to_owned(),
                weight: 20,
            },
        ];
        let mut rev1 = 0_u32;
        let mut rev2 = 0_u32;
        for bucket in 0..100_u8 {
            match select_revision_by_weight(&targets, bucket) {
                Some("rev-1") => rev1 += 1,
                Some("rev-2") => rev2 += 1,
                other => panic!("unexpected revision {other:?}"),
            }
        }
        assert_eq!(rev1, 80);
        assert_eq!(rev2, 20);
        assert_eq!(compute_local_soft_cap(50, 3), 17);
        assert_eq!(compute_local_soft_cap(1, 4), 1);
    }

    #[test]
    fn tenant_keep_alive_pool_strictly_isolates_tenants_and_evicts_on_drain() {
        let pool: TenantKeepAlivePool<u32> = TenantKeepAlivePool::new(4, Duration::from_secs(30));
        let key_a = TenantPoolKey::new("tenant-a", "rev-1", "sb-shared-name");
        let key_b = TenantPoolKey::new("tenant-b", "rev-1", "sb-shared-name");
        pool.checkin(key_a.clone(), 101);
        pool.checkin(key_b.clone(), 202);

        // Tenant B must NEVER receive Tenant A's connection.
        assert_eq!(pool.checkout(&key_b), Some(202));
        assert_eq!(pool.checkout(&key_b), None);
        assert_eq!(pool.idle_count(), 1);

        // Drain eviction drops Tenant A's parked connection immediately.
        assert_eq!(pool.evict_sandbox("sb-shared-name"), 1);
        assert_eq!(pool.checkout(&key_a), None);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn worker_hard_concurrency_busy_retry_and_instant_replica_draining_push() {
        // Spawn two lightweight TCP echo servers representing Replica 1 and Replica 2.
        async fn spawn_echo(tag: &'static [u8]) -> std::net::SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0_u8; 64];
                        if let Ok(n) = sock.read(&mut buf).await
                            && n > 0
                        {
                            let mut reply = tag.to_vec();
                            reply.extend_from_slice(&buf[..n]);
                            let _ = sock.write_all(&reply).await;
                        }
                        // Keep socket alive until client closes so concurrency slot stays occupied.
                        let mut drain = [0_u8; 16];
                        let _ = sock.read(&mut drain).await;
                    });
                }
            });
            addr
        }

        let addr1 = spawn_echo(b"R1:").await;
        let addr2 = spawn_echo(b"R2:").await;

        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        worker_reg.register(
            "sb-rep-1".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: addr1 },
        );
        worker_reg.register(
            "sb-rep-2".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: addr2 },
        );

        let edge_tunnels = Arc::new(EdgeTunnelRegistry::new());
        let (edge_side, worker_side) = tokio::io::duplex(256 * 1024);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let tunnels_clone = Arc::clone(&edge_tunnels);
        let edge_task = tokio::spawn(async move {
            let _ = tunnels_clone
                .accept_worker_stream(edge_side, Some("tok"), Some("default"))
                .await;
        });
        let reg_clone = Arc::clone(&worker_reg);
        let worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                worker_side,
                "worker-1",
                "default",
                "tok",
                reg_clone,
                shutdown_rx,
            )
            .await;
        });

        // Wait briefly for handshake to register worker-1.
        for _ in 0..40 {
            if edge_tunnels.get("worker-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(edge_tunnels.get("worker-1").is_some());

        // 1. Occupy Replica 1 directly with hard_concurrency = 1 (simulating a second
        // stateless Edge holding Replica 1's single FaaS concurrency slot!).
        let _held_by_other_edge = edge_tunnels
            .open_sandbox_stream_with_limit("worker-1", "sb-rep-1", 8080, Some(1))
            .await
            .expect("first slot admitted");

        // Direct second open on Replica 1 with limit=1 MUST be rejected by worker with BUSY:.
        let busy_err = edge_tunnels
            .open_sandbox_stream_with_limit("worker-1", "sb-rep-1", 8080, Some(1))
            .await
            .expect_err("second slot on busy replica must fail");
        assert!(is_pre_first_byte_retryable_open_error(&busy_err));

        // 2. ServiceRouter on THIS Edge doesn't know other Edge holds sb-rep-1,
        // receives BUSY: before sending a single byte, and seamlessly retries onto sb-rep-2!
        let router = ServiceRouter::default();
        let revision = ServiceRevisionTarget {
            revision_id: "rev-faas-1".to_owned(),
            port: 8080,
            target_concurrency: 1,
            hard_concurrency: 1,
            min_replicas: 0,
            max_replicas: 4,
            cold_start_timeout_ms: 5_000,
            request_timeout_ms: 5_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: vec![
                ServiceReplicaTarget {
                    sandbox_id: "sb-rep-1".to_owned(),
                    node_id: Some("worker-1".to_owned()),
                    isolation_class: "user_kernel".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                },
                ServiceReplicaTarget {
                    sandbox_id: "sb-rep-2".to_owned(),
                    node_id: Some("worker-1".to_owned()),
                    isolation_class: "user_kernel".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                },
            ],
        };
        let (mut stream, chosen, _lease) = router
            .open_service_stream_with_retry(&edge_tunnels, "acme", &revision, 2, 4)
            .await
            .expect("router fails over past BUSY to replica 2");
        assert_eq!(chosen.sandbox_id, "sb-rep-2");
        stream.write_all(b"ping").await.expect("write");
        let mut resp = [0_u8; 16];
        let n = stream.read(&mut resp).await.expect("read");
        assert_eq!(&resp[..n], b"R2:ping");
        drop(stream);

        // 3. Worker pushes FRAME_REPLICA_DRAINING for sb-rep-2 -> Edge receives it in milliseconds!
        let mut drain_sub = edge_tunnels.subscribe_replica_drains();
        worker_reg.mark_sandbox_draining("sb-rep-2");
        let drained_id = tokio::time::timeout(Duration::from_secs(2), drain_sub.recv())
            .await
            .expect("drain push timeout")
            .expect("drain id");
        assert_eq!(drained_id, "sb-rep-2");
        assert!(edge_tunnels.is_sandbox_draining("sb-rep-2"));

        // Any new open against draining sb-rep-2 fails with DRAINING:.
        let drain_err = edge_tunnels
            .open_sandbox_stream_with_limit("worker-1", "sb-rep-2", 8080, Some(10))
            .await
            .expect_err("draining replica must reject new opens");
        assert!(is_pre_first_byte_retryable_open_error(&drain_err));

        let _ = shutdown_tx.send(true);
        edge_task.abort();
        worker_task.abort();
    }

    #[test]
    fn select_replica_cas_never_overshoots_hard_cap_and_rejects_draining_checkin() {
        let router = Arc::new(ServiceRouter::default());
        let revision = Arc::new(ServiceRevisionTarget {
            revision_id: "rev-cas".to_owned(),
            port: 8080,
            target_concurrency: 2,
            hard_concurrency: 3,
            min_replicas: 1,
            max_replicas: 1,
            cold_start_timeout_ms: 5_000,
            request_timeout_ms: 5_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: vec![ServiceReplicaTarget {
                sandbox_id: "sb-cas-1".to_owned(),
                node_id: Some("worker-1".to_owned()),
                isolation_class: "micro_vm".to_owned(),
                health_state: "ready".to_owned(),
                last_active_unix_ms: 1_000,
            }],
        });

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let r = Arc::clone(&router);
            let rev = Arc::clone(&revision);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let excluded: HashSet<String> = HashSet::new();
                let outcome = r.select_replica(&rev, 1, &excluded);
                // Hold the lease briefly while other threads race.
                std::thread::sleep(Duration::from_millis(20));
                assert!(
                    r.replica_inflight("sb-cas-1") <= 3,
                    "inflight must never exceed hard_cap"
                );
                matches!(outcome, ReplicaSelectionOutcome::Selected { .. })
            }));
        }
        let selected_count = handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .filter(|ok| *ok)
            .count();
        assert_eq!(selected_count, 3);
        assert_eq!(router.replica_inflight("sb-cas-1"), 0);

        // Draining replica rejects pool checkin immediately.
        let pool: TenantKeepAlivePool<u32> = TenantKeepAlivePool::new(4, Duration::from_secs(30));
        let key = TenantPoolKey::new("acme", "rev-cas", "sb-drain-1");
        pool.checkin(key.clone(), 1);
        assert_eq!(pool.idle_count(), 1);
        assert_eq!(pool.mark_draining("sb-drain-1"), 1);
        pool.checkin(key.clone(), 2);
        assert_eq!(
            pool.idle_count(),
            0,
            "checkin for draining replica must be dropped"
        );
        assert_eq!(pool.checkout(&key), None);
        pool.clear_draining("sb-drain-1");
        pool.checkin(key.clone(), 3);
        assert_eq!(pool.checkout(&key), Some(3));
    }

    #[test]
    fn prune_expired_draining_reclaims_draining_and_zero_inflight_without_touching_active_leases() {
        let router = ServiceRouter::default();
        let revision = ServiceRevisionTarget {
            revision_id: "rev-prune".to_owned(),
            port: 8080,
            target_concurrency: 2,
            hard_concurrency: 4,
            min_replicas: 1,
            max_replicas: 2,
            cold_start_timeout_ms: 5_000,
            request_timeout_ms: 5_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: vec![
                ServiceReplicaTarget {
                    sandbox_id: "sb-idle-drain".to_owned(),
                    node_id: Some("worker-1".to_owned()),
                    isolation_class: "micro_vm".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                },
                ServiceReplicaTarget {
                    sandbox_id: "sb-busy-drain".to_owned(),
                    node_id: Some("worker-1".to_owned()),
                    isolation_class: "micro_vm".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                },
            ],
        };

        // Acquire and release one lease on `sb-idle-drain` so an inflight counter exists at 0.
        let mut excluded = HashSet::new();
        excluded.insert("sb-busy-drain".to_owned());
        let idle_lease = router.select_replica(&revision, 1, &excluded);
        assert!(matches!(
            idle_lease,
            ReplicaSelectionOutcome::Selected { .. }
        ));
        drop(idle_lease);

        // Hold an active lease on `sb-busy-drain`.
        let mut excluded_idle = HashSet::new();
        excluded_idle.insert("sb-idle-drain".to_owned());
        let busy_lease = router.select_replica(&revision, 1, &excluded_idle);
        assert!(matches!(
            busy_lease,
            ReplicaSelectionOutcome::Selected { .. }
        ));

        assert_eq!(router.inflight_entries_len(), 2);
        let _ = router.mark_replica_draining("sb-idle-drain");
        let _ = router.mark_replica_draining("sb-busy-drain");
        assert_eq!(router.draining_entries_len(), 2);

        // Pruning with `Duration::ZERO` reaps both expired tombstones, removes the zero-count
        // `sb-idle-drain` counter, and keeps `sb-busy-drain` because its lease is still live.
        let pruned = router.prune_expired_draining(Duration::ZERO);
        assert_eq!(pruned, 2);
        assert_eq!(router.draining_entries_len(), 0);
        assert_eq!(router.inflight_entries_len(), 1);
        assert_eq!(router.replica_inflight("sb-busy-drain"), 1);

        // Once the active lease drops, a subsequent drain + prune reclaims it cleanly too.
        drop(busy_lease);
        assert_eq!(router.replica_inflight("sb-busy-drain"), 0);
        let _ = router.mark_replica_draining("sb-busy-drain");
        assert_eq!(router.prune_expired_draining(Duration::ZERO), 1);
        assert_eq!(router.inflight_entries_len(), 0);
    }

    #[test]
    fn derive_tenant_cache_salt_enforces_256bit_isolation_and_fail_closed_validation() {
        assert!(derive_tenant_cache_salt(b"", "acme", "svc-1").is_err());
        assert!(derive_tenant_cache_salt(b"secret", "  ", "svc-1").is_err());
        assert!(derive_tenant_cache_salt(b"secret", "acme", "").is_err());

        let salt_a1 = derive_tenant_cache_salt(b"master-key-32b", "tenant-a", "llm-chat")
            .expect("derive salt a1");
        let salt_a1_repeat = derive_tenant_cache_salt(b"master-key-32b", "tenant-a", "llm-chat")
            .expect("repeat salt");
        let other_tenant_salt = derive_tenant_cache_salt(b"master-key-32b", "tenant-b", "llm-chat")
            .expect("derive other tenant salt");
        let other_service_salt =
            derive_tenant_cache_salt(b"master-key-32b", "tenant-a", "llm-embed")
                .expect("derive other service salt");

        assert_eq!(salt_a1, salt_a1_repeat);
        assert_eq!(salt_a1.len(), 64);
        assert_ne!(salt_a1, other_tenant_salt);
        assert_ne!(salt_a1, other_service_salt);
        assert!(
            validate_shared_tenancy_cache_salt(ServiceTenancyMode::Shared, Some(&salt_a1)).is_ok()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bounded_affinity_first_routing_beats_p2c_on_prefix_locality_and_spills_under_hot_load() {
        let revision = ServiceRevisionTarget {
            revision_id: "rev-llm-v1".to_owned(),
            port: 8000,
            target_concurrency: 2,
            hard_concurrency: 4,
            min_replicas: 4,
            max_replicas: 4,
            cold_start_timeout_ms: 5_000,
            request_timeout_ms: 5_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: (0..4)
                .map(|i| ServiceReplicaTarget {
                    sandbox_id: format!("sb-gpu-{i}"),
                    node_id: Some(format!("node-{i}")),
                    isolation_class: "container".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                })
                .collect(),
        };
        let empty: HashSet<String> = HashSet::new();

        // Controlled OFF (pure P2C, affinity_key=None) vs ON (bounded affinity-first) over
        // 200 sequential multi-turn requests with 8 recurring conversation prefix keys.
        let router_off = ServiceRouter::default();
        let router_on = ServiceRouter::default();
        let mut last_replica_off: HashMap<String, String> = HashMap::new();
        let mut last_replica_on: HashMap<String, String> = HashMap::new();
        let mut hits_off = 0usize;
        let mut hits_on = 0usize;

        for turn in 0..200usize {
            // Skewed traffic: 60% hot prefixes (0..2), 40% warm prefixes (2..8).
            let key = if turn % 5 < 3 {
                format!("prefix-hot-{}", turn % 2)
            } else {
                format!("prefix-warm-{}", 2 + (turn % 6))
            };
            if let ReplicaSelectionOutcome::Selected { replica, lease, .. } =
                router_off.select_replica_with_affinity(&revision, 1, &empty, None)
            {
                if last_replica_off.get(&key) == Some(&replica.sandbox_id) {
                    hits_off += 1;
                }
                last_replica_off.insert(key.clone(), replica.sandbox_id);
                drop(lease);
            }
            if let ReplicaSelectionOutcome::Selected { replica, lease, .. } =
                router_on.select_replica_with_affinity(&revision, 1, &empty, Some(&key))
            {
                if last_replica_on.get(&key) == Some(&replica.sandbox_id) {
                    hits_on += 1;
                }
                last_replica_on.insert(key, replica.sandbox_id);
                drop(lease);
            }
        }
        // First 8 turns are cold misses; remaining 192/192 (100%) turns converge on ON vs P2C OFF.
        assert_eq!(hits_on, 192);
        assert!(
            hits_on > hits_off + 50,
            "bounded affinity-first ({hits_on}) must strongly dominate pure P2C ({hits_off})"
        );

        // Bounded spillover: hold 2 concurrent leases (= target_concurrency soft_cap) on a hot key;
        // the 3rd concurrent request MUST spill over to a peer replica rather than overloading the hot one.
        let ReplicaSelectionOutcome::Selected {
            replica: r1,
            lease: lease1,
            ..
        } = router_on.select_replica_with_affinity(&revision, 1, &empty, Some("hot-conv-1"))
        else {
            panic!("expected Selected for 1st hot request");
        };
        let ReplicaSelectionOutcome::Selected {
            replica: r2,
            lease: lease2,
            ..
        } = router_on.select_replica_with_affinity(&revision, 1, &empty, Some("hot-conv-1"))
        else {
            panic!("expected Selected for 2nd hot request");
        };
        assert_eq!(
            r1.sandbox_id, r2.sandbox_id,
            "requests below soft_cap=2 converge onto affinity replica"
        );
        let ReplicaSelectionOutcome::Selected {
            replica: r3,
            lease: lease3,
            ..
        } = router_on.select_replica_with_affinity(&revision, 1, &empty, Some("hot-conv-1"))
        else {
            panic!("expected Selected spillover for 3rd hot request");
        };
        assert_ne!(
            r3.sandbox_id, r1.sandbox_id,
            "request reaching local_soft_cap=2 must spill over to a peer replica"
        );
        drop((lease1, lease2, lease3));

        // Draining the preferred replica immediately routes affinity requests to a healthy peer.
        let ReplicaSelectionOutcome::Selected {
            replica: pref_rep,
            lease: pref_lease,
            ..
        } = router_on.select_replica_with_affinity(&revision, 1, &empty, Some("hot-conv-1"))
        else {
            panic!("expected Selected preferred replica");
        };
        let pref_id = pref_rep.sandbox_id;
        drop(pref_lease);
        let _ = router_on.mark_replica_draining(&pref_id);
        let ReplicaSelectionOutcome::Selected {
            replica: rerouted_rep,
            lease: rerouted_lease,
            ..
        } = router_on.select_replica_with_affinity(&revision, 1, &empty, Some("hot-conv-1"))
        else {
            panic!("expected Selected peer after drain");
        };
        drop(rerouted_lease);
        assert_ne!(rerouted_rep.sandbox_id, pref_id);

        // Concurrent CAS stress: affinity fast-path must NEVER overshoot `bounded_limit` (kills `< -> <=`).
        let single_rev = Arc::new(ServiceRevisionTarget {
            revision_id: "rev-cas-affinity".to_owned(),
            port: 8000,
            target_concurrency: 1,
            hard_concurrency: 1,
            min_replicas: 1,
            max_replicas: 1,
            cold_start_timeout_ms: 1_000,
            request_timeout_ms: 1_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: vec![ServiceReplicaTarget {
                sandbox_id: "sb-single-hot".to_owned(),
                node_id: Some("node-0".to_owned()),
                isolation_class: "container".to_owned(),
                health_state: "ready".to_owned(),
                last_active_unix_ms: 1_000,
            }],
        });
        for _ in 0..16 {
            let cas_router = Arc::new(ServiceRouter::default());
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let r = Arc::clone(&cas_router);
                let rev = Arc::clone(&single_rev);
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    let empty_set: HashSet<String> = HashSet::new();
                    b.wait();
                    r.select_replica_with_affinity(&rev, 1, &empty_set, Some("same-hot-key"))
                }));
            }
            let outcomes: Vec<ReplicaSelectionOutcome> = handles
                .into_iter()
                .map(|h| h.join().expect("join"))
                .collect();
            let selected_count = outcomes
                .iter()
                .filter(|o| matches!(o, ReplicaSelectionOutcome::Selected { .. }))
                .count();
            assert_eq!(
                selected_count, 1,
                "concurrent affinity CAS must never admit > bounded_limit=1"
            );
            assert_eq!(cas_router.replica_inflight("sb-single-hot"), 1);
            drop(outcomes);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn prune_idle_inflight_and_active_edge_count_issue_145() {
        let route_zero = ServiceRouteInfo {
            tenant: "acme".to_owned(),
            service_id: "svc".to_owned(),
            pool: "default".to_owned(),
            host: "svc.acme.mabox.dev".to_owned(),
            route_version: 1,
            auth_mode: "public".to_owned(),
            traffic: Vec::new(),
            revisions: Vec::new(),
            tenancy_mode: ServiceTenancyMode::Dedicated,
            tenant_cache_salt: None,
            active_edge_count: 0,
        };
        assert_eq!(route_zero.active_edge_count(), 1);
        // Verify serde default for active_edge_count when omitted from legacy JSON.
        let legacy_json = serde_json::json!({
            "tenant": "acme",
            "service_id": "svc",
            "pool": "default",
            "host": "svc.acme.mabox.dev",
            "route_version": 1,
            "auth_mode": "public",
            "traffic": [],
            "revisions": []
        });
        let decoded: ServiceRouteInfo = serde_json::from_value(legacy_json).expect("decode legacy");
        assert_eq!(decoded.active_edge_count, 1);
        let mut route_multi = route_zero.clone();
        route_multi.active_edge_count = 4;
        assert_eq!(route_multi.active_edge_count(), 4);

        let router = ServiceRouter::default();
        let rev = ServiceRevisionTarget {
            revision_id: "rev-1".to_owned(),
            port: 8080,
            target_concurrency: 10,
            hard_concurrency: 20,
            min_replicas: 1,
            max_replicas: 2,
            cold_start_timeout_ms: 1_000,
            request_timeout_ms: 1_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: vec![
                ServiceReplicaTarget {
                    sandbox_id: "sb-idle".to_owned(),
                    node_id: Some("n-1".to_owned()),
                    isolation_class: "micro_vm".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                },
                ServiceReplicaTarget {
                    sandbox_id: "sb-busy".to_owned(),
                    node_id: Some("n-1".to_owned()),
                    isolation_class: "micro_vm".to_owned(),
                    health_state: "ready".to_owned(),
                    last_active_unix_ms: 1_000,
                },
            ],
        };
        let empty = HashSet::new();
        let l1 = router.select_replica(&rev, 1, &empty);
        drop(l1);
        let mut excl = HashSet::new();
        excl.insert("sb-idle".to_owned());
        let _l2 = router.select_replica(&rev, 1, &excl);
        assert_eq!(router.inflight_entries_len(), 2);
        // Reaps sb-idle (0 inflight, no lease) without touching sb-busy (active lease).
        assert_eq!(router.prune_idle_inflight(), 1);
        assert_eq!(router.inflight_entries_len(), 1);
        // Also verify counter with count==0 & strong_count==2 AND count==1 & strong_count==1 are NOT pruned.
        let held_zero = Arc::new(AtomicU32::new(0));
        router
            .inflight
            .pin()
            .insert("sb-held-zero".to_owned(), Arc::clone(&held_zero));
        router
            .inflight
            .pin()
            .insert("sb-active-unheld".to_owned(), Arc::new(AtomicU32::new(1)));
        assert_eq!(router.prune_idle_inflight(), 0);
        assert_eq!(router.inflight_entries_len(), 3);
        drop(held_zero);
        assert_eq!(router.prune_idle_inflight(), 1);
        assert_eq!(router.inflight_entries_len(), 2);

        // Exercise put_route's exact > DEFAULT_INFLIGHT_PRUNE_THRESHOLD boundary.
        let thresh_router = ServiceRouter::default();
        for i in 0..DEFAULT_INFLIGHT_PRUNE_THRESHOLD {
            thresh_router
                .inflight
                .pin()
                .insert(format!("idle-{i}"), Arc::new(AtomicU32::new(0)));
        }
        thresh_router.put_route(route_zero.clone());
        assert_eq!(
            thresh_router.inflight_entries_len(),
            DEFAULT_INFLIGHT_PRUNE_THRESHOLD,
            "at exact threshold (==), put_route must NOT prune yet"
        );
        thresh_router
            .inflight
            .pin()
            .insert("idle-over".to_owned(), Arc::new(AtomicU32::new(0)));
        thresh_router.put_route(route_zero);
        assert_eq!(
            thresh_router.inflight_entries_len(),
            0,
            "above threshold (>), put_route must prune idle inflight entries"
        );
    }
}
