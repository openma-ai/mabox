//! Arbitrary-language Serverless `Service`, `Revision`, `Replica`, domain
//! routing, and multi-Edge target-state demand scaling (ADR-014 Decision 3).
//!
//! Layers 1:N elastic Serverless orchestration directly over `mabox`'s existing
//! `Sandbox` primitive with zero Kubernetes dependency:
//!
//! - [`ServiceRecord`] — stable logical service with globally unique hostnames,
//!   atomic weighted traffic splits across immutable revisions, auth mode, and
//!   declarative [`IsolationRequirement`].
//! - [`ServiceRevision`] — immutable deployment binding a template, container
//!   port, compute spec, [`SandboxPolicy`], [`ServiceScalingPolicy`], and
//!   health check.
//! - [`ServiceReplica`] — live managed replica pointing to a real sandbox,
//!   tracking its active [`IsolationClass`] and [`ReplicaHealthState`].
//! - [`ServiceDemandAggregator`] — aggregates per-Edge `{inflight, queued}`
//!   demand reports into target replica counts protected by a sliding
//!   `scale_down_stabilization_window_ms` (default 60s) to eliminate multi-Edge
//!   overshoot and scale-down flapping.
//! - [`ServiceRegistryHub`] — thread-safe service registry, domain table,
//!   replica directory, and Edge route snapshot builder.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};

use mabox_core::fsm::{TenantScope, TenantScoped};
use mabox_core::{
    AntiAffinityPolicy, ConnectionParkingConfig, IsolationClass, IsolationRequirement,
    compute_promote_traffic_split,
};
use serde::{Deserialize, Serialize};

use crate::{
    ControlError, MountKind, PersistedSpec, SandboxPolicy, default_pool_id, is_default_pool_id,
    normalize_pool_id, validate_pool_name, validate_template_id,
};

/// Default HTTP service port exposed inside guest sandboxes.
pub const DEFAULT_SERVICE_PORT: u16 = 8080;
/// Default scale-down stabilization window (60 seconds, ADR-014 §3.3).
pub const DEFAULT_SCALE_DOWN_STABILIZATION_MS: u64 = 60_000;
/// Default freshness TTL for per-Edge scale-demand reports (15 seconds).
pub const DEFAULT_EDGE_DEMAND_TTL_MS: u64 = 15_000;
/// Default grace period before a `Draining` Serverless replica is destroyed (15 seconds).
pub const DEFAULT_REPLICA_DRAIN_GRACE_MS: u64 = 15_000;
/// Default grace period before an `Unhealthy` Serverless replica is reaped (30 seconds).
pub const DEFAULT_UNHEALTHY_REPLICA_GC_MS: u64 = 30_000;
/// Maximum number of custom domains allowed per service.
pub const MAX_DOMAINS_PER_SERVICE: usize = 16;
/// Maximum number of traffic split targets per service.
pub const MAX_TRAFFIC_TARGETS: usize = 16;

/// Sanitizes a sandbox's development [`SandboxPolicy`] into a clean production
/// policy for same-tier `mode = "service"` promotion (RFC-0003 §7, ADR-014):
///
/// 1. Starts from `override_policy` if supplied, otherwise clones `source`.
/// 2. Always strips development harness selectors (`harness`, `resolved_harness`),
///    host-local `MountKind::Shadow` dev mounts, `ephemeral`, and `lazy_compute`.
/// 3. Strictly forbids silently downgrading `IsolationClass` below `source`'s
///    `isolation.min_class` (fail-closed).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `override_policy` attempts to
/// downgrade `isolation.min_class` below the source sandbox's tier or fails
/// standard [`SandboxPolicy::validate`].
pub fn sanitize_policy_for_service_promotion(
    source: &SandboxPolicy,
    override_policy: Option<&SandboxPolicy>,
) -> Result<SandboxPolicy, ControlError> {
    let source_min = source.isolation.min_class;
    let mut prod = override_policy.cloned().unwrap_or_else(|| source.clone());

    if let Some(explicit) = override_policy {
        let target_min = explicit.isolation.min_class;
        if target_min < source_min {
            return Err(ControlError::InvalidSpec(format!(
                "cannot silently downgrade isolation class from {source_min:?} to {target_min:?} in mode=\"service\"; preserve >= {source_min:?} or use mode=\"isolate\" for explicit L3->L0 distillation"
            )));
        }
        // Preserve higher tier if explicitly requested; otherwise ensure at least source_min.
        if prod.isolation.min_class < source_min {
            prod.isolation.min_class = source_min;
        }
        if let Some(max_c) = prod.isolation.max_class
            && max_c < prod.isolation.min_class
        {
            return Err(ControlError::InvalidSpec(format!(
                "production policy isolation.max_class ({max_c:?}) cannot be below min_class ({:?})",
                prod.isolation.min_class
            )));
        }
    } else {
        prod.isolation.min_class = source_min;
    }

    // Strip development harness, package caches & host-local Shadow mounts unconditionally.
    prod.harness = None;
    prod.resolved_harness = None;
    prod.package_caches.clear();
    prod.resolved_package_caches.clear();
    prod.mounts.retain(|m| m.kind != MountKind::Shadow);
    prod.ephemeral = false;
    prod.lazy_compute = false;
    prod.autopause.enabled = false;
    prod.validate()?;
    Ok(prod)
}

/// Validates a logical service identifier (`[a-z0-9-]`, 1..=63 DNS label).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `id` is not a valid DNS-safe label.
pub fn validate_service_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 63 {
        return Err(ControlError::InvalidSpec(format!(
            "service_id {id:?} must be 1..=63 characters"
        )));
    }
    let bytes = id.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(ControlError::InvalidSpec(format!(
            "service_id {id:?} must not start or end with '-'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ControlError::InvalidSpec(format!(
            "service_id {id:?} must contain only lowercase ASCII [a-z0-9-]"
        )));
    }
    Ok(())
}

/// Validates an immutable revision identifier (`[a-zA-Z0-9._-]`, 1..=64 chars).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `id` is invalid.
pub fn validate_revision_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ControlError::InvalidSpec(format!(
            "revision_id {id:?} must be 1..=64 characters"
        )));
    }
    if id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "revision_id {id:?} must contain only ASCII [a-zA-Z0-9._-] without '..'"
        )));
    }
    Ok(())
}

/// Normalizes and validates a service hostname (lowercase, stripped trailing dot,
/// optional `:port` stripped).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the domain is malformed.
pub fn normalize_service_domain(raw: &str) -> Result<String, ControlError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_port = trimmed
        .split_once(':')
        .map_or(trimmed.as_str(), |(host, _)| host);
    let host = without_port.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return Err(ControlError::InvalidSpec(format!(
            "service domain {raw:?} must be a valid FQDN (1..=253 chars with at least one '.')"
        )));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ControlError::InvalidSpec(format!(
                "service domain {raw:?} contains invalid DNS label {label:?}"
            )));
        }
    }
    Ok(host.to_owned())
}

/// Authentication mode enforced by `mabox-edge-proxy` on public Service traffic.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAuthMode {
    /// Open public HTTPS endpoint (default for web apps / webhooks).
    #[default]
    Public,
    /// Requires a valid tenant or service Bearer token on every request.
    BearerToken,
    /// Requires a signed HMAC preview token/cookie.
    HmacPreview,
}

impl ServiceAuthMode {
    /// Canonical lowercase `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::BearerToken => "bearer_token",
            Self::HmacPreview => "hmac_preview",
        }
    }

    /// Parses a persisted auth-mode string (defaults fail-closed to `None` on unknown).
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Some(Self::Public),
            "bearer_token" => Some(Self::BearerToken),
            "hmac_preview" => Some(Self::HmacPreview),
            _ => None,
        }
    }
}

/// Behavior when a revision scales down to zero replicas.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaleToZeroMode {
    /// Retain the final replica's paused memory snapshot for sub-50ms wake.
    #[default]
    Pause,
    /// Destroy all replicas on idle; next request clones from Golden Snapshot.
    Destroy,
}

/// Health probe executed against each managed replica before routing traffic.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceHealthCheck {
    Tcp {
        port: u16,
    },
    Http {
        port: u16,
        #[serde(default = "default_health_path")]
        path: String,
        #[serde(default = "default_expected_status")]
        expected_status: u16,
    },
}

fn default_health_path() -> String {
    "/healthz".to_owned()
}

const fn default_expected_status() -> u16 {
    200
}

impl Default for ServiceHealthCheck {
    fn default() -> Self {
        Self::Tcp {
            port: DEFAULT_SERVICE_PORT,
        }
    }
}

impl ServiceHealthCheck {
    /// Validates probe port and HTTP path/status bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when invalid.
    pub fn validate(&self) -> Result<(), ControlError> {
        match self {
            Self::Tcp { port } => {
                if *port == 0 {
                    return Err(ControlError::InvalidSpec(
                        "health_check.port must be > 0".into(),
                    ));
                }
            }
            Self::Http {
                port,
                path,
                expected_status,
            } => {
                if *port == 0 {
                    return Err(ControlError::InvalidSpec(
                        "health_check.port must be > 0".into(),
                    ));
                }
                if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
                    return Err(ControlError::InvalidSpec(format!(
                        "health_check.path {path:?} must start with '/' and have no CRLF"
                    )));
                }
                if !(100..=599).contains(expected_status) {
                    return Err(ControlError::InvalidSpec(format!(
                        "health_check.expected_status {expected_status} must be 100..=599"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Declarative concurrency and scale-to-zero policy for one [`ServiceRevision`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceScalingPolicy {
    /// Minimum active replicas (`0` enables Scale-to-Zero).
    #[serde(default)]
    pub min_replicas: u32,
    /// Hard upper bound on concurrent replicas for this revision.
    #[serde(default = "default_max_replicas")]
    pub max_replicas: u32,
    /// Target in-flight requests per replica used for autoscaling calculation
    /// (e.g. `50..100` for web servers, `1` for `FaaS` single-concurrency).
    #[serde(default = "default_target_concurrency")]
    pub target_concurrency: u32,
    /// Hard per-replica concurrency ceiling enforced authoritatively by the
    /// hosting worker (`MaboxMux` `FRAME_OPEN` returns `BUSY` above this cap).
    #[serde(default = "default_hard_concurrency")]
    pub hard_concurrency: u32,
    /// Idle period before scaling down to zero.
    #[serde(default = "default_scale_down_idle_ms")]
    pub scale_down_idle_ms: u64,
    /// Sliding stabilization window preventing rapid scale-down flapping
    /// across multiple active-active Edges (default 60s).
    #[serde(default = "default_stabilization_window_ms")]
    pub scale_down_stabilization_window_ms: u64,
    #[serde(default)]
    pub scale_to_zero_mode: ScaleToZeroMode,
    /// Maximum time Edge Proxy holds a request waiting for `0->1` / `1->N` wake.
    #[serde(default = "default_cold_start_timeout_ms")]
    pub cold_start_timeout_ms: u64,
    /// Per-request upstream deadline.
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
}

/// Hard upper bound on `ServiceScalingPolicy::max_replicas` preventing
/// runaway per-revision provisioning (Issue #145).
pub const MAX_SERVICE_REPLICAS: u32 = 1_024;
/// Hard upper bound on `ServiceScalingPolicy::scale_down_stabilization_window_ms`
/// (1 hour, preventing unbounded stabilization windows, Issue #145).
pub const MAX_SCALE_DOWN_STABILIZATION_MS: u64 = 3_600_000;
/// Hard upper bound on `ServiceScalingPolicy::scale_down_idle_ms` (24 hours, Issue #145).
pub const MAX_SCALE_DOWN_IDLE_MS: u64 = 86_400_000;
/// Hard upper bound on 1-second buckets retained per revision demand history (Issue #145).
const MAX_DEMAND_HISTORY_BUCKETS: usize = 3_600;

const fn default_max_replicas() -> u32 {
    10
}
const fn default_target_concurrency() -> u32 {
    50
}
const fn default_hard_concurrency() -> u32 {
    100
}
const fn default_scale_down_idle_ms() -> u64 {
    60_000
}
const fn default_stabilization_window_ms() -> u64 {
    DEFAULT_SCALE_DOWN_STABILIZATION_MS
}
const fn default_cold_start_timeout_ms() -> u64 {
    15_000
}
const fn default_request_timeout_ms() -> u64 {
    30_000
}

impl Default for ServiceScalingPolicy {
    fn default() -> Self {
        Self {
            min_replicas: 0,
            max_replicas: default_max_replicas(),
            target_concurrency: default_target_concurrency(),
            hard_concurrency: default_hard_concurrency(),
            scale_down_idle_ms: default_scale_down_idle_ms(),
            scale_down_stabilization_window_ms: default_stabilization_window_ms(),
            scale_to_zero_mode: ScaleToZeroMode::default(),
            cold_start_timeout_ms: default_cold_start_timeout_ms(),
            request_timeout_ms: default_request_timeout_ms(),
        }
    }
}

impl ServiceScalingPolicy {
    /// Validates scaling and concurrency invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when bounds are inconsistent.
    pub fn validate(&self) -> Result<(), ControlError> {
        if self.max_replicas == 0 || self.max_replicas > MAX_SERVICE_REPLICAS {
            return Err(ControlError::InvalidSpec(format!(
                "scaling.max_replicas ({}) must be in 1..={MAX_SERVICE_REPLICAS}",
                self.max_replicas
            )));
        }
        if self.min_replicas > self.max_replicas {
            return Err(ControlError::InvalidSpec(format!(
                "scaling.min_replicas ({}) cannot exceed max_replicas ({})",
                self.min_replicas, self.max_replicas
            )));
        }
        if self.target_concurrency == 0 {
            return Err(ControlError::InvalidSpec(
                "scaling.target_concurrency must be >= 1".into(),
            ));
        }
        if self.hard_concurrency < self.target_concurrency {
            return Err(ControlError::InvalidSpec(format!(
                "scaling.hard_concurrency ({}) must be >= target_concurrency ({})",
                self.hard_concurrency, self.target_concurrency
            )));
        }
        if self.scale_down_stabilization_window_ms > MAX_SCALE_DOWN_STABILIZATION_MS {
            return Err(ControlError::InvalidSpec(format!(
                "scaling.scale_down_stabilization_window_ms ({}) exceeds max {MAX_SCALE_DOWN_STABILIZATION_MS}",
                self.scale_down_stabilization_window_ms
            )));
        }
        if self.scale_down_idle_ms > MAX_SCALE_DOWN_IDLE_MS {
            return Err(ControlError::InvalidSpec(format!(
                "scaling.scale_down_idle_ms ({}) exceeds max {MAX_SCALE_DOWN_IDLE_MS}",
                self.scale_down_idle_ms
            )));
        }
        if self.cold_start_timeout_ms == 0 || self.request_timeout_ms == 0 {
            return Err(ControlError::InvalidSpec(
                "scaling cold_start_timeout_ms and request_timeout_ms must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Weighted traffic target pointing to one immutable [`ServiceRevision`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrafficTarget {
    pub revision_id: String,
    pub weight: u8,
}

/// Validates a traffic split (sum of weights == 100, unique revisions, every
/// referenced revision exists).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the traffic split is invalid.
pub fn validate_traffic_targets<S: std::hash::BuildHasher>(
    targets: &[TrafficTarget],
    known_revisions: &HashSet<&str, S>,
) -> Result<(), ControlError> {
    if targets.is_empty() {
        return Err(ControlError::InvalidSpec(
            "traffic targets must not be empty".into(),
        ));
    }
    if targets.len() > MAX_TRAFFIC_TARGETS {
        return Err(ControlError::InvalidSpec(format!(
            "traffic targets count {} exceeds maximum {MAX_TRAFFIC_TARGETS}",
            targets.len()
        )));
    }
    let mut sum = 0_u16;
    let mut seen = HashSet::new();
    for target in targets {
        validate_revision_id(&target.revision_id)?;
        if !seen.insert(target.revision_id.as_str()) {
            return Err(ControlError::InvalidSpec(format!(
                "duplicate revision_id {:?} in traffic split",
                target.revision_id
            )));
        }
        if !known_revisions.contains(target.revision_id.as_str()) {
            return Err(ControlError::InvalidSpec(format!(
                "traffic target references unknown revision {:?}",
                target.revision_id
            )));
        }
        sum = sum.saturating_add(u16::from(target.weight));
    }
    if sum != 100 {
        return Err(ControlError::InvalidSpec(format!(
            "traffic weights must sum to 100, got {sum}"
        )));
    }
    Ok(())
}

/// Stable logical Serverless service managed by the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub tenant: String,
    pub service_id: String,
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic: Vec<TrafficTarget>,
    #[serde(default)]
    pub auth_mode: ServiceAuthMode,
    #[serde(default, skip_serializing_if = "IsolationRequirement::is_default")]
    pub default_isolation: IsolationRequirement,
    /// Optional tenant-scoped private mesh network ID (`#87`). When set, this
    /// service registers `<service_id>.<network>.internal` and `<service_id>.internal`
    /// inside the private network's split-horizon DNS directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_network_id: Option<String>,
    /// Optional default cross-node / cross-AZ anti-affinity policy inherited by
    /// revisions that do not set an explicit `policy.anti_affinity` (Issue #90).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_anti_affinity: Option<AntiAffinityPolicy>,
    #[serde(default = "default_route_version")]
    pub route_version: u64,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
}

const fn default_route_version() -> u64 {
    1
}

/// Lifecycle phase of an immutable [`ServiceRevision`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRevisionStatus {
    #[default]
    Active,
    Draining,
    Inactive,
}

impl ServiceRevisionStatus {
    /// Canonical lowercase `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Inactive => "inactive",
        }
    }

    /// Parses a persisted revision status string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "draining" => Some(Self::Draining),
            "inactive" => Some(Self::Inactive),
            _ => None,
        }
    }
}

/// Immutable deployment revision belonging to a [`ServiceRecord`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRevision {
    pub tenant: String,
    pub service_id: String,
    pub revision_id: String,
    pub template_id: String,
    #[serde(default = "default_service_port")]
    pub port: u16,
    pub spec: PersistedSpec,
    #[serde(default)]
    pub policy: SandboxPolicy,
    #[serde(default)]
    pub scaling: ServiceScalingPolicy,
    #[serde(default)]
    pub health_check: ServiceHealthCheck,
    #[serde(default, skip_serializing_if = "ConnectionParkingConfig::is_default")]
    pub connection_parking: ConnectionParkingConfig,
    #[serde(default)]
    pub status: ServiceRevisionStatus,
    pub created_unix_ms: u64,
}

const fn default_service_port() -> u16 {
    DEFAULT_SERVICE_PORT
}

impl ServiceRevision {
    /// Validates revision identifiers, port, scaling policy, and sandbox policy.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field is invalid.
    pub fn validate(&self) -> Result<(), ControlError> {
        validate_service_id(&self.service_id)?;
        validate_revision_id(&self.revision_id)?;
        validate_template_id(&self.template_id)?;
        if self.port == 0 {
            return Err(ControlError::InvalidSpec(
                "revision.port must be > 0".into(),
            ));
        }
        if self.spec.vcpu_count == 0 || self.spec.memory_mib == 0 {
            return Err(ControlError::InvalidSpec(
                "revision spec vcpu_count and memory_mib must be > 0".into(),
            ));
        }
        self.policy.validate()?;
        self.scaling.validate()?;
        self.health_check.validate()?;
        self.connection_parking
            .validate()
            .map_err(|msg| ControlError::InvalidSpec(msg.to_owned()))?;
        Ok(())
    }
}

/// Health state of one managed replica backing a [`ServiceRevision`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaHealthState {
    #[default]
    Starting,
    Ready,
    Draining,
    Unhealthy,
    Paused,
    Stopped,
}

impl ReplicaHealthState {
    /// Canonical lowercase `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Draining => "draining",
            Self::Unhealthy => "unhealthy",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
        }
    }

    /// Parses a persisted replica health state string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "starting" => Some(Self::Starting),
            "ready" => Some(Self::Ready),
            "draining" => Some(Self::Draining),
            "unhealthy" => Some(Self::Unhealthy),
            "paused" => Some(Self::Paused),
            "stopped" => Some(Self::Stopped),
            _ => None,
        }
    }

    /// Projects this control-plane health state onto the pure Sans-I/O FVDD
    /// [`mabox_core::fsm::service::PureReplicaHealth`].
    #[must_use]
    pub const fn as_fsm_health(self) -> mabox_core::fsm::service::PureReplicaHealth {
        match self {
            Self::Starting => mabox_core::fsm::service::PureReplicaHealth::Starting,
            Self::Ready => mabox_core::fsm::service::PureReplicaHealth::Ready,
            Self::Draining => mabox_core::fsm::service::PureReplicaHealth::Draining,
            Self::Unhealthy => mabox_core::fsm::service::PureReplicaHealth::Unhealthy,
            Self::Paused => mabox_core::fsm::service::PureReplicaHealth::Paused,
            Self::Stopped => mabox_core::fsm::service::PureReplicaHealth::Stopped,
        }
    }

    /// Returns `true` when `mabox-edge-proxy` may route live requests to this replica.
    #[must_use]
    pub const fn is_routable(self) -> bool {
        self.as_fsm_health().is_routable()
    }

    /// Returns `true` when the replica counts toward active/provisioning capacity.
    #[must_use]
    pub const fn is_active_capacity(self) -> bool {
        self.as_fsm_health().is_active_capacity()
    }
}

/// Managed Serverless replica mapped 1:1 to an underlying `Sandbox`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceReplica {
    pub tenant: String,
    pub service_id: String,
    pub revision_id: String,
    pub sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default)]
    pub isolation_class: IsolationClass,
    #[serde(default)]
    pub health_state: ReplicaHealthState,
    pub created_unix_ms: u64,
    pub last_active_unix_ms: u64,
    /// Optional Multi-Node Gang rank (`Some(0)` = Leader, `Some(r > 0)` = Worker,
    /// `None` = standard single-node replica; Issue #234). `ServiceRouter` routes
    /// external ingress traffic exclusively to `rank=0` (Leader) or non-Gang replicas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gang_rank: Option<u32>,
}

/// Wire endpoint for one replica included in [`ServiceRouteSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceReplicaEndpoint {
    pub sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub isolation_class: IsolationClass,
    pub health_state: ReplicaHealthState,
    pub last_active_unix_ms: u64,
}

/// Wire revision routing summary returned by `GET /v1/ingress/service-route`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRevisionRoute {
    pub revision_id: String,
    pub port: u16,
    pub target_concurrency: u32,
    pub hard_concurrency: u32,
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub cold_start_timeout_ms: u64,
    pub request_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "ConnectionParkingConfig::is_default")]
    pub connection_parking: ConnectionParkingConfig,
    pub replicas: Vec<ServiceReplicaEndpoint>,
}

const fn default_active_edge_count() -> u32 {
    1
}

/// Versioned Edge routing snapshot returned by `GET /v1/ingress/service-route?host=<host>`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRouteSnapshot {
    pub tenant: String,
    pub service_id: String,
    pub pool: String,
    pub host: String,
    pub route_version: u64,
    pub auth_mode: ServiceAuthMode,
    pub traffic: Vec<TrafficTarget>,
    pub revisions: Vec<ServiceRevisionRoute>,
    /// Number of currently healthy active-active Edge proxies serving this pool,
    /// used by `ServiceRouter` to compute `local_soft_cap = ceil(target / active_edge_count)`
    /// (Issue #145).
    #[serde(default = "default_active_edge_count")]
    pub active_edge_count: u32,
}

/// Target-state concurrency demand reported by one `mabox-edge-proxy` instance
/// to `POST /v1/services/{service_id}/scale-demand` (ADR-014 §3.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EdgeScaleDemand {
    pub edge_id: String,
    pub revision_id: String,
    pub inflight: u32,
    pub queued: u32,
    pub observed_unix_ms: u64,
}

/// Target-state autoscaling decision computed across all active Edges.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScaleReconcileDecision {
    pub revision_id: String,
    pub active_edges: usize,
    pub total_inflight: u64,
    pub total_queued: u64,
    pub total_demand: u64,
    pub raw_desired_replicas: u32,
    pub stabilized_desired_replicas: u32,
    pub current_ready_replicas: u32,
    pub current_active_replicas: u32,
    pub scale_up_delta: u32,
    pub drain_delta: u32,
}

#[derive(Clone, Debug, Default)]
struct RevisionDemandWindow {
    by_edge: HashMap<String, EdgeScaleDemand>,
    /// Sliding history of `(observed_unix_ms, raw_desired_replicas)` for
    /// `scale_down_stabilization_window_ms`.
    history: Vec<(u64, u32)>,
}

/// Multi-Edge target-state demand aggregator with scale-down stabilization
/// (eliminates blind `+1` overshoot and thrashing across stateless Edges).
#[derive(Clone, Debug)]
pub struct ServiceDemandAggregator {
    demand_ttl_ms: u64,
    windows: HashMap<(String, String, String), RevisionDemandWindow>,
}

impl Default for ServiceDemandAggregator {
    fn default() -> Self {
        Self::new(DEFAULT_EDGE_DEMAND_TTL_MS)
    }
}

impl ServiceDemandAggregator {
    /// Creates an aggregator that expires silent Edge reports after `demand_ttl_ms`.
    #[must_use]
    pub fn new(demand_ttl_ms: u64) -> Self {
        Self {
            demand_ttl_ms: demand_ttl_ms.max(1_000),
            windows: HashMap::new(),
        }
    }

    /// Records one Edge's demand report and computes the stabilized desired
    /// replica count for `(tenant, service_id, revision_id)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_reconcile(
        &mut self,
        tenant: &str,
        service_id: &str,
        scaling: &ServiceScalingPolicy,
        current_ready_replicas: u32,
        current_active_replicas: u32,
        report: EdgeScaleDemand,
        now_unix_ms: u64,
    ) -> ScaleReconcileDecision {
        self.record_and_reconcile_with_min(
            tenant,
            service_id,
            scaling,
            scaling.min_replicas,
            current_ready_replicas,
            current_active_replicas,
            report,
            now_unix_ms,
        )
    }

    /// Records one Edge's demand report using an explicit `effective_min_replicas`
    /// (e.g. `0` for 0-weight draining revisions) and 1-second bucketed, capped
    /// stabilization history (Issue #145).
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_reconcile_with_min(
        &mut self,
        tenant: &str,
        service_id: &str,
        scaling: &ServiceScalingPolicy,
        effective_min_replicas: u32,
        current_ready_replicas: u32,
        current_active_replicas: u32,
        mut report: EdgeScaleDemand,
        now_unix_ms: u64,
    ) -> ScaleReconcileDecision {
        let revision_id = report.revision_id.clone();
        let key = (
            tenant.to_owned(),
            service_id.to_owned(),
            revision_id.clone(),
        );
        let clamped_max = scaling.max_replicas.clamp(1, MAX_SERVICE_REPLICAS);
        let clamped_min = effective_min_replicas.min(clamped_max);
        let clamped_stab_ms = scaling
            .scale_down_stabilization_window_ms
            .min(MAX_SCALE_DOWN_STABILIZATION_MS);

        let window = self.windows.entry(key).or_default();
        // Never allow client-supplied future timestamps to poison demand TTL or
        // stabilization history beyond authoritative server `now_unix_ms`.
        report.observed_unix_ms = mabox_core::fsm::service::clamp_observed_timestamp(
            report.observed_unix_ms,
            now_unix_ms,
        );
        let bucket_ts = (now_unix_ms / 1_000).saturating_mul(1_000);
        window.by_edge.insert(report.edge_id.clone(), report);

        // Prune expired Edge reports.
        let expire_before = now_unix_ms.saturating_sub(self.demand_ttl_ms);
        window
            .by_edge
            .retain(|_, sample| sample.observed_unix_ms >= expire_before);

        let active_edges = window.by_edge.len();
        let mut total_inflight = 0_u64;
        let mut total_queued = 0_u64;
        for sample in window.by_edge.values() {
            total_inflight = total_inflight.saturating_add(u64::from(sample.inflight));
            total_queued = total_queued.saturating_add(u64::from(sample.queued));
        }
        let total_demand = total_inflight.saturating_add(total_queued);
        let raw_eval = mabox_core::fsm::service::evaluate_service_demand_scaling(
            total_demand,
            scaling.target_concurrency,
            clamped_min,
            clamped_max,
            None,
            current_active_replicas,
        );

        // Bucket stabilization history at 1-second resolution and hard-cap length
        // so high-RPS Edge reports never grow `window.history` without bound.
        if let Some((last_ts, last_desired)) = window.history.last_mut()
            && *last_ts == bucket_ts
        {
            *last_desired = (*last_desired).max(raw_eval.raw_desired_replicas);
        } else {
            window
                .history
                .push((bucket_ts, raw_eval.raw_desired_replicas));
        }
        let stab_cutoff = now_unix_ms.saturating_sub(clamped_stab_ms);
        window.history.retain(|(ts, _)| *ts >= stab_cutoff);
        let excess = window
            .history
            .len()
            .saturating_sub(MAX_DEMAND_HISTORY_BUCKETS);
        if excess != 0 {
            window.history.drain(..excess);
        }

        let window_max = window.history.iter().map(|(_, desired)| *desired).max();
        let outcome = mabox_core::fsm::service::evaluate_service_demand_scaling(
            total_demand,
            scaling.target_concurrency,
            clamped_min,
            clamped_max,
            window_max,
            current_active_replicas,
        );

        ScaleReconcileDecision {
            revision_id,
            active_edges,
            total_inflight,
            total_queued,
            total_demand,
            raw_desired_replicas: outcome.raw_desired_replicas,
            stabilized_desired_replicas: outcome.stabilized_desired_replicas,
            current_ready_replicas,
            current_active_replicas,
            scale_up_delta: outcome.scale_up_delta,
            drain_delta: outcome.drain_delta,
        }
    }

    /// Re-evaluates desired replica count for `(tenant, service_id, revision_id)`
    /// without inserting a new Edge report (expiring stale Edge demand samples
    /// and advancing the scale-down stabilization window for background
    /// reconciliation).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_without_report(
        &mut self,
        tenant: &str,
        service_id: &str,
        revision_id: &str,
        scaling: &ServiceScalingPolicy,
        effective_min_replicas: u32,
        current_ready_replicas: u32,
        current_active_replicas: u32,
        now_unix_ms: u64,
    ) -> ScaleReconcileDecision {
        let key = (
            tenant.to_owned(),
            service_id.to_owned(),
            revision_id.to_owned(),
        );
        let window = self.windows.entry(key).or_default();
        let expire_before = now_unix_ms.saturating_sub(self.demand_ttl_ms);
        window
            .by_edge
            .retain(|_, sample| sample.observed_unix_ms >= expire_before);

        let active_edges = window.by_edge.len();
        let mut total_inflight = 0_u64;
        let mut total_queued = 0_u64;
        for sample in window.by_edge.values() {
            total_inflight = total_inflight.saturating_add(u64::from(sample.inflight));
            total_queued = total_queued.saturating_add(u64::from(sample.queued));
        }
        let total_demand = total_inflight.saturating_add(total_queued);
        let clamped_max = scaling.max_replicas.clamp(1, MAX_SERVICE_REPLICAS);
        let clamped_min = effective_min_replicas.min(clamped_max);
        let clamped_stab_ms = scaling
            .scale_down_stabilization_window_ms
            .min(MAX_SCALE_DOWN_STABILIZATION_MS);
        let stab_cutoff = now_unix_ms.saturating_sub(clamped_stab_ms);
        window.history.retain(|(ts, _)| *ts >= stab_cutoff);
        let window_max = window.history.iter().map(|(_, desired)| *desired).max();
        let outcome = mabox_core::fsm::service::evaluate_service_demand_scaling(
            total_demand,
            scaling.target_concurrency,
            clamped_min,
            clamped_max,
            window_max,
            current_active_replicas,
        );

        ScaleReconcileDecision {
            revision_id: revision_id.to_owned(),
            active_edges,
            total_inflight,
            total_queued,
            total_demand,
            raw_desired_replicas: outcome.raw_desired_replicas,
            stabilized_desired_replicas: outcome.stabilized_desired_replicas,
            current_ready_replicas,
            current_active_replicas,
            scale_up_delta: outcome.scale_up_delta,
            drain_delta: outcome.drain_delta,
        }
    }

    /// Removes all tracked demand windows for a deleted service.
    pub fn remove_service(&mut self, tenant: &str, service_id: &str) {
        self.windows
            .retain(|(t, s, _), _| !(t == tenant && s == service_id));
    }
}

/// Planned action to create and schedule one new Serverless replica sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaProvisionAction {
    pub tenant: String,
    pub service_id: String,
    pub revision_id: String,
    pub pool: String,
    pub sandbox_id: String,
    pub template_id: String,
    pub port: u16,
    pub spec: PersistedSpec,
    pub policy: SandboxPolicy,
    pub isolation: IsolationRequirement,
    pub connection_parking: ConnectionParkingConfig,
}

/// Planned action to transition an excess active replica to `Draining`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaDrainAction {
    pub tenant: String,
    pub service_id: String,
    pub revision_id: String,
    pub sandbox_id: String,
    pub node_id: Option<String>,
}

/// Planned action to destroy (or pause under `ScaleToZeroMode::Pause`) an
/// expired `Draining` or `Unhealthy` replica sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicaDestroyAction {
    pub tenant: String,
    pub service_id: String,
    pub revision_id: String,
    pub sandbox_id: String,
    pub scale_to_zero_mode: ScaleToZeroMode,
}

/// Target-state reconciliation actions computed across all services/revisions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceReconcilePlan {
    pub provision: Vec<ReplicaProvisionAction>,
    pub drain: Vec<ReplicaDrainAction>,
    pub destroy: Vec<ReplicaDestroyAction>,
}

/// Summary counters returned by one `ServiceReconciler` tick.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceReconcileReport {
    pub replicas_promoted_ready: u32,
    pub replicas_marked_unhealthy: u32,
    pub replicas_provisioned: u32,
    pub replicas_assigned: u32,
    pub replicas_queued: u32,
    pub replicas_drained: u32,
    pub replicas_destroyed: u32,
}

/// Serializable snapshot of all Services, Revisions, and Replicas.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceStoreState {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<ServiceRevision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replicas: Vec<ServiceReplica>,
}

#[derive(Default)]
struct ServiceRegistryInner {
    /// `(tenant, service_id) -> ServiceRecord`
    services: BTreeMap<(String, String), ServiceRecord>,
    /// `(tenant, service_id, revision_id) -> ServiceRevision`
    revisions: BTreeMap<(String, String, String), ServiceRevision>,
    /// `(tenant, sandbox_id) -> ServiceReplica`
    replicas: BTreeMap<(String, String), ServiceReplica>,
    /// `normalized_domain -> (tenant, service_id)` (globally unique across tenants)
    domains: HashMap<String, (String, String)>,
}

/// Thread-safe control-plane Serverless Service registry and route resolver.
#[derive(Default)]
pub struct ServiceRegistryHub {
    inner: RwLock<ServiceRegistryInner>,
    demand: Mutex<ServiceDemandAggregator>,
    next_replica_seq: AtomicU64,
}

impl std::fmt::Debug for ServiceRegistryHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ServiceRegistryHub")
            .field("service_count", &guard.services.len())
            .field("revision_count", &guard.revisions.len())
            .field("replica_count", &guard.replicas.len())
            .finish_non_exhaustive()
    }
}

fn revision_traffic_weight(svc: Option<&ServiceRecord>, revision_id: &str) -> u8 {
    svc.and_then(|s| {
        s.traffic
            .iter()
            .find(|t| t.revision_id == revision_id)
            .map(|t| t.weight)
    })
    .unwrap_or(0)
}

fn revision_effective_min_replicas(traffic_weight: u8, rev: &ServiceRevision) -> u32 {
    if traffic_weight > 0 && rev.status == ServiceRevisionStatus::Active {
        rev.scaling.min_replicas
    } else {
        0
    }
}

impl ServiceRegistryHub {
    /// Creates an empty [`ServiceRegistryHub`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hydrates the hub from a persisted [`ServiceStoreState`].
    pub fn load_state(&self, snapshot: &ServiceStoreState) {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        inner.services.clear();
        inner.revisions.clear();
        inner.replicas.clear();
        inner.domains.clear();
        for svc in &snapshot.services {
            let key = (svc.tenant.clone(), svc.service_id.clone());
            for domain in &svc.domains {
                inner.domains.insert(domain.clone(), key.clone());
            }
            inner.services.insert(key, svc.clone());
        }
        for rev in &snapshot.revisions {
            inner.revisions.insert(
                (
                    rev.tenant.clone(),
                    rev.service_id.clone(),
                    rev.revision_id.clone(),
                ),
                rev.clone(),
            );
        }
        let mut max_seq = 0_u64;
        for rep in &snapshot.replicas {
            if let Some(seq) = rep
                .sandbox_id
                .rsplit_once('-')
                .and_then(|(_, suffix)| suffix.parse::<u64>().ok())
            {
                max_seq = max_seq.max(seq);
            }
            inner
                .replicas
                .insert((rep.tenant.clone(), rep.sandbox_id.clone()), rep.clone());
        }
        let restored_seq = max_seq.max(u64::try_from(snapshot.replicas.len()).unwrap_or(0));
        self.next_replica_seq
            .fetch_max(restored_seq, Ordering::Relaxed);
    }

    /// Exports the full state for persistence.
    #[must_use]
    pub fn export_state(&self) -> ServiceStoreState {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        ServiceStoreState {
            services: inner.services.values().cloned().collect(),
            revisions: inner.revisions.values().cloned().collect(),
            replicas: inner.replicas.values().cloned().collect(),
        }
    }

    /// Creates or updates a [`ServiceRecord`] and optionally publishes an
    /// immutable [`ServiceRevision`] atomically while enforcing global hostname
    /// uniqueness across tenants.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on validation failure, cross-tenant
    /// domain collision, or invalid traffic split.
    #[allow(clippy::too_many_lines)]
    pub fn upsert_service(
        &self,
        mut service: ServiceRecord,
        initial_revision: Option<ServiceRevision>,
        now_unix_ms: u64,
    ) -> Result<(ServiceRecord, Option<ServiceRevision>), ControlError> {
        if service.tenant.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "service tenant must not be empty".into(),
            ));
        }
        validate_service_id(&service.service_id)?;
        let normalized_pool = normalize_pool_id(&service.pool).to_owned();
        service.pool = normalized_pool;
        validate_pool_name(&service.pool)?;
        service
            .default_isolation
            .validate()
            .map_err(ControlError::InvalidSpec)?;
        if let Some(aa) = &service.default_anti_affinity {
            aa.validate().map_err(ControlError::InvalidSpec)?;
        }

        if service.domains.len() > MAX_DOMAINS_PER_SERVICE {
            return Err(ControlError::InvalidSpec(format!(
                "service domains count {} exceeds maximum {MAX_DOMAINS_PER_SERVICE}",
                service.domains.len()
            )));
        }
        let mut normalized_domains = Vec::with_capacity(service.domains.len());
        let mut seen_domains = HashSet::new();
        for raw in &service.domains {
            let norm = normalize_service_domain(raw)?;
            if seen_domains.insert(norm.clone()) {
                normalized_domains.push(norm);
            }
        }
        service.domains = normalized_domains;

        if let Some(rev) = &initial_revision {
            if rev.tenant != service.tenant || rev.service_id != service.service_id {
                return Err(ControlError::InvalidSpec(
                    "initial revision tenant/service_id must match service".into(),
                ));
            }
            rev.validate()?;
        }

        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let svc_key = (service.tenant.clone(), service.service_id.clone());

        // Enforce global domain uniqueness across all tenants/services.
        for domain in &service.domains {
            if let Some(owner) = inner.domains.get(domain)
                && owner != &svc_key
            {
                return Err(ControlError::InvalidSpec(format!(
                    "domain {domain:?} is already bound to another service"
                )));
            }
        }

        // Collect all known revisions (existing + initial_revision).
        let mut known_revs: Vec<String> = inner
            .revisions
            .keys()
            .filter(|(t, s, _)| t == &service.tenant && s == &service.service_id)
            .map(|(_, _, r)| r.clone())
            .collect();
        if let Some(rev) = &initial_revision {
            let rev_key = (
                rev.tenant.clone(),
                rev.service_id.clone(),
                rev.revision_id.clone(),
            );
            if let Some(existing) = inner.revisions.get(&rev_key)
                && existing != rev
            {
                return Err(ControlError::InvalidSpec(format!(
                    "revision {:?} is immutable and already exists with different spec",
                    rev.revision_id
                )));
            }
            known_revs.push(rev.revision_id.clone());
        }

        let existing_service = inner.services.get(&svc_key).cloned();
        if service.traffic.is_empty() {
            if let Some(rev) = &initial_revision {
                service.traffic.push(TrafficTarget {
                    revision_id: rev.revision_id.clone(),
                    weight: 100,
                });
            } else if let Some(prev) = existing_service.as_ref()
                && !prev.traffic.is_empty()
            {
                service.traffic.clone_from(&prev.traffic);
            }
        }
        if !service.traffic.is_empty() || (existing_service.is_some() && !known_revs.is_empty()) {
            let rev_set: HashSet<&str> = known_revs.iter().map(String::as_str).collect();
            validate_traffic_targets(&service.traffic, &rev_set)?;
        }

        // Remove stale domain bindings for this service if updating.
        if let Some(prev) = existing_service {
            for old_domain in &prev.domains {
                if !service.domains.contains(old_domain) {
                    inner.domains.remove(old_domain);
                }
            }
            service.created_unix_ms = prev.created_unix_ms;
            service.route_version = prev.route_version.saturating_add(1);
        } else {
            service.created_unix_ms = if service.created_unix_ms == 0 {
                now_unix_ms
            } else {
                service.created_unix_ms
            };
            service.route_version = service.route_version.max(1);
        }
        service.updated_unix_ms = now_unix_ms;

        for domain in &service.domains {
            inner.domains.insert(domain.clone(), svc_key.clone());
        }
        if let Some(rev) = &initial_revision {
            inner.revisions.insert(
                (
                    rev.tenant.clone(),
                    rev.service_id.clone(),
                    rev.revision_id.clone(),
                ),
                rev.clone(),
            );
        }
        inner.services.insert(svc_key, service.clone());
        Ok((service, initial_revision))
    }

    /// Publishes an immutable [`ServiceRevision`] to an existing service.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the service does not exist or
    /// the revision conflicts with an existing immutable revision.
    pub fn publish_revision(
        &self,
        revision: ServiceRevision,
        now_unix_ms: u64,
    ) -> Result<ServiceRevision, ControlError> {
        revision.validate()?;
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let svc_key = (revision.tenant.clone(), revision.service_id.clone());
        if !inner.services.contains_key(&svc_key) {
            return Err(ControlError::InvalidSpec(format!(
                "service {:?} not found for tenant {:?}",
                revision.service_id, revision.tenant
            )));
        }
        let rev_key = (
            revision.tenant.clone(),
            revision.service_id.clone(),
            revision.revision_id.clone(),
        );
        if let Some(existing) = inner.revisions.get(&rev_key) {
            if existing == &revision {
                return Ok(existing.clone());
            }
            return Err(ControlError::InvalidSpec(format!(
                "revision {:?} already exists and is immutable",
                revision.revision_id
            )));
        }
        inner.revisions.insert(rev_key, revision.clone());
        if let Some(svc) = inner.services.get_mut(&svc_key) {
            svc.updated_unix_ms = now_unix_ms;
            svc.route_version = svc.route_version.saturating_add(1);
        }
        Ok(revision)
    }

    /// Atomically updates traffic weights across revisions of a service.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the service is absent or
    /// weights do not sum to 100 / reference missing revisions.
    pub fn set_traffic(
        &self,
        tenant: &str,
        service_id: &str,
        targets: Vec<TrafficTarget>,
        now_unix_ms: u64,
    ) -> Result<ServiceRecord, ControlError> {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let svc_key = (tenant.to_owned(), service_id.to_owned());
        if !inner.services.contains_key(&svc_key) {
            return Err(ControlError::InvalidSpec(format!(
                "service {service_id:?} not found for tenant {tenant:?}"
            )));
        }
        let known_revs: Vec<String> = inner
            .revisions
            .keys()
            .filter(|(t, s, _)| t == tenant && s == service_id)
            .map(|(_, _, r)| r.clone())
            .collect();
        let rev_set: HashSet<&str> = known_revs.iter().map(String::as_str).collect();
        validate_traffic_targets(&targets, &rev_set)?;

        let svc = inner.services.get_mut(&svc_key).ok_or_else(|| {
            ControlError::InvalidSpec(format!(
                "service {service_id:?} not found for tenant {tenant:?}"
            ))
        })?;
        svc.traffic = targets;
        svc.updated_unix_ms = now_unix_ms;
        svc.route_version = svc.route_version.saturating_add(1);
        Ok(svc.clone())
    }

    /// Atomically promotes a new immutable [`ServiceRevision`] onto a service
    /// (creating the service if absent or updating an existing service owned by
    /// the same [`TenantScope`]) and shifts traffic weights according to
    /// `canary_percent` (`None`/`Some(100)` = atomic 100% cutover; `Some(1..=99)`
    /// = proportional canary split summing to 100) in a single write-lock
    /// critical section.
    ///
    /// Enforces strict tenant ownership via [`TenantScoped`]: a caller scoped to
    /// tenant A can never overwrite tenant B's service or hijack its domains.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on tenant mismatch, validation
    /// failure, domain collision across tenants, immutable revision conflict, or
    /// invalid canary split (leaving state completely unmodified).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn promote_revision_with_traffic(
        &self,
        caller_tenant: &TenantScope,
        mut service_defaults: ServiceRecord,
        revision: ServiceRevision,
        canary_percent: Option<u8>,
        replace_domains: bool,
        now_unix_ms: u64,
    ) -> Result<(ServiceRecord, ServiceRevision), ControlError> {
        let rev_owner = TenantScope::new(&revision.tenant)
            .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;
        let scoped_rev = TenantScoped::new(rev_owner, revision);
        let revision = scoped_rev
            .into_inner(caller_tenant)
            .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;

        let svc_owner = TenantScope::new(&service_defaults.tenant)
            .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;
        let scoped_svc = TenantScoped::new(svc_owner, service_defaults);
        service_defaults = scoped_svc
            .into_inner(caller_tenant)
            .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;

        validate_service_id(&service_defaults.service_id)?;
        let normalized_pool = normalize_pool_id(&service_defaults.pool).to_owned();
        service_defaults.pool = normalized_pool;
        validate_pool_name(&service_defaults.pool)?;
        service_defaults
            .default_isolation
            .validate()
            .map_err(ControlError::InvalidSpec)?;
        if let Some(aa) = &service_defaults.default_anti_affinity {
            aa.validate().map_err(ControlError::InvalidSpec)?;
        }
        if revision.service_id != service_defaults.service_id {
            return Err(ControlError::InvalidSpec(
                "promoted revision service_id must match target service".into(),
            ));
        }
        revision.validate()?;

        let mut normalized_requested_domains = Vec::with_capacity(service_defaults.domains.len());
        let mut seen_domains = HashSet::new();
        for raw in &service_defaults.domains {
            let norm = normalize_service_domain(raw)?;
            if seen_domains.insert(norm.clone()) {
                normalized_requested_domains.push(norm);
            }
        }
        if normalized_requested_domains.len() > MAX_DOMAINS_PER_SERVICE {
            return Err(ControlError::InvalidSpec(format!(
                "service domains count {} exceeds maximum {MAX_DOMAINS_PER_SERVICE}",
                normalized_requested_domains.len()
            )));
        }

        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let svc_key = (
            service_defaults.tenant.clone(),
            service_defaults.service_id.clone(),
        );
        let existing_service = inner.services.get(&svc_key).cloned();

        // Check immutable revision uniqueness before mutating anything.
        let rev_key = (
            revision.tenant.clone(),
            revision.service_id.clone(),
            revision.revision_id.clone(),
        );
        if let Some(existing_rev) = inner.revisions.get(&rev_key)
            && existing_rev != &revision
        {
            return Err(ControlError::InvalidSpec(format!(
                "revision {:?} is immutable and already exists with different spec",
                revision.revision_id
            )));
        }

        let final_domains = if let Some(prev) = &existing_service {
            if replace_domains && !normalized_requested_domains.is_empty() {
                normalized_requested_domains
            } else {
                prev.domains.clone()
            }
        } else {
            normalized_requested_domains
        };

        // Enforce global domain uniqueness across all tenants/services.
        for domain in &final_domains {
            if let Some(owner) = inner.domains.get(domain)
                && owner != &svc_key
            {
                return Err(ControlError::InvalidSpec(format!(
                    "domain {domain:?} is already bound to another service"
                )));
            }
        }

        let existing_pairs: Vec<(String, u8)> = existing_service.as_ref().map_or_default(|svc| {
            svc.traffic
                .iter()
                .map(|t| (t.revision_id.clone(), t.weight))
                .collect()
        });
        let next_pairs =
            compute_promote_traffic_split(&existing_pairs, &revision.revision_id, canary_percent)
                .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;
        let next_traffic: Vec<TrafficTarget> = next_pairs
            .into_iter()
            .map(|(revision_id, weight)| TrafficTarget {
                revision_id,
                weight,
            })
            .collect();

        // Validate resulting traffic split against all known revisions (existing + new).
        let mut known_revs: Vec<String> = inner
            .revisions
            .keys()
            .filter(|(t, s, _)| t == &svc_key.0 && s == &svc_key.1)
            .map(|(_, _, r)| r.clone())
            .collect();
        known_revs.push(revision.revision_id.clone());
        let rev_set: HashSet<&str> = known_revs.iter().map(String::as_str).collect();
        validate_traffic_targets(&next_traffic, &rev_set)?;

        let mut updated_service = if let Some(mut prev) = existing_service {
            for old_domain in &prev.domains {
                if !final_domains.contains(old_domain) {
                    inner.domains.remove(old_domain);
                }
            }
            prev.domains = final_domains;
            prev.traffic = next_traffic;
            prev.updated_unix_ms = now_unix_ms;
            prev.route_version = prev.route_version.saturating_add(1);
            prev
        } else {
            service_defaults.domains = final_domains;
            service_defaults.traffic = next_traffic;
            service_defaults.created_unix_ms = now_unix_ms;
            service_defaults.updated_unix_ms = now_unix_ms;
            service_defaults.route_version = service_defaults.route_version.max(1);
            service_defaults
        };

        // Never drop route_version below 1.
        updated_service.route_version = updated_service.route_version.max(1);
        for domain in &updated_service.domains {
            inner.domains.insert(domain.clone(), svc_key.clone());
        }
        inner.revisions.insert(rev_key, revision.clone());
        inner.services.insert(svc_key, updated_service.clone());
        Ok((updated_service, revision))
    }

    /// Upserts one managed replica record (e.g. provisioned, ready, draining,
    /// unhealthy) and increments the service's `route_version`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the owning service or revision
    /// does not exist.
    pub fn upsert_replica(
        &self,
        replica: ServiceReplica,
        now_unix_ms: u64,
    ) -> Result<ServiceReplica, ControlError> {
        if replica.sandbox_id.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "replica sandbox_id must not be empty".into(),
            ));
        }
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let svc_key = (replica.tenant.clone(), replica.service_id.clone());
        let rev_key = (
            replica.tenant.clone(),
            replica.service_id.clone(),
            replica.revision_id.clone(),
        );
        if !inner.revisions.contains_key(&rev_key) {
            return Err(ControlError::InvalidSpec(format!(
                "revision {:?} not found for service {:?}",
                replica.revision_id, replica.service_id
            )));
        }
        let replica_key = (replica.tenant.clone(), replica.sandbox_id.clone());
        if let Some(existing) = inner.replicas.get(&replica_key)
            && existing.service_id != replica.service_id
        {
            return Err(ControlError::InvalidSpec(format!(
                "replica sandbox {:?} is already owned by service {:?}",
                replica.sandbox_id, existing.service_id
            )));
        }
        inner.replicas.insert(replica_key, replica.clone());
        if let Some(svc) = inner.services.get_mut(&svc_key) {
            svc.updated_unix_ms = now_unix_ms;
            svc.route_version = svc.route_version.saturating_add(1);
        }
        Ok(replica)
    }

    /// Pre-flight validates that every requested domain is syntactically valid
    /// and is not already owned by a different `(tenant, service_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on malformed domain or cross-tenant
    /// domain collision.
    pub fn validate_domains_available(
        &self,
        tenant: &str,
        service_id: &str,
        domains: &[String],
    ) -> Result<(), ControlError> {
        if domains.len() > MAX_DOMAINS_PER_SERVICE {
            return Err(ControlError::InvalidSpec(format!(
                "service domains count {} exceeds maximum {MAX_DOMAINS_PER_SERVICE}",
                domains.len()
            )));
        }
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let svc_key = (tenant.to_owned(), service_id.to_owned());
        for raw in domains {
            let norm = normalize_service_domain(raw)?;
            if let Some(owner) = inner.domains.get(&norm)
                && owner != &svc_key
            {
                return Err(ControlError::InvalidSpec(format!(
                    "domain {norm:?} is already bound to another service"
                )));
            }
        }
        Ok(())
    }

    /// Fetches one service by `(tenant, service_id)`.
    #[must_use]
    pub fn get_service(&self, tenant: &str, service_id: &str) -> Option<ServiceRecord> {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        inner
            .services
            .get(&(tenant.to_owned(), service_id.to_owned()))
            .cloned()
    }

    /// Lists services optionally filtered by `tenant`.
    #[must_use]
    pub fn list_services(&self, tenant: Option<&str>) -> Vec<ServiceRecord> {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        inner
            .services
            .values()
            .filter(|svc| tenant.is_none_or(|t| svc.tenant == t))
            .cloned()
            .collect()
    }

    /// Lists revisions belonging to `(tenant, service_id)`.
    #[must_use]
    pub fn list_revisions(&self, tenant: &str, service_id: &str) -> Vec<ServiceRevision> {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        inner
            .revisions
            .values()
            .filter(|rev| rev.tenant == tenant && rev.service_id == service_id)
            .cloned()
            .collect()
    }

    /// Lists replicas belonging to `(tenant, service_id)`.
    #[must_use]
    pub fn list_replicas(&self, tenant: &str, service_id: &str) -> Vec<ServiceReplica> {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        inner
            .replicas
            .values()
            .filter(|rep| rep.tenant == tenant && rep.service_id == service_id)
            .cloned()
            .collect()
    }

    /// Deletes a service together with its domains, revisions, replicas, and
    /// demand windows.
    #[must_use]
    pub fn delete_service(&self, tenant: &str, service_id: &str) -> Option<ServiceRecord> {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), service_id.to_owned());
        let removed = inner.services.remove(&key)?;
        for domain in &removed.domains {
            inner.domains.remove(domain);
        }
        inner
            .revisions
            .retain(|(t, s, _), _| !(t == tenant && s == service_id));
        inner
            .replicas
            .retain(|_, rep| !(rep.tenant == tenant && rep.service_id == service_id));
        drop(inner);
        self.demand
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_service(tenant, service_id);
        Some(removed)
    }

    /// Resolves a public hostname (`Host` header) into a versioned
    /// [`ServiceRouteSnapshot`] for `mabox-edge-proxy`
    /// (`GET /v1/ingress/service-route?host=<host>`).
    #[must_use]
    pub fn resolve_service_route(&self, raw_host: &str) -> Option<ServiceRouteSnapshot> {
        let host = normalize_service_domain(raw_host).ok()?;
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let svc_key = inner.domains.get(&host)?;
        let svc = inner.services.get(svc_key)?;
        let revisions: Vec<ServiceRevision> = inner
            .revisions
            .values()
            .filter(|rev| rev.tenant == svc.tenant && rev.service_id == svc.service_id)
            .cloned()
            .collect();
        let replicas: Vec<ServiceReplica> = inner
            .replicas
            .values()
            .filter(|rep| rep.tenant == svc.tenant && rep.service_id == svc.service_id)
            .cloned()
            .collect();
        Some(build_service_route_snapshot(
            host, svc, &revisions, &replicas,
        ))
    }

    /// Records one Edge's demand report using authoritative revision/replica
    /// metadata loaded directly from a durable shared backend (e.g. PostgreSQL)
    /// rather than relying on process-local `ServiceRegistryHub` maps.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `report.edge_id` is empty.
    #[allow(clippy::too_many_arguments)]
    pub fn record_demand_for_revision(
        &self,
        tenant: &str,
        service_id: &str,
        scaling: &ServiceScalingPolicy,
        current_ready_replicas: u32,
        current_active_replicas: u32,
        report: EdgeScaleDemand,
        now_unix_ms: u64,
    ) -> Result<ScaleReconcileDecision, ControlError> {
        if report.edge_id.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "scale demand edge_id must not be empty".into(),
            ));
        }
        let mut agg = self.demand.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(agg.record_and_reconcile(
            tenant,
            service_id,
            scaling,
            current_ready_replicas,
            current_active_replicas,
            report,
            now_unix_ms,
        ))
    }

    /// Clears process-local demand history for a deleted service.
    pub fn remove_demand_for_service(&self, tenant: &str, service_id: &str) {
        self.demand
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_service(tenant, service_id);
    }

    /// Records one Edge's demand report and returns the aggregated target-state
    /// scaling decision (`POST /v1/services/{service_id}/scale-demand`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the service or revision does
    /// not exist or `edge_id` is empty.
    pub fn report_scale_demand(
        &self,
        tenant: &str,
        service_id: &str,
        report: EdgeScaleDemand,
        now_unix_ms: u64,
    ) -> Result<ScaleReconcileDecision, ControlError> {
        if report.edge_id.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "scale demand edge_id must not be empty".into(),
            ));
        }
        let (scaling, effective_min, ready_count, active_count) = {
            let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            let svc_key = (tenant.to_owned(), service_id.to_owned());
            let rev_key = (
                tenant.to_owned(),
                service_id.to_owned(),
                report.revision_id.clone(),
            );
            let rev = inner.revisions.get(&rev_key).ok_or_else(|| {
                ControlError::InvalidSpec(format!(
                    "revision {:?} not found for service {service_id:?}",
                    report.revision_id
                ))
            })?;
            let traffic_weight =
                revision_traffic_weight(inner.services.get(&svc_key), &rev.revision_id);
            let effective_min = revision_effective_min_replicas(traffic_weight, rev);
            let mut ready = 0_u32;
            let mut active = 0_u32;
            for rep in inner.replicas.values() {
                if rep.tenant == tenant
                    && rep.service_id == service_id
                    && rep.revision_id == report.revision_id
                {
                    if rep.health_state.is_routable() {
                        ready = ready.saturating_add(1);
                    }
                    if rep.health_state.is_active_capacity() {
                        active = active.saturating_add(1);
                    }
                }
            }
            (rev.scaling.clone(), effective_min, ready, active)
        };

        let mut agg = self.demand.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(agg.record_and_reconcile_with_min(
            tenant,
            service_id,
            &scaling,
            effective_min,
            ready_count,
            active_count,
            report,
            now_unix_ms,
        ))
    }

    /// Returns `true` when at least one Serverless service is registered.
    #[must_use]
    pub fn has_any_services(&self) -> bool {
        !self
            .inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .services
            .is_empty()
    }

    /// Returns a snapshot of every managed [`ServiceReplica`] across all services.
    #[must_use]
    pub fn all_replicas(&self) -> Vec<ServiceReplica> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .replicas
            .values()
            .cloned()
            .collect()
    }

    /// Updates one replica's health state (and optional `node_id` /
    /// `isolation_class`), bumping its parent service's `route_version`.
    pub fn update_replica_health(
        &self,
        tenant: &str,
        sandbox_id: &str,
        health_state: ReplicaHealthState,
        node_id: Option<String>,
        isolation_class: Option<IsolationClass>,
        now_unix_ms: u64,
    ) -> Option<ServiceReplica> {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let rep_key = (tenant.to_owned(), sandbox_id.to_owned());
        let mut updated = inner.replicas.get(&rep_key)?.clone();
        let changed = updated.health_state != health_state
            || (node_id.is_some() && updated.node_id != node_id)
            || isolation_class.is_some_and(|iso| updated.isolation_class != iso);
        updated.health_state = health_state;
        if let Some(node) = node_id {
            updated.node_id = Some(node);
        }
        if let Some(iso) = isolation_class {
            updated.isolation_class = iso;
        }
        if changed {
            updated.last_active_unix_ms = now_unix_ms;
            let svc_key = (updated.tenant.clone(), updated.service_id.clone());
            if let Some(svc) = inner.services.get_mut(&svc_key) {
                svc.updated_unix_ms = now_unix_ms;
                svc.route_version = svc.route_version.saturating_add(1);
            }
        }
        inner.replicas.insert(rep_key, updated.clone());
        Some(updated)
    }

    /// Records live (non-parked or waking) activity for one managed replica via
    /// the pure `mabox_core::fsm::tunnel::should_emit_activity_heartbeat` gate.
    ///
    /// Parked connections (`active_non_parked == 0 && waking == 0`) NEVER refresh
    /// `last_active_unix_ms`, allowing idle replicas to scale down / autopause cleanly.
    pub fn record_replica_activity(
        &self,
        tenant: &str,
        sandbox_id: &str,
        active_non_parked: u64,
        waking: u64,
        now_unix_ms: u64,
    ) -> bool {
        if !mabox_core::fsm::tunnel::should_emit_activity_heartbeat(active_non_parked, waking) {
            return false;
        }
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let rep_key = (tenant.to_owned(), sandbox_id.to_owned());
        let Some(rep) = inner.replicas.get_mut(&rep_key) else {
            return false;
        };
        rep.last_active_unix_ms = rep.last_active_unix_ms.max(now_unix_ms);
        true
    }

    /// Removes one replica from the registry and increments its parent
    /// service's `route_version`.
    pub fn remove_replica(
        &self,
        tenant: &str,
        sandbox_id: &str,
        now_unix_ms: u64,
    ) -> Option<ServiceReplica> {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let removed = inner
            .replicas
            .remove(&(tenant.to_owned(), sandbox_id.to_owned()))?;
        let svc_key = (removed.tenant.clone(), removed.service_id.clone());
        if let Some(svc) = inner.services.get_mut(&svc_key) {
            svc.updated_unix_ms = now_unix_ms;
            svc.route_version = svc.route_version.saturating_add(1);
        }
        Some(removed)
    }

    /// Computes scale-up, drain, and destroy reconciliation actions across all
    /// services and revisions (ADR-014 §3.3).
    #[must_use]
    pub fn compute_reconcile_plan(
        &self,
        now_unix_ms: u64,
        drain_grace_ms: u64,
        unhealthy_gc_ms: u64,
    ) -> ServiceReconcilePlan {
        let snapshot = self.export_state();
        self.compute_reconcile_plan_from_state(
            &snapshot,
            || self.next_replica_seq.fetch_add(1, Ordering::Relaxed) + 1,
            now_unix_ms,
            drain_grace_ms,
            unhealthy_gc_ms,
        )
    }

    /// Computes scale-up, drain, and destroy reconciliation actions directly
    /// against an externally loaded authoritative [`ServiceStoreState`] (e.g.
    /// freshly read from PostgreSQL) using `next_seq` to allocate unique
    /// replica sandbox suffixes across active-active control-plane replicas.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn compute_reconcile_plan_from_state<F>(
        &self,
        snapshot: &ServiceStoreState,
        mut next_seq: F,
        now_unix_ms: u64,
        drain_grace_ms: u64,
        unhealthy_gc_ms: u64,
    ) -> ServiceReconcilePlan
    where
        F: FnMut() -> u64,
    {
        let mut plan = ServiceReconcilePlan::default();
        let services: BTreeMap<(&str, &str), &ServiceRecord> = snapshot
            .services
            .iter()
            .map(|svc| ((svc.tenant.as_str(), svc.service_id.as_str()), svc))
            .collect();
        let mut revisions: Vec<&ServiceRevision> = snapshot.revisions.iter().collect();
        revisions.sort_by(|a, b| {
            (&a.tenant, &a.service_id, &a.revision_id).cmp(&(
                &b.tenant,
                &b.service_id,
                &b.revision_id,
            ))
        });

        let mut agg = self.demand.lock().unwrap_or_else(PoisonError::into_inner);
        for rev in revisions {
            let Some(&svc) = services.get(&(rev.tenant.as_str(), rev.service_id.as_str())) else {
                continue;
            };
            let traffic_weight = revision_traffic_weight(Some(svc), &rev.revision_id);
            let effective_min = revision_effective_min_replicas(traffic_weight, rev);

            let mut rev_replicas: Vec<&ServiceReplica> = snapshot
                .replicas
                .iter()
                .filter(|rep| {
                    rep.tenant == rev.tenant
                        && rep.service_id == rev.service_id
                        && rep.revision_id == rev.revision_id
                })
                .collect();

            let mut ready_count = 0_u32;
            let mut active_count = 0_u32;
            for rep in &rev_replicas {
                if rep.health_state.is_routable() {
                    ready_count = ready_count.saturating_add(1);
                }
                if rep.health_state.is_active_capacity() {
                    active_count = active_count.saturating_add(1);
                }
                let should_destroy = mabox_core::fsm::service::should_destroy_replica(
                    rep.health_state.as_fsm_health(),
                    now_unix_ms.saturating_sub(rep.last_active_unix_ms),
                    drain_grace_ms,
                    unhealthy_gc_ms,
                );
                if should_destroy {
                    plan.destroy.push(ReplicaDestroyAction {
                        tenant: rep.tenant.clone(),
                        service_id: rep.service_id.clone(),
                        revision_id: rep.revision_id.clone(),
                        sandbox_id: rep.sandbox_id.clone(),
                        scale_to_zero_mode: rev.scaling.scale_to_zero_mode,
                    });
                }
            }

            let decision = agg.evaluate_without_report(
                &rev.tenant,
                &rev.service_id,
                &rev.revision_id,
                &rev.scaling,
                effective_min,
                ready_count,
                active_count,
                now_unix_ms,
            );

            for _ in 0..decision.scale_up_delta {
                let seq = next_seq();
                let sandbox_id =
                    format_service_replica_sandbox_id(&rev.service_id, &rev.revision_id, seq);
                let isolation = if rev.policy.isolation.is_default() {
                    svc.default_isolation.clone()
                } else {
                    rev.policy.isolation.clone()
                };
                let mut replica_policy = rev.policy.clone();
                if replica_policy.anti_affinity.is_none() {
                    replica_policy
                        .anti_affinity
                        .clone_from(&svc.default_anti_affinity);
                }
                plan.provision.push(ReplicaProvisionAction {
                    tenant: rev.tenant.clone(),
                    service_id: rev.service_id.clone(),
                    revision_id: rev.revision_id.clone(),
                    pool: svc.pool.clone(),
                    sandbox_id,
                    template_id: rev.template_id.clone(),
                    port: rev.port,
                    spec: rev.spec.clone(),
                    policy: replica_policy,
                    isolation,
                    connection_parking: rev.connection_parking.clone(),
                });
            }

            if decision.drain_delta > 0 {
                // Drain least-recently-active replicas first (preferring Ready/Starting).
                rev_replicas.sort_by_key(|rep| (rep.last_active_unix_ms, rep.sandbox_id.as_str()));
                // Honor `scale_down_idle_ms` when scaling a live traffic-bearing revision to zero:
                // keep the final replica alive until it has been idle for `scale_down_idle_ms`.
                let mut remaining = decision.drain_delta;
                if traffic_weight > 0
                    && rev.status == ServiceRevisionStatus::Active
                    && decision.stabilized_desired_replicas == 0
                {
                    let most_recent_active_ms = rev_replicas
                        .iter()
                        .filter(|rep| rep.health_state.is_active_capacity())
                        .map(|rep| rep.last_active_unix_ms)
                        .max()
                        .unwrap_or(0);
                    let idle_ms = now_unix_ms.saturating_sub(most_recent_active_ms);
                    if idle_ms < rev.scaling.scale_down_idle_ms {
                        remaining = active_count.saturating_sub(1);
                    }
                }
                for rep in rev_replicas {
                    if remaining == 0 {
                        break;
                    }
                    if rep.health_state.is_active_capacity() {
                        plan.drain.push(ReplicaDrainAction {
                            tenant: rep.tenant.clone(),
                            service_id: rep.service_id.clone(),
                            revision_id: rep.revision_id.clone(),
                            sandbox_id: rep.sandbox_id.clone(),
                            node_id: rep.node_id.clone(),
                        });
                        remaining -= 1;
                    }
                }
            }
        }
        plan
    }
}

/// Builds a versioned [`ServiceRouteSnapshot`] from authoritative service,
/// revision, and replica records (shared across both in-memory
/// [`ServiceRegistryHub`] and stateless PostgreSQL queries).
#[must_use]
pub fn build_service_route_snapshot(
    host: String,
    svc: &ServiceRecord,
    revisions: &[ServiceRevision],
    replicas: &[ServiceReplica],
) -> ServiceRouteSnapshot {
    let rev_by_id: HashMap<&str, &ServiceRevision> = revisions
        .iter()
        .filter(|rev| rev.tenant == svc.tenant && rev.service_id == svc.service_id)
        .map(|rev| (rev.revision_id.as_str(), rev))
        .collect();
    let mut route_revisions = Vec::new();
    for target in &svc.traffic {
        let Some(&rev) = rev_by_id.get(target.revision_id.as_str()) else {
            continue;
        };
        let rev_replicas: Vec<ServiceReplicaEndpoint> = replicas
            .iter()
            .filter(|rep| {
                rep.tenant == svc.tenant
                    && rep.service_id == svc.service_id
                    && rep.revision_id == rev.revision_id
                    && rep.gang_rank.is_none_or(|rank| rank == 0)
            })
            .map(|rep| ServiceReplicaEndpoint {
                sandbox_id: rep.sandbox_id.clone(),
                node_id: rep.node_id.clone(),
                isolation_class: rep.isolation_class,
                health_state: rep.health_state,
                last_active_unix_ms: rep.last_active_unix_ms,
            })
            .collect();
        route_revisions.push(ServiceRevisionRoute {
            revision_id: rev.revision_id.clone(),
            port: rev.port,
            target_concurrency: rev.scaling.target_concurrency,
            hard_concurrency: rev.scaling.hard_concurrency,
            min_replicas: rev.scaling.min_replicas,
            max_replicas: rev.scaling.max_replicas,
            cold_start_timeout_ms: rev.scaling.cold_start_timeout_ms,
            request_timeout_ms: rev.scaling.request_timeout_ms,
            connection_parking: rev.connection_parking.clone(),
            replicas: rev_replicas,
        });
    }

    ServiceRouteSnapshot {
        tenant: svc.tenant.clone(),
        service_id: svc.service_id.clone(),
        pool: svc.pool.clone(),
        host,
        route_version: svc.route_version,
        auth_mode: svc.auth_mode,
        traffic: svc.traffic.clone(),
        revisions: route_revisions,
        active_edge_count: 1,
    }
}

pub(crate) fn format_service_replica_sandbox_id(
    service_id: &str,
    revision_id: &str,
    seq: u64,
) -> String {
    let rev_clean: String = revision_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let suffix = format!("-{seq}");
    let max_prefix = 63_usize.saturating_sub(suffix.len() + 4);
    let mut base = format!("svc-{service_id}-{rev_clean}");
    if base.len() > max_prefix + 4 {
        base.truncate(max_prefix + 4);
    }
    while base.ends_with('-') {
        base.pop();
    }
    format!("{base}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> PersistedSpec {
        PersistedSpec {
            image_ref: "oci://example/api:v1".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl_ms: None,
            lease_ttl_ms: None,
            renewal_window_ms: 10_000,
        }
    }

    fn sample_service(tenant: &str, service_id: &str, domain: &str) -> ServiceRecord {
        ServiceRecord {
            tenant: tenant.to_owned(),
            service_id: service_id.to_owned(),
            pool: "default".to_owned(),
            domains: vec![domain.to_owned()],
            traffic: Vec::new(),
            auth_mode: ServiceAuthMode::Public,
            default_isolation: IsolationRequirement::default(),
            private_network_id: None,
            default_anti_affinity: None,
            route_version: 1,
            created_unix_ms: 1_000,
            updated_unix_ms: 1_000,
        }
    }

    fn sample_revision(
        tenant: &str,
        service_id: &str,
        revision_id: &str,
        scaling: ServiceScalingPolicy,
    ) -> ServiceRevision {
        ServiceRevision {
            tenant: tenant.to_owned(),
            service_id: service_id.to_owned(),
            revision_id: revision_id.to_owned(),
            template_id: "tpl-node-api".to_owned(),
            port: 8080,
            spec: sample_spec(),
            policy: SandboxPolicy::default(),
            scaling,
            health_check: ServiceHealthCheck::Http {
                port: 8080,
                path: "/healthz".to_owned(),
                expected_status: 200,
            },
            connection_parking: ConnectionParkingConfig::default(),
            status: ServiceRevisionStatus::Active,
            created_unix_ms: 1_000,
        }
    }

    #[test]
    fn enforces_domain_uniqueness_atomic_traffic_split_and_route_resolution() {
        let hub = ServiceRegistryHub::new();
        let rev1 = sample_revision("acme", "api", "rev-1", ServiceScalingPolicy::default());
        let (svc, _) = hub
            .upsert_service(
                sample_service("acme", "api", "API.Acme.Example.COM:443"),
                Some(rev1),
                1_000,
            )
            .expect("create service");
        assert_eq!(svc.domains, vec!["api.acme.example.com"]);
        assert_eq!(svc.traffic.len(), 1);
        assert_eq!(svc.traffic[0].weight, 100);

        // Cross-tenant hijack of the same domain must fail closed.
        let hijack = hub.upsert_service(
            sample_service("evil", "api", "api.acme.example.com"),
            None,
            1_100,
        );
        assert!(matches!(hijack, Err(ControlError::InvalidSpec(_))));

        // Publish immutable rev-2 and split traffic 80 / 20.
        let rev2 = sample_revision("acme", "api", "rev-2", ServiceScalingPolicy::default());
        hub.publish_revision(rev2, 1_200).expect("publish rev-2");

        // Invalid sum (90) rejected.
        assert!(
            hub.set_traffic(
                "acme",
                "api",
                vec![
                    TrafficTarget {
                        revision_id: "rev-1".to_owned(),
                        weight: 70
                    },
                    TrafficTarget {
                        revision_id: "rev-2".to_owned(),
                        weight: 20
                    },
                ],
                1_250,
            )
            .is_err()
        );

        let updated = hub
            .set_traffic(
                "acme",
                "api",
                vec![
                    TrafficTarget {
                        revision_id: "rev-1".to_owned(),
                        weight: 80,
                    },
                    TrafficTarget {
                        revision_id: "rev-2".to_owned(),
                        weight: 20,
                    },
                ],
                1_300,
            )
            .expect("split traffic");
        assert!(updated.route_version >= 3);

        // Register a live replica on rev-1 and resolve route by Host header.
        hub.upsert_replica(
            ServiceReplica {
                tenant: "acme".to_owned(),
                service_id: "api".to_owned(),
                revision_id: "rev-1".to_owned(),
                sandbox_id: "sb-api-1".to_owned(),
                node_id: Some("node-1".to_owned()),
                isolation_class: IsolationClass::UserKernel,
                health_state: ReplicaHealthState::Ready,
                created_unix_ms: 1_350,
                last_active_unix_ms: 1_350,
                gang_rank: None,
            },
            1_350,
        )
        .expect("upsert replica");

        let route = hub
            .resolve_service_route("api.acme.example.com:443")
            .expect("route exists");
        assert_eq!(route.tenant, "acme");
        assert_eq!(route.service_id, "api");
        assert_eq!(route.revisions.len(), 2);
        assert_eq!(route.revisions[0].replicas.len(), 1);
        assert_eq!(
            route.revisions[0].replicas[0].isolation_class,
            IsolationClass::UserKernel
        );
    }

    #[test]
    fn multi_edge_target_state_demand_coalesces_and_stabilizes_scale_down() {
        let hub = ServiceRegistryHub::new();
        let scaling = ServiceScalingPolicy {
            min_replicas: 0,
            max_replicas: 5,
            target_concurrency: 10,
            hard_concurrency: 20,
            scale_down_stabilization_window_ms: 60_000,
            ..ServiceScalingPolicy::default()
        };
        let rev = sample_revision("acme", "fn", "rev-1", scaling);
        hub.upsert_service(
            sample_service("acme", "fn", "fn.acme.example.com"),
            Some(rev),
            1_000,
        )
        .expect("create");

        // Edge-1 reports 12 requests (queued + inflight) -> raw desired = ceil(12/10) = 2.
        let d1 = hub
            .report_scale_demand(
                "acme",
                "fn",
                EdgeScaleDemand {
                    edge_id: "edge-1".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 7,
                    queued: 5,
                    observed_unix_ms: 10_000,
                },
                10_000,
            )
            .expect("d1");
        assert_eq!(d1.total_demand, 12);
        assert_eq!(d1.stabilized_desired_replicas, 2);
        assert_eq!(d1.scale_up_delta, 2);

        // Edge-2 simultaneously reports 15 requests -> total across 2 Edges = 27 -> desired = 3 (no overshoot!).
        let d2 = hub
            .report_scale_demand(
                "acme",
                "fn",
                EdgeScaleDemand {
                    edge_id: "edge-2".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 10,
                    queued: 5,
                    observed_unix_ms: 11_000,
                },
                11_000,
            )
            .expect("d2");
        assert_eq!(d2.active_edges, 2);
        assert_eq!(d2.total_demand, 27);
        assert_eq!(d2.stabilized_desired_replicas, 3);

        // Traffic drops to 0 at t=20_000 (inside 60s stabilization window):
        // raw_desired = 0, but stabilized_desired stays at 3 (no flapping!).
        let _ = hub
            .report_scale_demand(
                "acme",
                "fn",
                EdgeScaleDemand {
                    edge_id: "edge-1".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 0,
                    queued: 0,
                    observed_unix_ms: 20_000,
                },
                20_000,
            )
            .expect("d3a");
        let d3 = hub
            .report_scale_demand(
                "acme",
                "fn",
                EdgeScaleDemand {
                    edge_id: "edge-2".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 0,
                    queued: 0,
                    observed_unix_ms: 20_000,
                },
                20_000,
            )
            .expect("d3b");
        assert_eq!(d3.total_demand, 0);
        assert_eq!(d3.raw_desired_replicas, 0);
        assert_eq!(d3.stabilized_desired_replicas, 3);

        // After stabilization window elapses (t=85_000 > 11_000 + 60_000), scales cleanly to 0.
        let d4 = hub
            .report_scale_demand(
                "acme",
                "fn",
                EdgeScaleDemand {
                    edge_id: "edge-1".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 0,
                    queued: 0,
                    observed_unix_ms: 85_000,
                },
                85_000,
            )
            .expect("d4");
        assert_eq!(d4.raw_desired_replicas, 0);
        assert_eq!(d4.stabilized_desired_replicas, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn isolates_replicas_by_tenant_preserves_traffic_and_restores_replica_seq() {
        let hub = ServiceRegistryHub::new();
        let rev_a = sample_revision("alpha", "api", "rev-1", ServiceScalingPolicy::default());
        let rev_b = sample_revision("beta", "api", "rev-1", ServiceScalingPolicy::default());
        hub.upsert_service(
            sample_service("alpha", "api", "api.alpha.example.com"),
            Some(rev_a),
            1_000,
        )
        .expect("create alpha");
        hub.upsert_service(
            sample_service("beta", "api", "api.beta.example.com"),
            Some(rev_b),
            1_000,
        )
        .expect("create beta");

        // Both tenants register the exact same sandbox_id without overwriting each other!
        for tenant in ["alpha", "beta"] {
            hub.upsert_replica(
                ServiceReplica {
                    tenant: tenant.to_owned(),
                    service_id: "api".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    sandbox_id: "svc-api-rev-1-42".to_owned(),
                    node_id: Some(format!("node-{tenant}")),
                    isolation_class: IsolationClass::MicroVm,
                    health_state: ReplicaHealthState::Ready,
                    created_unix_ms: 1_100,
                    last_active_unix_ms: 1_100,
                    gang_rank: None,
                },
                1_100,
            )
            .expect("upsert replica");
        }
        assert_eq!(hub.list_replicas("alpha", "api").len(), 1);
        assert_eq!(hub.list_replicas("beta", "api").len(), 1);
        assert_eq!(
            hub.list_replicas("alpha", "api")[0].node_id.as_deref(),
            Some("node-alpha")
        );
        assert_eq!(
            hub.list_replicas("beta", "api")[0].node_id.as_deref(),
            Some("node-beta")
        );

        // Updating service metadata with empty traffic preserves existing valid traffic split.
        let (updated_alpha, _) = hub
            .upsert_service(
                sample_service("alpha", "api", "api2.alpha.example.com"),
                None,
                1_200,
            )
            .expect("update alpha preserving traffic");
        assert_eq!(updated_alpha.traffic.len(), 1);
        assert_eq!(updated_alpha.traffic[0].revision_id, "rev-1");
        assert_eq!(updated_alpha.traffic[0].weight, 100);

        // Stale demand report preserves revision_id in ScaleReconcileDecision even when pruned,
        // and future observed_unix_ms is clamped to now_unix_ms.
        let stale_dec = hub
            .report_scale_demand(
                "alpha",
                "api",
                EdgeScaleDemand {
                    edge_id: "edge-1".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 10,
                    queued: 0,
                    observed_unix_ms: 1_000,
                },
                100_000,
            )
            .expect("stale report");
        assert_eq!(stale_dec.revision_id, "rev-1");
        assert_eq!(stale_dec.active_edges, 0);

        // Export & reload into a fresh hub restores next_replica_seq past existing seq 42.
        let snapshot = hub.export_state();
        let restored = ServiceRegistryHub::new();
        restored.load_state(&snapshot);
        assert_eq!(restored.list_replicas("alpha", "api").len(), 1);
        assert_eq!(restored.list_replicas("beta", "api").len(), 1);
        let scaling_min = ServiceScalingPolicy {
            min_replicas: 2,
            ..ServiceScalingPolicy::default()
        };
        let rev_c = sample_revision("alpha", "api", "rev-2", scaling_min);
        restored.publish_revision(rev_c, 2_000).expect("rev-2");
        restored
            .set_traffic(
                "alpha",
                "api",
                vec![TrafficTarget {
                    revision_id: "rev-2".to_owned(),
                    weight: 100,
                }],
                2_000,
            )
            .expect("traffic rev-2");
        let plan = restored.compute_reconcile_plan(2_100, 15_000, 30_000);
        assert!(plan.provision.iter().any(|p| {
            p.sandbox_id
                .rsplit_once('-')
                .and_then(|(_, s)| s.parse::<u64>().ok())
                .is_some_and(|seq| seq > 42)
        }));
    }

    #[test]
    fn connection_parking_config_routes_and_parked_idle_activity_gate() {
        let hub = ServiceRegistryHub::new();
        let mut rev = sample_revision("acme", "ws-app", "rev-1", ServiceScalingPolicy::default());
        rev.connection_parking = ConnectionParkingConfig {
            mode: mabox_core::ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 5_000,
            max_wake_buffer_bytes: 32_768,
            proxy_ws_ping_pong: true,
            resume_session_header: Some("X-Mabox-Resume-Session".to_owned()),
        };
        let _ = hub
            .upsert_service(
                sample_service("acme", "ws-app", "ws.acme.apps.mabox.dev"),
                Some(rev),
                1_000,
            )
            .expect("upsert ws service");
        hub.upsert_replica(
            ServiceReplica {
                tenant: "acme".to_owned(),
                service_id: "ws-app".to_owned(),
                revision_id: "rev-1".to_owned(),
                sandbox_id: "sb-ws-1".to_owned(),
                node_id: Some("node-1".to_owned()),
                isolation_class: IsolationClass::MicroVm,
                health_state: ReplicaHealthState::Ready,
                created_unix_ms: 1_000,
                last_active_unix_ms: 1_000,
                gang_rank: None,
            },
            1_000,
        )
        .expect("upsert replica");

        let route = hub
            .resolve_service_route("ws.acme.apps.mabox.dev")
            .expect("resolve route");
        assert_eq!(
            route.revisions[0].connection_parking.mode,
            mabox_core::ConnectionParkingMode::WebsocketHibernation
        );
        assert_eq!(
            route.revisions[0].connection_parking.idle_park_timeout_ms,
            5_000
        );

        // Parked connections (active=0, waking=0) MUST NOT refresh last_active_unix_ms.
        assert!(!hub.record_replica_activity("acme", "sb-ws-1", 0, 0, 50_000));
        let before = hub.list_replicas("acme", "ws-app");
        assert_eq!(before[0].last_active_unix_ms, 1_000);

        // Incoming wake payload (waking=1) immediately updates last_active_unix_ms.
        assert!(hub.record_replica_activity("acme", "sb-ws-1", 0, 1, 50_000));
        let after = hub.list_replicas("acme", "ws-app");
        assert_eq!(after[0].last_active_unix_ms, 50_000);

        // Invalid parking config is rejected fail-closed.
        let mut bad_rev =
            sample_revision("acme", "ws-app", "rev-bad", ServiceScalingPolicy::default());
        bad_rev.connection_parking = ConnectionParkingConfig {
            mode: mabox_core::ConnectionParkingMode::Postgres,
            idle_park_timeout_ms: 0,
            ..ConnectionParkingConfig::default()
        };
        assert!(hub.publish_revision(bad_rev, 2_000).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn promote_revision_with_traffic_enforces_tenant_scope_canary_splits_and_policy_sanitization() {
        let hub = ServiceRegistryHub::new();
        let acme = TenantScope::new("acme").expect("acme scope");
        let beta = TenantScope::new("beta").expect("beta scope");

        // 1. Initial atomic 100% cutover promotion.
        let rev1 = sample_revision("acme", "edge-web", "rev-1", ServiceScalingPolicy::default());
        let (svc1, r1) = hub
            .promote_revision_with_traffic(
                &acme,
                sample_service("acme", "edge-web", "edge-web.acme.mabox.local"),
                rev1,
                None,
                false,
                1_000,
            )
            .expect("initial promote");
        assert_eq!(r1.revision_id, "rev-1");
        assert_eq!(svc1.traffic.len(), 1);
        assert_eq!(svc1.traffic[0].weight, 100);
        assert_eq!(svc1.route_version, 1);

        // 2. Gradual 20% canary promotion keeps 80% on rev-1 and 20% on rev-2 atomically.
        let rev2 = sample_revision("acme", "edge-web", "rev-2", ServiceScalingPolicy::default());
        let (svc2, _) = hub
            .promote_revision_with_traffic(
                &acme,
                sample_service("acme", "edge-web", "edge-web.acme.mabox.local"),
                rev2,
                Some(20),
                false,
                2_000,
            )
            .expect("canary promote");
        assert_eq!(svc2.route_version, 2);
        assert_eq!(
            svc2.traffic,
            vec![
                TrafficTarget {
                    revision_id: "rev-1".to_owned(),
                    weight: 80,
                },
                TrafficTarget {
                    revision_id: "rev-2".to_owned(),
                    weight: 20,
                },
            ]
        );

        // 3. Cross-tenant caller cannot hijack acme's service or domain.
        let hijack_rev = sample_revision(
            "acme",
            "edge-web",
            "rev-evil",
            ServiceScalingPolicy::default(),
        );
        assert!(
            hub.promote_revision_with_traffic(
                &beta,
                sample_service("acme", "edge-web", "edge-web.acme.mabox.local"),
                hijack_rev,
                None,
                false,
                3_000,
            )
            .is_err()
        );
        let hijack_domain_rev =
            sample_revision("beta", "edge-web", "rev-1", ServiceScalingPolicy::default());
        assert!(
            hub.promote_revision_with_traffic(
                &beta,
                sample_service("beta", "edge-web", "edge-web.acme.mabox.local"),
                hijack_domain_rev,
                None,
                true,
                3_000,
            )
            .is_err()
        );

        // 4. Policy sanitization strips dev harness, package caches & Shadow mounts and forbids silent downgrade.
        let mut dev_policy = SandboxPolicy {
            harness: Some("codex@1.0".to_owned()),
            package_caches: vec!["python-uv@1.0".to_owned()],
            resolved_package_caches: vec![crate::ResolvedPackageCacheLayer {
                cache_ref: "python-uv@1.0".to_owned(),
                ecosystem: crate::PackageCacheEcosystem::Uv,
                scope: crate::PackageCacheScope::PublicImmutable,
                artifact_ref: format!("cas://{}", "a".repeat(64)),
                sha256: Some("a".repeat(64)),
                mount_path: "/.mabox/pkg-cache/uv".to_owned(),
                env_defaults: BTreeMap::new(),
            }],
            ephemeral: true,
            lazy_compute: true,
            ..SandboxPolicy::default()
        };
        dev_policy.isolation.min_class = IsolationClass::MicroVm;
        dev_policy.mounts.push(crate::MountSpec {
            name: "host-repo".to_owned(),
            kind: crate::MountKind::Shadow,
            mount_path: "/workspace".to_owned(),
            source: "/tmp/repo".to_owned(),
            read_only: false,
            write_mode: crate::MountWriteMode::default(),
            hide_paths: Vec::new(),
            object_store: None,
            oci_image: None,
            virtual_fs: None,
            volume: None,
        });
        let sanitized =
            sanitize_policy_for_service_promotion(&dev_policy, None).expect("sanitize dev policy");
        assert!(sanitized.harness.is_none());
        assert!(sanitized.resolved_harness.is_none());
        assert_eq!(sanitized.package_caches, Vec::<String>::new());
        assert_eq!(sanitized.resolved_package_caches, Vec::new());
        assert_eq!(sanitized.mounts.len(), 0);
        assert!(!sanitized.ephemeral);
        assert!(!sanitized.lazy_compute);
        assert_eq!(sanitized.isolation.min_class, IsolationClass::MicroVm);

        // Attempting to silently downgrade L3 -> L1 fails closed.
        let mut downgraded = SandboxPolicy::default();
        downgraded.isolation.min_class = IsolationClass::Container;
        assert!(sanitize_policy_for_service_promotion(&dev_policy, Some(&downgraded)).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn scaling_policy_bounds_bucketed_history_effective_min_and_idle_scale_to_zero_issue_145() {
        // 1. Validate upper bounds on max_replicas, stabilization window, and idle timeout.
        let bad = ServiceScalingPolicy {
            max_replicas: MAX_SERVICE_REPLICAS + 1,
            ..ServiceScalingPolicy::default()
        };
        assert!(bad.validate().is_err());

        let bad = ServiceScalingPolicy {
            scale_down_stabilization_window_ms: MAX_SCALE_DOWN_STABILIZATION_MS + 1,
            ..ServiceScalingPolicy::default()
        };
        assert!(bad.validate().is_err());

        let bad = ServiceScalingPolicy {
            scale_down_idle_ms: MAX_SCALE_DOWN_IDLE_MS + 1,
            ..ServiceScalingPolicy::default()
        };
        assert!(bad.validate().is_err());

        // 2. High-RPS reports in the same second collapse into 1 bucket.
        let mut agg = ServiceDemandAggregator::new(15_000);
        let scaling = ServiceScalingPolicy {
            min_replicas: 1,
            max_replicas: 10,
            target_concurrency: 10,
            hard_concurrency: 20,
            scale_down_stabilization_window_ms: 60_000,
            ..ServiceScalingPolicy::default()
        };
        for offset in 0..500_u64 {
            let _ = agg.record_and_reconcile(
                "acme",
                "svc",
                &scaling,
                1,
                1,
                EdgeScaleDemand {
                    edge_id: "edge-1".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    inflight: 25,
                    queued: 0,
                    observed_unix_ms: 10_000 + (offset % 900),
                },
                10_000 + (offset % 900),
            );
        }
        let win = agg
            .windows
            .get(&("acme".to_owned(), "svc".to_owned(), "rev-1".to_owned()))
            .expect("window");
        assert_eq!(
            win.history.len(),
            1,
            "500 reports inside 1 second must coalesce into 1 bucket"
        );

        // 3. report_scale_demand passes effective_min = 0 for 0-weight draining revisions.
        let hub = ServiceRegistryHub::new();
        hub.upsert_service(
            sample_service("acme", "drain-svc", "drain.acme.mabox.local"),
            None,
            1_000,
        )
        .expect("svc");
        let mut rev_old = sample_revision("acme", "drain-svc", "rev-old", scaling.clone());
        rev_old.status = ServiceRevisionStatus::Draining;
        hub.publish_revision(rev_old, 1_000).expect("rev-old");
        let rev_new = sample_revision("acme", "drain-svc", "rev-new", scaling.clone());
        hub.publish_revision(rev_new, 1_000).expect("rev-new");
        hub.set_traffic(
            "acme",
            "drain-svc",
            vec![TrafficTarget {
                revision_id: "rev-new".to_owned(),
                weight: 100,
            }],
            1_000,
        )
        .expect("traffic");
        let dec = hub
            .report_scale_demand(
                "acme",
                "drain-svc",
                EdgeScaleDemand {
                    edge_id: "edge-1".to_owned(),
                    revision_id: "rev-old".to_owned(),
                    inflight: 0,
                    queued: 0,
                    observed_unix_ms: 2_000,
                },
                2_000,
            )
            .expect("demand");
        assert_eq!(
            dec.raw_desired_replicas, 0,
            "0-weight draining revision must use effective_min = 0"
        );

        // 4. compute_reconcile_plan honors scale_down_idle_ms before draining final replica.
        let idle_hub = ServiceRegistryHub::new();
        idle_hub
            .upsert_service(
                sample_service("acme", "idle-svc", "idle.acme.mabox.local"),
                None,
                1_000,
            )
            .expect("svc");
        let idle_scaling = ServiceScalingPolicy {
            min_replicas: 0,
            max_replicas: 4,
            target_concurrency: 10,
            hard_concurrency: 20,
            scale_down_idle_ms: 30_000,
            scale_down_stabilization_window_ms: 0,
            scale_to_zero_mode: ScaleToZeroMode::Destroy,
            ..ServiceScalingPolicy::default()
        };
        idle_hub
            .publish_revision(
                sample_revision("acme", "idle-svc", "rev-1", idle_scaling),
                1_000,
            )
            .expect("rev");
        idle_hub
            .set_traffic(
                "acme",
                "idle-svc",
                vec![TrafficTarget {
                    revision_id: "rev-1".to_owned(),
                    weight: 100,
                }],
                1_000,
            )
            .expect("traffic");
        idle_hub
            .upsert_replica(
                ServiceReplica {
                    tenant: "acme".to_owned(),
                    service_id: "idle-svc".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    sandbox_id: "sb-idle-1".to_owned(),
                    node_id: Some("n-1".to_owned()),
                    isolation_class: IsolationClass::MicroVm,
                    health_state: ReplicaHealthState::Ready,
                    created_unix_ms: 1_000,
                    last_active_unix_ms: 10_000,
                    gang_rank: None,
                },
                10_000,
            )
            .expect("upsert replica");
        // Before 30s scale_down_idle_ms elapses (at t=39_999 -> 29_999ms < 30_000): final replica stays!
        let plan_early = idle_hub.compute_reconcile_plan(39_999, 5_000, 10_000);
        assert_eq!(plan_early.drain.len(), 0);
        // At exact boundary (at t=40_000 -> 30_000ms == 30_000): final replica drains! (kills < -> <=)
        let plan_exact = idle_hub.compute_reconcile_plan(40_000, 5_000, 10_000);
        assert_eq!(plan_exact.drain.len(), 1);

        // Verify max_replicas, scale_down_stabilization_window_ms & scale_down_idle_ms exact upper-bound acceptance.
        let at_max = ServiceScalingPolicy {
            max_replicas: MAX_SERVICE_REPLICAS,
            scale_down_stabilization_window_ms: MAX_SCALE_DOWN_STABILIZATION_MS,
            scale_down_idle_ms: MAX_SCALE_DOWN_IDLE_MS,
            ..ServiceScalingPolicy::default()
        };
        assert!(at_max.validate().is_ok());

        // Verify default_active_edge_count serde default (== 1) when omitted from legacy JSON.
        let legacy_route_json = serde_json::json!({
            "tenant": "acme",
            "service_id": "s",
            "pool": "default",
            "host": "s.acme.mabox.local",
            "route_version": 1,
            "auth_mode": "public",
            "traffic": [],
            "revisions": []
        });
        let decoded_route: ServiceRouteSnapshot =
            serde_json::from_value(legacy_route_json).expect("decode legacy ServiceRouteSnapshot");
        assert_eq!(decoded_route.active_edge_count, 1);

        // Verify revision_traffic_weight & revision_effective_min_replicas across all branches.
        let mut multi_svc = sample_service("acme", "multi", "multi.acme.mabox.local");
        multi_svc.traffic = vec![
            TrafficTarget {
                revision_id: "rev-a".to_owned(),
                weight: 0,
            },
            TrafficTarget {
                revision_id: "rev-b".to_owned(),
                weight: 100,
            },
        ];
        assert_eq!(revision_traffic_weight(Some(&multi_svc), "rev-a"), 0);
        assert_eq!(revision_traffic_weight(Some(&multi_svc), "rev-b"), 100);
        let mut rev_min = sample_revision(
            "acme",
            "multi",
            "rev-b",
            ServiceScalingPolicy {
                min_replicas: 3,
                ..ServiceScalingPolicy::default()
            },
        );
        assert_eq!(revision_effective_min_replicas(100, &rev_min), 3);
        assert_eq!(revision_effective_min_replicas(0, &rev_min), 0);
        rev_min.status = ServiceRevisionStatus::Draining;
        assert_eq!(revision_effective_min_replicas(100, &rev_min), 0);

        // Verify MAX_DEMAND_HISTORY_BUCKETS hard cap exact boundary (3600 kept, 3601 evicts oldest spike).
        let mut cap_agg = ServiceDemandAggregator::new(15_000);
        let cap_scaling = ServiceScalingPolicy {
            min_replicas: 0,
            max_replicas: 10,
            target_concurrency: 10,
            hard_concurrency: 20,
            scale_down_stabilization_window_ms: MAX_SCALE_DOWN_STABILIZATION_MS,
            ..ServiceScalingPolicy::default()
        };
        let base_ts = 10_000_000_u64;
        // Bucket 0 has a huge spike (desired=5).
        let _ = cap_agg.record_and_reconcile(
            "acme",
            "cap-svc",
            &cap_scaling,
            1,
            1,
            EdgeScaleDemand {
                edge_id: "e1".to_owned(),
                revision_id: "r1".to_owned(),
                inflight: 50,
                queued: 0,
                observed_unix_ms: base_ts,
            },
            base_ts,
        );
        // Fill remaining MAX_DEMAND_HISTORY_BUCKETS - 1 distinct 1s buckets with 0 demand.
        for i in 1..MAX_DEMAND_HISTORY_BUCKETS {
            let ts = base_ts + (i as u64) * 1_000;
            let dec = cap_agg.record_and_reconcile(
                "acme",
                "cap-svc",
                &cap_scaling,
                1,
                1,
                EdgeScaleDemand {
                    edge_id: "e1".to_owned(),
                    revision_id: "r1".to_owned(),
                    inflight: 0,
                    queued: 0,
                    observed_unix_ms: ts,
                },
                ts,
            );
            if i == MAX_DEMAND_HISTORY_BUCKETS - 1 {
                // At exact MAX_DEMAND_HISTORY_BUCKETS (3600), oldest bucket 0 (desired=5) MUST still be retained!
                assert_eq!(dec.stabilized_desired_replicas, 5);
            }
        }
        // Bucket 3600 (3601st bucket, still inside 3600s window if < 3_600_000ms? No: 3600s = 3_600_000ms <= cutoff)
        // Use 999ms step? No, 1000ms step at i=3600 has bucket_ts = base_ts + 3_600_000 -> stab_cutoff = base_ts!
        // So retain keeps base_ts (>= stab_cutoff), len becomes 3601 > 3600 -> excess=1 drains bucket 0 -> desired drops to 0!
        let ts_over = base_ts + (MAX_DEMAND_HISTORY_BUCKETS as u64) * 1_000;
        let dec_over = cap_agg.record_and_reconcile(
            "acme",
            "cap-svc",
            &cap_scaling,
            1,
            1,
            EdgeScaleDemand {
                edge_id: "e1".to_owned(),
                revision_id: "r1".to_owned(),
                inflight: 0,
                queued: 0,
                observed_unix_ms: ts_over,
            },
            ts_over,
        );
        assert_eq!(dec_over.stabilized_desired_replicas, 0);

        // Verify compute_reconcile_plan scale_down_idle_ms guard conditions:
        // (a) 0-weight traffic drains immediately even before scale_down_idle_ms.
        let zero_w_hub = ServiceRegistryHub::new();
        zero_w_hub
            .upsert_service(
                sample_service("acme", "zw", "zw.acme.mabox.local"),
                None,
                1_000,
            )
            .expect("svc");
        let zw_scaling = ServiceScalingPolicy {
            min_replicas: 0,
            max_replicas: 4,
            target_concurrency: 10,
            hard_concurrency: 20,
            scale_down_idle_ms: 30_000,
            scale_down_stabilization_window_ms: 0,
            ..ServiceScalingPolicy::default()
        };
        zero_w_hub
            .publish_revision(
                sample_revision("acme", "zw", "rev-1", zw_scaling.clone()),
                1_000,
            )
            .expect("rev1");
        zero_w_hub
            .publish_revision(sample_revision("acme", "zw", "rev-2", zw_scaling), 1_000)
            .expect("rev2");
        zero_w_hub
            .set_traffic(
                "acme",
                "zw",
                vec![
                    TrafficTarget {
                        revision_id: "rev-1".to_owned(),
                        weight: 0,
                    },
                    TrafficTarget {
                        revision_id: "rev-2".to_owned(),
                        weight: 100,
                    },
                ],
                1_000,
            )
            .expect("traffic");
        zero_w_hub
            .upsert_replica(
                ServiceReplica {
                    tenant: "acme".to_owned(),
                    service_id: "zw".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    sandbox_id: "sb-zw-1".to_owned(),
                    node_id: Some("n-1".to_owned()),
                    isolation_class: IsolationClass::MicroVm,
                    health_state: ReplicaHealthState::Ready,
                    created_unix_ms: 1_000,
                    last_active_unix_ms: 10_000,
                    gang_rank: None,
                },
                10_000,
            )
            .expect("rep");
        let plan_zw = zero_w_hub.compute_reconcile_plan(15_000, 5_000, 10_000);
        assert_eq!(
            plan_zw.drain.len(),
            1,
            "0-weight revision must drain immediately without waiting for scale_down_idle_ms"
        );

        // (b) Non-Active (Draining) revision with weight>0 drains immediately without waiting for scale_down_idle_ms.
        let mut snap_draining = idle_hub.export_state();
        snap_draining.revisions[0].status = ServiceRevisionStatus::Draining;
        let plan_draining_rev =
            idle_hub.compute_reconcile_plan_from_state(&snap_draining, || 1, 15_000, 5_000, 10_000);
        assert_eq!(plan_draining_rev.drain.len(), 1);

        // (c) scale_down_idle_ms == 0 drains immediately at idle_ms == 0.
        let mut snap_zero_idle = idle_hub.export_state();
        snap_zero_idle.revisions[0].scaling.scale_down_idle_ms = 0;
        let plan_zero_idle = idle_hub.compute_reconcile_plan_from_state(
            &snap_zero_idle,
            || 1,
            10_000,
            5_000,
            10_000,
        );
        assert_eq!(plan_zero_idle.drain.len(), 1);

        // (d) Scaling 3 -> 1 (desired == 1, NOT 0) drains 2 replicas even before scale_down_idle_ms.
        let mut snap_partial = idle_hub.export_state();
        snap_partial.revisions[0].scaling.min_replicas = 1;
        for idx in 2..=3 {
            snap_partial.replicas.push(ServiceReplica {
                tenant: "acme".to_owned(),
                service_id: "idle-svc".to_owned(),
                revision_id: "rev-1".to_owned(),
                sandbox_id: format!("sb-idle-{idx}"),
                node_id: Some("n-1".to_owned()),
                isolation_class: IsolationClass::MicroVm,
                health_state: ReplicaHealthState::Ready,
                created_unix_ms: 1_000,
                last_active_unix_ms: 10_000,
                gang_rank: None,
            });
        }
        let plan_partial =
            idle_hub.compute_reconcile_plan_from_state(&snap_partial, || 1, 15_000, 5_000, 10_000);
        assert_eq!(plan_partial.drain.len(), 2);
    }

    #[test]
    fn gang_service_routes_external_ingress_exclusively_to_leader_rank_zero_issue_234() {
        let hub = ServiceRegistryHub::new();
        let rev = sample_revision(
            "acme",
            "moe-infer",
            "rev-1",
            ServiceScalingPolicy::default(),
        );
        hub.upsert_service(
            sample_service("acme", "moe-infer", "moe.acme.apps.mabox.dev"),
            Some(rev),
            1_000,
        )
        .expect("upsert service");
        for rank in 0..4u32 {
            hub.upsert_replica(
                ServiceReplica {
                    tenant: "acme".to_owned(),
                    service_id: "moe-infer".to_owned(),
                    revision_id: "rev-1".to_owned(),
                    sandbox_id: format!("sb-moe-rank-{rank}"),
                    node_id: Some(format!("gpu-n{rank}")),
                    isolation_class: IsolationClass::MicroVm,
                    health_state: ReplicaHealthState::Ready,
                    created_unix_ms: 1_000,
                    last_active_unix_ms: 1_000,
                    gang_rank: Some(rank),
                },
                1_000,
            )
            .expect("upsert rank replica");
        }
        // All 4 ranks are registered in service directory, yet ServiceRouter
        // route snapshot exposes ONLY rank=0 (Leader) for external ingress.
        assert_eq!(hub.list_replicas("acme", "moe-infer").len(), 4);
        let route = hub
            .resolve_service_route("moe.acme.apps.mabox.dev")
            .expect("route snapshot");
        assert_eq!(route.revisions.len(), 1);
        assert_eq!(route.revisions[0].replicas.len(), 1);
        assert_eq!(route.revisions[0].replicas[0].sandbox_id, "sb-moe-rank-0");
    }
}
