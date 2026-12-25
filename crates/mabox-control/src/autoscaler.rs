//! Lightweight Kubernetes-free `0 -> N` worker node autoscaler for mabox.
//!
//! Designed for single-host and multi-node GCE / cloud deployments with:
//! - Controlled mild-overcommit sponge absorption (bursts land immediately without
//!   queuing while background scale-up + idle-first rebalance sheds excess back to 1:1),
//! - Proactive physical-utilization watermark scaling and Spot preemption replacement,
//! - Mixed seed + burst machine tiers (cheap warm seed + larger burst nodes),
//! - Spot stockout fallback chains across Intel nested-KVM shapes/zones and On-Demand,
//! - Low-utilization bin-packing defragmentation and scale-to-zero idle cooldowns.
//!
//! Contains zero locks (`Mutex`/`RwLock`/`Condvar`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::http_client::{self, HttpEndpoint};
use crate::{
    ControlState, DefragConfig, NodeCapacityView, RebalanceConfig, SandboxStateWire, unix_now_ms,
};

const DEFAULT_IDLE_COOLDOWN_MS: u64 = 300_000;
const DEFAULT_NODE_VCPU: u32 = 8;
const DEFAULT_NODE_MEMORY_MIB: u64 = 16_384;
const DEFAULT_SCALE_UP_UTILIZATION_PCT: u8 =
    mabox_core::fsm::autoscaler::DEFAULT_SCALE_UP_UTILIZATION_PCT;
const DEFAULT_SCALE_DOWN_HYSTERESIS_PCT: u8 =
    mabox_core::fsm::autoscaler::DEFAULT_SCALE_DOWN_HYSTERESIS_PCT;
const DEFAULT_MAX_HOST_MEMORY_USED_PCT: u8 = 80;
const DEFAULT_MAX_HOST_CPU_USED_PCT: u8 = 80;
const DEFAULT_GCE_API_BASE: &str = "https://compute.googleapis.com";
const GCE_METADATA_TOKEN_ENDPOINT: &str = "http://169.254.169.254";
const GCE_METADATA_TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
const GCE_API_TIMEOUT: Duration = Duration::from_secs(30);
const GCE_METADATA_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_DRIVER_HTTP_TIMEOUT_SECS: u64 = 30;

const fn default_true() -> bool {
    true
}

const fn default_scale_up_utilization_pct() -> u8 {
    DEFAULT_SCALE_UP_UTILIZATION_PCT
}

const fn default_scale_down_hysteresis_pct() -> u8 {
    DEFAULT_SCALE_DOWN_HYSTERESIS_PCT
}

const fn default_max_host_memory_used_pct() -> u8 {
    DEFAULT_MAX_HOST_MEMORY_USED_PCT
}

const fn default_max_host_cpu_used_pct() -> u8 {
    DEFAULT_MAX_HOST_CPU_USED_PCT
}

/// Role assigned to a newly provisioned worker VM when using mixed seed/burst tiers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaleUpRole {
    /// Minimum-baseline warm seed node (e.g. cheap `c3-highcpu-4` / `n4-highcpu-2`).
    Seed,
    /// On-demand burst / overflow capacity node (e.g. `n4-highcpu-8` / `c3-highcpu-22`).
    #[default]
    Burst,
}

impl ScaleUpRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::Burst => "burst",
        }
    }
}

/// Cloud-agnostic oversubscription and density policy for worker fleets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OversubscriptionMode {
    /// Enforce strict 1:1 physical capacity (no oversubscription).
    Strict,
    /// Burst transiently past 1:1 physical into a mild sponge, then scale up
    /// and smoothly rebalance idle sandboxes back to 1:1 physical comfort.
    #[default]
    MildSponge,
    /// Steady-state high-density oversubscription: pack up to worker-advertised
    /// effective capacity and scale/rebalance strictly on effective saturation,
    /// live host physical RAM pressure, or Spot preemption.
    HighDensity,
}

impl OversubscriptionMode {
    /// Parses an oversubscription mode from configuration text.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error on unrecognized mode names.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::MildSponge);
        };
        if value.eq_ignore_ascii_case("strict") || value.eq_ignore_ascii_case("1to1") {
            Ok(Self::Strict)
        } else if value.eq_ignore_ascii_case("mild_sponge")
            || value.eq_ignore_ascii_case("mild-sponge")
            || value.eq_ignore_ascii_case("sponge")
        {
            Ok(Self::MildSponge)
        } else if value.eq_ignore_ascii_case("high_density")
            || value.eq_ignore_ascii_case("high-density")
            || value.eq_ignore_ascii_case("dense")
        {
            Ok(Self::HighDensity)
        } else {
            Err(format!(
                "unsupported oversubscription mode {value:?}; use strict, mild_sponge, or high_density"
            ))
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::MildSponge => "mild_sponge",
            Self::HighDensity => "high_density",
        }
    }
}

/// Scaling policy for the K8s-free worker fleet autoscaler.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoscalerPolicy {
    /// Minimum worker node count (`0` for scale-to-zero, `1` for warm seed).
    pub min_nodes: usize,
    /// Maximum worker node count ceiling.
    pub max_nodes: usize,
    /// Effective schedulable 1:1 physical vCPUs per burst worker VM.
    pub node_vcpu: u32,
    /// Effective schedulable 1:1 physical RAM in MiB per burst worker VM.
    pub node_memory_mib: u64,
    /// Schedulable NVIDIA GPU slots per burst worker VM (`0` = CPU-only pool).
    #[serde(default)]
    pub node_gpus: u32,
    /// Continuous idle window required before terminating an empty worker node.
    pub idle_cooldown_ms: u64,
    /// Optional shorter continuous idle window for non-seed burst worker nodes
    /// (defaults to `idle_cooldown_ms` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_idle_cooldown_ms: Option<u64>,
    /// Desired spare vCPU headroom while active sandboxes or pending demand exist.
    pub headroom_vcpu: u32,
    /// Desired spare memory headroom (MiB) while active sandboxes or pending demand exist.
    pub headroom_memory_mib: u64,
    /// Desired spare GPU slot headroom while active sandboxes or pending demand exist.
    #[serde(default)]
    pub headroom_gpus: u32,
    /// Whether to trigger low-utilization defragmentation to consolidate sparse nodes.
    pub enable_defrag: bool,
    /// Proactive utilization watermark (`0..=100`, `0` disables) that scales up
    /// one burst node ahead of saturation. Evaluates against physical capacity in
    /// `Strict`/`MildSponge` modes and against effective advertised capacity in
    /// `HighDensity` mode.
    #[serde(default = "default_scale_up_utilization_pct")]
    pub scale_up_utilization_pct: u8,
    /// Post-termination utilization hysteresis band (`0..=100`, default `15`):
    /// idle scale-down is blocked whenever removing a worker would leave fleet
    /// utilization at or above `scale_up_utilization_pct - scale_down_hysteresis_pct`
    /// (`INV-S42`, Issue #145).
    #[serde(default = "default_scale_down_hysteresis_pct")]
    pub scale_down_hysteresis_pct: u8,
    /// Declarative oversubscription density policy (`strict`, `mild_sponge`, `high_density`).
    #[serde(default)]
    pub oversubscription_mode: OversubscriptionMode,
    /// Immediately scale up when any node spills into its mild overcommit sponge zone
    /// (`allocated > physical`) and existing healthy nodes lack comfort-zone headroom.
    /// Setting this to `false` activates high-density steady-state oversubscription.
    #[serde(default = "default_true")]
    pub scale_up_on_overcommit: bool,
    /// Trigger smooth idle-first rebalance evacuation (`/v1/nodes/rebalance`) whenever
    /// any node is overcommitted (in sponge mode), under host RAM pressure, or preempting.
    #[serde(default = "default_true")]
    pub enable_rebalance: bool,
    /// Host physical memory usage watermark (`0..=100`) triggering pressure-based rebalance
    /// and proactive scale-up.
    #[serde(default = "default_max_host_memory_used_pct")]
    pub max_host_memory_used_pct: u8,
    /// Host physical CPU usage watermark (`0..=100`, `0` disables) triggering CPU-pressure
    /// rebalance and proactive scale-up (critical for 6x-8x autonomous agent pools).
    #[serde(default = "default_max_host_cpu_used_pct")]
    pub max_host_cpu_used_pct: u8,
    /// Optional worker pool filter (`None` reconciles all pools; `Some("pool-name")`
    /// restricts demand, capacity, rebalance, and scale-down strictly to that pool).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Optional per-pool opt-out set disabling rebalance migrations on matching
    /// worker pools (e.g. dedicated RL rollout pools).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disable_rebalance_pools: BTreeSet<String>,
    /// Optional per-pool opt-out set disabling low-utilization defragmentation
    /// on matching worker pools.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disable_defrag_pools: BTreeSet<String>,
    /// Enables per-tenant dedicated Cloud VM provisioning (ADR-016): pending
    /// sandboxes are binned strictly by tenant, each tenant receives dedicated
    /// VMs pinned via `trusted_tenant_scope = Some(tenant)`, and idle tenant VMs
    /// are strictly destroyed on cooldown (never reassigned across tenants).
    #[serde(default)]
    pub per_tenant_dedicated_vms: bool,
    /// Optional target [`mabox_core::IsolationClass`] propagated on outbound
    /// [`ProvisionRequest::isolation_class`] calls (configured via
    /// `MABOX_AUTOSCALER_ISOLATION_CLASS` or inferred from single-class
    /// `MABOX_GCE_ALLOWED_CLOUD_ISOLATION_CLASSES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_isolation_class: Option<mabox_core::IsolationClass>,
}

impl AutoscalerPolicy {
    /// Validates cross-field autoscaler bounds fail-closed (`INV-S42`, Issue #145).
    ///
    /// # Errors
    ///
    /// Returns a descriptive diagnostic message when watermarks, hysteresis,
    /// node count range, or unit worker capacities are invalid.
    pub fn validate(&self) -> Result<(), String> {
        mabox_core::fsm::autoscaler::AutoscalerHysteresisConfig {
            min_nodes: self.min_nodes,
            max_nodes: self.max_nodes,
            node_vcpu: self.node_vcpu,
            node_memory_mib: self.node_memory_mib,
            scale_up_utilization_pct: self.scale_up_utilization_pct,
            scale_down_hysteresis_pct: self.scale_down_hysteresis_pct,
            max_host_memory_used_pct: self.max_host_memory_used_pct,
            max_host_cpu_used_pct: self.max_host_cpu_used_pct,
        }
        .validate()
        .map_err(str::to_owned)
    }

    /// Returns whether rebalance planning is enabled for `pool`.
    #[must_use]
    pub fn rebalance_enabled_for_pool(&self, pool: &str) -> bool {
        if !self.enable_rebalance {
            return false;
        }
        let normalized = crate::normalize_pool_id(pool);
        !self
            .disable_rebalance_pools
            .iter()
            .any(|p| crate::normalize_pool_id(p) == normalized)
    }

    /// Returns whether low-utilization defragmentation is enabled for `pool`.
    #[must_use]
    pub fn defrag_enabled_for_pool(&self, pool: &str) -> bool {
        if !self.enable_defrag {
            return false;
        }
        let normalized = crate::normalize_pool_id(pool);
        !self
            .disable_defrag_pools
            .iter()
            .any(|p| crate::normalize_pool_id(p) == normalized)
    }

    /// Returns `true` when this policy operates in steady-state high-density oversubscription
    /// mode (scaling and rebalancing on effective capacity + live physical RAM pressure rather
    /// than snapping back to 1:1 physical).
    #[must_use]
    pub const fn is_high_density(&self) -> bool {
        matches!(
            self.oversubscription_mode,
            OversubscriptionMode::HighDensity
        ) || !self.scale_up_on_overcommit
    }

    /// Returns whether rebalance passes should evacuate nodes solely because nominal
    /// allocation exceeds 1:1 physical capacity (`true` for `Strict`/`MildSponge`,
    /// `false` for `HighDensity`).
    #[must_use]
    pub const fn should_evacuate_overcommitted(&self) -> bool {
        !self.is_high_density()
    }

    /// Returns the idle cooldown threshold in milliseconds for `instance_name`
    /// (applying `burst_idle_cooldown_ms` to non-seed burst workers when configured).
    #[must_use]
    pub fn cooldown_ms_for_instance(&self, instance_name: &str) -> u64 {
        if instance_name.contains("-seed-") {
            self.idle_cooldown_ms
        } else {
            self.burst_idle_cooldown_ms.unwrap_or(self.idle_cooldown_ms)
        }
    }

    /// Resolves the target [`mabox_core::IsolationClass`] propagated on
    /// [`ProvisionRequest::isolation_class`] for cloud/webhook worker drivers.
    #[must_use]
    pub const fn resolved_provision_isolation_class(
        &self,
        has_tenant_scope: bool,
    ) -> Option<mabox_core::IsolationClass> {
        if let Some(explicit) = self.target_isolation_class {
            return Some(explicit);
        }
        if has_tenant_scope || self.per_tenant_dedicated_vms {
            return Some(mabox_core::IsolationClass::Container);
        }
        if self.node_gpus > 0 {
            return Some(mabox_core::IsolationClass::UserKernel);
        }
        None
    }
}

impl Default for AutoscalerPolicy {
    fn default() -> Self {
        Self {
            min_nodes: 0,
            max_nodes: 16,
            node_vcpu: DEFAULT_NODE_VCPU,
            node_memory_mib: DEFAULT_NODE_MEMORY_MIB,
            node_gpus: 0,
            idle_cooldown_ms: DEFAULT_IDLE_COOLDOWN_MS,
            burst_idle_cooldown_ms: None,
            headroom_vcpu: 0,
            headroom_memory_mib: 0,
            headroom_gpus: 0,
            enable_defrag: true,
            scale_up_utilization_pct: DEFAULT_SCALE_UP_UTILIZATION_PCT,
            scale_down_hysteresis_pct: DEFAULT_SCALE_DOWN_HYSTERESIS_PCT,
            oversubscription_mode: OversubscriptionMode::MildSponge,
            scale_up_on_overcommit: true,
            enable_rebalance: true,
            max_host_memory_used_pct: DEFAULT_MAX_HOST_MEMORY_USED_PCT,
            max_host_cpu_used_pct: DEFAULT_MAX_HOST_CPU_USED_PCT,
            pool: None,
            disable_rebalance_pools: BTreeSet::new(),
            disable_defrag_pools: BTreeSet::new(),
            per_tenant_dedicated_vms: false,
            target_isolation_class: None,
        }
    }
}

/// A cloud worker VM managed by a [`CloudWorkerDriver`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudWorkerInstance {
    pub name: String,
    pub zone: String,
    pub machine_type: String,
    pub spot: bool,
    pub created_unix_ms: u64,
    /// Optional single-tenant exclusive lock pinned to this VM (ADR-016).
    /// Decoded from GCE labels/metadata or HTTP driver JSON so booting VMs are
    /// accounted strictly to their owner tenant before their first heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_tenant_scope: Option<String>,
}

/// Concrete worker VM provisioning request emitted by the autoscaler.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProvisionRequest {
    pub name: String,
    #[serde(default)]
    pub role: ScaleUpRole,
    /// Optional single-tenant exclusive lock (`MABOX_TRUSTED_TENANT_SCOPE=<tenant>`)
    /// for per-tenant dedicated Cloud VM + L1 `crun` pools (ADR-016).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_tenant_scope: Option<String>,
    /// Optional target isolation tier hint (`micro_vm`, `user_kernel`, `container`, `isolate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_class: Option<mabox_core::IsolationClass>,
}

/// Formats a GCE/DNS-safe worker instance name (<= 63 chars) incorporating the
/// tenant slug when provisioning a dedicated single-tenant VM (ADR-016).
#[must_use]
pub fn format_provision_instance_name(
    prefix: &str,
    role: ScaleUpRole,
    trusted_tenant_scope: Option<&str>,
    timestamp_secs: u64,
    idx: usize,
) -> String {
    let raw = if let Some(tenant) = trusted_tenant_scope
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let slug = sanitize_gce_dns_label(tenant, 18);
        format!("{prefix}-t-{slug}-{timestamp_secs}-{idx}")
    } else {
        format!("{prefix}-{}-{timestamp_secs}-{idx}", role.as_str())
    };
    sanitize_gce_dns_label(&raw, 63)
}

fn sanitize_gce_dns_label(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_dash = false;
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() || !out.as_bytes()[0].is_ascii_lowercase() {
        out.insert(0, 'w');
        out.truncate(max_len);
    }
    out
}

fn sanitize_gce_label_value(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Backend-neutral cloud VM driver used by the worker autoscaler.
pub trait CloudWorkerDriver: Send + Sync {
    /// Lists active or provisioning worker VMs managed by this driver.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when listing fails.
    fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String>;

    /// Creates one new worker VM with the requested instance name.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when creation fails or config is invalid.
    fn create_instance(&self, name: &str) -> Result<CloudWorkerInstance, String>;

    /// Creates one new worker VM tagged for `role` (`Seed` vs `Burst`).
    ///
    /// Defaults to [`Self::create_instance`] for single-tier drivers.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when creation fails or config is invalid.
    fn create_instance_with_role(
        &self,
        name: &str,
        _role: ScaleUpRole,
    ) -> Result<CloudWorkerInstance, String> {
        self.create_instance(name)
    }

    /// Creates a batch of `(name, role)` worker VMs concurrently.
    ///
    /// Default implementation fans out [`Self::create_instance_with_role`] across
    /// scoped OS threads without locks; cloud drivers such as [`GceWorkerDriver`]
    /// override this to issue a single native `instances/bulkInsert` REST call.
    ///
    /// # Errors
    ///
    /// Returns the first creation error encountered across the batch.
    fn create_instances_batch(
        &self,
        requests: &[(String, ScaleUpRole)],
    ) -> Result<Vec<CloudWorkerInstance>, String>
    where
        Self: Sized,
    {
        default_create_instances_batch(self, requests)
    }

    /// Object-safe dynamic dispatch batch creation helper used via `&dyn CloudWorkerDriver`.
    ///
    /// # Errors
    ///
    /// Returns the first creation error encountered across the batch.
    fn create_instances_batch_dyn(
        &self,
        requests: &[(String, ScaleUpRole)],
    ) -> Result<Vec<CloudWorkerInstance>, String> {
        default_create_instances_batch(self, requests)
    }

    /// Creates one worker VM for a rich [`ProvisionRequest`] (including optional
    /// per-tenant exclusive lock `trusted_tenant_scope` and `isolation_class`).
    ///
    /// Defaults to [`Self::create_instance_with_role`] for drivers that do not
    /// require per-instance tenant metadata.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when creation fails or config is invalid.
    fn create_instance_for_request(
        &self,
        request: &ProvisionRequest,
    ) -> Result<CloudWorkerInstance, String> {
        let mut created = self.create_instance_with_role(&request.name, request.role)?;
        if created.trusted_tenant_scope.is_none() {
            created
                .trusted_tenant_scope
                .clone_from(&request.trusted_tenant_scope);
        }
        Ok(created)
    }

    /// Object-safe dynamic dispatch batch creation helper for [`ProvisionRequest`]s
    /// (supporting per-tenant dedicated Cloud VMs with `trusted_tenant_scope`).
    ///
    /// # Errors
    ///
    /// Returns the first creation error encountered across the batch.
    fn create_instances_for_requests_dyn(
        &self,
        requests: &[ProvisionRequest],
    ) -> Result<Vec<CloudWorkerInstance>, String> {
        default_create_instances_for_requests(self, requests)
    }

    /// Deletes one idle worker VM by name.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when deletion fails.
    fn delete_instance(&self, name: &str) -> Result<(), String>;
}

/// Output of one deterministic reconciliation cycle.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoscalerDecision {
    pub scale_up_count: usize,
    #[serde(default)]
    pub scale_up_roles: Vec<ScaleUpRole>,
    /// Optional per-instance tenant scope locks parallel to `scale_up_roles`
    /// when `AutoscalerPolicy::per_tenant_dedicated_vms` is active (ADR-016).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scale_up_tenants: Vec<Option<String>>,
    pub scale_down_nodes: Vec<String>,
    /// Trigger smooth rebalance evacuation (`/v1/nodes/rebalance`) whenever
    /// any node is overcommitted, pressured, preempting, or draining back from
    /// a hybrid fast-boot spillover tier.
    #[serde(default)]
    pub trigger_rebalance: bool,
    /// Optional cross-pool rebalance destination when draining a temporary
    /// fast-boot spillover pool back onto its primary bare-metal/high-density
    /// pool via [`HybridTierPolicy`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebalance_target_pool: Option<String>,
    pub trigger_defrag: bool,
    /// Active target release identifier when scaling up for a progressive rollout (ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_release_id: Option<String>,
    pub reason: String,
}

/// Durable, lock-free distributed lease and idle-cooldown state shared across
/// stateless multi-replica control servers (e.g. Cloud Run `minScale: 0`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedAutoscalerState {
    #[serde(default)]
    pub lease_holder: String,
    #[serde(default)]
    pub lease_expires_at_unix_ms: u64,
    #[serde(default)]
    pub idle_since_ms: BTreeMap<String, u64>,
}

/// Summary returned by an embedded control-plane `POST /v1/autoscaler/reconcile` call.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoscalerReconcileReport {
    pub skipped_lease_held: bool,
    pub lease_holder: Option<String>,
    pub dry_run: bool,
    pub decision: AutoscalerDecision,
    pub created_instances: Vec<CloudWorkerInstance>,
    pub deleted_instances: Vec<String>,
    pub rebalance_paused: usize,
    pub rebalance_restored: usize,
    pub defrag_paused: usize,
    pub defrag_restored: usize,
}

/// Stateful, lock-free autoscaler reconciler tracking per-node idle cooldowns.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AutoscalerState {
    idle_since_ms: BTreeMap<String, u64>,
}

const BOOT_GRACE_MS: u64 = 60_000;
type EligibleIdleEntry = (bool, u64, String, u32, u64, u32, u64, u64, u64);

fn instance_name_matches_pool(name: &str, pool: &str) -> bool {
    if pool.is_empty() {
        return false;
    }
    let lower_name = name.to_ascii_lowercase();
    let lower_pool = pool.to_ascii_lowercase();
    lower_name == lower_pool
        || lower_name
            .strip_prefix(&lower_pool)
            .is_some_and(|rest| rest.starts_with('-'))
        || lower_name
            .strip_suffix(&lower_pool)
            .is_some_and(|rest| rest.ends_with('-'))
        || lower_name.contains(&format!("-{lower_pool}-"))
}

fn collect_other_known_pools<'a>(
    control_state: &'a ControlState,
    target_pool: Option<&str>,
) -> HashSet<&'a str> {
    target_pool.map_or_default(|target| {
        let mut pools = HashSet::new();
        for p in control_state
            .nodes
            .iter()
            .map(crate::PersistedNode::pool_id)
            .chain(
                control_state
                    .sandboxes
                    .iter()
                    .map(crate::PersistedSandbox::pool_id),
            )
            .chain(
                control_state
                    .rollouts
                    .iter()
                    .map(|ro| crate::normalize_pool_id(&ro.pool)),
            )
        {
            if p != target && p != "default" {
                pools.insert(p);
            }
        }
        pools
    })
}

impl AutoscalerState {
    /// Creates an empty autoscaler state with no tracked idle timestamps.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores an autoscaler state from durably persisted per-node idle timestamps.
    #[must_use]
    pub const fn from_idle_since(idle_since_ms: BTreeMap<String, u64>) -> Self {
        Self { idle_since_ms }
    }

    /// Consumes this autoscaler state and returns its updated per-node idle timestamps.
    #[must_use]
    pub fn into_idle_since(self) -> BTreeMap<String, u64> {
        self.idle_since_ms
    }

    /// Returns the currently tracked idle start timestamps keyed by instance name.
    #[must_use]
    pub const fn idle_since_ms(&self) -> &BTreeMap<String, u64> {
        &self.idle_since_ms
    }

    /// Reconciles observed cluster state and cloud VM inventory into a concrete
    /// scale-up, smooth rebalance, defragmentation, or scale-down decision.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn reconcile(
        &mut self,
        policy: &AutoscalerPolicy,
        control_state: &ControlState,
        instances: &[CloudWorkerInstance],
        now_unix_ms: u64,
    ) -> AutoscalerDecision {
        if policy.per_tenant_dedicated_vms {
            return self.reconcile_per_tenant(policy, control_state, instances, now_unix_ms);
        }

        let target_pool = policy.pool.as_deref().map(crate::normalize_pool_id);
        let all_node_pools: HashMap<&str, &str> = control_state
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.pool_id()))
            .collect();
        let other_known_pools = collect_other_known_pools(control_state, target_pool);
        // Exclude cloud instances that belong to a DIFFERENT pool in `control_state`
        // (including unregistered booting VMs whose name/zone identifies another pool)
        // so one pool's autoscaler never deletes or counts another pool's VMs.
        let pool_instances: Vec<&CloudWorkerInstance> = instances
            .iter()
            .filter(|inst| {
                target_pool.is_none_or(|p| {
                    if let Some(node_pool) = all_node_pools.get(inst.name.as_str()) {
                        return *node_pool == p;
                    }
                    if instance_name_matches_pool(&inst.name, p) {
                        return true;
                    }
                    !other_known_pools.iter().any(|other| {
                        instance_name_matches_pool(&inst.name, other)
                            || crate::normalize_pool_id(&inst.zone) == *other
                    })
                })
            })
            .collect();
        let instance_names: HashSet<&str> = pool_instances
            .iter()
            .map(|inst| inst.name.as_str())
            .collect();
        // Filter `control_state.node_capacities()` to live cloud instances in `target_pool`
        // so ghost rows of already-deleted/dead VMs never inflate spare capacity,
        // `preempting_count`, or phantom rebalance targets.
        let capacities: Vec<NodeCapacityView> = control_state
            .node_capacities()
            .into_iter()
            .filter(|node| {
                target_pool.is_none_or(|p| node.pool == p)
                    && instance_names.contains(node.id.as_str())
            })
            .collect();
        let node_map: HashMap<&str, &NodeCapacityView> = capacities
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();
        // Nodes owning in-flight `Creating`/`Running`/`Stopping`/`Dormant` sandboxes or
        // non-checkpointed `Paused` sandboxes must never be scaled down.
        let protected_nodes: HashSet<&str> = control_state
            .sandboxes
            .iter()
            .filter_map(|sb| {
                let assigned = sb.assigned_node.as_deref()?;
                let live_or_unbacked = matches!(
                    sb.observed,
                    SandboxStateWire::Creating
                        | SandboxStateWire::Running
                        | SandboxStateWire::Stopping
                        | SandboxStateWire::Dormant
                ) || (sb.observed == SandboxStateWire::Paused
                    && sb.checkpoint.is_none());
                live_or_unbacked.then_some(assigned)
            })
            .collect();

        // Pending unassigned sandboxes awaiting node placement (filtered to target pool).
        let pending_sandboxes: Vec<(u32, u64, u32)> = control_state
            .sandboxes
            .iter()
            .filter(|sb| {
                sb.observed == SandboxStateWire::Creating
                    && sb.assigned_node.is_none()
                    && target_pool.is_none_or(|p| sb.pool_id() == p)
            })
            .map(|sb| {
                (
                    u32::from(sb.spec.vcpu_count),
                    u64::from(sb.spec.memory_mib),
                    u32::from(sb.policy.gpu_count),
                )
            })
            .collect();
        let pending_count = pending_sandboxes.len();
        let pending_cpu: u64 = pending_sandboxes
            .iter()
            .map(|(c, _, _)| u64::from(*c))
            .sum();
        let pending_mem: u64 = pending_sandboxes.iter().map(|(_, m, _)| *m).sum();
        let pending_gpus: u64 = pending_sandboxes
            .iter()
            .map(|(_, _, g)| u64::from(*g))
            .sum();

        let mut spare_cpu: u64 = 0;
        let mut spare_mem: u64 = 0;
        let mut spare_gpus: u64 = 0;
        let mut comfort_spare_cpu: u64 = 0;
        let mut comfort_spare_mem: u64 = 0;
        let mut total_physical_cpu: u64 = 0;
        let mut total_physical_mem: u64 = 0;
        let mut total_effective_cpu: u64 = 0;
        let mut total_effective_mem: u64 = 0;
        let mut total_capacity_gpus: u64 = 0;
        let mut total_allocated_cpu: u64 = 0;
        let mut total_allocated_mem: u64 = 0;
        let mut total_allocated_gpus: u64 = 0;
        let mut overflow_cpu: u64 = 0;
        let mut overflow_mem: u64 = 0;
        let mut preempting_cpu: u64 = 0;
        let mut preempting_mem: u64 = 0;
        let mut preempting_gpus: u64 = 0;
        let mut preempting_count: usize = 0;
        let mut overcommitted_count: usize = 0;
        let mut pressure_count: usize = 0;
        let mut empty_cool_nodes: usize = 0;
        let mut booting_count: usize = 0;
        let mut total_active_sandboxes: u64 = 0;
        let mut sim_slots: Vec<(u32, u64, u32)> = Vec::new();

        for node in &capacities {
            total_active_sandboxes = total_active_sandboxes.saturating_add(node.active_sandboxes);

            if node.preempting {
                preempting_count += 1;
                preempting_cpu = preempting_cpu.saturating_add(u64::from(node.allocated_cpu));
                preempting_mem = preempting_mem.saturating_add(node.allocated_memory_mib);
                preempting_gpus = preempting_gpus.saturating_add(u64::from(node.allocated_gpus));
                continue;
            }
            if node.overcommitted {
                overcommitted_count += 1;
                overflow_cpu = overflow_cpu.saturating_add(u64::from(
                    node.allocated_cpu.saturating_sub(node.physical_cpu),
                ));
                overflow_mem = overflow_mem.saturating_add(
                    node.allocated_memory_mib
                        .saturating_sub(node.physical_memory_mib),
                );
            }
            let under_mem_pressure = policy.max_host_memory_used_pct > 0
                && node.host_memory_used_pct >= policy.max_host_memory_used_pct;
            let under_cpu_pressure = policy.max_host_cpu_used_pct > 0
                && node.host_cpu_used_pct >= policy.max_host_cpu_used_pct;
            if under_mem_pressure || under_cpu_pressure {
                pressure_count += 1;
            } else if node.schedulable && node.active_sandboxes == 0 {
                empty_cool_nodes += 1;
            }
            if node.schedulable {
                // Only count schedulable nodes in the watermark numerator so Cordoned,
                // Draining, Drained, or preempting nodes (excluded from denominator) never
                // inflate fleet utilization past the watermark and cause runaway scale-up.
                total_allocated_cpu =
                    total_allocated_cpu.saturating_add(u64::from(node.allocated_cpu));
                total_allocated_mem = total_allocated_mem.saturating_add(node.allocated_memory_mib);
                total_allocated_gpus =
                    total_allocated_gpus.saturating_add(u64::from(node.allocated_gpus));
                spare_cpu = spare_cpu.saturating_add(u64::from(node.available_cpu));
                spare_mem = spare_mem.saturating_add(node.available_memory_mib);
                spare_gpus = spare_gpus.saturating_add(u64::from(node.available_gpus));
                total_physical_cpu =
                    total_physical_cpu.saturating_add(u64::from(node.physical_cpu));
                total_physical_mem = total_physical_mem.saturating_add(node.physical_memory_mib);
                total_effective_cpu =
                    total_effective_cpu.saturating_add(u64::from(node.capacity_cpu));
                total_effective_mem = total_effective_mem.saturating_add(node.capacity_memory_mib);
                total_capacity_gpus =
                    total_capacity_gpus.saturating_add(u64::from(node.capacity_gpus));
                let node_comfort_cpu = node.physical_cpu.saturating_sub(node.allocated_cpu);
                let node_comfort_mem = node
                    .physical_memory_mib
                    .saturating_sub(node.allocated_memory_mib);
                comfort_spare_cpu = comfort_spare_cpu.saturating_add(u64::from(node_comfort_cpu));
                comfort_spare_mem = comfort_spare_mem.saturating_add(node_comfort_mem);
                sim_slots.push((
                    node.available_cpu,
                    node.available_memory_mib,
                    node.available_gpus,
                ));
            }
        }
        // Prune idle/first-seen tracker entries for instances that no longer exist.
        self.idle_since_ms
            .retain(|name, _| instance_names.contains(name.as_str()));

        let mut stuck_booting_nodes: HashSet<&str> = HashSet::new();
        for inst in &pool_instances {
            if !node_map.contains_key(inst.name.as_str()) {
                let first_seen_ms = if inst.created_unix_ms > 0 {
                    inst.created_unix_ms
                } else {
                    *self
                        .idle_since_ms
                        .entry(inst.name.clone())
                        .or_insert(now_unix_ms)
                };
                if mabox_core::fsm::rollout::evaluate_booting_vm_grace(
                    inst.created_unix_ms,
                    first_seen_ms,
                    now_unix_ms,
                    BOOT_GRACE_MS,
                ) == mabox_core::fsm::rollout::BootingVmGrace::StuckPastGrace
                {
                    // Broken booting VM exceeded boot grace without ever registering a
                    // heartbeat: stop counting it as phantom spare capacity so autoscaling
                    // can replace and terminate it instead of deadlocking.
                    stuck_booting_nodes.insert(inst.name.as_str());
                } else {
                    booting_count += 1;
                    spare_cpu = spare_cpu.saturating_add(u64::from(policy.node_vcpu));
                    spare_mem = spare_mem.saturating_add(policy.node_memory_mib);
                    spare_gpus = spare_gpus.saturating_add(u64::from(policy.node_gpus));
                    total_physical_cpu =
                        total_physical_cpu.saturating_add(u64::from(policy.node_vcpu));
                    total_physical_mem = total_physical_mem.saturating_add(policy.node_memory_mib);
                    total_effective_cpu =
                        total_effective_cpu.saturating_add(u64::from(policy.node_vcpu));
                    total_effective_mem =
                        total_effective_mem.saturating_add(policy.node_memory_mib);
                    total_capacity_gpus =
                        total_capacity_gpus.saturating_add(u64::from(policy.node_gpus));
                    comfort_spare_cpu =
                        comfort_spare_cpu.saturating_add(u64::from(policy.node_vcpu));
                    comfort_spare_mem = comfort_spare_mem.saturating_add(policy.node_memory_mib);
                    sim_slots.push((policy.node_vcpu, policy.node_memory_mib, policy.node_gpus));
                }
            }
        }

        // Simulate bin-packing pending sandboxes onto existing slots to catch
        // fragmentation and GPU slot exhaustion where CPU/RAM headroom exists
        // but no single worker has contiguous CPU/RAM/GPU capacity.
        // Guard against oversized unschedulable sandboxes exceeding a single
        // unit worker VM's `(node_vcpu, node_memory_mib, node_gpus)` so they
        // never trigger runaway scale-up to `max_nodes` (INV-S42).
        let unit_vcpu = policy.node_vcpu.max(1);
        let single_node_mem = policy.node_memory_mib.max(1);
        let mut unfit_count: usize = 0;
        let mut unfit_cpu: u64 = 0;
        let mut unfit_mem: u64 = 0;
        let mut unfit_gpus: u64 = 0;
        let mut oversized_pending_cpu: u64 = 0;
        let mut oversized_pending_mem: u64 = 0;
        let mut oversized_pending_gpus: u64 = 0;
        let mut schedulable_pending_count: usize = 0;
        for &(need_cpu, need_mem, need_gpu) in &pending_sandboxes {
            if let Some((slot_idx, _)) = sim_slots
                .iter()
                .enumerate()
                .filter(|(_, (avail_cpu, avail_mem, avail_gpu))| {
                    *avail_cpu >= need_cpu && *avail_mem >= need_mem && *avail_gpu >= need_gpu
                })
                .min_by_key(|(_, (avail_cpu, avail_mem, avail_gpu))| {
                    (*avail_gpu, *avail_mem, *avail_cpu)
                })
            {
                sim_slots[slot_idx].0 = sim_slots[slot_idx].0.saturating_sub(need_cpu);
                sim_slots[slot_idx].1 = sim_slots[slot_idx].1.saturating_sub(need_mem);
                sim_slots[slot_idx].2 = sim_slots[slot_idx].2.saturating_sub(need_gpu);
                schedulable_pending_count += 1;
            } else if mabox_core::fsm::autoscaler::is_sandbox_schedulable_on_unit_node(
                need_cpu,
                need_mem,
                need_gpu,
                unit_vcpu,
                single_node_mem,
                policy.node_gpus,
            ) {
                schedulable_pending_count += 1;
                unfit_count += 1;
                unfit_cpu = unfit_cpu.saturating_add(u64::from(need_cpu));
                unfit_mem = unfit_mem.saturating_add(need_mem);
                unfit_gpus = unfit_gpus.saturating_add(u64::from(need_gpu));
            } else {
                oversized_pending_cpu = oversized_pending_cpu.saturating_add(u64::from(need_cpu));
                oversized_pending_mem = oversized_pending_mem.saturating_add(need_mem);
                oversized_pending_gpus = oversized_pending_gpus.saturating_add(u64::from(need_gpu));
            }
        }
        let schedulable_pending_cpu = pending_cpu.saturating_sub(oversized_pending_cpu);
        let schedulable_pending_mem = pending_mem.saturating_sub(oversized_pending_mem);
        let schedulable_pending_gpus = pending_gpus.saturating_sub(oversized_pending_gpus);

        let current_count = pool_instances.len();
        let healthy_instance_count = current_count
            .saturating_sub(preempting_count)
            .saturating_sub(stuck_booting_nodes.len());

        // Release-aware Surge-and-Drain (ADR-012): when a SurgeAndDrain rollout
        // is actively running on this pool (CanaryWorker / WorkerWaves), ensure
        // at least `rollout.max_surge` v_new (or booting) workers exist before
        // draining v_old — including rotating a min_nodes=1 warm seed (1 -> 2 -> 1)!
        let active_rollout = control_state.rollouts.iter().find(|r| {
            r.status == crate::RolloutStatus::Running
                && r.effective_strategy == crate::RolloutStrategy::SurgeAndDrain
                && matches!(
                    r.phase,
                    crate::RolloutPhase::CanaryWorker | crate::RolloutPhase::WorkerWaves
                )
                && target_pool.is_none_or(|p| crate::normalize_pool_id(&r.pool) == p)
        });
        let (rollout_surge_needed, target_release_id, effective_max_nodes) =
            if let Some(ro) = active_rollout {
                let v_new_ready = capacities
                    .iter()
                    .filter(|n| {
                        n.release_id == ro.target_release_id
                            && n.lifecycle_state == crate::NodeLifecycleState::Active
                            && !n.preempting
                    })
                    .count();
                let v_new_plus_booting = v_new_ready.saturating_add(booting_count);
                let desired_new = ro.max_surge.max(1).max(policy.min_nodes);
                let surge = desired_new.saturating_sub(v_new_plus_booting);
                let max_with_surge = policy.max_nodes.saturating_add(ro.max_surge.max(1));
                (surge, Some(ro.target_release_id.clone()), max_with_surge)
            } else {
                (0, None, policy.max_nodes)
            };

        let max_additional = effective_max_nodes.saturating_sub(current_count);
        let min_deficit = policy.min_nodes.saturating_sub(healthy_instance_count);

        let has_active_demand = schedulable_pending_count > 0 || total_active_sandboxes > 0;
        let required_cpu = if has_active_demand {
            schedulable_pending_cpu.saturating_add(u64::from(policy.headroom_vcpu))
        } else {
            0
        };
        let required_mem = if has_active_demand {
            schedulable_pending_mem.saturating_add(policy.headroom_memory_mib)
        } else {
            0
        };
        let required_gpus = if has_active_demand {
            schedulable_pending_gpus.saturating_add(u64::from(policy.headroom_gpus))
        } else {
            0
        };

        let mut deficit_cpu = required_cpu.saturating_sub(spare_cpu).max(unfit_cpu);
        let mut deficit_mem = required_mem.saturating_sub(spare_mem).max(unfit_mem);
        let mut deficit_gpus = required_gpus.saturating_sub(spare_gpus).max(unfit_gpus);

        let high_density = policy.is_high_density();

        // Mild overcommit sponge absorption: in MildSponge/Strict mode, if active nodes
        // spilled past 1:1 physical capacity and healthy/booting comfort-zone headroom
        // cannot absorb the overflow, proactively scale up so rebalance can shed excess
        // back to 1:1. In HighDensity mode, steady-state oversubscription is intentional
        // and scaling is governed by effective capacity and real physical RAM pressure.
        let sponge_cpu_deficit = if !high_density && overcommitted_count > 0 {
            overflow_cpu.saturating_sub(comfort_spare_cpu)
        } else {
            0
        };
        let sponge_mem_deficit = if !high_density && overcommitted_count > 0 {
            overflow_mem.saturating_sub(comfort_spare_mem)
        } else {
            0
        };

        // Spot preemption replacement: ensure healthy/booting capacity can absorb
        // every sandbox currently on preempting hosts.
        let preempt_target_cpu = if high_density {
            spare_cpu
        } else {
            comfort_spare_cpu
        };
        let preempt_target_mem = if high_density {
            spare_mem
        } else {
            comfort_spare_mem
        };
        let preempt_cpu_deficit = preempting_cpu.saturating_sub(preempt_target_cpu);
        let preempt_mem_deficit = preempting_mem.saturating_sub(preempt_target_mem);
        let preempt_accel_deficit = preempting_gpus.saturating_sub(spare_gpus);

        deficit_cpu = deficit_cpu.max(sponge_cpu_deficit).max(preempt_cpu_deficit);
        deficit_mem = deficit_mem.max(sponge_mem_deficit).max(preempt_mem_deficit);
        deficit_gpus = deficit_gpus.max(preempt_accel_deficit);

        let node_vcpu = u64::from(policy.node_vcpu.max(1));
        let node_mem = policy.node_memory_mib.max(1);
        let cpu_nodes = usize::try_from(deficit_cpu.div_ceil(node_vcpu)).unwrap_or(usize::MAX);
        let mem_nodes = usize::try_from(deficit_mem.div_ceil(node_mem)).unwrap_or(usize::MAX);
        let gpu_nodes = if deficit_gpus > 0 {
            let per_node = u64::from(policy.node_gpus.max(1));
            usize::try_from(deficit_gpus.div_ceil(per_node)).unwrap_or(usize::MAX)
        } else {
            0
        };
        let mut demand_nodes = if unfit_count > 0 {
            cpu_nodes.max(mem_nodes).max(gpu_nodes).max(1)
        } else {
            cpu_nodes.max(mem_nodes).max(gpu_nodes)
        };

        // Proactive watermark scaling: evaluate against effective advertised capacity in
        // HighDensity mode (plus live physical RAM pressure) or physical capacity in
        // Strict/MildSponge modes, plus GPU slot saturation when GPUs are present.
        let (watermark_denom_cpu, watermark_denom_mem) = if high_density {
            (total_effective_cpu, total_effective_mem)
        } else {
            (total_physical_cpu, total_physical_mem)
        };
        let mut watermark_triggered = false;
        if demand_nodes == 0 && booting_count == 0 && has_active_demand {
            let utilization_hit = policy.scale_up_utilization_pct > 0 && {
                let watermark = u128::from(policy.scale_up_utilization_pct);
                let cpu_mem_hit = watermark_denom_cpu > 0 && watermark_denom_mem > 0 && {
                    let cpu_pct =
                        (u128::from(total_allocated_cpu) * 100) / u128::from(watermark_denom_cpu);
                    let mem_pct =
                        (u128::from(total_allocated_mem) * 100) / u128::from(watermark_denom_mem);
                    cpu_pct >= watermark || mem_pct >= watermark
                };
                let gpu_hit = total_capacity_gpus > 0 && {
                    let gpu_pct =
                        (u128::from(total_allocated_gpus) * 100) / u128::from(total_capacity_gpus);
                    gpu_pct >= watermark
                };
                cpu_mem_hit || gpu_hit
            };
            // Evaluate physical host pressure independently of `watermark_denom`
            // (preventing deadlock when all hosts soft-cordon to capacity 0) while
            // capping pressure-only scale-up once enough empty cool peers already exist
            // (`empty_cool_nodes < pressure_count`, INV-S42).
            let pressure_needs_capacity = mabox_core::fsm::autoscaler::pressure_requires_scale_up(
                pressure_count,
                empty_cool_nodes,
            );
            if utilization_hit || pressure_needs_capacity {
                demand_nodes = 1;
                watermark_triggered = true;
            }
        }

        let scale_up_count = min_deficit
            .max(demand_nodes)
            .max(rollout_surge_needed)
            .min(max_additional);
        let seed_slots = min_deficit.min(scale_up_count);
        let mut scale_up_roles = Vec::with_capacity(scale_up_count);
        for idx in 0..scale_up_count {
            if idx < seed_slots {
                scale_up_roles.push(ScaleUpRole::Seed);
            } else {
                scale_up_roles.push(ScaleUpRole::Burst);
            }
        }

        // Build a live-only pool-filtered projection of `control_state` so rebalance
        // and defrag planning never treat ghost deleted VMs or other pools as targets.
        let mut live_state = control_state.clone();
        live_state.nodes.retain(|node| {
            instance_names.contains(node.id.as_str())
                && target_pool.is_none_or(|p| node.pool_id() == p)
        });
        let rebalance_cfg = RebalanceConfig {
            max_host_memory_used_pct: policy.max_host_memory_used_pct,
            max_host_cpu_used_pct: policy.max_host_cpu_used_pct,
            max_heartbeat_age_ms: 0,
            now_unix_ms,
            evacuate_overcommitted: policy.should_evacuate_overcommitted(),
            ..RebalanceConfig::default()
        };
        let rebalance_enabled = target_pool.map_or(policy.enable_rebalance, |p| {
            policy.rebalance_enabled_for_pool(p)
        });
        let trigger_rebalance = if rebalance_enabled {
            let mut rebalance_state = live_state.clone();
            rebalance_state
                .nodes
                .retain(|node| policy.rebalance_enabled_for_pool(node.pool_id()));
            let has_pending_migration_restores = rebalance_state
                .pending_defrag_restores_filtered(now_unix_ms, 0, target_pool)
                .is_ok_and(|restores| {
                    restores.iter().any(|r| {
                        rebalance_state
                            .nodes
                            .iter()
                            .any(|n| n.id == r.target_node.as_str())
                    })
                });
            !rebalance_state.plan_rebalance(&rebalance_cfg).is_empty()
                || has_pending_migration_restores
        } else {
            false
        };

        let blocks_consolidation = (!high_density && overcommitted_count > 0) || pressure_count > 0;

        // Update idle cooldown timers for every cloud worker instance.
        // Also collect immediately-terminable `Drained` nodes (ADR-012) which
        // bypass idle cooldown once empty so Track B rotation retires v_old fast,
        // and stuck unregistered booting VMs past `BOOT_GRACE_MS`.
        // Tuple: (is_seed_like, idle_since, name, avail_cpu, avail_mem, avail_gpus, denom_cpu, denom_mem, cap_gpus)
        let mut eligible_idle: Vec<EligibleIdleEntry> = Vec::new();
        let mut immediately_drained: Vec<String> = Vec::new();
        let mut stuck_booting_to_terminate: Vec<String> = Vec::new();
        for inst in &pool_instances {
            let node_view = node_map.get(inst.name.as_str()).copied();
            let is_booting = node_view.is_none();
            let is_drained_and_empty = node_view.is_some_and(|node| {
                node.lifecycle_state == crate::NodeLifecycleState::Drained
                    && node.active_sandboxes == 0
            });
            let (
                active_sandboxes,
                avail_cpu,
                avail_mem,
                avail_gpus,
                node_denom_cpu,
                node_denom_mem,
                node_cap_gpus,
                is_preempting,
            ) = node_view.map_or_else(
                || {
                    (
                        0,
                        policy.node_vcpu,
                        policy.node_memory_mib,
                        policy.node_gpus,
                        u64::from(policy.node_vcpu),
                        policy.node_memory_mib,
                        u64::from(policy.node_gpus),
                        false,
                    )
                },
                |node| {
                    let denom_cpu = if node.schedulable {
                        if high_density {
                            u64::from(node.capacity_cpu)
                        } else {
                            u64::from(node.physical_cpu)
                        }
                    } else {
                        0
                    };
                    let denom_mem = if node.schedulable {
                        if high_density {
                            node.capacity_memory_mib
                        } else {
                            node.physical_memory_mib
                        }
                    } else {
                        0
                    };
                    let cap_gpus = if node.schedulable {
                        u64::from(node.capacity_gpus)
                    } else {
                        0
                    };
                    (
                        node.active_sandboxes,
                        if node.schedulable {
                            node.available_cpu
                        } else {
                            0
                        },
                        if node.schedulable {
                            node.available_memory_mib
                        } else {
                            0
                        },
                        if node.schedulable {
                            node.available_gpus
                        } else {
                            0
                        },
                        denom_cpu,
                        denom_mem,
                        cap_gpus,
                        node.preempting,
                    )
                },
            );

            let since_preview = self
                .idle_since_ms
                .get(&inst.name)
                .copied()
                .unwrap_or(now_unix_ms);
            let required_cooldown = policy.cooldown_ms_for_instance(&inst.name);
            let boot_grace_satisfied = !is_booting
                || mabox_core::fsm::rollout::evaluate_booting_vm_grace(
                    inst.created_unix_ms,
                    since_preview,
                    now_unix_ms,
                    BOOT_GRACE_MS,
                ) == mabox_core::fsm::rollout::BootingVmGrace::StuckPastGrace;

            let eval = mabox_core::fsm::rollout::evaluate_node_scale_down(
                mabox_core::fsm::rollout::AutoscalerNodeScaleDownInput {
                    is_booting,
                    is_stuck_booting: stuck_booting_nodes.contains(inst.name.as_str()),
                    is_drained_and_empty,
                    is_protected: protected_nodes.contains(inst.name.as_str()),
                    active_sandboxes,
                    pending_demand: schedulable_pending_count > 0,
                    scaling_up: scale_up_count > 0,
                    trigger_rebalance,
                    blocks_consolidation,
                    is_preempting,
                    idle_elapsed_ms: now_unix_ms.saturating_sub(since_preview),
                    required_cooldown_ms: required_cooldown,
                    boot_grace_satisfied,
                },
            );

            let since = match eval.timer {
                mabox_core::fsm::rollout::IdleTimerAction::StartOrKeep => *self
                    .idle_since_ms
                    .entry(inst.name.clone())
                    .or_insert(now_unix_ms),
                mabox_core::fsm::rollout::IdleTimerAction::KeepExistingOnly => since_preview,
                mabox_core::fsm::rollout::IdleTimerAction::Clear => {
                    self.idle_since_ms.remove(&inst.name);
                    now_unix_ms
                }
            };

            match eval.decision {
                mabox_core::fsm::rollout::AutoscalerNodeScaleDownDecision::ImmediatelyDrained => {
                    immediately_drained.push(inst.name.clone());
                }
                mabox_core::fsm::rollout::AutoscalerNodeScaleDownDecision::StuckBootingReap => {
                    stuck_booting_to_terminate.push(inst.name.clone());
                }
                mabox_core::fsm::rollout::AutoscalerNodeScaleDownDecision::IdleCooldownReady => {
                    // Prefer terminating burst/larger nodes before seed nodes when consolidating.
                    let is_seed_like = inst.name.contains("-seed-");
                    eligible_idle.push((
                        is_seed_like,
                        since,
                        inst.name.clone(),
                        avail_cpu,
                        avail_mem,
                        avail_gpus,
                        node_denom_cpu,
                        node_denom_mem,
                        node_cap_gpus,
                    ));
                }
                mabox_core::fsm::rollout::AutoscalerNodeScaleDownDecision::NotEligible => {}
            }
        }

        // Check whether defragmentation can consolidate sparse nodes when steady.
        let defrag_enabled =
            target_pool.map_or(policy.enable_defrag, |p| policy.defrag_enabled_for_pool(p));
        let trigger_defrag = if scale_up_count == 0
            && !trigger_rebalance
            && !blocks_consolidation
            && preempting_count == 0
            && defrag_enabled
            && current_count > policy.min_nodes
        {
            let mut defrag_state = live_state.clone();
            defrag_state
                .nodes
                .retain(|node| policy.defrag_enabled_for_pool(node.pool_id()));
            let defrag_cfg = DefragConfig {
                max_heartbeat_age_ms: 0,
                now_unix_ms,
                ..DefragConfig::default()
            };
            !defrag_state.plan_defrag(&defrag_cfg).is_empty()
        } else {
            false
        };

        // Select idle, `Drained`, and stuck-booting nodes eligible for scale-down while
        // honoring `min_nodes` and preserving configured headroom.
        let mut scale_down_nodes = Vec::new();
        if !immediately_drained.is_empty() && current_count > policy.min_nodes {
            immediately_drained.sort();
            let max_drained_removable = current_count.saturating_sub(policy.min_nodes);
            for name in immediately_drained.into_iter().take(max_drained_removable) {
                scale_down_nodes.push(name);
            }
        }
        if !stuck_booting_to_terminate.is_empty() {
            stuck_booting_to_terminate.sort();
            if schedulable_pending_count > 0 {
                // Always reclaim dead booting VMs blocking pending sandboxes so the
                // autoscaler cannot deadlock even at `max_nodes == current_count`.
                for name in stuck_booting_to_terminate {
                    if !scale_down_nodes.contains(&name) {
                        scale_down_nodes.push(name);
                    }
                }
            } else {
                let max_stuck_removable = current_count
                    .saturating_sub(policy.min_nodes)
                    .saturating_sub(scale_down_nodes.len());
                for name in stuck_booting_to_terminate
                    .into_iter()
                    .take(max_stuck_removable)
                {
                    if !scale_down_nodes.contains(&name) {
                        scale_down_nodes.push(name);
                    }
                }
            }
        }
        if scale_up_count == 0
            && !trigger_rebalance
            && !blocks_consolidation
            && preempting_count == 0
            && schedulable_pending_count == 0
            && current_count.saturating_sub(scale_down_nodes.len()) > policy.min_nodes
        {
            // Non-seed (burst) nodes first (false < true), then oldest idle first.
            eligible_idle.sort_by(|left, right| {
                left.0
                    .cmp(&right.0)
                    .then_with(|| left.1.cmp(&right.1))
                    .then_with(|| left.2.cmp(&right.2))
            });
            let max_removable = current_count.saturating_sub(policy.min_nodes);
            let mut remaining_spare_cpu = spare_cpu;
            let mut remaining_spare_mem = spare_mem;
            let mut remaining_spare_gpus = spare_gpus;
            let mut remaining_denom_cpu = watermark_denom_cpu;
            let mut remaining_denom_mem = watermark_denom_mem;
            let mut remaining_cap_gpus = total_capacity_gpus;

            for (
                _,
                _,
                name,
                node_avail_cpu,
                node_avail_mem,
                node_avail_gpus,
                node_denom_cpu,
                node_denom_mem,
                node_cap_gpus,
            ) in eligible_idle
            {
                if scale_down_nodes.len() >= max_removable {
                    break;
                }
                let next_spare_cpu = remaining_spare_cpu.saturating_sub(u64::from(node_avail_cpu));
                let next_spare_mem = remaining_spare_mem.saturating_sub(node_avail_mem);
                let next_spare_gpus =
                    remaining_spare_gpus.saturating_sub(u64::from(node_avail_gpus));
                let next_denom_cpu = remaining_denom_cpu.saturating_sub(node_denom_cpu);
                let next_denom_mem = remaining_denom_mem.saturating_sub(node_denom_mem);
                let next_cap_gpus = remaining_cap_gpus.saturating_sub(node_cap_gpus);
                if total_active_sandboxes > 0
                    && (next_spare_cpu < u64::from(policy.headroom_vcpu)
                        || next_spare_mem < policy.headroom_memory_mib
                        || next_spare_gpus < u64::from(policy.headroom_gpus)
                        || !mabox_core::fsm::autoscaler::is_post_scale_down_utilization_safe(
                            total_allocated_cpu,
                            next_denom_cpu,
                            policy.scale_up_utilization_pct,
                            policy.scale_down_hysteresis_pct,
                        )
                        || !mabox_core::fsm::autoscaler::is_post_scale_down_utilization_safe(
                            total_allocated_mem,
                            next_denom_mem,
                            policy.scale_up_utilization_pct,
                            policy.scale_down_hysteresis_pct,
                        )
                        || !mabox_core::fsm::autoscaler::is_post_scale_down_utilization_safe(
                            total_allocated_gpus,
                            next_cap_gpus,
                            policy.scale_up_utilization_pct,
                            policy.scale_down_hysteresis_pct,
                        ))
                {
                    continue;
                }
                remaining_spare_cpu = next_spare_cpu;
                remaining_spare_mem = next_spare_mem;
                remaining_spare_gpus = next_spare_gpus;
                remaining_denom_cpu = next_denom_cpu;
                remaining_denom_mem = next_denom_mem;
                remaining_cap_gpus = next_cap_gpus;
                scale_down_nodes.push(name);
            }
        }

        let reason = if scale_up_count > 0 {
            if rollout_surge_needed > 0
                && let Some(rel) = &target_release_id
            {
                format!("scale_up={scale_up_count} for Track B rollout surge target_release={rel}")
            } else if preempting_count > 0 {
                format!(
                    "scale_up={scale_up_count} to replace {preempting_count} preempting node(s){}",
                    if trigger_rebalance {
                        " + rebalance"
                    } else {
                        ""
                    }
                )
            } else if sponge_cpu_deficit > 0 || sponge_mem_deficit > 0 {
                format!(
                    "scale_up={scale_up_count} to shed mild-overcommit sponge overflow (overcommitted_nodes={overcommitted_count}, overflow_cpu={overflow_cpu}, overflow_mem={overflow_mem}){}",
                    if trigger_rebalance {
                        " + rebalance"
                    } else {
                        ""
                    }
                )
            } else if watermark_triggered {
                format!(
                    "scale_up={scale_up_count} proactively at {} utilization watermark {}% (pressure_nodes={pressure_count})",
                    if high_density {
                        "effective"
                    } else {
                        "physical"
                    },
                    policy.scale_up_utilization_pct
                )
            } else if min_deficit >= demand_nodes && min_deficit > 0 {
                format!(
                    "scale_up={scale_up_count} to satisfy min_nodes={} (healthy={healthy_instance_count})",
                    policy.min_nodes
                )
            } else if deficit_gpus > 0 {
                format!(
                    "scale_up={scale_up_count} for GPU demand (pending={pending_count}, unfit_gpus={unfit_gpus}, spare_gpus={spare_gpus}, spare_cpu={spare_cpu}, spare_mem={spare_mem})"
                )
            } else {
                format!(
                    "scale_up={scale_up_count} (pending={pending_count}, unfit={unfit_count}, spare_cpu={spare_cpu}, spare_mem={spare_mem})"
                )
            }
        } else if trigger_rebalance {
            format!(
                "trigger_rebalance to evacuate overflow/pressure/preempting nodes (overcommitted={overcommitted_count}, pressure={pressure_count}, preempting={preempting_count})"
            )
        } else if !scale_down_nodes.is_empty() {
            format!(
                "scale_down={} idle nodes after {}ms cooldown{}",
                scale_down_nodes.len(),
                policy.idle_cooldown_ms,
                if trigger_defrag { " + defrag" } else { "" }
            )
        } else if trigger_defrag {
            "trigger_defrag to consolidate low-utilization nodes".to_owned()
        } else {
            format!(
                "steady (instances={current_count}, active_sandboxes={total_active_sandboxes}, pending={pending_count})"
            )
        };

        AutoscalerDecision {
            scale_up_count,
            scale_up_roles,
            scale_up_tenants: Vec::new(),
            scale_down_nodes,
            trigger_rebalance,
            rebalance_target_pool: None,
            trigger_defrag,
            target_release_id,
            reason,
        }
    }

    /// Per-tenant dedicated Cloud VM reconciliation mode (ADR-016):
    ///
    /// Enforces hard single-tenant VM boundaries for L1 `crun` pools:
    /// 1. Pending sandboxes are strictly binned by `sandbox.tenant`.
    /// 2. Only live nodes or booting VMs pinned to `trusted_tenant_scope == Some(T)`
    ///    count toward tenant `T`'s capacity (zero cross-tenant sharing).
    /// 3. Idle tenant VMs are ALWAYS destroyed on cooldown and NEVER reassigned
    ///    to another tenant — even while other tenants are scaling up.
    #[allow(clippy::too_many_lines)]
    fn reconcile_per_tenant(
        &mut self,
        policy: &AutoscalerPolicy,
        control_state: &ControlState,
        instances: &[CloudWorkerInstance],
        now_unix_ms: u64,
    ) -> AutoscalerDecision {
        let target_pool = policy.pool.as_deref().map(crate::normalize_pool_id);
        let all_node_pools: HashMap<&str, &str> = control_state
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.pool_id()))
            .collect();
        let other_known_pools = collect_other_known_pools(control_state, target_pool);
        let pool_instances: Vec<&CloudWorkerInstance> = instances
            .iter()
            .filter(|inst| {
                target_pool.is_none_or(|p| {
                    if let Some(node_pool) = all_node_pools.get(inst.name.as_str()) {
                        return *node_pool == p;
                    }
                    if instance_name_matches_pool(&inst.name, p) {
                        return true;
                    }
                    !other_known_pools.iter().any(|other| {
                        instance_name_matches_pool(&inst.name, other)
                            || crate::normalize_pool_id(&inst.zone) == *other
                    })
                })
            })
            .collect();
        let instance_names: HashSet<&str> = pool_instances
            .iter()
            .map(|inst| inst.name.as_str())
            .collect();
        let capacities: Vec<NodeCapacityView> = control_state
            .node_capacities()
            .into_iter()
            .filter(|node| {
                target_pool.is_none_or(|p| node.pool == p)
                    && instance_names.contains(node.id.as_str())
            })
            .collect();
        let node_map: HashMap<&str, &NodeCapacityView> = capacities
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();

        let protected_nodes: HashSet<&str> = control_state
            .sandboxes
            .iter()
            .filter_map(|sb| {
                let assigned = sb.assigned_node.as_deref()?;
                let live_or_unbacked = matches!(
                    sb.observed,
                    SandboxStateWire::Creating
                        | SandboxStateWire::Running
                        | SandboxStateWire::Stopping
                        | SandboxStateWire::Dormant
                ) || (sb.observed == SandboxStateWire::Paused
                    && sb.checkpoint.is_none());
                live_or_unbacked.then_some(assigned)
            })
            .collect();

        // Bin pending unassigned sandboxes strictly by tenant.
        let mut pending_by_tenant: BTreeMap<String, Vec<(u32, u64, u32)>> = BTreeMap::new();
        for sb in &control_state.sandboxes {
            if sb.observed == SandboxStateWire::Creating
                && sb.assigned_node.is_none()
                && target_pool.is_none_or(|p| sb.pool_id() == p)
            {
                let tenant = sb.tenant.trim();
                if !tenant.is_empty() {
                    pending_by_tenant
                        .entry(tenant.to_owned())
                        .or_default()
                        .push((
                            u32::from(sb.spec.vcpu_count),
                            u64::from(sb.spec.memory_mib),
                            u32::from(sb.policy.gpu_count),
                        ));
                }
            }
        }

        // Map every live or booting VM to its authoritative owner tenant.
        let mut owner_by_instance: HashMap<&str, Option<&str>> = HashMap::new();
        let mut slots_by_tenant: BTreeMap<&str, Vec<(u32, u64, u32)>> = BTreeMap::new();
        let mut preempting_by_tenant: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
        let mut total_active_sandboxes: u64 = 0;

        for inst in &pool_instances {
            let node_view = node_map.get(inst.name.as_str()).copied();
            let owner = node_view
                .and_then(|n| n.trusted_tenant_scope.as_deref())
                .or(inst.trusted_tenant_scope.as_deref())
                .map(str::trim)
                .filter(|t| !t.is_empty());
            owner_by_instance.insert(inst.name.as_str(), owner);

            match (node_view, owner) {
                (Some(node), Some(tenant)) => {
                    total_active_sandboxes =
                        total_active_sandboxes.saturating_add(node.active_sandboxes);
                    if node.preempting {
                        let entry = preempting_by_tenant.entry(tenant).or_insert((0, 0, 0));
                        entry.0 = entry.0.saturating_add(u64::from(node.allocated_cpu));
                        entry.1 = entry.1.saturating_add(node.allocated_memory_mib);
                        entry.2 = entry.2.saturating_add(u64::from(node.allocated_gpus));
                    } else if node.schedulable {
                        slots_by_tenant.entry(tenant).or_default().push((
                            node.available_cpu,
                            node.available_memory_mib,
                            node.available_gpus,
                        ));
                    }
                }
                (None, Some(tenant)) => {
                    // Booting VM pinned to `tenant`: count its expected capacity ONLY for `tenant`
                    // if it has not exceeded `BOOT_GRACE_MS` without registering a heartbeat.
                    let first_seen_ms = *self
                        .idle_since_ms
                        .entry(inst.name.clone())
                        .or_insert(now_unix_ms);
                    if mabox_core::fsm::rollout::evaluate_booting_vm_grace(
                        inst.created_unix_ms,
                        first_seen_ms,
                        now_unix_ms,
                        BOOT_GRACE_MS,
                    ) != mabox_core::fsm::rollout::BootingVmGrace::StuckPastGrace
                    {
                        slots_by_tenant.entry(tenant).or_default().push((
                            policy.node_vcpu,
                            policy.node_memory_mib,
                            policy.node_gpus,
                        ));
                    }
                }
                (Some(node), None) => {
                    total_active_sandboxes =
                        total_active_sandboxes.saturating_add(node.active_sandboxes);
                }
                (None, None) => {}
            }
        }

        let current_count = pool_instances.len();
        let max_additional = policy.max_nodes.saturating_sub(current_count);
        let node_vcpu = u64::from(policy.node_vcpu.max(1));
        let node_mem = policy.node_memory_mib.max(1);

        let mut candidate_tenants: BTreeSet<String> = pending_by_tenant.keys().cloned().collect();
        for tenant in preempting_by_tenant.keys() {
            candidate_tenants.insert((*tenant).to_owned());
        }

        let mut scale_up_roles = Vec::new();
        let mut scale_up_tenants: Vec<Option<String>> = Vec::new();
        let mut tenants_scaled: Vec<String> = Vec::new();

        for tenant in &candidate_tenants {
            if scale_up_roles.len() >= max_additional {
                break;
            }
            let mut sim_slots = slots_by_tenant
                .get(tenant.as_str())
                .cloned()
                .unwrap_or_default();
            let pending = pending_by_tenant
                .get(tenant.as_str())
                .map_or(&[][..], Vec::as_slice);

            let mut unfit_count: usize = 0;
            let mut unfit_cpu: u64 = 0;
            let mut unfit_mem: u64 = 0;
            let mut unfit_gpus: u64 = 0;
            let unit_vcpu = policy.node_vcpu.max(1);
            let single_node_mem = policy.node_memory_mib.max(1);
            for &(need_cpu, need_mem, need_gpu) in pending {
                if let Some((slot_idx, _)) = sim_slots
                    .iter()
                    .enumerate()
                    .filter(|(_, (avail_cpu, avail_mem, avail_gpu))| {
                        *avail_cpu >= need_cpu && *avail_mem >= need_mem && *avail_gpu >= need_gpu
                    })
                    .min_by_key(|(_, (avail_cpu, avail_mem, avail_gpu))| {
                        (*avail_gpu, *avail_mem, *avail_cpu)
                    })
                {
                    sim_slots[slot_idx].0 = sim_slots[slot_idx].0.saturating_sub(need_cpu);
                    sim_slots[slot_idx].1 = sim_slots[slot_idx].1.saturating_sub(need_mem);
                    sim_slots[slot_idx].2 = sim_slots[slot_idx].2.saturating_sub(need_gpu);
                } else if mabox_core::fsm::autoscaler::is_sandbox_schedulable_on_unit_node(
                    need_cpu,
                    need_mem,
                    need_gpu,
                    unit_vcpu,
                    single_node_mem,
                    policy.node_gpus,
                ) {
                    unfit_count += 1;
                    unfit_cpu = unfit_cpu.saturating_add(u64::from(need_cpu));
                    unfit_mem = unfit_mem.saturating_add(need_mem);
                    unfit_gpus = unfit_gpus.saturating_add(u64::from(need_gpu));
                }
            }

            let spare_cpu: u64 = sim_slots.iter().map(|(c, _, _)| u64::from(*c)).sum();
            let spare_mem: u64 = sim_slots.iter().map(|(_, m, _)| *m).sum();
            let spare_gpus: u64 = sim_slots.iter().map(|(_, _, g)| u64::from(*g)).sum();
            let (preempt_cpu, preempt_mem, preempt_gpus) = preempting_by_tenant
                .get(tenant.as_str())
                .copied()
                .unwrap_or((0, 0, 0));
            let deficit_cpu = unfit_cpu.max(preempt_cpu.saturating_sub(spare_cpu));
            let deficit_mem = unfit_mem.max(preempt_mem.saturating_sub(spare_mem));
            let deficit_gpus = unfit_gpus.max(preempt_gpus.saturating_sub(spare_gpus));

            let cpu_nodes = usize::try_from(deficit_cpu.div_ceil(node_vcpu)).unwrap_or(usize::MAX);
            let mem_nodes = usize::try_from(deficit_mem.div_ceil(node_mem)).unwrap_or(usize::MAX);
            let gpu_nodes = if deficit_gpus > 0 {
                let per_node = u64::from(policy.node_gpus.max(1));
                usize::try_from(deficit_gpus.div_ceil(per_node)).unwrap_or(usize::MAX)
            } else {
                0
            };
            let mut needed = if unfit_count > 0 {
                cpu_nodes.max(mem_nodes).max(gpu_nodes).max(1)
            } else {
                cpu_nodes.max(mem_nodes).max(gpu_nodes)
            };

            let budget = max_additional.saturating_sub(scale_up_roles.len());
            needed = needed.min(budget);
            if needed > 0 {
                tenants_scaled.push(format!("{tenant}x{needed}"));
                for _ in 0..needed {
                    scale_up_roles.push(ScaleUpRole::Burst);
                    scale_up_tenants.push(Some(tenant.clone()));
                }
            }
        }

        // Strict non-reuse scale-to-zero destruction:
        // An idle VM owned by tenant T is terminated after cooldown regardless of
        // whether OTHER tenants have pending sandboxes, because T's VM may NEVER
        // be reassigned to another tenant.
        self.idle_since_ms
            .retain(|name, _| instance_names.contains(name.as_str()));

        let mut eligible_idle: Vec<(u64, String)> = Vec::new();
        let mut immediately_drained: Vec<String> = Vec::new();
        for inst in &pool_instances {
            let node_view = node_map.get(inst.name.as_str()).copied();
            let is_booting = node_view.is_none();
            if let Some(node) = node_view
                && node.lifecycle_state == crate::NodeLifecycleState::Drained
                && node.active_sandboxes == 0
            {
                immediately_drained.push(inst.name.clone());
                self.idle_since_ms.remove(&inst.name);
                continue;
            }
            let (active_sandboxes, is_preempting) =
                node_view.map_or((0, false), |node| (node.active_sandboxes, node.preempting));
            let owner = owner_by_instance.get(inst.name.as_str()).copied().flatten();
            let owner_has_pending = owner.is_some_and(|t| pending_by_tenant.contains_key(t));

            let since_preview = self
                .idle_since_ms
                .get(&inst.name)
                .copied()
                .unwrap_or(now_unix_ms);
            let is_stuck_booting = is_booting
                && mabox_core::fsm::rollout::evaluate_booting_vm_grace(
                    inst.created_unix_ms,
                    since_preview,
                    now_unix_ms,
                    BOOT_GRACE_MS,
                ) == mabox_core::fsm::rollout::BootingVmGrace::StuckPastGrace;
            if is_stuck_booting {
                eligible_idle.push((since_preview, inst.name.clone()));
            } else if active_sandboxes == 0
                && !protected_nodes.contains(inst.name.as_str())
                && !owner_has_pending
                && !is_preempting
            {
                let since = *self
                    .idle_since_ms
                    .entry(inst.name.clone())
                    .or_insert(now_unix_ms);
                let required_cooldown = policy.cooldown_ms_for_instance(&inst.name);
                if !is_booting && now_unix_ms.saturating_sub(since) >= required_cooldown {
                    eligible_idle.push((since, inst.name.clone()));
                }
            } else {
                self.idle_since_ms.remove(&inst.name);
            }
        }

        let mut scale_down_nodes = Vec::new();
        let max_removable = current_count.saturating_sub(policy.min_nodes);
        immediately_drained.sort();
        for name in immediately_drained.into_iter().take(max_removable) {
            scale_down_nodes.push(name);
        }
        eligible_idle.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, name) in eligible_idle {
            if scale_down_nodes.len() >= max_removable {
                break;
            }
            scale_down_nodes.push(name);
        }

        let scale_up_count = scale_up_roles.len();
        let pending_total: usize = pending_by_tenant.values().map(Vec::len).sum();
        let reason = if scale_up_count > 0 && !scale_down_nodes.is_empty() {
            format!(
                "per_tenant_dedicated_vms: scale_up={scale_up_count} ({}) + destroy_idle={}",
                tenants_scaled.join(","),
                scale_down_nodes.len()
            )
        } else if scale_up_count > 0 {
            format!(
                "per_tenant_dedicated_vms: scale_up={scale_up_count} for tenants [{}]",
                tenants_scaled.join(",")
            )
        } else if !scale_down_nodes.is_empty() {
            format!(
                "per_tenant_dedicated_vms: destroy {} idle dedicated tenant VM(s) (strict non-reuse)",
                scale_down_nodes.len()
            )
        } else {
            format!(
                "per_tenant_dedicated_vms steady (instances={current_count}, active_sandboxes={total_active_sandboxes}, pending={pending_total})"
            )
        };

        AutoscalerDecision {
            scale_up_count,
            scale_up_roles,
            scale_up_tenants,
            scale_down_nodes,
            trigger_rebalance: !preempting_by_tenant.is_empty(),
            rebalance_target_pool: None,
            trigger_defrag: false,
            target_release_id: None,
            reason,
        }
    }
}

/// Transport used by [`GceWorkerDriver`] to talk to Google Compute Engine.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GceTransportMode {
    /// Prefer native HTTPS Compute Engine REST API when an `OAuth2` access token
    /// (`MABOX_GCE_ACCESS_TOKEN` or GCP Metadata Server) or custom `compute_api_base`
    /// is available, falling back to the `gcloud` CLI otherwise.
    #[default]
    Auto,
    /// Strictly call the Google Compute Engine REST API over native HTTP/HTTPS
    /// (`mabox_control::http_client`, zero `gcloud` binary required).
    Rest,
    /// Strictly invoke the local `gcloud` CLI subprocess.
    Gcloud,
}

impl GceTransportMode {
    /// Parses a GCE transport mode from configuration text.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error on unrecognized mode names.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Auto);
        };
        if value.eq_ignore_ascii_case("auto") {
            Ok(Self::Auto)
        } else if value.eq_ignore_ascii_case("rest") || value.eq_ignore_ascii_case("http") {
            Ok(Self::Rest)
        } else if value.eq_ignore_ascii_case("gcloud") || value.eq_ignore_ascii_case("cli") {
            Ok(Self::Gcloud)
        } else {
            Err(format!(
                "unsupported GCE transport mode {value:?}; use auto, rest, or gcloud"
            ))
        }
    }
}

/// Configuration for the optional GCE [`CloudWorkerDriver`] adapter (`gcloud`
/// or native Compute Engine REST including `instances/bulkInsert`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct GceWorkerConfig {
    pub project: String,
    pub zone: String,
    /// Burst / default KVM machine type (e.g. `c3-highcpu-22`, `n4d-highcpu-16`, `n4-highcpu-8`).
    pub machine_type: String,
    /// Optional smaller warm-seed KVM machine type (e.g. `c3-highcpu-4`).
    #[serde(default)]
    pub seed_machine_type: Option<String>,
    /// Ordered fallback machine types used if Spot stock is exhausted.
    #[serde(default)]
    pub fallback_machine_types: Vec<String>,
    /// Ordered fallback zones in the same region used if Spot stock is exhausted.
    #[serde(default)]
    pub fallback_zones: Vec<String>,
    /// Fall back from Spot to On-Demand if all Spot attempts encounter stockout.
    #[serde(default = "default_true")]
    pub fallback_to_on_demand: bool,
    pub spot: bool,
    pub startup_script_path: Option<PathBuf>,
    pub instance_prefix: String,
    pub labels: BTreeMap<String, String>,
    pub local_ssd_count: u8,
    /// Optional GCE service account email attached to provisioned workers.
    #[serde(default)]
    pub service_account: Option<String>,
    /// Optional VPC network name.
    #[serde(default)]
    pub network: Option<String>,
    /// Optional VPC subnet name.
    #[serde(default)]
    pub subnet: Option<String>,
    /// Optional pre-baked custom GCE worker image (skips package/artifact downloads).
    #[serde(default)]
    pub image: Option<String>,
    /// Optional OS image family when `image` is unset (e.g. `debian-12`).
    #[serde(default)]
    pub image_family: Option<String>,
    /// Optional OS image project when `image` is unset (e.g. `debian-cloud`).
    #[serde(default)]
    pub image_project: Option<String>,
    /// Optional boot disk size in GiB.
    #[serde(default)]
    pub boot_disk_size_gb: Option<u32>,
    /// Optional boot disk type (e.g. `hyperdisk-balanced` or `pd-balanced`).
    #[serde(default)]
    pub boot_disk_type: Option<String>,
    /// GCE instance metadata key/value attributes.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Use GCE Compute Engine REST `instances/bulkInsert` for batch scale-up
    /// (creates up to 100 VMs in a single API call without invoking `gcloud` serially).
    #[serde(default = "default_true")]
    pub use_bulk_insert: bool,
    /// Omit public IPv4 addresses on worker VMs (zero-public-IP reverse-tunnel mode).
    #[serde(default = "default_true")]
    pub no_external_ip: bool,
    /// Validate configured machine types against known GCE KVM-capable families
    /// (Intel nested-virt, AMD `n4d`, and `*-metal` bare metal). Set to `false`
    /// (`MABOX_GCE_VALIDATE_MACHINE_TYPE=false`) or disable `enable_nested_virtualization`
    /// to allow any non-KVM SKU (AMD `c3d`/`t2d`, ARM `t2a`/`c4a`, `e2`).
    #[serde(default = "default_true")]
    pub validate_machine_type: bool,
    /// Request Intel/AMD nested KVM virtualization (`--enable-nested-virtualization`
    /// / `advancedMachineFeatures.enableNestedVirtualization`). Defaults to `true`
    /// for Firecracker L3 VMs; set to `false` for non-KVM L1 `crun` / L2 `gVisor` /
    /// L0 `isolate` workers so any cheap Spot / AMD / ARM SKU can be provisioned.
    #[serde(default = "default_true")]
    pub enable_nested_virtualization: bool,
    /// Optional default worker runtime passed via GCE metadata `mabox-runtime`
    /// (e.g. `"crun"`, `"gvisor"`, `"isolate"`, `"firecracker"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Optional GCE GPU accelerator type attached via `--accelerator` /
    /// `guestAccelerators` (e.g. `"nvidia-l4"`, `"nvidia-tesla-t4"`,
    /// `"nvidia-tesla-a100"`). For `g2-*`/`a2-*`/`a3-*` GPU-bundled machine
    /// types, leave unset and GPUs are inferred automatically from `machine_type`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accelerator_type: Option<String>,
    /// Number of GCE GPUs to attach with `accelerator_type` (`0` = none / bundled).
    #[serde(default)]
    pub accelerator_count: u32,
    /// Transport mode (`auto`, `rest`, `gcloud`).
    #[serde(default)]
    pub transport: GceTransportMode,
    /// Optional GCE Compute Engine REST API base URL override
    /// (defaults to `https://compute.googleapis.com`; override for loopback mock tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_api_base: Option<String>,
    /// Optional `OAuth2` access token override for GCE Compute Engine REST calls
    /// (defaults to GCE metadata server ADC or `gcloud auth print-access-token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
}

impl Default for GceWorkerConfig {
    fn default() -> Self {
        Self {
            project: String::new(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n4-highcpu-8".to_owned(),
            seed_machine_type: None,
            fallback_machine_types: Vec::new(),
            fallback_zones: Vec::new(),
            fallback_to_on_demand: true,
            spot: true,
            startup_script_path: None,
            instance_prefix: "mabox-worker".to_owned(),
            labels: BTreeMap::new(),
            local_ssd_count: 0,
            service_account: None,
            network: None,
            subnet: None,
            image: None,
            image_family: None,
            image_project: None,
            boot_disk_size_gb: None,
            boot_disk_type: None,
            metadata: BTreeMap::new(),
            use_bulk_insert: true,
            no_external_ip: true,
            validate_machine_type: true,
            enable_nested_virtualization: true,
            runtime: None,
            accelerator_type: None,
            accelerator_count: 0,
            transport: GceTransportMode::Auto,
            compute_api_base: None,
            access_token: None,
        }
    }
}

/// One concrete provisioning attempt generated by [`GceWorkerDriver::provision_attempts`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GceProvisionAttempt {
    pub zone: String,
    pub machine_type: String,
    pub spot: bool,
    pub role: ScaleUpRole,
}

/// Returns `true` when a `gcloud compute instances create` error indicates
/// transient Spot capacity exhaustion or zone stockout eligible for fallback.
#[must_use]
pub fn is_gce_stockout_error(stderr: &str) -> bool {
    let upper = stderr.to_ascii_uppercase();
    upper.contains("ZONE_RESOURCE_POOL_EXHAUSTED")
        || upper.contains("RESOURCE_POOL_EXHAUSTED")
        || upper.contains("STOCKOUT")
        || upper.contains("DOES NOT HAVE ENOUGH RESOURCES AVAILABLE")
        || upper.contains("NOT AVAILABLE IN ZONE")
}

/// Parses `(vcpu, memory_mib)` from a known GCP machine type string,
/// failing closed on unknown or malformed custom shapes (Issue #145).
///
/// Supported forms:
/// - Custom shapes: `[<family>-]custom-<vcpu>-<mem_mib>[-ext]`
///   (e.g. `n2-custom-6-12288` -> `Ok((6, 12_288))`, `e2-custom-4-8192-ext` -> `Ok((4, 8_192))`).
/// - Standard GCE shapes: `<family>-<tier>-<vcpu>[-lssd|-metal]` where `<tier>` is
///   `highcpu` (2 GiB/vCPU), `standard` (4 GiB/vCPU), `highmem` (8 GiB/vCPU),
///   `megamem` (15 GiB/vCPU), or `ultramem` (24 GiB/vCPU).
/// - Known GPU shapes: `a2-highgpu-{1,2,4,8}g`, `a2-ultragpu-{1,2,4,8}g`,
///   `a3-highgpu-8g`, `a3-megagpu-8g`, and `g2-standard-*`.
///
/// # Errors
///
/// Returns a descriptive error on unrecognized or malformed shapes instead of
/// silently guessing `vcpu` from an arbitrary numeric token.
pub fn parse_machine_vcpu_and_memory(machine_type: &str) -> Result<(u32, u64), String> {
    let lowered = machine_type.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return Err("GCE machine_type must not be empty".to_owned());
    }

    // Explicit GPU table (fixed vCPU / RAM per SKU).
    match lowered.as_str() {
        "a2-highgpu-1g" => return Ok((12, 87_040)),
        "a2-highgpu-2g" => return Ok((24, 174_080)),
        "a2-highgpu-4g" => return Ok((48, 348_160)),
        "a2-highgpu-8g" => return Ok((96, 696_320)),
        "a2-ultragpu-1g" => return Ok((12, 174_080)),
        "a2-ultragpu-2g" => return Ok((24, 348_160)),
        "a2-ultragpu-4g" => return Ok((48, 696_320)),
        "a2-ultragpu-8g" => return Ok((96, 1_392_640)),
        "a3-highgpu-8g" | "a3-megagpu-8g" => return Ok((208, 1_915_904)),
        _ => {}
    }

    let parts: Vec<&str> = lowered.split('-').collect();

    // Custom shapes: `custom-<vcpu>-<mem_mib>[-ext]` or `<family>-custom-<vcpu>-<mem_mib>[-ext]`.
    if let Some(custom_idx) = parts.iter().position(|&p| p == "custom") {
        let rest = &parts[custom_idx + 1..];
        let valid_len = rest.len() == 2 || (rest.len() == 3 && matches!(rest[2], "ext" | "lssd"));
        if valid_len
            && let (Ok(vcpu), Ok(mem_mib)) = (rest[0].parse::<u32>(), rest[1].parse::<u64>())
            && vcpu > 0
            && mem_mib > 0
        {
            return Ok((vcpu, mem_mib));
        }
        return Err(format!(
            "unrecognized custom GCE machine_type {machine_type:?}; expected [<family>-]custom-<vcpu>-<memory_mib>[-ext] or explicit node_vcpu/node_memory_mib"
        ));
    }

    // Standard shapes: `<family>-<tier>-<vcpu>[-lssd|-metal]`.
    let trimmed_parts = if parts
        .last()
        .is_some_and(|last| matches!(*last, "lssd" | "metal"))
    {
        &parts[..parts.len() - 1]
    } else {
        &parts[..]
    };
    if trimmed_parts.len() == 3
        && !trimmed_parts[0].is_empty()
        && let Ok(vcpu) = trimmed_parts[2].parse::<u32>()
        && vcpu > 0
    {
        let gib_per_vcpu: u64 = match trimmed_parts[1] {
            "highcpu" => 2,
            "standard" => 4,
            "highmem" => 8,
            "megamem" => 15,
            "ultramem" => 24,
            _ => {
                return Err(format!(
                    "unsupported GCE machine tier {:?} in machine_type {machine_type:?}; configure explicit node_vcpu and node_memory_mib",
                    trimmed_parts[1]
                ));
            }
        };
        return Ok((vcpu, u64::from(vcpu) * gib_per_vcpu * 1024));
    }

    Err(format!(
        "unsupported GCE machine_type {machine_type:?}; configure explicit node_vcpu and node_memory_mib"
    ))
}

/// Infers `(vcpu, memory_mib)` from a GCP machine type string using
/// [`parse_machine_vcpu_and_memory`], falling back to default worker sizing
/// `(8, 16384)` when unrecognized.
#[must_use]
pub fn infer_machine_vcpu_and_memory(machine_type: &str) -> (u32, u64) {
    parse_machine_vcpu_and_memory(machine_type)
        .unwrap_or((DEFAULT_NODE_VCPU, DEFAULT_NODE_MEMORY_MIB))
}

/// Infers bundled physical NVIDIA GPU count from GCE GPU machine types
/// (`g2-standard-*` L4, `a2-highgpu-*g` / `a2-ultragpu-*g` A100, `a3-*gpu-*g` H100).
#[must_use]
pub fn infer_machine_gpus(machine_type: &str) -> u32 {
    let lowered = machine_type.trim().to_ascii_lowercase();
    if let Some(rest) = lowered.strip_prefix("g2-standard-") {
        return match rest.parse::<u32>().ok() {
            Some(24) => 2,
            Some(48) => 4,
            Some(96) => 8,
            Some(4 | 8 | 12 | 16 | 32) => 1,
            _ => 0,
        };
    }
    if (lowered.starts_with("a2-") || lowered.starts_with("a3-"))
        && let Some(last) = lowered.rsplit('-').next()
        && let Some(num) = last.strip_suffix('g')
        && let Ok(count) = num.parse::<u32>()
    {
        return count;
    }
    0
}

fn env_non_empty(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn env_csv(names: &[&str]) -> Vec<String> {
    env_non_empty(names).map_or_else(Vec::new, |raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}

fn env_bool(name: &str, default: bool) -> bool {
    std::env::var(name).ok().map_or(default, |value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn clamp_env_hysteresis_pct(scale_up_utilization_pct: u8, raw_hysteresis: u8) -> u8 {
    if scale_up_utilization_pct == 0 {
        raw_hysteresis
    } else {
        raw_hysteresis.min(scale_up_utilization_pct.saturating_sub(1))
    }
}

impl AutoscalerPolicy {
    /// Parses a cloud-agnostic [`AutoscalerPolicy`] from `MABOX_AUTOSCALER_*` environment
    /// variables, optionally inferring default `(node_vcpu, node_memory_mib)` from
    /// `machine_type` when explicit `MABOX_AUTOSCALER_NODE_*` env vars are unset.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn from_env(machine_type: &str) -> Self {
        let (inferred_vcpu, inferred_mem_mib) = if machine_type.trim().is_empty() {
            (DEFAULT_NODE_VCPU, DEFAULT_NODE_MEMORY_MIB)
        } else {
            infer_machine_vcpu_and_memory(machine_type)
        };
        let defaults = Self::default();
        let min_nodes = std::env::var("MABOX_AUTOSCALER_MIN_NODES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(defaults.min_nodes);
        let max_nodes = std::env::var("MABOX_AUTOSCALER_MAX_NODES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(defaults.max_nodes);
        let idle_cooldown_secs = std::env::var("MABOX_AUTOSCALER_IDLE_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(300);
        let burst_idle_cooldown_ms = std::env::var("MABOX_AUTOSCALER_BURST_IDLE_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1_000));
        let explicit_scale_up_on_overcommit = env_bool(
            "MABOX_AUTOSCALER_SCALE_UP_ON_OVERCOMMIT",
            defaults.scale_up_on_overcommit,
        );
        let oversubscription_mode =
            match env_non_empty(&["MABOX_AUTOSCALER_OVERSUBSCRIPTION_MODE"]) {
                Some(raw) => OversubscriptionMode::parse(Some(&raw))
                    .unwrap_or(defaults.oversubscription_mode),
                None if !explicit_scale_up_on_overcommit => OversubscriptionMode::HighDensity,
                None => defaults.oversubscription_mode,
            };
        let scale_up_on_overcommit = match oversubscription_mode {
            OversubscriptionMode::HighDensity => false,
            OversubscriptionMode::Strict | OversubscriptionMode::MildSponge => {
                explicit_scale_up_on_overcommit
            }
        };
        let inferred_gpus = std::env::var("MABOX_GCE_ACCELERATOR_COUNT")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|c| *c > 0)
            .unwrap_or_else(|| infer_machine_gpus(machine_type));
        let scale_up_utilization_pct = std::env::var("MABOX_AUTOSCALER_SCALE_UP_UTILIZATION_PCT")
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(defaults.scale_up_utilization_pct)
            .min(100);
        let raw_hysteresis = std::env::var("MABOX_AUTOSCALER_SCALE_DOWN_HYSTERESIS_PCT")
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(defaults.scale_down_hysteresis_pct)
            .min(100);
        let scale_down_hysteresis_pct =
            clamp_env_hysteresis_pct(scale_up_utilization_pct, raw_hysteresis);
        Self {
            min_nodes,
            max_nodes: max_nodes.max(min_nodes),
            node_vcpu: std::env::var("MABOX_AUTOSCALER_NODE_VCPU")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(inferred_vcpu)
                .max(1),
            node_memory_mib: std::env::var("MABOX_AUTOSCALER_NODE_MEMORY_MIB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(inferred_mem_mib)
                .max(1),
            node_gpus: std::env::var("MABOX_AUTOSCALER_NODE_GPUS")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(inferred_gpus),
            idle_cooldown_ms: idle_cooldown_secs.saturating_mul(1_000),
            burst_idle_cooldown_ms,
            headroom_vcpu: std::env::var("MABOX_AUTOSCALER_HEADROOM_VCPU")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(0),
            headroom_memory_mib: std::env::var("MABOX_AUTOSCALER_HEADROOM_MEMORY_MIB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0),
            headroom_gpus: std::env::var("MABOX_AUTOSCALER_HEADROOM_GPUS")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(0),
            enable_defrag: env_bool("MABOX_AUTOSCALER_ENABLE_DEFRAG", defaults.enable_defrag),
            scale_up_utilization_pct,
            scale_down_hysteresis_pct,
            oversubscription_mode,
            scale_up_on_overcommit,
            enable_rebalance: env_bool(
                "MABOX_AUTOSCALER_ENABLE_REBALANCE",
                defaults.enable_rebalance,
            ),
            max_host_memory_used_pct: std::env::var("MABOX_AUTOSCALER_MAX_HOST_MEMORY_USED_PCT")
                .ok()
                .and_then(|v| v.trim().parse::<u8>().ok())
                .unwrap_or(defaults.max_host_memory_used_pct)
                .min(100),
            max_host_cpu_used_pct: std::env::var("MABOX_AUTOSCALER_MAX_HOST_CPU_USED_PCT")
                .ok()
                .and_then(|v| v.trim().parse::<u8>().ok())
                .unwrap_or(defaults.max_host_cpu_used_pct)
                .min(100),
            pool: env_non_empty(&["MABOX_AUTOSCALER_POOL"]),
            disable_rebalance_pools: parse_pool_set_env("MABOX_AUTOSCALER_DISABLE_REBALANCE_POOLS"),
            disable_defrag_pools: parse_pool_set_env("MABOX_AUTOSCALER_DISABLE_DEFRAG_POOLS"),
            per_tenant_dedicated_vms: env_bool("MABOX_AUTOSCALER_PER_TENANT_VMS", false),
            target_isolation_class: parse_target_isolation_class_env(),
        }
    }
}

fn parse_target_isolation_class_env() -> Option<mabox_core::IsolationClass> {
    if let Some(raw) = env_non_empty(&["MABOX_AUTOSCALER_ISOLATION_CLASS"])
        && let Ok(parsed) = mabox_core::IsolationClass::parse(&raw)
    {
        return Some(parsed);
    }
    if let Some(raw) = env_non_empty(&["MABOX_GCE_ALLOWED_CLOUD_ISOLATION_CLASSES"]) {
        let mut items = raw.split(',').map(str::trim).filter(|s| !s.is_empty());
        if let (Some(first), None) = (items.next(), items.next())
            && let Ok(parsed) = mabox_core::IsolationClass::parse(first)
        {
            return Some(parsed);
        }
    }
    None
}

fn parse_pool_set_env(name: &str) -> BTreeSet<String> {
    std::env::var(name).ok().map_or_default(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| crate::normalize_pool_id(s).to_owned())
            .collect()
    })
}

impl GceWorkerConfig {
    /// Parses a [`GceWorkerConfig`] from `MABOX_GCE_*` / `MABOX_GCP_*` environment variables,
    /// injecting `control_endpoint` into GCE worker metadata when non-empty.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn from_env(control_endpoint: Option<&str>) -> Self {
        let machine_type =
            env_non_empty(&["MABOX_GCE_MACHINE_TYPE"]).unwrap_or_else(|| "n4-highcpu-8".to_owned());
        let seed_machine_type = env_non_empty(&["MABOX_GCE_SEED_MACHINE_TYPE"]);
        let fallback_machine_types = env_csv(&["MABOX_GCE_FALLBACK_MACHINE_TYPES"]);
        let fallback_zones = env_csv(&["MABOX_GCE_FALLBACK_ZONES"]);
        let fallback_to_on_demand = env_bool("MABOX_GCE_FALLBACK_TO_ON_DEMAND", true);
        let project =
            env_non_empty(&["MABOX_GCE_PROJECT", "MABOX_GCP_PROJECT"]).unwrap_or_default();
        let zone = env_non_empty(&["MABOX_GCE_ZONE", "MABOX_GCP_ZONE"])
            .unwrap_or_else(|| "us-central1-a".to_owned());
        let spot = env_bool("MABOX_GCE_SPOT", true);
        let startup_script_path = std::env::var_os("MABOX_GCE_STARTUP_SCRIPT")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let instance_prefix = env_non_empty(&["MABOX_GCE_INSTANCE_PREFIX"])
            .unwrap_or_else(|| "mabox-worker".to_owned());
        let local_ssd_count = std::env::var("MABOX_GCE_LOCAL_SSD_COUNT")
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(0);
        let service_account = env_non_empty(&["MABOX_GCE_SERVICE_ACCOUNT"]);
        let network = env_non_empty(&["MABOX_GCE_NETWORK"]);
        let subnet = env_non_empty(&["MABOX_GCE_SUBNET"]);
        let image = env_non_empty(&["MABOX_GCE_IMAGE"]);
        let image_family = env_non_empty(&["MABOX_GCE_IMAGE_FAMILY"])
            .or_else(|| image.is_none().then(|| "debian-12".to_owned()));
        let image_project = env_non_empty(&["MABOX_GCE_IMAGE_PROJECT"])
            .or_else(|| image.is_none().then(|| "debian-cloud".to_owned()));
        let boot_disk_size_gb = std::env::var("MABOX_GCE_BOOT_DISK_SIZE_GB")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok());
        let boot_disk_type = env_non_empty(&["MABOX_GCE_BOOT_DISK_TYPE"]);
        let use_bulk_insert = env_bool("MABOX_GCE_USE_BULK_INSERT", true);
        let no_external_ip = env_bool("MABOX_GCE_NO_EXTERNAL_IP", true);
        let runtime = env_non_empty(&["MABOX_GCE_RUNTIME", "MABOX_WORKER_RUNTIME"]);
        let accelerator_type = env_non_empty(&["MABOX_GCE_ACCELERATOR_TYPE"]);
        let accelerator_count = std::env::var("MABOX_GCE_ACCELERATOR_COUNT")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(u32::from(accelerator_type.is_some()));
        let is_non_kvm_runtime = runtime.as_deref().is_some_and(|rt| {
            matches!(
                rt.trim().to_ascii_lowercase().as_str(),
                "crun" | "gvisor" | "isolate" | "wasmtime" | "workerd"
            )
        });
        let enable_nested_virtualization = env_bool(
            "MABOX_GCE_ENABLE_NESTED_VIRTUALIZATION",
            !is_non_kvm_runtime,
        );
        let validate_machine_type = env_bool(
            "MABOX_GCE_VALIDATE_MACHINE_TYPE",
            enable_nested_virtualization,
        );
        let transport = GceTransportMode::parse(env_non_empty(&["MABOX_GCE_TRANSPORT"]).as_deref())
            .unwrap_or(GceTransportMode::Auto);
        let compute_api_base = env_non_empty(&["MABOX_GCE_API_BASE", "MABOX_GCE_API_BASE_URL"]);
        let access_token = env_non_empty(&["MABOX_GCE_ACCESS_TOKEN"]);

        let mut metadata = BTreeMap::new();
        if let Some(ep) = control_endpoint.map(str::trim).filter(|v| !v.is_empty()) {
            metadata.insert("mabox-control-endpoint".to_owned(), ep.to_owned());
        } else if let Some(ep) =
            env_non_empty(&["MABOX_CONTROL_PUBLIC_ENDPOINT", "MABOX_CONTROL_ENDPOINT"])
        {
            metadata.insert("mabox-control-endpoint".to_owned(), ep);
        }
        if let Some(bucket) = env_non_empty(&["MABOX_GCE_GCS_BUCKET", "MABOX_OBJECT_STORE_BUCKET"])
        {
            metadata.insert("mabox-gcs-bucket".to_owned(), bucket);
        }
        if let Some(prefix) = env_non_empty(&["MABOX_GCE_ARTIFACTS_GCS_PREFIX"]) {
            metadata.insert("mabox-artifacts-gcs-prefix".to_owned(), prefix);
        }
        if let Some(ratio) = env_non_empty(&["MABOX_GCE_CPU_OVERCOMMIT_RATIO"]) {
            metadata.insert("mabox-cpu-overcommit-ratio".to_owned(), ratio);
        }
        if let Some(ratio) = env_non_empty(&["MABOX_GCE_MEMORY_OVERCOMMIT_RATIO"]) {
            metadata.insert("mabox-memory-overcommit-ratio".to_owned(), ratio);
        }
        if let Some(profiles) = env_non_empty(&["MABOX_GCE_PROFILES_JSON"]) {
            metadata.insert("mabox-profiles-json".to_owned(), profiles);
        }
        if let Some(pool) = env_non_empty(&["MABOX_GCE_NODE_POOL", "MABOX_AUTOSCALER_POOL"]) {
            metadata.insert("mabox-node-pool".to_owned(), pool);
        }
        if let Some(edge_addrs) =
            env_non_empty(&["MABOX_GCE_EDGE_TUNNEL_ADDRS", "MABOX_EDGE_TUNNEL_ADDRS"])
        {
            metadata.insert("mabox-edge-tunnel-addrs".to_owned(), edge_addrs);
        }
        let mut labels = BTreeMap::new();
        if let Some(release_id) = env_non_empty(&["MABOX_GCE_RELEASE_ID", "MABOX_RELEASE_ID"]) {
            let label_val = release_id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .take(63)
                .collect::<String>();
            if !label_val.is_empty() {
                labels.insert("mabox-release".to_owned(), label_val);
            }
            metadata.insert("mabox-release-id".to_owned(), release_id);
        }
        if let Some(manifest_url) = env_non_empty(&["MABOX_GCE_RELEASE_MANIFEST_URL"]) {
            metadata.insert("mabox-release-manifest-url".to_owned(), manifest_url);
        }
        if let Some(cpu_tpl) = env_non_empty(&["MABOX_GCE_CPU_TEMPLATE", "MABOX_CPU_TEMPLATE"]) {
            metadata.insert("mabox-cpu-template".to_owned(), cpu_tpl);
        }
        if let Some(reattach) =
            env_non_empty(&["MABOX_GCE_REATTACH_ENABLED", "MABOX_REATTACH_ENABLED"])
        {
            metadata.insert("mabox-reattach-enabled".to_owned(), reattach);
        }
        if let Some(rt) = &runtime {
            metadata.insert("mabox-runtime".to_owned(), rt.clone());
            if let Some(allowed_cls) = default_allowed_isolation_for_runtime(rt) {
                metadata
                    .entry("mabox-allowed-cloud-isolation-classes".to_owned())
                    .or_insert_with(|| allowed_cls.to_owned());
            }
        }
        if let Some(allowed) = env_non_empty(&["MABOX_GCE_ALLOWED_CLOUD_ISOLATION_CLASSES"]) {
            metadata.insert("mabox-allowed-cloud-isolation-classes".to_owned(), allowed);
        }

        Self {
            project,
            zone,
            machine_type,
            seed_machine_type,
            fallback_machine_types,
            fallback_zones,
            fallback_to_on_demand,
            spot,
            startup_script_path,
            instance_prefix,
            labels,
            local_ssd_count,
            service_account,
            network,
            subnet,
            image,
            image_family,
            image_project,
            boot_disk_size_gb,
            boot_disk_type,
            metadata,
            use_bulk_insert,
            no_external_ip,
            validate_machine_type,
            enable_nested_virtualization,
            runtime,
            accelerator_type,
            accelerator_count,
            transport,
            compute_api_base,
            access_token,
        }
    }
}

fn default_allowed_isolation_for_runtime(runtime: &str) -> Option<&'static str> {
    match runtime.trim().to_ascii_lowercase().as_str() {
        "crun" => Some("container"),
        "gvisor" => Some("user_kernel"),
        "isolate" | "wasmtime" | "workerd" => Some("isolate"),
        "firecracker" | "apple-vz" => Some("micro_vm"),
        _ => None,
    }
}

/// Returns `true` when `machine_type` refers to a GCE bare-metal SKU (`*-metal`),
/// which exposes native `/dev/kvm` directly without nested virtualization.
#[must_use]
pub fn is_gce_bare_metal_machine_type(machine_type: &str) -> bool {
    machine_type.trim().to_ascii_lowercase().ends_with("-metal")
}

/// Validates that a GCE machine type supports Linux `/dev/kvm` for Firecracker:
/// Intel nested-virtualization families (`n1`/`n2`/`n4`/`c2`/`c3`/`c4`/`m1`–`m4`),
/// AMD `n4d` (EPYC Turin nested KVM), or any native bare-metal `*-metal` SKU.
///
/// # Errors
///
/// Returns a descriptive error if the machine type is empty or uses a known L1
/// non-nested AMD/ARM/E2 machine family.
pub fn validate_gce_kvm_machine_type(machine_type: &str) -> Result<(), String> {
    let trimmed = machine_type.trim();
    if trimmed.is_empty() {
        return Err("GCE machine_type must not be empty".to_owned());
    }
    if is_gce_bare_metal_machine_type(trimmed) {
        return Ok(());
    }
    let lowered = trimmed.to_ascii_lowercase();
    let family = lowered.split('-').next().unwrap_or_default();
    if matches!(
        family,
        "c3d" | "n2d" | "t2d" | "c2d" | "c4d" | "h3" | "t2a" | "c4a" | "e2"
    ) {
        return Err(format!(
            "unsupported GCE machine_type {trimmed:?}: AMD/ARM/E2 L1 family {family:?} does not support nested KVM virtualization (use Intel c3/n4/n2, AMD n4d, or a *-metal bare-metal SKU; set MABOX_GCE_VALIDATE_MACHINE_TYPE=false to bypass)"
        ));
    }
    if matches!(
        family,
        "n4" | "n4d" | "c3" | "c4" | "n2" | "n1" | "c2" | "m1" | "m2" | "m3" | "m4"
    ) {
        return Ok(());
    }
    Err(format!(
        "unsupported GCE machine_type {trimmed:?}: expected a KVM-capable family (c3-*, n4-*, n4d-*, n2-*, *-metal) or set MABOX_GCE_VALIDATE_MACHINE_TYPE=false"
    ))
}

/// Backward-compatible alias for [`validate_gce_kvm_machine_type`].
///
/// # Errors
///
/// Same error conditions as [`validate_gce_kvm_machine_type`].
pub fn validate_gce_intel_machine_type(machine_type: &str) -> Result<(), String> {
    validate_gce_kvm_machine_type(machine_type)
}

/// GCE `gcloud compute instances` implementation of [`CloudWorkerDriver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GceWorkerDriver {
    config: GceWorkerConfig,
}

impl GceWorkerDriver {
    /// Creates a validated GCE worker driver.
    ///
    /// # Errors
    ///
    /// Returns an error if `project`, `zone`, or `instance_prefix` is empty or if
    /// any configured machine type (primary, seed, or fallback) is not a supported
    /// Intel nested-virtualization family.
    pub fn new(config: GceWorkerConfig) -> Result<Self, String> {
        if config.project.trim().is_empty() {
            return Err("GCE project must not be empty".to_owned());
        }
        if config.zone.trim().is_empty() {
            return Err("GCE zone must not be empty".to_owned());
        }
        if config.instance_prefix.trim().is_empty() {
            return Err("GCE instance_prefix must not be empty".to_owned());
        }
        if config.validate_machine_type && config.enable_nested_virtualization {
            validate_gce_kvm_machine_type(&config.machine_type)?;
            if let Some(seed) = config
                .seed_machine_type
                .as_deref()
                .filter(|v| !v.trim().is_empty())
            {
                validate_gce_kvm_machine_type(seed)?;
            }
            for fallback in &config.fallback_machine_types {
                validate_gce_kvm_machine_type(fallback)?;
            }
        }
        Ok(Self { config })
    }

    /// Returns the underlying GCE configuration.
    #[must_use]
    pub const fn config(&self) -> &GceWorkerConfig {
        &self.config
    }

    /// Computes the ordered provisioning attempt chain for `role`:
    /// primary `(zone, machine_type, spot)` -> fallback Spot machine types/zones ->
    /// On-Demand fallback (when `spot && fallback_to_on_demand`).
    #[must_use]
    pub fn provision_attempts(&self, role: ScaleUpRole) -> Vec<GceProvisionAttempt> {
        let primary_machine = match role {
            ScaleUpRole::Seed => self
                .config
                .seed_machine_type
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or(&self.config.machine_type),
            ScaleUpRole::Burst => self.config.machine_type.as_str(),
        };

        let mut machines: Vec<String> = vec![primary_machine.to_owned()];
        for candidate in &self.config.fallback_machine_types {
            let trimmed = candidate.trim();
            if !trimmed.is_empty() && !machines.iter().any(|existing| existing == trimmed) {
                machines.push(trimmed.to_owned());
            }
        }
        if role == ScaleUpRole::Seed
            && !machines
                .iter()
                .any(|existing| existing == &self.config.machine_type)
        {
            machines.push(self.config.machine_type.clone());
        }

        let mut zones: Vec<String> = vec![self.config.zone.trim().to_owned()];
        for candidate in &self.config.fallback_zones {
            let trimmed = candidate.trim();
            if !trimmed.is_empty() && !zones.iter().any(|existing| existing == trimmed) {
                zones.push(trimmed.to_owned());
            }
        }

        let mut attempts = Vec::new();
        let spot_modes: &[bool] = if self.config.spot && self.config.fallback_to_on_demand {
            &[true, false]
        } else if self.config.spot {
            &[true]
        } else {
            &[false]
        };

        for &spot in spot_modes {
            for zone in &zones {
                for machine_type in &machines {
                    attempts.push(GceProvisionAttempt {
                        zone: zone.clone(),
                        machine_type: machine_type.clone(),
                        spot,
                        role,
                    });
                }
            }
        }
        attempts
    }

    /// Builds the `gcloud` CLI argument list for creating one nested-KVM worker VM
    /// using the default burst attempt.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty or the configured machine type fails
    /// Intel nested-virtualization validation.
    pub fn build_create_args(&self, name: &str) -> Result<Vec<String>, String> {
        let attempt = GceProvisionAttempt {
            zone: self.config.zone.clone(),
            machine_type: self.config.machine_type.clone(),
            spot: self.config.spot,
            role: ScaleUpRole::Burst,
        };
        self.build_create_args_for_attempt(name, &attempt)
    }

    /// Builds the `gcloud` CLI argument list for a specific [`GceProvisionAttempt`].
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty or `attempt.machine_type` fails Intel validation.
    pub fn build_create_args_for_attempt(
        &self,
        name: &str,
        attempt: &GceProvisionAttempt,
    ) -> Result<Vec<String>, String> {
        self.build_create_args_for_request_and_attempt(name, attempt, None)
    }

    /// Builds the `gcloud` CLI argument list for a specific [`GceProvisionAttempt`]
    /// and optional per-tenant exclusive lock `trusted_tenant_scope` (ADR-016).
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty or `attempt.machine_type` fails KVM validation.
    #[allow(clippy::too_many_lines)]
    pub fn build_create_args_for_request_and_attempt(
        &self,
        name: &str,
        attempt: &GceProvisionAttempt,
        trusted_tenant_scope: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        if self.config.validate_machine_type && self.config.enable_nested_virtualization {
            validate_gce_kvm_machine_type(&attempt.machine_type)?;
        }

        let mut args = vec![
            "compute".to_owned(),
            "instances".to_owned(),
            "create".to_owned(),
            trimmed_name.to_owned(),
            "--project".to_owned(),
            self.config.project.clone(),
            "--zone".to_owned(),
            attempt.zone.clone(),
            "--machine-type".to_owned(),
            attempt.machine_type.clone(),
        ];
        if self.config.enable_nested_virtualization
            && !is_gce_bare_metal_machine_type(&attempt.machine_type)
        {
            args.push("--enable-nested-virtualization".to_owned());
        }
        let attached_gpus = self.effective_gpu_count(&attempt.machine_type);
        if self.config.accelerator_count > 0
            && let Some(accel_type) = self
                .config
                .accelerator_type
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            args.push(format!(
                "--accelerator=type={accel_type},count={}",
                self.config.accelerator_count
            ));
        }
        if attempt.spot {
            args.push("--provisioning-model=SPOT".to_owned());
            args.push("--instance-termination-action=DELETE".to_owned());
        } else if attached_gpus > 0 {
            // GCE strictly requires TERMINATE host maintenance policy on GPU VMs.
            args.push("--maintenance-policy=TERMINATE".to_owned());
        }
        if let Some(image) = self
            .config
            .image
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            args.push("--image".to_owned());
            args.push(image.to_owned());
        } else {
            if let Some(family) = self
                .config
                .image_family
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                args.push("--image-family".to_owned());
                args.push(family.to_owned());
            }
            if let Some(img_project) = self
                .config
                .image_project
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                args.push("--image-project".to_owned());
                args.push(img_project.to_owned());
            }
        }
        if let Some(size_gb) = self.config.boot_disk_size_gb {
            args.push(format!("--boot-disk-size={size_gb}GB"));
        }
        if let Some(disk_type) = self
            .config
            .boot_disk_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            args.push(format!("--boot-disk-type={disk_type}"));
        }
        if let Some(sa) = self
            .config
            .service_account
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            args.push("--service-account".to_owned());
            args.push(sa.to_owned());
            args.push("--scopes=cloud-platform".to_owned());
        }
        if let Some(network) = self
            .config
            .network
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            args.push("--network".to_owned());
            args.push(network.to_owned());
        }
        if let Some(subnet) = self
            .config
            .subnet
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            args.push("--subnet".to_owned());
            args.push(subnet.to_owned());
        }
        for _ in 0..self.config.local_ssd_count {
            args.push("--local-ssd=interface=NVME".to_owned());
        }
        let (eff_metadata, labels) = self.effective_metadata_and_labels(
            attempt.role,
            &attempt.machine_type,
            trusted_tenant_scope,
        );
        if !eff_metadata.is_empty() {
            // Use `^@^` custom delimiter when metadata values contain commas (e.g. JSON profiles).
            let has_comma = eff_metadata.values().any(|v| v.contains(','));
            let sep = if has_comma { "@" } else { "," };
            let joined = eff_metadata
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(sep);
            args.push("--metadata".to_owned());
            if has_comma {
                args.push(format!("^@^{joined}"));
            } else {
                args.push(joined);
            }
        }
        if let Some(script_path) = &self.config.startup_script_path {
            args.push("--metadata-from-file".to_owned());
            args.push(format!("startup-script={}", script_path.display()));
        }
        let labels_str = labels
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(",");
        args.push("--labels".to_owned());
        args.push(labels_str);
        args.push("--format=json".to_owned());
        Ok(args)
    }

    fn effective_gpu_count(&self, machine_type: &str) -> u32 {
        let inferred = infer_machine_gpus(machine_type);
        if self.config.accelerator_count > 0 && self.config.accelerator_type.is_some() {
            self.config.accelerator_count
        } else {
            inferred.max(self.config.accelerator_count)
        }
    }

    fn effective_metadata_and_labels(
        &self,
        role: ScaleUpRole,
        machine_type: &str,
        trusted_tenant_scope: Option<&str>,
    ) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let mut metadata = self.config.metadata.clone();
        if let Some(rt) = self
            .config
            .runtime
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            metadata
                .entry("mabox-runtime".to_owned())
                .or_insert_with(|| rt.to_owned());
            if let Some(allowed) = default_allowed_isolation_for_runtime(rt) {
                metadata
                    .entry("mabox-allowed-cloud-isolation-classes".to_owned())
                    .or_insert_with(|| allowed.to_owned());
            }
        }
        let gpu_count = self.effective_gpu_count(machine_type);
        if gpu_count > 0 {
            metadata
                .entry("mabox-capacity-gpus".to_owned())
                .or_insert_with(|| gpu_count.to_string());
            metadata
                .entry("mabox-gvisor-nvproxy".to_owned())
                .or_insert_with(|| "true".to_owned());
        }
        let mut labels = self.config.labels.clone();
        labels
            .entry("managed-by".to_owned())
            .or_insert_with(|| "mabox-autoscaler".to_owned());
        labels.insert("mabox-tier".to_owned(), role.as_str().to_owned());
        if let Some(tenant) = trusted_tenant_scope
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            metadata.insert("mabox-trusted-tenant-scope".to_owned(), tenant.to_owned());
            metadata
                .entry("mabox-runtime".to_owned())
                .or_insert_with(|| "crun".to_owned());
            metadata
                .entry("mabox-allowed-cloud-isolation-classes".to_owned())
                .or_insert_with(|| "container".to_owned());
            let label_val = sanitize_gce_label_value(tenant);
            if !label_val.is_empty() {
                labels.insert("mabox-tenant".to_owned(), label_val);
            }
        }
        (metadata, labels)
    }

    /// Builds a native GCE Compute Engine v1 `instances/bulkInsert` JSON request
    /// body provisioning `names` in a single atomic API call with optional nested
    /// virtualization, Spot pricing, private zero-public-IP networking, labels,
    /// and startup-script metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if `names` is empty, any name is blank, `attempt.machine_type`
    /// fails nested-virt validation, or `startup_script_path` cannot be read.
    pub fn build_bulk_insert_payload(
        &self,
        names: &[String],
        attempt: &GceProvisionAttempt,
    ) -> Result<Value, String> {
        self.build_bulk_insert_payload_for_scope(names, attempt, None)
    }

    /// Builds a native GCE Compute Engine v1 `instances/bulkInsert` JSON request
    /// body pinned to optional `trusted_tenant_scope` (ADR-016).
    ///
    /// # Errors
    ///
    /// Returns an error if `names` is empty, any name is blank, `attempt.machine_type`
    /// fails KVM validation, or `startup_script_path` cannot be read.
    #[allow(clippy::too_many_lines)]
    pub fn build_bulk_insert_payload_for_scope(
        &self,
        names: &[String],
        attempt: &GceProvisionAttempt,
        trusted_tenant_scope: Option<&str>,
    ) -> Result<Value, String> {
        if names.is_empty() {
            return Err("bulkInsert requires at least one worker instance name".to_owned());
        }
        if self.config.validate_machine_type && self.config.enable_nested_virtualization {
            validate_gce_kvm_machine_type(&attempt.machine_type)?;
        }

        let mut per_instance = serde_json::Map::with_capacity(names.len());
        for raw_name in names {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err("worker instance name must not be empty".to_owned());
            }
            per_instance.insert(trimmed.to_owned(), json!({}));
        }

        let source_image = if let Some(img) = self
            .config
            .image
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if img.starts_with("projects/") || img.starts_with("global/") {
                img.to_owned()
            } else {
                format!("projects/{}/global/images/{img}", self.config.project)
            }
        } else {
            let img_project = self
                .config
                .image_project
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("debian-cloud");
            let img_family = self
                .config
                .image_family
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("debian-12");
            format!("projects/{img_project}/global/images/family/{img_family}")
        };

        let mut init_params = serde_json::Map::new();
        init_params.insert("sourceImage".to_owned(), json!(source_image));
        if let Some(size_gb) = self.config.boot_disk_size_gb {
            init_params.insert("diskSizeGb".to_owned(), json!(size_gb.to_string()));
        }
        if let Some(disk_type) = self
            .config
            .boot_disk_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            init_params.insert("diskType".to_owned(), json!(disk_type));
        }

        let mut disks = vec![json!({
            "boot": true,
            "autoDelete": true,
            "type": "PERSISTENT",
            "initializeParams": Value::Object(init_params),
        })];
        for _ in 0..self.config.local_ssd_count {
            disks.push(json!({
                "type": "SCRATCH",
                "interface": "NVME",
                "autoDelete": true,
                "initializeParams": {
                    "diskType": "local-ssd"
                }
            }));
        }

        let mut nic = serde_json::Map::new();
        if let Some(network) = self
            .config
            .network
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let net_ref = if network.contains('/') {
                network.to_owned()
            } else {
                format!("global/networks/{network}")
            };
            nic.insert("network".to_owned(), json!(net_ref));
        } else if self
            .config
            .subnet
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            nic.insert("network".to_owned(), json!("global/networks/default"));
        }
        if let Some(subnet) = self
            .config
            .subnet
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let sub_ref = if subnet.contains('/') {
                subnet.to_owned()
            } else {
                let region = attempt
                    .zone
                    .rsplit_once('-')
                    .map_or(attempt.zone.as_str(), |(r, _)| r);
                format!("regions/{region}/subnetworks/{subnet}")
            };
            nic.insert("subnetwork".to_owned(), json!(sub_ref));
        }
        if !self.config.no_external_ip {
            nic.insert(
                "accessConfigs".to_owned(),
                json!([{ "name": "External NAT", "type": "ONE_TO_ONE_NAT" }]),
            );
        }

        let (eff_metadata, labels) = self.effective_metadata_and_labels(
            attempt.role,
            &attempt.machine_type,
            trusted_tenant_scope,
        );
        let mut metadata_items: Vec<Value> = eff_metadata
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": v }))
            .collect();
        if let Some(script_path) = &self.config.startup_script_path {
            let script = std::fs::read_to_string(script_path).map_err(|err| {
                format!(
                    "failed to read GCE startup script {}: {err}",
                    script_path.display()
                )
            })?;
            metadata_items.push(json!({ "key": "startup-script", "value": script }));
        }

        let attached_gpus = self.effective_gpu_count(&attempt.machine_type);
        let scheduling = if attempt.spot {
            json!({
                "provisioningModel": "SPOT",
                "instanceTerminationAction": "DELETE",
                "automaticRestart": false,
                "onHostMaintenance": "TERMINATE"
            })
        } else if attached_gpus > 0 {
            json!({
                "provisioningModel": "STANDARD",
                "automaticRestart": true,
                "onHostMaintenance": "TERMINATE"
            })
        } else {
            json!({
                "provisioningModel": "STANDARD",
                "automaticRestart": true
            })
        };

        let mut source_props = serde_json::Map::new();
        source_props.insert("machineType".to_owned(), json!(attempt.machine_type));
        if self.config.enable_nested_virtualization
            && !is_gce_bare_metal_machine_type(&attempt.machine_type)
        {
            source_props.insert(
                "advancedMachineFeatures".to_owned(),
                json!({ "enableNestedVirtualization": true }),
            );
        }
        if self.config.accelerator_count > 0
            && let Some(accel_type) = self
                .config
                .accelerator_type
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            let accel_ref = if accel_type.contains('/') {
                accel_type.to_owned()
            } else {
                format!("zones/{}/acceleratorTypes/{accel_type}", attempt.zone)
            };
            source_props.insert(
                "guestAccelerators".to_owned(),
                json!([{
                    "acceleratorType": accel_ref,
                    "acceleratorCount": self.config.accelerator_count
                }]),
            );
        }
        source_props.insert("scheduling".to_owned(), scheduling);
        source_props.insert("disks".to_owned(), Value::Array(disks));
        source_props.insert(
            "networkInterfaces".to_owned(),
            Value::Array(vec![Value::Object(nic)]),
        );
        if let Some(sa) = self
            .config
            .service_account
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            source_props.insert(
                "serviceAccounts".to_owned(),
                json!([{
                    "email": sa,
                    "scopes": ["https://www.googleapis.com/auth/cloud-platform"]
                }]),
            );
        }
        if !metadata_items.is_empty() {
            source_props.insert("metadata".to_owned(), json!({ "items": metadata_items }));
        }
        source_props.insert("labels".to_owned(), json!(labels));

        Ok(json!({
            "count": names.len(),
            "minCount": names.len(),
            "perInstanceProperties": Value::Object(per_instance),
            "instanceProperties": Value::Object(source_props),
        }))
    }

    fn gce_rest_path(endpoint: &HttpEndpoint, suffix_after_v1: &str) -> String {
        if endpoint
            .base_path
            .trim_end_matches('/')
            .ends_with("/compute/v1")
        {
            suffix_after_v1.to_owned()
        } else {
            format!("/compute/v1{suffix_after_v1}")
        }
    }

    fn resolve_access_token(&self) -> Result<String, String> {
        if let Ok(token) = self.resolve_rest_access_token() {
            return Ok(token);
        }
        let output = Command::new("gcloud")
            .args(["auth", "print-access-token"])
            .output()
            .map_err(|err| {
                format!("failed to fetch GCE access token via metadata/gcloud: {err}")
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "failed to fetch GCE access token: {}",
                stderr.trim()
            ));
        }
        let tok = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if tok.is_empty() {
            return Err("empty GCE access token returned by gcloud".to_owned());
        }
        Ok(tok)
    }

    fn bulk_insert_role_group(
        &self,
        endpoint: &HttpEndpoint,
        token: &str,
        names: &[String],
        role: ScaleUpRole,
        trusted_tenant_scope: Option<&str>,
    ) -> Result<Vec<CloudWorkerInstance>, String> {
        let attempts = self.provision_attempts(role);
        let mut last_error = String::new();
        for (idx, attempt) in attempts.iter().enumerate() {
            let payload =
                self.build_bulk_insert_payload_for_scope(names, attempt, trusted_tenant_scope)?;
            let encoded = serde_json::to_vec(&payload)
                .map_err(|err| format!("encode bulkInsert payload: {err}"))?;
            let path = Self::gce_rest_path(
                endpoint,
                &format!(
                    "/projects/{}/zones/{}/instances/bulkInsert",
                    self.config.project, attempt.zone
                ),
            );
            let (status, resp_body) = http_client::request(
                endpoint,
                Some(token),
                "POST",
                &path,
                Some(&encoded),
                GCE_API_TIMEOUT,
            )?;
            if (200..=299).contains(&status) {
                let created_at = unix_now_ms();
                return Ok(names
                    .iter()
                    .map(|name| CloudWorkerInstance {
                        name: name.clone(),
                        zone: attempt.zone.clone(),
                        machine_type: attempt.machine_type.clone(),
                        spot: attempt.spot,
                        created_unix_ms: created_at,
                        trusted_tenant_scope: trusted_tenant_scope.map(ToOwned::to_owned),
                    })
                    .collect());
            }
            let body_text = String::from_utf8_lossy(&resp_body).trim().to_owned();
            let err_msg = format!(
                "GCE bulkInsert in zone {} ({}, spot={}) returned HTTP {status}: {body_text}",
                attempt.zone, attempt.machine_type, attempt.spot
            );
            let has_more = idx + 1 < attempts.len();
            if has_more && is_gce_stockout_error(&body_text) {
                last_error = err_msg;
                continue;
            }
            return Err(err_msg);
        }
        Err(if last_error.is_empty() {
            "no GCE bulkInsert attempts configured".to_owned()
        } else {
            last_error
        })
    }

    /// Executes creation with automatic Spot stockout fallback using an injectable runner.
    ///
    /// # Errors
    ///
    /// Returns the last provisioning error if all attempts fail or a non-stockout error occurs.
    pub fn create_instance_with_runner<F>(
        &self,
        name: &str,
        role: ScaleUpRole,
        runner: F,
    ) -> Result<CloudWorkerInstance, String>
    where
        F: FnMut(&[String]) -> Result<(), String>,
    {
        self.create_instance_for_request_with_runner(name, role, None, runner)
    }

    fn create_instance_for_request_with_runner<F>(
        &self,
        name: &str,
        role: ScaleUpRole,
        trusted_tenant_scope: Option<&str>,
        mut runner: F,
    ) -> Result<CloudWorkerInstance, String>
    where
        F: FnMut(&[String]) -> Result<(), String>,
    {
        let attempts = self.provision_attempts(role);
        let mut last_error = String::new();
        for (idx, attempt) in attempts.iter().enumerate() {
            let args = self.build_create_args_for_request_and_attempt(
                name,
                attempt,
                trusted_tenant_scope,
            )?;
            match runner(&args) {
                Ok(()) => {
                    return Ok(CloudWorkerInstance {
                        name: name.to_owned(),
                        zone: attempt.zone.clone(),
                        machine_type: attempt.machine_type.clone(),
                        spot: attempt.spot,
                        created_unix_ms: unix_now_ms(),
                        trusted_tenant_scope: trusted_tenant_scope.map(ToOwned::to_owned),
                    });
                }
                Err(error) => {
                    let has_more = idx + 1 < attempts.len();
                    if has_more && is_gce_stockout_error(&error) {
                        last_error = error;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Err(if last_error.is_empty() {
            "no GCE provisioning attempts configured".to_owned()
        } else {
            last_error
        })
    }

    /// Builds the `gcloud` CLI argument list for listing managed worker VMs across
    /// primary and fallback zones.
    #[must_use]
    pub fn build_list_args(&self) -> Vec<String> {
        let mut zones = vec![self.config.zone.trim().to_owned()];
        for candidate in &self.config.fallback_zones {
            let trimmed = candidate.trim();
            if !trimmed.is_empty() && !zones.iter().any(|z| z == trimmed) {
                zones.push(trimmed.to_owned());
            }
        }
        vec![
            "compute".to_owned(),
            "instances".to_owned(),
            "list".to_owned(),
            "--project".to_owned(),
            self.config.project.clone(),
            "--zones".to_owned(),
            zones.join(","),
            "--filter".to_owned(),
            format!(
                "name~^{} AND status:(PROVISIONING,STAGING,RUNNING)",
                self.config.instance_prefix
            ),
            "--format=json".to_owned(),
        ]
    }

    /// Builds the `gcloud` CLI argument list for deleting one worker VM in `zone`.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty.
    pub fn build_delete_args_in_zone(&self, name: &str, zone: &str) -> Result<Vec<String>, String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        Ok(vec![
            "compute".to_owned(),
            "instances".to_owned(),
            "delete".to_owned(),
            trimmed_name.to_owned(),
            "--project".to_owned(),
            self.config.project.clone(),
            "--zone".to_owned(),
            zone.to_owned(),
            "--quiet".to_owned(),
        ])
    }

    /// Builds the `gcloud` CLI argument list for deleting one worker VM in the primary zone.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty.
    pub fn build_delete_args(&self, name: &str) -> Result<Vec<String>, String> {
        self.build_delete_args_in_zone(name, &self.config.zone)
    }

    fn parse_list_json(&self, raw: &[u8]) -> Result<Vec<CloudWorkerInstance>, String> {
        let items: Vec<Value> = serde_json::from_slice(raw)
            .map_err(|error| format!("failed to decode gcloud instances JSON: {error}"))?;
        Ok(self.decode_instance_items(&items, false))
    }

    #[allow(clippy::too_many_lines)]
    fn decode_instance_items(
        &self,
        items: &[Value],
        filter_prefix_and_status: bool,
    ) -> Vec<CloudWorkerInstance> {
        let expected_pool = self
            .config
            .labels
            .get("mabox-pool")
            .or_else(|| self.config.labels.get("pool"))
            .or_else(|| self.config.metadata.get("mabox-pool"))
            .map(String::as_str)
            .map(crate::normalize_pool_id);
        let mut instances = Vec::with_capacity(items.len());
        for item in items {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            if let Some(expected) = expected_pool {
                let item_pool = item
                    .get("labels")
                    .and_then(Value::as_object)
                    .and_then(|labels| {
                        labels
                            .get("mabox-pool")
                            .or_else(|| labels.get("pool"))
                            .and_then(Value::as_str)
                    })
                    .or_else(|| {
                        item.pointer("/metadata/items")
                            .and_then(Value::as_array)
                            .and_then(|entries| {
                                entries.iter().find_map(|entry| {
                                    let key = entry.get("key").and_then(Value::as_str)?;
                                    (key == "mabox-pool" || key == "pool")
                                        .then(|| entry.get("value").and_then(Value::as_str))
                                        .flatten()
                                })
                            })
                    });
                if let Some(inst_pool) = item_pool
                    && crate::normalize_pool_id(inst_pool) != expected
                {
                    continue;
                }
            }
            if filter_prefix_and_status {
                if !name.starts_with(&self.config.instance_prefix) {
                    continue;
                }
                let active_status =
                    item.get("status")
                        .and_then(Value::as_str)
                        .is_none_or(|status| {
                            matches!(
                                status.to_ascii_uppercase().as_str(),
                                "PROVISIONING" | "STAGING" | "RUNNING"
                            )
                        });
                if !active_status {
                    continue;
                }
            }
            let zone = item
                .get("zone")
                .and_then(Value::as_str)
                .and_then(|value| value.rsplit('/').next())
                .unwrap_or(&self.config.zone)
                .to_owned();
            let machine_type = item
                .get("machineType")
                .and_then(Value::as_str)
                .and_then(|value| value.rsplit('/').next())
                .unwrap_or(&self.config.machine_type)
                .to_owned();
            let spot = item
                .pointer("/scheduling/provisioningModel")
                .and_then(Value::as_str)
                .is_some_and(|model| model.eq_ignore_ascii_case("SPOT"));
            let trusted_tenant_scope = item
                .pointer("/metadata/items")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items.iter().find_map(|entry| {
                        let key = entry.get("key").and_then(Value::as_str)?;
                        if key == "mabox-trusted-tenant-scope" {
                            entry
                                .get("value")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                                .map(ToOwned::to_owned)
                        } else {
                            None
                        }
                    })
                })
                .or_else(|| {
                    item.pointer("/labels/mabox-tenant")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(ToOwned::to_owned)
                });
            instances.push(CloudWorkerInstance {
                name: name.to_owned(),
                zone,
                machine_type,
                spot,
                created_unix_ms: 0,
                trusted_tenant_scope,
            });
        }
        instances
    }

    fn all_zones(&self) -> Vec<String> {
        let mut zones = vec![self.config.zone.trim().to_owned()];
        for candidate in &self.config.fallback_zones {
            let trimmed = candidate.trim();
            if !trimmed.is_empty() && !zones.iter().any(|z| z == trimmed) {
                zones.push(trimmed.to_owned());
            }
        }
        zones
    }

    /// Builds the native Google Compute Engine REST `instances.insert` JSON payload
    /// for one provisioning attempt (requiring zero `gcloud` CLI).
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty, machine-type validation fails, or
    /// `startup_script_path` cannot be read.
    pub fn build_create_rest_payload_for_attempt(
        &self,
        name: &str,
        attempt: &GceProvisionAttempt,
    ) -> Result<Value, String> {
        self.build_create_rest_payload_for_request_and_attempt(name, attempt, None)
    }

    /// Builds the native GCE REST `instances.insert` JSON payload with optional
    /// per-tenant exclusive lock `trusted_tenant_scope` (ADR-016).
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty, KVM validation fails, or
    /// `startup_script_path` cannot be read.
    #[allow(clippy::too_many_lines)]
    pub fn build_create_rest_payload_for_request_and_attempt(
        &self,
        name: &str,
        attempt: &GceProvisionAttempt,
        trusted_tenant_scope: Option<&str>,
    ) -> Result<Value, String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        if self.config.validate_machine_type && self.config.enable_nested_virtualization {
            validate_gce_kvm_machine_type(&attempt.machine_type)?;
        }

        let source_image = if let Some(image) = self
            .config
            .image
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            if image.contains('/') {
                image.to_owned()
            } else {
                format!("projects/{}/global/images/{image}", self.config.project)
            }
        } else {
            let img_project = self
                .config
                .image_project
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("debian-cloud");
            let family = self
                .config
                .image_family
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("debian-12");
            format!("projects/{img_project}/global/images/family/{family}")
        };

        let mut init_params = serde_json::Map::new();
        init_params.insert("sourceImage".to_owned(), Value::String(source_image));
        if let Some(size_gb) = self.config.boot_disk_size_gb {
            init_params.insert("diskSizeGb".to_owned(), Value::String(size_gb.to_string()));
        }
        if let Some(disk_type) = self
            .config
            .boot_disk_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let full_disk_type = if disk_type.contains('/') {
                disk_type.to_owned()
            } else {
                format!("zones/{}/diskTypes/{disk_type}", attempt.zone)
            };
            init_params.insert("diskType".to_owned(), Value::String(full_disk_type));
        }

        let mut disks = vec![json!({
            "boot": true,
            "autoDelete": true,
            "type": "PERSISTENT",
            "initializeParams": Value::Object(init_params),
        })];
        for _ in 0..self.config.local_ssd_count {
            disks.push(json!({
                "type": "SCRATCH",
                "interface": "NVME",
                "autoDelete": true,
                "initializeParams": {
                    "diskType": format!("zones/{}/diskTypes/local-ssd", attempt.zone)
                }
            }));
        }

        let region = attempt
            .zone
            .rsplit_once('-')
            .map_or(attempt.zone.as_str(), |(reg, _)| reg);
        let mut nic = serde_json::Map::new();
        if let Some(network) = self
            .config
            .network
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let full_net = if network.contains('/') {
                network.to_owned()
            } else {
                format!("global/networks/{network}")
            };
            nic.insert("network".to_owned(), Value::String(full_net));
        } else {
            nic.insert(
                "network".to_owned(),
                Value::String("global/networks/default".to_owned()),
            );
        }
        if let Some(subnet) = self
            .config
            .subnet
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let full_sub = if subnet.contains('/') {
                subnet.to_owned()
            } else {
                format!("regions/{region}/subnetworks/{subnet}")
            };
            nic.insert("subnetwork".to_owned(), Value::String(full_sub));
        }
        if !self.config.no_external_ip {
            nic.insert(
                "accessConfigs".to_owned(),
                json!([{ "name": "External NAT", "type": "ONE_TO_ONE_NAT" }]),
            );
        }

        let (eff_metadata, labels) = self.effective_metadata_and_labels(
            attempt.role,
            &attempt.machine_type,
            trusted_tenant_scope,
        );
        let mut metadata_items: Vec<Value> = eff_metadata
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": v }))
            .collect();
        if let Some(script_path) = &self.config.startup_script_path {
            let script_text = fs::read_to_string(script_path).map_err(|error| {
                format!(
                    "failed to read GCE startup script {}: {error}",
                    script_path.display()
                )
            })?;
            metadata_items.push(json!({ "key": "startup-script", "value": script_text }));
        }

        let mut payload = serde_json::Map::new();
        payload.insert("name".to_owned(), Value::String(trimmed_name.to_owned()));
        payload.insert(
            "machineType".to_owned(),
            Value::String(format!(
                "zones/{}/machineTypes/{}",
                attempt.zone, attempt.machine_type
            )),
        );
        if self.config.enable_nested_virtualization
            && !is_gce_bare_metal_machine_type(&attempt.machine_type)
        {
            payload.insert(
                "advancedMachineFeatures".to_owned(),
                json!({ "enableNestedVirtualization": true }),
            );
        }
        let attached_gpus = self.effective_gpu_count(&attempt.machine_type);
        if self.config.accelerator_count > 0
            && let Some(accel_type) = self
                .config
                .accelerator_type
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            let accel_ref = if accel_type.contains('/') {
                accel_type.to_owned()
            } else {
                format!("zones/{}/acceleratorTypes/{accel_type}", attempt.zone)
            };
            payload.insert(
                "guestAccelerators".to_owned(),
                json!([{
                    "acceleratorType": accel_ref,
                    "acceleratorCount": self.config.accelerator_count
                }]),
            );
        }
        if attempt.spot {
            payload.insert(
                "scheduling".to_owned(),
                json!({
                    "provisioningModel": "SPOT",
                    "instanceTerminationAction": "DELETE",
                    "automaticRestart": false,
                    "onHostMaintenance": "TERMINATE"
                }),
            );
        } else if attached_gpus > 0 {
            payload.insert(
                "scheduling".to_owned(),
                json!({
                    "provisioningModel": "STANDARD",
                    "automaticRestart": true,
                    "onHostMaintenance": "TERMINATE"
                }),
            );
        }
        payload.insert("disks".to_owned(), Value::Array(disks));
        payload.insert(
            "networkInterfaces".to_owned(),
            Value::Array(vec![Value::Object(nic)]),
        );
        if let Some(sa) = self
            .config
            .service_account
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            payload.insert(
                "serviceAccounts".to_owned(),
                json!([{
                    "email": sa,
                    "scopes": ["https://www.googleapis.com/auth/cloud-platform"]
                }]),
            );
        }
        if !metadata_items.is_empty() {
            payload.insert("metadata".to_owned(), json!({ "items": metadata_items }));
        }
        payload.insert(
            "labels".to_owned(),
            Value::Object(
                labels
                    .into_iter()
                    .map(|(k, v)| (k, Value::String(v)))
                    .collect(),
            ),
        );
        Ok(Value::Object(payload))
    }

    fn resolve_rest_access_token(&self) -> Result<String, String> {
        if let Some(token) = self
            .config
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return Ok(token.to_owned());
        }
        let endpoint = HttpEndpoint::parse(GCE_METADATA_TOKEN_ENDPOINT)?;
        let (status, body) = http_client::request_with_headers_and_ca(
            &endpoint,
            None,
            &[("Metadata-Flavor", "Google")],
            "GET",
            GCE_METADATA_TOKEN_PATH,
            None,
            GCE_METADATA_TIMEOUT,
            None,
        )?;
        if status != 200 {
            return Err(format!(
                "GCE metadata token request returned HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            ));
        }
        let parsed: Value = serde_json::from_slice(&body)
            .map_err(|error| format!("invalid GCE metadata token JSON: {error}"))?;
        parsed
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| "GCE metadata response missing access_token".to_owned())
    }

    fn resolve_rest_endpoint(&self) -> Result<HttpEndpoint, String> {
        let raw = self
            .config
            .compute_api_base
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_GCE_API_BASE);
        HttpEndpoint::parse(raw)
    }

    fn maybe_rest_token(&self) -> Result<Option<String>, String> {
        match self.config.transport {
            GceTransportMode::Gcloud => Ok(None),
            GceTransportMode::Rest => self.resolve_rest_access_token().map(Some),
            GceTransportMode::Auto => match self.resolve_rest_access_token() {
                Ok(token) => Ok(Some(token)),
                Err(error) => {
                    if self.config.compute_api_base.is_some() {
                        Err(error)
                    } else {
                        Ok(None)
                    }
                }
            },
        }
    }

    fn list_instances_rest(&self, token: &str) -> Result<Vec<CloudWorkerInstance>, String> {
        let endpoint = self.resolve_rest_endpoint()?;
        let mut all = Vec::new();
        for zone in self.all_zones() {
            let path = Self::gce_rest_path(
                &endpoint,
                &format!("/projects/{}/zones/{zone}/instances", self.config.project),
            );
            let (status, body) =
                http_client::request(&endpoint, Some(token), "GET", &path, None, GCE_API_TIMEOUT)?;
            if status != 200 {
                return Err(format!(
                    "GCE REST instances.list ({zone}) failed with HTTP {status}: {}",
                    String::from_utf8_lossy(&body).trim()
                ));
            }
            let parsed: Value = serde_json::from_slice(&body)
                .map_err(|error| format!("failed to decode GCE REST list JSON: {error}"))?;
            if let Some(items) = parsed.get("items").and_then(Value::as_array) {
                all.extend(self.decode_instance_items(items, true));
            }
        }
        Ok(all)
    }

    fn create_instance_rest(
        &self,
        name: &str,
        role: ScaleUpRole,
        trusted_tenant_scope: Option<&str>,
        token: &str,
    ) -> Result<CloudWorkerInstance, String> {
        let endpoint = self.resolve_rest_endpoint()?;
        let attempts = self.provision_attempts(role);
        let mut last_error = String::new();
        for (idx, attempt) in attempts.iter().enumerate() {
            let payload = self.build_create_rest_payload_for_request_and_attempt(
                name,
                attempt,
                trusted_tenant_scope,
            )?;
            let body = serde_json::to_vec(&payload)
                .map_err(|error| format!("failed to encode GCE REST create payload: {error}"))?;
            let path = Self::gce_rest_path(
                &endpoint,
                &format!(
                    "/projects/{}/zones/{}/instances",
                    self.config.project, attempt.zone
                ),
            );
            let (status, resp_body) = http_client::request(
                &endpoint,
                Some(token),
                "POST",
                &path,
                Some(&body),
                GCE_API_TIMEOUT,
            )?;
            if (200..300).contains(&status) {
                return Ok(CloudWorkerInstance {
                    name: name.to_owned(),
                    zone: attempt.zone.clone(),
                    machine_type: attempt.machine_type.clone(),
                    spot: attempt.spot,
                    created_unix_ms: unix_now_ms(),
                    trusted_tenant_scope: trusted_tenant_scope.map(ToOwned::to_owned),
                });
            }
            let err_text = format!(
                "GCE REST instances.insert failed with HTTP {status}: {}",
                String::from_utf8_lossy(&resp_body).trim()
            );
            let has_more = idx + 1 < attempts.len();
            if has_more && is_gce_stockout_error(&err_text) {
                last_error = err_text;
                continue;
            }
            return Err(err_text);
        }
        Err(if last_error.is_empty() {
            "no GCE provisioning attempts configured".to_owned()
        } else {
            last_error
        })
    }

    fn delete_instance_rest(&self, name: &str, zone: &str, token: &str) -> Result<(), String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        let endpoint = self.resolve_rest_endpoint()?;
        let path = Self::gce_rest_path(
            &endpoint,
            &format!(
                "/projects/{}/zones/{zone}/instances/{trimmed_name}",
                self.config.project
            ),
        );
        let (status, body) = http_client::request(
            &endpoint,
            Some(token),
            "DELETE",
            &path,
            None,
            GCE_API_TIMEOUT,
        )?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!(
                "GCE REST instances.delete failed with HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            ))
        }
    }
}

impl CloudWorkerDriver for GceWorkerDriver {
    fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String> {
        if let Some(token) = self.maybe_rest_token()? {
            return self.list_instances_rest(&token);
        }
        let args = self.build_list_args();
        let output = Command::new("gcloud")
            .args(&args)
            .output()
            .map_err(|error| format!("failed to execute gcloud instances list: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("gcloud instances list failed: {}", stderr.trim()));
        }
        self.parse_list_json(&output.stdout)
    }

    fn create_instance(&self, name: &str) -> Result<CloudWorkerInstance, String> {
        self.create_instance_with_role(name, ScaleUpRole::Burst)
    }

    fn create_instance_with_role(
        &self,
        name: &str,
        role: ScaleUpRole,
    ) -> Result<CloudWorkerInstance, String> {
        let req = ProvisionRequest {
            name: name.to_owned(),
            role,
            trusted_tenant_scope: None,
            isolation_class: None,
        };
        self.create_instance_for_request(&req)
    }

    fn create_instance_for_request(
        &self,
        request: &ProvisionRequest,
    ) -> Result<CloudWorkerInstance, String> {
        let scope = request.trusted_tenant_scope.as_deref();
        if let Some(token) = self.maybe_rest_token()? {
            return self.create_instance_rest(&request.name, request.role, scope, &token);
        }
        self.create_instance_for_request_with_runner(&request.name, request.role, scope, |args| {
            let output = Command::new("gcloud")
                .args(args)
                .output()
                .map_err(|error| format!("failed to execute gcloud instances create: {error}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("gcloud instances create failed: {}", stderr.trim()));
            }
            Ok(())
        })
    }

    fn create_instances_batch_dyn(
        &self,
        requests: &[(String, ScaleUpRole)],
    ) -> Result<Vec<CloudWorkerInstance>, String> {
        let rich: Vec<ProvisionRequest> = requests
            .iter()
            .map(|(name, role)| ProvisionRequest {
                name: name.clone(),
                role: *role,
                trusted_tenant_scope: None,
                isolation_class: None,
            })
            .collect();
        self.create_instances_for_requests_dyn(&rich)
    }

    fn create_instances_for_requests_dyn(
        &self,
        requests: &[ProvisionRequest],
    ) -> Result<Vec<CloudWorkerInstance>, String> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        if !self.config.use_bulk_insert || self.config.transport == GceTransportMode::Gcloud {
            return default_create_instances_for_requests(self, requests);
        }
        let endpoint = self.resolve_rest_endpoint()?;
        let token = match self.config.transport {
            GceTransportMode::Rest => self.resolve_rest_access_token()?,
            GceTransportMode::Auto => match self.resolve_access_token() {
                Ok(tok) => tok,
                Err(err) => {
                    if self.config.compute_api_base.is_some() {
                        return Err(err);
                    }
                    return default_create_instances_for_requests(self, requests);
                }
            },
            GceTransportMode::Gcloud => unreachable!(),
        };

        // Group strictly by (role, trusted_tenant_scope) so atomic bulkInsert
        // NEVER mixes tenant metadata/labels across tenants.
        let mut groups: BTreeMap<(u8, Option<String>), (ScaleUpRole, Vec<String>)> =
            BTreeMap::new();
        for req in requests {
            let role_ord = match req.role {
                ScaleUpRole::Seed => 0_u8,
                ScaleUpRole::Burst => 1_u8,
            };
            let key = (role_ord, req.trusted_tenant_scope.clone());
            groups
                .entry(key)
                .or_insert_with(|| (req.role, Vec::new()))
                .1
                .push(req.name.clone());
        }
        let mut created = Vec::with_capacity(requests.len());
        for ((_, scope), (role, names)) in groups {
            created.extend(self.bulk_insert_role_group(
                &endpoint,
                &token,
                &names,
                role,
                scope.as_deref(),
            )?);
        }
        Ok(created)
    }

    fn delete_instance(&self, name: &str) -> Result<(), String> {
        // Resolve the actual zone when fallback zones are configured.
        // Do not swallow `list_instances()` errors into a primary-zone 404 false-Ok.
        let target_zone = if self.config.fallback_zones.is_empty() {
            self.config.zone.clone()
        } else {
            self.list_instances()?
                .into_iter()
                .find(|i| i.name == name)
                .map_or_else(|| self.config.zone.clone(), |i| i.zone)
        };
        if let Some(token) = self.maybe_rest_token()? {
            return self.delete_instance_rest(name, &target_zone, &token);
        }
        let args = self.build_delete_args_in_zone(name, &target_zone)?;
        let output = Command::new("gcloud")
            .args(&args)
            .output()
            .map_err(|error| format!("failed to execute gcloud instances delete: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("gcloud instances delete failed: {}", stderr.trim()));
        }
        Ok(())
    }
}

fn default_create_instances_batch<D: CloudWorkerDriver + ?Sized>(
    driver: &D,
    requests: &[(String, ScaleUpRole)],
) -> Result<Vec<CloudWorkerInstance>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    if requests.len() == 1 {
        let (name, role) = &requests[0];
        return Ok(vec![driver.create_instance_with_role(name, *role)?]);
    }
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(requests.len());
        for (name, role) in requests {
            handles.push(scope.spawn(move || driver.create_instance_with_role(name, *role)));
        }
        let mut created = Vec::with_capacity(requests.len());
        for handle in handles {
            let instance = handle
                .join()
                .map_err(|_| "concurrent worker provisioning thread panicked".to_owned())??;
            created.push(instance);
        }
        Ok(created)
    })
}

fn default_create_instances_for_requests<D: CloudWorkerDriver + ?Sized>(
    driver: &D,
    requests: &[ProvisionRequest],
) -> Result<Vec<CloudWorkerInstance>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    if requests.len() == 1 {
        return Ok(vec![driver.create_instance_for_request(&requests[0])?]);
    }
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(requests.len());
        for req in requests {
            handles.push(scope.spawn(move || driver.create_instance_for_request(req)));
        }
        let mut created = Vec::with_capacity(requests.len());
        for handle in handles {
            let instance = handle
                .join()
                .map_err(|_| "concurrent worker provisioning thread panicked".to_owned())??;
            created.push(instance);
        }
        Ok(created)
    })
}

/// Configuration for the cloud-agnostic HTTP/REST [`HttpWorkerDriver`].
///
/// Any cloud provider or bare-metal fleet (AWS, Hetzner, Alibaba, OVH, Vultr,
/// internal CMDB/provisioning webhook) can plug into `mabox` by exposing three
/// JSON endpoints:
/// - `GET /instances` -> `CloudWorkerInstance[]` or `{"instances": [...]}`
/// - `POST /instances` with `{"name", "role", "pool"}` -> `CloudWorkerInstance`
/// - `DELETE /instances/{name}` -> `200`/`202`/`204`/`404`
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HttpWorkerDriverConfig {
    pub endpoint: String,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default = "default_driver_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default = "default_instance_prefix")]
    pub instance_prefix: String,
}

const fn default_driver_timeout_secs() -> u64 {
    DEFAULT_DRIVER_HTTP_TIMEOUT_SECS
}

fn default_instance_prefix() -> String {
    "mabox-worker".to_owned()
}

impl HttpWorkerDriverConfig {
    /// Parses an [`HttpWorkerDriverConfig`] from `MABOX_HTTP_DRIVER_*` env vars.
    #[must_use]
    pub fn from_env() -> Self {
        let endpoint = env_non_empty(&["MABOX_HTTP_DRIVER_ENDPOINT"]).unwrap_or_default();
        let bearer_token = env_non_empty(&["MABOX_HTTP_DRIVER_TOKEN"]);
        let timeout_secs = std::env::var("MABOX_HTTP_DRIVER_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_DRIVER_HTTP_TIMEOUT_SECS);
        let pool = env_non_empty(&["MABOX_HTTP_DRIVER_POOL", "MABOX_AUTOSCALER_POOL"]);
        let instance_prefix = env_non_empty(&[
            "MABOX_WORKER_INSTANCE_PREFIX",
            "MABOX_HTTP_DRIVER_INSTANCE_PREFIX",
        ])
        .unwrap_or_else(default_instance_prefix);
        Self {
            endpoint,
            bearer_token,
            timeout_secs,
            pool,
            instance_prefix,
        }
    }
}

/// Cloud-agnostic HTTP/HTTPS webhook implementation of [`CloudWorkerDriver`].
#[derive(Clone, Debug)]
pub struct HttpWorkerDriver {
    endpoint: HttpEndpoint,
    config: HttpWorkerDriverConfig,
}

impl HttpWorkerDriver {
    /// Creates a validated cloud-agnostic HTTP worker driver.
    ///
    /// # Errors
    ///
    /// Returns an error if `config.endpoint` is empty or invalid.
    pub fn new(config: HttpWorkerDriverConfig) -> Result<Self, String> {
        let endpoint = HttpEndpoint::parse(&config.endpoint)?;
        Ok(Self { endpoint, config })
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.config.timeout_secs.max(1))
    }
}

impl CloudWorkerDriver for HttpWorkerDriver {
    fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String> {
        let path = match self.config.pool.as_deref() {
            Some(pool) if !pool.is_empty() => format!("/instances?pool={pool}"),
            _ => "/instances".to_owned(),
        };
        let (status, body) = http_client::request(
            &self.endpoint,
            self.config.bearer_token.as_deref(),
            "GET",
            &path,
            None,
            self.timeout(),
        )?;
        if status != 200 {
            return Err(format!(
                "http worker driver GET {path} failed with HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            ));
        }
        let parsed: Value = serde_json::from_slice(&body)
            .map_err(|error| format!("failed to decode http worker driver list JSON: {error}"))?;
        if parsed.is_array() {
            serde_json::from_value(parsed)
                .map_err(|error| format!("invalid CloudWorkerInstance array: {error}"))
        } else if let Some(arr) = parsed.get("instances") {
            serde_json::from_value(arr.clone())
                .map_err(|error| format!("invalid instances array: {error}"))
        } else {
            Err(
                "http worker driver list response must be a JSON array or {\"instances\":[...]}"
                    .to_owned(),
            )
        }
    }

    fn create_instance(&self, name: &str) -> Result<CloudWorkerInstance, String> {
        self.create_instance_with_role(name, ScaleUpRole::Burst)
    }

    fn create_instance_with_role(
        &self,
        name: &str,
        role: ScaleUpRole,
    ) -> Result<CloudWorkerInstance, String> {
        let req = ProvisionRequest {
            name: name.to_owned(),
            role,
            trusted_tenant_scope: None,
            isolation_class: None,
        };
        self.create_instance_for_request(&req)
    }

    fn create_instance_for_request(
        &self,
        request: &ProvisionRequest,
    ) -> Result<CloudWorkerInstance, String> {
        let trimmed = request.name.trim();
        if trimmed.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        let mut payload = serde_json::Map::new();
        payload.insert("name".to_owned(), json!(trimmed));
        payload.insert("role".to_owned(), json!(request.role.as_str()));
        payload.insert("pool".to_owned(), json!(self.config.pool));
        if let Some(scope) = &request.trusted_tenant_scope {
            payload.insert("trusted_tenant_scope".to_owned(), json!(scope));
        }
        if let Some(cls) = request.isolation_class {
            payload.insert("isolation_class".to_owned(), json!(cls.as_str()));
        }
        let body = serde_json::to_vec(&Value::Object(payload))
            .map_err(|error| format!("failed to encode http worker create payload: {error}"))?;
        let (status, resp_body) = http_client::request(
            &self.endpoint,
            self.config.bearer_token.as_deref(),
            "POST",
            "/instances",
            Some(&body),
            self.timeout(),
        )?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "http worker driver POST /instances failed with HTTP {status}: {}",
                String::from_utf8_lossy(&resp_body).trim()
            ));
        }
        if resp_body.iter().all(u8::is_ascii_whitespace) {
            return Ok(CloudWorkerInstance {
                name: trimmed.to_owned(),
                zone: self
                    .config
                    .pool
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
                machine_type: "custom".to_owned(),
                spot: false,
                created_unix_ms: unix_now_ms(),
                trusted_tenant_scope: request.trusted_tenant_scope.clone(),
            });
        }
        let mut decoded =
            serde_json::from_slice::<CloudWorkerInstance>(&resp_body).unwrap_or_else(|_| {
                CloudWorkerInstance {
                    name: trimmed.to_owned(),
                    zone: self
                        .config
                        .pool
                        .clone()
                        .unwrap_or_else(|| "default".to_owned()),
                    machine_type: "custom".to_owned(),
                    spot: false,
                    created_unix_ms: unix_now_ms(),
                    trusted_tenant_scope: request.trusted_tenant_scope.clone(),
                }
            });
        if decoded.trusted_tenant_scope.is_none() {
            decoded
                .trusted_tenant_scope
                .clone_from(&request.trusted_tenant_scope);
        }
        Ok(decoded)
    }

    fn delete_instance(&self, name: &str) -> Result<(), String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        let path = format!("/instances/{trimmed}");
        let (status, body) = http_client::request(
            &self.endpoint,
            self.config.bearer_token.as_deref(),
            "DELETE",
            &path,
            None,
            self.timeout(),
        )?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!(
                "http worker driver DELETE {path} failed with HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            ))
        }
    }
}

/// Result of resolving the active cloud-agnostic [`CloudWorkerDriver`] from environment policy.
pub struct ResolvedWorkerDriver {
    pub driver_kind: String,
    pub instance_prefix: String,
    pub hint_machine_type: String,
    pub driver: Option<Arc<dyn CloudWorkerDriver>>,
}

/// Resolves a [`CloudWorkerDriver`] from cloud-agnostic `MABOX_WORKER_DRIVER` policy
/// (`auto` | `http` | `static` | `gce` | `none`), completely shielding control-plane
/// and autoscaler callers from underlying cloud/machine specifics.
///
/// # Errors
///
/// Returns an error if the selected driver is misconfigured or unrecognized.
pub fn worker_driver_from_env(
    control_endpoint: Option<&str>,
) -> Result<ResolvedWorkerDriver, String> {
    let raw_kind = env_non_empty(&["MABOX_WORKER_DRIVER"]).unwrap_or_else(|| "auto".to_owned());
    let kind = raw_kind.to_ascii_lowercase();
    let generic_prefix = env_non_empty(&["MABOX_WORKER_INSTANCE_PREFIX"]);

    let selected = match kind.as_str() {
        "auto" => {
            if env_non_empty(&["MABOX_HTTP_DRIVER_ENDPOINT"]).is_some() {
                "http"
            } else if !env_csv(&["MABOX_STATIC_WORKERS"]).is_empty() {
                "static"
            } else if env_non_empty(&["MABOX_GCE_PROJECT", "MABOX_GCP_PROJECT"]).is_some() {
                "gce"
            } else {
                "none"
            }
        }
        "http" | "webhook" => "http",
        "static" | "baremetal" | "bare_metal" => "static",
        "gce" | "gcp" => "gce",
        "none" | "disabled" => "none",
        other => {
            return Err(format!(
                "unsupported MABOX_WORKER_DRIVER {other:?}; use auto, http, static, gce, or none"
            ));
        }
    };

    match selected {
        "http" => {
            let cfg = HttpWorkerDriverConfig::from_env();
            let instance_prefix = generic_prefix.unwrap_or_else(|| cfg.instance_prefix.clone());
            let driver = HttpWorkerDriver::new(cfg)?;
            Ok(ResolvedWorkerDriver {
                driver_kind: "http".to_owned(),
                instance_prefix,
                hint_machine_type: String::new(),
                driver: Some(Arc::new(driver)),
            })
        }
        "static" => {
            let hosts = env_csv(&["MABOX_STATIC_WORKERS"]);
            let zone = env_non_empty(&["MABOX_STATIC_ZONE"]).unwrap_or_else(|| "static".to_owned());
            let machine_type = env_non_empty(&["MABOX_STATIC_MACHINE_TYPE"])
                .unwrap_or_else(|| "bare-metal".to_owned());
            let instance_prefix = generic_prefix.unwrap_or_else(default_instance_prefix);
            let driver = StaticPoolDriver::new(hosts, &zone, &machine_type);
            Ok(ResolvedWorkerDriver {
                driver_kind: "static".to_owned(),
                instance_prefix,
                hint_machine_type: String::new(),
                driver: Some(Arc::new(driver)),
            })
        }
        "gce" => {
            let gce = GceWorkerConfig::from_env(control_endpoint);
            let instance_prefix = generic_prefix.unwrap_or_else(|| gce.instance_prefix.clone());
            let hint_machine_type = gce.machine_type.clone();
            let driver = GceWorkerDriver::new(gce)?;
            Ok(ResolvedWorkerDriver {
                driver_kind: "gce".to_owned(),
                instance_prefix,
                hint_machine_type,
                driver: Some(Arc::new(driver)),
            })
        }
        _ => Ok(ResolvedWorkerDriver {
            driver_kind: "none".to_owned(),
            instance_prefix: generic_prefix.unwrap_or_else(default_instance_prefix),
            hint_machine_type: String::new(),
            driver: None,
        }),
    }
}

/// Fixed bare-metal / Hetzner / on-premises worker pool driver.
///
/// Never provisions or deletes machines; reports a fixed set of known physical
/// hosts so static pools participate seamlessly in mild overcommit sponge
/// monitoring, idle-first rebalance, and defragmentation alongside cloud pools.
#[derive(Clone, Debug, Default)]
pub struct StaticPoolDriver {
    instances: Vec<CloudWorkerInstance>,
}

impl StaticPoolDriver {
    /// Creates a static driver backed by pre-provisioned physical hosts.
    #[must_use]
    pub fn new(host_names: Vec<String>, zone: &str, machine_type: &str) -> Self {
        let instances = host_names
            .into_iter()
            .map(|name| CloudWorkerInstance {
                name,
                zone: zone.to_owned(),
                machine_type: machine_type.to_owned(),
                spot: false,
                created_unix_ms: 0,
                trusted_tenant_scope: None,
            })
            .collect();
        Self { instances }
    }
}

impl CloudWorkerDriver for StaticPoolDriver {
    fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String> {
        Ok(self.instances.clone())
    }

    fn create_instance(&self, name: &str) -> Result<CloudWorkerInstance, String> {
        Err(format!(
            "static bare-metal pool does not auto-provision VM {name:?}"
        ))
    }

    fn delete_instance(&self, name: &str) -> Result<(), String> {
        Err(format!(
            "static bare-metal pool does not auto-terminate host {name:?}"
        ))
    }
}

const fn default_one_usize() -> usize {
    1
}

const fn default_hybrid_max_spillover_nodes() -> usize {
    4
}

/// Cloud-agnostic hybrid fast-boot spillover binding between a slower primary
/// pool (e.g., high-core bare-metal hosts taking 3–5 minutes to physically
/// boot) and a fast-boot VM spillover pool (15–30 s ready) backed by any
/// [`CloudWorkerDriver`] (`GceWorkerDriver`, `HttpWorkerDriver`, etc.).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HybridTierPolicy {
    /// Primary high-density / bare-metal pool (e.g., `"baremetal-au"`).
    pub primary_pool: String,
    /// Fast-boot VM spillover pool (e.g., `"fastboot-au"`).
    pub spillover_pool: String,
    /// Minimum unserved sandboxes on `primary_pool` (pending or on preempting
    /// nodes without healthy primary headroom) required to trigger fast-boot
    /// spillover (default `1`).
    #[serde(default = "default_one_usize")]
    pub min_trigger_sandboxes: usize,
    /// Maximum concurrent spillover instances launched while primary hosts
    /// provision or recover from preemption (default `4`).
    #[serde(default = "default_hybrid_max_spillover_nodes")]
    pub max_spillover_nodes: usize,
    /// Whether to trigger cross-pool drain-back from `spillover_pool` onto
    /// `primary_pool` once primary nodes are healthy with spare headroom.
    #[serde(default = "default_true")]
    pub drain_back_to_primary: bool,
}

impl HybridTierPolicy {
    /// Creates a hybrid tier binding with standard defaults (`min_trigger_sandboxes = 1`,
    /// `max_spillover_nodes = 4`, `drain_back_to_primary = true`).
    #[must_use]
    pub fn new(primary_pool: impl Into<String>, spillover_pool: impl Into<String>) -> Self {
        Self {
            primary_pool: crate::normalize_pool_id(&primary_pool.into()).to_owned(),
            spillover_pool: crate::normalize_pool_id(&spillover_pool.into()).to_owned(),
            min_trigger_sandboxes: 1,
            max_spillover_nodes: 4,
            drain_back_to_primary: true,
        }
    }
}

/// Entry registered inside [`MultiPoolAutoscaler`] for one co-located cloud/region pool.
pub struct PoolAutoscalerEntry {
    pub policy: AutoscalerPolicy,
    pub state: AutoscalerState,
    pub driver: Box<dyn CloudWorkerDriver>,
}

/// Multi-cloud / multi-pool autoscaler coordinator routing each worker pool
/// (`gcp-us-central1`, `hetzner-eu`, etc.) to its own policy and [`CloudWorkerDriver`],
/// with optional cloud-agnostic [`HybridTierPolicy`] fast-boot spillover bindings.
#[derive(Default)]
pub struct MultiPoolAutoscaler {
    pools: BTreeMap<String, PoolAutoscalerEntry>,
    hybrid_tiers: Vec<HybridTierPolicy>,
}

impl MultiPoolAutoscaler {
    /// Creates an empty multi-pool coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a pool with its policy and cloud driver (automatically scoping `policy.pool`).
    pub fn register_pool(
        &mut self,
        pool: impl Into<String>,
        mut policy: AutoscalerPolicy,
        driver: Box<dyn CloudWorkerDriver>,
    ) {
        let pool_id = crate::normalize_pool_id(&pool.into()).to_owned();
        policy.pool = Some(pool_id.clone());
        self.pools.insert(
            pool_id,
            PoolAutoscalerEntry {
                policy,
                state: AutoscalerState::new(),
                driver,
            },
        );
    }

    /// Toggles rebalance planning for a registered pool. Returns `false` if the
    /// pool is not registered.
    pub fn set_pool_rebalance_enabled(&mut self, pool: &str, enabled: bool) -> bool {
        let pool_id = crate::normalize_pool_id(pool);
        let Some(entry) = self.pools.get_mut(pool_id) else {
            return false;
        };
        entry.policy.enable_rebalance = enabled;
        if enabled {
            entry.policy.disable_rebalance_pools.remove(pool_id);
        } else {
            entry
                .policy
                .disable_rebalance_pools
                .insert(pool_id.to_owned());
        }
        true
    }

    /// Toggles low-utilization defragmentation for a registered pool. Returns
    /// `false` if the pool is not registered.
    pub fn set_pool_defrag_enabled(&mut self, pool: &str, enabled: bool) -> bool {
        let pool_id = crate::normalize_pool_id(pool);
        let Some(entry) = self.pools.get_mut(pool_id) else {
            return false;
        };
        entry.policy.enable_defrag = enabled;
        if enabled {
            entry.policy.disable_defrag_pools.remove(pool_id);
        } else {
            entry.policy.disable_defrag_pools.insert(pool_id.to_owned());
        }
        true
    }

    /// Registers a cloud-agnostic hybrid fast-boot spillover binding between a
    /// primary (e.g., bare-metal) pool and a fast-boot VM spillover pool.
    pub fn register_hybrid_tier(&mut self, mut tier: HybridTierPolicy) {
        let primary = crate::normalize_pool_id(&tier.primary_pool).to_owned();
        let spillover = crate::normalize_pool_id(&tier.spillover_pool).to_owned();
        tier.primary_pool = primary;
        tier.spillover_pool = spillover;
        if tier.primary_pool != tier.spillover_pool {
            self.hybrid_tiers.push(tier);
        }
    }

    /// Evaluates one registered pool against `control_state`.
    ///
    /// # Errors
    ///
    /// Returns an error if the pool is not registered or its driver fails to list instances.
    pub fn reconcile_pool(
        &mut self,
        pool: &str,
        control_state: &ControlState,
        now_unix_ms: u64,
    ) -> Result<AutoscalerDecision, String> {
        let pool_id = crate::normalize_pool_id(pool);
        let entry = self
            .pools
            .get_mut(pool_id)
            .ok_or_else(|| format!("autoscaler pool {pool_id:?} is not registered"))?;
        let instances = entry.driver.list_instances()?;
        Ok(entry
            .state
            .reconcile(&entry.policy, control_state, &instances, now_unix_ms))
    }

    /// Evaluates every registered pool and applies any registered
    /// [`HybridTierPolicy`] fast-boot spillover and bare-metal drain-back rules.
    ///
    /// # Errors
    ///
    /// Returns an error if any pool driver fails to list instances.
    pub fn reconcile_all(
        &mut self,
        control_state: &ControlState,
        now_unix_ms: u64,
    ) -> Result<BTreeMap<String, AutoscalerDecision>, String> {
        let mut out = BTreeMap::new();
        let mut pool_instances: BTreeMap<String, Vec<CloudWorkerInstance>> = BTreeMap::new();
        for (pool_id, entry) in &mut self.pools {
            let instances = entry.driver.list_instances()?;
            let decision =
                entry
                    .state
                    .reconcile(&entry.policy, control_state, &instances, now_unix_ms);
            pool_instances.insert(pool_id.clone(), instances);
            out.insert(pool_id.clone(), decision);
        }
        self.apply_hybrid_tiers(control_state, &pool_instances, now_unix_ms, &mut out);
        Ok(out)
    }

    #[allow(clippy::too_many_lines)]
    fn apply_hybrid_tiers(
        &self,
        control_state: &ControlState,
        pool_instances: &BTreeMap<String, Vec<CloudWorkerInstance>>,
        now_unix_ms: u64,
        decisions: &mut BTreeMap<String, AutoscalerDecision>,
    ) {
        let capacities = control_state.node_capacities();
        for tier in &self.hybrid_tiers {
            let (Some(primary_entry), Some(spillover_entry)) = (
                self.pools.get(&tier.primary_pool),
                self.pools.get(&tier.spillover_pool),
            ) else {
                continue;
            };
            let primary_insts = pool_instances
                .get(&tier.primary_pool)
                .map_or(&[][..], Vec::as_slice);
            let spillover_insts = pool_instances
                .get(&tier.spillover_pool)
                .map_or(&[][..], Vec::as_slice);

            let primary_inst_names: std::collections::HashSet<&str> =
                primary_insts.iter().map(|i| i.name.as_str()).collect();
            let spillover_inst_names: std::collections::HashSet<&str> =
                spillover_insts.iter().map(|i| i.name.as_str()).collect();

            let mut primary_healthy_spare_cpu = 0_u64;
            let mut primary_healthy_spare_mem = 0_u64;
            let mut primary_healthy_nodes = 0_usize;
            let mut primary_preempting_nodes: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            let mut primary_live_node_names: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for node in &capacities {
                if node.pool != tier.primary_pool || !primary_inst_names.contains(node.id.as_str())
                {
                    continue;
                }
                primary_live_node_names.insert(node.id.as_str());
                if node.preempting {
                    primary_preempting_nodes.insert(node.id.as_str());
                } else if node.schedulable
                    && (primary_entry.policy.max_host_memory_used_pct == 0
                        || node.host_memory_used_pct
                            < primary_entry.policy.max_host_memory_used_pct)
                    && (primary_entry.policy.max_host_cpu_used_pct == 0
                        || node.host_cpu_used_pct < primary_entry.policy.max_host_cpu_used_pct)
                {
                    primary_healthy_nodes += 1;
                    primary_healthy_spare_cpu =
                        primary_healthy_spare_cpu.saturating_add(u64::from(node.available_cpu));
                    primary_healthy_spare_mem =
                        primary_healthy_spare_mem.saturating_add(node.available_memory_mib);
                }
            }

            let primary_booting = primary_insts
                .iter()
                .filter(|inst| !primary_live_node_names.contains(inst.name.as_str()))
                .count()
                .saturating_add(
                    decisions
                        .get(&tier.primary_pool)
                        .map_or(0, |d| d.scale_up_count),
                );

            // Tally primary-pool demand (pending + running on preempting primary
            // nodes) that currently healthy live primary nodes cannot serve.
            let mut remaining_primary_cpu = primary_healthy_spare_cpu;
            let mut remaining_primary_mem = primary_healthy_spare_mem;
            let mut unserved_sandboxes = 0_usize;
            let mut unserved_cpu = 0_u64;
            let mut unserved_mem = 0_u64;
            for sandbox in &control_state.sandboxes {
                let is_pending_for_primary = sandbox.observed == crate::SandboxStateWire::Creating
                    && sandbox.desired == crate::DesiredState::Running
                    && sandbox.assigned_node.is_none()
                    && sandbox.pool_id() == tier.primary_pool;
                let is_on_preempting_primary = sandbox.observed == crate::SandboxStateWire::Running
                    && sandbox.desired == crate::DesiredState::Running
                    && sandbox
                        .assigned_node
                        .as_deref()
                        .is_some_and(|node_id| primary_preempting_nodes.contains(node_id));
                if !is_pending_for_primary && !is_on_preempting_primary {
                    continue;
                }
                let need_cpu = u64::from(sandbox.spec.vcpu_count);
                let need_mem = u64::from(sandbox.spec.memory_mib);
                if remaining_primary_cpu >= need_cpu && remaining_primary_mem >= need_mem {
                    remaining_primary_cpu -= need_cpu;
                    remaining_primary_mem -= need_mem;
                } else {
                    unserved_sandboxes += 1;
                    unserved_cpu = unserved_cpu.saturating_add(need_cpu);
                    unserved_mem = unserved_mem.saturating_add(need_mem);
                }
            }

            let Some(spill_decision) = decisions.get_mut(&tier.spillover_pool) else {
                continue;
            };

            if unserved_sandboxes >= tier.min_trigger_sandboxes.max(1) {
                let mut spill_live_names: std::collections::HashSet<&str> =
                    std::collections::HashSet::new();
                let mut spill_spare_cpu = 0_u64;
                let mut spill_spare_mem = 0_u64;
                for node in &capacities {
                    if node.pool != tier.spillover_pool
                        || !spillover_inst_names.contains(node.id.as_str())
                    {
                        continue;
                    }
                    spill_live_names.insert(node.id.as_str());
                    if node.schedulable && !node.preempting {
                        spill_spare_cpu =
                            spill_spare_cpu.saturating_add(u64::from(node.available_cpu));
                        spill_spare_mem = spill_spare_mem.saturating_add(node.available_memory_mib);
                    }
                }
                let spill_booting = spillover_insts
                    .iter()
                    .filter(|inst| !spill_live_names.contains(inst.name.as_str()))
                    .count();
                let inflight_spill = spill_booting.saturating_add(spill_decision.scale_up_count);
                let unit_cpu = u64::from(spillover_entry.policy.node_vcpu.max(1));
                let unit_mem = spillover_entry.policy.node_memory_mib.max(1);
                let total_spill_spare_cpu = spill_spare_cpu.saturating_add(
                    u64::try_from(inflight_spill)
                        .unwrap_or(u64::MAX)
                        .saturating_mul(unit_cpu),
                );
                let total_spill_spare_mem = spill_spare_mem.saturating_add(
                    u64::try_from(inflight_spill)
                        .unwrap_or(u64::MAX)
                        .saturating_mul(unit_mem),
                );
                let deficit_cpu = unserved_cpu.saturating_sub(total_spill_spare_cpu);
                let deficit_mem = unserved_mem.saturating_sub(total_spill_spare_mem);

                let current_plus_planned = spillover_insts
                    .len()
                    .saturating_add(spill_decision.scale_up_count);
                let ceiling = tier
                    .max_spillover_nodes
                    .min(spillover_entry.policy.max_nodes);
                let extra_nodes = if deficit_cpu > 0 || deficit_mem > 0 {
                    let by_cpu = usize::try_from(deficit_cpu.div_ceil(unit_cpu)).unwrap_or(1);
                    let by_mem = usize::try_from(deficit_mem.div_ceil(unit_mem)).unwrap_or(1);
                    by_cpu
                        .max(by_mem)
                        .min(ceiling.saturating_sub(current_plus_planned))
                } else {
                    0
                };

                if extra_nodes > 0 {
                    spill_decision.scale_up_count =
                        spill_decision.scale_up_count.saturating_add(extra_nodes);
                    spill_decision
                        .scale_up_roles
                        .extend(std::iter::repeat_n(ScaleUpRole::Burst, extra_nodes));
                    spill_decision.reason = format!(
                        "hybrid spillover: scale_up={} fast-boot VM(s) for primary pool '{}' (unserved={}, primary_booting={}, primary_preempting={})",
                        spill_decision.scale_up_count,
                        tier.primary_pool,
                        unserved_sandboxes,
                        primary_booting,
                        primary_preempting_nodes.len(),
                    );
                }
                // Never scale down fast-boot capacity while primary is still booting/preempting.
                spill_decision.scale_down_nodes.clear();
            } else if tier.drain_back_to_primary && primary_healthy_nodes > 0 {
                // Apply hysteresis headroom so spillover sandboxes only drain back
                // onto primary hosts strictly below pressure watermark - hysteresis,
                // preventing immediate spillover bounce-back (Issue #145).
                let drain_headroom_pct =
                    primary_entry.policy.scale_down_hysteresis_pct.clamp(5, 25);
                let drain_cfg = RebalanceConfig {
                    max_host_memory_used_pct: primary_entry.policy.max_host_memory_used_pct,
                    max_host_cpu_used_pct: primary_entry.policy.max_host_cpu_used_pct,
                    target_headroom_pct: drain_headroom_pct,
                    max_heartbeat_age_ms: 0,
                    now_unix_ms,
                    evacuate_overcommitted: primary_entry.policy.should_evacuate_overcommitted(),
                    ..RebalanceConfig::default()
                };
                if !control_state
                    .plan_cross_pool_drain_back(
                        &tier.spillover_pool,
                        &tier.primary_pool,
                        &drain_cfg,
                    )
                    .is_empty()
                {
                    spill_decision.trigger_rebalance = true;
                    spill_decision.rebalance_target_pool = Some(tier.primary_pool.clone());
                    spill_decision.scale_down_nodes.clear();
                    spill_decision.reason = format!(
                        "hybrid drain-back: primary pool '{}' healthy with headroom; rebalance spillover sandboxes back to primary",
                        tier.primary_pool
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ControlPlane, CreateRequest, IdempotencyKey, MemoryStore, NodeEvent, NodeHeartbeatMetrics,
        NodeId, SandboxKey,
    };
    use mabox_core::{SandboxId, SandboxSpec};
    use std::time::Duration;

    fn test_key(tenant: &str, sandbox: &str) -> SandboxKey {
        SandboxKey::new(tenant, SandboxId::new(sandbox).expect("sandbox id")).expect("key")
    }

    fn test_spec(vcpu_count: u8, memory_mib: u32) -> SandboxSpec {
        SandboxSpec {
            image_ref: "/rootfs.ext4".to_owned(),
            vcpu_count,
            memory_mib,
            hard_ttl: Some(Duration::from_secs(3600)),
            lease_ttl: Some(Duration::from_secs(600)),
            renewal_window: Duration::from_secs(60),
        }
    }

    fn make_instance(name: &str, created_unix_ms: u64) -> CloudWorkerInstance {
        CloudWorkerInstance {
            name: name.to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n4-highcpu-8".to_owned(),
            spot: true,
            created_unix_ms,
            trusted_tenant_scope: None,
        }
    }

    #[test]
    fn scale_from_zero_on_pending_sandbox_and_respect_max_nodes() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        for idx in 0..10 {
            plane
                .create(CreateRequest {
                    key: test_key("t1", &format!("sb-{idx}")),
                    spec: test_spec(2, 2048),
                    idempotency_key: IdempotencyKey::new(format!("c-{idx}")).expect("idem"),
                    now_unix_ms: 1_000,
                })
                .expect("create");
        }
        let state = plane.state().expect("state");
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 2,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            idle_cooldown_ms: 300_000,
            headroom_vcpu: 0,
            headroom_memory_mib: 0,
            enable_defrag: true,
            ..AutoscalerPolicy::default()
        };
        let mut autoscaler = AutoscalerState::new();
        // 10 sandboxes x 2 vCPU = 20 vCPU -> needs 3 nodes, clamped to max_nodes = 2.
        let decision = autoscaler.reconcile(&policy, &state, &[], 1_000);
        assert_eq!(decision.scale_up_count, 2);
        assert_eq!(
            decision.scale_up_roles,
            vec![ScaleUpRole::Burst, ScaleUpRole::Burst]
        );
        assert_eq!(decision.scale_down_nodes, Vec::<String>::new());
        assert!(!decision.trigger_defrag);
    }

    #[test]
    fn min_nodes_warm_seed_and_booting_instance_prevent_overprovisioning() {
        let plane = ControlPlane::new(MemoryStore::default());
        let state = plane.state().expect("state");
        let policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            ..AutoscalerPolicy::default()
        };
        let mut autoscaler = AutoscalerState::new();
        let d0 = autoscaler.reconcile(&policy, &state, &[], 1_000);
        assert_eq!(d0.scale_up_count, 1);
        assert_eq!(d0.scale_up_roles, vec![ScaleUpRole::Seed]);

        // Once 1 instance is booting (not yet in control_state.nodes), no more scale-up.
        let booting = vec![make_instance("mabox-worker-seed-1", 1_000)];
        let d1 = autoscaler.reconcile(&policy, &state, &booting, 2_000);
        assert_eq!(d1.scale_up_count, 0);
        assert_eq!(d1.scale_down_nodes, Vec::<String>::new());
    }

    #[test]
    fn mild_overcommit_sponge_triggers_scale_up_then_rebalance_when_new_node_arrives() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let seed = NodeId::new("mabox-worker-seed-1").expect("seed");
        // 4C/8G physical seed with 1.5x mild overcommit sponge (6C/12G effective).
        plane
            .heartbeat_with_metrics(
                seed.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 6,
                    capacity_memory_mib: 12_288,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 52,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb");

        // Launch 5 x (1 vCPU, 1536 MiB) -> 5 vCPU > 4 physical (spills into sponge without queuing!).
        for idx in 0..5 {
            let sb = format!("sb-{idx}");
            let created = plane
                .create(CreateRequest {
                    key: test_key("t1", &sb),
                    spec: test_spec(1, 1536),
                    idempotency_key: IdempotencyKey::new(format!("c-{sb}")).expect("idem"),
                    now_unix_ms: 1_000 + idx,
                })
                .expect("create");
            let cmd = plane
                .assign_node(
                    &test_key("t1", &sb),
                    &seed,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{sb}")).expect("idem"),
                )
                .expect("assign");
            plane
                .apply_node_event_at(
                    &test_key("t1", &sb),
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: sb,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    1_500 + idx,
                )
                .expect("running");
        }

        let policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            ..AutoscalerPolicy::default()
        };
        let mut autoscaler = AutoscalerState::new();
        let instances_1 = vec![make_instance("mabox-worker-seed-1", 1_000)];
        let d_burst =
            autoscaler.reconcile(&policy, &plane.state().expect("state"), &instances_1, 2_000);
        assert_eq!(d_burst.scale_up_count, 1);
        assert_eq!(d_burst.scale_up_roles, vec![ScaleUpRole::Burst]);
        assert!(!d_burst.trigger_rebalance);

        // Once the burst worker registers healthy, scale_up stops and rebalance evacuates excess.
        let burst = NodeId::new("mabox-worker-burst-2").expect("burst");
        plane
            .heartbeat_with_metrics(
                burst,
                NodeHeartbeatMetrics {
                    capacity_cpu: 12,
                    capacity_memory_mib: 22_000,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 12,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                3_000,
            )
            .expect("hb burst");
        let instances_2 = vec![
            make_instance("mabox-worker-seed-1", 1_000),
            make_instance("mabox-worker-burst-2", 2_500),
        ];
        let d_rebalance =
            autoscaler.reconcile(&policy, &plane.state().expect("state"), &instances_2, 3_500);
        assert_eq!(d_rebalance.scale_up_count, 0);
        assert!(d_rebalance.trigger_rebalance);
        assert!(!d_rebalance.trigger_defrag);
        assert_eq!(d_rebalance.scale_down_nodes, Vec::<String>::new());
    }

    #[test]
    fn idle_cooldown_scales_down_to_zero_and_resets_on_activity() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let n1 = NodeId::new("mabox-worker-1").expect("node");
        plane.heartbeat(n1.clone(), 8, 16_384, 1_000).expect("hb");
        let state_idle = plane.state().expect("state");
        let instances = vec![make_instance("mabox-worker-1", 1_000)];
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 4,
            idle_cooldown_ms: 300_000,
            ..AutoscalerPolicy::default()
        };
        let mut autoscaler = AutoscalerState::new();

        // First observation starts cooldown at t = 10_000.
        let d1 = autoscaler.reconcile(&policy, &state_idle, &instances, 10_000);
        assert_eq!(d1.scale_up_count, 0);
        assert_eq!(d1.scale_down_nodes, Vec::<String>::new());

        // Before cooldown elapses (t = 309_999): still waiting.
        let d2 = autoscaler.reconcile(&policy, &state_idle, &instances, 309_999);
        assert_eq!(d2.scale_down_nodes, Vec::<String>::new());

        // New pending sandbox resets idle timer!
        plane
            .create(CreateRequest {
                key: test_key("t1", "sb-wake"),
                spec: test_spec(1, 512),
                idempotency_key: IdempotencyKey::new("wake").expect("idem"),
                now_unix_ms: 300_000,
            })
            .expect("create");
        let state_pending = plane.state().expect("state");
        let d3 = autoscaler.reconcile(&policy, &state_pending, &instances, 300_000);
        assert_eq!(d3.scale_down_nodes, Vec::<String>::new());
        assert_eq!(autoscaler.idle_since_ms().len(), 0);

        // Back to idle at t = 400_000 -> scales down at t = 700_000.
        let d4 = autoscaler.reconcile(&policy, &state_idle, &instances, 400_000);
        assert_eq!(d4.scale_down_nodes, Vec::<String>::new());
        let d5 = autoscaler.reconcile(&policy, &state_idle, &instances, 700_000);
        assert_eq!(d5.scale_down_nodes, vec!["mabox-worker-1".to_owned()]);
    }

    #[test]
    fn reconcile_triggers_defrag_for_sparse_nodes() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let n1 = NodeId::new("mabox-worker-1").expect("n1");
        let n2 = NodeId::new("mabox-worker-2").expect("n2");
        plane.heartbeat(n1.clone(), 8, 16_384, 1_000).expect("hb1");
        plane.heartbeat(n2.clone(), 8, 16_384, 1_000).expect("hb2");

        for (sb, node) in [("sb-a", &n1), ("sb-b", &n2)] {
            let created = plane
                .create(CreateRequest {
                    key: test_key("t1", sb),
                    spec: test_spec(1, 1024),
                    idempotency_key: IdempotencyKey::new(format!("c-{sb}")).expect("idem"),
                    now_unix_ms: 1_000,
                })
                .expect("create");
            let cmd = plane
                .assign_node(
                    &test_key("t1", sb),
                    node,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{sb}")).expect("idem"),
                )
                .expect("assign");
            plane
                .apply_node_event_at(
                    &test_key("t1", sb),
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: sb.to_owned(),
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    1_500,
                )
                .expect("running");
        }

        let state = plane.state().expect("state");
        let instances = vec![
            make_instance("mabox-worker-1", 1_000),
            make_instance("mabox-worker-2", 1_000),
        ];
        let mut autoscaler = AutoscalerState::new();
        let decision =
            autoscaler.reconcile(&AutoscalerPolicy::default(), &state, &instances, 2_000);
        assert_eq!(decision.scale_up_count, 0);
        assert_eq!(decision.scale_down_nodes, Vec::<String>::new());
        assert!(decision.trigger_defrag);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gce_driver_builds_full_args_mixed_tiers_spot_fallback_and_rejects_amd() {
        let mut labels = BTreeMap::new();
        labels.insert("env".to_owned(), "prod".to_owned());
        let mut metadata = BTreeMap::new();
        metadata.insert(
            "mabox-control-endpoint".to_owned(),
            "https://mabox-control.a.run.app".to_owned(),
        );
        metadata.insert("mabox-gcs-bucket".to_owned(), "mabox-prod-cas".to_owned());
        let driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "mabox-prod".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n4-highcpu-8".to_owned(),
            seed_machine_type: Some("c3-highcpu-4".to_owned()),
            fallback_machine_types: vec!["c3-highcpu-8".to_owned()],
            fallback_zones: vec!["us-central1-b".to_owned()],
            fallback_to_on_demand: true,
            spot: true,
            startup_script_path: Some(PathBuf::from("/opt/mabox/worker-startup.sh")),
            instance_prefix: "mabox-w".to_owned(),
            labels,
            local_ssd_count: 2,
            service_account: Some("mabox-worker@mabox-prod.iam.gserviceaccount.com".to_owned()),
            network: Some("default".to_owned()),
            subnet: Some("default".to_owned()),
            image: None,
            image_family: Some("debian-12".to_owned()),
            image_project: Some("debian-cloud".to_owned()),
            boot_disk_size_gb: Some(50),
            boot_disk_type: Some("hyperdisk-balanced".to_owned()),
            metadata,
            ..GceWorkerConfig::default()
        })
        .expect("valid Intel config");

        let args = driver.build_create_args("mabox-w-01").expect("create args");
        assert!(args.contains(&"--enable-nested-virtualization".to_owned()));
        assert!(args.contains(&"--provisioning-model=SPOT".to_owned()));
        assert!(args.contains(&"--instance-termination-action=DELETE".to_owned()));
        assert!(args.contains(&"--service-account".to_owned()));
        assert!(args.contains(&"--scopes=cloud-platform".to_owned()));
        assert!(args.contains(&"--metadata".to_owned()));
        assert!(
            args.contains(
                &"mabox-control-endpoint=https://mabox-control.a.run.app,mabox-gcs-bucket=mabox-prod-cas"
                    .to_owned()
            )
        );
        assert_eq!(
            args.iter()
                .filter(|arg| arg.as_str() == "--local-ssd=interface=NVME")
                .count(),
            2
        );
        assert!(args.contains(&"startup-script=/opt/mabox/worker-startup.sh".to_owned()));
        assert!(args.contains(&"env=prod,mabox-tier=burst,managed-by=mabox-autoscaler".to_owned()));

        // Seed role uses c3-highcpu-4 first, falls back across Spot shapes/zones, then On-Demand.
        let seed_attempts = driver.provision_attempts(ScaleUpRole::Seed);
        assert_eq!(seed_attempts[0].machine_type, "c3-highcpu-4");
        assert!(seed_attempts[0].spot);
        assert_eq!(seed_attempts[0].zone, "us-central1-a");

        // Simulate Spot stockout on first 2 attempts, succeeding on 3rd attempt.
        let mut seen = Vec::new();
        let created = driver
            .create_instance_with_runner("mabox-w-seed-1", ScaleUpRole::Seed, |cmd_args| {
                seen.push(cmd_args.to_vec());
                if seen.len() <= 2 {
                    Err("ERROR: ZONE_RESOURCE_POOL_EXHAUSTED in us-central1-a".to_owned())
                } else {
                    Ok(())
                }
            })
            .expect("fallback succeeds");
        assert_eq!(seen.len(), 3);
        assert_eq!(created.machine_type, "n4-highcpu-8");
        assert!(created.spot);

        // AMD c3d / n2d and ARM t2a MUST be rejected everywhere (primary, seed, or fallback)!
        for bad in [
            "c3d-highcpu-8",
            "n2d-standard-8",
            "t2d-standard-4",
            "t2a-standard-4",
        ] {
            let err = GceWorkerDriver::new(GceWorkerConfig {
                project: "mabox-prod".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: bad.to_owned(),
                ..GceWorkerConfig::default()
            })
            .expect_err("AMD/ARM machine type must be rejected");
            assert!(
                err.contains("AMD/ARM"),
                "expected AMD/ARM rejection message for {bad}, got {err}"
            );
        }

        // AMD n4d (EPYC Turin) and native *-metal bare-metal SKUs MUST be accepted,
        // and *-metal SKUs must omit --enable-nested-virtualization!
        let n4d_driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "mabox-prod".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n4d-highcpu-16".to_owned(),
            fallback_machine_types: vec![
                "c3-highcpu-22".to_owned(),
                "c3-standard-192-metal".to_owned(),
                "c3d-standard-360-metal".to_owned(),
            ],
            ..GceWorkerConfig::default()
        })
        .expect("n4d and *-metal SKUs must be accepted");
        let n4d_args = n4d_driver
            .build_create_args("mabox-w-n4d-1")
            .expect("n4d args");
        assert!(n4d_args.contains(&"--enable-nested-virtualization".to_owned()));

        let metal_attempt = GceProvisionAttempt {
            zone: "us-central1-a".to_owned(),
            machine_type: "c3-standard-192-metal".to_owned(),
            spot: true,
            role: ScaleUpRole::Burst,
        };
        let metal_args = n4d_driver
            .build_create_args_for_attempt("mabox-w-metal-1", &metal_attempt)
            .expect("metal args");
        assert!(
            !metal_args.contains(&"--enable-nested-virtualization".to_owned()),
            "bare-metal SKU must omit --enable-nested-virtualization"
        );
        let metal_payload = n4d_driver
            .build_create_rest_payload_for_attempt("mabox-w-metal-1", &metal_attempt)
            .expect("metal REST payload");
        assert!(metal_payload.get("advancedMachineFeatures").is_none());

        // Policy opt-out validate_machine_type=false allows arbitrary future SKUs.
        let custom_driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "mabox-prod".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "future-custom-64".to_owned(),
            validate_machine_type: false,
            ..GceWorkerConfig::default()
        })
        .expect("validate_machine_type=false bypasses SKU allowlist");
        assert!(custom_driver.build_create_args("mabox-w-future-1").is_ok());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn high_density_policy_packs_past_1to1_scales_on_effective_or_ram_pressure_and_uses_fast_burst_cooldown()
     {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let seed = NodeId::new("mabox-worker-seed-1").expect("seed");
        let burst = NodeId::new("mabox-worker-burst-2").expect("burst");

        // 8C/16G physical hosts configured for 4x CPU / 2.5x RAM (32C / 40G effective),
        // with low live physical RAM usage (35%) thanks to shared page cache & lazy paging.
        plane
            .heartbeat_with_metrics(
                seed.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 32,
                    capacity_memory_mib: 40_960,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 35,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb seed");
        plane
            .heartbeat_with_metrics(
                burst,
                NodeHeartbeatMetrics {
                    capacity_cpu: 32,
                    capacity_memory_mib: 40_960,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 5,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb burst");

        // Place 6 x (2C, 4G) = 12C / 24G onto seed (> 8C/16G physical, only 37%/60% of effective!).
        for idx in 0..6_u64 {
            let sb = format!("hd-sb-{idx}");
            let created = plane
                .create(CreateRequest {
                    key: test_key("t1", &sb),
                    spec: test_spec(2, 4096),
                    idempotency_key: IdempotencyKey::new(format!("c-{sb}")).expect("idem"),
                    now_unix_ms: 1_000 + idx,
                })
                .expect("create");
            let cmd = plane
                .assign_node(
                    &test_key("t1", &sb),
                    &seed,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{sb}")).expect("idem"),
                )
                .expect("assign");
            plane
                .apply_node_event_at(
                    &test_key("t1", &sb),
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: sb,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    1_500 + idx,
                )
                .expect("running");
        }

        let policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 8,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            idle_cooldown_ms: 300_000,
            burst_idle_cooldown_ms: Some(60_000),
            oversubscription_mode: OversubscriptionMode::HighDensity,
            scale_up_on_overcommit: false,
            scale_up_utilization_pct: 80,
            max_host_memory_used_pct: 80,
            ..AutoscalerPolicy::default()
        };
        let instances = vec![
            make_instance("mabox-worker-seed-1", 1_000),
            make_instance("mabox-worker-burst-2", 1_000),
        ];
        let mut autoscaler = AutoscalerState::new();

        // At t=10_000: seed is overcommitted (12C/24G > 8C/16G physical) yet healthy (35% RAM),
        // so HighDensity mode does NOT scale up and does NOT trigger rebalance, and starts
        // the burst idle timer on empty burst-2!
        let d1 = autoscaler.reconcile(&policy, &plane.state().expect("state"), &instances, 10_000);
        assert_eq!(d1.scale_up_count, 0);
        assert!(!d1.trigger_rebalance);
        assert_eq!(d1.scale_down_nodes, Vec::<String>::new());

        // After 60s burst_idle_cooldown_ms (well before 300s seed cooldown), burst-2 scales down!
        let d2 = autoscaler.reconcile(&policy, &plane.state().expect("state"), &instances, 70_000);
        assert_eq!(d2.scale_down_nodes, vec!["mabox-worker-burst-2".to_owned()]);

        // Now raise live host physical RAM on seed to 84% (>= 80% max_host_memory_used_pct):
        // With burst-2 still present as 1 empty cool peer (`empty_cool_nodes == pressure_count == 1`),
        // HighDensity mode triggers pressure rebalance onto burst-2 and blocks scale-down WITHOUT
        // spinning up a redundant 3rd node (fixes `<=` off-by-one, Issue #145).
        plane
            .heartbeat_with_metrics(
                seed,
                NodeHeartbeatMetrics {
                    capacity_cpu: 32,
                    capacity_memory_mib: 40_960,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 84,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                75_000,
            )
            .expect("pressure hb");
        let d3 = autoscaler.reconcile(&policy, &plane.state().expect("state"), &instances, 76_000);
        assert_eq!(d3.scale_up_count, 0);
        assert!(d3.trigger_rebalance);
        assert_eq!(d3.scale_down_nodes, Vec::<String>::new());

        // Once burst-2 is removed (`empty_cool_nodes == 0 < pressure_count == 1`),
        // HighDensity mode IMMEDIATELY scales up on RAM pressure!
        let seed_only = vec![instances[0].clone()];
        let d3_no_peer =
            autoscaler.reconcile(&policy, &plane.state().expect("state"), &seed_only, 76_500);
        assert_eq!(d3_no_peer.scale_up_count, 1);
        assert_eq!(d3_no_peer.scale_down_nodes, Vec::<String>::new());

        // Cool RAM back down (35%) and instead spike host physical CPU to 85% (>= 80%):
        // HighDensity mode must ALSO scale up (when no empty cool peer exists) + trigger
        // CPU-pressure rebalance (when peer exists) + block scale-down!
        plane
            .heartbeat_with_metrics(
                NodeId::new("mabox-worker-seed-1").expect("seed"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 48,
                    capacity_memory_mib: 98_304,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 35,
                    host_cpu_used_pct: 85,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                80_000,
            )
            .expect("cpu pressure hb");
        let d4 = autoscaler.reconcile(&policy, &plane.state().expect("state"), &instances, 81_000);
        assert_eq!(d4.scale_up_count, 0);
        assert!(d4.trigger_rebalance);
        assert_eq!(d4.scale_down_nodes, Vec::<String>::new());
        let d4_no_peer =
            autoscaler.reconcile(&policy, &plane.state().expect("state"), &seed_only, 81_500);
        assert_eq!(d4_no_peer.scale_up_count, 1);
        assert_eq!(d4_no_peer.scale_down_nodes, Vec::<String>::new());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn http_worker_driver_and_native_gce_rest_driver_work_over_loopback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;

        fn read_full_http_request(stream: &mut std::net::TcpStream) -> String {
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            let mut expected_total: Option<usize> = None;
            loop {
                let n = stream.read(&mut chunk).expect("read http request");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + content_len);
                }
                if let Some(total) = expected_total
                    && raw.len() >= total
                {
                    break;
                }
            }
            String::from_utf8_lossy(&raw).into_owned()
        }

        // 1) Cloud-agnostic HttpWorkerDriver end-to-end (GET / POST / DELETE).
        let http_listener = TcpListener::bind("127.0.0.1:0").expect("bind http driver");
        let http_addr = http_listener.local_addr().expect("addr");
        let http_server = thread::spawn(move || {
            for expected_prefix in [
                "GET /instances?pool=baremetal-eu HTTP/1.1",
                "POST /instances HTTP/1.1",
                "DELETE /instances/bm-burst-1 HTTP/1.1",
            ] {
                let (mut stream, _) = http_listener.accept().expect("accept");
                let req = read_full_http_request(&mut stream);
                assert!(
                    req.starts_with(expected_prefix),
                    "expected {expected_prefix}, got {req}"
                );
                assert!(req.contains("Authorization: Bearer drv-secret"));
                let body = if expected_prefix.starts_with("GET") {
                    r#"{"instances":[{"name":"bm-seed-1","zone":"eu-1","machine_type":"epyc-96t","spot":false,"created_unix_ms":100}]}"#
                } else if expected_prefix.starts_with("POST") {
                    assert!(req.contains("\"role\":\"burst\""));
                    r#"{"name":"bm-burst-1","zone":"eu-1","machine_type":"epyc-96t","spot":false,"created_unix_ms":200}"#
                } else {
                    ""
                };
                let status = if expected_prefix.starts_with("DELETE") {
                    "204 No Content"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });

        let http_driver = HttpWorkerDriver::new(HttpWorkerDriverConfig {
            endpoint: format!("http://{http_addr}"),
            bearer_token: Some("drv-secret".to_owned()),
            timeout_secs: 5,
            pool: Some("baremetal-eu".to_owned()),
            instance_prefix: "bm".to_owned(),
        })
        .expect("http driver");
        let listed = http_driver.list_instances().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "bm-seed-1");
        let created = http_driver
            .create_instance_with_role("bm-burst-1", ScaleUpRole::Burst)
            .expect("create");
        assert_eq!(created.name, "bm-burst-1");
        http_driver.delete_instance("bm-burst-1").expect("delete");
        http_server.join().expect("http server join");

        // 2) Native GCE Compute Engine REST transport (zero gcloud CLI!) with Spot stockout fallback.
        let gce_listener = TcpListener::bind("127.0.0.1:0").expect("bind gce rest");
        let gce_addr = gce_listener.local_addr().expect("addr");
        let create_hits = Arc::new(AtomicUsize::new(0));
        let create_hits_srv = Arc::clone(&create_hits);
        let gce_server = thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = gce_listener.accept().expect("accept gce");
                let req = read_full_http_request(&mut stream);
                assert!(req.contains("Authorization: Bearer gce-adc-token"));
                let (status, body) = if req
                    .starts_with("GET /compute/v1/projects/p1/zones/us-central1-a/instances ")
                {
                    (
                        "200 OK",
                        r#"{"items":[{"name":"mabox-w-1","zone":"projects/p1/zones/us-central1-a","machineType":"zones/us-central1-a/machineTypes/c3-highcpu-22","status":"RUNNING","scheduling":{"provisioningModel":"SPOT"}},{"name":"unrelated-vm","status":"RUNNING"}]}"#,
                    )
                } else if req
                    .starts_with("POST /compute/v1/projects/p1/zones/us-central1-a/instances ")
                {
                    let hit = create_hits_srv.fetch_add(1, Ordering::SeqCst);
                    if hit == 0 {
                        (
                            "404 Not Found",
                            r#"{"error":{"code":404,"message":"ZONE_RESOURCE_POOL_EXHAUSTED"}}"#,
                        )
                    } else {
                        assert!(req.contains("n4d-highcpu-16"));
                        assert!(req.contains("enableNestedVirtualization"));
                        ("200 OK", r#"{"name":"op-1","status":"RUNNING"}"#)
                    }
                } else if req.starts_with(
                    "DELETE /compute/v1/projects/p1/zones/us-central1-a/instances/mabox-w-2 ",
                ) {
                    ("200 OK", r#"{"name":"op-del","status":"RUNNING"}"#)
                } else {
                    panic!("unexpected GCE REST request: {req}");
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write gce");
            }
        });

        let gce_rest = GceWorkerDriver::new(GceWorkerConfig {
            project: "p1".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "c3-highcpu-22".to_owned(),
            fallback_machine_types: vec!["n4d-highcpu-16".to_owned()],
            spot: true,
            instance_prefix: "mabox-w".to_owned(),
            transport: GceTransportMode::Rest,
            compute_api_base: Some(format!("http://{gce_addr}")),
            access_token: Some("gce-adc-token".to_owned()),
            ..GceWorkerConfig::default()
        })
        .expect("gce rest driver");

        let gce_list = gce_rest.list_instances().expect("gce list rest");
        assert_eq!(gce_list.len(), 1);
        assert_eq!(gce_list[0].name, "mabox-w-1");
        assert_eq!(gce_list[0].machine_type, "c3-highcpu-22");
        assert!(gce_list[0].spot);

        // First attempt (c3-highcpu-22) hits stockout, automatically falls back to n4d-highcpu-16!
        let gce_created = gce_rest
            .create_instance_with_role("mabox-w-2", ScaleUpRole::Burst)
            .expect("gce create rest with fallback");
        assert_eq!(gce_created.machine_type, "n4d-highcpu-16");
        assert!(gce_created.spot);
        assert_eq!(create_hits.load(Ordering::SeqCst), 2);

        gce_rest
            .delete_instance("mabox-w-2")
            .expect("gce delete rest");
        gce_server.join().expect("gce server join");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gce_bulk_insert_scales_six_vms_in_one_call_and_falls_back_on_zone_stockout() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gce api");
        let addr = listener.local_addr().expect("mock addr");
        let call_count = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&call_count);

        let server = std::thread::spawn(move || {
            let mut recorded_paths = Vec::new();
            let mut recorded_counts = Vec::new();
            let mut recorded_nested = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut raw = Vec::new();
                let mut buf = [0_u8; 4096];
                let header_end = loop {
                    let n = sock.read(&mut buf).expect("read");
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + 4 + content_len {
                    let n = sock.read(&mut buf).expect("read body");
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                }
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_owned();
                let body: Value =
                    serde_json::from_slice(&raw[header_end + 4..header_end + 4 + content_len])
                        .expect("bulkInsert JSON");
                recorded_paths.push(path);
                recorded_counts.push(body["count"].as_u64().unwrap_or(0));
                recorded_nested.push(
                    body["instanceProperties"]["advancedMachineFeatures"]
                        ["enableNestedVirtualization"]
                        .as_bool()
                        .unwrap_or(false),
                );
                let seq = calls_clone.fetch_add(1, Ordering::SeqCst);
                if seq == 0 {
                    let err_body = r#"{"error":{"code":503,"message":"ZONE_RESOURCE_POOL_EXHAUSTED in us-central1-a"}}"#;
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                        err_body.len()
                    );
                    sock.write_all(resp.as_bytes()).expect("write 503");
                } else {
                    let ok_body = r#"{"name":"op-bulk-123","status":"RUNNING"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_body}",
                        ok_body.len()
                    );
                    sock.write_all(resp.as_bytes()).expect("write 200");
                }
            }
            (recorded_paths, recorded_counts, recorded_nested)
        });

        let driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "mabox-prod".to_owned(),
            zone: "us-central1-a".to_owned(),
            fallback_zones: vec!["us-central1-b".to_owned()],
            machine_type: "n4-highcpu-8".to_owned(),
            spot: true,
            use_bulk_insert: true,
            no_external_ip: true,
            compute_api_base: Some(format!("http://{addr}")),
            access_token: Some("ya29.test-token".to_owned()),
            ..GceWorkerConfig::default()
        })
        .expect("valid driver");

        let batch: Vec<(String, ScaleUpRole)> = (0..6)
            .map(|i| (format!("mabox-worker-burst-999-{i}"), ScaleUpRole::Burst))
            .collect();
        let created = driver
            .create_instances_batch_dyn(&batch)
            .expect("bulkInsert succeeds on fallback zone");
        assert_eq!(created.len(), 6);
        assert!(created.iter().all(|c| c.zone == "us-central1-b"));
        assert!(created.iter().all(|c| c.machine_type == "n4-highcpu-8"));
        assert!(created.iter().all(|c| c.spot));
        assert_eq!(call_count.load(Ordering::SeqCst), 2);

        let (paths, counts, nested) = server.join().expect("server join");
        assert_eq!(
            paths[0],
            "/compute/v1/projects/mabox-prod/zones/us-central1-a/instances/bulkInsert"
        );
        assert_eq!(
            paths[1],
            "/compute/v1/projects/mabox-prod/zones/us-central1-b/instances/bulkInsert"
        );
        assert_eq!(counts, vec![6, 6]);
        assert_eq!(nested, vec![true, true]);
    }

    #[test]
    fn filters_ghost_nodes_protects_creating_sandboxes_and_bounds_pressure_scale_up() {
        // 1) Ghost deleted VM in control-plane state (absent from cloud `instances`)
        //    must NOT hide capacity deficits or keep `scale_up_count == 0`.
        let mut plane = ControlPlane::new(MemoryStore::default());
        plane
            .heartbeat(
                NodeId::new("ghost-deleted-1").expect("id"),
                16,
                32_768,
                1_000,
            )
            .expect("register ghost");
        plane
            .create(CreateRequest {
                key: test_key("t-ghost", "sb-need-vm"),
                spec: test_spec(2, 1024),
                idempotency_key: IdempotencyKey::new("ghost-c1").expect("key"),
                now_unix_ms: 1_000,
            })
            .expect("create pending");
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            idle_cooldown_ms: 10_000,
            headroom_vcpu: 0,
            headroom_memory_mib: 0,
            ..AutoscalerPolicy::default()
        };
        let mut state = AutoscalerState::default();
        let d_ghost = state.reconcile(&policy, &plane.state().expect("state"), &[], 2_000);
        assert_eq!(
            d_ghost.scale_up_count, 1,
            "ghost deleted node must not satisfy pending sandbox demand"
        );

        // 2) A node owning a `Creating` sandbox must NEVER be scaled down even past idle cooldown.
        let mut plane2 = ControlPlane::new(MemoryStore::default());
        let w1 = NodeId::new("w-creating-1").expect("id");
        plane2.heartbeat(w1.clone(), 8, 16_384, 1_000).expect("reg");
        let sb_key = test_key("t-boot", "sb-booting");
        let created2 = plane2
            .create(CreateRequest {
                key: sb_key.clone(),
                spec: test_spec(1, 256),
                idempotency_key: IdempotencyKey::new("boot-c1").expect("key"),
                now_unix_ms: 1_000,
            })
            .expect("create");
        plane2
            .assign_node(
                &sb_key,
                &w1,
                created2.sandbox.revision,
                IdempotencyKey::new("boot-a1").expect("k"),
            )
            .expect("assign");
        let inst2 = vec![make_instance("w-creating-1", 1_000)];
        let mut st2 = AutoscalerState::default();
        let _ = st2.reconcile(&policy, &plane2.state().expect("state"), &inst2, 1_000);
        let d_protect = st2.reconcile(&policy, &plane2.state().expect("state"), &inst2, 100_000);
        assert!(
            d_protect.scale_down_nodes.is_empty(),
            "node with Creating sandbox must be protected from scale-down"
        );

        // 3) Pressure-only scale-up stops once surplus cool empty nodes exceed pressure_count.
        let mut plane3 = ControlPlane::new(MemoryStore::default());
        for (idx, cpu_pct) in [(1, 95_u8), (2, 5), (3, 5)] {
            let nid = NodeId::new(format!("w-press-{idx}")).expect("nid");
            plane3
                .heartbeat_with_metrics(
                    nid,
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 16_384,
                        host_cpu_used_pct: cpu_pct,
                        ..NodeHeartbeatMetrics::default()
                    },
                    2_000,
                )
                .expect("hb");
        }
        let press_policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 8,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            max_host_cpu_used_pct: 80,
            headroom_vcpu: 0,
            headroom_memory_mib: 0,
            ..AutoscalerPolicy::default()
        };
        let inst3 = vec![
            make_instance("w-press-1", 1_000),
            make_instance("w-press-2", 1_000),
            make_instance("w-press-3", 1_000),
        ];
        let mut st3 = AutoscalerState::default();
        let d_bounded = st3.reconcile(&press_policy, &plane3.state().expect("st"), &inst3, 3_000);
        assert_eq!(
            d_bounded.scale_up_count, 0,
            "2 cool empty nodes already exceed 1 hot node; must not run away to max_nodes"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn autoscaler_rotates_warm_seed_surge_before_delete_and_terminates_drained_immediately() {
        let mut plane = crate::ControlPlane::new(crate::MemoryStore::default());
        let old_seed = crate::NodeId::new("worker-seed-v1").unwrap();
        let new_seed = crate::NodeId::new("worker-seed-v2").unwrap();

        plane
            .heartbeat_with_metrics(
                old_seed.clone(),
                crate::NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    pool: "default".to_owned(),
                    release_id: "rel-v1".to_owned(),
                    ..crate::NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .unwrap();
        let _ = plane
            .register_release(&crate::ReleaseManifest {
                release_id: "rel-v2".to_owned(),
                created_unix_ms: 1_000,
                git_sha: "abc".to_owned(),
                schema_version: 2,
                min_protocol_version: 1,
                max_protocol_version: 2,
                artifacts: crate::ReleaseArtifacts::default(),
                images: crate::ReleaseImages::default(),
                runtime_compat: crate::ReleaseCompatSpec::default(),
                notes: None,
            })
            .unwrap();
        let _ = plane
            .create_rollout(&crate::RolloutRecord {
                rollout_id: "ro-seed-rotate".to_owned(),
                pool: "default".to_owned(),
                from_release_id: "rel-v1".to_owned(),
                target_release_id: "rel-v2".to_owned(),
                requested_strategy: crate::RolloutStrategy::SurgeAndDrain,
                effective_strategy: crate::RolloutStrategy::SurgeAndDrain,
                phase: crate::RolloutPhase::CanaryWorker,
                status: crate::RolloutStatus::Running,
                waves: crate::RolloutRecord::default_waves(30),
                current_wave_index: 0,
                slo_guardrails: crate::SloGuardrails::default(),
                auto_promote: true,
                auto_rollback: true,
                max_surge: 1,
                drain_deadline_ms: 60_000,
                last_slo_report: None,
                rollback_reason: None,
                created_unix_ms: 1_100,
                updated_unix_ms: 1_100,
                completed_unix_ms: None,
            })
            .unwrap();

        let policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 1,
            idle_cooldown_ms: 300_000,
            ..AutoscalerPolicy::default()
        };
        let mut scaler = AutoscalerState::new();

        // Step 1 (1 -> 2): Warm seed pool with min_nodes=max_nodes=1 MUST surge 1 v_new VM first!
        let state1 = plane.state().unwrap();
        let inst1 = vec![CloudWorkerInstance {
            name: "worker-seed-v1".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "c3-highcpu-4".to_owned(),
            spot: true,
            created_unix_ms: 500,
            trusted_tenant_scope: None,
        }];
        let d1 = scaler.reconcile(&policy, &state1, &inst1, 2_000);
        assert_eq!(d1.scale_up_count, 1);
        assert_eq!(d1.target_release_id.as_deref(), Some("rel-v2"));
        assert_eq!(d1.scale_down_nodes, Vec::<String>::new());

        // Step 2 (2 -> 1): Once v_new registers Active and v_old transitions to Drained,
        // v_old is terminated IMMEDIATELY (bypassing 300s idle cooldown)!
        plane
            .heartbeat_with_metrics(
                new_seed,
                crate::NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    pool: "default".to_owned(),
                    release_id: "rel-v2".to_owned(),
                    ..crate::NodeHeartbeatMetrics::default()
                },
                2_500,
            )
            .unwrap();
        plane
            .set_node_lifecycle_state(
                &old_seed,
                crate::NodeLifecycleState::Draining,
                Some("rollout".to_owned()),
                Some(60_000),
                2_600,
            )
            .unwrap();

        let state2 = plane.state().unwrap();
        let inst2 = vec![
            inst1[0].clone(),
            CloudWorkerInstance {
                name: "worker-seed-v2".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "c3-highcpu-4".to_owned(),
                spot: true,
                created_unix_ms: 2_100,
                trusted_tenant_scope: None,
            },
        ];
        let d2 = scaler.reconcile(&policy, &state2, &inst2, 2_700);
        assert_eq!(d2.scale_up_count, 0);
        assert_eq!(d2.scale_down_nodes, vec!["worker-seed-v1".to_owned()]);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn hybrid_tier_fast_boot_spillover_and_bare_metal_drain_back() {
        use std::sync::{Arc, Mutex};

        struct MutablePoolDriver {
            instances: Arc<Mutex<Vec<CloudWorkerInstance>>>,
        }

        impl CloudWorkerDriver for MutablePoolDriver {
            fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String> {
                Ok(self.instances.lock().expect("lock instances").clone())
            }

            fn create_instance(&self, name: &str) -> Result<CloudWorkerInstance, String> {
                Ok(make_instance(name, 0))
            }

            fn delete_instance(&self, _name: &str) -> Result<(), String> {
                Ok(())
            }
        }

        let bm_instances = Arc::new(Mutex::new(Vec::<CloudWorkerInstance>::new()));
        let fb_instances = Arc::new(Mutex::new(Vec::<CloudWorkerInstance>::new()));

        let mut scaler = MultiPoolAutoscaler::new();
        scaler.register_pool(
            "baremetal-au",
            AutoscalerPolicy {
                min_nodes: 0,
                max_nodes: 4,
                node_vcpu: 96,
                node_memory_mib: 768 * 1024,
                idle_cooldown_ms: 300_000,
                ..AutoscalerPolicy::default()
            },
            Box::new(MutablePoolDriver {
                instances: Arc::clone(&bm_instances),
            }),
        );
        scaler.register_pool(
            "fastboot-au",
            AutoscalerPolicy {
                min_nodes: 0,
                max_nodes: 8,
                node_vcpu: 8,
                node_memory_mib: 16_384,
                idle_cooldown_ms: 60_000,
                ..AutoscalerPolicy::default()
            },
            Box::new(MutablePoolDriver {
                instances: Arc::clone(&fb_instances),
            }),
        );
        scaler.register_hybrid_tier(HybridTierPolicy::new("baremetal-au", "fastboot-au"));

        // Phase 1 (0 -> N cold burst): 4 x (2 vCPU, 4 GiB) sandboxes target baremetal-au.
        // Both baremetal-au (1 slow bare-metal host) AND fastboot-au (1 fast-boot VM spillover)
        // must scale up immediately!
        let mut plane = ControlPlane::new(MemoryStore::default());
        for idx in 0..4 {
            let req = CreateRequest {
                key: test_key("t1", &format!("sb-{idx}")),
                spec: test_spec(2, 4_096),
                idempotency_key: IdempotencyKey::new(format!("c-hb-{idx}")).expect("idem"),
                now_unix_ms: 1_000 + idx,
            };
            let policy = crate::SandboxPolicy {
                pool: "baremetal-au".to_owned(),
                fallback_pools: vec!["fastboot-au".to_owned()],
                ..crate::SandboxPolicy::default()
            };
            plane.create_with_policy(req, policy).expect("create");
        }
        let s1 = plane.state().expect("state 1");
        let d1 = scaler.reconcile_all(&s1, 2_000).expect("reconcile 1");
        assert_eq!(d1["baremetal-au"].scale_up_count, 1);
        assert_eq!(
            d1["fastboot-au"].scale_up_count, 1,
            "fast-boot spillover pool must immediately absorb 0->N burst while bare-metal boots"
        );
        assert!(d1["fastboot-au"].reason.contains("hybrid spillover"));

        // Phase 2 (20 s later): fast-boot VM is live & running 2 sandboxes while bare-metal
        // is still booting (present in driver list, no heartbeat yet). Fast-boot MUST NOT scale down!
        bm_instances
            .lock()
            .unwrap()
            .push(make_instance("bm-metal-1", 2_000));
        fb_instances
            .lock()
            .unwrap()
            .push(make_instance("fb-vm-1", 2_000));
        let fb_node = NodeId::new("fb-vm-1").expect("fb node");
        plane
            .heartbeat_with_metrics(
                fb_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    pool: "fastboot-au".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                22_000,
            )
            .expect("hb fb");
        // Verify fail-closed isolation still rejects unpermitted third pools.
        let forbidden_node = NodeId::new("eu-other-1").expect("other node");
        plane
            .heartbeat_with_metrics(
                forbidden_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    pool: "other-eu".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                22_000,
            )
            .expect("hb other");
        let sb0_key = test_key("t1", "sb-0");
        let sb0_rev = plane
            .state()
            .unwrap()
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-0")
            .unwrap()
            .revision;
        assert!(
            plane
                .assign_node(
                    &sb0_key,
                    &forbidden_node,
                    sb0_rev,
                    IdempotencyKey::new("a-forbidden-0").unwrap(),
                )
                .is_err(),
            "cross-pool assignment to an unlisted pool must still fail closed"
        );
        for idx in 0..2 {
            let key = test_key("t1", &format!("sb-{idx}"));
            let rev = plane
                .state()
                .unwrap()
                .sandboxes
                .iter()
                .find(|s| s.sandbox == format!("sb-{idx}"))
                .unwrap()
                .revision;
            let cmd = plane
                .assign_node(
                    &key,
                    &fb_node,
                    rev,
                    IdempotencyKey::new(format!("a-fb-{idx}")).unwrap(),
                )
                .expect("assign fb");
            plane
                .apply_node_event_at(
                    &key,
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: format!("sb-{idx}"),
                        observed: crate::SandboxStateWire::Running,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    22_500,
                )
                .expect("running on fb");
        }
        let s2 = plane.state().expect("state 2");
        let d2 = scaler.reconcile_all(&s2, 23_000).expect("reconcile 2");
        assert_eq!(d2["fastboot-au"].scale_down_nodes, Vec::<String>::new());
        assert_eq!(d2["fastboot-au"].rebalance_target_pool, None);

        // Phase 3 (4 min later): bare-metal host joins healthy with 96 vCPU headroom
        // while fast-boot VM continues heartbeating! Remaining pending sandboxes fit
        // on baremetal-au, AND fastboot-au MUST trigger hybrid drain-back onto `baremetal-au`.
        plane
            .heartbeat_with_metrics(
                fb_node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    pool: "fastboot-au".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                240_000,
            )
            .expect("hb fb fresh");
        let bm_node = NodeId::new("bm-metal-1").expect("bm node");
        plane
            .heartbeat_with_metrics(
                bm_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 96,
                    capacity_memory_mib: 768 * 1024,
                    physical_cpu: 96,
                    physical_memory_mib: 768 * 1024,
                    host_memory_used_pct: 5,
                    pool: "baremetal-au".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                240_000,
            )
            .expect("hb bm");
        let s3 = plane.state().expect("state 3");
        let d3 = scaler.reconcile_all(&s3, 241_000).expect("reconcile 3");
        assert!(d3["fastboot-au"].trigger_rebalance);
        assert_eq!(
            d3["fastboot-au"].rebalance_target_pool.as_deref(),
            Some("baremetal-au")
        );
        let drain_back = s3.plan_cross_pool_drain_back(
            "fastboot-au",
            "baremetal-au",
            &RebalanceConfig {
                now_unix_ms: 241_000,
                ..RebalanceConfig::default()
            },
        );
        assert_eq!(drain_back.len(), 2);
        assert!(
            drain_back
                .iter()
                .all(|p| p.migration.target_node == "bm-metal-1")
        );

        // Phase 4 (Spot preemption surge on baremetal-au): move sb-2 onto bm-metal-1,
        // mark bm-metal-1 preempting -> fastboot-au MUST absorb spillover immediately!
        let key2 = test_key("t1", "sb-2");
        let rev2 = s3
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-2")
            .unwrap()
            .revision;
        let cmd2 = plane
            .assign_node(
                &key2,
                &bm_node,
                rev2,
                IdempotencyKey::new("a-bm-2").unwrap(),
            )
            .expect("assign bm");
        plane
            .apply_node_event_at(
                &key2,
                NodeEvent {
                    operation_id: cmd2.operation_id,
                    sandbox: "sb-2".to_owned(),
                    observed: crate::SandboxStateWire::Running,
                    generation: cmd2.generation,
                    fence_token: cmd2.fence_token,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                242_000,
            )
            .expect("running on bm");
        plane
            .heartbeat_with_metrics(
                bm_node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 0,
                    capacity_memory_mib: 0,
                    physical_cpu: 96,
                    physical_memory_mib: 768 * 1024,
                    pool: "baremetal-au".to_owned(),
                    preempting: true,
                    ..NodeHeartbeatMetrics::default()
                },
                250_000,
            )
            .expect("hb bm preempting");
        // Empty fastboot-au so it must scale up fresh emergency capacity for the preempting surge.
        fb_instances.lock().unwrap().clear();
        let s4 = plane.state().expect("state 4");
        let d4 = scaler.reconcile_all(&s4, 251_000).expect("reconcile 4");
        assert!(d4["baremetal-au"].scale_up_count >= 1);
        assert!(
            d4["fastboot-au"].scale_up_count >= 1,
            "fast-boot pool must spin up emergency capacity when primary bare-metal node preempts"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn per_pool_rebalance_and_defrag_toggles_isolate_rl_pools() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let register_pool_pair = |plane: &mut ControlPlane<MemoryStore>, pool: &str| {
            let n1 = format!("{pool}-n1");
            let n2 = format!("{pool}-n2");
            plane
                .heartbeat_with_metrics(
                    NodeId::new(n1.clone()).unwrap(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 8192,
                        physical_cpu: 4,
                        physical_memory_mib: 4096,
                        host_memory_used_pct: 90,
                        pool: pool.to_owned(),
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("hb n1");
            plane
                .heartbeat_with_metrics(
                    NodeId::new(n2.clone()).unwrap(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 16,
                        capacity_memory_mib: 16_384,
                        physical_cpu: 16,
                        physical_memory_mib: 16_384,
                        host_memory_used_pct: 20,
                        pool: pool.to_owned(),
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("hb n2");
            for (sb, node, vcpu, mem) in [
                (format!("{pool}-sb-1"), n1, 1_u8, 1024_u32),
                (format!("{pool}-sb-anchor"), n2, 4_u8, 4096_u32),
            ] {
                let key = test_key("t1", &sb);
                let created = plane
                    .create_with_policy(
                        CreateRequest {
                            key: key.clone(),
                            spec: test_spec(vcpu, mem),
                            idempotency_key: IdempotencyKey::new(format!("c-{sb}")).unwrap(),
                            now_unix_ms: 1_000,
                        },
                        crate::SandboxPolicy {
                            pool: pool.to_owned(),
                            ..crate::SandboxPolicy::default()
                        },
                    )
                    .expect("create");
                let cmd = plane
                    .assign_node(
                        &key,
                        &NodeId::new(node).unwrap(),
                        created.sandbox.revision,
                        IdempotencyKey::new(format!("a-{sb}")).unwrap(),
                    )
                    .expect("assign");
                plane
                    .apply_node_event_at(
                        &key,
                        crate::NodeEvent {
                            operation_id: cmd.operation_id,
                            sandbox: sb,
                            generation: cmd.generation,
                            fence_token: cmd.fence_token,
                            observed: SandboxStateWire::Running,
                            checkpoint: None,
                            error: None,
                            attestation: None,
                        },
                        1_010,
                    )
                    .expect("running");
            }
        };

        register_pool_pair(&mut plane, "default");
        register_pool_pair(&mut plane, "rl-pool");
        let state = plane.state().expect("state");

        // 1. Single policy with `disable_rebalance_pools` + `disable_defrag_pools` suppresses `rl-pool` only.
        let mut rl_policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 4,
            enable_rebalance: true,
            enable_defrag: true,
            pool: Some("rl-pool".to_owned()),
            ..AutoscalerPolicy::default()
        };
        rl_policy
            .disable_rebalance_pools
            .insert("rl-pool".to_owned());
        rl_policy.disable_defrag_pools.insert("rl-pool".to_owned());
        assert!(!rl_policy.rebalance_enabled_for_pool("rl-pool"));
        assert!(!rl_policy.defrag_enabled_for_pool("rl-pool"));
        assert!(rl_policy.rebalance_enabled_for_pool("default"));
        assert!(rl_policy.defrag_enabled_for_pool("default"));

        let rl_instances = vec![
            CloudWorkerInstance {
                name: "rl-pool-n1".to_owned(),
                zone: "z1".to_owned(),
                machine_type: "m".to_owned(),
                spot: false,
                created_unix_ms: 1_000,
                trusted_tenant_scope: None,
            },
            CloudWorkerInstance {
                name: "rl-pool-n2".to_owned(),
                zone: "z1".to_owned(),
                machine_type: "m".to_owned(),
                spot: false,
                created_unix_ms: 1_000,
                trusted_tenant_scope: None,
            },
        ];
        let mut rl_scaler = AutoscalerState::new();
        let rl_decision = rl_scaler.reconcile(&rl_policy, &state, &rl_instances, 2_000);
        assert!(
            !rl_decision.trigger_rebalance,
            "rl-pool must not trigger rebalance when listed in disable_rebalance_pools"
        );
        assert!(
            !rl_decision.trigger_defrag,
            "rl-pool must not trigger defrag when listed in disable_defrag_pools"
        );

        // 2. MultiPoolAutoscaler per-pool toggles suppress `rl-pool` while keeping `default` active.
        let mut multi = MultiPoolAutoscaler::new();
        multi.register_pool(
            "default",
            AutoscalerPolicy {
                min_nodes: 0,
                max_nodes: 4,
                enable_rebalance: true,
                enable_defrag: true,
                ..AutoscalerPolicy::default()
            },
            Box::new(StaticPoolDriver::new(
                vec!["default-n1".to_owned(), "default-n2".to_owned()],
                "z1",
                "m",
            )),
        );
        multi.register_pool(
            "rl-pool",
            AutoscalerPolicy {
                min_nodes: 0,
                max_nodes: 4,
                enable_rebalance: true,
                enable_defrag: true,
                ..AutoscalerPolicy::default()
            },
            Box::new(StaticPoolDriver::new(
                vec!["rl-pool-n1".to_owned(), "rl-pool-n2".to_owned()],
                "z1",
                "m",
            )),
        );
        assert!(multi.set_pool_rebalance_enabled("rl-pool", false));
        assert!(multi.set_pool_defrag_enabled("rl-pool", false));
        assert!(!multi.set_pool_rebalance_enabled("nonexistent-pool", false));

        let decisions = multi.reconcile_all(&state, 2_000).expect("reconcile all");
        assert!(
            decisions["default"].trigger_rebalance,
            "default pool must still trigger rebalance"
        );
        assert!(
            !decisions["rl-pool"].trigger_rebalance,
            "rl-pool must NOT trigger rebalance after per-pool disable"
        );
        assert!(!decisions["rl-pool"].trigger_defrag);
    }

    #[test]
    fn broken_booting_vm_past_grace_breaks_deadlock_without_phantom_capacity() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        plane
            .create(CreateRequest {
                key: test_key("t1", "sb-pending"),
                spec: test_spec(2, 2048),
                idempotency_key: IdempotencyKey::new("stuck-c1").expect("idem"),
                now_unix_ms: 1_000,
            })
            .expect("create");
        let state = plane.state().expect("state");
        // GCE instances report `created_unix_ms == 0` so first-seen time in `idle_since_ms`
        // must survive across `pending_count > 0` ticks.
        let instances = vec![make_instance("mabox-broken-1", 0)];
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 2,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            ..AutoscalerPolicy::default()
        };
        let mut autoscaler = AutoscalerState::new();

        // Within boot grace (t = 1_000 and t = 30_000): counts as in-flight booting capacity.
        let d1 = autoscaler.reconcile(&policy, &state, &instances, 1_000);
        assert_eq!(d1.scale_up_count, 0);
        assert_eq!(d1.scale_down_nodes.len(), 0);
        let d2 = autoscaler.reconcile(&policy, &state, &instances, 30_000);
        assert_eq!(d2.scale_up_count, 0);
        assert_eq!(d2.scale_down_nodes.len(), 0);

        // Past BOOT_GRACE_MS (t = 65_000): stops counting as phantom capacity, scales up a
        // replacement, and marks the stuck booting VM for termination.
        let d3 = autoscaler.reconcile(&policy, &state, &instances, 65_000);
        assert_eq!(d3.scale_up_count, 1);
        assert_eq!(d3.scale_down_nodes, vec!["mabox-broken-1".to_owned()]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn drained_node_with_protected_sandbox_is_not_deleted_and_draining_nodes_do_not_inflate_watermark()
     {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let n_drained = NodeId::new("mabox-drained-1").expect("n1");
        let n_active = NodeId::new("mabox-active-1").expect("n2");
        let n_draining = NodeId::new("mabox-draining-1").expect("n3");
        for nid in [&n_drained, &n_active, &n_draining] {
            plane
                .heartbeat_with_metrics(
                    nid.clone(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 16_384,
                        pool: "default".to_owned(),
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("hb");
        }
        // Place a heavy sandbox on `n_draining` (6/8 vCPU = 75%) and a light sandbox on
        // `n_active` (1/8 vCPU = 12.5%). Previously, counting `n_draining` in numerator while
        // excluding it from denominator gave 7/8 = 87.5% >= 75% watermark and caused runaway scale-up.
        for (sb_id, vcpu, mem, node) in [
            ("sb-drain-heavy", 6, 8192, &n_draining),
            ("sb-active-light", 1, 1024, &n_active),
        ] {
            let key = test_key("t1", sb_id);
            let created = plane
                .create(CreateRequest {
                    key: key.clone(),
                    spec: test_spec(vcpu, mem),
                    idempotency_key: IdempotencyKey::new(format!("c-{sb_id}")).expect("idem"),
                    now_unix_ms: 1_100,
                })
                .expect("create");
            let cmd = plane
                .assign_node(
                    &key,
                    node,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{sb_id}")).expect("idem"),
                )
                .expect("assign");
            plane
                .apply_node_event_at(
                    &key,
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: sb_id.to_owned(),
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    1_200,
                )
                .expect("running");
        }
        plane
            .set_node_lifecycle_state(
                &n_drained,
                crate::NodeLifecycleState::Draining,
                Some("rollout".to_owned()),
                Some(60_000),
                1_300,
            )
            .expect("drain empty -> Drained");
        plane
            .set_node_lifecycle_state(
                &n_draining,
                crate::NodeLifecycleState::Draining,
                Some("rollout".to_owned()),
                Some(60_000),
                1_300,
            )
            .expect("drain busy -> Draining");

        // Attach a Dormant sandbox onto the otherwise-empty Drained node `n_drained`.
        let mut state = plane.state().expect("state");
        state.sandboxes.push(crate::PersistedSandbox {
            tenant: "t1".to_owned(),
            sandbox: "sb-dormant-on-drained".to_owned(),
            spec: crate::PersistedSpec {
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: 1,
                memory_mib: 512,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 30_000,
            },
            desired: crate::DesiredState::Running,
            observed: SandboxStateWire::Dormant,
            runtime_generation: 1,
            fence_token: 1,
            assigned_node: Some("mabox-drained-1".to_owned()),
            checkpoint: None,
            lease: crate::LeaseRecord {
                expires_at_unix_ms: None,
                hard_deadline_unix_ms: None,
                renewal_window_ms: 30_000,
            },
            revision: 2,
            policy: crate::SandboxPolicy::default(),
            last_activity_unix_ms: 1_300,
            pending_assignment: false,
            restore_outcome: None,
        });

        let instances = vec![
            make_instance("mabox-drained-1", 1_000),
            make_instance("mabox-active-1", 1_000),
            make_instance("mabox-draining-1", 1_000),
        ];
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 10,
            headroom_vcpu: 0,
            headroom_memory_mib: 0,
            scale_up_utilization_pct: 75,
            enable_rebalance: false,
            enable_defrag: false,
            ..AutoscalerPolicy::default()
        };
        let mut autoscaler = AutoscalerState::new();
        let decision = autoscaler.reconcile(&policy, &state, &instances, 2_000);
        assert_eq!(
            decision.scale_up_count, 0,
            "Draining node allocations must not inflate schedulable watermark numerator"
        );
        assert!(
            !decision
                .scale_down_nodes
                .iter()
                .any(|n| n == "mabox-drained-1"),
            "Drained node hosting Dormant sandbox must not be deleted"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pool_a_does_not_steal_pool_b_booting_vm_and_gce_delete_propagates_list_error() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        plane
            .heartbeat_with_metrics(
                NodeId::new("pool-b-ready-1").expect("n"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    pool: "pool-b".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb");
        plane
            .create_with_policy(
                CreateRequest {
                    key: test_key("t1", "sb-pool-a"),
                    spec: test_spec(2, 2048),
                    idempotency_key: IdempotencyKey::new("pa-c1").expect("idem"),
                    now_unix_ms: 1_100,
                },
                crate::SandboxPolicy {
                    pool: "pool-a".to_owned(),
                    ..crate::SandboxPolicy::default()
                },
            )
            .expect("create");
        let state = plane.state().expect("state");
        // Pool B has a booting unregistered VM; Pool A must NOT count it as Pool A capacity.
        let instances = vec![
            make_instance("pool-b-ready-1", 1_000),
            make_instance("mabox-pool-b-2", 1_000),
        ];
        let policy_a = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 4,
            pool: Some("pool-a".to_owned()),
            ..AutoscalerPolicy::default()
        };
        let mut scaler_a = AutoscalerState::new();
        let decision_a = scaler_a.reconcile(&policy_a, &state, &instances, 2_000);
        assert_eq!(
            decision_a.scale_up_count, 1,
            "Pool A must scale up instead of counting Pool B's booting VM"
        );

        // GCE delete_instance with fallback_zones must propagate list_instances errors instead of
        // swallowing them into a primary-zone 404 false-Ok.
        let gce_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let gce_addr = gce_listener.local_addr().expect("addr");
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = gce_listener.accept().expect("accept");
            let mut req_buf = [0_u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut req_buf);
            let body = r#"{"error":{"code":500,"message":"backend error"}}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            );
            let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
        });
        let driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "proj".to_owned(),
            zone: "us-central1-a".to_owned(),
            fallback_zones: vec!["us-central1-b".to_owned()],
            machine_type: "n4-highcpu-8".to_owned(),
            transport: GceTransportMode::Rest,
            compute_api_base: Some(format!("http://{gce_addr}/compute/v1")),
            access_token: Some("tok".to_owned()),
            labels: BTreeMap::from([("mabox-pool".to_owned(), "pool-a".to_owned())]),
            ..GceWorkerConfig::default()
        })
        .expect("gce driver");
        // GCE decode_instance_items filters out another pool's labeled VMs.
        let decoded = driver.decode_instance_items(
            &[
                serde_json::json!({
                    "name": "mabox-worker-1",
                    "status": "PROVISIONING",
                    "labels": {"mabox-pool": "pool-a"}
                }),
                serde_json::json!({
                    "name": "mabox-worker-2",
                    "status": "PROVISIONING",
                    "labels": {"mabox-pool": "pool-b"}
                }),
            ],
            false,
        );
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].name, "mabox-worker-1");

        let err = driver
            .delete_instance("mabox-fallback-vm")
            .expect_err("list_instances error must not be swallowed");
        assert!(err.contains("500"));
        srv.join().expect("join");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn per_tenant_dedicated_vm_binning_dedup_and_strict_non_reuse_scale_down() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 8,
            node_vcpu: 4,
            node_memory_mib: 8_192,
            idle_cooldown_ms: 300_000,
            pool: Some("crun-ci".to_owned()),
            per_tenant_dedicated_vms: true,
            ..AutoscalerPolicy::default()
        };

        let mut crun_sb_policy = crate::SandboxPolicy {
            pool: "crun-ci".to_owned(),
            ..crate::SandboxPolicy::default()
        };
        crun_sb_policy.isolation.min_class = mabox_core::IsolationClass::Container;

        // 1. Tenant "acme" queues 2 CI jobs (2 vCPU each -> fits on 1x 4-vCPU VM)
        //    and Tenant "beta" queues 1 CI job -> must provision TWO separate
        //    dedicated VMs (one for acme, one for beta), never sharing!
        plane
            .create_with_policy(
                CreateRequest {
                    key: test_key("acme", "ci-a1"),
                    spec: test_spec(2, 2_048),
                    idempotency_key: IdempotencyKey::new("pt-a1").expect("idem"),
                    now_unix_ms: 1_000,
                },
                crun_sb_policy.clone(),
            )
            .expect("queue a1");
        plane
            .create_with_policy(
                CreateRequest {
                    key: test_key("acme", "ci-a2"),
                    spec: test_spec(2, 2_048),
                    idempotency_key: IdempotencyKey::new("pt-a2").expect("idem"),
                    now_unix_ms: 1_001,
                },
                crun_sb_policy.clone(),
            )
            .expect("queue a2");
        plane
            .create_with_policy(
                CreateRequest {
                    key: test_key("beta", "ci-b1"),
                    spec: test_spec(1, 1_024),
                    idempotency_key: IdempotencyKey::new("pt-b1").expect("idem"),
                    now_unix_ms: 1_002,
                },
                crun_sb_policy.clone(),
            )
            .expect("queue b1");

        let mut scaler = AutoscalerState::new();
        let state = plane.state().expect("state");
        let d0 = scaler.reconcile(&policy, &state, &[], 2_000);
        assert_eq!(d0.scale_up_count, 2);
        assert_eq!(
            d0.scale_up_tenants,
            vec![Some("acme".to_owned()), Some("beta".to_owned())]
        );

        // 2. While "acme"'s VM is still booting (no heartbeat yet, only CloudWorkerInstance
        //    carrying trusted_tenant_scope=Some("acme")), re-reconciling MUST NOT duplicate
        //    acme's VM, while "beta" STILL needs its own dedicated VM!
        let booting_acme = CloudWorkerInstance {
            name: format_provision_instance_name(
                "mabox-crun",
                ScaleUpRole::Burst,
                Some("acme"),
                2,
                0,
            ),
            zone: "us-central1-a".to_owned(),
            machine_type: "c3d-highcpu-4".to_owned(),
            spot: true,
            created_unix_ms: 2_000,
            trusted_tenant_scope: Some("acme".to_owned()),
        };
        assert!(booting_acme.name.contains("-t-acme-"));
        let d1 = scaler.reconcile(&policy, &state, std::slice::from_ref(&booting_acme), 10_000);
        assert_eq!(d1.scale_up_count, 1);
        assert_eq!(d1.scale_up_tenants, vec![Some("beta".to_owned())]);

        // 3. Strict non-reuse scale-to-zero: create a fresh state where acme's VM is
        //    live & idle while beta has pending sandboxes. After acme's idle cooldown,
        //    acme's VM MUST be destroyed (never held or reassigned for beta) AND beta
        //    provisions its own dedicated VM!
        let mut plane2 = ControlPlane::new(MemoryStore::default());
        plane2
            .heartbeat_with_metrics(
                NodeId::new("crun-acme-vm1").expect("node"),
                NodeHeartbeatMetrics {
                    pool: "crun-ci".to_owned(),
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    isolation_classes: vec![mabox_core::IsolationClass::Container],
                    trusted_tenant_scope: Some("acme".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb acme");
        plane2
            .create_with_policy(
                CreateRequest {
                    key: test_key("beta", "ci-b2"),
                    spec: test_spec(1, 1_024),
                    idempotency_key: IdempotencyKey::new("pt-b2").expect("idem"),
                    now_unix_ms: 10_500,
                },
                crun_sb_policy,
            )
            .expect("queue b2");

        let acme_inst = CloudWorkerInstance {
            name: "crun-acme-vm1".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "c3d-highcpu-4".to_owned(),
            spot: true,
            created_unix_ms: 1_000,
            trusted_tenant_scope: Some("acme".to_owned()),
        };
        let state2 = plane2.state().expect("state2");
        let mut scaler2 = AutoscalerState::new();
        // Start acme idle timer at t=20_000 while beta is pending.
        let d_start_idle =
            scaler2.reconcile(&policy, &state2, std::slice::from_ref(&acme_inst), 20_000);
        assert_eq!(d_start_idle.scale_up_tenants, vec![Some("beta".to_owned())]);
        assert_eq!(d_start_idle.scale_down_nodes, Vec::<String>::new());

        // After 300s cooldown (t=330_000), acme's VM is destroyed even though beta is still pending!
        let d_destroy_acme =
            scaler2.reconcile(&policy, &state2, std::slice::from_ref(&acme_inst), 330_000);
        assert_eq!(
            d_destroy_acme.scale_down_nodes,
            vec!["crun-acme-vm1".to_owned()]
        );
        assert_eq!(
            d_destroy_acme.scale_up_tenants,
            vec![Some("beta".to_owned())]
        );
    }

    #[test]
    fn gce_non_kvm_per_tenant_crun_omits_nested_virt_accepts_amd_arm_skus_and_decodes_scope() {
        let driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "demo-proj".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "c3d-highcpu-4".to_owned(),
            fallback_machine_types: vec!["t2a-standard-4".to_owned(), "e2-standard-4".to_owned()],
            enable_nested_virtualization: false,
            validate_machine_type: true,
            runtime: Some("crun".to_owned()),
            spot: true,
            ..GceWorkerConfig::default()
        })
        .expect("non-KVM crun driver accepts AMD/ARM/E2 SKUs");

        let attempt = GceProvisionAttempt {
            zone: "us-central1-a".to_owned(),
            machine_type: "c3d-highcpu-4".to_owned(),
            spot: true,
            role: ScaleUpRole::Burst,
        };

        // 1. gcloud CLI args omit --enable-nested-virtualization and inject tenant scope.
        let args = driver
            .build_create_args_for_request_and_attempt(
                "mabox-crun-t-acme-1",
                &attempt,
                Some("acme"),
            )
            .expect("build args");
        assert!(
            !args
                .iter()
                .any(|a| a.contains("enable-nested-virtualization"))
        );
        assert!(
            args.iter()
                .any(|a| a.contains("mabox-trusted-tenant-scope=acme"))
        );
        assert!(args.iter().any(|a| a.contains("mabox-runtime=crun")));
        assert!(
            args.iter()
                .any(|a| a.contains("mabox-allowed-cloud-isolation-classes=container"))
        );
        assert!(args.iter().any(|a| a.contains("mabox-tenant=acme")));

        // 2. REST insert & bulkInsert payloads omit advancedMachineFeatures.enableNestedVirtualization.
        let rest_payload = driver
            .build_create_rest_payload_for_request_and_attempt(
                "mabox-crun-t-acme-1",
                &attempt,
                Some("acme"),
            )
            .expect("rest payload");
        assert!(rest_payload.get("advancedMachineFeatures").is_none());
        assert_eq!(rest_payload["labels"]["mabox-tenant"], "acme");
        let items = rest_payload["metadata"]["items"].as_array().expect("items");
        assert!(
            items
                .iter()
                .any(|m| { m["key"] == "mabox-trusted-tenant-scope" && m["value"] == "acme" })
        );

        let bulk_payload = driver
            .build_bulk_insert_payload_for_scope(
                &["mabox-crun-t-beta-1".to_owned()],
                &attempt,
                Some("beta"),
            )
            .expect("bulk payload");
        assert!(
            bulk_payload["instanceProperties"]
                .get("advancedMachineFeatures")
                .is_none()
        );
        assert_eq!(
            bulk_payload["instanceProperties"]["labels"]["mabox-tenant"],
            "beta"
        );

        // 3. decode_instance_items recovers trusted_tenant_scope from GCE API list response.
        let decoded = driver.decode_instance_items(
            &[json!({
                "name": "mabox-worker-t-acme-1",
                "status": "PROVISIONING",
                "zone": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a",
                "machineType": "zones/us-central1-a/machineTypes/c3d-highcpu-4",
                "scheduling": { "provisioningModel": "SPOT" },
                "labels": { "mabox-tenant": "acme" },
                "metadata": {
                    "items": [
                        { "key": "mabox-trusted-tenant-scope", "value": "acme" }
                    ]
                }
            })],
            true,
        );
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].trusted_tenant_scope.as_deref(), Some("acme"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gpu_aware_autoscaler_scales_on_gpu_exhaustion_and_gce_attaches_accelerators() {
        assert_eq!(infer_machine_gpus("g2-standard-4"), 1);
        assert_eq!(infer_machine_gpus("g2-standard-24"), 2);
        assert_eq!(infer_machine_gpus("a2-highgpu-4g"), 4);
        assert_eq!(infer_machine_gpus("c3d-highcpu-8"), 0);

        let mut plane = ControlPlane::new(MemoryStore::default());
        // Existing GPU node has abundant free CPU/RAM (16 vCPU, 64 GiB) but 1 GPU slot.
        plane
            .heartbeat_with_metrics(
                NodeId::new("gvisor-gpu-1").expect("node id"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 65_536,
                    physical_cpu: 16,
                    physical_memory_mib: 65_536,
                    capacity_gpus: 1,
                    pool: "gvisor-gpu".to_owned(),
                    isolation_classes: vec![mabox_core::IsolationClass::UserKernel],
                    capabilities: vec![
                        mabox_core::RuntimeCapability::InvokeHttp,
                        mabox_core::RuntimeCapability::GpuNvidia,
                    ],
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("register gpu node");
        let gpu_policy = crate::SandboxPolicy {
            pool: "gvisor-gpu".to_owned(),
            gpu_count: 1,
            isolation: mabox_core::IsolationRequirement {
                min_class: mabox_core::IsolationClass::UserKernel,
                ..mabox_core::IsolationRequirement::default()
            },
            ..crate::SandboxPolicy::default()
        };
        let active_key = test_key("acme", "sb-gpu-active");
        let created_active = plane
            .create_with_policy(
                CreateRequest {
                    idempotency_key: IdempotencyKey::new("req-gpu-active").expect("idem"),
                    key: active_key.clone(),
                    spec: test_spec(2, 4096),
                    now_unix_ms: 10_000,
                },
                gpu_policy.clone(),
            )
            .expect("create active gpu sandbox");
        let _ = plane
            .assign_node(
                &active_key,
                &NodeId::new("gvisor-gpu-1").expect("node"),
                created_active.sandbox.revision,
                IdempotencyKey::new("op-gpu-active").expect("idem"),
            )
            .expect("assign active gpu sandbox");
        // Queue two more pending GPU sandboxes (each requesting 1 GPU).
        for idx in 1..=2 {
            plane
                .create_with_policy(
                    CreateRequest {
                        idempotency_key: IdempotencyKey::new(format!("req-gpu-pending-{idx}"))
                            .expect("idem"),
                        key: test_key("acme", &format!("sb-gpu-pending-{idx}")),
                        spec: test_spec(2, 4096),
                        now_unix_ms: 10_000,
                    },
                    gpu_policy.clone(),
                )
                .expect("create pending gpu sandbox");
        }
        let state = plane.state().expect("control state");

        let instances = vec![CloudWorkerInstance {
            name: "gvisor-gpu-1".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "g2-standard-16".to_owned(),
            spot: false,
            created_unix_ms: 1_000,
            trusted_tenant_scope: None,
        }];
        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 8,
            node_vcpu: 16,
            node_memory_mib: 65_536,
            node_gpus: 1,
            pool: Some("gvisor-gpu".to_owned()),
            ..AutoscalerPolicy::default()
        };
        let mut scaler = AutoscalerState::new();
        let decision = scaler.reconcile(&policy, &state, &instances, 20_000);
        // Must provision 2 new 1-GPU nodes despite 14 free vCPUs on gvisor-gpu-1!
        assert_eq!(decision.scale_up_count, 2);
        assert!(decision.reason.contains("GPU demand"));

        // Verify GCE driver emits --accelerator + --maintenance-policy=TERMINATE + guestAccelerators + metadata.
        let gce = GceWorkerDriver::new(GceWorkerConfig {
            project: "gpu-proj".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n1-standard-8".to_owned(),
            enable_nested_virtualization: false,
            validate_machine_type: false,
            runtime: Some("gvisor".to_owned()),
            accelerator_type: Some("nvidia-tesla-t4".to_owned()),
            accelerator_count: 2,
            spot: false,
            ..GceWorkerConfig::default()
        })
        .expect("gpu gce driver");
        let attempt = GceProvisionAttempt {
            zone: "us-central1-a".to_owned(),
            machine_type: "n1-standard-8".to_owned(),
            spot: false,
            role: ScaleUpRole::Burst,
        };
        let args = gce
            .build_create_args_for_attempt("mabox-gv-gpu-1", &attempt)
            .expect("gpu cli args");
        assert!(
            args.iter()
                .any(|a| a == "--accelerator=type=nvidia-tesla-t4,count=2")
        );
        assert!(args.iter().any(|a| a == "--maintenance-policy=TERMINATE"));
        assert!(args.iter().any(|a| a.contains("mabox-capacity-gpus=2")));
        assert!(args.iter().any(|a| a.contains("mabox-gvisor-nvproxy=true")));

        let rest = gce
            .build_create_rest_payload_for_attempt("mabox-gv-gpu-1", &attempt)
            .expect("gpu rest payload");
        assert_eq!(
            rest["guestAccelerators"][0]["acceleratorType"],
            "zones/us-central1-a/acceleratorTypes/nvidia-tesla-t4"
        );
        assert_eq!(rest["guestAccelerators"][0]["acceleratorCount"], 2);
        assert_eq!(rest["scheduling"]["onHostMaintenance"], "TERMINATE");

        let bulk = gce
            .build_bulk_insert_payload(&["mabox-gv-gpu-1".to_owned()], &attempt)
            .expect("gpu bulk payload");
        assert_eq!(
            bulk["instanceProperties"]["guestAccelerators"][0]["acceleratorCount"],
            2
        );
        assert_eq!(
            bulk["instanceProperties"]["scheduling"]["onHostMaintenance"],
            "TERMINATE"
        );
    }

    #[test]
    fn autoscaler_policy_resolves_provision_isolation_class_across_pools() {
        let mut isolate_policy = AutoscalerPolicy {
            target_isolation_class: Some(mabox_core::IsolationClass::Isolate),
            ..AutoscalerPolicy::default()
        };
        assert_eq!(
            isolate_policy.resolved_provision_isolation_class(false),
            Some(mabox_core::IsolationClass::Isolate)
        );
        isolate_policy.target_isolation_class = None;
        assert_eq!(
            isolate_policy.resolved_provision_isolation_class(false),
            None
        );
        assert_eq!(
            isolate_policy.resolved_provision_isolation_class(true),
            Some(mabox_core::IsolationClass::Container)
        );

        let gpu_policy = AutoscalerPolicy {
            node_gpus: 1,
            ..AutoscalerPolicy::default()
        };
        assert_eq!(
            gpu_policy.resolved_provision_isolation_class(false),
            Some(mabox_core::IsolationClass::UserKernel)
        );

        let per_tenant_policy = AutoscalerPolicy {
            per_tenant_dedicated_vms: true,
            ..AutoscalerPolicy::default()
        };
        assert_eq!(
            per_tenant_policy.resolved_provision_isolation_class(false),
            Some(mabox_core::IsolationClass::Container)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parse_machine_vcpu_and_memory_handles_custom_standard_gpu_and_fails_closed_issue_145() {
        assert_eq!(
            parse_machine_vcpu_and_memory("n2-custom-6-12288"),
            Ok((6, 12_288))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("e2-custom-4-8192-ext"),
            Ok((4, 8_192))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("custom-2-4096"),
            Ok((2, 4_096))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("c3-highcpu-4"),
            Ok((4, 8_192))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("c3-highcpu-8-lssd"),
            Ok((8, 16_384))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("n4-standard-16"),
            Ok((16, 65_536))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("n2-highmem-8"),
            Ok((8, 65_536))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("m1-megamem-96"),
            Ok((96, 1_474_560))
        );
        assert_eq!(
            parse_machine_vcpu_and_memory("m1-ultramem-40"),
            Ok((40, 983_040))
        );
        for (gpu_shape, expected) in [
            ("a2-highgpu-1g", (12, 87_040)),
            ("a2-highgpu-2g", (24, 174_080)),
            ("a2-highgpu-4g", (48, 348_160)),
            ("a2-highgpu-8g", (96, 696_320)),
            ("a2-ultragpu-1g", (12, 174_080)),
            ("a2-ultragpu-2g", (24, 348_160)),
            ("a2-ultragpu-4g", (48, 696_320)),
            ("a2-ultragpu-8g", (96, 1_392_640)),
            ("a3-highgpu-8g", (208, 1_915_904)),
        ] {
            assert_eq!(parse_machine_vcpu_and_memory(gpu_shape), Ok(expected));
        }
        // Fail closed on malformed/unknown shapes.
        for bad in [
            "",
            "n2-custom-0-8192",
            "n2-custom-6-0",
            "n2-custom-6-12288-bogus",
            "n4-standard-0",
            "n2-bogus-8",
            "mystery-shape",
        ] {
            assert!(
                parse_machine_vcpu_and_memory(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        assert_eq!(
            infer_machine_vcpu_and_memory("n2-custom-6-12288"),
            (6, 12_288)
        );
        assert_eq!(
            infer_machine_vcpu_and_memory("unknown-custom"),
            (DEFAULT_NODE_VCPU, DEFAULT_NODE_MEMORY_MIB)
        );

        // Verify AutoscalerPolicy::validate() and serde default for scale_down_hysteresis_pct (== 15).
        let default_pol = AutoscalerPolicy::default();
        assert_eq!(default_pol.validate(), Ok(()));
        let mut pol_json = serde_json::to_value(&default_pol).expect("encode policy");
        if let Some(obj) = pol_json.as_object_mut() {
            obj.remove("scale_down_hysteresis_pct");
        }
        let decoded_pol: AutoscalerPolicy =
            serde_json::from_value(pol_json).expect("decode policy");
        assert_eq!(decoded_pol.scale_down_hysteresis_pct, 15);
        let invalid_pol = AutoscalerPolicy {
            scale_up_utilization_pct: 80,
            scale_down_hysteresis_pct: 80,
            ..AutoscalerPolicy::default()
        };
        assert!(invalid_pol.validate().is_err());

        // Verify AutoscalerPolicy::from_env uses machine_type inference (kills -> Default::default())
        // and clamp_env_hysteresis_pct handles scale_up == 0 vs > 0.
        let env_pol = AutoscalerPolicy::from_env("n2-custom-6-12288");
        assert_eq!(env_pol.node_vcpu, 6);
        assert_eq!(env_pol.node_memory_mib, 12_288);
        assert_eq!(clamp_env_hysteresis_pct(0, 20), 20);
        assert_eq!(clamp_env_hysteresis_pct(80, 90), 79);
        assert_eq!(clamp_env_hysteresis_pct(80, 15), 15);

        // Verify MultiPoolAutoscaler::apply_hybrid_tiers applies primary scale_down_hysteresis_pct
        // as target_headroom_pct on drain-back (blocking drain onto 72% primary when 80-15=65%).
        let mut hybrid_plane = ControlPlane::new(MemoryStore::default());
        let prim_node = NodeId::new("hyb-prim-1").expect("prim");
        let spill_node = NodeId::new("hyb-spill-1").expect("spill");
        hybrid_plane
            .heartbeat_with_metrics(
                prim_node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 16,
                    physical_memory_mib: 32_768,
                    host_memory_used_pct: 72,
                    pool: "primary".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb prim");
        hybrid_plane
            .heartbeat_with_metrics(
                spill_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 16,
                    physical_memory_mib: 32_768,
                    host_memory_used_pct: 20,
                    pool: "spillover".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb spill");
        let hyb_sb = test_key("acme", "sb-hyb-1");
        let hyb_c = hybrid_plane
            .create_with_policy(
                CreateRequest {
                    key: hyb_sb.clone(),
                    spec: test_spec(2, 2_048),
                    idempotency_key: IdempotencyKey::new("cr-hyb-1").expect("idem"),
                    now_unix_ms: 10_000,
                },
                crate::SandboxPolicy {
                    pool: "primary".to_owned(),
                    fallback_pools: vec!["spillover".to_owned()],
                    ..crate::SandboxPolicy::default()
                },
            )
            .expect("create hyb");
        let hyb_a = hybrid_plane
            .assign_node(
                &hyb_sb,
                &spill_node,
                hyb_c.sandbox.revision,
                IdempotencyKey::new("as-hyb-1").expect("idem"),
            )
            .expect("assign hyb");
        hybrid_plane
            .apply_node_event(
                &hyb_sb,
                NodeEvent {
                    operation_id: hyb_a.operation_id,
                    sandbox: hyb_sb.sandbox.as_str().to_owned(),
                    generation: hyb_a.generation,
                    fence_token: hyb_a.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("run hyb");
        let mut multi = MultiPoolAutoscaler::new();
        multi.register_pool(
            "primary",
            AutoscalerPolicy {
                min_nodes: 1,
                max_nodes: 2,
                max_host_memory_used_pct: 80,
                scale_down_hysteresis_pct: 15,
                ..AutoscalerPolicy::default()
            },
            Box::new(StaticPoolDriver::new(
                vec!["hyb-prim-1".to_owned()],
                "us-central1-a",
                "n4-standard-8",
            )),
        );
        multi.register_pool(
            "spillover",
            AutoscalerPolicy {
                min_nodes: 0,
                max_nodes: 2,
                ..AutoscalerPolicy::default()
            },
            Box::new(StaticPoolDriver::new(
                vec!["hyb-spill-1".to_owned()],
                "us-central1-a",
                "n4-standard-8",
            )),
        );
        multi.register_hybrid_tier(HybridTierPolicy::new("primary", "spillover"));
        let decisions = multi
            .reconcile_all(&hybrid_plane.state().expect("st"), 10_500)
            .expect("reconcile_all");
        assert!(
            !decisions["spillover"].trigger_rebalance,
            "72% primary exceeds 80%-15%=65% hysteresis drain-back ceiling, so spillover must NOT drain back yet"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn scale_down_hysteresis_blocks_oscillation_and_oversized_never_runs_away_issue_145() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let n1 = NodeId::new("w-1").expect("n1");
        let n2 = NodeId::new("w-2").expect("n2");
        for node in [&n1, &n2] {
            plane
                .heartbeat_with_metrics(
                    node.clone(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 16_384,
                        physical_cpu: 8,
                        physical_memory_mib: 16_384,
                        ..NodeHeartbeatMetrics::default()
                    },
                    10_000,
                )
                .expect("hb");
        }
        // Place one 6C/12G sandbox on w-1 (75% of 1 node, 37.5% of 2 nodes).
        let sb_key = test_key("acme", "sb-75pct");
        let created = plane
            .create(CreateRequest {
                key: sb_key.clone(),
                spec: test_spec(6, 12_288),
                idempotency_key: IdempotencyKey::new("cr-75").expect("idem"),
                now_unix_ms: 10_000,
            })
            .expect("create");
        let assigned = plane
            .assign_node(
                &sb_key,
                &n1,
                created.sandbox.revision,
                IdempotencyKey::new("as-75").expect("idem"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &sb_key,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: sb_key.sandbox.as_str().to_owned(),
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");

        let policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            idle_cooldown_ms: 10_000,
            scale_up_utilization_pct: 80,
            scale_down_hysteresis_pct: 15, // post-termination ceiling = 65%
            ..AutoscalerPolicy::default()
        };
        assert_eq!(policy.validate(), Ok(()));

        let instances = vec![make_instance("w-1", 1_000), make_instance("w-2", 1_000)];
        let mut autoscaler = AutoscalerState::new();
        let _ = autoscaler.reconcile(&policy, &plane.state().expect("st"), &instances, 10_000);
        // Past cooldown: removing w-2 would jump utilization to 75% >= 65% -> BLOCKED!
        let d_blocked =
            autoscaler.reconcile(&policy, &plane.state().expect("st"), &instances, 25_000);
        assert_eq!(d_blocked.scale_down_nodes, Vec::<String>::new());
        assert_eq!(d_blocked.scale_up_count, 0);

        // Oversized pending sandbox (16C/32G > 8C/16G unit node) MUST NOT trigger runaway scale-up.
        let big_key = test_key("acme", "sb-oversized");
        plane
            .create(CreateRequest {
                key: big_key,
                spec: test_spec(16, 32_768),
                idempotency_key: IdempotencyKey::new("cr-big").expect("idem"),
                now_unix_ms: 26_000,
            })
            .expect("create big");
        let d_big = autoscaler.reconcile(&policy, &plane.state().expect("st"), &instances, 26_000);
        assert_eq!(
            d_big.scale_up_count, 0,
            "oversized unschedulable sandbox must never drive runaway scale-up"
        );

        // Stuck booting VM at min_nodes == max_nodes == 1 with 1 schedulable pending sandbox
        // MUST be reaped to break deadlock (kills > -> == on schedulable_pending_count > 0).
        let mut stuck_plane = ControlPlane::new(MemoryStore::default());
        stuck_plane
            .create(CreateRequest {
                key: test_key("acme", "sb-pending-stuck"),
                spec: test_spec(2, 2_048),
                idempotency_key: IdempotencyKey::new("cr-pend-stuck").expect("idem"),
                now_unix_ms: 10_000,
            })
            .expect("create pending");
        let stuck_policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 1,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            ..AutoscalerPolicy::default()
        };
        let stuck_instances = vec![make_instance("mabox-worker-stuck-1", 1_000)];
        let mut stuck_as = AutoscalerState::new();
        let d_stuck = stuck_as.reconcile(
            &stuck_policy,
            &stuck_plane.state().expect("st-stuck"),
            &stuck_instances,
            1_000 + BOOT_GRACE_MS + 1_000,
        );
        assert_eq!(
            d_stuck.scale_down_nodes,
            vec!["mabox-worker-stuck-1".to_owned()],
            "stuck booting VM blocking schedulable pending sandbox at min_nodes==max_nodes==1 must be reaped"
        );

        // Memory-headroom-only guard (CPU & utilization safe, next_spare_mem strictly < headroom_memory_mib):
        // kills `next_spare_mem < policy.headroom_memory_mib` -> `==` mutant.
        let mut mem_plane = ControlPlane::new(MemoryStore::default());
        for (name, cpu, mem) in [
            ("mabox-worker-m1", 16_u32, 8_192_u64),
            ("mabox-worker-m2", 16, 8_192),
        ] {
            mem_plane
                .heartbeat_with_metrics(
                    NodeId::new(name).expect("node"),
                    NodeHeartbeatMetrics {
                        capacity_cpu: cpu,
                        capacity_memory_mib: mem,
                        physical_cpu: cpu,
                        physical_memory_mib: mem,
                        ..NodeHeartbeatMetrics::default()
                    },
                    10_000,
                )
                .expect("hb");
        }
        let sb_mem = test_key("acme", "sb-mem-heavy");
        let cr_mem = mem_plane
            .create(CreateRequest {
                key: sb_mem.clone(),
                spec: test_spec(1, 6_000),
                idempotency_key: IdempotencyKey::new("cr-mem-heavy").expect("idem"),
                now_unix_ms: 10_000,
            })
            .expect("create");
        let as_mem = mem_plane
            .assign_node(
                &sb_mem,
                &NodeId::new("mabox-worker-m1").expect("m1"),
                cr_mem.sandbox.revision,
                IdempotencyKey::new("as-mem-heavy").expect("idem"),
            )
            .expect("assign");
        mem_plane
            .apply_node_event(
                &sb_mem,
                NodeEvent {
                    operation_id: as_mem.operation_id,
                    sandbox: sb_mem.sandbox.as_str().to_owned(),
                    generation: as_mem.generation,
                    fence_token: as_mem.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");
        let mem_policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            node_vcpu: 16,
            node_memory_mib: 8_192,
            headroom_vcpu: 0,
            headroom_memory_mib: 4_096,
            headroom_gpus: 0,
            scale_up_utilization_pct: 90,
            scale_down_hysteresis_pct: 0,
            idle_cooldown_ms: 1_000,
            ..AutoscalerPolicy::default()
        };
        let mem_instances = vec![
            make_instance("mabox-worker-m1", 1_000),
            make_instance("mabox-worker-m2", 1_000),
        ];
        let mut mem_as = AutoscalerState::new();
        let mem_st = mem_plane.state().expect("st-mem");
        // First tick starts idle timer for m2; second tick past cooldown checks headroom_memory_mib.
        let _ = mem_as.reconcile(&mem_policy, &mem_st, &mem_instances, 20_000);
        let d_mem = mem_as.reconcile(&mem_policy, &mem_st, &mem_instances, 25_000);
        assert!(
            d_mem.scale_down_nodes.is_empty(),
            "next_spare_mem (2192 MiB) < headroom_memory_mib (4096 MiB) must block scale-down"
        );
        // Exact equality (2192 == 2192) allows scale-down (kills `< -> <=` on next_spare_mem).
        let exact_mem_policy = AutoscalerPolicy {
            headroom_memory_mib: 2_192,
            ..mem_policy.clone()
        };
        let d_mem_exact = mem_as.reconcile(&exact_mem_policy, &mem_st, &mem_instances, 26_000);
        assert_eq!(
            d_mem_exact.scale_down_nodes,
            vec!["mabox-worker-m2".to_owned()]
        );

        // Preempting active node with 0 pending sandboxes & current_count > min_nodes MUST block
        // idle scale-down (kills both `&&` -> `||` mutants on lines 1408-1409).
        let mut preempt_plane = ControlPlane::new(MemoryStore::default());
        preempt_plane
            .heartbeat_with_metrics(
                NodeId::new("mabox-worker-pr1").expect("pr1"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    preempting: true,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb pr1");
        preempt_plane
            .heartbeat_with_metrics(
                NodeId::new("mabox-worker-pr2").expect("pr2"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb pr2");
        let preempt_policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            idle_cooldown_ms: 1_000,
            ..AutoscalerPolicy::default()
        };
        let preempt_instances = vec![
            make_instance("mabox-worker-pr1", 1_000),
            make_instance("mabox-worker-pr2", 1_000),
        ];
        let mut preempt_as = AutoscalerState::new();
        let preempt_st = preempt_plane.state().expect("st-preempt");
        let _ = preempt_as.reconcile(&preempt_policy, &preempt_st, &preempt_instances, 20_000);
        let d_preempt =
            preempt_as.reconcile(&preempt_policy, &preempt_st, &preempt_instances, 25_000);
        assert!(
            d_preempt.scale_down_nodes.is_empty(),
            "preempting node must block idle scale-down even when pending==0 and count>min_nodes"
        );

        // Single-dimension post-scale-down utilization hysteresis checks (CPU-only, Mem-only, GPU-only):
        // kills all three `||` -> `&&` mutants AND `next_spare_gpus < headroom_gpus` -> `>`.
        for (tag, sb_cpu, sb_mem, sb_gpu, cap_gpu, expect_blocked) in [
            ("cpu-only", 6_u8, 1_024_u32, 0_u8, 0_u32, true),
            ("mem-only", 1, 12_288, 0, 0, true),
            ("gpu-only", 1, 1_024, 1, 1, true),
            ("gpu-spare-ok", 1, 1_024, 0, 1, false),
        ] {
            let mut dim_plane = ControlPlane::new(MemoryStore::default());
            for nid in ["mabox-worker-dim1", "mabox-worker-dim2"] {
                dim_plane
                    .heartbeat_with_metrics(
                        NodeId::new(nid).expect("dim"),
                        NodeHeartbeatMetrics {
                            capacity_cpu: 8,
                            capacity_memory_mib: 16_384,
                            physical_cpu: 8,
                            physical_memory_mib: 16_384,
                            capacity_gpus: cap_gpu,
                            ..NodeHeartbeatMetrics::default()
                        },
                        10_000,
                    )
                    .expect("hb dim");
            }
            let dk = test_key("acme", &format!("sb-{tag}"));
            let dc = dim_plane
                .create_with_policy(
                    CreateRequest {
                        key: dk.clone(),
                        spec: test_spec(sb_cpu, sb_mem),
                        idempotency_key: IdempotencyKey::new(format!("cr-{tag}")).expect("idem"),
                        now_unix_ms: 10_000,
                    },
                    crate::SandboxPolicy {
                        gpu_count: sb_gpu,
                        ..crate::SandboxPolicy::default()
                    },
                )
                .expect("create dim");
            let da = dim_plane
                .assign_node(
                    &dk,
                    &NodeId::new("mabox-worker-dim1").expect("d1"),
                    dc.sandbox.revision,
                    IdempotencyKey::new(format!("as-{tag}")).expect("idem"),
                )
                .expect("assign dim");
            dim_plane
                .apply_node_event(
                    &dk,
                    NodeEvent {
                        operation_id: da.operation_id,
                        sandbox: dk.sandbox.as_str().to_owned(),
                        generation: da.generation,
                        fence_token: da.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                )
                .expect("run dim");
            let dim_policy = AutoscalerPolicy {
                min_nodes: 1,
                max_nodes: 4,
                node_vcpu: 8,
                node_memory_mib: 16_384,
                node_gpus: cap_gpu,
                headroom_vcpu: 0,
                headroom_memory_mib: 0,
                headroom_gpus: 0,
                scale_up_utilization_pct: 80,
                scale_down_hysteresis_pct: 15,
                idle_cooldown_ms: 1_000,
                ..AutoscalerPolicy::default()
            };
            let dim_insts = vec![
                make_instance("mabox-worker-dim1", 1_000),
                make_instance("mabox-worker-dim2", 1_000),
            ];
            let mut dim_as = AutoscalerState::new();
            let dim_st = dim_plane.state().expect("dim st");
            let _ = dim_as.reconcile(&dim_policy, &dim_st, &dim_insts, 20_000);
            let d_dim = dim_as.reconcile(&dim_policy, &dim_st, &dim_insts, 25_000);
            assert_eq!(
                d_dim.scale_down_nodes.is_empty(),
                expect_blocked,
                "case {tag}: expected scale_down blocked={expect_blocked}, got {:?}",
                d_dim.scale_down_nodes
            );
        }

        // Active-demand headroom gating (`total_active_sandboxes > 0` in AutoscalerState::reconcile):
        // (a) 0 active + 0 pending with min_nodes=0 and headroom_vcpu=4 must NOT scale up (kills == / >=);
        // (b) 1 active (6/8 vCPU) + 0 pending with headroom_vcpu=4 and high util threshold (95%) MUST scale up (kills < / ==).
        let demand_policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            headroom_vcpu: 4,
            headroom_memory_mib: 0,
            headroom_gpus: 0,
            scale_up_utilization_pct: 95,
            scale_down_hysteresis_pct: 15,
            ..AutoscalerPolicy::default()
        };
        let empty_plane = ControlPlane::new(MemoryStore::default());
        let mut demand_as = AutoscalerState::new();
        let d_idle = demand_as.reconcile(
            &demand_policy,
            &empty_plane.state().expect("empty"),
            &[],
            30_000,
        );
        assert_eq!(
            d_idle.scale_up_count, 0,
            "zero active & zero pending sandboxes must not request headroom scale-up"
        );

        let mut active_plane = ControlPlane::new(MemoryStore::default());
        let dn1 = NodeId::new("mabox-worker-d1").expect("d1");
        active_plane
            .heartbeat_with_metrics(
                dn1.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    ..NodeHeartbeatMetrics::default()
                },
                30_000,
            )
            .expect("hb d1");
        let sb_d = test_key("acme", "sb-demand-1");
        let cr_d = active_plane
            .create(CreateRequest {
                key: sb_d.clone(),
                spec: test_spec(6, 2_048),
                idempotency_key: IdempotencyKey::new("cr-demand-1").expect("idem"),
                now_unix_ms: 30_000,
            })
            .expect("create d");
        let as_d = active_plane
            .assign_node(
                &sb_d,
                &dn1,
                cr_d.sandbox.revision,
                IdempotencyKey::new("as-demand-1").expect("idem"),
            )
            .expect("assign d");
        active_plane
            .apply_node_event(
                &sb_d,
                NodeEvent {
                    operation_id: as_d.operation_id,
                    sandbox: sb_d.sandbox.as_str().to_owned(),
                    generation: as_d.generation,
                    fence_token: as_d.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("run d");
        let mut demand_as2 = AutoscalerState::new();
        let d_active = demand_as2.reconcile(
            &demand_policy,
            &active_plane.state().expect("active"),
            &[make_instance("mabox-worker-d1", 1_000)],
            40_000,
        );
        assert_eq!(
            d_active.scale_up_count, 1,
            "1 active sandbox leaving 2 < 4 headroom_vcpu must trigger headroom scale-up"
        );

        // (c) 1 schedulable pending sandbox (4 vCPU) fitting on 1 idle 8-vCPU node (unfit_cpu == 0,
        // total_active_sandboxes == 0) with headroom_vcpu=6 requires 4+6=10 > 8 -> MUST scale up
        // (kills `schedulable_pending_count > 0` -> `<` in AutoscalerState::reconcile).
        let mut fit_pend_plane = ControlPlane::new(MemoryStore::default());
        fit_pend_plane
            .heartbeat_with_metrics(
                NodeId::new("mabox-worker-p1").expect("p1"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    ..NodeHeartbeatMetrics::default()
                },
                30_000,
            )
            .expect("hb p1");
        fit_pend_plane
            .create(CreateRequest {
                key: test_key("acme", "sb-fit-pend"),
                spec: test_spec(4, 2_048),
                idempotency_key: IdempotencyKey::new("cr-fit-pend").expect("idem"),
                now_unix_ms: 30_000,
            })
            .expect("create fit pend");
        let fit_pend_policy = AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            headroom_vcpu: 6,
            headroom_memory_mib: 0,
            headroom_gpus: 0,
            scale_up_utilization_pct: 95,
            scale_down_hysteresis_pct: 15,
            ..AutoscalerPolicy::default()
        };
        let mut fit_pend_as = AutoscalerState::new();
        let d_fit_pend = fit_pend_as.reconcile(
            &fit_pend_policy,
            &fit_pend_plane.state().expect("fit-pend"),
            &[make_instance("mabox-worker-p1", 1_000)],
            40_000,
        );
        assert_eq!(
            d_fit_pend.scale_up_count, 1,
            "fitting pending sandbox (4 vCPU) + 6 headroom > 8 spare must trigger scale-up even with 0 active sandboxes"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn reconcile_per_tenant_protects_dormant_and_reaps_stuck_booting_issue_145() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let n1 = NodeId::new("pt-acme-1").expect("n1");
        plane
            .heartbeat_with_metrics(
                n1.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    pool: "pt-pool".to_owned(),
                    trusted_tenant_scope: Some("acme".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb");
        let sb_key = test_key("acme", "sb-dormant");
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: sb_key.clone(),
                    spec: test_spec(2, 2_048),
                    idempotency_key: IdempotencyKey::new("cr-dormant").expect("idem"),
                    now_unix_ms: 10_000,
                },
                crate::SandboxPolicy {
                    pool: "pt-pool".to_owned(),
                    ..crate::SandboxPolicy::default()
                },
            )
            .expect("create");
        let assigned = plane
            .assign_node(
                &sb_key,
                &n1,
                created.sandbox.revision,
                IdempotencyKey::new("as-dormant").expect("idem"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &sb_key,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: sb_key.sandbox.as_str().to_owned(),
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Dormant,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("dormant");

        // Pending sandbox for tenant "gamma" covered by a fresh booting VM with created_unix_ms == 0
        // (kills `inst.created_unix_ms > 0` -> `>=` / `==` in reconcile_per_tenant).
        plane
            .create_with_policy(
                CreateRequest {
                    key: test_key("gamma", "sb-gamma-pending"),
                    spec: test_spec(2, 2_048),
                    idempotency_key: IdempotencyKey::new("cr-gamma-pend").expect("idem"),
                    now_unix_ms: 99_000,
                },
                crate::SandboxPolicy {
                    pool: "pt-pool".to_owned(),
                    ..crate::SandboxPolicy::default()
                },
            )
            .expect("create gamma pending");
        // Foreign pool node + sandbox verify `other_known_pools` exclusion in reconcile_per_tenant.
        plane
            .heartbeat_with_metrics(
                NodeId::new("foreign-node-1").expect("fn1"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    pool: "foreign-node-pool".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb foreign");
        plane
            .create_with_policy(
                CreateRequest {
                    key: test_key("other", "sb-foreign-pool"),
                    spec: test_spec(1, 512),
                    idempotency_key: IdempotencyKey::new("cr-foreign").expect("idem"),
                    now_unix_ms: 10_000,
                },
                crate::SandboxPolicy {
                    pool: "foreign-sb-pool".to_owned(),
                    ..crate::SandboxPolicy::default()
                },
            )
            .expect("create foreign");

        let policy = AutoscalerPolicy {
            min_nodes: 0,
            max_nodes: 4,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            idle_cooldown_ms: 5_000,
            pool: Some("pt-pool".to_owned()),
            per_tenant_dedicated_vms: true,
            ..AutoscalerPolicy::default()
        };
        let instances = vec![
            CloudWorkerInstance {
                name: "pt-acme-1".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n4-highcpu-8".to_owned(),
                spot: false,
                created_unix_ms: 1_000,
                trusted_tenant_scope: Some("acme".to_owned()),
            },
            CloudWorkerInstance {
                name: "pt-stuck-boot".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n4-highcpu-8".to_owned(),
                spot: false,
                created_unix_ms: 1_000,
                trusted_tenant_scope: Some("beta".to_owned()),
            },
            CloudWorkerInstance {
                name: "pt-gamma-fresh".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n4-highcpu-8".to_owned(),
                spot: false,
                created_unix_ms: 0,
                trusted_tenant_scope: Some("gamma".to_owned()),
            },
            CloudWorkerInstance {
                name: "foreign-node-pool-vm-1".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n4-highcpu-8".to_owned(),
                spot: false,
                created_unix_ms: 1_000,
                trusted_tenant_scope: Some("other".to_owned()),
            },
            CloudWorkerInstance {
                name: "foreign-sb-pool-vm-1".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n4-highcpu-8".to_owned(),
                spot: false,
                created_unix_ms: 1_000,
                trusted_tenant_scope: Some("other".to_owned()),
            },
        ];
        let mut autoscaler = AutoscalerState::new();
        let st = plane.state().expect("st");
        let d = autoscaler.reconcile(&policy, &st, &instances, 100_000);
        // pt-acme-1 has a Dormant sandbox -> MUST NOT be scaled down;
        // pt-stuck-boot exceeded BOOT_GRACE_MS -> MUST be reaped;
        // pt-gamma-fresh (created_unix_ms == 0) covers gamma's pending sandbox -> no scale-up and not reaped;
        // foreign pool VMs must be excluded from pt-pool.
        assert!(!d.scale_down_nodes.contains(&"pt-acme-1".to_owned()));
        assert!(d.scale_down_nodes.contains(&"pt-stuck-boot".to_owned()));
        assert!(!d.scale_down_nodes.contains(&"pt-gamma-fresh".to_owned()));
        assert!(
            !d.scale_down_nodes
                .contains(&"foreign-node-pool-vm-1".to_owned())
        );
        assert!(
            !d.scale_down_nodes
                .contains(&"foreign-sb-pool-vm-1".to_owned())
        );
        assert_eq!(d.scale_up_count, 0);

        // Directly verify collect_other_known_pools excludes both target and "default" while
        // collecting foreign pools from nodes, sandboxes, and rollouts.
        let mut pool_state = st.clone();
        pool_state.nodes.push(crate::PersistedNode {
            id: "def-node-1".to_owned(),
            pool: "default".to_owned(),
            ..pool_state.nodes[0].clone()
        });
        pool_state.rollouts.push(crate::RolloutRecord {
            rollout_id: "ro-foreign".to_owned(),
            pool: "foreign-ro-pool".to_owned(),
            from_release_id: "v1".to_owned(),
            target_release_id: "v2".to_owned(),
            requested_strategy: crate::RolloutStrategy::SurgeAndDrain,
            effective_strategy: crate::RolloutStrategy::SurgeAndDrain,
            phase: crate::RolloutPhase::WorkerWaves,
            status: crate::RolloutStatus::Running,
            waves: Vec::new(),
            current_wave_index: 0,
            slo_guardrails: crate::SloGuardrails::default(),
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
            last_slo_report: None,
            rollback_reason: None,
            created_unix_ms: 1_000,
            updated_unix_ms: 1_000,
            completed_unix_ms: None,
        });
        let others = collect_other_known_pools(&pool_state, Some("pt-pool"));
        assert!(others.contains("foreign-node-pool"));
        assert!(others.contains("foreign-sb-pool"));
        assert!(others.contains("foreign-ro-pool"));
        assert!(!others.contains("pt-pool"));
        assert!(!others.contains("default"));
    }
}
