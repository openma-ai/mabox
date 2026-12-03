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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;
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
const DEFAULT_SCALE_UP_UTILIZATION_PCT: u8 = 80;
const DEFAULT_MAX_HOST_MEMORY_USED_PCT: u8 = 80;
const DEFAULT_GCE_API_BASE: &str = "https://compute.googleapis.com";
const GCE_METADATA_TOKEN_ENDPOINT: &str = "http://169.254.169.254";
const GCE_METADATA_TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
const GCE_API_TIMEOUT: Duration = Duration::from_secs(30);
const GCE_METADATA_TIMEOUT: Duration = Duration::from_secs(2);

const fn default_true() -> bool {
    true
}

const fn default_scale_up_utilization_pct() -> u8 {
    DEFAULT_SCALE_UP_UTILIZATION_PCT
}

const fn default_max_host_memory_used_pct() -> u8 {
    DEFAULT_MAX_HOST_MEMORY_USED_PCT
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

/// Scaling policy for the K8s-free worker fleet autoscaler.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoscalerPolicy {
    /// Minimum worker node count (`0` for scale-to-zero, `1` for warm seed).
    pub min_nodes: usize,
    /// Maximum worker node count ceiling.
    pub max_nodes: usize,
    /// Effective schedulable 1:1 physical vCPUs per burst worker VM (e.g., `8` for `n4-highcpu-8`).
    pub node_vcpu: u32,
    /// Effective schedulable 1:1 physical RAM in MiB per burst worker VM (e.g., `16_384`).
    pub node_memory_mib: u64,
    /// Continuous idle window required before terminating an empty worker node.
    pub idle_cooldown_ms: u64,
    /// Desired spare vCPU headroom while active sandboxes or pending demand exist.
    pub headroom_vcpu: u32,
    /// Desired spare memory headroom (MiB) while active sandboxes or pending demand exist.
    pub headroom_memory_mib: u64,
    /// Whether to trigger low-utilization defragmentation to consolidate sparse nodes.
    pub enable_defrag: bool,
    /// Proactive physical-utilization watermark (`0..=100`, `0` disables) that scales up
    /// one burst node before nodes hit 100% physical utilization.
    #[serde(default = "default_scale_up_utilization_pct")]
    pub scale_up_utilization_pct: u8,
    /// Immediately scale up when any node spills into its mild overcommit sponge zone
    /// (`allocated > physical`) and existing healthy nodes lack comfort-zone headroom.
    #[serde(default = "default_true")]
    pub scale_up_on_overcommit: bool,
    /// Trigger smooth idle-first rebalance evacuation (`/v1/nodes/rebalance`) whenever
    /// any node is overcommitted, under host RAM pressure, or preempting.
    #[serde(default = "default_true")]
    pub enable_rebalance: bool,
    /// Host physical memory usage watermark (`0..=100`) triggering pressure-based rebalance.
    #[serde(default = "default_max_host_memory_used_pct")]
    pub max_host_memory_used_pct: u8,
    /// Optional worker pool filter (`None` reconciles all pools; `Some("gcp-us-central1")`
    /// restricts demand, capacity, rebalance, and scale-down strictly to that pool).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
}

impl Default for AutoscalerPolicy {
    fn default() -> Self {
        Self {
            min_nodes: 0,
            max_nodes: 16,
            node_vcpu: DEFAULT_NODE_VCPU,
            node_memory_mib: DEFAULT_NODE_MEMORY_MIB,
            idle_cooldown_ms: DEFAULT_IDLE_COOLDOWN_MS,
            headroom_vcpu: 0,
            headroom_memory_mib: 0,
            enable_defrag: true,
            scale_up_utilization_pct: DEFAULT_SCALE_UP_UTILIZATION_PCT,
            scale_up_on_overcommit: true,
            enable_rebalance: true,
            max_host_memory_used_pct: DEFAULT_MAX_HOST_MEMORY_USED_PCT,
            pool: None,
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
    pub scale_down_nodes: Vec<String>,
    #[serde(default)]
    pub trigger_rebalance: bool,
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
        let target_pool = policy.pool.as_deref().map(crate::normalize_pool_id);
        let capacities: Vec<NodeCapacityView> = control_state
            .node_capacities()
            .into_iter()
            .filter(|node| target_pool.is_none_or(|p| node.pool == p))
            .collect();
        let node_map: HashMap<&str, &NodeCapacityView> = capacities
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();

        // Pending unassigned sandboxes awaiting node placement (filtered to target pool).
        let pending_sandboxes: Vec<(u32, u64)> = control_state
            .sandboxes
            .iter()
            .filter(|sb| {
                sb.observed == SandboxStateWire::Creating
                    && sb.assigned_node.is_none()
                    && target_pool.is_none_or(|p| sb.pool_id() == p)
            })
            .map(|sb| (u32::from(sb.spec.vcpu_count), u64::from(sb.spec.memory_mib)))
            .collect();
        let pending_count = pending_sandboxes.len();
        let pending_cpu: u64 = pending_sandboxes.iter().map(|(c, _)| u64::from(*c)).sum();
        let pending_mem: u64 = pending_sandboxes.iter().map(|(_, m)| *m).sum();

        let instance_names: HashSet<&str> =
            instances.iter().map(|inst| inst.name.as_str()).collect();
        let mut spare_cpu: u64 = 0;
        let mut spare_mem: u64 = 0;
        let mut comfort_spare_cpu: u64 = 0;
        let mut comfort_spare_mem: u64 = 0;
        let mut total_physical_cpu: u64 = 0;
        let mut total_physical_mem: u64 = 0;
        let mut total_allocated_cpu: u64 = 0;
        let mut total_allocated_mem: u64 = 0;
        let mut overflow_cpu: u64 = 0;
        let mut overflow_mem: u64 = 0;
        let mut preempting_cpu: u64 = 0;
        let mut preempting_mem: u64 = 0;
        let mut preempting_count: usize = 0;
        let mut overcommitted_count: usize = 0;
        let mut pressure_count: usize = 0;
        let mut booting_count: usize = 0;
        let mut total_active_sandboxes: u64 = 0;
        let mut sim_slots: Vec<(u32, u64)> = Vec::new();

        for node in &capacities {
            total_active_sandboxes = total_active_sandboxes.saturating_add(node.active_sandboxes);
            total_allocated_cpu = total_allocated_cpu.saturating_add(u64::from(node.allocated_cpu));
            total_allocated_mem = total_allocated_mem.saturating_add(node.allocated_memory_mib);

            if node.preempting {
                preempting_count += 1;
                preempting_cpu = preempting_cpu.saturating_add(u64::from(node.allocated_cpu));
                preempting_mem = preempting_mem.saturating_add(node.allocated_memory_mib);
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
            if policy.max_host_memory_used_pct > 0
                && node.host_memory_used_pct >= policy.max_host_memory_used_pct
            {
                pressure_count += 1;
            }
            if node.schedulable {
                spare_cpu = spare_cpu.saturating_add(u64::from(node.available_cpu));
                spare_mem = spare_mem.saturating_add(node.available_memory_mib);
                total_physical_cpu =
                    total_physical_cpu.saturating_add(u64::from(node.physical_cpu));
                total_physical_mem = total_physical_mem.saturating_add(node.physical_memory_mib);
                let node_comfort_cpu = node.physical_cpu.saturating_sub(node.allocated_cpu);
                let node_comfort_mem = node
                    .physical_memory_mib
                    .saturating_sub(node.allocated_memory_mib);
                comfort_spare_cpu = comfort_spare_cpu.saturating_add(u64::from(node_comfort_cpu));
                comfort_spare_mem = comfort_spare_mem.saturating_add(node_comfort_mem);
                sim_slots.push((node.available_cpu, node.available_memory_mib));
            }
        }
        for inst in instances {
            if !node_map.contains_key(inst.name.as_str()) {
                booting_count += 1;
                spare_cpu = spare_cpu.saturating_add(u64::from(policy.node_vcpu));
                spare_mem = spare_mem.saturating_add(policy.node_memory_mib);
                total_physical_cpu = total_physical_cpu.saturating_add(u64::from(policy.node_vcpu));
                total_physical_mem = total_physical_mem.saturating_add(policy.node_memory_mib);
                comfort_spare_cpu = comfort_spare_cpu.saturating_add(u64::from(policy.node_vcpu));
                comfort_spare_mem = comfort_spare_mem.saturating_add(policy.node_memory_mib);
                sim_slots.push((policy.node_vcpu, policy.node_memory_mib));
            }
        }

        // Simulate bin-packing pending sandboxes onto existing slots to catch
        // fragmentation where aggregate headroom is sufficient but no single
        // worker has contiguous capacity for a pending sandbox.
        let mut unfit_count: usize = 0;
        let mut unfit_cpu: u64 = 0;
        let mut unfit_mem: u64 = 0;
        for &(need_cpu, need_mem) in &pending_sandboxes {
            if let Some((slot_idx, _)) = sim_slots
                .iter()
                .enumerate()
                .filter(|(_, (avail_cpu, avail_mem))| {
                    *avail_cpu >= need_cpu && *avail_mem >= need_mem
                })
                .min_by_key(|(_, (avail_cpu, avail_mem))| (*avail_mem, *avail_cpu))
            {
                sim_slots[slot_idx].0 = sim_slots[slot_idx].0.saturating_sub(need_cpu);
                sim_slots[slot_idx].1 = sim_slots[slot_idx].1.saturating_sub(need_mem);
            } else {
                unfit_count += 1;
                unfit_cpu = unfit_cpu.saturating_add(u64::from(need_cpu));
                unfit_mem = unfit_mem.saturating_add(need_mem);
            }
        }

        let current_count = instances.len();
        let healthy_instance_count = current_count.saturating_sub(preempting_count);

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

        let has_active_demand = pending_count > 0 || total_active_sandboxes > 0;
        let required_cpu = if has_active_demand {
            pending_cpu.saturating_add(u64::from(policy.headroom_vcpu))
        } else {
            0
        };
        let required_mem = if has_active_demand {
            pending_mem.saturating_add(policy.headroom_memory_mib)
        } else {
            0
        };

        let mut deficit_cpu = required_cpu.saturating_sub(spare_cpu).max(unfit_cpu);
        let mut deficit_mem = required_mem.saturating_sub(spare_mem).max(unfit_mem);

        // Mild overcommit sponge absorption: if active nodes spilled past 1:1 physical
        // capacity and healthy/booting comfort-zone headroom cannot absorb the overflow,
        // proactively scale up so rebalance can shed excess back to 1:1.
        let sponge_cpu_deficit = if policy.scale_up_on_overcommit && overcommitted_count > 0 {
            overflow_cpu.saturating_sub(comfort_spare_cpu)
        } else {
            0
        };
        let sponge_mem_deficit = if policy.scale_up_on_overcommit && overcommitted_count > 0 {
            overflow_mem.saturating_sub(comfort_spare_mem)
        } else {
            0
        };

        // Spot preemption replacement: ensure healthy/booting comfort-zone capacity can
        // absorb every sandbox currently on preempting hosts.
        let preempt_cpu_deficit = preempting_cpu.saturating_sub(comfort_spare_cpu);
        let preempt_mem_deficit = preempting_mem.saturating_sub(comfort_spare_mem);

        deficit_cpu = deficit_cpu.max(sponge_cpu_deficit).max(preempt_cpu_deficit);
        deficit_mem = deficit_mem.max(sponge_mem_deficit).max(preempt_mem_deficit);

        let node_vcpu = u64::from(policy.node_vcpu.max(1));
        let node_mem = policy.node_memory_mib.max(1);
        let cpu_nodes = usize::try_from(deficit_cpu.div_ceil(node_vcpu)).unwrap_or(usize::MAX);
        let mem_nodes = usize::try_from(deficit_mem.div_ceil(node_mem)).unwrap_or(usize::MAX);
        let mut demand_nodes = if unfit_count > 0 {
            cpu_nodes.max(mem_nodes).max(1)
        } else {
            cpu_nodes.max(mem_nodes)
        };

        // Proactive watermark scaling: if physical fleet utilization crosses
        // `scale_up_utilization_pct` while no new worker is already booting, spin up
        // one burst node ahead of saturation.
        let mut watermark_triggered = false;
        if demand_nodes == 0
            && booting_count == 0
            && has_active_demand
            && policy.scale_up_utilization_pct > 0
            && total_physical_cpu > 0
            && total_physical_mem > 0
        {
            let cpu_pct = (u128::from(total_allocated_cpu) * 100) / u128::from(total_physical_cpu);
            let mem_pct = (u128::from(total_allocated_mem) * 100) / u128::from(total_physical_mem);
            let watermark = u128::from(policy.scale_up_utilization_pct);
            if cpu_pct >= watermark || mem_pct >= watermark || pressure_count > 0 {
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

        // Smooth idle-first rebalance evacuation runs whenever overcommitted, pressured,
        // or preempting nodes can shed load onto healthy comfort-zone targets (or when
        // paused migrations are ready to restore on their target nodes).
        let rebalance_cfg = RebalanceConfig {
            max_host_memory_used_pct: policy.max_host_memory_used_pct,
            max_heartbeat_age_ms: 0,
            now_unix_ms: 0,
            ..RebalanceConfig::default()
        };
        let has_pending_migration_restores = control_state
            .pending_defrag_restores()
            .is_ok_and(|restores| !restores.is_empty());
        let trigger_rebalance = policy.enable_rebalance
            && (!control_state.plan_rebalance(&rebalance_cfg).is_empty()
                || has_pending_migration_restores);

        // Prune idle tracker entries for instances that no longer exist.
        self.idle_since_ms
            .retain(|name, _| instance_names.contains(name.as_str()));

        // Update idle cooldown timers for every cloud worker instance.
        // Also collect immediately-terminable `Drained` nodes (ADR-012) which
        // bypass idle cooldown once empty so Track B rotation retires v_old fast.
        let mut eligible_idle: Vec<(bool, u64, String, u32, u64)> = Vec::new();
        let mut immediately_drained: Vec<String> = Vec::new();
        for inst in instances {
            let node_view = node_map.get(inst.name.as_str()).copied();
            if let Some(node) = node_view
                && node.lifecycle_state == crate::NodeLifecycleState::Drained
                && node.active_sandboxes == 0
            {
                immediately_drained.push(inst.name.clone());
                self.idle_since_ms.remove(&inst.name);
                continue;
            }
            let (active_sandboxes, avail_cpu, avail_mem, is_preempting) = node_view.map_or_else(
                || (0, policy.node_vcpu, policy.node_memory_mib, false),
                |node| {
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
                        node.preempting,
                    )
                },
            );

            if active_sandboxes == 0
                && pending_count == 0
                && scale_up_count == 0
                && !trigger_rebalance
                && overcommitted_count == 0
                && !is_preempting
            {
                let since = *self
                    .idle_since_ms
                    .entry(inst.name.clone())
                    .or_insert(now_unix_ms);
                if now_unix_ms.saturating_sub(since) >= policy.idle_cooldown_ms {
                    // Prefer terminating burst/larger nodes before seed nodes when consolidating.
                    let is_seed_like = inst.name.contains("-seed-");
                    eligible_idle.push((
                        is_seed_like,
                        since,
                        inst.name.clone(),
                        avail_cpu,
                        avail_mem,
                    ));
                }
            } else {
                self.idle_since_ms.remove(&inst.name);
            }
        }

        // Check whether defragmentation can consolidate sparse nodes when steady.
        let trigger_defrag = if scale_up_count == 0
            && !trigger_rebalance
            && overcommitted_count == 0
            && preempting_count == 0
            && policy.enable_defrag
            && current_count > policy.min_nodes
        {
            let defrag_cfg = DefragConfig {
                max_heartbeat_age_ms: 0,
                now_unix_ms: 0,
                ..DefragConfig::default()
            };
            !control_state.plan_defrag(&defrag_cfg).is_empty()
        } else {
            false
        };

        // Select idle and `Drained` nodes eligible for scale-down while honoring
        // `min_nodes` and preserving configured headroom.
        let mut scale_down_nodes = Vec::new();
        if !immediately_drained.is_empty() && current_count > policy.min_nodes {
            immediately_drained.sort();
            let max_drained_removable = current_count.saturating_sub(policy.min_nodes);
            for name in immediately_drained.into_iter().take(max_drained_removable) {
                scale_down_nodes.push(name);
            }
        }
        if scale_up_count == 0
            && !trigger_rebalance
            && overcommitted_count == 0
            && preempting_count == 0
            && pending_count == 0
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

            for (_, _, name, node_avail_cpu, node_avail_mem) in eligible_idle {
                if scale_down_nodes.len() >= max_removable {
                    break;
                }
                let next_spare_cpu = remaining_spare_cpu.saturating_sub(u64::from(node_avail_cpu));
                let next_spare_mem = remaining_spare_mem.saturating_sub(node_avail_mem);
                if total_active_sandboxes > 0
                    && (next_spare_cpu < u64::from(policy.headroom_vcpu)
                        || next_spare_mem < policy.headroom_memory_mib)
                {
                    continue;
                }
                remaining_spare_cpu = next_spare_cpu;
                remaining_spare_mem = next_spare_mem;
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
                    "scale_up={scale_up_count} proactively at physical utilization watermark {}% (pressure_nodes={pressure_count})",
                    policy.scale_up_utilization_pct
                )
            } else if min_deficit >= demand_nodes && min_deficit > 0 {
                format!(
                    "scale_up={scale_up_count} to satisfy min_nodes={} (healthy={healthy_instance_count})",
                    policy.min_nodes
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
            scale_down_nodes,
            trigger_rebalance,
            trigger_defrag,
            target_release_id,
            reason,
        }
    }
}

/// Configuration for provisioning GCE nested-KVM worker instances via `gcloud`
/// or native Compute Engine REST `instances/bulkInsert`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GceWorkerConfig {
    pub project: String,
    pub zone: String,
    /// Burst / default Intel nested-KVM machine type (e.g. `n4-highcpu-8`).
    pub machine_type: String,
    /// Optional smaller warm-seed Intel machine type (e.g. `c3-highcpu-4` or `n4-highcpu-2`).
    #[serde(default)]
    pub seed_machine_type: Option<String>,
    /// Ordered Intel fallback machine types used if Spot stock is exhausted.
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
    /// GCE instance metadata key/value attributes injected via `--metadata`.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Use GCE Compute Engine REST `instances/bulkInsert` for batch scale-up
    /// (creates up to 100 VMs in a single API call without invoking `gcloud` serially).
    #[serde(default = "default_true")]
    pub use_bulk_insert: bool,
    /// Omit public IPv4 addresses on worker VMs (zero-public-IP reverse-tunnel mode).
    #[serde(default = "default_true")]
    pub no_external_ip: bool,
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

/// Infers `(vcpu, memory_mib)` from a standard GCP Intel machine type string
/// (for example `c3-highcpu-4` -> `(4, 8192)`, `n4-highcpu-8` -> `(8, 16384)`).
#[must_use]
pub fn infer_machine_vcpu_and_memory(machine_type: &str) -> (u32, u64) {
    let lowered = machine_type.trim().to_ascii_lowercase();
    let vcpu = lowered
        .rsplit('-')
        .find_map(|part| part.parse::<u32>().ok())
        .unwrap_or(DEFAULT_NODE_VCPU);
    let gib_per_vcpu: u64 = if lowered.contains("highcpu") {
        2
    } else if lowered.contains("highmem") {
        8
    } else {
        4
    };
    (vcpu, u64::from(vcpu) * gib_per_vcpu * 1024)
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

impl AutoscalerPolicy {
    /// Parses an [`AutoscalerPolicy`] from `MABOX_AUTOSCALER_*` environment variables,
    /// falling back to capacity inferred from `machine_type`.
    #[must_use]
    pub fn from_env(machine_type: &str) -> Self {
        let (inferred_vcpu, inferred_mem_mib) = infer_machine_vcpu_and_memory(machine_type);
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
        Self {
            min_nodes,
            max_nodes: max_nodes.max(min_nodes),
            node_vcpu: std::env::var("MABOX_AUTOSCALER_NODE_VCPU")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(inferred_vcpu),
            node_memory_mib: std::env::var("MABOX_AUTOSCALER_NODE_MEMORY_MIB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(inferred_mem_mib),
            idle_cooldown_ms: idle_cooldown_secs.saturating_mul(1_000),
            headroom_vcpu: std::env::var("MABOX_AUTOSCALER_HEADROOM_VCPU")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(0),
            headroom_memory_mib: std::env::var("MABOX_AUTOSCALER_HEADROOM_MEMORY_MIB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0),
            enable_defrag: env_bool("MABOX_AUTOSCALER_ENABLE_DEFRAG", defaults.enable_defrag),
            scale_up_utilization_pct: std::env::var("MABOX_AUTOSCALER_SCALE_UP_UTILIZATION_PCT")
                .ok()
                .and_then(|v| v.trim().parse::<u8>().ok())
                .unwrap_or(defaults.scale_up_utilization_pct),
            scale_up_on_overcommit: env_bool(
                "MABOX_AUTOSCALER_SCALE_UP_ON_OVERCOMMIT",
                defaults.scale_up_on_overcommit,
            ),
            enable_rebalance: env_bool(
                "MABOX_AUTOSCALER_ENABLE_REBALANCE",
                defaults.enable_rebalance,
            ),
            max_host_memory_used_pct: std::env::var("MABOX_AUTOSCALER_MAX_HOST_MEMORY_USED_PCT")
                .ok()
                .and_then(|v| v.trim().parse::<u8>().ok())
                .unwrap_or(defaults.max_host_memory_used_pct),
            pool: env_non_empty(&["MABOX_AUTOSCALER_POOL"]),
        }
    }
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
        let compute_api_base = env_non_empty(&["MABOX_GCE_API_BASE"]);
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
            compute_api_base,
            access_token,
        }
    }
}

/// Validates that a GCE machine type uses an Intel CPU family supporting
/// nested KVM virtualization (explicitly rejecting AMD `c3d`/`n2d` and ARM families).
///
/// # Errors
///
/// Returns a descriptive error if the machine type is empty, uses an unsupported
/// AMD/ARM family, or is not a recognized Intel nested-virt family.
pub fn validate_gce_intel_machine_type(machine_type: &str) -> Result<(), String> {
    let trimmed = machine_type.trim();
    if trimmed.is_empty() {
        return Err("GCE machine_type must not be empty".to_owned());
    }
    let lowered = trimmed.to_ascii_lowercase();
    let family = lowered.split('-').next().unwrap_or_default();
    if matches!(
        family,
        "c3d" | "n2d" | "t2d" | "c2d" | "c4d" | "h3" | "t2a" | "c4a"
    ) {
        return Err(format!(
            "unsupported GCE machine_type {trimmed:?}: AMD/ARM family {family:?} does not support Intel nested KVM virtualization (use Intel n4-highcpu-* or c3-highcpu-*)"
        ));
    }
    if matches!(
        family,
        "n4" | "c3" | "c4" | "n2" | "n1" | "c2" | "m1" | "m2" | "m3"
    ) {
        return Ok(());
    }
    Err(format!(
        "unsupported GCE machine_type {trimmed:?}: expected an Intel nested-virtualization family such as n4-highcpu-* or c3-highcpu-*"
    ))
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
        validate_gce_intel_machine_type(&config.machine_type)?;
        if let Some(seed) = config
            .seed_machine_type
            .as_deref()
            .filter(|v| !v.trim().is_empty())
        {
            validate_gce_intel_machine_type(seed)?;
        }
        for fallback in &config.fallback_machine_types {
            validate_gce_intel_machine_type(fallback)?;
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
    #[allow(clippy::too_many_lines)]
    pub fn build_create_args_for_attempt(
        &self,
        name: &str,
        attempt: &GceProvisionAttempt,
    ) -> Result<Vec<String>, String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        validate_gce_intel_machine_type(&attempt.machine_type)?;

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
            "--enable-nested-virtualization".to_owned(),
        ];
        if attempt.spot {
            args.push("--provisioning-model=SPOT".to_owned());
            args.push("--instance-termination-action=DELETE".to_owned());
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
        if !self.config.metadata.is_empty() {
            // Use `^@^` custom delimiter when metadata values contain commas (e.g. JSON profiles).
            let has_comma = self.config.metadata.values().any(|v| v.contains(','));
            let sep = if has_comma { "@" } else { "," };
            let joined = self
                .config
                .metadata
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
        let mut labels = self.config.labels.clone();
        labels
            .entry("managed-by".to_owned())
            .or_insert_with(|| "mabox-autoscaler".to_owned());
        labels.insert("mabox-tier".to_owned(), attempt.role.as_str().to_owned());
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

    /// Builds a native GCE Compute Engine v1 `instances/bulkInsert` JSON request
    /// body provisioning `names` in a single atomic API call with Intel nested
    /// virtualization, optional Spot pricing, private zero-public-IP networking,
    /// labels, and startup-script metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if `names` is empty, any name is blank, `attempt.machine_type`
    /// fails Intel nested-virt validation, or `startup_script_path` cannot be read.
    #[allow(clippy::too_many_lines)]
    pub fn build_bulk_insert_payload(
        &self,
        names: &[String],
        attempt: &GceProvisionAttempt,
    ) -> Result<Value, String> {
        if names.is_empty() {
            return Err("bulkInsert requires at least one worker instance name".to_owned());
        }
        validate_gce_intel_machine_type(&attempt.machine_type)?;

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

        let mut metadata_items: Vec<Value> = self
            .config
            .metadata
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

        let mut labels = self.config.labels.clone();
        labels
            .entry("managed-by".to_owned())
            .or_insert_with(|| "mabox-autoscaler".to_owned());
        labels.insert("mabox-tier".to_owned(), attempt.role.as_str().to_owned());

        let scheduling = if attempt.spot {
            json!({
                "provisioningModel": "SPOT",
                "instanceTerminationAction": "DELETE",
                "preemptible": true,
                "automaticRestart": false,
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
        source_props.insert(
            "advancedMachineFeatures".to_owned(),
            json!({ "enableNestedVirtualization": true }),
        );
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
            "sourceInstanceProperties": Value::Object(source_props),
        }))
    }

    fn resolve_access_token(&self) -> Result<String, String> {
        if let Some(token) = self
            .config
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return Ok(token.to_owned());
        }
        if let Ok(endpoint) = HttpEndpoint::parse(GCE_METADATA_TOKEN_ENDPOINT)
            && let Ok((200, body)) = http_client::request_with_headers_and_ca(
                &endpoint,
                None,
                &[("Metadata-Flavor", "Google")],
                "GET",
                GCE_METADATA_TOKEN_PATH,
                None,
                GCE_METADATA_TIMEOUT,
                None,
            )
            && let Ok(parsed) = serde_json::from_slice::<Value>(&body)
            && let Some(tok) = parsed["access_token"].as_str().filter(|v| !v.is_empty())
        {
            return Ok(tok.to_owned());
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
    ) -> Result<Vec<CloudWorkerInstance>, String> {
        let attempts = self.provision_attempts(role);
        let mut last_error = String::new();
        for (idx, attempt) in attempts.iter().enumerate() {
            let payload = self.build_bulk_insert_payload(names, attempt)?;
            let encoded = serde_json::to_vec(&payload)
                .map_err(|err| format!("encode bulkInsert payload: {err}"))?;
            let path = format!(
                "/compute/v1/projects/{}/zones/{}/instances/bulkInsert",
                self.config.project, attempt.zone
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
        mut runner: F,
    ) -> Result<CloudWorkerInstance, String>
    where
        F: FnMut(&[String]) -> Result<(), String>,
    {
        let attempts = self.provision_attempts(role);
        let mut last_error = String::new();
        for (idx, attempt) in attempts.iter().enumerate() {
            let args = self.build_create_args_for_attempt(name, attempt)?;
            match runner(&args) {
                Ok(()) => {
                    return Ok(CloudWorkerInstance {
                        name: name.to_owned(),
                        zone: attempt.zone.clone(),
                        machine_type: attempt.machine_type.clone(),
                        spot: attempt.spot,
                        created_unix_ms: unix_now_ms(),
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
        let mut instances = Vec::with_capacity(items.len());
        for item in items {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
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
            instances.push(CloudWorkerInstance {
                name: name.to_owned(),
                zone,
                machine_type,
                spot,
                created_unix_ms: 0,
            });
        }
        Ok(instances)
    }
}

impl CloudWorkerDriver for GceWorkerDriver {
    fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String> {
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
        self.create_instance_with_runner(name, role, |args| {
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
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        if !self.config.use_bulk_insert {
            return default_create_instances_batch(self, requests);
        }
        let api_base = self
            .config
            .compute_api_base
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let endpoint = HttpEndpoint::parse(api_base.unwrap_or(DEFAULT_GCE_API_BASE))?;
        let token = match self.resolve_access_token() {
            Ok(tok) => tok,
            Err(err) => {
                if api_base.is_some() {
                    return Err(err);
                }
                // Local dev environment without ADC/metadata: fall back to concurrent gcloud CLI.
                return default_create_instances_batch(self, requests);
            }
        };

        let mut seed_names = Vec::new();
        let mut burst_names = Vec::new();
        for (name, role) in requests {
            match role {
                ScaleUpRole::Seed => seed_names.push(name.clone()),
                ScaleUpRole::Burst => burst_names.push(name.clone()),
            }
        }
        let mut created = Vec::with_capacity(requests.len());
        if !seed_names.is_empty() {
            created.extend(self.bulk_insert_role_group(
                &endpoint,
                &token,
                &seed_names,
                ScaleUpRole::Seed,
            )?);
        }
        if !burst_names.is_empty() {
            created.extend(self.bulk_insert_role_group(
                &endpoint,
                &token,
                &burst_names,
                ScaleUpRole::Burst,
            )?);
        }
        Ok(created)
    }

    fn delete_instance(&self, name: &str) -> Result<(), String> {
        // Resolve the actual zone when fallback zones are configured.
        let target_zone = if self.config.fallback_zones.is_empty() {
            self.config.zone.clone()
        } else {
            self.list_instances()
                .ok()
                .and_then(|list| list.into_iter().find(|i| i.name == name).map(|i| i.zone))
                .unwrap_or_else(|| self.config.zone.clone())
        };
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

/// Entry registered inside [`MultiPoolAutoscaler`] for one co-located cloud/region pool.
pub struct PoolAutoscalerEntry {
    pub policy: AutoscalerPolicy,
    pub state: AutoscalerState,
    pub driver: Box<dyn CloudWorkerDriver>,
}

/// Multi-cloud / multi-pool autoscaler coordinator routing each worker pool
/// (`gcp-us-central1`, `hetzner-eu`, etc.) to its own policy and [`CloudWorkerDriver`].
#[derive(Default)]
pub struct MultiPoolAutoscaler {
    pools: BTreeMap<String, PoolAutoscalerEntry>,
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

    /// Evaluates every registered pool independently and returns per-pool decisions.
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
        for (pool_id, entry) in &mut self.pools {
            let instances = entry.driver.list_instances()?;
            let decision =
                entry
                    .state
                    .reconcile(&entry.policy, control_state, &instances, now_unix_ms);
            out.insert(pool_id.clone(), decision);
        }
        Ok(out)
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
                    body["sourceInstanceProperties"]["advancedMachineFeatures"]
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
            },
        ];
        let d2 = scaler.reconcile(&policy, &state2, &inst2, 2_700);
        assert_eq!(d2.scale_up_count, 0);
        assert_eq!(d2.scale_down_nodes, vec!["worker-seed-v1".to_owned()]);
    }
}
