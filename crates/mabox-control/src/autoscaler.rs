//! Lightweight Kubernetes-free `0 -> N` worker node autoscaler for mabox.
//!
//! Designed for single-host and multi-node GCE / cloud deployments with strict
//! 1:1 CPU & memory bin-packing, low-utilization defragmentation, and scale-to-zero
//! idle cooldowns. Contains zero locks (`Mutex`/`RwLock`/`Condvar`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ControlState, DefragConfig, NodeCapacityView, SandboxStateWire, unix_now_ms};

const DEFAULT_IDLE_COOLDOWN_MS: u64 = 300_000;
const DEFAULT_NODE_VCPU: u32 = 8;
const DEFAULT_NODE_MEMORY_MIB: u64 = 16_384;

/// Scaling policy for the K8s-free worker fleet autoscaler.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoscalerPolicy {
    /// Minimum worker node count (`0` for scale-to-zero, `1` for warm seed).
    pub min_nodes: usize,
    /// Maximum worker node count ceiling.
    pub max_nodes: usize,
    /// Effective schedulable vCPUs per worker VM (e.g., `8` for `n4-highcpu-8`).
    pub node_vcpu: u32,
    /// Effective schedulable RAM in MiB per worker VM (e.g., `16_384` for `n4-highcpu-8`).
    pub node_memory_mib: u64,
    /// Continuous idle window required before terminating an empty worker node.
    pub idle_cooldown_ms: u64,
    /// Desired spare vCPU headroom while active sandboxes or pending demand exist.
    pub headroom_vcpu: u32,
    /// Desired spare memory headroom (MiB) while active sandboxes or pending demand exist.
    pub headroom_memory_mib: u64,
    /// Whether to trigger low-utilization defragmentation to consolidate sparse nodes.
    pub enable_defrag: bool,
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
    pub scale_down_nodes: Vec<String>,
    pub trigger_defrag: bool,
    pub reason: String,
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

    /// Returns the currently tracked idle start timestamps keyed by instance name.
    #[must_use]
    pub const fn idle_since_ms(&self) -> &BTreeMap<String, u64> {
        &self.idle_since_ms
    }

    /// Reconciles observed cluster state and cloud VM inventory into a concrete
    /// scale-up, defragmentation, or scale-down decision.
    #[allow(clippy::too_many_lines)]
    pub fn reconcile(
        &mut self,
        policy: &AutoscalerPolicy,
        control_state: &ControlState,
        instances: &[CloudWorkerInstance],
        now_unix_ms: u64,
    ) -> AutoscalerDecision {
        let capacities = control_state.node_capacities();
        let node_map: HashMap<&str, &NodeCapacityView> = capacities
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();

        // Pending unassigned sandboxes awaiting node placement.
        let pending_sandboxes: Vec<(u32, u64)> = control_state
            .sandboxes
            .iter()
            .filter(|sb| sb.observed == SandboxStateWire::Creating && sb.assigned_node.is_none())
            .map(|sb| (u32::from(sb.spec.vcpu_count), u64::from(sb.spec.memory_mib)))
            .collect();
        let pending_count = pending_sandboxes.len();
        let pending_cpu: u64 = pending_sandboxes.iter().map(|(c, _)| u64::from(*c)).sum();
        let pending_mem: u64 = pending_sandboxes.iter().map(|(_, m)| *m).sum();

        // Compute available headroom across registered schedulable nodes plus
        // newly-booting cloud instances that have not yet sent their first heartbeat.
        let instance_names: HashSet<&str> =
            instances.iter().map(|inst| inst.name.as_str()).collect();
        let mut spare_cpu: u64 = 0;
        let mut spare_mem: u64 = 0;
        let mut total_active_sandboxes: u64 = 0;
        let mut sim_slots: Vec<(u32, u64)> = Vec::new();

        for node in &capacities {
            total_active_sandboxes = total_active_sandboxes.saturating_add(node.active_sandboxes);
            if node.schedulable {
                spare_cpu = spare_cpu.saturating_add(u64::from(node.available_cpu));
                spare_mem = spare_mem.saturating_add(node.available_memory_mib);
                sim_slots.push((node.available_cpu, node.available_memory_mib));
            }
        }
        for inst in instances {
            if !node_map.contains_key(inst.name.as_str()) {
                spare_cpu = spare_cpu.saturating_add(u64::from(policy.node_vcpu));
                spare_mem = spare_mem.saturating_add(policy.node_memory_mib);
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
        let max_additional = policy.max_nodes.saturating_sub(current_count);
        let min_deficit = policy.min_nodes.saturating_sub(current_count);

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

        let deficit_cpu = required_cpu.saturating_sub(spare_cpu).max(unfit_cpu);
        let deficit_mem = required_mem.saturating_sub(spare_mem).max(unfit_mem);
        let node_vcpu = u64::from(policy.node_vcpu.max(1));
        let node_mem = policy.node_memory_mib.max(1);
        let cpu_nodes = usize::try_from(deficit_cpu.div_ceil(node_vcpu)).unwrap_or(usize::MAX);
        let mem_nodes = usize::try_from(deficit_mem.div_ceil(node_mem)).unwrap_or(usize::MAX);
        let demand_nodes = if unfit_count > 0 {
            cpu_nodes.max(mem_nodes).max(1)
        } else {
            cpu_nodes.max(mem_nodes)
        };

        let scale_up_count = min_deficit.max(demand_nodes).min(max_additional);

        // Prune idle tracker entries for instances that no longer exist.
        self.idle_since_ms
            .retain(|name, _| instance_names.contains(name.as_str()));

        // Update idle cooldown timers for every cloud worker instance.
        let mut eligible_idle: Vec<(u64, String, u32, u64)> = Vec::new();
        for inst in instances {
            let (active_sandboxes, avail_cpu, avail_mem) =
                node_map.get(inst.name.as_str()).map_or_else(
                    || (0, policy.node_vcpu, policy.node_memory_mib),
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
                        )
                    },
                );

            if active_sandboxes == 0 && pending_count == 0 && scale_up_count == 0 {
                let since = *self
                    .idle_since_ms
                    .entry(inst.name.clone())
                    .or_insert(now_unix_ms);
                if now_unix_ms.saturating_sub(since) >= policy.idle_cooldown_ms {
                    eligible_idle.push((since, inst.name.clone(), avail_cpu, avail_mem));
                }
            } else {
                self.idle_since_ms.remove(&inst.name);
            }
        }

        // Check whether defragmentation can consolidate sparse nodes when not scaling up.
        let trigger_defrag =
            if scale_up_count == 0 && policy.enable_defrag && current_count > policy.min_nodes {
                let defrag_cfg = DefragConfig {
                    max_heartbeat_age_ms: 0,
                    now_unix_ms: 0,
                    ..DefragConfig::default()
                };
                !control_state.plan_defrag(&defrag_cfg).is_empty()
            } else {
                false
            };

        // Select idle nodes eligible for scale-down while honoring min_nodes
        // and preserving configured headroom when active sandboxes remain.
        let mut scale_down_nodes = Vec::new();
        if scale_up_count == 0 && pending_count == 0 && current_count > policy.min_nodes {
            eligible_idle
                .sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
            let max_removable = current_count.saturating_sub(policy.min_nodes);
            let mut remaining_spare_cpu = spare_cpu;
            let mut remaining_spare_mem = spare_mem;

            for (_, name, node_avail_cpu, node_avail_mem) in eligible_idle {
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
            if min_deficit >= demand_nodes && min_deficit > 0 {
                format!(
                    "scale_up={scale_up_count} to satisfy min_nodes={} (current={current_count})",
                    policy.min_nodes
                )
            } else {
                format!(
                    "scale_up={scale_up_count} (pending={pending_count}, unfit={unfit_count}, spare_cpu={spare_cpu}, spare_mem={spare_mem})"
                )
            }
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
            scale_down_nodes,
            trigger_defrag,
            reason,
        }
    }
}

/// Configuration for provisioning GCE nested-KVM worker instances via `gcloud`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GceWorkerConfig {
    pub project: String,
    pub zone: String,
    pub machine_type: String,
    pub spot: bool,
    pub startup_script_path: Option<PathBuf>,
    pub instance_prefix: String,
    pub labels: BTreeMap<String, String>,
    pub local_ssd_count: u8,
}

impl Default for GceWorkerConfig {
    fn default() -> Self {
        Self {
            project: String::new(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n4-highcpu-8".to_owned(),
            spot: true,
            startup_script_path: None,
            instance_prefix: "mabox-worker".to_owned(),
            labels: BTreeMap::new(),
            local_ssd_count: 0,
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
    /// `machine_type` is not a supported Intel nested-virtualization family.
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
        Ok(Self { config })
    }

    /// Returns the underlying GCE configuration.
    #[must_use]
    pub const fn config(&self) -> &GceWorkerConfig {
        &self.config
    }

    /// Builds the `gcloud` CLI argument list for creating one nested-KVM worker VM.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty or the configured machine type fails
    /// Intel nested-virtualization validation.
    pub fn build_create_args(&self, name: &str) -> Result<Vec<String>, String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("worker instance name must not be empty".to_owned());
        }
        validate_gce_intel_machine_type(&self.config.machine_type)?;

        let mut args = vec![
            "compute".to_owned(),
            "instances".to_owned(),
            "create".to_owned(),
            trimmed_name.to_owned(),
            "--project".to_owned(),
            self.config.project.clone(),
            "--zone".to_owned(),
            self.config.zone.clone(),
            "--machine-type".to_owned(),
            self.config.machine_type.clone(),
            "--enable-nested-virtualization".to_owned(),
        ];
        if self.config.spot {
            args.push("--provisioning-model=SPOT".to_owned());
            args.push("--instance-termination-action=DELETE".to_owned());
        }
        for _ in 0..self.config.local_ssd_count {
            args.push("--local-ssd=interface=NVME".to_owned());
        }
        if let Some(script_path) = &self.config.startup_script_path {
            args.push("--metadata-from-file".to_owned());
            args.push(format!("startup-script={}", script_path.display()));
        }
        let mut labels = self.config.labels.clone();
        labels
            .entry("managed-by".to_owned())
            .or_insert_with(|| "mabox-autoscaler".to_owned());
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

    /// Builds the `gcloud` CLI argument list for listing managed worker VMs.
    #[must_use]
    pub fn build_list_args(&self) -> Vec<String> {
        vec![
            "compute".to_owned(),
            "instances".to_owned(),
            "list".to_owned(),
            "--project".to_owned(),
            self.config.project.clone(),
            "--zones".to_owned(),
            self.config.zone.clone(),
            "--filter".to_owned(),
            format!(
                "name~^{} AND status:(PROVISIONING,STAGING,RUNNING)",
                self.config.instance_prefix
            ),
            "--format=json".to_owned(),
        ]
    }

    /// Builds the `gcloud` CLI argument list for deleting one worker VM.
    ///
    /// # Errors
    ///
    /// Returns an error when `name` is empty.
    pub fn build_delete_args(&self, name: &str) -> Result<Vec<String>, String> {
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
            self.config.zone.clone(),
            "--quiet".to_owned(),
        ])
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
        let args = self.build_create_args(name)?;
        let output = Command::new("gcloud")
            .args(&args)
            .output()
            .map_err(|error| format!("failed to execute gcloud instances create: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("gcloud instances create failed: {}", stderr.trim()));
        }
        Ok(CloudWorkerInstance {
            name: name.to_owned(),
            zone: self.config.zone.clone(),
            machine_type: self.config.machine_type.clone(),
            spot: self.config.spot,
            created_unix_ms: unix_now_ms(),
        })
    }

    fn delete_instance(&self, name: &str) -> Result<(), String> {
        let args = self.build_delete_args(name)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ControlPlane, CreateRequest, IdempotencyKey, MemoryStore, NodeEvent, NodeId, SandboxKey,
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
        };
        let mut autoscaler = AutoscalerState::new();
        // 10 sandboxes x 2 vCPU = 20 vCPU -> needs 3 nodes, clamped to max_nodes = 2.
        let decision = autoscaler.reconcile(&policy, &state, &[], 1_000);
        assert_eq!(decision.scale_up_count, 2);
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

        // Once 1 instance is booting (not yet in control_state.nodes), no more scale-up.
        let booting = vec![make_instance("mabox-worker-1", 1_000)];
        let d1 = autoscaler.reconcile(&policy, &state, &booting, 2_000);
        assert_eq!(d1.scale_up_count, 0);
        assert_eq!(d1.scale_down_nodes, Vec::<String>::new());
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
    fn gce_driver_builds_nested_virt_spot_args_and_rejects_amd() {
        let mut labels = BTreeMap::new();
        labels.insert("env".to_owned(), "prod".to_owned());
        let driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "mabox-prod".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n4-highcpu-8".to_owned(),
            spot: true,
            startup_script_path: Some(PathBuf::from("/opt/mabox/worker-startup.sh")),
            instance_prefix: "mabox-w".to_owned(),
            labels,
            local_ssd_count: 2,
        })
        .expect("valid Intel config");

        let args = driver.build_create_args("mabox-w-01").expect("create args");
        assert!(args.contains(&"--enable-nested-virtualization".to_owned()));
        assert!(args.contains(&"--provisioning-model=SPOT".to_owned()));
        assert!(args.contains(&"--instance-termination-action=DELETE".to_owned()));
        assert_eq!(
            args.iter()
                .filter(|arg| arg.as_str() == "--local-ssd=interface=NVME")
                .count(),
            2
        );
        assert!(args.contains(&"startup-script=/opt/mabox/worker-startup.sh".to_owned()));
        assert!(args.contains(&"env=prod,managed-by=mabox-autoscaler".to_owned()));

        // Intel c3-highcpu-* is also allowed.
        assert!(validate_gce_intel_machine_type("c3-highcpu-8").is_ok());

        // AMD c3d / n2d and ARM t2a MUST be rejected!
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
}
