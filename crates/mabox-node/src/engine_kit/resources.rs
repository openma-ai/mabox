//! Shared SMT/NUMA CPU pinning, `cgroup v2` soft overcommit (`memory.high` +
//! `memory.reclaim`), and zero-config semantic [`EngineHostPreset`] profiles
//! (migrating ADR-013 PR B & `cpu_pinning.rs` to every non-KVM engine).

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use crate::cpu_pinning::{CpuPinLease, HostCpuTopology, PhysicalCoreAllocator};
use crate::{HostPreset, OvercommitConfig, RuntimeBackendKind};

/// Active CPU pin lease plus OCI `cgroup v2` `cpuset.cpus` / `cpuset.mems` strings.
#[derive(Debug)]
pub struct PinnedEngineCpus {
    lease: CpuPinLease,
    cpuset_cpus: String,
    cpuset_mems: Option<String>,
}

impl PinnedEngineCpus {
    /// Comma-separated logical CPU list formatted for OCI `linux.resources.cpu.cpus`.
    #[must_use]
    pub fn cpuset_cpus(&self) -> &str {
        &self.cpuset_cpus
    }

    /// Optional NUMA node list formatted for OCI `linux.resources.cpu.mems`.
    #[must_use]
    pub fn cpuset_mems(&self) -> Option<&str> {
        self.cpuset_mems.as_deref()
    }

    /// Underlying logical CPU IDs owned by this RAII lease.
    #[must_use]
    pub fn logical_cpus(&self) -> &[usize] {
        self.lease.logical_cpus()
    }
}

/// Thread-safe physical-core allocator shared across sandboxes on a node.
#[derive(Clone, Debug)]
pub struct EngineCpuPinPool {
    allocator: Arc<Mutex<PhysicalCoreAllocator>>,
    topology: Arc<HostCpuTopology>,
}

impl EngineCpuPinPool {
    /// Builds a pinning pool from a detected or synthetic [`HostCpuTopology`].
    #[must_use]
    pub fn new(topology: HostCpuTopology) -> Self {
        let allocator = PhysicalCoreAllocator::new(topology.clone());
        Self {
            allocator: Arc::new(Mutex::new(allocator)),
            topology: Arc::new(topology),
        }
    }

    /// Detects the live host CPU & NUMA topology and initializes a pinning pool.
    #[must_use]
    pub fn detect_host() -> Self {
        Self::new(HostCpuTopology::detect_host())
    }

    /// Allocates `count` physical cores (preferring a single NUMA socket) and
    /// formats their OCI `cpuset.cpus` and `cpuset.mems` strings.
    #[must_use]
    pub fn allocate(&self, count: usize) -> Option<PinnedEngineCpus> {
        let lease = self
            .allocator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allocate(count)?;
        let cpus = lease.logical_cpus();
        let cpuset_cpus = cpus
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");

        let mut numa_nodes: Vec<u32> = Vec::new();
        for core in self.topology.cores() {
            if cpus.iter().any(|cpu| core.logical_cpus.contains(cpu))
                && !numa_nodes.contains(&core.socket_id)
            {
                numa_nodes.push(core.socket_id);
            }
        }
        numa_nodes.sort_unstable();
        let cpuset_mems = (!numa_nodes.is_empty()).then(|| {
            numa_nodes
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        });

        Some(PinnedEngineCpus {
            lease,
            cpuset_cpus,
            cpuset_mems,
        })
    }

    /// Number of currently unallocated physical cores.
    #[must_use]
    pub fn free_core_count(&self) -> usize {
        self.allocator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .free_core_count()
    }
}

/// Zero-config Pareto defaults resolved for a `(RuntimeBackendKind, HostPreset)` pair.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EngineHostPresetConfig {
    /// CPU/memory overcommit ratios and host pressure guardrails.
    pub overcommit: OvercommitConfig,
    /// Soft `cgroup v2` `memory.high` watermark as a percentage of `memory.max`
    /// (`0` disables `memory.high`; e.g. `85` nudges the kernel to reclaim cold
    /// page cache under memory pressure — Linux native replacement for `virtio-balloon`).
    pub cgroup_memory_high_pct: u8,
    /// When `true`, automatically pins sandboxes to dedicated SMT/NUMA physical cores.
    pub pin_physical_cores: bool,
    /// Recommended number of pre-warmed `(netns, veth)` network slots.
    pub net_prewarm_slots: usize,
}

impl EngineHostPresetConfig {
    /// Resolves Pareto-optimal zero-config defaults for `backend` and `preset`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn resolve(backend: RuntimeBackendKind, preset: HostPreset) -> Self {
        let base = preset.defaults();
        match backend {
            RuntimeBackendKind::Crun
            | RuntimeBackendKind::LinuxNamespace
            | RuntimeBackendKind::Container => match preset {
                HostPreset::Balanced => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 1.5,
                        memory_ratio: 1.25,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 85,
                    pin_physical_cores: false,
                    net_prewarm_slots: 4,
                },
                HostPreset::AgentDensity => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 2.5,
                        memory_ratio: 2.0,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 80,
                    pin_physical_cores: false,
                    net_prewarm_slots: 8,
                },
                HostPreset::CiDedicated => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 1.0,
                        memory_ratio: 1.0,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: 90,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: 0,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    pin_physical_cores: true,
                    net_prewarm_slots: 4,
                },
            },
            RuntimeBackendKind::GVisor => match preset {
                HostPreset::Balanced => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 2.0,
                        memory_ratio: 1.5,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 85,
                    pin_physical_cores: false,
                    net_prewarm_slots: 4,
                },
                HostPreset::AgentDensity => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 3.0,
                        memory_ratio: 2.0,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 80,
                    pin_physical_cores: false,
                    net_prewarm_slots: 8,
                },
                HostPreset::CiDedicated => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 1.0,
                        memory_ratio: 1.0,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: 90,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: 0,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    pin_physical_cores: true,
                    net_prewarm_slots: 4,
                },
            },
            RuntimeBackendKind::Isolate => match preset {
                HostPreset::Balanced => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 4.0,
                        memory_ratio: 1.5,
                        host_memory_reserve_mib: 256,
                        max_host_memory_utilization_pct: 85,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: 0,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    pin_physical_cores: false,
                    net_prewarm_slots: 0,
                },
                HostPreset::AgentDensity => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 8.0,
                        memory_ratio: 2.0,
                        host_memory_reserve_mib: 256,
                        max_host_memory_utilization_pct: 85,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: 0,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    pin_physical_cores: false,
                    net_prewarm_slots: 0,
                },
                HostPreset::CiDedicated => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: 1.0,
                        memory_ratio: 1.0,
                        host_memory_reserve_mib: 256,
                        max_host_memory_utilization_pct: 90,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: 0,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    pin_physical_cores: true,
                    net_prewarm_slots: 0,
                },
            },
            _ => Self {
                overcommit: OvercommitConfig {
                    cpu_ratio: base.cpu_overcommit_ratio,
                    memory_ratio: base.memory_overcommit_ratio,
                    host_memory_reserve_mib: 512,
                    max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                    max_host_cpu_utilization_pct: 0,
                    balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                    ..OvercommitConfig::default()
                },
                cgroup_memory_high_pct: 0,
                pin_physical_cores: base.pin_physical_cores,
                net_prewarm_slots: 0,
            },
        }
    }
}

/// Computes `cgroup v2` `memory.high` soft-reclaim threshold in bytes (clamped
/// below `memory_max_bytes` and respecting a 64 MiB floor).
#[must_use]
pub fn compute_cgroup_memory_high(memory_max_bytes: u64, high_pct: u8) -> Option<u64> {
    if high_pct == 0 || high_pct >= 100 || memory_max_bytes < 64 * 1024 * 1024 {
        return None;
    }
    let high = memory_max_bytes.saturating_mul(u64::from(high_pct)) / 100;
    Some(high.max(32 * 1024 * 1024))
}

/// Applies Linux `cgroup v2` `memory.high` and/or triggers proactive cold-page
/// reclaim via Linux 6.1+ `memory.reclaim` (container-native equivalent of
/// Firecracker's `virtio-balloon`). Best-effort no-op on non-Linux hosts or
/// when cgroup v2 controls are unavailable.
#[must_use]
pub fn apply_cgroup_v2_memory_high(cgroup_dir: &Path, memory_high_bytes: u64) -> bool {
    let target = cgroup_dir.join("memory.high");
    if !target.exists() {
        return false;
    }
    fs::write(&target, memory_high_bytes.to_string()).is_ok()
}

/// Triggers proactive Linux 6.1+ `cgroup v2` `memory.reclaim` for `reclaim_bytes`
/// on `cgroup_dir` (reclaiming cold page cache / anonymous pages without OOM).
#[must_use]
pub fn trigger_cgroup_v2_memory_reclaim(cgroup_dir: &Path, reclaim_bytes: u64) -> bool {
    if reclaim_bytes == 0 {
        return false;
    }
    let target = cgroup_dir.join("memory.reclaim");
    if !target.exists() {
        return false;
    }
    fs::write(&target, reclaim_bytes.to_string()).is_ok()
}

/// Freezes (`frozen = true`) or thaws (`frozen = false`) all processes in a
/// Linux `cgroup v2` directory via `cgroup.freeze` (ADR-020 sub-ms L1/L2 idle
/// pause without CRIU or memory checkpoint serialization).
#[must_use]
pub fn set_cgroup_v2_frozen(cgroup_dir: &Path, frozen: bool) -> bool {
    let target = cgroup_dir.join("cgroup.freeze");
    if !target.exists() {
        return false;
    }
    fs::write(&target, if frozen { "1" } else { "0" }).is_ok()
}

/// Reads the current `cgroup.freeze` desired state (`Some(true)` = frozen,
/// `Some(false)` = running, `None` = unavailable).
#[must_use]
pub fn read_cgroup_v2_frozen(cgroup_dir: &Path) -> Option<bool> {
    let raw = fs::read_to_string(cgroup_dir.join("cgroup.freeze")).ok()?;
    match raw.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_pin_pool_formats_cpuset_and_numa_mems_and_releases_on_drop() {
        // Synthetic 2-socket, 4-physical-core topology:
        // NUMA 0: core 0 (cpus 0,4), core 1 (cpus 1,5)
        // NUMA 1: core 2 (cpus 2,6), core 3 (cpus 3,7)
        let topo = HostCpuTopology::from_entries(&[
            (0, 0, 0),
            (4, 0, 0),
            (1, 0, 1),
            (5, 0, 1),
            (2, 1, 2),
            (6, 1, 2),
            (3, 1, 3),
            (7, 1, 3),
        ]);
        let pool = EngineCpuPinPool::new(topo);
        assert_eq!(pool.free_core_count(), 4);

        let lease = pool.allocate(2).expect("allocate 2 physical cores");
        assert_eq!(lease.logical_cpus().len(), 2);
        assert_ne!(lease.cpuset_cpus(), "");
        assert_eq!(lease.cpuset_mems(), Some("0"));
        assert_eq!(pool.free_core_count(), 2);

        drop(lease);
        assert_eq!(pool.free_core_count(), 4);
    }

    #[test]
    fn engine_host_preset_resolves_pareto_defaults_across_l0_l1_l2() {
        let crun_ci =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::Crun, HostPreset::CiDedicated);
        assert!(crun_ci.pin_physical_cores);
        assert!((crun_ci.overcommit.cpu_ratio - 1.0).abs() < f64::EPSILON);
        assert_eq!(crun_ci.cgroup_memory_high_pct, 0);

        let gv_density =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::GVisor, HostPreset::AgentDensity);
        assert!(!gv_density.pin_physical_cores);
        assert!((gv_density.overcommit.cpu_ratio - 3.0).abs() < f64::EPSILON);
        assert_eq!(gv_density.cgroup_memory_high_pct, 80);
        assert_eq!(gv_density.net_prewarm_slots, 8);

        let iso_density =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::Isolate, HostPreset::AgentDensity);
        assert!((iso_density.overcommit.cpu_ratio - 8.0).abs() < f64::EPSILON);
        assert_eq!(iso_density.net_prewarm_slots, 0);

        assert_eq!(
            compute_cgroup_memory_high(1024 * 1024 * 1024, 85),
            Some((1024 * 1024 * 1024_u64 * 85) / 100)
        );
        assert_eq!(compute_cgroup_memory_high(1024 * 1024 * 1024, 0), None);
    }

    #[test]
    fn cgroup_v2_freezer_toggles_and_fails_closed_when_absent() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-cg-freeze-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        assert!(!set_cgroup_v2_frozen(&dir, true));
        assert_eq!(read_cgroup_v2_frozen(&dir), None);

        fs::write(dir.join("cgroup.freeze"), "0\n").expect("init freeze file");
        assert_eq!(read_cgroup_v2_frozen(&dir), Some(false));
        assert!(set_cgroup_v2_frozen(&dir, true));
        assert_eq!(read_cgroup_v2_frozen(&dir), Some(true));
        assert!(set_cgroup_v2_frozen(&dir, false));
        assert_eq!(read_cgroup_v2_frozen(&dir), Some(false));

        let _ = fs::remove_dir_all(&dir);
    }
}
