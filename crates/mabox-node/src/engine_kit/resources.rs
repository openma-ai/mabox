//! Shared SMT/NUMA CPU pinning, `cgroup v2` soft overcommit (`memory.high`,
//! `memory.swap.max`, `memory.reclaim`), host `zram` capability probing,
//! explicit anti-KSM multi-tenant security guardrail (`INV-SEC1`), and
//! zero-config semantic [`HostPreset`] profiles.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

pub use mabox_core::fsm::node::{
    DEFAULT_IDLE_RECLAIM_COOLDOWN_MS, DEFAULT_IDLE_RECLAIM_MAX_TOTAL_PCT,
    DEFAULT_IDLE_RECLAIM_MIN_STEP_BYTES, DEFAULT_IDLE_RECLAIM_STEP_PCT,
    DEFAULT_IDLE_RECLAIM_THRESHOLD_MS, DEFAULT_ZRAM_MAX_SANDBOX_POOL_SHARE_PCT, IdleReclaimEffect,
    IdleReclaimEvent, IdleReclaimFsm, IdleReclaimPhase, IdleReclaimPolicy, IdleReclaimState,
    IdleReclaimTriggerReason, KsmGuardrailDecision, KsmGuardrailMode, KsmHostState,
    compute_sandbox_swap_max_bytes, evaluate_ksm_guardrail, parse_ksm_run_value,
};
use mabox_protocol::HostZramStatus;

use crate::cpu_pinning::{CpuPinLease, HostCpuTopology, PhysicalCoreAllocator};
use crate::{HostPreset, OvercommitConfig, RuntimeBackendKind};

/// Extra host memory overhead added above guest RAM for L3 Firecracker
/// `cgroup v2` `memory.max` so the VMM binary, seccomp filters, and virtio
/// queues never false-OOM while guest anonymous pages compress into `zram`.
pub const FIRECRACKER_CGROUP_VMM_OVERHEAD_BYTES: u64 = 64 * 1024 * 1024;

/// Parsed fields from Linux `/sys/block/zram*/mm_stat`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ZramMmStat {
    /// Uncompressed size of data stored in this `zram` device (bytes).
    pub orig_data_bytes: u64,
    /// Compressed size of data stored in this `zram` device (bytes).
    pub compr_data_bytes: u64,
    /// Total physical RAM consumed by the `zram` allocator including metadata (bytes).
    pub mem_used_total_bytes: u64,
    /// Optional memory limit configured on the `zram` device (`0` = unlimited, bytes).
    pub mem_limit_bytes: u64,
    /// High-water mark of physical RAM consumed by this `zram` device (bytes).
    pub mem_used_max_bytes: u64,
    /// Count of same-element-filled pages stored (Linux 4.12+, pages).
    pub same_pages: u64,
    /// Count of incompressible pages stored (Linux 5.1+, pages).
    pub huge_pages: u64,
}

/// Parses active `/dev/zram*` device names (e.g. `["zram0", "zram1"]`) from
/// Linux `/proc/swaps`.
#[must_use]
pub fn parse_proc_swaps_zram_devices(proc_swaps: &str) -> Vec<String> {
    let mut devices = Vec::new();
    for line in proc_swaps.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Filename") {
            continue;
        }
        let Some(first_col) = trimmed.split_whitespace().next() else {
            continue;
        };
        if let Some(suffix) = first_col.strip_prefix("/dev/zram")
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            let name = format!("zram{suffix}");
            if !devices.contains(&name) {
                devices.push(name);
            }
        }
    }
    devices
}

/// Parses the active compression algorithm from `/sys/block/zram*/comp_algorithm`
/// (e.g. `"lzo lzo-rle lz4 lz4hc [zstd]"` -> `Some("zstd")`).
#[must_use]
pub fn parse_zram_comp_algorithm(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        if let Some(inner) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let trimmed = inner.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    let mut tokens = raw.split_whitespace();
    let single = tokens.next()?;
    if tokens.next().is_none() && !single.is_empty() {
        Some(single.to_owned())
    } else {
        None
    }
}

/// Parses Linux `/sys/block/zram*/mm_stat`.
///
/// Requires at least the first three standard fields (`orig_data_size`,
/// `compr_data_size`, `mem_used_total`) and extracts optional trailing fields
/// when present.
#[must_use]
pub fn parse_zram_mm_stat(raw: &str) -> Option<ZramMmStat> {
    let mut fields = raw.split_whitespace();
    let orig_data_bytes = fields.next()?.parse::<u64>().ok()?;
    let compr_data_bytes = fields.next()?.parse::<u64>().ok()?;
    let mem_used_total_bytes = fields.next()?.parse::<u64>().ok()?;
    let mem_limit_bytes = fields
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let mem_used_max_bytes = fields
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let same_pages = fields
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let _pages_compacted = fields.next();
    let huge_pages = fields
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    Some(ZramMmStat {
        orig_data_bytes,
        compr_data_bytes,
        mem_used_total_bytes,
        mem_limit_bytes,
        mem_used_max_bytes,
        same_pages,
        huge_pages,
    })
}

/// Parses column 0 (`read_ios`, i.e. swap-in decompression operations) from
/// `/sys/block/zram*/stat`.
#[must_use]
pub fn parse_block_stat_read_ios(raw: &str) -> Option<u64> {
    raw.split_whitespace().next()?.parse::<u64>().ok()
}

/// Parses `pswpin <count>` (global swap-in pages) from `/proc/vmstat`.
#[must_use]
pub fn parse_proc_vmstat_pswpin(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("pswpin") {
            return parts.next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Probes active host `zram` swap devices and compression telemetry under
/// injectable `proc_root` (`/proc`) and `sys_root` (`/sys`) directories.
///
/// Returns `None` when no active `/dev/zram*` swap devices exist or total
/// configured `disksize` is `0`.
#[must_use]
pub fn probe_host_zram_from_roots(proc_root: &Path, sys_root: &Path) -> Option<HostZramStatus> {
    let swaps_raw = fs::read_to_string(proc_root.join("swaps")).ok()?;
    let devices = parse_proc_swaps_zram_devices(&swaps_raw);
    if devices.is_empty() {
        return None;
    }

    let mut active_devices: u32 = 0;
    let mut primary_algo: Option<String> = None;
    let mut total_disksize_bytes: u64 = 0;
    let mut orig_data_bytes: u64 = 0;
    let mut compr_data_bytes: u64 = 0;
    let mut mem_used_total_bytes: u64 = 0;
    let mut swap_faults_from_block_stat: u64 = 0;
    let mut saw_block_stat = false;

    for dev in &devices {
        let block_dir = sys_root.join("block").join(dev);
        let disksize = fs::read_to_string(block_dir.join("disksize"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if disksize == 0 {
            continue;
        }
        active_devices = active_devices.saturating_add(1);
        total_disksize_bytes = total_disksize_bytes.saturating_add(disksize);

        if primary_algo.is_none() {
            primary_algo = fs::read_to_string(block_dir.join("comp_algorithm"))
                .ok()
                .and_then(|raw| parse_zram_comp_algorithm(&raw));
        }
        if let Some(mm) = fs::read_to_string(block_dir.join("mm_stat"))
            .ok()
            .and_then(|raw| parse_zram_mm_stat(&raw))
        {
            orig_data_bytes = orig_data_bytes.saturating_add(mm.orig_data_bytes);
            compr_data_bytes = compr_data_bytes.saturating_add(mm.compr_data_bytes);
            mem_used_total_bytes = mem_used_total_bytes.saturating_add(mm.mem_used_total_bytes);
        }
        if let Some(read_ios) = fs::read_to_string(block_dir.join("stat"))
            .ok()
            .and_then(|raw| parse_block_stat_read_ios(&raw))
        {
            saw_block_stat = true;
            swap_faults_from_block_stat = swap_faults_from_block_stat.saturating_add(read_ios);
        }
    }

    if active_devices == 0 || total_disksize_bytes == 0 {
        return None;
    }

    let swap_faults_total = if saw_block_stat {
        swap_faults_from_block_stat
    } else {
        fs::read_to_string(proc_root.join("vmstat"))
            .ok()
            .and_then(|raw| parse_proc_vmstat_pswpin(&raw))
            .unwrap_or(0)
    };
    let headroom_bytes = total_disksize_bytes.saturating_sub(orig_data_bytes);
    let compression_ratio_milli =
        HostZramStatus::compute_compression_ratio_milli(orig_data_bytes, compr_data_bytes);

    Some(HostZramStatus {
        active_devices,
        comp_algorithm: primary_algo,
        total_disksize_bytes,
        orig_data_bytes,
        compr_data_bytes,
        mem_used_total_bytes,
        headroom_bytes,
        compression_ratio_milli,
        swap_faults_total,
    })
}

/// Probes live host `zram` swap availability and compression telemetry on Linux
/// (returns `None` on non-Linux hosts or hosts without active `/dev/zram*` swap).
#[must_use]
pub fn probe_host_zram() -> Option<HostZramStatus> {
    #[cfg(target_os = "linux")]
    {
        probe_host_zram_from_roots(Path::new("/proc"), Path::new("/sys"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Result of enforcing the explicit anti-KSM host guardrail (`INV-SEC1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KsmGuardrailReport {
    pub state: KsmHostState,
    pub decision: KsmGuardrailDecision,
    pub ksm_run_path: PathBuf,
}

/// Fail-closed security error raised when multi-tenant production startup
/// detects active or unrecognized host KSM (`/sys/kernel/mm/ksm/run`).
///
/// Cross-tenant KSM (`MADV_MERGEABLE` / `ksm/run == 1`) introduces copy-on-write
/// timing side channels across guest boundaries, violating
/// `MultiTenantIsolation.tla` (`INV-SEC1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KsmSecurityError {
    pub state: KsmHostState,
    pub ksm_run_path: PathBuf,
    pub message: String,
}

impl fmt::Display for KsmSecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for KsmSecurityError {}

/// Probes `<sys_root>/kernel/mm/ksm/run` for host KSM status (testable across
/// macOS, Linux, and Windows with temporary sysfs fixtures).
#[must_use]
pub fn probe_ksm_state_at(sys_root: &Path) -> KsmHostState {
    let path = sys_root.join("kernel/mm/ksm/run");
    match fs::read_to_string(&path) {
        Ok(raw) => parse_ksm_run_value(&raw),
        Err(err) if err.kind() == io::ErrorKind::NotFound => KsmHostState::Unavailable,
        Err(_) => KsmHostState::Unknown,
    }
}

/// Probes `/sys/kernel/mm/ksm/run` on Linux (`KsmHostState::Unavailable` on
/// non-Linux platforms).
#[must_use]
pub fn probe_host_ksm_state() -> KsmHostState {
    #[cfg(target_os = "linux")]
    {
        probe_ksm_state_at(Path::new("/sys"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        KsmHostState::Unavailable
    }
}

/// Enforces the explicit anti-KSM security invariant (`INV-SEC1`,
/// `MultiTenantIsolation.tla`) against an injectable `sys_root`.
///
/// - **NEVER** enables `MADV_MERGEABLE`.
/// - Returns `Ok(report)` with `KsmGuardrailDecision::Allow` when KSM is
///   unavailable, disabled (`0`), or unmerging (`2`).
/// - Returns `Ok(report)` with `KsmGuardrailDecision::Warn` in
///   [`KsmGuardrailMode::SingleTenantDev`] when KSM is enabled (`1`) or unknown.
/// - Returns `Err(KsmSecurityError)` (failing closed) in
///   [`KsmGuardrailMode::MultiTenantStrict`] when KSM is enabled (`1`) or unknown.
///
/// # Errors
///
/// Returns [`KsmSecurityError`] when host KSM violates multi-tenant isolation.
pub fn enforce_host_ksm_guardrail_at(
    sys_root: &Path,
    mode: KsmGuardrailMode,
) -> Result<KsmGuardrailReport, KsmSecurityError> {
    let ksm_run_path = sys_root.join("kernel/mm/ksm/run");
    let state = probe_ksm_state_at(sys_root);
    let decision = evaluate_ksm_guardrail(state, mode);
    match decision {
        KsmGuardrailDecision::Allow | KsmGuardrailDecision::Warn => Ok(KsmGuardrailReport {
            state,
            decision,
            ksm_run_path,
        }),
        KsmGuardrailDecision::DenyCrossTenantKsm => Err(KsmSecurityError {
            state,
            ksm_run_path: ksm_run_path.clone(),
            message: format!(
                "refusing multi-tenant startup: host KSM state is {state:?} at {} — \
                 cross-tenant KSM (MADV_MERGEABLE / ksm/run=1) introduces CoW timing side \
                 channels violating MultiTenantIsolation.tla (INV-SEC1). Disable host KSM \
                 (`echo 0 > /sys/kernel/mm/ksm/run` or run `deploy/production/setup-zram.sh`) \
                 and use per-cgroup zram compressed swap instead.",
                ksm_run_path.display()
            ),
        }),
    }
}

/// Enforces the explicit anti-KSM security invariant against the live host
/// sysfs (`/sys/kernel/mm/ksm/run` on Linux; safe no-op on non-Linux hosts).
///
/// # Errors
///
/// Returns [`KsmSecurityError`] in multi-tenant strict mode when host KSM is enabled.
pub fn enforce_host_ksm_guardrail(
    mode: KsmGuardrailMode,
) -> Result<KsmGuardrailReport, KsmSecurityError> {
    #[cfg(target_os = "linux")]
    {
        enforce_host_ksm_guardrail_at(Path::new("/sys"), mode)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        Ok(KsmGuardrailReport {
            state: KsmHostState::Unavailable,
            decision: KsmGuardrailDecision::Allow,
            ksm_run_path: PathBuf::from("/sys/kernel/mm/ksm/run"),
        })
    }
}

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
    /// page cache / anonymous pages under memory pressure).
    pub cgroup_memory_high_pct: u8,
    /// Bounded `cgroup v2` `memory.swap.max` percentage of a sandbox's memory
    /// limit when host `zram` is active (`0` forbids swap; further capped to
    /// `DEFAULT_ZRAM_MAX_SANDBOX_POOL_SHARE_PCT` of the shared host `zram` pool).
    pub cgroup_memory_swap_max_pct: u8,
    /// Idle-aware proactive anonymous reclaim policy targeting `zram`.
    pub idle_reclaim: IdleReclaimPolicy,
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
        let balanced_idle = IdleReclaimPolicy {
            soft_host_mem_watermark_pct: base.balloon_reclaim_threshold_pct,
            ..IdleReclaimPolicy::default()
        };
        let density_idle = IdleReclaimPolicy {
            idle_threshold_ms: DEFAULT_IDLE_RECLAIM_THRESHOLD_MS,
            reclaim_cooldown_ms: 20_000,
            step_pct: 25,
            max_total_pct: 60,
            soft_host_mem_watermark_pct: base.balloon_reclaim_threshold_pct,
            min_step_bytes: DEFAULT_IDLE_RECLAIM_MIN_STEP_BYTES,
        };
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
                        host_preset: preset,
                        idle_reclaim: balanced_idle,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 85,
                    cgroup_memory_swap_max_pct: 50,
                    idle_reclaim: balanced_idle,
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
                        host_preset: preset,
                        idle_reclaim: density_idle,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 80,
                    cgroup_memory_swap_max_pct: 75,
                    idle_reclaim: density_idle,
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
                        host_preset: preset,
                        idle_reclaim: IdleReclaimPolicy::disabled(),
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    cgroup_memory_swap_max_pct: 0,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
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
                        host_preset: preset,
                        idle_reclaim: balanced_idle,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 85,
                    cgroup_memory_swap_max_pct: 50,
                    idle_reclaim: balanced_idle,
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
                        host_preset: preset,
                        idle_reclaim: density_idle,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 80,
                    cgroup_memory_swap_max_pct: 75,
                    idle_reclaim: density_idle,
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
                        host_preset: preset,
                        idle_reclaim: IdleReclaimPolicy::disabled(),
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    cgroup_memory_swap_max_pct: 0,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
                    pin_physical_cores: true,
                    net_prewarm_slots: 4,
                },
            },
            RuntimeBackendKind::Firecracker | RuntimeBackendKind::CloudHypervisor => match preset {
                HostPreset::Balanced => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: base.cpu_overcommit_ratio,
                        memory_ratio: base.memory_overcommit_ratio,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        host_preset: preset,
                        idle_reclaim: balanced_idle,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 85,
                    cgroup_memory_swap_max_pct: 50,
                    idle_reclaim: balanced_idle,
                    pin_physical_cores: base.pin_physical_cores,
                    net_prewarm_slots: 0,
                },
                HostPreset::AgentDensity => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: base.cpu_overcommit_ratio,
                        memory_ratio: base.memory_overcommit_ratio,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        host_preset: preset,
                        idle_reclaim: density_idle,
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 80,
                    cgroup_memory_swap_max_pct: 75,
                    idle_reclaim: density_idle,
                    pin_physical_cores: base.pin_physical_cores,
                    net_prewarm_slots: 0,
                },
                HostPreset::CiDedicated => Self {
                    overcommit: OvercommitConfig {
                        cpu_ratio: base.cpu_overcommit_ratio,
                        memory_ratio: base.memory_overcommit_ratio,
                        host_memory_reserve_mib: 512,
                        max_host_memory_utilization_pct: base.max_host_memory_utilization_pct,
                        max_host_cpu_utilization_pct: 0,
                        balloon_reclaim_threshold_pct: base.balloon_reclaim_threshold_pct,
                        host_preset: preset,
                        idle_reclaim: IdleReclaimPolicy::disabled(),
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    cgroup_memory_swap_max_pct: 0,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
                    pin_physical_cores: base.pin_physical_cores,
                    net_prewarm_slots: 0,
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
                        host_preset: preset,
                        idle_reclaim: IdleReclaimPolicy::disabled(),
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    cgroup_memory_swap_max_pct: 0,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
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
                        host_preset: preset,
                        idle_reclaim: IdleReclaimPolicy::disabled(),
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    cgroup_memory_swap_max_pct: 0,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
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
                        host_preset: preset,
                        idle_reclaim: IdleReclaimPolicy::disabled(),
                        ..OvercommitConfig::default()
                    },
                    cgroup_memory_high_pct: 0,
                    cgroup_memory_swap_max_pct: 0,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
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
                    host_preset: preset,
                    idle_reclaim: IdleReclaimPolicy::disabled(),
                    ..OvercommitConfig::default()
                },
                cgroup_memory_high_pct: 0,
                cgroup_memory_swap_max_pct: 0,
                idle_reclaim: IdleReclaimPolicy::disabled(),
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

/// Computes bounded per-sandbox `cgroup v2` `memory.swap.max` in bytes when
/// host `zram` is active (`zram_pool_disksize_bytes > 0`).
///
/// Returns `None` on hosts without `zram` so non-`zram` hosts degrade cleanly
/// to existing uncompressed `memory.reclaim` behavior. Returns `Some(0)` when
/// `zram` is active on the host and `swap_max_pct == 0` (e.g. `CiDedicated`)
/// so latency-sensitive dedicated sandboxes never swap into `zram`.
#[must_use]
pub fn compute_cgroup_memory_swap_max(
    memory_max_bytes: u64,
    swap_max_pct: u8,
    zram_pool_disksize_bytes: u64,
) -> Option<u64> {
    if zram_pool_disksize_bytes == 0 {
        return None;
    }
    Some(compute_sandbox_swap_max_bytes(
        memory_max_bytes,
        swap_max_pct,
        zram_pool_disksize_bytes,
        DEFAULT_ZRAM_MAX_SANDBOX_POOL_SHARE_PCT,
    ))
}

/// Applies Linux `cgroup v2` `memory.max` hard limit. Best-effort no-op on
/// non-Linux hosts or when cgroup v2 controls are unavailable.
#[must_use]
pub fn apply_cgroup_v2_memory_max(cgroup_dir: &Path, memory_max_bytes: u64) -> bool {
    let target = cgroup_dir.join("memory.max");
    if !target.exists() {
        return false;
    }
    fs::write(&target, memory_max_bytes.to_string()).is_ok()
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

/// Applies Linux `cgroup v2` `memory.swap.max` bounded compressed-swap ceiling.
/// Best-effort no-op on non-Linux hosts or when cgroup v2 swap accounting is unavailable.
#[must_use]
pub fn apply_cgroup_v2_memory_swap_max(cgroup_dir: &Path, swap_max_bytes: u64) -> bool {
    let target = cgroup_dir.join("memory.swap.max");
    if !target.exists() {
        return false;
    }
    fs::write(&target, swap_max_bytes.to_string()).is_ok()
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

/// Resource limits applied to an L3 Firecracker per-sandbox `cgroup v2` leaf.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FirecrackerCgroupV2Limits {
    pub memory_max_bytes: u64,
    pub memory_high_bytes: Option<u64>,
    pub memory_swap_max_bytes: Option<u64>,
    /// Optional Linux `cgroup v2` `cpu.weight` (`1..=10000`) proportional to
    /// baseline vCPU reservation for `Burstable` `QoS` fair-share scheduling.
    pub cpu_weight: Option<u32>,
    /// Optional Linux `cgroup v2` `cpu.max` (`"<quota_usec> <period_usec>"`)
    /// capping peak burst utilization at `cpu_burst_vcpus`.
    pub cpu_max: Option<String>,
    /// Optional Linux `cgroup v2` `cpuset.cpus` list isolating reserved vs surplus cores.
    pub cpuset_cpus: Option<String>,
    /// Optional Linux `cgroup v2` `cpuset.mems` NUMA memory node list.
    pub cpuset_mems: Option<String>,
    /// Optional Linux `cgroup v2` `io.weight` (`1..=10000`, written as `"default <W>"`).
    pub io_weight: Option<u32>,
}

/// Sanitizes an arbitrary sandbox ID into a safe single-component cgroup leaf
/// directory name (`sb-<sanitized>`) with zero path-traversal risk (`INV-SEC6`).
#[must_use]
pub fn sanitize_cgroup_leaf_name(sandbox_id: &str) -> String {
    let mut out = String::from("sb-");
    for ch in sandbox_id.chars().take(120) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.len() == 3 {
        out.push_str("unnamed");
    }
    out
}

/// Places a Firecracker VMM process `pid` into a dedicated per-sandbox
/// `cgroup v2` directory `<cgroup_root>/mabox.slice/sb-<sanitized_id>` and
/// applies `memory.max`, `memory.high`, `memory.swap.max`, `cpu.weight`,
/// `cpu.max`, `cpuset.cpus`, `cpuset.mems`, and `io.weight`.
///
/// # Errors
///
/// Returns an [`io::Error`] if creating the sandbox cgroup directory or writing
/// `cgroup.procs` fails (callers treat cgroup placement as best-effort on
/// unprivileged or non-cgroup-v2 hosts).
pub fn attach_pid_to_sandbox_cgroup_v2(
    cgroup_root: &Path,
    sandbox_id: &str,
    pid: u32,
    limits: &FirecrackerCgroupV2Limits,
) -> io::Result<PathBuf> {
    attach_pid_to_slice_cgroup_v2(cgroup_root, "mabox.slice", sandbox_id, pid, limits)
}

fn collect_cgroup_v2_subtree_control_chain(dir: &Path) -> Vec<PathBuf> {
    let mut chain = Vec::new();
    let mut cur = Some(dir);
    while let Some(path) = cur {
        let subtree = path.join("cgroup.subtree_control");
        if subtree.exists() {
            chain.push(subtree);
            cur = path.parent();
        } else {
            break;
        }
    }
    chain.reverse();
    chain
}

fn enable_cgroup_v2_controllers(dir: &Path) {
    for subtree in collect_cgroup_v2_subtree_control_chain(dir) {
        for controller in ["+memory", "+cpu", "+cpuset", "+io"] {
            let _ = fs::write(&subtree, controller);
        }
    }
}

fn attach_pid_to_slice_cgroup_v2(
    cgroup_root: &Path,
    slice_name: &str,
    sandbox_id: &str,
    pid: u32,
    limits: &FirecrackerCgroupV2Limits,
) -> io::Result<PathBuf> {
    let slice_dir = cgroup_root.join(slice_name);
    fs::create_dir_all(&slice_dir)?;
    enable_cgroup_v2_controllers(cgroup_root);
    enable_cgroup_v2_controllers(&slice_dir);

    let leaf_dir = slice_dir.join(sanitize_cgroup_leaf_name(sandbox_id));
    fs::create_dir_all(&leaf_dir)?;

    if limits.memory_max_bytes > 0 {
        let _ = fs::write(
            leaf_dir.join("memory.max"),
            limits.memory_max_bytes.to_string(),
        );
    }
    if let Some(high) = limits.memory_high_bytes {
        let _ = fs::write(leaf_dir.join("memory.high"), high.to_string());
    }
    if let Some(swap_max) = limits.memory_swap_max_bytes {
        let _ = fs::write(leaf_dir.join("memory.swap.max"), swap_max.to_string());
    }
    if let Some(weight) = limits.cpu_weight {
        let _ = fs::write(
            leaf_dir.join("cpu.weight"),
            weight.clamp(1, 10_000).to_string(),
        );
    }
    if let Some(cpu_max) = &limits.cpu_max {
        let _ = fs::write(leaf_dir.join("cpu.max"), cpu_max);
    }
    if let Some(cpuset) = &limits.cpuset_cpus {
        let _ = fs::write(leaf_dir.join("cpuset.cpus"), cpuset);
    }
    if let Some(mems) = &limits.cpuset_mems {
        let _ = fs::write(leaf_dir.join("cpuset.mems"), mems);
    }
    if let Some(io_weight) = limits.io_weight {
        let _ = fs::write(
            leaf_dir.join("io.weight"),
            format!("default {}", io_weight.clamp(1, 10_000)),
        );
    }
    fs::write(leaf_dir.join("cgroup.procs"), pid.to_string())?;
    Ok(leaf_dir)
}

/// Applies the dedicated high-priority `cgroup v2` slice
/// (`<cgroup_root>/mabox-reserved.slice`) for primary GPU workloads (`R`) and
/// `BulkMemory` IO threads (`cpuset.cpus = partition.reserved_cpuset`,
/// `cpu.weight = 10000`, `io.weight = default 10000`, Issue #235, `INV-S43`).
///
/// # Errors
///
/// Returns an [`io::Error`] if `partition.reserved_cpuset` is empty or creating
/// the cgroup directory / attaching `pids` fails.
pub fn apply_reserved_slice_cgroup_v2(
    cgroup_root: &Path,
    partition: &mabox_core::fsm::node::HostResourcePartition,
    pids: &[u32],
) -> io::Result<PathBuf> {
    if partition.reserved_cpuset.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reserved_cpuset must not be empty",
        ));
    }
    let slice_dir = cgroup_root.join("mabox-reserved.slice");
    fs::create_dir_all(&slice_dir)?;
    enable_cgroup_v2_controllers(cgroup_root);
    let _ = fs::write(slice_dir.join("cpuset.cpus"), &partition.reserved_cpuset);
    let _ = fs::write(
        slice_dir.join("cpu.weight"),
        partition.reserved_cpu_weight.clamp(1, 10_000).to_string(),
    );
    let _ = fs::write(
        slice_dir.join("io.weight"),
        format!("default {}", partition.reserved_io_weight.clamp(1, 10_000)),
    );
    for &pid in pids {
        fs::write(slice_dir.join("cgroup.procs"), pid.to_string())?;
    }
    Ok(slice_dir)
}

/// Fail-closed placement of an elastic surplus CPU sandbox (`S`) into
/// `<cgroup_root>/mabox-surplus.slice/sb-<sanitized_id>` strictly on disjoint
/// `partition.surplus_cpuset`, capped `cpu.weight` / `io.weight`, and bounded
/// unpinned surplus RAM (`Issue #235`, `INV-S43`).
///
/// # Errors
///
/// Fails closed with [`io::ErrorKind::PermissionDenied`] if
/// [`mabox_core::fsm::node::validate_hard_isolation_fences`] fails, or returns
/// an [`io::Error`] if writing the cgroup directory / `cgroup.procs` fails.
pub fn attach_pid_to_surplus_cgroup_v2(
    cgroup_root: &Path,
    sandbox_id: &str,
    pid: u32,
    partition: &mabox_core::fsm::node::HostResourcePartition,
    requested_memory_mib: u64,
    limits: &FirecrackerCgroupV2Limits,
) -> io::Result<PathBuf> {
    mabox_core::fsm::node::validate_hard_isolation_fences(partition, 0, requested_memory_mib)
        .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;

    let surplus_cap_bytes = partition.surplus_memory_mib.saturating_mul(1_048_576);
    let effective_mem_max = if limits.memory_max_bytes > 0 {
        limits.memory_max_bytes.min(surplus_cap_bytes)
    } else {
        requested_memory_mib
            .saturating_mul(1_048_576)
            .min(surplus_cap_bytes)
    };
    let effective_limits = FirecrackerCgroupV2Limits {
        memory_max_bytes: effective_mem_max,
        memory_high_bytes: limits.memory_high_bytes.map(|h| h.min(effective_mem_max)),
        memory_swap_max_bytes: limits.memory_swap_max_bytes,
        cpu_weight: Some(
            limits
                .cpu_weight
                .unwrap_or(partition.surplus_cpu_weight)
                .min(partition.surplus_cpu_weight),
        ),
        cpu_max: limits.cpu_max.clone(),
        cpuset_cpus: Some(partition.surplus_cpuset.clone()),
        cpuset_mems: limits.cpuset_mems.clone(),
        io_weight: Some(
            limits
                .io_weight
                .unwrap_or(partition.surplus_io_weight)
                .min(partition.surplus_io_weight),
        ),
    };
    let leaf = attach_pid_to_slice_cgroup_v2(
        cgroup_root,
        "mabox-surplus.slice",
        sandbox_id,
        pid,
        &effective_limits,
    )?;
    // Defense-in-depth on Linux when cpuset delegation is unavailable: enforce
    // hard CPU affinity strictly inside disjoint surplus logical CPUs.
    let _ = crate::cpu_pinning::apply_process_cpu_affinity(pid, &partition.surplus_cpus);
    Ok(leaf)
}

/// Live host-side controller coordinating a GPU/hybrid node's [`HostResourcePartition`]
/// and optional heavy host-CPU-offload signal (`MABOX_CPU_OFFLOAD_ACTIVE_FILE`) to emit
/// hysteresis-guarded [`mabox_core::fsm::node::HostSurplusTelemetry`] on worker heartbeats
/// (Issue #235, `INV-S43`).
#[derive(Debug)]
pub struct HostSurplusController {
    partition: mabox_core::fsm::node::HostResourcePartition,
    cpu_offload_active: AtomicBool,
    offload_signal_file: Option<PathBuf>,
}

impl HostSurplusController {
    /// Creates a new controller wrapping a validated [`HostResourcePartition`].
    #[must_use]
    pub fn new(partition: mabox_core::fsm::node::HostResourcePartition) -> Arc<Self> {
        Arc::new(Self {
            partition,
            cpu_offload_active: AtomicBool::new(false),
            offload_signal_file: None,
        })
    }

    /// Creates a controller that also monitors a local host file signaling active
    /// CPU-offload workloads (`"1" | "true" | "active" | "on"`).
    #[must_use]
    pub fn with_offload_signal_file(
        partition: mabox_core::fsm::node::HostResourcePartition,
        signal_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            partition,
            cpu_offload_active: AtomicBool::new(false),
            offload_signal_file: Some(signal_file),
        })
    }

    /// Returns the underlying validated [`HostResourcePartition`].
    #[must_use]
    pub const fn partition(&self) -> &mabox_core::fsm::node::HostResourcePartition {
        &self.partition
    }

    /// Explicitly marks whether a heavy host CPU-offload workload is active.
    pub fn set_cpu_offload_active(&self, active: bool) {
        self.cpu_offload_active.store(active, Ordering::Release);
    }

    /// Returns `true` when either the in-process flag or optional signal file
    /// indicates an active heavy host CPU-offload workload.
    #[must_use]
    pub fn is_cpu_offload_active(&self) -> bool {
        if self.cpu_offload_active.load(Ordering::Acquire) {
            return true;
        }
        let Some(path) = &self.offload_signal_file else {
            return false;
        };
        fs::read_to_string(path).is_ok_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "active" | "yes" | "on"
            )
        })
    }

    /// Evaluates the next hysteresis-guarded [`HostSurplusTelemetry`] snapshot.
    #[must_use]
    pub fn evaluate_telemetry(
        &self,
        prev_posture: mabox_core::fsm::node::HostSurplusPosture,
        host_cpu_used_pct: u8,
        host_mem_used_pct: u8,
    ) -> mabox_core::fsm::node::HostSurplusTelemetry {
        let next = mabox_core::fsm::node::evaluate_surplus_watermark_posture(
            prev_posture,
            self.is_cpu_offload_active(),
            host_cpu_used_pct,
            host_mem_used_pct,
            self.partition.high_watermark_pct,
            self.partition.hysteresis_pct,
        );
        self.partition.to_telemetry(next)
    }
}

/// Converts an optional environment variable value into a non-empty [`PathBuf`].
#[must_use]
pub fn parse_non_empty_env_path(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Parses an optional `MABOX_CAPACITY_GPUS` environment value into a GPU count (`0` when unset/invalid).
#[must_use]
pub fn parse_capacity_gpus(raw: Option<&str>) -> u32 {
    raw.and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

/// Resolves an optional [`HostSurplusController`] from explicit physical-core
/// [`crate::cpu_pinning::HostCpuTopology`] and deployment override values so
/// reserved (`R`) and surplus (`S`) cpusets never share SMT hyper-thread siblings
/// on the same physical CPU core (`Issue #235`, `INV-S43`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_host_surplus_controller_for_topology(
    topology: &crate::cpu_pinning::HostCpuTopology,
    total_memory_mib: u64,
    capacity_gpus: u32,
    host_kernel_reserve_mib: u64,
    reserved_override: Option<usize>,
    pinned_dma_ram_override: Option<u64>,
    high_watermark_override: Option<u8>,
    offload_signal_file: Option<PathBuf>,
) -> Option<Arc<HostSurplusController>> {
    if capacity_gpus == 0 && reserved_override.is_none() {
        return None;
    }
    let core_groups: Vec<Vec<usize>> = topology
        .cores()
        .iter()
        .map(|core| core.logical_cpus.clone())
        .collect();
    let pinned_dma_ram_mib = pinned_dma_ram_override.unwrap_or(total_memory_mib / 5);
    let partition = mabox_core::fsm::node::derive_host_resource_partition_for_topology(
        &core_groups,
        total_memory_mib,
        pinned_dma_ram_mib,
        host_kernel_reserve_mib,
        reserved_override,
        high_watermark_override,
        None,
    )
    .ok()?;
    Some(match offload_signal_file {
        Some(path) => HostSurplusController::with_offload_signal_file(partition, path),
        None => HostSurplusController::new(partition),
    })
}

/// Resolves an optional [`HostSurplusController`] from explicit topology &
/// deployment override values (`Issue #235`, `AGENTS.md` §2 zero-config default).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_host_surplus_controller_from_values(
    total_cpus: usize,
    total_memory_mib: u64,
    capacity_gpus: u32,
    host_kernel_reserve_mib: u64,
    reserved_override: Option<usize>,
    pinned_dma_ram_override: Option<u64>,
    high_watermark_override: Option<u8>,
    offload_signal_file: Option<PathBuf>,
) -> Option<Arc<HostSurplusController>> {
    if capacity_gpus == 0 && reserved_override.is_none() {
        return None;
    }
    let pinned_dma_ram_mib = pinned_dma_ram_override.unwrap_or(total_memory_mib / 5);
    let partition = mabox_core::fsm::node::derive_host_resource_partition(
        total_cpus,
        total_memory_mib,
        pinned_dma_ram_mib,
        host_kernel_reserve_mib,
        reserved_override,
        high_watermark_override,
        None,
    )
    .ok()?;
    Some(match offload_signal_file {
        Some(path) => HostSurplusController::with_offload_signal_file(partition, path),
        None => HostSurplusController::new(partition),
    })
}

#[must_use]
#[allow(clippy::too_many_arguments)]
fn resolve_host_surplus_controller_with_topology(
    topology: &crate::cpu_pinning::HostCpuTopology,
    total_cpus: usize,
    total_memory_mib: u64,
    capacity_gpus: u32,
    host_kernel_reserve_mib: u64,
    reserved_override: Option<usize>,
    pinned_dma_ram_override: Option<u64>,
    high_watermark_override: Option<u8>,
    offload_signal_file: Option<PathBuf>,
) -> Option<Arc<HostSurplusController>> {
    let detected_cpus: usize = topology.cores().iter().map(|c| c.logical_cpus.len()).sum();
    if detected_cpus == total_cpus {
        resolve_host_surplus_controller_for_topology(
            topology,
            total_memory_mib,
            capacity_gpus,
            host_kernel_reserve_mib,
            reserved_override,
            pinned_dma_ram_override,
            high_watermark_override,
            offload_signal_file,
        )
    } else {
        resolve_host_surplus_controller_from_values(
            total_cpus,
            total_memory_mib,
            capacity_gpus,
            host_kernel_reserve_mib,
            reserved_override,
            pinned_dma_ram_override,
            high_watermark_override,
            offload_signal_file,
        )
    }
}

/// Resolves an optional [`HostSurplusController`] from host hardware topology
/// and optional `MABOX_*` deployment overrides (`MABOX_RESERVED_DISPATCH_CPUS`,
/// `MABOX_PINNED_DMA_RAM_MIB`, `MABOX_SURPLUS_HIGH_WATERMARK_PCT`,
/// `MABOX_CPU_OFFLOAD_ACTIVE_FILE`).
#[must_use]
pub fn resolve_host_surplus_controller_from_env(
    total_cpus: usize,
    total_memory_mib: u64,
    capacity_gpus: u32,
    host_kernel_reserve_mib: u64,
) -> Option<Arc<HostSurplusController>> {
    let reserved_override = std::env::var("MABOX_RESERVED_DISPATCH_CPUS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok());
    let pinned_dma_ram_override = std::env::var("MABOX_PINNED_DMA_RAM_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    let high_watermark_override = std::env::var("MABOX_SURPLUS_HIGH_WATERMARK_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<u8>().ok());
    let offload_signal =
        parse_non_empty_env_path(std::env::var_os("MABOX_CPU_OFFLOAD_ACTIVE_FILE"));
    let topology = crate::cpu_pinning::HostCpuTopology::detect_host();
    resolve_host_surplus_controller_with_topology(
        &topology,
        total_cpus,
        total_memory_mib,
        capacity_gpus,
        host_kernel_reserve_mib,
        reserved_override,
        pinned_dma_ram_override,
        high_watermark_override,
        offload_signal,
    )
}

/// Reads cumulative active CPU time (`usage_usec`) from a per-sandbox Linux
/// `cgroup v2` leaf directory's `cpu.stat` file.
#[must_use]
pub fn read_cgroup_v2_cpu_usage_usec(cgroup_dir: &Path) -> Option<u64> {
    let raw = fs::read_to_string(cgroup_dir.join("cpu.stat")).ok()?;
    mabox_core::fsm::node::parse_cgroup_v2_cpu_stat_usage_usec(&raw)
}

/// Best-effort cleanup of an empty per-sandbox `cgroup v2` leaf directory after
/// the sandbox process has exited.
pub fn remove_sandbox_cgroup_v2(cgroup_dir: &Path) {
    let _ = fs::remove_dir(cgroup_dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mabox-res-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn cpu_pin_pool_formats_cpuset_and_numa_mems_and_releases_on_drop() {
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
    fn engine_host_preset_resolves_pareto_defaults_across_l0_l1_l2_l3() {
        let crun_ci =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::Crun, HostPreset::CiDedicated);
        assert!(crun_ci.pin_physical_cores);
        assert!((crun_ci.overcommit.cpu_ratio - 1.0).abs() < f64::EPSILON);
        assert_eq!(crun_ci.cgroup_memory_high_pct, 0);
        assert_eq!(crun_ci.cgroup_memory_swap_max_pct, 0);
        assert!(!crun_ci.idle_reclaim.is_enabled());

        let gv_density =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::GVisor, HostPreset::AgentDensity);
        assert!(!gv_density.pin_physical_cores);
        assert!((gv_density.overcommit.cpu_ratio - 3.0).abs() < f64::EPSILON);
        assert_eq!(gv_density.cgroup_memory_high_pct, 80);
        assert_eq!(gv_density.cgroup_memory_swap_max_pct, 75);
        assert!(gv_density.idle_reclaim.is_enabled());
        assert_eq!(gv_density.net_prewarm_slots, 8);

        let fc_balanced =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::Firecracker, HostPreset::Balanced);
        assert_eq!(fc_balanced.cgroup_memory_high_pct, 85);
        assert_eq!(fc_balanced.cgroup_memory_swap_max_pct, 50);
        assert!(fc_balanced.idle_reclaim.is_enabled());

        let fc_density = EngineHostPresetConfig::resolve(
            RuntimeBackendKind::Firecracker,
            HostPreset::AgentDensity,
        );
        assert_eq!(fc_density.cgroup_memory_high_pct, 80);
        assert_eq!(fc_density.cgroup_memory_swap_max_pct, 75);

        let fc_ci = EngineHostPresetConfig::resolve(
            RuntimeBackendKind::Firecracker,
            HostPreset::CiDedicated,
        );
        assert_eq!(fc_ci.cgroup_memory_high_pct, 0);
        assert_eq!(fc_ci.cgroup_memory_swap_max_pct, 0);
        assert!(!fc_ci.idle_reclaim.is_enabled());

        let iso_density =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::Isolate, HostPreset::AgentDensity);
        assert!((iso_density.overcommit.cpu_ratio - 8.0).abs() < f64::EPSILON);
        assert_eq!(iso_density.cgroup_memory_swap_max_pct, 0);
        assert_eq!(iso_density.net_prewarm_slots, 0);

        let gib = 1024_u64 * 1024 * 1024;
        assert_eq!(compute_cgroup_memory_high(gib, 85), Some((gib * 85) / 100));
        assert_eq!(compute_cgroup_memory_high(gib, 0), None);
        // Without host zram, swap max degrades cleanly to None.
        assert_eq!(compute_cgroup_memory_swap_max(gib, 75, 0), None);
        // With 16 GiB host zram, 1 GiB sandbox gets 75% (768 MiB), bounded by 25% of pool (4 GiB).
        assert_eq!(
            compute_cgroup_memory_swap_max(gib, 75, 16 * gib),
            Some((gib * 75) / 100)
        );
        // Runaway 16 GiB sandbox on 16 GiB zram is capped at 25% of pool (4 GiB).
        assert_eq!(
            compute_cgroup_memory_swap_max(16 * gib, 75, 16 * gib),
            Some(4 * gib)
        );
        // CiDedicated with host zram explicitly enforces 0 swap.
        assert_eq!(compute_cgroup_memory_swap_max(gib, 0, 16 * gib), Some(0));
    }

    #[test]
    fn zram_sysfs_and_proc_probe_parses_devices_mm_stat_and_faults() {
        let root = unique_temp_dir("zram-probe");
        let proc_root = root.join("proc");
        let sys_root = root.join("sys");
        fs::create_dir_all(&proc_root).expect("proc");
        fs::create_dir_all(sys_root.join("block/zram0")).expect("zram0");
        fs::create_dir_all(sys_root.join("block/zram1")).expect("zram1");

        // No zram entries in /proc/swaps -> None (clean degradation).
        fs::write(
            proc_root.join("swaps"),
            "Filename\t\tType\t\tSize\t\tUsed\t\tPriority\n\
             /dev/nvme0n1p2 partition 4194300 0 -2\n",
        )
        .expect("swaps without zram");
        assert_eq!(probe_host_zram_from_roots(&proc_root, &sys_root), None);

        // Two active zram devices with zstd and lz4, mm_stat, and block read_ios.
        fs::write(
            proc_root.join("swaps"),
            "Filename\t\tType\t\tSize\t\tUsed\t\tPriority\n\
             /dev/zram0 partition 8388608 1048576 100\n\
             /dev/zram1 partition 8388608 524288 100\n\
             /dev/zram../evil partition 1024 0 100\n",
        )
        .expect("swaps with zram");
        let eight_gib = 8_u64 * 1024 * 1024 * 1024;
        fs::write(
            sys_root.join("block/zram0/disksize"),
            format!("{eight_gib}\n"),
        )
        .unwrap();
        fs::write(
            sys_root.join("block/zram0/comp_algorithm"),
            "lzo lzo-rle lz4 lz4hc [zstd]\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("block/zram0/mm_stat"),
            "3221225472 1073741824 1140850688 0 1200000000 1024 12 3 0\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("block/zram0/stat"),
            "  1200 0 9600 4 500 0 4000 2 0 6 6\n",
        )
        .unwrap();

        fs::write(
            sys_root.join("block/zram1/disksize"),
            format!("{eight_gib}\n"),
        )
        .unwrap();
        fs::write(sys_root.join("block/zram1/comp_algorithm"), "[lz4] zstd\n").unwrap();
        fs::write(
            sys_root.join("block/zram1/mm_stat"),
            "1073741824 357913941 380000000 0 400000000\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("block/zram1/stat"),
            "  300 0 2400 1 100 0 800 1 0 2 2\n",
        )
        .unwrap();

        let status = probe_host_zram_from_roots(&proc_root, &sys_root).expect("active zram");
        assert!(status.is_active());
        assert_eq!(status.active_devices, 2);
        assert_eq!(status.comp_algorithm.as_deref(), Some("zstd"));
        assert_eq!(status.total_disksize_bytes, 2 * eight_gib);
        assert_eq!(status.orig_data_bytes, 3_221_225_472 + 1_073_741_824);
        assert_eq!(status.compr_data_bytes, 1_073_741_824 + 357_913_941);
        assert_eq!(status.mem_used_total_bytes, 1_140_850_688 + 380_000_000);
        assert_eq!(
            status.headroom_bytes,
            (2 * eight_gib) - (3_221_225_472 + 1_073_741_824)
        );
        assert!((status.compression_ratio() - 3.0).abs() < 0.01);
        assert_eq!(status.swap_faults_total, 1500);

        // Fallback to /proc/vmstat pswpin when block stat files are absent.
        fs::remove_file(sys_root.join("block/zram0/stat")).unwrap();
        fs::remove_file(sys_root.join("block/zram1/stat")).unwrap();
        fs::write(
            proc_root.join("vmstat"),
            "nr_free_pages 1000\npswpin 7777\npswpout 9999\n",
        )
        .unwrap();
        let fallback = probe_host_zram_from_roots(&proc_root, &sys_root).expect("vmstat fallback");
        assert_eq!(fallback.swap_faults_total, 7777);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn anti_ksm_guardrail_warns_in_single_tenant_and_fails_closed_in_multi_tenant() {
        let root = unique_temp_dir("ksm-guard");
        // Missing /sys/kernel/mm/ksm/run -> Allow in both modes.
        let missing = enforce_host_ksm_guardrail_at(&root, KsmGuardrailMode::MultiTenantStrict)
            .expect("missing ksm/run is safe");
        assert_eq!(missing.state, KsmHostState::Unavailable);
        assert_eq!(missing.decision, KsmGuardrailDecision::Allow);

        let ksm_dir = root.join("kernel/mm/ksm");
        fs::create_dir_all(&ksm_dir).expect("mkdir ksm");
        let run_file = ksm_dir.join("run");

        // run == 0 -> Allow.
        fs::write(&run_file, "0\n").unwrap();
        let disabled = enforce_host_ksm_guardrail_at(&root, KsmGuardrailMode::MultiTenantStrict)
            .expect("ksm=0 allowed");
        assert_eq!(disabled.state, KsmHostState::Disabled);
        assert_eq!(disabled.decision, KsmGuardrailDecision::Allow);

        // run == 2 (unmerging) -> Allow.
        fs::write(&run_file, "2\n").unwrap();
        let unmerging = enforce_host_ksm_guardrail_at(&root, KsmGuardrailMode::MultiTenantStrict)
            .expect("ksm=2 allowed");
        assert_eq!(unmerging.state, KsmHostState::Unmerging);
        assert_eq!(unmerging.decision, KsmGuardrailDecision::Allow);

        // run == 1 -> Warn in SingleTenantDev, FAIL CLOSED in MultiTenantStrict!
        fs::write(&run_file, "1\n").unwrap();
        let dev_warn = enforce_host_ksm_guardrail_at(&root, KsmGuardrailMode::SingleTenantDev)
            .expect("single-tenant/dev warns without blocking");
        assert_eq!(dev_warn.state, KsmHostState::Enabled);
        assert_eq!(dev_warn.decision, KsmGuardrailDecision::Warn);

        let strict_err = enforce_host_ksm_guardrail_at(&root, KsmGuardrailMode::MultiTenantStrict)
            .expect_err("multi-tenant production MUST fail closed when host KSM is enabled");
        assert_eq!(strict_err.state, KsmHostState::Enabled);
        assert!(strict_err.message.contains("MultiTenantIsolation.tla"));
        assert!(strict_err.message.contains("MADV_MERGEABLE"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cgroup_v2_freezer_swap_max_and_firecracker_cgroup_placement_work() {
        let dir = unique_temp_dir("cg-v2");
        assert!(!set_cgroup_v2_frozen(&dir, true));
        assert_eq!(read_cgroup_v2_frozen(&dir), None);
        assert!(!apply_cgroup_v2_memory_swap_max(&dir, 128 * 1024 * 1024));
        assert!(!apply_cgroup_v2_memory_max(&dir, 512 * 1024 * 1024));

        fs::write(dir.join("cgroup.freeze"), "0\n").expect("init freeze file");
        fs::write(dir.join("memory.swap.max"), "max\n").expect("init swap max");
        fs::write(dir.join("memory.max"), "max\n").expect("init mem max");
        assert_eq!(read_cgroup_v2_frozen(&dir), Some(false));
        assert!(set_cgroup_v2_frozen(&dir, true));
        assert_eq!(read_cgroup_v2_frozen(&dir), Some(true));
        assert!(set_cgroup_v2_frozen(&dir, false));
        assert_eq!(read_cgroup_v2_frozen(&dir), Some(false));
        assert!(apply_cgroup_v2_memory_swap_max(&dir, 268_435_456));
        assert_eq!(
            fs::read_to_string(dir.join("memory.swap.max")).unwrap(),
            "268435456"
        );
        assert!(apply_cgroup_v2_memory_max(&dir, 536_870_912));
        assert_eq!(
            fs::read_to_string(dir.join("memory.max")).unwrap(),
            "536870912"
        );

        // Firecracker per-sandbox cgroup placement & traversal sanitization.
        let cg_root = dir.join("cgroup-root");
        fs::create_dir_all(&cg_root).unwrap();
        let leaf = attach_pid_to_sandbox_cgroup_v2(
            &cg_root,
            "../evil/sb-42",
            12345,
            &FirecrackerCgroupV2Limits {
                memory_max_bytes: 576 * 1024 * 1024,
                memory_high_bytes: Some(410 * 1024 * 1024),
                memory_swap_max_bytes: Some(256 * 1024 * 1024),
                cpu_weight: Some(100),
                cpu_max: Some("400000 100000".to_owned()),
                cpuset_cpus: Some("2-7".to_owned()),
                cpuset_mems: Some("0".to_owned()),
                io_weight: Some(50),
            },
        )
        .expect("attach pid to sandbox cgroup");
        assert!(leaf.starts_with(cg_root.join("mabox.slice")));
        assert_eq!(fs::read_to_string(leaf.join("cpu.weight")).unwrap(), "100");
        assert_eq!(
            fs::read_to_string(leaf.join("cpu.max")).unwrap(),
            "400000 100000"
        );
        assert_eq!(fs::read_to_string(leaf.join("cpuset.cpus")).unwrap(), "2-7");
        assert_eq!(fs::read_to_string(leaf.join("cpuset.mems")).unwrap(), "0");
        assert_eq!(
            fs::read_to_string(leaf.join("io.weight")).unwrap(),
            "default 50"
        );
        fs::write(
            leaf.join("cpu.stat"),
            "usage_usec 2500400\nuser_usec 2000000\nsystem_usec 500400\n",
        )
        .unwrap();
        assert_eq!(read_cgroup_v2_cpu_usage_usec(&leaf), Some(2_500_400));
        assert_eq!(
            fs::read_to_string(leaf.join("cgroup.procs")).unwrap(),
            "12345"
        );
        assert_eq!(
            fs::read_to_string(leaf.join("memory.high")).unwrap(),
            (410_u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            fs::read_to_string(leaf.join("memory.swap.max")).unwrap(),
            (256_u64 * 1024 * 1024).to_string()
        );
        fs::write(leaf.join("memory.reclaim"), "").unwrap();
        assert!(trigger_cgroup_v2_memory_reclaim(&leaf, 64 * 1024 * 1024));
        assert_eq!(
            fs::read_to_string(leaf.join("memory.reclaim")).unwrap(),
            (64_u64 * 1024 * 1024).to_string()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn reserved_and_surplus_cgroup_v2_fences_enforce_disjoint_cpus_weights_and_ram_caps() {
        let dir = unique_temp_dir("rs-fence");
        let cg_root = dir.join("cgroup-root");
        fs::create_dir_all(&cg_root).unwrap();
        fs::write(cg_root.join("cgroup.subtree_control"), "").unwrap();

        let partition = mabox_core::fsm::node::derive_host_resource_partition(
            8, 16_384, 4_096, 512, None, None, None,
        )
        .expect("8-vCPU partition");
        assert_eq!(partition.reserved_cpuset, "0-1");
        assert_eq!(partition.surplus_cpuset, "2-7");
        assert_eq!(partition.surplus_memory_mib, 11_776);

        let reserved_dir =
            apply_reserved_slice_cgroup_v2(&cg_root, &partition, &[101, 102]).expect("reserved");
        assert_eq!(
            fs::read_to_string(cg_root.join("cgroup.subtree_control")).unwrap(),
            "+io",
            "enable_cgroup_v2_controllers must write controller activations"
        );
        assert_eq!(
            fs::read_to_string(reserved_dir.join("cpuset.cpus")).unwrap(),
            "0-1"
        );
        assert_eq!(
            fs::read_to_string(reserved_dir.join("cpu.weight")).unwrap(),
            "10000"
        );
        assert_eq!(
            fs::read_to_string(reserved_dir.join("io.weight")).unwrap(),
            "default 10000"
        );
        assert_eq!(
            fs::read_to_string(reserved_dir.join("cgroup.procs")).unwrap(),
            "102"
        );

        // Empty reserved cpuset fails closed.
        let mut bad_part = partition.clone();
        bad_part.reserved_cpuset.clear();
        assert_eq!(
            apply_reserved_slice_cgroup_v2(&cg_root, &bad_part, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // Surplus attachment caps cpu.weight, io.weight, memory.max, and uses disjoint cpuset.cpus.
        let surplus_leaf = attach_pid_to_surplus_cgroup_v2(
            &cg_root,
            "sb-surplus-1",
            std::process::id(),
            &partition,
            2_048,
            &FirecrackerCgroupV2Limits {
                memory_max_bytes: 0,
                memory_high_bytes: Some(40_000 * 1024 * 1024),
                memory_swap_max_bytes: None,
                cpu_weight: Some(9_999), // must be clamped down to surplus_cpu_weight (100)
                cpu_max: None,
                cpuset_cpus: Some("0-7".to_owned()), // must be overridden to disjoint "2-7"
                cpuset_mems: None,
                io_weight: Some(9_999), // must be clamped down to surplus_io_weight (50)
            },
        )
        .expect("attach surplus");
        assert!(surplus_leaf.starts_with(cg_root.join("mabox-surplus.slice")));
        assert_eq!(
            fs::read_to_string(surplus_leaf.join("cpuset.cpus")).unwrap(),
            "2-7"
        );
        assert_eq!(
            fs::read_to_string(surplus_leaf.join("cpu.weight")).unwrap(),
            "100"
        );
        assert_eq!(
            fs::read_to_string(surplus_leaf.join("io.weight")).unwrap(),
            "default 50"
        );
        let expected_mem_bytes = (2_048_u64 * 1_048_576).to_string();
        assert_eq!(
            fs::read_to_string(surplus_leaf.join("memory.max")).unwrap(),
            expected_mem_bytes
        );
        assert_eq!(
            fs::read_to_string(surplus_leaf.join("memory.high")).unwrap(),
            expected_mem_bytes
        );

        // Explicit positive memory_max_bytes below cap is preserved; above cap clamps to surplus_cap_bytes.
        let explicit_leaf = attach_pid_to_surplus_cgroup_v2(
            &cg_root,
            "sb-surplus-explicit",
            std::process::id(),
            &partition,
            2_048,
            &FirecrackerCgroupV2Limits {
                memory_max_bytes: 512 * 1_048_576,
                ..FirecrackerCgroupV2Limits::default()
            },
        )
        .expect("attach explicit mem");
        assert_eq!(
            fs::read_to_string(explicit_leaf.join("memory.max")).unwrap(),
            (512_u64 * 1_048_576).to_string()
        );
        let clamped_leaf = attach_pid_to_surplus_cgroup_v2(
            &cg_root,
            "sb-surplus-clamped",
            std::process::id(),
            &partition,
            2_048,
            &FirecrackerCgroupV2Limits {
                memory_max_bytes: u64::MAX,
                ..FirecrackerCgroupV2Limits::default()
            },
        )
        .expect("attach clamped mem");
        assert_eq!(
            fs::read_to_string(clamped_leaf.join("memory.max")).unwrap(),
            (partition.surplus_memory_mib * 1_048_576).to_string()
        );

        // Request exceeding surplus_memory_mib (would breach pinned DMA RAM fence) fails closed.
        let err = attach_pid_to_surplus_cgroup_v2(
            &cg_root,
            "sb-breach",
            std::process::id(),
            &partition,
            partition.surplus_memory_mib + 1,
            &FirecrackerCgroupV2Limits::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // HostSurplusController::new (no signal file) and with_offload_signal_file.
        let plain_ctrl = HostSurplusController::new(partition.clone());
        assert_eq!(plain_ctrl.partition(), &partition);
        assert!(!plain_ctrl.is_cpu_offload_active());
        plain_ctrl.set_cpu_offload_active(true);
        assert!(plain_ctrl.is_cpu_offload_active());

        let sig_file = dir.join("cpu_offload_active");
        let ctrl = HostSurplusController::with_offload_signal_file(partition, sig_file.clone());
        assert!(!ctrl.is_cpu_offload_active());
        let t_open =
            ctrl.evaluate_telemetry(mabox_core::fsm::node::HostSurplusPosture::Open, 40, 50);
        assert_eq!(
            t_open.posture,
            mabox_core::fsm::node::HostSurplusPosture::Open
        );
        assert_eq!(t_open.reserved_cpus, 2);
        assert_eq!(t_open.surplus_cpus, 6);
        let t_over =
            ctrl.evaluate_telemetry(mabox_core::fsm::node::HostSurplusPosture::Open, 80, 50);
        assert_eq!(
            t_over.posture,
            mabox_core::fsm::node::HostSurplusPosture::Overflowing
        );
        let t_hold = ctrl.evaluate_telemetry(t_over.posture, 76, 50);
        assert_eq!(
            t_hold.posture,
            mabox_core::fsm::node::HostSurplusPosture::Overflowing
        );
        let t_reopen = ctrl.evaluate_telemetry(t_hold.posture, 75, 50);
        assert_eq!(
            t_reopen.posture,
            mabox_core::fsm::node::HostSurplusPosture::Open
        );

        fs::write(&sig_file, "1\n").unwrap();
        assert!(ctrl.is_cpu_offload_active());
        let t_offload = ctrl.evaluate_telemetry(t_reopen.posture, 10, 10);
        assert_eq!(
            t_offload.posture,
            mabox_core::fsm::node::HostSurplusPosture::CpuOffloadBlocked
        );
        fs::write(&sig_file, "0\n").unwrap();
        assert!(!ctrl.is_cpu_offload_active());
        ctrl.set_cpu_offload_active(true);
        assert!(ctrl.is_cpu_offload_active());
        ctrl.set_cpu_offload_active(false);
        assert!(!ctrl.is_cpu_offload_active());

        // Env path parser & host surplus controller resolvers (Issue #235).
        assert_eq!(parse_non_empty_env_path(None), None);
        assert_eq!(
            parse_non_empty_env_path(Some(std::ffi::OsString::from(""))),
            None
        );
        assert_eq!(
            parse_non_empty_env_path(Some(std::ffi::OsString::from("/tmp/ev.sock"))),
            Some(PathBuf::from("/tmp/ev.sock"))
        );
        assert!(
            resolve_host_surplus_controller_from_values(8, 16_384, 0, 512, None, None, None, None)
                .is_none()
        );
        let gpu_ctrl = resolve_host_surplus_controller_from_values(
            192, 1_048_576, 8, 512, None, None, None, None,
        )
        .expect("gpu controller");
        assert_eq!(gpu_ctrl.partition().reserved_cpuset, "0-23");
        assert_eq!(gpu_ctrl.partition().surplus_cpuset, "24-191");
        assert_eq!(gpu_ctrl.partition().reserved_pinned_ram_mib, 209_715);
        let env_ctrl = resolve_host_surplus_controller_from_env(192, 1_048_576, 8, 512)
            .expect("env gpu controller");
        assert_eq!(env_ctrl.partition().reserved_cpuset, "0-23");
        fs::write(&sig_file, "1\n").unwrap();
        let ov_ctrl = resolve_host_surplus_controller_from_values(
            8,
            16_384,
            0,
            512,
            Some(2),
            Some(2_048),
            Some(75),
            Some(sig_file),
        )
        .expect("override controller");
        assert_eq!(ov_ctrl.partition().reserved_cpuset, "0-1");
        assert_eq!(ov_ctrl.partition().surplus_cpuset, "2-7");
        assert_eq!(ov_ctrl.partition().reserved_pinned_ram_mib, 2_048);
        assert_eq!(ov_ctrl.partition().high_watermark_pct, 75);
        assert!(ov_ctrl.is_cpu_offload_active());

        // GPU count parser, ancestor cgroup subtree chain, and SMT-aware topology resolver.
        assert_eq!(parse_capacity_gpus(None), 0);
        assert_eq!(parse_capacity_gpus(Some("bad")), 0);
        assert_eq!(parse_capacity_gpus(Some(" 8 ")), 8);

        let nested_parent = dir.join("cg_parent");
        let nested_child = nested_parent.join("cg_child");
        fs::create_dir_all(&nested_child).unwrap();
        let parent_sub = nested_parent.join("cgroup.subtree_control");
        let child_sub = nested_child.join("cgroup.subtree_control");
        fs::write(&parent_sub, "").unwrap();
        fs::write(&child_sub, "").unwrap();
        assert_eq!(
            collect_cgroup_v2_subtree_control_chain(&nested_child),
            vec![parent_sub.clone(), child_sub.clone()]
        );
        enable_cgroup_v2_controllers(&nested_child);
        assert_eq!(fs::read_to_string(&parent_sub).unwrap(), "+io");
        assert_eq!(fs::read_to_string(&child_sub).unwrap(), "+io");

        let smt_topo = crate::cpu_pinning::HostCpuTopology::from_entries(&[
            (0, 0, 0),
            (4, 0, 0),
            (1, 0, 1),
            (5, 0, 1),
            (2, 0, 2),
            (6, 0, 2),
            (3, 0, 3),
            (7, 0, 3),
        ]);
        assert!(
            resolve_host_surplus_controller_for_topology(
                &smt_topo, 30_000, 0, 512, None, None, None, None,
            )
            .is_none()
        );
        let smt_ctrl = resolve_host_surplus_controller_with_topology(
            &smt_topo,
            8,
            30_000,
            1,
            512,
            None,
            None,
            None,
            Some(dir.join("cpu_offload_active")),
        )
        .expect("smt topology controller");
        assert_eq!(smt_ctrl.partition().reserved_cpuset, "0,4");
        assert_eq!(smt_ctrl.partition().surplus_cpuset, "1-3,5-7");
        assert_eq!(smt_ctrl.partition().reserved_pinned_ram_mib, 6_000);
        assert!(smt_ctrl.is_cpu_offload_active());
        let smt_no_file = resolve_host_surplus_controller_for_topology(
            &smt_topo,
            30_000,
            0,
            512,
            Some(2),
            Some(4_096),
            Some(75),
            None,
        )
        .expect("smt topology controller with explicit reserved override and no GPUs");
        assert_eq!(smt_no_file.partition().reserved_cpuset, "0,4");
        assert_eq!(smt_no_file.partition().surplus_cpuset, "1-3,5-7");
        assert_eq!(smt_no_file.partition().reserved_pinned_ram_mib, 4_096);
        assert_eq!(smt_no_file.partition().high_watermark_pct, 75);
        assert!(!smt_no_file.is_cpu_offload_active());
        let mismatch_ctrl = resolve_host_surplus_controller_with_topology(
            &smt_topo, 192, 1_048_576, 8, 512, None, None, None, None,
        )
        .expect("fallback flat controller when total_cpus != topology");
        assert_eq!(mismatch_ctrl.partition().reserved_cpuset, "0-23");

        let _ = fs::remove_dir_all(&dir);
    }
}
