//! Pure Sans-I/O Single-Host Controlled `R + S` CPU/RAM Oversubscription,
//! Hard Non-Oversubscribable Fences, Automatic Overflow, and Preemptive
//! Shedding FSM (Issue #235, `INV-S43`, `INV-L30`,
//! `formal/ilvm/host_surplus_oversubscription.ilvm`).
//!
//! Strictly domain-agnostic (`AGENTS.md` §1-2): partitions a hybrid compute/GPU
//! host into:
//! 1. **Hard non-oversubscribable Reserved fences** for primary latency-critical
//!    workloads and `BulkMemory` IO threads: GPU HBM, Tier-1 Pinned DMA/RDMA RAM
//!    (`#231`), and dedicated dispatch/IO `cpuset.cpus` with highest Linux
//!    `cgroup v2` `cpu.weight` (`10_000`) and `io.weight` (`10_000`).
//! 2. **Elastic Surplus pool** harvesting disjoint surplus `cpuset.cpus` and
//!    unpinned host RAM for preemptible CPU sandboxes (`L3 Firecracker` / `L2`),
//!    with strictly lower `cpu.weight` / `io.weight`.
//! 3. **Automatic overflow & preemptive shedding**: when local surplus CPU/RAM
//!    crosses the high watermark or the host runs a heavy CPU-offload workload,
//!    new surplus placements fail closed to the CPU-only pool and preemptible
//!    local surplus sandboxes shed via `Evacuate` (`#232`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Linux `cgroup v2` maximum `cpu.weight` assigned to the reserved dispatch/IO slice.
pub const RESERVED_CGROUP_CPU_WEIGHT: u32 = 10_000;

/// Linux `cgroup v2` maximum `io.weight` (`default 10000`) assigned to the reserved slice.
pub const RESERVED_CGROUP_IO_WEIGHT: u32 = 10_000;

/// Default Linux `cgroup v2` `cpu.weight` assigned to elastic surplus sandboxes
/// (`100:1` priority ratio below reserved dispatch/IO cores).
pub const SURPLUS_CGROUP_CPU_WEIGHT: u32 = 100;

/// Default Linux `cgroup v2` `io.weight` (`default 50`) assigned to elastic surplus
/// sandboxes (`200:1` IO priority ratio below reserved workloads).
pub const SURPLUS_CGROUP_IO_WEIGHT: u32 = 50;

/// Default surplus CPU/RAM high-watermark percentage (`%`) triggering overflow to
/// CPU-only pools and preemptive shedding on hybrid GPU hosts.
pub const DEFAULT_SURPLUS_HIGH_WATERMARK_PCT: u8 = 80;

/// Default hysteresis release band (`%` points) below high watermark before
/// reopening local surplus admissions.
pub const DEFAULT_SURPLUS_HYSTERESIS_PCT: u8 = 5;

/// Upper cap on auto-derived dedicated dispatch/IO cores for large multi-GPU hosts
/// (e.g., 192-256 vCPU hosts reserve 24 dedicated cores, freeing 168-232 surplus cores).
pub const MAX_AUTO_RESERVED_DISPATCH_CPUS: usize = 24;

/// Default physical host kernel memory reserve (MiB) excluded from surplus RAM.
pub const DEFAULT_SURPLUS_KERNEL_RESERVE_MIB: u64 = 512;

/// Explicit single-host surplus oversubscription posture advertised on node
/// heartbeats (`#[serde(default)]` so legacy unpartitioned nodes remain zero-config).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HostSurplusPosture {
    /// Legacy / CPU-only node without dedicated GPU-host surplus partitioning.
    #[default]
    Unpartitioned,
    /// Disjoint surplus cores and unpinned RAM are open for elastic CPU sandboxes.
    Open,
    /// Surplus CPU/RAM crossed high watermark (or shedding is active): spill new
    /// CPU-only placements to the CPU-only pool and shed preemptible surplus.
    Overflowing,
    /// Host is running a heavy host-RAM/CPU-offload workload: fail closed against
    /// new surplus admissions and preemptively shed co-located surplus sandboxes.
    CpuOffloadBlocked,
}

impl HostSurplusPosture {
    /// Returns `true` when this posture is the default [`Self::Unpartitioned`].
    #[must_use]
    pub const fn is_unpartitioned(self) -> bool {
        matches!(self, Self::Unpartitioned)
    }

    /// Returns `true` when new elastic CPU sandbox admissions must overflow to
    /// the CPU-only pool.
    #[must_use]
    pub const fn blocks_surplus_admission(self) -> bool {
        matches!(self, Self::Overflowing | Self::CpuOffloadBlocked)
    }

    /// Returns `true` when preemptible co-located CPU sandboxes should be shed
    /// off this GPU host via `Evacuate`.
    #[must_use]
    pub const fn requires_preemptive_shedding(self) -> bool {
        matches!(self, Self::Overflowing | Self::CpuOffloadBlocked)
    }
}

/// Compact, zero-boolean telemetry snapshot of a GPU host's `R + S` resource
/// partition carried on node heartbeats and capacity views.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct HostSurplusTelemetry {
    pub posture: HostSurplusPosture,
    /// Dedicated dispatch/IO logical CPUs reserved exclusively for primary workloads.
    pub reserved_cpus: u32,
    /// Disjoint logical CPUs available for elastic surplus CPU sandboxes.
    pub surplus_cpus: u32,
    /// Hard non-oversubscribable Tier-1 Pinned DMA/RDMA RAM window in MiB (`#231`).
    pub reserved_pinned_ram_mib: u64,
    /// Unpinned host RAM cap in MiB available for elastic surplus sandboxes.
    pub surplus_memory_mib: u64,
    /// High-watermark utilization percentage (`1..=99`) triggering overflow/shedding.
    pub surplus_high_watermark_pct: u8,
}

/// Resolved, validated single-host `R + S` CPU, memory, and cgroup v2 priority
/// partition enforcing strict disjointness between reserved and surplus domains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostResourcePartition {
    pub total_cpus: usize,
    pub reserved_cpus: Vec<usize>,
    pub surplus_cpus: Vec<usize>,
    pub reserved_cpuset: String,
    pub surplus_cpuset: String,
    pub total_memory_mib: u64,
    pub reserved_pinned_ram_mib: u64,
    pub host_kernel_reserve_mib: u64,
    pub surplus_memory_mib: u64,
    pub reserved_cpu_weight: u32,
    pub reserved_io_weight: u32,
    pub surplus_cpu_weight: u32,
    pub surplus_io_weight: u32,
    pub high_watermark_pct: u8,
    pub hysteresis_pct: u8,
}

impl HostResourcePartition {
    /// Returns `true` when this host exposes non-empty disjoint surplus CPU and
    /// unpinned RAM headroom for elastic sandboxes.
    #[must_use]
    pub fn has_surplus_capacity(&self) -> bool {
        !self.surplus_cpus.is_empty() && self.surplus_memory_mib > 0
    }

    /// Exports a compact heartbeat telemetry snapshot for the given `posture`.
    #[must_use]
    pub fn to_telemetry(&self, posture: HostSurplusPosture) -> HostSurplusTelemetry {
        HostSurplusTelemetry {
            posture,
            reserved_cpus: u32::try_from(self.reserved_cpus.len()).unwrap_or(u32::MAX),
            surplus_cpus: u32::try_from(self.surplus_cpus.len()).unwrap_or(u32::MAX),
            reserved_pinned_ram_mib: self.reserved_pinned_ram_mib,
            surplus_memory_mib: self.surplus_memory_mib,
            surplus_high_watermark_pct: self.high_watermark_pct,
        }
    }
}

/// Formats sorted logical CPU IDs into a compact Linux `cgroup v2` `cpuset.cpus`
/// range specification (e.g., `[0, 1, 2, 5, 6]` -> `"0-2,5-6"`).
#[must_use]
pub fn format_cpu_range_list(cpus: &[usize]) -> String {
    if cpus.is_empty() {
        return String::new();
    }
    let mut sorted = cpus.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut out = String::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &cpu in &sorted[1..] {
        if cpu == prev.saturating_add(1) {
            prev = cpu;
        } else {
            append_cpu_range(&mut out, start, prev);
            start = cpu;
            prev = cpu;
        }
    }
    append_cpu_range(&mut out, start, prev);
    out
}

fn append_cpu_range(out: &mut String, start: usize, end: usize) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

/// Parses a Linux `cpuset.cpus` list (`"0-23,48-71"`) into sorted unique logical CPU IDs.
///
/// # Errors
///
/// Returns an error if `spec` is empty, malformed, has a reversed range (`start > end`),
/// or spans more than `4096` CPUs in a single range.
pub fn parse_cpu_range_list(spec: &str) -> Result<Vec<usize>, &'static str> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("cpuset.cpus specification must not be empty");
    }
    let mut out = BTreeSet::new();
    for token in trimmed.split(',') {
        let part = token.trim();
        if part.is_empty() {
            return Err("empty segment in cpuset.cpus specification");
        }
        if let Some((start_raw, end_raw)) = part.split_once('-') {
            let start = start_raw
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid range start in cpuset.cpus")?;
            let end = end_raw
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid range end in cpuset.cpus")?;
            if start > end {
                return Err("reversed range in cpuset.cpus");
            }
            if end.saturating_sub(start) >= 4096 {
                return Err("cpuset.cpus range exceeds safety bound");
            }
            for cpu in start..=end {
                out.insert(cpu);
            }
        } else {
            let cpu = part
                .parse::<usize>()
                .map_err(|_| "invalid cpu index in cpuset.cpus")?;
            out.insert(cpu);
        }
    }
    Ok(out.into_iter().collect())
}

/// Returns `true` iff both Linux `cpuset.cpus` lists parse cleanly and share
/// zero logical CPUs (fail-closed on parse errors).
#[must_use]
pub fn are_cpusets_disjoint(reserved_cpuset: &str, surplus_cpuset: &str) -> bool {
    let Ok(reserved) = parse_cpu_range_list(reserved_cpuset) else {
        return false;
    };
    let Ok(surplus) = parse_cpu_range_list(surplus_cpuset) else {
        return false;
    };
    let reserved_set: BTreeSet<usize> = reserved.into_iter().collect();
    surplus.iter().all(|cpu| !reserved_set.contains(cpu))
}

/// Computes the zero-config number of dedicated dispatch/IO CPU cores reserved
/// for primary workloads and `BulkMemory` IO threads.
///
/// Reserves `clamp(total_cpus / 8, 2, 24)` on hosts with `>= 4` CPUs (yielding
/// `24` cores on `192-256`-vCPU 8xGPU hosts and `2` cores on `8`-vCPU test
/// hosts), `1` core on `2-3`-vCPU hosts, and all cores (`1`) on single-vCPU hosts.
#[must_use]
pub fn default_reserved_dispatch_cpus(total_cpus: usize) -> usize {
    if total_cpus <= 1 {
        return total_cpus;
    }
    if total_cpus < 4 {
        return 1;
    }
    (total_cpus / 8).clamp(2, MAX_AUTO_RESERVED_DISPATCH_CPUS)
}

/// Derives a validated, fail-closed [`HostResourcePartition`] from physical-core
/// SMT sibling groups (e.g., `[[0, 4], [1, 5], [2, 6], [3, 7]]` on an 8-vCPU
/// 4-core host) so primary workloads (`R`) and co-located surplus sandboxes (`S`)
/// never share SMT hyper-thread siblings on the same physical CPU core
/// (`Issue #235`, `INV-S43`, `AGENTS.md` §2 zero-config default).
///
/// # Errors
///
/// Returns an error when `physical_core_groups` contains zero logical CPUs,
/// `total_memory_mib == 0`, `reserved_dispatch_cpus_override == Some(0)` or
/// `>= total_cpus`, `pinned_dma_ram_mib >= total_memory_mib`, or
/// watermark/hysteresis bounds are invalid.
#[allow(clippy::too_many_arguments)]
pub fn derive_host_resource_partition_for_topology(
    physical_core_groups: &[Vec<usize>],
    total_memory_mib: u64,
    pinned_dma_ram_mib: u64,
    host_kernel_reserve_mib: u64,
    reserved_dispatch_cpus_override: Option<usize>,
    high_watermark_pct_override: Option<u8>,
    hysteresis_pct_override: Option<u8>,
) -> Result<HostResourcePartition, &'static str> {
    let mut seen = BTreeSet::new();
    let mut cores: Vec<Vec<usize>> = Vec::with_capacity(physical_core_groups.len());
    let mut total_cpus = 0_usize;
    for group in physical_core_groups {
        let mut cpus: Vec<usize> = group
            .iter()
            .copied()
            .filter(|cpu| seen.insert(*cpu))
            .collect();
        cpus.sort_unstable();
        if !cpus.is_empty() {
            total_cpus += cpus.len();
            cores.push(cpus);
        }
    }
    if total_cpus == 0 {
        return Err("host total_cpus must be > 0");
    }
    if total_memory_mib == 0 {
        return Err("host total_memory_mib must be > 0");
    }
    let high_watermark_pct =
        high_watermark_pct_override.unwrap_or(DEFAULT_SURPLUS_HIGH_WATERMARK_PCT);
    if high_watermark_pct == 0 || high_watermark_pct > 99 {
        return Err("surplus high_watermark_pct must be within 1..=99");
    }
    let hysteresis_pct = hysteresis_pct_override.unwrap_or(DEFAULT_SURPLUS_HYSTERESIS_PCT);
    if hysteresis_pct >= high_watermark_pct || hysteresis_pct > 25 {
        return Err("surplus hysteresis_pct must be < high_watermark_pct and <= 25");
    }
    if pinned_dma_ram_mib >= total_memory_mib {
        return Err("pinned_dma_ram_mib must be strictly less than total_memory_mib");
    }

    let target_reserved = match reserved_dispatch_cpus_override {
        Some(0) => return Err("reserved_dispatch_cpus must be > 0"),
        Some(n) if n >= total_cpus => {
            return Err("reserved_dispatch_cpus must leave at least 1 surplus CPU");
        }
        Some(n) => n,
        None => default_reserved_dispatch_cpus(total_cpus),
    };

    let (mut reserved_cpus, mut surplus_cpus) = if cores.len() == 1 {
        let only_core = &cores[0];
        (
            only_core[..target_reserved].to_vec(),
            only_core[target_reserved..].to_vec(),
        )
    } else {
        // Reserve whole physical cores (all SMT siblings together) so noisy-neighbor
        // surplus sandboxes never share L1/L2/execution units with reserved cores,
        // while keeping at least one complete physical core for surplus workloads.
        let mut reserved = Vec::new();
        let mut split_idx = 0_usize;
        while split_idx + 1 < cores.len() && reserved.len() < target_reserved {
            reserved.extend_from_slice(&cores[split_idx]);
            split_idx += 1;
        }
        let mut surplus = Vec::new();
        for core in &cores[split_idx..] {
            surplus.extend_from_slice(core);
        }
        (reserved, surplus)
    };
    reserved_cpus.sort_unstable();
    surplus_cpus.sort_unstable();
    let reserved_cpuset = format_cpu_range_list(&reserved_cpus);
    let surplus_cpuset = format_cpu_range_list(&surplus_cpus);

    let effective_kernel_reserve = host_kernel_reserve_mib.min(total_memory_mib / 2);
    let protected_ram = pinned_dma_ram_mib.saturating_add(effective_kernel_reserve);
    let surplus_memory_mib = total_memory_mib.saturating_sub(protected_ram);

    Ok(HostResourcePartition {
        total_cpus,
        reserved_cpus,
        surplus_cpus,
        reserved_cpuset,
        surplus_cpuset,
        total_memory_mib,
        reserved_pinned_ram_mib: pinned_dma_ram_mib,
        host_kernel_reserve_mib: effective_kernel_reserve,
        surplus_memory_mib,
        reserved_cpu_weight: RESERVED_CGROUP_CPU_WEIGHT,
        reserved_io_weight: RESERVED_CGROUP_IO_WEIGHT,
        surplus_cpu_weight: SURPLUS_CGROUP_CPU_WEIGHT,
        surplus_io_weight: SURPLUS_CGROUP_IO_WEIGHT,
        high_watermark_pct,
        hysteresis_pct,
    })
}

/// Derives a validated, fail-closed [`HostResourcePartition`] from flat host CPU
/// count and optional deployment overrides (`AGENTS.md` §2 zero-config default).
///
/// # Errors
///
/// Returns an error when `total_cpus == 0`, `total_memory_mib == 0`,
/// `reserved_dispatch_cpus_override == Some(0)` or `>= total_cpus`,
/// `pinned_dma_ram_mib >= total_memory_mib`, or watermark/hysteresis bounds are invalid.
#[allow(clippy::too_many_arguments)]
pub fn derive_host_resource_partition(
    total_cpus: usize,
    total_memory_mib: u64,
    pinned_dma_ram_mib: u64,
    host_kernel_reserve_mib: u64,
    reserved_dispatch_cpus_override: Option<usize>,
    high_watermark_pct_override: Option<u8>,
    hysteresis_pct_override: Option<u8>,
) -> Result<HostResourcePartition, &'static str> {
    let flat_cores: Vec<Vec<usize>> = (0..total_cpus).map(|cpu| vec![cpu]).collect();
    derive_host_resource_partition_for_topology(
        &flat_cores,
        total_memory_mib,
        pinned_dma_ram_mib,
        host_kernel_reserve_mib,
        reserved_dispatch_cpus_override,
        high_watermark_pct_override,
        hysteresis_pct_override,
    )
}

/// Fail-closed check asserting all non-oversubscribable hardware isolation fences
/// before admitting an elastic surplus sandbox (`INV-S43`).
///
/// # Errors
///
/// Returns the violated fence reason when GPU HBM is requested by a surplus
/// workload, `cpuset.cpus` overlap, priority weights are inverted, or surplus RAM
/// breaches the Tier-1 Pinned DMA/RDMA + kernel reserve fence.
pub fn validate_hard_isolation_fences(
    partition: &HostResourcePartition,
    requested_surplus_gpus: u32,
    requested_surplus_mem_mib: u64,
) -> Result<(), &'static str> {
    if requested_surplus_gpus != 0 {
        return Err("surplus sandboxes must never allocate GPU HBM");
    }
    if partition.reserved_cpus.is_empty() || partition.surplus_cpus.is_empty() {
        return Err("host partition lacks non-empty disjoint reserved and surplus cpusets");
    }
    if !are_cpusets_disjoint(&partition.reserved_cpuset, &partition.surplus_cpuset) {
        return Err("reserved and surplus cpuset.cpus overlap");
    }
    if partition.reserved_cpu_weight <= partition.surplus_cpu_weight {
        return Err("reserved cpu.weight must strictly exceed surplus cpu.weight");
    }
    if partition.reserved_io_weight <= partition.surplus_io_weight {
        return Err("reserved io.weight must strictly exceed surplus io.weight");
    }
    let protected_ram = partition
        .reserved_pinned_ram_mib
        .saturating_add(partition.host_kernel_reserve_mib);
    if partition.surplus_memory_mib.saturating_add(protected_ram) > partition.total_memory_mib {
        return Err("surplus RAM cap breaches reserved pinned DMA RAM fence");
    }
    if requested_surplus_mem_mib == 0 || requested_surplus_mem_mib > partition.surplus_memory_mib {
        return Err("requested surplus memory exceeds unpinned surplus RAM fence");
    }
    Ok(())
}

/// Reason a CPU-only elastic sandbox (`S`) was overflowed away from a GPU host
/// onto the CPU-only pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SurplusOverflowReason {
    WatermarkExceeded,
    HostCpuOffloadActive,
    InsufficientSurplusCapacity,
}

/// Deterministic placement decision for an elastic CPU sandbox (`S`) evaluated
/// against a candidate node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SurplusPlacementDecision {
    /// Admit onto this node (either CPU-only node or GPU host with open surplus).
    AdmitLocalSurplus,
    /// Spill this placement to the CPU-only pool.
    OverflowToCpuOnlyPool(SurplusOverflowReason),
}

/// Single-source-of-truth placement gate shared by `mabox-control` scheduler
/// and `mabox-node` local admission (`INV-S43`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_gpu_host_surplus_admission(
    node_capacity_gpus: u32,
    telemetry: Option<&HostSurplusTelemetry>,
    allocated_surplus_cpu_millicores: u64,
    allocated_surplus_memory_mib: u64,
    req_gpus: u32,
    req_cpu_millicores: u32,
    req_memory_mib: u64,
) -> SurplusPlacementDecision {
    // Only applies to CPU-only elastic sandboxes (`req_gpus == 0`) targeting a GPU host.
    if node_capacity_gpus == 0 || req_gpus != 0 {
        return SurplusPlacementDecision::AdmitLocalSurplus;
    }
    let Some(t) = telemetry else {
        return SurplusPlacementDecision::AdmitLocalSurplus;
    };
    match t.posture {
        HostSurplusPosture::Unpartitioned => SurplusPlacementDecision::AdmitLocalSurplus,
        HostSurplusPosture::CpuOffloadBlocked => SurplusPlacementDecision::OverflowToCpuOnlyPool(
            SurplusOverflowReason::HostCpuOffloadActive,
        ),
        HostSurplusPosture::Overflowing => SurplusPlacementDecision::OverflowToCpuOnlyPool(
            SurplusOverflowReason::WatermarkExceeded,
        ),
        HostSurplusPosture::Open => {
            let max_cpu_mc = u64::from(t.surplus_cpus).saturating_mul(1_000);
            let next_cpu_mc =
                allocated_surplus_cpu_millicores.saturating_add(u64::from(req_cpu_millicores));
            let next_mem_mib = allocated_surplus_memory_mib.saturating_add(req_memory_mib);
            if t.surplus_cpus == 0
                || t.surplus_memory_mib == 0
                || next_cpu_mc > max_cpu_mc
                || next_mem_mib > t.surplus_memory_mib
            {
                SurplusPlacementDecision::OverflowToCpuOnlyPool(
                    SurplusOverflowReason::InsufficientSurplusCapacity,
                )
            } else {
                SurplusPlacementDecision::AdmitLocalSurplus
            }
        }
    }
}

/// Evaluates hysteresis-guarded [`HostSurplusPosture`] on a GPU host from live
/// offload state and surplus CPU/RAM utilization percentages.
#[must_use]
pub fn evaluate_surplus_watermark_posture(
    current_posture: HostSurplusPosture,
    host_cpu_offload_active: bool,
    surplus_cpu_used_pct: u8,
    surplus_mem_used_pct: u8,
    high_watermark_pct: u8,
    hysteresis_pct: u8,
) -> HostSurplusPosture {
    if host_cpu_offload_active {
        return HostSurplusPosture::CpuOffloadBlocked;
    }
    let peak_pct = surplus_cpu_used_pct.max(surplus_mem_used_pct);
    if peak_pct >= high_watermark_pct {
        return HostSurplusPosture::Overflowing;
    }
    if current_posture == HostSurplusPosture::Overflowing {
        let release_pct = high_watermark_pct.saturating_sub(hysteresis_pct);
        if peak_pct <= release_pct {
            return HostSurplusPosture::Open;
        }
        return HostSurplusPosture::Overflowing;
    }
    HostSurplusPosture::Open
}

/// Phase of [`HostSurplusOversubFsm`], isomorphic to
/// `formal/ilvm/host_surplus_oversubscription.ilvm`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SurplusOversubPhase {
    #[default]
    Open,
    Overflowing,
    Shedding,
}

/// Pure Sans-I/O state of [`HostSurplusOversubFsm`] (`INV-S43`, `INV-L30`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HostSurplusOversubState {
    pub phase: SurplusOversubPhase,
    pub max_surplus_sandboxes: u32,
    pub active_surplus: u32,
    pub preemptible_surplus: u32,
    pub evacuating_surplus: u32,
    pub watermark_high: bool,
    pub cpu_offload_active: bool,
    pub fence_epoch: u64,
    pub evac_epoch: u64,
}

impl HostSurplusOversubState {
    /// Initializes an `Open` host surplus oversubscription FSM with capacity
    /// `max_surplus_sandboxes` (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns an error if `max_surplus_sandboxes == 0`.
    pub fn new(max_surplus_sandboxes: u32) -> Result<Self, &'static str> {
        if max_surplus_sandboxes == 0 {
            return Err("max_surplus_sandboxes must be > 0");
        }
        Ok(Self {
            phase: SurplusOversubPhase::Open,
            max_surplus_sandboxes,
            active_surplus: 0,
            preemptible_surplus: 0,
            evacuating_surplus: 0,
            watermark_high: false,
            cpu_offload_active: false,
            fence_epoch: 1,
            evac_epoch: 0,
        })
    }

    /// Maps the current FSM state to the advertised heartbeat [`HostSurplusPosture`].
    #[must_use]
    pub const fn advertised_posture(&self) -> HostSurplusPosture {
        if self.cpu_offload_active {
            HostSurplusPosture::CpuOffloadBlocked
        } else if self.watermark_high || !matches!(self.phase, SurplusOversubPhase::Open) {
            HostSurplusPosture::Overflowing
        } else {
            HostSurplusPosture::Open
        }
    }

    /// Checks all `INV-S43` safety invariants on this state.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on any corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.max_surplus_sandboxes == 0 {
            return Err("MaxSurplusPositive");
        }
        if self.active_surplus > self.max_surplus_sandboxes {
            return Err("ActiveSurplusWithinCapacity");
        }
        if self.preemptible_surplus > self.active_surplus {
            return Err("PreemptibleBoundedByActive");
        }
        if self.evacuating_surplus > self.preemptible_surplus || self.evacuating_surplus > 1 {
            return Err("EvacuatingBoundedByPreemptible");
        }
        if (self.watermark_high || self.cpu_offload_active)
            && self.phase == SurplusOversubPhase::Open
        {
            return Err("PressureOrOffloadCannotBeOpen");
        }
        if !self.watermark_high
            && !self.cpu_offload_active
            && self.evacuating_surplus == 0
            && self.phase != SurplusOversubPhase::Open
        {
            return Err("ClearPostureMustBeOpen");
        }
        if self.phase == SurplusOversubPhase::Shedding && self.evacuating_surplus != 1 {
            return Err("SheddingRequiresActiveEvacuation");
        }
        if self.phase != SurplusOversubPhase::Shedding && self.evacuating_surplus != 0 {
            return Err("NonSheddingHasZeroEvacuating");
        }
        if self.fence_epoch == 0 {
            return Err("FenceEpochPositive");
        }
        Ok(())
    }
}

/// Deterministic input events for [`HostSurplusOversubFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HostSurplusOversubEvent {
    AdmitSurplus { preemptible: bool },
    ReleaseSurplus { preemptible: bool },
    WatermarkHigh,
    WatermarkClear,
    CpuOffloadStart,
    CpuOffloadStop,
    BeginPreemptiveShed,
    CompletePreemptiveShed { epoch: u64 },
    AbortPreemptiveShed,
}

/// Declarative side effects emitted by [`HostSurplusOversubFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HostSurplusOversubEffect {
    AttachSurplusCgroupFence,
    OverflowToCpuOnlyPool(SurplusOverflowReason),
    EvacuatePreemptibleSurplus { epoch: u64 },
}

/// Pure Sans-I/O single-host `R + S` surplus oversubscription & shedding FSM
/// (`INV-S43`, `INV-L30`).
pub struct HostSurplusOversubFsm;

impl PureStateMachine for HostSurplusOversubFsm {
    type State = HostSurplusOversubState;
    type Event = HostSurplusOversubEvent;
    type Effect = HostSurplusOversubEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        match *event {
            HostSurplusOversubEvent::AdmitSurplus { preemptible } => {
                if next.cpu_offload_active {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                            SurplusOverflowReason::HostCpuOffloadActive,
                        )],
                    });
                }
                if next.watermark_high || next.phase != SurplusOversubPhase::Open {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                            SurplusOverflowReason::WatermarkExceeded,
                        )],
                    });
                }
                if next.active_surplus >= next.max_surplus_sandboxes {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                            SurplusOverflowReason::InsufficientSurplusCapacity,
                        )],
                    });
                }
                next.active_surplus = next.active_surplus.saturating_add(1);
                if preemptible {
                    next.preemptible_surplus = next.preemptible_surplus.saturating_add(1);
                }
                Ok(StepOutcome {
                    state: next,
                    effects: vec![HostSurplusOversubEffect::AttachSurplusCgroupFence],
                })
            }
            HostSurplusOversubEvent::ReleaseSurplus { preemptible } => {
                if next.active_surplus == 0 || next.evacuating_surplus != 0 {
                    return Err("cannot release surplus while empty or evacuating");
                }
                if preemptible && next.preemptible_surplus == 0 {
                    return Err("no preemptible surplus sandbox to release");
                }
                if !preemptible && next.active_surplus == next.preemptible_surplus {
                    return Err("no non-preemptible surplus sandbox to release");
                }
                next.active_surplus -= 1;
                if preemptible {
                    next.preemptible_surplus -= 1;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            HostSurplusOversubEvent::WatermarkHigh => {
                next.watermark_high = true;
                if next.phase == SurplusOversubPhase::Open {
                    next.phase = SurplusOversubPhase::Overflowing;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            HostSurplusOversubEvent::WatermarkClear => {
                next.watermark_high = false;
                if next.phase == SurplusOversubPhase::Overflowing && !next.cpu_offload_active {
                    next.phase = SurplusOversubPhase::Open;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            HostSurplusOversubEvent::CpuOffloadStart => {
                next.cpu_offload_active = true;
                if next.phase == SurplusOversubPhase::Open {
                    next.phase = SurplusOversubPhase::Overflowing;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            HostSurplusOversubEvent::CpuOffloadStop => {
                next.cpu_offload_active = false;
                if next.phase == SurplusOversubPhase::Overflowing && !next.watermark_high {
                    next.phase = SurplusOversubPhase::Open;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            HostSurplusOversubEvent::BeginPreemptiveShed => {
                if next.phase != SurplusOversubPhase::Overflowing
                    || (!next.watermark_high && !next.cpu_offload_active)
                    || next.preemptible_surplus == 0
                    || next.evacuating_surplus != 0
                {
                    return Err("preemptive shedding precondition unmet");
                }
                next.phase = SurplusOversubPhase::Shedding;
                next.evacuating_surplus = 1;
                next.evac_epoch = next.fence_epoch;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![HostSurplusOversubEffect::EvacuatePreemptibleSurplus {
                        epoch: next.evac_epoch,
                    }],
                })
            }
            HostSurplusOversubEvent::CompletePreemptiveShed { epoch } => {
                if next.phase != SurplusOversubPhase::Shedding
                    || next.evacuating_surplus != 1
                    || epoch != next.fence_epoch
                    || epoch != next.evac_epoch
                {
                    return Err("stale or invalid preemptive shed completion");
                }
                next.active_surplus -= 1;
                next.preemptible_surplus -= 1;
                next.evacuating_surplus = 0;
                next.fence_epoch = next.fence_epoch.saturating_add(1);
                next.phase = if next.watermark_high || next.cpu_offload_active {
                    SurplusOversubPhase::Overflowing
                } else {
                    SurplusOversubPhase::Open
                };
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            HostSurplusOversubEvent::AbortPreemptiveShed => {
                if next.phase != SurplusOversubPhase::Shedding || next.evacuating_surplus != 1 {
                    return Err("no active shedding to abort");
                }
                next.evacuating_surplus = 0;
                next.phase = if next.watermark_high || next.cpu_offload_active {
                    SurplusOversubPhase::Overflowing
                } else {
                    SurplusOversubPhase::Open
                };
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_surplus_oversub_fsm_exhaustive_bfs_and_anti_vacuity() {
        let initial = HostSurplusOversubState::new(2).expect("valid initial");
        let report = bfs_verify::<HostSurplusOversubFsm, _>(
            initial,
            |s| {
                let mut evs = vec![
                    HostSurplusOversubEvent::AdmitSurplus { preemptible: true },
                    HostSurplusOversubEvent::AdmitSurplus { preemptible: false },
                    HostSurplusOversubEvent::ReleaseSurplus { preemptible: true },
                    HostSurplusOversubEvent::ReleaseSurplus { preemptible: false },
                    HostSurplusOversubEvent::WatermarkHigh,
                    HostSurplusOversubEvent::WatermarkClear,
                    HostSurplusOversubEvent::CpuOffloadStart,
                    HostSurplusOversubEvent::CpuOffloadStop,
                    HostSurplusOversubEvent::BeginPreemptiveShed,
                    HostSurplusOversubEvent::AbortPreemptiveShed,
                ];
                if s.fence_epoch < 3 {
                    evs.push(HostSurplusOversubEvent::CompletePreemptiveShed {
                        epoch: s.fence_epoch,
                    });
                }
                evs.push(HostSurplusOversubEvent::CompletePreemptiveShed {
                    epoch: s.fence_epoch.saturating_add(1),
                });
                evs
            },
            4_096,
        )
        .expect("exhaustive BFS must uphold all INV-S43 invariants");
        assert!(report.states_explored >= 16);
        assert!(!report.truncated);

        // Negative anti-vacuity counterexamples proving every invariant guard fires
        // through BOTH the inherent method and PureStateMachine::check_invariants.
        let bad_cases = [
            (
                HostSurplusOversubState {
                    max_surplus_sandboxes: 0,
                    ..initial
                },
                "MaxSurplusPositive",
            ),
            (
                HostSurplusOversubState {
                    active_surplus: 3,
                    ..initial
                },
                "ActiveSurplusWithinCapacity",
            ),
            (
                HostSurplusOversubState {
                    active_surplus: 1,
                    preemptible_surplus: 2,
                    ..initial
                },
                "PreemptibleBoundedByActive",
            ),
            (
                HostSurplusOversubState {
                    active_surplus: 1,
                    preemptible_surplus: 0,
                    evacuating_surplus: 1,
                    ..initial
                },
                "EvacuatingBoundedByPreemptible",
            ),
            (
                HostSurplusOversubState {
                    active_surplus: 2,
                    preemptible_surplus: 2,
                    evacuating_surplus: 2,
                    ..initial
                },
                "EvacuatingBoundedByPreemptible",
            ),
            (
                HostSurplusOversubState {
                    phase: SurplusOversubPhase::Open,
                    watermark_high: true,
                    ..initial
                },
                "PressureOrOffloadCannotBeOpen",
            ),
            (
                HostSurplusOversubState {
                    phase: SurplusOversubPhase::Open,
                    cpu_offload_active: true,
                    ..initial
                },
                "PressureOrOffloadCannotBeOpen",
            ),
            (
                HostSurplusOversubState {
                    phase: SurplusOversubPhase::Overflowing,
                    ..initial
                },
                "ClearPostureMustBeOpen",
            ),
            (
                HostSurplusOversubState {
                    phase: SurplusOversubPhase::Shedding,
                    watermark_high: true,
                    evacuating_surplus: 0,
                    ..initial
                },
                "SheddingRequiresActiveEvacuation",
            ),
            (
                HostSurplusOversubState {
                    phase: SurplusOversubPhase::Overflowing,
                    watermark_high: true,
                    active_surplus: 1,
                    preemptible_surplus: 1,
                    evacuating_surplus: 1,
                    ..initial
                },
                "NonSheddingHasZeroEvacuating",
            ),
            (
                HostSurplusOversubState {
                    fence_epoch: 0,
                    ..initial
                },
                "FenceEpochPositive",
            ),
        ];
        for (bad, expected_err) in bad_cases {
            assert_eq!(bad.check_invariants(), Err(expected_err));
            assert_eq!(
                <HostSurplusOversubFsm as PureStateMachine>::check_invariants(&bad),
                Err(expected_err)
            );
        }
        // Valid shedding state after watermark/offload clear still upholds invariants.
        let valid_clear_shedding = HostSurplusOversubState {
            phase: SurplusOversubPhase::Shedding,
            active_surplus: 1,
            preemptible_surplus: 1,
            evacuating_surplus: 1,
            watermark_high: false,
            cpu_offload_active: false,
            ..initial
        };
        assert_eq!(
            <HostSurplusOversubFsm as PureStateMachine>::check_invariants(&valid_clear_shedding),
            Ok(())
        );
    }

    #[test]
    fn cpu_range_formatting_parsing_and_disjointness_enforce_fail_closed_boundaries() {
        assert_eq!(format_cpu_range_list(&[]), "");
        assert_eq!(format_cpu_range_list(&[3]), "3");
        assert_eq!(format_cpu_range_list(&[5, 2, 0, 1, 2, 6]), "0-2,5-6");
        assert_eq!(
            parse_cpu_range_list("0-2,5-6").unwrap(),
            vec![0, 1, 2, 5, 6]
        );
        assert_eq!(parse_cpu_range_list("3-3").unwrap(), vec![3]);
        assert_eq!(parse_cpu_range_list("7").unwrap(), vec![7]);
        assert!(parse_cpu_range_list("").is_err());
        assert!(parse_cpu_range_list("0,,2").is_err());
        assert!(parse_cpu_range_list("5-2").is_err());
        assert!(parse_cpu_range_list("0-4096").is_err());
        assert_eq!(parse_cpu_range_list("0-4095").unwrap().len(), 4096);
        assert!(parse_cpu_range_list("a-2").is_err());
        assert!(parse_cpu_range_list("0-b").is_err());
        assert!(parse_cpu_range_list("x").is_err());

        assert!(are_cpusets_disjoint("0-23", "24-191"));
        assert!(!are_cpusets_disjoint("0-23", "23-191"));
        assert!(!are_cpusets_disjoint("", "24-191"));
        assert!(!are_cpusets_disjoint("0-23", ""));
    }

    #[test]
    fn host_resource_partition_auto_derives_disjoint_fences_and_validates_bounds() {
        // 192-vCPU 8xGPU rollout host -> 24 reserved dispatch/IO cores, 168 surplus cores.
        assert_eq!(default_reserved_dispatch_cpus(0), 0);
        assert_eq!(default_reserved_dispatch_cpus(1), 1);
        assert_eq!(default_reserved_dispatch_cpus(2), 1);
        assert_eq!(default_reserved_dispatch_cpus(3), 1);
        assert_eq!(default_reserved_dispatch_cpus(4), 2);
        assert_eq!(default_reserved_dispatch_cpus(8), 2);
        assert_eq!(default_reserved_dispatch_cpus(64), 8);
        assert_eq!(default_reserved_dispatch_cpus(192), 24);
        assert_eq!(default_reserved_dispatch_cpus(256), 24);

        let gpu_host = derive_host_resource_partition(
            192,
            1_048_576,
            209_715,
            DEFAULT_SURPLUS_KERNEL_RESERVE_MIB,
            None,
            None,
            None,
        )
        .expect("192-vCPU GPU host partition");
        assert_eq!(gpu_host.reserved_cpuset, "0-23");
        assert_eq!(gpu_host.surplus_cpuset, "24-191");
        assert!(are_cpusets_disjoint(
            &gpu_host.reserved_cpuset,
            &gpu_host.surplus_cpuset
        ));
        assert_eq!(gpu_host.surplus_memory_mib, 1_048_576 - 209_715 - 512);
        assert_eq!(gpu_host.reserved_cpu_weight, RESERVED_CGROUP_CPU_WEIGHT);
        assert_eq!(gpu_host.reserved_io_weight, RESERVED_CGROUP_IO_WEIGHT);
        assert_eq!(gpu_host.surplus_cpu_weight, SURPLUS_CGROUP_CPU_WEIGHT);
        assert_eq!(gpu_host.surplus_io_weight, SURPLUS_CGROUP_IO_WEIGHT);
        assert!(gpu_host.has_surplus_capacity());

        let tele = gpu_host.to_telemetry(HostSurplusPosture::Open);
        assert_eq!(tele.reserved_cpus, 24);
        assert_eq!(tele.surplus_cpus, 168);
        assert_eq!(tele.reserved_pinned_ram_mib, 209_715);
        assert_eq!(tele.surplus_memory_mib, gpu_host.surplus_memory_mib);
        assert_eq!(tele.surplus_high_watermark_pct, 80);

        // Kernel reserve clamps strictly to total_memory_mib / 2 (kills / -> * or % mutants).
        let clamped_kernel =
            derive_host_resource_partition(8, 1024, 256, 800, None, None, None).unwrap();
        assert_eq!(clamped_kernel.host_kernel_reserve_mib, 512);
        assert_eq!(clamped_kernel.surplus_memory_mib, 256);
        assert!(clamped_kernel.has_surplus_capacity());

        // Non-empty surplus CPUs with zero surplus RAM must report has_surplus_capacity() == false.
        let zero_surplus_ram =
            derive_host_resource_partition(8, 1024, 512, 512, None, None, None).unwrap();
        assert_eq!(zero_surplus_ram.surplus_cpus.len(), 6);
        assert_eq!(zero_surplus_ram.surplus_memory_mib, 0);
        assert!(!zero_surplus_ram.has_surplus_capacity());

        // Single-CPU host has zero surplus capacity.
        let tiny = derive_host_resource_partition(1, 1024, 128, 256, None, None, None).unwrap();
        assert!(!tiny.has_surplus_capacity());

        // Validation failures.
        assert!(derive_host_resource_partition(0, 1024, 0, 0, None, None, None).is_err());
        assert!(derive_host_resource_partition(8, 0, 0, 0, None, None, None).is_err());
        assert!(derive_host_resource_partition(8, 1024, 1024, 0, None, None, None).is_err());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, Some(0), None, None).is_err());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, Some(8), None, None).is_err());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, Some(7), None, None).is_ok());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, None, Some(0), None).is_err());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, None, Some(100), None).is_err());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, None, Some(99), Some(25)).is_ok());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, None, Some(99), Some(26)).is_err());
        assert!(derive_host_resource_partition(8, 1024, 128, 0, None, Some(20), Some(20)).is_err());

        // Hard isolation fence checks (assert exact reason for empty reserved vs empty surplus).
        assert!(validate_hard_isolation_fences(&gpu_host, 0, 1024).is_ok());
        assert!(validate_hard_isolation_fences(&gpu_host, 0, gpu_host.surplus_memory_mib).is_ok());
        assert!(validate_hard_isolation_fences(&gpu_host, 1, 1024).is_err());
        assert!(validate_hard_isolation_fences(&gpu_host, 0, 0).is_err());
        assert!(
            validate_hard_isolation_fences(&gpu_host, 0, gpu_host.surplus_memory_mib + 1).is_err()
        );
        assert_eq!(
            validate_hard_isolation_fences(&tiny, 0, 64),
            Err("host partition lacks non-empty disjoint reserved and surplus cpusets")
        );
        let mut empty_reserved = gpu_host.clone();
        empty_reserved.reserved_cpus.clear();
        assert_eq!(
            validate_hard_isolation_fences(&empty_reserved, 0, 64),
            Err("host partition lacks non-empty disjoint reserved and surplus cpusets")
        );

        let mut overlap = gpu_host.clone();
        overlap.surplus_cpuset = "23-191".to_owned();
        assert_eq!(
            validate_hard_isolation_fences(&overlap, 0, 64),
            Err("reserved and surplus cpuset.cpus overlap")
        );

        let mut bad_cpu_w = gpu_host.clone();
        bad_cpu_w.reserved_cpu_weight = bad_cpu_w.surplus_cpu_weight;
        assert!(validate_hard_isolation_fences(&bad_cpu_w, 0, 64).is_err());

        let mut bad_io_w = gpu_host.clone();
        bad_io_w.reserved_io_weight = bad_io_w.surplus_io_weight;
        assert!(validate_hard_isolation_fences(&bad_io_w, 0, 64).is_err());

        let mut bad_ram = gpu_host.clone();
        bad_ram.surplus_memory_mib = bad_ram.total_memory_mib;
        assert!(validate_hard_isolation_fences(&bad_ram, 0, 64).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn admission_watermark_hysteresis_and_shedding_transitions_cover_all_branches() {
        assert!(HostSurplusPosture::Unpartitioned.is_unpartitioned());
        assert!(!HostSurplusPosture::Open.is_unpartitioned());
        assert!(!HostSurplusPosture::Open.blocks_surplus_admission());
        assert!(HostSurplusPosture::Overflowing.blocks_surplus_admission());
        assert!(HostSurplusPosture::CpuOffloadBlocked.blocks_surplus_admission());
        assert!(!HostSurplusPosture::Open.requires_preemptive_shedding());
        assert!(HostSurplusPosture::Overflowing.requires_preemptive_shedding());
        assert!(HostSurplusPosture::CpuOffloadBlocked.requires_preemptive_shedding());

        // Watermark hysteresis: 80% enters Overflowing, 76% holds Overflowing, 75% reopens.
        assert_eq!(
            evaluate_surplus_watermark_posture(HostSurplusPosture::Open, false, 79, 79, 80, 5),
            HostSurplusPosture::Open
        );
        assert_eq!(
            evaluate_surplus_watermark_posture(HostSurplusPosture::Open, false, 80, 10, 80, 5),
            HostSurplusPosture::Overflowing
        );
        assert_eq!(
            evaluate_surplus_watermark_posture(HostSurplusPosture::Open, false, 10, 80, 80, 5),
            HostSurplusPosture::Overflowing
        );
        assert_eq!(
            evaluate_surplus_watermark_posture(
                HostSurplusPosture::Overflowing,
                false,
                76,
                10,
                80,
                5
            ),
            HostSurplusPosture::Overflowing
        );
        assert_eq!(
            evaluate_surplus_watermark_posture(
                HostSurplusPosture::Overflowing,
                false,
                75,
                75,
                80,
                5
            ),
            HostSurplusPosture::Open
        );
        assert_eq!(
            evaluate_surplus_watermark_posture(HostSurplusPosture::Open, true, 10, 10, 80, 5),
            HostSurplusPosture::CpuOffloadBlocked
        );

        let open_tele = HostSurplusTelemetry {
            posture: HostSurplusPosture::Open,
            reserved_cpus: 2,
            surplus_cpus: 6,
            reserved_pinned_ram_mib: 2048,
            surplus_memory_mib: 8192,
            surplus_high_watermark_pct: 80,
        };
        // CPU-only nodes and GPU requests bypass surplus gate.
        assert_eq!(
            evaluate_gpu_host_surplus_admission(0, Some(&open_tele), 0, 0, 0, 8000, 16384),
            SurplusPlacementDecision::AdmitLocalSurplus
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(1, Some(&open_tele), 0, 0, 1, 8000, 16384),
            SurplusPlacementDecision::AdmitLocalSurplus
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(1, None, 0, 0, 0, 2000, 1024),
            SurplusPlacementDecision::AdmitLocalSurplus
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(
                1,
                Some(&HostSurplusTelemetry {
                    posture: HostSurplusPosture::Unpartitioned,
                    ..open_tele
                }),
                0,
                0,
                0,
                2000,
                1024
            ),
            SurplusPlacementDecision::AdmitLocalSurplus
        );
        // Open GPU host accepts exact surplus fit and overflows on 1 unit excess.
        assert_eq!(
            evaluate_gpu_host_surplus_admission(1, Some(&open_tele), 4000, 4096, 0, 2000, 4096),
            SurplusPlacementDecision::AdmitLocalSurplus
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(1, Some(&open_tele), 4000, 4096, 0, 2001, 4096),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(
                SurplusOverflowReason::InsufficientSurplusCapacity
            )
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(1, Some(&open_tele), 4000, 4096, 0, 2000, 4097),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(
                SurplusOverflowReason::InsufficientSurplusCapacity
            )
        );
        // Zero-sized requests still fail closed when either surplus CPU or surplus RAM is 0.
        assert_eq!(
            evaluate_gpu_host_surplus_admission(
                1,
                Some(&HostSurplusTelemetry {
                    surplus_cpus: 0,
                    ..open_tele
                }),
                0,
                0,
                0,
                0,
                0
            ),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(
                SurplusOverflowReason::InsufficientSurplusCapacity
            )
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(
                1,
                Some(&HostSurplusTelemetry {
                    surplus_memory_mib: 0,
                    ..open_tele
                }),
                0,
                0,
                0,
                0,
                0
            ),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(
                SurplusOverflowReason::InsufficientSurplusCapacity
            )
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(1, Some(&open_tele), 0, 0, 0, 0, 0),
            SurplusPlacementDecision::AdmitLocalSurplus
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(
                1,
                Some(&HostSurplusTelemetry {
                    posture: HostSurplusPosture::Overflowing,
                    ..open_tele
                }),
                0,
                0,
                0,
                1000,
                512
            ),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(
                SurplusOverflowReason::WatermarkExceeded
            )
        );
        assert_eq!(
            evaluate_gpu_host_surplus_admission(
                1,
                Some(&HostSurplusTelemetry {
                    posture: HostSurplusPosture::CpuOffloadBlocked,
                    ..open_tele
                }),
                0,
                0,
                0,
                1000,
                512
            ),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(
                SurplusOverflowReason::HostCpuOffloadActive
            )
        );

        // Full FSM walk: admit, overflow, shed, abort retry, complete shed with epoch advance.
        assert!(HostSurplusOversubState::new(0).is_err());
        let st0 = HostSurplusOversubState::new(1).unwrap();
        assert_eq!(st0.advertised_posture(), HostSurplusPosture::Open);

        let st1 = HostSurplusOversubFsm::step(
            &st0,
            &HostSurplusOversubEvent::AdmitSurplus { preemptible: true },
        )
        .unwrap();
        assert_eq!(
            st1.effects,
            vec![HostSurplusOversubEffect::AttachSurplusCgroupFence]
        );
        let full = HostSurplusOversubFsm::step(
            &st1.state,
            &HostSurplusOversubEvent::AdmitSurplus { preemptible: true },
        )
        .unwrap();
        assert_eq!(
            full.effects,
            vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                SurplusOverflowReason::InsufficientSurplusCapacity
            )]
        );

        let st2 =
            HostSurplusOversubFsm::step(&st1.state, &HostSurplusOversubEvent::CpuOffloadStart)
                .unwrap()
                .state;
        assert_eq!(
            st2.advertised_posture(),
            HostSurplusPosture::CpuOffloadBlocked
        );
        let blocked = HostSurplusOversubFsm::step(
            &st2,
            &HostSurplusOversubEvent::AdmitSurplus { preemptible: true },
        )
        .unwrap();
        assert_eq!(
            blocked.effects,
            vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                SurplusOverflowReason::HostCpuOffloadActive
            )]
        );

        let shed_start =
            HostSurplusOversubFsm::step(&st2, &HostSurplusOversubEvent::BeginPreemptiveShed)
                .unwrap();
        assert_eq!(
            shed_start.effects,
            vec![HostSurplusOversubEffect::EvacuatePreemptibleSurplus { epoch: 1 }]
        );
        // Release is rejected while shedding is in flight.
        assert!(
            HostSurplusOversubFsm::step(
                &shed_start.state,
                &HostSurplusOversubEvent::ReleaseSurplus { preemptible: true }
            )
            .is_err()
        );
        // Clearing offload while shedding keeps phase == Shedding, advertises Overflowing,
        // and still blocks new admissions with WatermarkExceeded.
        let shed_offload_cleared = HostSurplusOversubFsm::step(
            &shed_start.state,
            &HostSurplusOversubEvent::CpuOffloadStop,
        )
        .unwrap()
        .state;
        assert_eq!(shed_offload_cleared.phase, SurplusOversubPhase::Shedding);
        assert_eq!(
            shed_offload_cleared.advertised_posture(),
            HostSurplusPosture::Overflowing
        );
        assert_eq!(
            HostSurplusOversubFsm::step(
                &shed_offload_cleared,
                &HostSurplusOversubEvent::AdmitSurplus { preemptible: true }
            )
            .unwrap()
            .effects,
            vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                SurplusOverflowReason::WatermarkExceeded
            )]
        );
        // Completing or aborting shed when both pressure flags are clear returns to Open.
        let aborted_to_open = HostSurplusOversubFsm::step(
            &shed_offload_cleared,
            &HostSurplusOversubEvent::AbortPreemptiveShed,
        )
        .unwrap()
        .state;
        assert_eq!(aborted_to_open.phase, SurplusOversubPhase::Open);
        let done_to_open = HostSurplusOversubFsm::step(
            &shed_offload_cleared,
            &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 1 },
        )
        .unwrap()
        .state;
        assert_eq!(done_to_open.phase, SurplusOversubPhase::Open);
        assert_eq!(done_to_open.active_surplus, 0);

        // Watermark + offload simultaneous interaction: clearing only one stays Overflowing.
        let both_active =
            HostSurplusOversubFsm::step(&st2, &HostSurplusOversubEvent::WatermarkHigh)
                .unwrap()
                .state;
        let only_offload =
            HostSurplusOversubFsm::step(&both_active, &HostSurplusOversubEvent::WatermarkClear)
                .unwrap()
                .state;
        assert_eq!(only_offload.phase, SurplusOversubPhase::Overflowing);
        let only_wm =
            HostSurplusOversubFsm::step(&both_active, &HostSurplusOversubEvent::CpuOffloadStop)
                .unwrap()
                .state;
        assert_eq!(only_wm.phase, SurplusOversubPhase::Overflowing);
        let shed_from_wm =
            HostSurplusOversubFsm::step(&only_wm, &HostSurplusOversubEvent::BeginPreemptiveShed)
                .unwrap()
                .state;
        let shed_wm_cleared =
            HostSurplusOversubFsm::step(&shed_from_wm, &HostSurplusOversubEvent::WatermarkClear)
                .unwrap()
                .state;
        assert_eq!(shed_wm_cleared.phase, SurplusOversubPhase::Shedding);
        let shed_wm_reasserted =
            HostSurplusOversubFsm::step(&shed_wm_cleared, &HostSurplusOversubEvent::WatermarkHigh)
                .unwrap()
                .state;
        assert_eq!(shed_wm_reasserted.phase, SurplusOversubPhase::Shedding);
        let shed_offload_reasserted = HostSurplusOversubFsm::step(
            &shed_wm_cleared,
            &HostSurplusOversubEvent::CpuOffloadStart,
        )
        .unwrap()
        .state;
        assert_eq!(shed_offload_reasserted.phase, SurplusOversubPhase::Shedding);

        // Stale epoch rejected.
        assert!(
            HostSurplusOversubFsm::step(
                &shed_start.state,
                &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 2 }
            )
            .is_err()
        );
        // Abort rolls back cleanly to Overflowing, then retry completes and advances epoch.
        let aborted = HostSurplusOversubFsm::step(
            &shed_start.state,
            &HostSurplusOversubEvent::AbortPreemptiveShed,
        )
        .unwrap()
        .state;
        assert_eq!(aborted.phase, SurplusOversubPhase::Overflowing);
        assert_eq!(aborted.active_surplus, 1);

        let shed2 =
            HostSurplusOversubFsm::step(&aborted, &HostSurplusOversubEvent::BeginPreemptiveShed)
                .unwrap()
                .state;
        let done = HostSurplusOversubFsm::step(
            &shed2,
            &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 1 },
        )
        .unwrap()
        .state;
        assert_eq!(done.active_surplus, 0);
        assert_eq!(done.preemptible_surplus, 0);
        assert_eq!(done.fence_epoch, 2);
        assert_eq!(done.phase, SurplusOversubPhase::Overflowing);

        let reopened = HostSurplusOversubFsm::step(&done, &HostSurplusOversubEvent::CpuOffloadStop)
            .unwrap()
            .state;
        assert_eq!(reopened.phase, SurplusOversubPhase::Open);
        assert_eq!(reopened.advertised_posture(), HostSurplusPosture::Open);

        // WatermarkHigh -> Open admission blocked, then Clear -> Open.
        let wm_hi = HostSurplusOversubFsm::step(&reopened, &HostSurplusOversubEvent::WatermarkHigh)
            .unwrap()
            .state;
        assert_eq!(wm_hi.advertised_posture(), HostSurplusPosture::Overflowing);
        let wm_overflow = HostSurplusOversubFsm::step(
            &wm_hi,
            &HostSurplusOversubEvent::AdmitSurplus { preemptible: false },
        )
        .unwrap();
        assert_eq!(
            wm_overflow.effects,
            vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                SurplusOverflowReason::WatermarkExceeded
            )]
        );
        let wm_clr = HostSurplusOversubFsm::step(&wm_hi, &HostSurplusOversubEvent::WatermarkClear)
            .unwrap()
            .state;
        assert_eq!(wm_clr.phase, SurplusOversubPhase::Open);
        assert!(
            HostSurplusOversubFsm::step(&wm_clr, &HostSurplusOversubEvent::AbortPreemptiveShed)
                .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &wm_clr,
                &HostSurplusOversubEvent::ReleaseSurplus { preemptible: false }
            )
            .is_err()
        );
        // Non-preemptible admit & release guards.
        let np = HostSurplusOversubFsm::step(
            &wm_clr,
            &HostSurplusOversubEvent::AdmitSurplus { preemptible: false },
        )
        .unwrap()
        .state;
        assert!(
            HostSurplusOversubFsm::step(
                &np,
                &HostSurplusOversubEvent::ReleaseSurplus { preemptible: true }
            )
            .is_err()
        );
        let np_done = HostSurplusOversubFsm::step(
            &np,
            &HostSurplusOversubEvent::ReleaseSurplus { preemptible: false },
        )
        .unwrap()
        .state;
        assert_eq!(np_done.active_surplus, 0);
        // Preemptible admit rejects non-preemptible release.
        let pr = HostSurplusOversubFsm::step(
            &np_done,
            &HostSurplusOversubEvent::AdmitSurplus { preemptible: true },
        )
        .unwrap()
        .state;
        assert!(
            HostSurplusOversubFsm::step(
                &pr,
                &HostSurplusOversubEvent::ReleaseSurplus { preemptible: false }
            )
            .is_err()
        );
        let pr_done = HostSurplusOversubFsm::step(
            &pr,
            &HostSurplusOversubEvent::ReleaseSurplus { preemptible: true },
        )
        .unwrap()
        .state;
        assert_eq!(pr_done.active_surplus, 0);

        // Direct single-condition defensive-guard mutation tests on malformed states.
        let base_shed_ready = HostSurplusOversubState {
            phase: SurplusOversubPhase::Overflowing,
            max_surplus_sandboxes: 2,
            active_surplus: 1,
            preemptible_surplus: 1,
            evacuating_surplus: 0,
            watermark_high: true,
            cpu_offload_active: false,
            fence_epoch: 1,
            evac_epoch: 0,
        };
        assert_eq!(
            HostSurplusOversubState {
                phase: SurplusOversubPhase::Open,
                watermark_high: true,
                ..base_shed_ready
            }
            .advertised_posture(),
            HostSurplusPosture::Overflowing
        );
        assert_eq!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    phase: SurplusOversubPhase::Open,
                    watermark_high: true,
                    ..base_shed_ready
                },
                &HostSurplusOversubEvent::AdmitSurplus { preemptible: true }
            )
            .unwrap()
            .effects,
            vec![HostSurplusOversubEffect::OverflowToCpuOnlyPool(
                SurplusOverflowReason::WatermarkExceeded
            )]
        );
        // BeginPreemptiveShed single-condition guards:
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    phase: SurplusOversubPhase::Open,
                    ..base_shed_ready
                },
                &HostSurplusOversubEvent::BeginPreemptiveShed
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    watermark_high: false,
                    cpu_offload_active: false,
                    ..base_shed_ready
                },
                &HostSurplusOversubEvent::BeginPreemptiveShed
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    preemptible_surplus: 0,
                    ..base_shed_ready
                },
                &HostSurplusOversubEvent::BeginPreemptiveShed
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    evacuating_surplus: 1,
                    ..base_shed_ready
                },
                &HostSurplusOversubEvent::BeginPreemptiveShed
            )
            .is_err()
        );
        // CompletePreemptiveShed single-condition guards:
        let base_shedding = HostSurplusOversubState {
            phase: SurplusOversubPhase::Shedding,
            max_surplus_sandboxes: 2,
            active_surplus: 1,
            preemptible_surplus: 1,
            evacuating_surplus: 1,
            watermark_high: true,
            cpu_offload_active: false,
            fence_epoch: 1,
            evac_epoch: 1,
        };
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    phase: SurplusOversubPhase::Overflowing,
                    ..base_shedding
                },
                &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 1 }
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    evacuating_surplus: 0,
                    ..base_shedding
                },
                &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 1 }
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    fence_epoch: 1,
                    evac_epoch: 2,
                    ..base_shedding
                },
                &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 2 }
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    fence_epoch: 1,
                    evac_epoch: 2,
                    ..base_shedding
                },
                &HostSurplusOversubEvent::CompletePreemptiveShed { epoch: 1 }
            )
            .is_err()
        );
        // AbortPreemptiveShed single-condition guards:
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    phase: SurplusOversubPhase::Overflowing,
                    ..base_shedding
                },
                &HostSurplusOversubEvent::AbortPreemptiveShed
            )
            .is_err()
        );
        assert!(
            HostSurplusOversubFsm::step(
                &HostSurplusOversubState {
                    evacuating_surplus: 0,
                    ..base_shedding
                },
                &HostSurplusOversubEvent::AbortPreemptiveShed
            )
            .is_err()
        );
    }

    #[test]
    fn topology_partition_keeps_smt_siblings_strictly_disjoint_across_physical_cores() {
        // GCP c4-standard-8-lssd (Granite Rapids 4 physical cores x 2 SMT threads):
        // Core 0 = [0,4], Core 1 = [1,5], Core 2 = [2,6], Core 3 = [3,7].
        let smt_8 = vec![vec![0, 4], vec![1, 5], vec![2, 6], vec![3, 7]];
        let p = derive_host_resource_partition_for_topology(
            &smt_8, 30_000, 6_000, 512, None, None, None,
        )
        .expect("smt 8-vcpu partition");
        assert_eq!(p.total_cpus, 8);
        assert_eq!(p.reserved_cpus, vec![0, 4]);
        assert_eq!(p.surplus_cpus, vec![1, 2, 3, 5, 6, 7]);
        assert_eq!(p.reserved_cpuset, "0,4");
        assert_eq!(p.surplus_cpuset, "1-3,5-7");
        assert!(validate_hard_isolation_fences(&p, 0, 1_024).is_ok());

        // Single physical core with leading empty group and unsorted SMT threads splits cleanly on override.
        let single_core = vec![vec![], vec![4, 0]];
        let p1 = derive_host_resource_partition_for_topology(
            &single_core,
            8_192,
            1_024,
            512,
            Some(1),
            None,
            None,
        )
        .expect("single core 2-thread split");
        assert_eq!(p1.reserved_cpus, vec![0]);
        assert_eq!(p1.surplus_cpus, vec![4]);

        // Empty groups and duplicate logical CPUs are deduplicated; cap always preserves >=1 full surplus core.
        let messy = vec![vec![], vec![2, 6, 2], vec![0, 4], vec![1, 5], vec![3, 7]];
        let p_cap = derive_host_resource_partition_for_topology(
            &messy,
            16_384,
            2_048,
            512,
            Some(3),
            None,
            None,
        )
        .expect("dedup + multi-core reserve");
        assert_eq!(p_cap.total_cpus, 8);
        assert_eq!(p_cap.reserved_cpus, vec![0, 2, 4, 6]);
        assert_eq!(p_cap.surplus_cpus, vec![1, 3, 5, 7]);

        // Two-core SMT host with override=3 must still preserve 1 complete surplus physical core.
        let smt_4 = vec![vec![0, 4], vec![1, 5]];
        let p2 = derive_host_resource_partition_for_topology(
            &smt_4,
            16_384,
            2_048,
            512,
            Some(3),
            None,
            None,
        )
        .expect("2-core smt cap");
        assert_eq!(p2.reserved_cpus, vec![0, 4]);
        assert_eq!(p2.surplus_cpus, vec![1, 5]);
    }
}
