//! Pure Sans-I/O Burstable CPU `QoS` & Active-CPU Accounting Domain (`cpu.weight` + `cpu.max` + `cpu.stat`).
//!
//! Models the orthogonal Pareto-frontier distinction between:
//! - [`CpuQosClass::Guaranteed`]: fixed guest `vcpu_count`, optional exclusive physical-core
//!   pinning (`pin_physical_cores`), zero oversubscription throttling.
//! - [`CpuQosClass::Burstable`]: explicit baseline reservation (`vcpu_count` / `cpu_millicores`)
//!   paired with a higher guest burst ceiling (`cpu_burst_vcpus > vcpu_count`). The host places
//!   the microVM into a `cgroup v2` leaf with `cpu.weight` strictly proportional to baseline
//!   reservation (protecting other tenants under contention) and `cpu.max` set to the burst
//!   ceiling (allowing full parallel burst across idle host cores without steady-state choking),
//!   backed by real host-accounted `cpu.stat` (`usage_usec`) active-CPU metering.

/// Hard ceiling on per-sandbox `cpu_burst_vcpus` to prevent misconfigured bursts
/// from exceeding Firecracker's architectural vCPU bounds.
pub const MAX_BURST_VCPUS: u8 = 64;

/// Minimum Linux `cgroup v2` `cpu.weight` value (`1..=10000`).
pub const MIN_CGROUP_CPU_WEIGHT: u32 = 1;

/// Maximum Linux `cgroup v2` `cpu.weight` value (`1..=10000`).
pub const MAX_CGROUP_CPU_WEIGHT: u32 = 10_000;

/// Standard Linux CFS `cgroup v2` `cpu.max` period in microseconds (`100 ms`).
pub const CGROUP_CPU_PERIOD_USEC: u64 = 100_000;

/// Orthogonal CPU Quality-of-Service class for a sandbox.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CpuQosClass {
    /// Fixed `vcpu_count` reservation with no extra burst vCPUs exposed to guest.
    #[default]
    Guaranteed,
    /// Shared-host burstable execution: guest exposes `effective_guest_vcpus`
    /// (`> baseline_vcpus`), host `cgroup v2` enforces proportional `cpu.weight`
    /// under contention and caps peak execution at `effective_guest_vcpus`, and
    /// billing tracks actual consumed CPU time from `cpu.stat` (`usage_usec`).
    Burstable,
}

/// Deterministic host + guest CPU configuration derived from a sandbox spec & policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedCpuBurst {
    pub qos: CpuQosClass,
    pub baseline_vcpus: u8,
    pub effective_guest_vcpus: u8,
    /// Optional Linux `cgroup v2` `cpu.weight` (`1..=10000`), set for `Burstable` sandboxes.
    pub cgroup_cpu_weight: Option<u32>,
    /// Optional Linux `cgroup v2` `cpu.max` quota in microseconds per [`Self::cgroup_cpu_period_usec`].
    pub cgroup_cpu_max_quota_usec: Option<u64>,
    pub cgroup_cpu_period_usec: u64,
}

impl ResolvedCpuBurst {
    /// Returns `true` when this sandbox runs in [`CpuQosClass::Burstable`] mode.
    #[must_use]
    pub const fn is_burstable(&self) -> bool {
        matches!(self.qos, CpuQosClass::Burstable)
    }

    /// Formats the Linux `cgroup v2` `cpu.max` line (`"<quota_usec> <period_usec>"`) when set.
    #[must_use]
    pub fn format_cgroup_cpu_max(&self) -> Option<String> {
        self.cgroup_cpu_max_quota_usec
            .map(|quota| format!("{quota} {}", self.cgroup_cpu_period_usec))
    }
}

/// Computes the Kubernetes-compatible Linux `cgroup v2` `cpu.weight` (`1..=10000`)
/// proportional to baseline CPU reservation (`1000 millicores = 1 vCPU -> weight 100`).
#[must_use]
pub fn compute_cgroup_cpu_weight(baseline_vcpus: u8, baseline_cpu_millicores: Option<u32>) -> u32 {
    let millicores = baseline_cpu_millicores
        .filter(|&m| m > 0)
        .unwrap_or_else(|| u32::from(baseline_vcpus.max(1)).saturating_mul(1_000));
    let raw = millicores / 10;
    raw.clamp(MIN_CGROUP_CPU_WEIGHT, MAX_CGROUP_CPU_WEIGHT)
}

/// Resolves validated guest vCPU topology and Linux `cgroup v2` CPU controls for
/// a sandbox request.
///
/// # Errors
///
/// Returns a static error reason if `baseline_vcpus == 0`, `requested_burst_vcpus`
/// is `0` or exceeds [`MAX_BURST_VCPUS`], or `requested_burst_vcpus < baseline_vcpus`.
pub fn resolve_cpu_burst(
    baseline_vcpus: u8,
    baseline_cpu_millicores: Option<u32>,
    requested_burst_vcpus: Option<u8>,
    host_logical_cpus: Option<u8>,
) -> Result<ResolvedCpuBurst, &'static str> {
    if baseline_vcpus == 0 {
        return Err("baseline vcpu_count must be > 0");
    }
    let Some(burst) = requested_burst_vcpus else {
        return Ok(ResolvedCpuBurst {
            qos: CpuQosClass::Guaranteed,
            baseline_vcpus,
            effective_guest_vcpus: baseline_vcpus,
            cgroup_cpu_weight: None,
            cgroup_cpu_max_quota_usec: None,
            cgroup_cpu_period_usec: CGROUP_CPU_PERIOD_USEC,
        });
    };
    if burst == 0 {
        return Err("cpu_burst_vcpus must be > 0");
    }
    if burst > MAX_BURST_VCPUS {
        return Err("cpu_burst_vcpus exceeds maximum supported ceiling (64)");
    }
    if burst < baseline_vcpus {
        return Err("cpu_burst_vcpus must be >= vcpu_count");
    }
    let clamped_burst = host_logical_cpus
        .filter(|&cpus| cpus > 0)
        .map_or(burst, |cpus| burst.min(cpus.max(baseline_vcpus)));

    if clamped_burst == baseline_vcpus {
        return Ok(ResolvedCpuBurst {
            qos: CpuQosClass::Guaranteed,
            baseline_vcpus,
            effective_guest_vcpus: baseline_vcpus,
            cgroup_cpu_weight: None,
            cgroup_cpu_max_quota_usec: None,
            cgroup_cpu_period_usec: CGROUP_CPU_PERIOD_USEC,
        });
    }

    let weight = compute_cgroup_cpu_weight(baseline_vcpus, baseline_cpu_millicores);
    let quota_usec = u64::from(clamped_burst).saturating_mul(CGROUP_CPU_PERIOD_USEC);
    Ok(ResolvedCpuBurst {
        qos: CpuQosClass::Burstable,
        baseline_vcpus,
        effective_guest_vcpus: clamped_burst,
        cgroup_cpu_weight: Some(weight),
        cgroup_cpu_max_quota_usec: Some(quota_usec),
        cgroup_cpu_period_usec: CGROUP_CPU_PERIOD_USEC,
    })
}

/// Parses cumulative `usage_usec <N>` from a Linux `cgroup v2` `cpu.stat` file.
#[must_use]
pub fn parse_cgroup_v2_cpu_stat_usage_usec(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("usage_usec") {
            return parts.next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Converts active CPU microseconds into billable integer milliseconds (ceiling
/// for any non-zero value so short active bursts never truncate to zero).
#[must_use]
pub const fn cpu_usec_to_ms_ceil(usec: u64) -> u64 {
    if usec == 0 {
        0
    } else {
        usec.saturating_add(999) / 1_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guaranteed_mode_leaves_cgroup_cpu_controls_untouched() {
        let resolved = resolve_cpu_burst(2, None, None, Some(32)).expect("valid");
        assert_eq!(resolved.qos, CpuQosClass::Guaranteed);
        assert_eq!(resolved.effective_guest_vcpus, 2);
        assert!(!resolved.is_burstable());
        assert_eq!(resolved.cgroup_cpu_weight, None);
        assert_eq!(resolved.format_cgroup_cpu_max(), None);
    }

    #[test]
    fn burstable_mode_exposes_burst_vcpus_with_proportional_weight_and_ceiling() {
        let resolved = resolve_cpu_burst(1, None, Some(4), Some(32)).expect("valid");
        assert_eq!(resolved.qos, CpuQosClass::Burstable);
        assert!(resolved.is_burstable());
        assert_eq!(resolved.baseline_vcpus, 1);
        assert_eq!(resolved.effective_guest_vcpus, 4);
        assert_eq!(resolved.cgroup_cpu_weight, Some(100));
        assert_eq!(
            resolved.format_cgroup_cpu_max().as_deref(),
            Some("400000 100000")
        );
    }

    #[test]
    fn burstable_mode_respects_fractional_millicores_and_host_clamp() {
        let resolved = resolve_cpu_burst(1, Some(250), Some(8), Some(4)).expect("valid");
        assert_eq!(resolved.qos, CpuQosClass::Burstable);
        assert_eq!(resolved.effective_guest_vcpus, 4);
        assert_eq!(resolved.cgroup_cpu_weight, Some(25));
        assert_eq!(
            resolved.format_cgroup_cpu_max().as_deref(),
            Some("400000 100000")
        );
    }

    #[test]
    fn equal_burst_and_baseline_collapses_to_guaranteed() {
        let resolved = resolve_cpu_burst(2, None, Some(2), Some(32)).expect("valid");
        assert_eq!(resolved.qos, CpuQosClass::Guaranteed);
        assert_eq!(resolved.effective_guest_vcpus, 2);
        assert_eq!(resolved.cgroup_cpu_weight, None);
    }

    #[test]
    fn rejects_invalid_burst_configurations() {
        assert!(resolve_cpu_burst(0, None, Some(4), Some(32)).is_err());
        assert!(resolve_cpu_burst(1, None, Some(0), Some(32)).is_err());
        assert!(resolve_cpu_burst(4, None, Some(2), Some(32)).is_err());
        assert!(resolve_cpu_burst(1, None, Some(65), Some(128)).is_err());
    }

    #[test]
    fn parses_linux_cgroup_v2_cpu_stat_usage_usec() {
        let sample = "usage_usec 1482934\nuser_usec 1200000\nsystem_usec 282934\nnr_periods 0\n";
        assert_eq!(parse_cgroup_v2_cpu_stat_usage_usec(sample), Some(1_482_934));
        assert_eq!(cpu_usec_to_ms_ceil(1_482_934), 1_483);
        assert_eq!(cpu_usec_to_ms_ceil(0), 0);
        assert_eq!(cpu_usec_to_ms_ceil(1), 1);
        assert_eq!(parse_cgroup_v2_cpu_stat_usage_usec("user_usec 10\n"), None);
    }
}
