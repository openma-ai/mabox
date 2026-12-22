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

use crate::fsm::{PureStateMachine, StepOutcome};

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

/// Lifecycle phase of per-sandbox `cgroup v2` active-CPU accounting.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CpuBurstAccountingPhase {
    #[default]
    Detached,
    Attached,
    Terminated,
}

/// State tracked by [`CpuBurstAccountingFsm`] across attach, sample, pause, and destroy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CpuBurstAccountingState {
    pub phase: CpuBurstAccountingPhase,
    pub baseline_vcpus: u8,
    pub effective_guest_vcpus: u8,
    pub last_cgroup_usage_usec: u64,
    pub cumulative_billed_usec: u64,
}

impl CpuBurstAccountingState {
    /// Creates an initial detached accounting state for a resolved CPU burst policy.
    #[must_use]
    pub const fn new(resolved: ResolvedCpuBurst) -> Self {
        Self {
            phase: CpuBurstAccountingPhase::Detached,
            baseline_vcpus: resolved.baseline_vcpus,
            effective_guest_vcpus: resolved.effective_guest_vcpus,
            last_cgroup_usage_usec: 0,
            cumulative_billed_usec: 0,
        }
    }

    /// Checks all safety invariants of [`CpuBurstAccountingState`].
    ///
    /// # Errors
    ///
    /// Returns the name of the violated invariant.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.baseline_vcpus == 0 {
            return Err("BaselineVcpusPositive");
        }
        if self.effective_guest_vcpus < self.baseline_vcpus
            || self.effective_guest_vcpus > MAX_BURST_VCPUS
        {
            return Err("EffectiveGuestVcpusWithinBounds");
        }
        if self.last_cgroup_usage_usec > self.cumulative_billed_usec {
            return Err("CumulativeBilledCoversCurrentCgroup");
        }
        if self.phase == CpuBurstAccountingPhase::Detached && self.last_cgroup_usage_usec != 0 {
            return Err("DetachedHasZeroActiveCgroupUsage");
        }
        Ok(())
    }
}

/// Input event driving [`CpuBurstAccountingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CpuBurstAccountingEvent {
    AttachCgroup,
    SampleUsage { cgroup_usage_usec: u64 },
    PauseEvict { final_cgroup_usage_usec: u64 },
    Destroy { final_cgroup_usage_usec: u64 },
}

/// Declarative metering side-effect emitted by [`CpuBurstAccountingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CpuBurstAccountingEffect {
    Noop,
    EmitConsumedCpuDelta { delta_usec: u64 },
}

/// Pure Sans-I/O FSM enforcing monotonic per-sandbox active-CPU accounting across
/// `cgroup v2` attach, pause/evict (which resets the next cgroup counter), and destroy.
pub struct CpuBurstAccountingFsm;

impl PureStateMachine for CpuBurstAccountingFsm {
    type State = CpuBurstAccountingState;
    type Event = CpuBurstAccountingEvent;
    type Effect = CpuBurstAccountingEffect;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match (state.phase, *event) {
            (CpuBurstAccountingPhase::Detached, CpuBurstAccountingEvent::AttachCgroup) => {
                next.phase = CpuBurstAccountingPhase::Attached;
                next.last_cgroup_usage_usec = 0;
                CpuBurstAccountingEffect::Noop
            }
            (
                CpuBurstAccountingPhase::Attached,
                CpuBurstAccountingEvent::SampleUsage { cgroup_usage_usec },
            ) => {
                let delta = cgroup_usage_usec.saturating_sub(state.last_cgroup_usage_usec);
                next.last_cgroup_usage_usec = state.last_cgroup_usage_usec.max(cgroup_usage_usec);
                next.cumulative_billed_usec = state.cumulative_billed_usec.saturating_add(delta);
                if delta > 0 {
                    CpuBurstAccountingEffect::EmitConsumedCpuDelta { delta_usec: delta }
                } else {
                    CpuBurstAccountingEffect::Noop
                }
            }
            (
                CpuBurstAccountingPhase::Attached,
                CpuBurstAccountingEvent::PauseEvict {
                    final_cgroup_usage_usec,
                },
            ) => {
                let delta = final_cgroup_usage_usec.saturating_sub(state.last_cgroup_usage_usec);
                next.cumulative_billed_usec = state.cumulative_billed_usec.saturating_add(delta);
                next.last_cgroup_usage_usec = 0;
                next.phase = CpuBurstAccountingPhase::Detached;
                if delta > 0 {
                    CpuBurstAccountingEffect::EmitConsumedCpuDelta { delta_usec: delta }
                } else {
                    CpuBurstAccountingEffect::Noop
                }
            }
            (
                CpuBurstAccountingPhase::Attached,
                CpuBurstAccountingEvent::Destroy {
                    final_cgroup_usage_usec,
                },
            ) => {
                let delta = final_cgroup_usage_usec.saturating_sub(state.last_cgroup_usage_usec);
                next.cumulative_billed_usec = state.cumulative_billed_usec.saturating_add(delta);
                next.last_cgroup_usage_usec = 0;
                next.phase = CpuBurstAccountingPhase::Terminated;
                if delta > 0 {
                    CpuBurstAccountingEffect::EmitConsumedCpuDelta { delta_usec: delta }
                } else {
                    CpuBurstAccountingEffect::Noop
                }
            }
            (CpuBurstAccountingPhase::Detached, CpuBurstAccountingEvent::Destroy { .. }) => {
                next.last_cgroup_usage_usec = 0;
                next.phase = CpuBurstAccountingPhase::Terminated;
                CpuBurstAccountingEffect::Noop
            }
            (CpuBurstAccountingPhase::Terminated, _)
            | (CpuBurstAccountingPhase::Attached, CpuBurstAccountingEvent::AttachCgroup)
            | (
                CpuBurstAccountingPhase::Detached,
                CpuBurstAccountingEvent::SampleUsage { .. }
                | CpuBurstAccountingEvent::PauseEvict { .. },
            ) => CpuBurstAccountingEffect::Noop,
        };
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
        })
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
    fn burst_boundary_values_and_zero_optional_hints_are_handled_strictly() {
        // Zero millicores falls back to baseline_vcpus * 1000 (weight = 200), not weight = 1.
        assert_eq!(compute_cgroup_cpu_weight(2, Some(0)), 200);
        // Exact MAX_BURST_VCPUS ceiling is accepted.
        let max_resolved = resolve_cpu_burst(1, None, Some(MAX_BURST_VCPUS), Some(MAX_BURST_VCPUS))
            .expect("exact MAX_BURST_VCPUS must be valid");
        assert_eq!(max_resolved.qos, CpuQosClass::Burstable);
        assert_eq!(max_resolved.effective_guest_vcpus, MAX_BURST_VCPUS);
        // Zero host_logical_cpus hint is ignored rather than clamping burst down to baseline.
        let zero_host_hint =
            resolve_cpu_burst(1, None, Some(4), Some(0)).expect("zero host hint ignored");
        assert_eq!(zero_host_hint.qos, CpuQosClass::Burstable);
        assert_eq!(zero_host_hint.effective_guest_vcpus, 4);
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

    #[test]
    fn accounting_state_invariants_accept_boundaries_and_reject_violations() {
        // Boundary: effective == baseline, effective == MAX_BURST_VCPUS, usage == billed.
        let equal_bounds = CpuBurstAccountingState {
            phase: CpuBurstAccountingPhase::Attached,
            baseline_vcpus: 2,
            effective_guest_vcpus: 2,
            last_cgroup_usage_usec: 500,
            cumulative_billed_usec: 500,
        };
        assert_eq!(equal_bounds.check_invariants(), Ok(()));
        assert_eq!(
            CpuBurstAccountingFsm::check_invariants(&equal_bounds),
            Ok(())
        );

        let max_bounds = CpuBurstAccountingState {
            phase: CpuBurstAccountingPhase::Detached,
            baseline_vcpus: 1,
            effective_guest_vcpus: MAX_BURST_VCPUS,
            last_cgroup_usage_usec: 0,
            cumulative_billed_usec: 1_000,
        };
        assert_eq!(max_bounds.check_invariants(), Ok(()));
        assert_eq!(CpuBurstAccountingFsm::check_invariants(&max_bounds), Ok(()));

        // Violation: baseline == 0.
        let mut bad = equal_bounds;
        bad.baseline_vcpus = 0;
        assert_eq!(bad.check_invariants(), Err("BaselineVcpusPositive"));
        assert_eq!(
            CpuBurstAccountingFsm::check_invariants(&bad),
            Err("BaselineVcpusPositive")
        );

        // Violation: effective < baseline.
        let mut bad = equal_bounds;
        bad.effective_guest_vcpus = 1;
        assert_eq!(
            bad.check_invariants(),
            Err("EffectiveGuestVcpusWithinBounds")
        );
        assert_eq!(
            CpuBurstAccountingFsm::check_invariants(&bad),
            Err("EffectiveGuestVcpusWithinBounds")
        );

        // Violation: effective > MAX_BURST_VCPUS.
        let mut bad = max_bounds;
        bad.effective_guest_vcpus = MAX_BURST_VCPUS + 1;
        assert_eq!(
            bad.check_invariants(),
            Err("EffectiveGuestVcpusWithinBounds")
        );
        assert_eq!(
            CpuBurstAccountingFsm::check_invariants(&bad),
            Err("EffectiveGuestVcpusWithinBounds")
        );

        // Violation: current cgroup usage exceeds cumulative billed.
        let mut bad = equal_bounds;
        bad.last_cgroup_usage_usec = 501;
        assert_eq!(
            bad.check_invariants(),
            Err("CumulativeBilledCoversCurrentCgroup")
        );
        assert_eq!(
            CpuBurstAccountingFsm::check_invariants(&bad),
            Err("CumulativeBilledCoversCurrentCgroup")
        );

        // Violation: detached with non-zero active cgroup usage.
        let mut bad = max_bounds;
        bad.last_cgroup_usage_usec = 1;
        assert_eq!(
            bad.check_invariants(),
            Err("DetachedHasZeroActiveCgroupUsage")
        );
        assert_eq!(
            CpuBurstAccountingFsm::check_invariants(&bad),
            Err("DetachedHasZeroActiveCgroupUsage")
        );
    }

    #[test]
    fn accounting_fsm_step_emits_deltas_only_when_strictly_positive() {
        let resolved = resolve_cpu_burst(1, None, Some(4), Some(32)).expect("valid burst");
        let s0 = CpuBurstAccountingState::new(resolved);

        // Attach from Detached -> Attached, Noop.
        let o1 = CpuBurstAccountingFsm::step(&s0, &CpuBurstAccountingEvent::AttachCgroup)
            .expect("attach");
        assert_eq!(o1.state.phase, CpuBurstAccountingPhase::Attached);
        assert_eq!(o1.effects, vec![CpuBurstAccountingEffect::Noop]);

        // SampleUsage delta > 0 emits delta; delta == 0 (equal or regressed) emits Noop.
        let o2 = CpuBurstAccountingFsm::step(
            &o1.state,
            &CpuBurstAccountingEvent::SampleUsage {
                cgroup_usage_usec: 1_000,
            },
        )
        .expect("sample positive");
        assert_eq!(o2.state.last_cgroup_usage_usec, 1_000);
        assert_eq!(o2.state.cumulative_billed_usec, 1_000);
        assert_eq!(
            o2.effects,
            vec![CpuBurstAccountingEffect::EmitConsumedCpuDelta { delta_usec: 1_000 }]
        );

        let o3 = CpuBurstAccountingFsm::step(
            &o2.state,
            &CpuBurstAccountingEvent::SampleUsage {
                cgroup_usage_usec: 1_000,
            },
        )
        .expect("sample zero delta");
        assert_eq!(o3.state.cumulative_billed_usec, 1_000);
        assert_eq!(o3.effects, vec![CpuBurstAccountingEffect::Noop]);

        let o3b = CpuBurstAccountingFsm::step(
            &o3.state,
            &CpuBurstAccountingEvent::SampleUsage {
                cgroup_usage_usec: 400,
            },
        )
        .expect("sample regressed");
        assert_eq!(o3b.state.last_cgroup_usage_usec, 1_000);
        assert_eq!(o3b.state.cumulative_billed_usec, 1_000);
        assert_eq!(o3b.effects, vec![CpuBurstAccountingEffect::Noop]);

        // PauseEvict with delta > 0 emits delta and resets last_cgroup_usage_usec.
        let o4 = CpuBurstAccountingFsm::step(
            &o3b.state,
            &CpuBurstAccountingEvent::PauseEvict {
                final_cgroup_usage_usec: 1_600,
            },
        )
        .expect("pause positive");
        assert_eq!(o4.state.phase, CpuBurstAccountingPhase::Detached);
        assert_eq!(o4.state.last_cgroup_usage_usec, 0);
        assert_eq!(o4.state.cumulative_billed_usec, 1_600);
        assert_eq!(
            o4.effects,
            vec![CpuBurstAccountingEffect::EmitConsumedCpuDelta { delta_usec: 600 }]
        );

        // Re-attach and PauseEvict with delta == 0 emits Noop.
        let o5 = CpuBurstAccountingFsm::step(&o4.state, &CpuBurstAccountingEvent::AttachCgroup)
            .expect("reattach");
        let o6 = CpuBurstAccountingFsm::step(
            &o5.state,
            &CpuBurstAccountingEvent::PauseEvict {
                final_cgroup_usage_usec: 0,
            },
        )
        .expect("pause zero delta");
        assert_eq!(o6.state.phase, CpuBurstAccountingPhase::Detached);
        assert_eq!(o6.state.cumulative_billed_usec, 1_600);
        assert_eq!(o6.effects, vec![CpuBurstAccountingEffect::Noop]);

        // Re-attach and Destroy with delta > 0 emits delta and terminates.
        let o7 = CpuBurstAccountingFsm::step(&o6.state, &CpuBurstAccountingEvent::AttachCgroup)
            .expect("reattach 2");
        let o8 = CpuBurstAccountingFsm::step(
            &o7.state,
            &CpuBurstAccountingEvent::Destroy {
                final_cgroup_usage_usec: 250,
            },
        )
        .expect("destroy positive");
        assert_eq!(o8.state.phase, CpuBurstAccountingPhase::Terminated);
        assert_eq!(o8.state.cumulative_billed_usec, 1_850);
        assert_eq!(
            o8.effects,
            vec![CpuBurstAccountingEffect::EmitConsumedCpuDelta { delta_usec: 250 }]
        );

        // Attached Destroy with delta == 0 emits Noop.
        let o9 = CpuBurstAccountingFsm::step(
            &o7.state,
            &CpuBurstAccountingEvent::Destroy {
                final_cgroup_usage_usec: 0,
            },
        )
        .expect("destroy zero delta");
        assert_eq!(o9.state.phase, CpuBurstAccountingPhase::Terminated);
        assert_eq!(o9.state.cumulative_billed_usec, 1_600);
        assert_eq!(o9.effects, vec![CpuBurstAccountingEffect::Noop]);

        // Detached Destroy does not double-bill.
        let o10 = CpuBurstAccountingFsm::step(
            &o6.state,
            &CpuBurstAccountingEvent::Destroy {
                final_cgroup_usage_usec: 999,
            },
        )
        .expect("destroy detached");
        assert_eq!(o10.state.phase, CpuBurstAccountingPhase::Terminated);
        assert_eq!(o10.state.cumulative_billed_usec, 1_600);
        assert_eq!(o10.effects, vec![CpuBurstAccountingEffect::Noop]);
    }

    #[test]
    fn cpu_burst_accounting_fsm_exhaustive_bfs_verify() {
        let resolved = resolve_cpu_burst(1, None, Some(4), Some(32)).expect("valid burst");
        let init = CpuBurstAccountingState::new(resolved);
        let events = [
            CpuBurstAccountingEvent::AttachCgroup,
            CpuBurstAccountingEvent::SampleUsage {
                cgroup_usage_usec: 1_000,
            },
            CpuBurstAccountingEvent::SampleUsage {
                cgroup_usage_usec: 2_500,
            },
            CpuBurstAccountingEvent::PauseEvict {
                final_cgroup_usage_usec: 3_000,
            },
            CpuBurstAccountingEvent::Destroy {
                final_cgroup_usage_usec: 4_000,
            },
        ];
        let result = bfs_verify::<CpuBurstAccountingFsm, _>(
            init,
            |state| {
                if state.cumulative_billed_usec >= 12_000 {
                    vec![CpuBurstAccountingEvent::Destroy {
                        final_cgroup_usage_usec: state.last_cgroup_usage_usec,
                    }]
                } else {
                    events.to_vec()
                }
            },
            64,
        )
        .expect("exhaustive BFS must uphold all cpu burst accounting invariants");
        assert!(result.states_explored >= 6);
    }
}
