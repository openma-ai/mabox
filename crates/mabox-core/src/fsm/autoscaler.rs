//! Pure Sans-I/O bounded autoscaler hysteresis & backoff policy FSM
//! (Issue #145 Phase 3, `INV-S42`, `INV-L29`).
//!
//! Enforces three structural anti-oscillation and anti-runaway invariants:
//! 1. **Post-termination utilization hysteresis**: scale-down never terminates
//!    an idle worker if remaining fleet utilization would reach or exceed
//!    `scale_up_utilization_pct - scale_down_hysteresis_pct`.
//! 2. **Oversized sandbox guard**: a pending sandbox exceeding a single unit
//!    worker's `(node_vcpu, node_memory_mib, node_gpus)` never triggers runaway
//!    scale-up to `max_nodes`.
//! 3. **Pressure surplus guard**: physical host pressure triggers proactive
//!    scale-up strictly when `empty_cool_nodes < pressure_count`.

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Default proactive scale-up utilization watermark percentage (`80%`).
pub const DEFAULT_SCALE_UP_UTILIZATION_PCT: u8 = 80;
/// Default scale-down hysteresis band percentage (`15%`, yielding a `65%`
/// post-termination ceiling when `scale_up_utilization_pct == 80`).
pub const DEFAULT_SCALE_DOWN_HYSTERESIS_PCT: u8 = 15;
/// Maximum allowed percentage value (`100%`).
pub const MAX_SCALE_PCT: u8 = 100;

/// Validated bounded configuration subset for autoscaler hysteresis decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AutoscalerHysteresisConfig {
    pub min_nodes: usize,
    pub max_nodes: usize,
    pub node_vcpu: u32,
    pub node_memory_mib: u64,
    #[serde(default = "default_scale_up_utilization_pct")]
    pub scale_up_utilization_pct: u8,
    #[serde(default = "default_scale_down_hysteresis_pct")]
    pub scale_down_hysteresis_pct: u8,
    #[serde(default = "default_host_watermark_pct")]
    pub max_host_memory_used_pct: u8,
    #[serde(default = "default_host_watermark_pct")]
    pub max_host_cpu_used_pct: u8,
}

const fn default_scale_up_utilization_pct() -> u8 {
    DEFAULT_SCALE_UP_UTILIZATION_PCT
}

const fn default_scale_down_hysteresis_pct() -> u8 {
    DEFAULT_SCALE_DOWN_HYSTERESIS_PCT
}

const fn default_host_watermark_pct() -> u8 {
    DEFAULT_SCALE_UP_UTILIZATION_PCT
}

impl Default for AutoscalerHysteresisConfig {
    fn default() -> Self {
        Self {
            min_nodes: 0,
            max_nodes: 16,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            scale_up_utilization_pct: DEFAULT_SCALE_UP_UTILIZATION_PCT,
            scale_down_hysteresis_pct: DEFAULT_SCALE_DOWN_HYSTERESIS_PCT,
            max_host_memory_used_pct: DEFAULT_SCALE_UP_UTILIZATION_PCT,
            max_host_cpu_used_pct: DEFAULT_SCALE_UP_UTILIZATION_PCT,
        }
    }
}

impl AutoscalerHysteresisConfig {
    /// Validates cross-field autoscaler bounds fail-closed.
    ///
    /// # Errors
    ///
    /// Returns a static diagnostic message when any watermark, hysteresis band,
    /// node count range, or unit worker capacity is invalid.
    pub const fn validate(&self) -> Result<(), &'static str> {
        if self.max_nodes < self.min_nodes {
            return Err("max_nodes must be >= min_nodes");
        }
        if self.node_vcpu == 0 {
            return Err("node_vcpu must be >= 1");
        }
        if self.node_memory_mib == 0 {
            return Err("node_memory_mib must be >= 1");
        }
        if self.scale_up_utilization_pct > MAX_SCALE_PCT {
            return Err("scale_up_utilization_pct must be <= 100");
        }
        if self.scale_down_hysteresis_pct > MAX_SCALE_PCT {
            return Err("scale_down_hysteresis_pct must be <= 100");
        }
        if self.scale_up_utilization_pct > 0
            && self.scale_down_hysteresis_pct >= self.scale_up_utilization_pct
        {
            return Err("scale_down_hysteresis_pct must be < scale_up_utilization_pct");
        }
        if self.max_host_memory_used_pct > MAX_SCALE_PCT {
            return Err("max_host_memory_used_pct must be <= 100");
        }
        if self.max_host_cpu_used_pct > MAX_SCALE_PCT {
            return Err("max_host_cpu_used_pct must be <= 100");
        }
        Ok(())
    }
}

/// Returns the strict upper-bound utilization percentage (`scale_up - hysteresis`)
/// that post-termination fleet utilization must remain strictly below to allow
/// idle scale-down without oscillating back into watermark scale-up.
#[must_use]
pub const fn scale_down_utilization_ceiling_pct(
    scale_up_utilization_pct: u8,
    scale_down_hysteresis_pct: u8,
) -> u8 {
    scale_up_utilization_pct.saturating_sub(scale_down_hysteresis_pct)
}

/// Returns `true` iff terminating one idle worker leaves fleet utilization
/// strictly below `scale_up_utilization_pct - scale_down_hysteresis_pct`.
///
/// Uses exact `u128` cross-multiplication (`allocated * 100 < post_capacity * ceiling`)
/// to avoid integer-division truncation ambiguity.
#[must_use]
pub const fn is_post_scale_down_utilization_safe(
    allocated: u64,
    post_capacity: u64,
    scale_up_utilization_pct: u8,
    scale_down_hysteresis_pct: u8,
) -> bool {
    if scale_up_utilization_pct == 0 || allocated == 0 {
        return true;
    }
    if post_capacity == 0 {
        return false;
    }
    let ceiling =
        scale_down_utilization_ceiling_pct(scale_up_utilization_pct, scale_down_hysteresis_pct)
            as u128;
    (allocated as u128) * 100 < (post_capacity as u128) * ceiling
}

/// Returns `true` iff a single fresh unit worker VM can fit a sandbox with
/// `(need_cpu, need_mem_mib, need_gpus)`. Oversized sandboxes return `false`
/// so they never trigger runaway scale-up to `max_nodes`.
#[must_use]
pub const fn is_sandbox_schedulable_on_unit_node(
    need_cpu: u32,
    need_mem_mib: u64,
    need_gpus: u32,
    unit_vcpu: u32,
    unit_mem_mib: u64,
    unit_gpus: u32,
) -> bool {
    need_cpu <= unit_vcpu && need_mem_mib <= unit_mem_mib && need_gpus <= unit_gpus
}

/// Returns `true` iff live physical host pressure warrants provisioning one
/// additional worker (`empty_cool_nodes < pressure_count`).
#[must_use]
pub const fn pressure_requires_scale_up(pressure_count: usize, empty_cool_nodes: usize) -> bool {
    empty_cool_nodes < pressure_count
}

/// Computes bounded deterministic jittered exponential backoff in milliseconds.
///
/// Doubles `base_ms` up to `2^10` capped at `max_ms`, then adds deterministic
/// `[0, clamped / 4]` jitter seeded by `jitter_seed` while staying `<= max_ms`.
#[must_use]
pub fn compute_jittered_backoff_ms(
    base_ms: u64,
    max_ms: u64,
    consecutive_errors: u32,
    jitter_seed: u64,
) -> u64 {
    let base = base_ms.max(1);
    let cap = max_ms.max(base);
    let shift = consecutive_errors.min(10);
    let clamped = base.saturating_mul(1_u64 << shift).min(cap);
    let jitter_span = clamped / 4;
    let jitter = if jitter_span == 0 {
        0
    } else {
        jitter_seed % (jitter_span + 1)
    };
    clamped.saturating_add(jitter).min(cap)
}

/// Pure Sans-I/O state mirroring `formal/ilvm/autoscaler_hysteresis.ilvm`
/// (`INV-S42`, `INV-L29`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AutoscalerHysteresisState {
    pub nodes: u64,
    pub min_nodes: u64,
    pub max_nodes: u64,
    pub unit_capacity: u64,
    pub allocated_units: u64,
    pub pending_fit: bool,
    pub oversized_pending: bool,
    pub pressured_nodes: u64,
    pub empty_cool_nodes: u64,
    pub scale_up_utilization_pct: u8,
    pub scale_down_hysteresis_pct: u8,
    pub scale_up_in_flight: bool,
    pub scale_down_in_flight: bool,
}

impl AutoscalerHysteresisState {
    /// Creates an initial steady cluster state.
    #[must_use]
    pub const fn new(
        min_nodes: u64,
        max_nodes: u64,
        unit_capacity: u64,
        scale_up_utilization_pct: u8,
        scale_down_hysteresis_pct: u8,
    ) -> Self {
        Self {
            nodes: min_nodes,
            min_nodes,
            max_nodes,
            unit_capacity,
            allocated_units: 0,
            pending_fit: false,
            oversized_pending: false,
            pressured_nodes: 0,
            empty_cool_nodes: min_nodes,
            scale_up_utilization_pct,
            scale_down_hysteresis_pct,
            scale_up_in_flight: false,
            scale_down_in_flight: false,
        }
    }

    /// Returns `true` when either a scale-up or scale-down RPC is in flight.
    #[must_use]
    pub const fn is_scaling_in_flight(&self) -> bool {
        self.scale_up_in_flight || self.scale_down_in_flight
    }

    /// Returns whether scale-up is currently eligible under bounded rules.
    #[must_use]
    pub const fn can_scale_up(&self) -> bool {
        if self.is_scaling_in_flight() || self.nodes >= self.max_nodes {
            return false;
        }
        let fleet_cap = self.nodes.saturating_mul(self.unit_capacity);
        let fit_deficit = self.pending_fit && self.allocated_units >= fleet_cap;
        let watermark_hit = self.allocated_units > 0
            && self.scale_up_utilization_pct > 0
            && (self.allocated_units as u128) * 100
                >= (fleet_cap as u128) * (self.scale_up_utilization_pct as u128);
        let pressure_hit = self.empty_cool_nodes < self.pressured_nodes;
        fit_deficit || watermark_hit || pressure_hit
    }

    /// Returns whether scale-down is currently eligible under hysteresis rules.
    #[must_use]
    pub const fn can_scale_down(&self) -> bool {
        if self.is_scaling_in_flight()
            || self.pending_fit
            || self.pressured_nodes > 0
            || self.nodes <= self.min_nodes
            || self.empty_cool_nodes == 0
        {
            return false;
        }
        let post_cap = (self.nodes - 1).saturating_mul(self.unit_capacity);
        is_post_scale_down_utilization_safe(
            self.allocated_units,
            post_cap,
            self.scale_up_utilization_pct,
            self.scale_down_hysteresis_pct,
        )
    }
}

/// Events processed by [`AutoscalerHysteresisFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AutoscalerHysteresisEvent {
    PendingFitArrive,
    OversizedPendingArrive,
    ClearOversized,
    PlaceOneUnit,
    ReleaseOneUnit,
    HostPressureRise,
    HostPressureClear,
    BeginScaleUp,
    FinishScaleUp { applied: bool },
    BeginScaleDown,
    FinishScaleDown { applied: bool },
}

/// Side-effect intentions emitted by [`AutoscalerHysteresisFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AutoscalerHysteresisEffect {
    ProvisionNode,
    TerminateNode,
}

/// Pure Sans-I/O autoscaler hysteresis FSM (`INV-S42`, `INV-L29`).
pub struct AutoscalerHysteresisFsm;

impl PureStateMachine for AutoscalerHysteresisFsm {
    type State = AutoscalerHysteresisState;
    type Event = AutoscalerHysteresisEvent;
    type Effect = AutoscalerHysteresisEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            AutoscalerHysteresisEvent::PendingFitArrive => {
                if next.pending_fit || next.is_scaling_in_flight() {
                    return Err("pending_fit_arrive_rejected");
                }
                next.pending_fit = true;
            }
            AutoscalerHysteresisEvent::OversizedPendingArrive => {
                if next.oversized_pending || next.is_scaling_in_flight() {
                    return Err("oversized_arrive_rejected");
                }
                next.oversized_pending = true;
            }
            AutoscalerHysteresisEvent::ClearOversized => {
                if !next.oversized_pending || next.is_scaling_in_flight() {
                    return Err("clear_oversized_rejected");
                }
                next.oversized_pending = false;
            }
            AutoscalerHysteresisEvent::PlaceOneUnit => {
                let fleet_cap = next.nodes.saturating_mul(next.unit_capacity);
                if !next.pending_fit
                    || next.is_scaling_in_flight()
                    || next.allocated_units >= fleet_cap
                {
                    return Err("place_one_unit_rejected");
                }
                next.pending_fit = false;
                next.allocated_units += 1;
                next.empty_cool_nodes = next.empty_cool_nodes.saturating_sub(1);
            }
            AutoscalerHysteresisEvent::ReleaseOneUnit => {
                if next.is_scaling_in_flight() || next.allocated_units == 0 {
                    return Err("release_one_unit_rejected");
                }
                next.allocated_units -= 1;
                let max_empty = next.nodes.saturating_sub(next.pressured_nodes);
                next.empty_cool_nodes = next.empty_cool_nodes.saturating_add(1).min(max_empty);
            }
            AutoscalerHysteresisEvent::HostPressureRise => {
                if next.is_scaling_in_flight()
                    || next.pressured_nodes >= 1
                    || next.allocated_units == 0
                {
                    return Err("host_pressure_rise_rejected");
                }
                next.pressured_nodes += 1;
                let max_empty = next.nodes.saturating_sub(next.pressured_nodes);
                next.empty_cool_nodes = next.empty_cool_nodes.min(max_empty);
            }
            AutoscalerHysteresisEvent::HostPressureClear => {
                if next.is_scaling_in_flight() || next.pressured_nodes == 0 {
                    return Err("host_pressure_clear_rejected");
                }
                next.pressured_nodes -= 1;
            }
            AutoscalerHysteresisEvent::BeginScaleUp => {
                if !next.can_scale_up() {
                    return Err("begin_scale_up_rejected");
                }
                next.scale_up_in_flight = true;
                effects.push(AutoscalerHysteresisEffect::ProvisionNode);
            }
            AutoscalerHysteresisEvent::FinishScaleUp { applied } => {
                if !next.scale_up_in_flight {
                    return Err("finish_scale_up_rejected");
                }
                next.scale_up_in_flight = false;
                if applied {
                    next.nodes += 1;
                    next.empty_cool_nodes += 1;
                }
            }
            AutoscalerHysteresisEvent::BeginScaleDown => {
                if !next.can_scale_down() {
                    return Err("begin_scale_down_rejected");
                }
                next.scale_down_in_flight = true;
                effects.push(AutoscalerHysteresisEffect::TerminateNode);
            }
            AutoscalerHysteresisEvent::FinishScaleDown { applied } => {
                if !next.scale_down_in_flight {
                    return Err("finish_scale_down_rejected");
                }
                next.scale_down_in_flight = false;
                if applied {
                    next.nodes -= 1;
                    next.empty_cool_nodes = next.empty_cool_nodes.saturating_sub(1);
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.nodes < state.min_nodes || state.nodes > state.max_nodes {
            return Err("nodes out of bounds");
        }
        if state.scale_up_in_flight && state.scale_down_in_flight {
            return Err("scale_up_in_flight and scale_down_in_flight simultaneously");
        }
        let fleet_cap = state.nodes.saturating_mul(state.unit_capacity);
        if state.allocated_units > fleet_cap {
            return Err("allocated_units exceeds fleet capacity");
        }
        if state.empty_cool_nodes > state.nodes || state.pressured_nodes > state.nodes {
            return Err("empty_cool_nodes or pressured_nodes exceeds nodes");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn autoscaler_hysteresis_config_validates_all_bounds() {
        let valid = AutoscalerHysteresisConfig::default();
        assert_eq!(valid.validate(), Ok(()));

        assert_eq!(
            default_scale_up_utilization_pct(),
            DEFAULT_SCALE_UP_UTILIZATION_PCT
        );
        assert_eq!(
            default_scale_down_hysteresis_pct(),
            DEFAULT_SCALE_DOWN_HYSTERESIS_PCT
        );
        assert_eq!(
            default_host_watermark_pct(),
            DEFAULT_SCALE_UP_UTILIZATION_PCT
        );

        let mut bad = valid;
        bad.min_nodes = 4;
        bad.max_nodes = 3;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.min_nodes = 4;
        bad.max_nodes = 4;
        assert_eq!(bad.validate(), Ok(()));

        let mut bad = valid;
        bad.node_vcpu = 0;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.node_memory_mib = 0;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.scale_up_utilization_pct = 101;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.scale_up_utilization_pct = 100;
        bad.scale_down_hysteresis_pct = 99;
        assert_eq!(bad.validate(), Ok(()));

        let mut bad = valid;
        bad.scale_down_hysteresis_pct = 101;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.scale_up_utilization_pct = 0;
        bad.scale_down_hysteresis_pct = 100;
        assert_eq!(bad.validate(), Ok(()));

        let mut bad = valid;
        bad.scale_up_utilization_pct = 0;
        bad.scale_down_hysteresis_pct = 101;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.scale_up_utilization_pct = 0;
        bad.scale_down_hysteresis_pct = 15;
        assert_eq!(bad.validate(), Ok(()));

        let mut bad = valid;
        bad.scale_up_utilization_pct = 80;
        bad.scale_down_hysteresis_pct = 80;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.max_host_memory_used_pct = 101;
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.max_host_memory_used_pct = 100;
        bad.max_host_cpu_used_pct = 100;
        assert_eq!(bad.validate(), Ok(()));

        let mut bad = valid;
        bad.max_host_cpu_used_pct = 101;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn scale_down_hysteresis_exact_boundary_prevents_oscillation() {
        assert_eq!(scale_down_utilization_ceiling_pct(80, 15), 65);
        assert_eq!(scale_down_utilization_ceiling_pct(10, 20), 0);

        // Disabled watermark or zero active allocation always allows scale-down.
        assert!(is_post_scale_down_utilization_safe(8, 0, 0, 15));
        assert!(is_post_scale_down_utilization_safe(0, 0, 80, 15));

        // Active workload with zero post-termination capacity is rejected.
        assert!(!is_post_scale_down_utilization_safe(1, 0, 80, 15));

        // Exact boundary: 65 / 100 == 65% ceiling -> NOT strictly below -> rejected.
        assert!(!is_post_scale_down_utilization_safe(65, 100, 80, 15));
        // 64 / 100 == 64% < 65% ceiling -> allowed.
        assert!(is_post_scale_down_utilization_safe(64, 100, 80, 15));
    }

    #[test]
    fn oversized_and_pressure_guards_enforce_exact_boundaries() {
        assert!(is_sandbox_schedulable_on_unit_node(
            8, 16_384, 1, 8, 16_384, 1
        ));
        assert!(!is_sandbox_schedulable_on_unit_node(
            9, 16_384, 1, 8, 16_384, 1
        ));
        assert!(!is_sandbox_schedulable_on_unit_node(
            8, 16_385, 1, 8, 16_384, 1
        ));
        assert!(!is_sandbox_schedulable_on_unit_node(
            8, 16_384, 2, 8, 16_384, 1
        ));

        assert!(!pressure_requires_scale_up(0, 0));
        assert!(pressure_requires_scale_up(1, 0));
        assert!(!pressure_requires_scale_up(1, 1));
        assert!(pressure_requires_scale_up(2, 1));
        assert!(!pressure_requires_scale_up(2, 2));
    }

    #[test]
    fn jittered_backoff_is_bounded_monotone_and_handles_extremes() {
        // Zero base and smaller max clamp to 1.
        assert_eq!(compute_jittered_backoff_ms(0, 0, 0, 99), 1);
        assert_eq!(compute_jittered_backoff_ms(100, 50, 0, 99), 100);

        // Exponential growth with exact cap and jitter within [clamped, min(cap, clamped + clamped/4)].
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 0, 0), 100);
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 0, 3), 103);
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 0, 25), 125);
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 0, 26), 100);
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 1, 0), 200);
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 1, 50), 250);
        assert_eq!(compute_jittered_backoff_ms(100, 10_000, 2, 0), 400);
        assert_eq!(compute_jittered_backoff_ms(3, 3, 0, 7), 3);

        // Shift cap at 10 (2^10 = 1024) vs > 10.
        assert_eq!(compute_jittered_backoff_ms(10, 1_000_000, 10, 0), 10_240);
        assert_eq!(compute_jittered_backoff_ms(10, 1_000_000, 11, 0), 10_240);
        assert_eq!(compute_jittered_backoff_ms(10, 1_000_000, 9, 0), 5_120);

        // Jitter never exceeds max_ms cap.
        assert_eq!(compute_jittered_backoff_ms(100, 110, 0, 25), 110);
        assert_eq!(compute_jittered_backoff_ms(100, 150, 5, 10), 150);

        // Extreme overflow safety.
        assert_eq!(
            compute_jittered_backoff_ms(u64::MAX, u64::MAX, 20, 7),
            u64::MAX
        );
    }

    #[test]
    fn autoscaler_hysteresis_fsm_exhaustive_bfs_and_anti_vacuity() {
        let initial = AutoscalerHysteresisState::new(1, 2, 2, 100, 50);
        let events = [
            AutoscalerHysteresisEvent::PendingFitArrive,
            AutoscalerHysteresisEvent::OversizedPendingArrive,
            AutoscalerHysteresisEvent::ClearOversized,
            AutoscalerHysteresisEvent::PlaceOneUnit,
            AutoscalerHysteresisEvent::ReleaseOneUnit,
            AutoscalerHysteresisEvent::HostPressureRise,
            AutoscalerHysteresisEvent::HostPressureClear,
            AutoscalerHysteresisEvent::BeginScaleUp,
            AutoscalerHysteresisEvent::FinishScaleUp { applied: true },
            AutoscalerHysteresisEvent::FinishScaleUp { applied: false },
            AutoscalerHysteresisEvent::BeginScaleDown,
            AutoscalerHysteresisEvent::FinishScaleDown { applied: true },
            AutoscalerHysteresisEvent::FinishScaleDown { applied: false },
        ];
        let stats = bfs_verify::<AutoscalerHysteresisFsm, _>(initial, |_| events.to_vec(), 10_000)
            .expect("exhaustive BFS must uphold all INV-S42 invariants");
        assert!(stats.states_explored >= 100);

        // Oversized pending alone NEVER allows scale-up.
        let s_over = AutoscalerHysteresisFsm::step(
            &initial,
            &AutoscalerHysteresisEvent::OversizedPendingArrive,
        )
        .expect("oversized arrive")
        .state;
        assert!(!s_over.can_scale_up());
        assert!(
            AutoscalerHysteresisFsm::step(&s_over, &AutoscalerHysteresisEvent::BeginScaleUp)
                .is_err()
        );

        // Negative anti-vacuity checks.
        let mut corrupt = initial;
        corrupt.nodes = 0;
        assert!(AutoscalerHysteresisFsm::check_invariants(&corrupt).is_err());

        let mut corrupt = initial;
        corrupt.nodes = 3;
        assert!(AutoscalerHysteresisFsm::check_invariants(&corrupt).is_err());

        let mut corrupt = initial;
        corrupt.scale_up_in_flight = true;
        corrupt.scale_down_in_flight = true;
        assert!(AutoscalerHysteresisFsm::check_invariants(&corrupt).is_err());

        let mut corrupt = initial;
        corrupt.allocated_units = 5;
        assert!(AutoscalerHysteresisFsm::check_invariants(&corrupt).is_err());

        let mut corrupt = initial;
        corrupt.empty_cool_nodes = 2;
        assert!(AutoscalerHysteresisFsm::check_invariants(&corrupt).is_err());

        let mut corrupt = initial;
        corrupt.pressured_nodes = 2;
        assert!(AutoscalerHysteresisFsm::check_invariants(&corrupt).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn autoscaler_hysteresis_fsm_exact_transitions_and_guards() {
        // Scale-from-zero with zero allocated units must NOT trigger watermark scale-up.
        let zero_nodes = AutoscalerHysteresisState::new(0, 2, 4, 80, 15);
        assert!(!zero_nodes.can_scale_up());

        // Test can_scale_up guards independently.
        let mut s = AutoscalerHysteresisState::new(1, 2, 4, 80, 15);
        assert!(!s.can_scale_up());
        assert!(!s.can_scale_down());

        // Fit deficit alone (with watermark disabled).
        s.scale_up_utilization_pct = 0;
        s.allocated_units = 4;
        s.pending_fit = true;
        assert!(s.can_scale_up());
        s.allocated_units = 3;
        assert!(!s.can_scale_up());

        // Watermark exact boundary: 80% of 4 is 3.2 -> 3/4=75% false, 4/4=100% true.
        s.scale_up_utilization_pct = 80;
        s.pending_fit = false;
        s.allocated_units = 3;
        assert!(!s.can_scale_up());
        s.allocated_units = 4;
        assert!(s.can_scale_up());
        s.scale_up_in_flight = true;
        assert!(!s.can_scale_up());
        s.scale_up_in_flight = false;
        s.scale_down_in_flight = true;
        assert!(!s.can_scale_up());
        s.scale_down_in_flight = false;
        s.nodes = 2;
        assert!(!s.can_scale_up());

        // Pressure hit: empty_cool_nodes < pressured_nodes.
        let mut p = AutoscalerHysteresisState::new(1, 3, 4, 0, 0);
        p.nodes = 2;
        p.allocated_units = 1;
        p.pressured_nodes = 1;
        p.empty_cool_nodes = 1;
        assert!(!p.can_scale_up());
        p.empty_cool_nodes = 0;
        assert!(p.can_scale_up());

        // Test can_scale_down guards independently.
        let mut d = AutoscalerHysteresisState::new(1, 3, 10, 80, 15);
        d.nodes = 2;
        d.empty_cool_nodes = 1;
        d.allocated_units = 6; // 6/10 = 60% < 65% ceiling -> allowed
        assert!(d.can_scale_down());
        d.allocated_units = 7; // 7/10 = 70% >= 65% -> blocked
        assert!(!d.can_scale_down());
        d.allocated_units = 6;
        d.pending_fit = true;
        assert!(!d.can_scale_down());
        d.pending_fit = false;
        d.pressured_nodes = 1;
        assert!(!d.can_scale_down());
        d.pressured_nodes = 0;
        d.empty_cool_nodes = 0;
        assert!(!d.can_scale_down());
        d.empty_cool_nodes = 1;
        d.scale_up_in_flight = true;
        assert!(!d.can_scale_down());
        d.scale_up_in_flight = false;
        d.scale_down_in_flight = true;
        assert!(!d.can_scale_down());
        d.scale_down_in_flight = false;
        d.nodes = 1;
        assert!(!d.can_scale_down());

        // Exact step() state transitions, effects, and rejection guards.
        let s0 = AutoscalerHysteresisState::new(1, 2, 2, 100, 50);
        assert!(
            AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::ClearOversized).is_err()
        );
        assert!(
            AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::ReleaseOneUnit).is_err()
        );
        assert!(
            AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::HostPressureRise)
                .is_err()
        );
        assert!(
            AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::HostPressureClear)
                .is_err()
        );
        assert!(
            AutoscalerHysteresisFsm::step(
                &s0,
                &AutoscalerHysteresisEvent::FinishScaleUp { applied: true }
            )
            .is_err()
        );
        assert!(
            AutoscalerHysteresisFsm::step(
                &s0,
                &AutoscalerHysteresisEvent::FinishScaleDown { applied: true }
            )
            .is_err()
        );
        assert!(
            AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::PlaceOneUnit).is_err()
        );

        let s_over =
            AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::OversizedPendingArrive)
                .expect("oversized")
                .state;
        assert!(s_over.oversized_pending);
        assert!(
            AutoscalerHysteresisFsm::step(
                &s_over,
                &AutoscalerHysteresisEvent::OversizedPendingArrive
            )
            .is_err()
        );
        let s_clr =
            AutoscalerHysteresisFsm::step(&s_over, &AutoscalerHysteresisEvent::ClearOversized)
                .expect("clear oversized")
                .state;
        assert!(!s_clr.oversized_pending);

        // Place 2 units on 1 node (100% full), then scale up -> finish (not applied) -> retry -> finish (applied).
        let s1 = AutoscalerHysteresisFsm::step(&s0, &AutoscalerHysteresisEvent::PendingFitArrive)
            .expect("p1")
            .state;
        assert!(
            AutoscalerHysteresisFsm::step(&s1, &AutoscalerHysteresisEvent::PendingFitArrive)
                .is_err()
        );
        let s2 = AutoscalerHysteresisFsm::step(&s1, &AutoscalerHysteresisEvent::PlaceOneUnit)
            .expect("u1")
            .state;
        assert_eq!(s2.allocated_units, 1);
        assert_eq!(s2.empty_cool_nodes, 0);

        let s3 = AutoscalerHysteresisFsm::step(&s2, &AutoscalerHysteresisEvent::PendingFitArrive)
            .expect("p2")
            .state;
        let s4 = AutoscalerHysteresisFsm::step(&s3, &AutoscalerHysteresisEvent::PlaceOneUnit)
            .expect("u2")
            .state;
        assert_eq!(s4.allocated_units, 2);

        // Pressure rise & clear.
        let pressured =
            AutoscalerHysteresisFsm::step(&s4, &AutoscalerHysteresisEvent::HostPressureRise)
                .expect("pr")
                .state;
        assert_eq!(pressured.pressured_nodes, 1);
        assert!(
            AutoscalerHysteresisFsm::step(&pressured, &AutoscalerHysteresisEvent::HostPressureRise)
                .is_err()
        );
        let cleared = AutoscalerHysteresisFsm::step(
            &pressured,
            &AutoscalerHysteresisEvent::HostPressureClear,
        )
        .expect("pc")
        .state;
        assert_eq!(cleared.pressured_nodes, 0);

        // BeginScaleUp emits ProvisionNode, rejects concurrent ops, handles applied=false and applied=true.
        let up_out =
            AutoscalerHysteresisFsm::step(&cleared, &AutoscalerHysteresisEvent::BeginScaleUp)
                .expect("begin up");
        assert_eq!(
            up_out.effects,
            vec![AutoscalerHysteresisEffect::ProvisionNode]
        );
        assert!(up_out.state.scale_up_in_flight);
        assert!(
            AutoscalerHysteresisFsm::step(
                &up_out.state,
                &AutoscalerHysteresisEvent::PendingFitArrive
            )
            .is_err()
        );
        let up_fail = AutoscalerHysteresisFsm::step(
            &up_out.state,
            &AutoscalerHysteresisEvent::FinishScaleUp { applied: false },
        )
        .expect("up fail")
        .state;
        assert_eq!(up_fail.nodes, 1);
        assert!(!up_fail.scale_up_in_flight);

        let up_ok = AutoscalerHysteresisFsm::step(
            &up_out.state,
            &AutoscalerHysteresisEvent::FinishScaleUp { applied: true },
        )
        .expect("up ok")
        .state;
        assert_eq!(up_ok.nodes, 2);
        assert_eq!(up_ok.empty_cool_nodes, 1);

        // Release both units so scale-down is allowed (0 < 50% ceiling).
        let rel1 =
            AutoscalerHysteresisFsm::step(&up_ok, &AutoscalerHysteresisEvent::ReleaseOneUnit)
                .expect("rel1")
                .state;
        assert_eq!(rel1.allocated_units, 1);
        assert_eq!(rel1.empty_cool_nodes, 2);
        let rel2 = AutoscalerHysteresisFsm::step(&rel1, &AutoscalerHysteresisEvent::ReleaseOneUnit)
            .expect("rel2")
            .state;
        assert_eq!(rel2.allocated_units, 0);
        assert_eq!(rel2.empty_cool_nodes, 2);

        // BeginScaleDown emits TerminateNode, handles applied=false and applied=true.
        let dn_out =
            AutoscalerHysteresisFsm::step(&rel2, &AutoscalerHysteresisEvent::BeginScaleDown)
                .expect("begin down");
        assert_eq!(
            dn_out.effects,
            vec![AutoscalerHysteresisEffect::TerminateNode]
        );
        assert!(dn_out.state.scale_down_in_flight);
        let dn_fail = AutoscalerHysteresisFsm::step(
            &dn_out.state,
            &AutoscalerHysteresisEvent::FinishScaleDown { applied: false },
        )
        .expect("dn fail")
        .state;
        assert_eq!(dn_fail.nodes, 2);
        assert_eq!(dn_fail.empty_cool_nodes, 2);
        // HostPressureRise clamps empty_cool_nodes to nodes - pressured_nodes when needed.
        let mut clamp_in = AutoscalerHysteresisState::new(1, 3, 2, 80, 15);
        clamp_in.nodes = 3;
        clamp_in.allocated_units = 1;
        clamp_in.empty_cool_nodes = 3;
        let clamp_out =
            AutoscalerHysteresisFsm::step(&clamp_in, &AutoscalerHysteresisEvent::HostPressureRise)
                .expect("clamp pressure")
                .state;
        assert_eq!(clamp_out.pressured_nodes, 1);
        assert_eq!(clamp_out.empty_cool_nodes, 2);

        // Ensure every non-Finish event is rejected while scaling is in flight.
        let mut inflight_down = clamp_out;
        inflight_down.scale_down_in_flight = true;
        inflight_down.oversized_pending = true;
        inflight_down.pending_fit = true;
        for ev in [
            AutoscalerHysteresisEvent::PendingFitArrive,
            AutoscalerHysteresisEvent::OversizedPendingArrive,
            AutoscalerHysteresisEvent::ClearOversized,
            AutoscalerHysteresisEvent::PlaceOneUnit,
            AutoscalerHysteresisEvent::ReleaseOneUnit,
            AutoscalerHysteresisEvent::HostPressureRise,
            AutoscalerHysteresisEvent::HostPressureClear,
        ] {
            assert!(
                AutoscalerHysteresisFsm::step(&inflight_down, &ev).is_err(),
                "{ev:?} must be rejected while scale_down_in_flight"
            );
        }

        let dn_ok = AutoscalerHysteresisFsm::step(
            &dn_out.state,
            &AutoscalerHysteresisEvent::FinishScaleDown { applied: true },
        )
        .expect("dn ok")
        .state;
        assert_eq!(dn_ok.nodes, 1);
        assert_eq!(dn_ok.empty_cool_nodes, 1);
    }
}
