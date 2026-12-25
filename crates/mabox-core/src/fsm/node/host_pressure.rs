//! Pure Sans-I/O Unified Host Pressure Hysteresis, Monotonic Memory Reserve,
//! Configurable `HostPressurePolicy`, and Bounded Jittered Backoff (`INV-S40`,
//! Issue #145).
//!
//! Eliminates:
//! 1. 84% <-> 85% host RAM/CPU jitter flapping advertised capacity between
//!    `2.0x` and `(0, 0)` (via integer EWMA smoothing + explicit hysteresis band).
//! 2. Non-monotonic `host_memory_reserve_mib` cliff (`total_mib = 513 -> 1 MiB`
//!    allocatable vs `512 -> 512 MiB` allocatable).
//! 3. One-way `virtio-balloon` / Apple VZ inflation ratchet (via strict
//!    cross-field ordering `balloon_deflate_mem_pct < soft_reclaim_mem_pct < hard_cordon_mem_pct`).
//! 4. Unbounded or zero-delay retry spins across worker poll & network pools.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Maximum safe CPU oversubscription multiplier accepted by [`HostPressurePolicy`].
pub const MAX_CPU_OVERCOMMIT_RATIO: f64 = 16.0;

/// Maximum safe memory oversubscription multiplier accepted by [`HostPressurePolicy`].
pub const MAX_MEMORY_OVERCOMMIT_RATIO: f64 = 8.0;

/// Default physical host RAM reserve (MiB) kept free for kernel and node-agent.
pub const DEFAULT_HOST_MEMORY_RESERVE_MIB: u64 = 512;

/// Default hysteresis release band (percentage points) preventing threshold flap.
pub const DEFAULT_PRESSURE_HYSTERESIS_PCT: u8 = 5;

/// Maximum configurable hysteresis band (percentage points).
pub const MAX_PRESSURE_HYSTERESIS_PCT: u8 = 25;

/// Default EWMA smoothing weight (`alpha` in `1..=100`, where `50` = 50% new sample).
pub const DEFAULT_PRESSURE_EWMA_ALPHA_PCT: u8 = 50;

/// Default minimum protected share (`%`) for each host `NVMe` cache domain so
/// cross-domain reclaim never wipe-ping-pongs peer caches.
pub const DEFAULT_NVME_DOMAIN_MIN_FLOOR_PCT: u8 = 15;

/// Maximum per-domain `NVMe` minimum floor (`%`) across 3 domains (`3 * 30 = 90 < 100`).
pub const MAX_NVME_DOMAIN_MIN_FLOOR_PCT: u8 = 30;

/// Unified, omitted-by-default (`#[serde(default)]`) node host pressure and
/// overcommit policy shared across Firecracker, `crun`, `gVisor`, and Apple VZ
/// (Issue #145).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostPressurePolicy {
    /// CPU oversubscription multiplier (`1.0..=16.0`).
    pub cpu_overcommit_ratio: f64,
    /// Memory oversubscription multiplier (`1.0..=8.0`).
    pub memory_overcommit_ratio: f64,
    /// Physical host RAM reserve in MiB (monotonically capped at `total_mib / 2`).
    pub host_memory_reserve_mib: u64,
    /// Physical RAM utilization (`%`, `0` = disabled) at or below which previously
    /// inflated balloons deflate back toward normal guest memory.
    pub balloon_deflate_mem_pct: u8,
    /// Soft physical RAM utilization (`%`, `0` = disabled) at or above which
    /// proactive balloon / cgroup reclaim fires.
    pub soft_reclaim_mem_pct: u8,
    /// Hard physical RAM utilization (`%`, `0` = disabled) at or above which
    /// new admissions fail closed and heartbeats soft-cordon capacity to `(0, 0)`.
    pub hard_cordon_mem_pct: u8,
    /// Hard physical CPU utilization (`%`, `0` = disabled) at or above which
    /// heartbeats soft-cordon capacity to `(0, 0)`.
    pub hard_cordon_cpu_pct: u8,
    /// Hysteresis release band (`0..=25` percentage points) required below an
    /// active watermark before releasing cordon/reclaim posture.
    pub pressure_hysteresis_pct: u8,
    /// Integer EWMA smoothing factor (`1..=100`, where `100` uses raw samples).
    pub ewma_alpha_pct: u8,
    /// Protected minimum `NVMe` cache floor per domain (`0..=30%`).
    pub nvme_domain_min_floor_pct: u8,
}

impl Default for HostPressurePolicy {
    fn default() -> Self {
        Self {
            cpu_overcommit_ratio: 1.0,
            memory_overcommit_ratio: 1.0,
            host_memory_reserve_mib: DEFAULT_HOST_MEMORY_RESERVE_MIB,
            balloon_deflate_mem_pct: 0,
            soft_reclaim_mem_pct: 0,
            hard_cordon_mem_pct: 0,
            hard_cordon_cpu_pct: 0,
            pressure_hysteresis_pct: DEFAULT_PRESSURE_HYSTERESIS_PCT,
            ewma_alpha_pct: DEFAULT_PRESSURE_EWMA_ALPHA_PCT,
            nvme_domain_min_floor_pct: DEFAULT_NVME_DOMAIN_MIN_FLOOR_PCT,
        }
    }
}

impl HostPressurePolicy {
    /// Validates every field bound and enforces strict cross-field threshold
    /// ordering (`balloon_deflate_mem_pct < soft_reclaim_mem_pct < hard_cordon_mem_pct`)
    /// so misconfigured or colliding watermarks fail closed at startup.
    ///
    /// # Errors
    ///
    /// Returns a descriptive validation error message on invalid or colliding fields.
    pub fn validate(&self) -> Result<(), String> {
        if !self.cpu_overcommit_ratio.is_finite()
            || self.cpu_overcommit_ratio < 1.0
            || self.cpu_overcommit_ratio > MAX_CPU_OVERCOMMIT_RATIO
        {
            return Err(format!(
                "cpu_overcommit_ratio ({}) must be finite and within 1.0..={MAX_CPU_OVERCOMMIT_RATIO}",
                self.cpu_overcommit_ratio
            ));
        }
        if !self.memory_overcommit_ratio.is_finite()
            || self.memory_overcommit_ratio < 1.0
            || self.memory_overcommit_ratio > MAX_MEMORY_OVERCOMMIT_RATIO
        {
            return Err(format!(
                "memory_overcommit_ratio ({}) must be finite and within 1.0..={MAX_MEMORY_OVERCOMMIT_RATIO}",
                self.memory_overcommit_ratio
            ));
        }
        if self.balloon_deflate_mem_pct > 99 {
            return Err(format!(
                "balloon_deflate_mem_pct ({}) must be <= 99",
                self.balloon_deflate_mem_pct
            ));
        }
        if self.soft_reclaim_mem_pct > 99 {
            return Err(format!(
                "soft_reclaim_mem_pct ({}) must be <= 99",
                self.soft_reclaim_mem_pct
            ));
        }
        if self.hard_cordon_mem_pct > 99 {
            return Err(format!(
                "hard_cordon_mem_pct ({}) must be <= 99",
                self.hard_cordon_mem_pct
            ));
        }
        if self.hard_cordon_cpu_pct > 99 {
            return Err(format!(
                "hard_cordon_cpu_pct ({}) must be <= 99",
                self.hard_cordon_cpu_pct
            ));
        }
        if self.pressure_hysteresis_pct > MAX_PRESSURE_HYSTERESIS_PCT {
            return Err(format!(
                "pressure_hysteresis_pct ({}) must be <= {MAX_PRESSURE_HYSTERESIS_PCT}",
                self.pressure_hysteresis_pct
            ));
        }
        if self.ewma_alpha_pct == 0 || self.ewma_alpha_pct > 100 {
            return Err(format!(
                "ewma_alpha_pct ({}) must be within 1..=100",
                self.ewma_alpha_pct
            ));
        }
        if self.nvme_domain_min_floor_pct > MAX_NVME_DOMAIN_MIN_FLOOR_PCT {
            return Err(format!(
                "nvme_domain_min_floor_pct ({}) must be <= {MAX_NVME_DOMAIN_MIN_FLOOR_PCT}",
                self.nvme_domain_min_floor_pct
            ));
        }
        if self.balloon_deflate_mem_pct > 0
            && self.soft_reclaim_mem_pct > 0
            && self.balloon_deflate_mem_pct >= self.soft_reclaim_mem_pct
        {
            return Err(format!(
                "balloon_deflate_mem_pct ({}) must be strictly less than soft_reclaim_mem_pct ({})",
                self.balloon_deflate_mem_pct, self.soft_reclaim_mem_pct
            ));
        }
        if self.balloon_deflate_mem_pct > 0
            && self.hard_cordon_mem_pct > 0
            && self.balloon_deflate_mem_pct >= self.hard_cordon_mem_pct
        {
            return Err(format!(
                "balloon_deflate_mem_pct ({}) must be strictly less than hard_cordon_mem_pct ({})",
                self.balloon_deflate_mem_pct, self.hard_cordon_mem_pct
            ));
        }
        if self.soft_reclaim_mem_pct > 0
            && self.hard_cordon_mem_pct > 0
            && self.soft_reclaim_mem_pct >= self.hard_cordon_mem_pct
        {
            return Err(format!(
                "soft_reclaim_mem_pct ({}) must be strictly less than hard_cordon_mem_pct ({})",
                self.soft_reclaim_mem_pct, self.hard_cordon_mem_pct
            ));
        }
        Ok(())
    }

    /// Returns a clamped finite CPU overcommit ratio strictly inside `1.0..=16.0`.
    #[must_use]
    pub fn clamped_cpu_ratio(&self) -> f64 {
        if self.cpu_overcommit_ratio.is_finite() {
            self.cpu_overcommit_ratio
                .clamp(1.0, MAX_CPU_OVERCOMMIT_RATIO)
        } else {
            1.0
        }
    }

    /// Returns a clamped finite memory overcommit ratio strictly inside `1.0..=8.0`.
    #[must_use]
    pub fn clamped_memory_ratio(&self) -> f64 {
        if self.memory_overcommit_ratio.is_finite() {
            self.memory_overcommit_ratio
                .clamp(1.0, MAX_MEMORY_OVERCOMMIT_RATIO)
        } else {
            1.0
        }
    }

    /// Returns the effective balloon deflation watermark (`%`), defaulting to
    /// `soft_reclaim_mem_pct.saturating_sub(pressure_hysteresis_pct.max(10))`
    /// when `soft_reclaim_mem_pct > 0` and `balloon_deflate_mem_pct == 0`.
    #[must_use]
    pub fn effective_balloon_deflate_pct(&self) -> u8 {
        if self.balloon_deflate_mem_pct > 0 {
            self.balloon_deflate_mem_pct
        } else if self.soft_reclaim_mem_pct > 0 {
            let band = self.pressure_hysteresis_pct.max(10);
            self.soft_reclaim_mem_pct.saturating_sub(band).max(1)
        } else {
            0
        }
    }
}

/// Computes a strictly monotonic physical host RAM reserve so allocatable RAM
/// (`total_mib - reserve`) NEVER drops as `total_mib` increases (fixing the
/// historical `total_mib = 513 -> 1 MiB` vs `512 -> 512 MiB` cliff).
#[must_use]
pub fn compute_host_memory_reserve_mib(total_mib: u64, configured_reserve_mib: u64) -> u64 {
    configured_reserve_mib.min(total_mib / 2)
}

/// Computes integer EWMA over `[0, 100]` percentages with rounding and clamping.
#[must_use]
pub fn update_ewma_pct(prev: Option<u8>, sample: u8, alpha_pct: u8) -> u8 {
    let clamped_sample = sample.min(100);
    let alpha = u16::from(alpha_pct.clamp(1, 100));
    match prev {
        None => clamped_sample,
        Some(prev_val) => {
            let p = u16::from(prev_val.min(100));
            let s = u16::from(clamped_sample);
            let weighted = alpha * s + (100 - alpha) * p + 50;
            u8::try_from((weighted / 100).min(100)).unwrap_or(100)
        }
    }
}

/// Pure deterministic jittered exponential backoff helper (ms), strictly
/// bounded within `floor..=ceil` with zero overflow under `0`, `u32::MAX`, or
/// `u64::MAX`.
///
/// Applies `+-25%` deterministic jitter derived from `jitter_seed` while
/// never returning `0` and never exceeding `max_ms.max(1)`.
#[must_use]
pub fn compute_jittered_backoff_ms(
    attempt: u32,
    base_ms: u64,
    max_ms: u64,
    jitter_seed: u64,
) -> u64 {
    let ceil = max_ms.max(1);
    let floor = base_ms.max(1).min(ceil);
    let shift = attempt.min(62);
    let exp = floor.saturating_mul(1_u64 << shift).min(ceil);
    // Deterministic 75%..=125% jitter factor using splitmix-style mixing.
    let mixed = jitter_seed
        .wrapping_add(u64::from(attempt))
        .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let pct = 75_u64 + (mixed % 51);
    let jittered = u128::from(exp).saturating_mul(u128::from(pct)) / 100;
    let bounded = u64::try_from(jittered).unwrap_or(ceil);
    bounded.clamp(floor, ceil)
}

/// Hysteresis-guarded host memory/CPU pressure posture action emitted on each sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HostPressureAction {
    /// No reclaim or deflation action required on this tick.
    Hold,
    /// Host RAM crossed soft watermark: inflate balloon / trigger bounded reclaim.
    ReclaimSoft,
    /// Host RAM dropped at or below deflate watermark while balloon was inflated:
    /// progressively deflate balloon back toward normal guest RAM.
    DeflateBalloon,
}

/// Explicit balloon / soft-reclaim hysteresis phase making illegal combinations
/// (such as active soft reclaim without inflated balloon) unrepresentable (`INV-S40`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BalloonReclaimPhase {
    /// Balloons are uninflated and host RAM is below soft reclaim watermark.
    #[default]
    Idle,
    /// Host RAM crossed soft reclaim watermark and balloons are inflated/reclaiming.
    InflatedReclaiming,
    /// Host RAM dropped below soft reclaim release band while balloons remain inflated
    /// awaiting relief below `balloon_deflate_mem_pct`.
    InflatedHolding,
}

/// Explicit hard-cordon posture across physical host memory and CPU watermarks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HardCordonPhase {
    #[default]
    Open,
    MemCordoned,
    CpuCordoned,
    BothCordoned,
}

impl HardCordonPhase {
    /// Returns `true` when physical host memory hard cordon is latched.
    #[must_use]
    pub const fn is_mem_cordoned(self) -> bool {
        matches!(self, Self::MemCordoned | Self::BothCordoned)
    }

    /// Returns `true` when physical host CPU hard cordon is latched.
    #[must_use]
    pub const fn is_cpu_cordoned(self) -> bool {
        matches!(self, Self::CpuCordoned | Self::BothCordoned)
    }

    /// Returns `true` when either memory or CPU hard cordon is latched.
    #[must_use]
    pub const fn is_cordoned(self) -> bool {
        !matches!(self, Self::Open)
    }

    #[must_use]
    const fn from_flags(mem: bool, cpu: bool) -> Self {
        match (mem, cpu) {
            (false, false) => Self::Open,
            (true, false) => Self::MemCordoned,
            (false, true) => Self::CpuCordoned,
            (true, true) => Self::BothCordoned,
        }
    }
}

/// Pure Sans-I/O host pressure EWMA + hysteresis controller state (`INV-S40`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HostPressureHysteresisState {
    pub smoothed_mem_pct: Option<u8>,
    pub smoothed_cpu_pct: Option<u8>,
    pub hard_cordon: HardCordonPhase,
    pub balloon_phase: BalloonReclaimPhase,
}

/// Pure threshold parameters extracted from [`HostPressurePolicy`] for
/// [`HostPressureHysteresisState::observe_sample`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HostPressureThresholds {
    pub balloon_deflate_mem_pct: u8,
    pub soft_reclaim_mem_pct: u8,
    pub hard_cordon_mem_pct: u8,
    pub hard_cordon_cpu_pct: u8,
    pub pressure_hysteresis_pct: u8,
    pub ewma_alpha_pct: u8,
}

impl From<HostPressurePolicy> for HostPressureThresholds {
    fn from(policy: HostPressurePolicy) -> Self {
        Self {
            balloon_deflate_mem_pct: policy.effective_balloon_deflate_pct(),
            soft_reclaim_mem_pct: policy.soft_reclaim_mem_pct,
            hard_cordon_mem_pct: policy.hard_cordon_mem_pct,
            hard_cordon_cpu_pct: policy.hard_cordon_cpu_pct,
            pressure_hysteresis_pct: policy
                .pressure_hysteresis_pct
                .min(MAX_PRESSURE_HYSTERESIS_PCT),
            ewma_alpha_pct: policy.ewma_alpha_pct.clamp(1, 100),
        }
    }
}

impl HostPressureHysteresisState {
    /// Creates an uncordoned, unsmoothed pressure hysteresis state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            smoothed_mem_pct: None,
            smoothed_cpu_pct: None,
            hard_cordon: HardCordonPhase::Open,
            balloon_phase: BalloonReclaimPhase::Idle,
        }
    }

    /// Returns `true` when either memory or CPU hard cordon is currently latched.
    #[must_use]
    pub const fn is_hard_cordoned(&self) -> bool {
        self.hard_cordon.is_cordoned()
    }

    /// Returns `true` when soft memory pressure reclaim posture is currently latched.
    #[must_use]
    pub const fn is_soft_reclaim_active(&self) -> bool {
        matches!(self.balloon_phase, BalloonReclaimPhase::InflatedReclaiming)
    }

    /// Returns `true` when balloons have been inflated and not yet fully deflated.
    #[must_use]
    pub const fn is_balloon_inflated(&self) -> bool {
        !matches!(self.balloon_phase, BalloonReclaimPhase::Idle)
    }

    /// Feeds one `(raw_mem_pct, raw_cpu_pct)` host utilization sample through
    /// integer EWMA smoothing and hysteresis bands, returning the action to run.
    pub fn observe_sample(
        &mut self,
        thresholds: HostPressureThresholds,
        raw_mem_pct: Option<u8>,
        raw_cpu_pct: Option<u8>,
    ) -> HostPressureAction {
        let hysteresis = thresholds
            .pressure_hysteresis_pct
            .min(MAX_PRESSURE_HYSTERESIS_PCT);
        let alpha = thresholds.ewma_alpha_pct.clamp(1, 100);
        let mut mem_cordoned = self.hard_cordon.is_mem_cordoned();
        let mut cpu_cordoned = self.hard_cordon.is_cpu_cordoned();

        if let Some(cpu) = raw_cpu_pct {
            let smoothed = update_ewma_pct(self.smoothed_cpu_pct, cpu, alpha);
            self.smoothed_cpu_pct = Some(smoothed);
            if thresholds.hard_cordon_cpu_pct == 0 {
                cpu_cordoned = false;
            } else if smoothed >= thresholds.hard_cordon_cpu_pct {
                cpu_cordoned = true;
            } else if smoothed <= thresholds.hard_cordon_cpu_pct.saturating_sub(hysteresis) {
                cpu_cordoned = false;
            }
        }

        let mut action = HostPressureAction::Hold;
        if let Some(mem) = raw_mem_pct {
            let smoothed = update_ewma_pct(self.smoothed_mem_pct, mem, alpha);
            self.smoothed_mem_pct = Some(smoothed);

            if thresholds.hard_cordon_mem_pct == 0 {
                mem_cordoned = false;
            } else if smoothed >= thresholds.hard_cordon_mem_pct {
                mem_cordoned = true;
            } else if smoothed <= thresholds.hard_cordon_mem_pct.saturating_sub(hysteresis) {
                mem_cordoned = false;
            }

            if thresholds.soft_reclaim_mem_pct == 0 {
                if self.balloon_phase == BalloonReclaimPhase::InflatedReclaiming {
                    self.balloon_phase = BalloonReclaimPhase::InflatedHolding;
                }
            } else if smoothed >= thresholds.soft_reclaim_mem_pct {
                self.balloon_phase = BalloonReclaimPhase::InflatedReclaiming;
                action = HostPressureAction::ReclaimSoft;
            } else if self.balloon_phase == BalloonReclaimPhase::InflatedReclaiming
                && smoothed > thresholds.soft_reclaim_mem_pct.saturating_sub(hysteresis)
            {
                // Inside hysteresis deadband: hold posture without flapping.
                action = HostPressureAction::Hold;
            } else {
                if self.balloon_phase == BalloonReclaimPhase::InflatedReclaiming {
                    self.balloon_phase = BalloonReclaimPhase::InflatedHolding;
                }
                if self.balloon_phase == BalloonReclaimPhase::InflatedHolding
                    && thresholds.balloon_deflate_mem_pct > 0
                    && smoothed <= thresholds.balloon_deflate_mem_pct
                {
                    action = HostPressureAction::DeflateBalloon;
                }
            }
        }
        self.hard_cordon = HardCordonPhase::from_flags(mem_cordoned, cpu_cordoned);
        action
    }

    /// Marks balloon deflation complete once all VMs have returned to their
    /// baseline memory target (`remaining_inflated == 0`).
    pub fn mark_balloon_deflated(&mut self) {
        if self.balloon_phase == BalloonReclaimPhase::InflatedHolding {
            self.balloon_phase = BalloonReclaimPhase::Idle;
        }
    }

    /// Verifies state invariants of [`HostPressureHysteresisState`].
    ///
    /// # Errors
    ///
    /// Returns the name of the violated invariant.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if let Some(mem) = self.smoothed_mem_pct
            && mem > 100
        {
            return Err("SmoothedMemWithinPercentBound");
        }
        if let Some(cpu) = self.smoothed_cpu_pct
            && cpu > 100
        {
            return Err("SmoothedCpuWithinPercentBound");
        }
        Ok(())
    }
}

/// Input event driving [`HostPressureHysteresisFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HostPressureEvent {
    Sample {
        thresholds: HostPressureThresholds,
        raw_mem_pct: Option<u8>,
        raw_cpu_pct: Option<u8>,
    },
    MarkBalloonDeflated,
}

/// Pure Sans-I/O host pressure hysteresis state machine.
pub struct HostPressureHysteresisFsm;

impl PureStateMachine for HostPressureHysteresisFsm {
    type State = HostPressureHysteresisState;
    type Event = HostPressureEvent;
    type Effect = HostPressureAction;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *event {
            HostPressureEvent::Sample {
                thresholds,
                raw_mem_pct,
                raw_cpu_pct,
            } => next.observe_sample(thresholds, raw_mem_pct, raw_cpu_pct),
            HostPressureEvent::MarkBalloonDeflated => {
                next.mark_balloon_deflated();
                HostPressureAction::Hold
            }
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
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_pressure_policy_validation_and_monotonic_reserve_boundaries() {
        // Default zero-config policy is valid.
        let def = HostPressurePolicy::default();
        assert!(def.validate().is_ok());
        assert_eq!(def.effective_balloon_deflate_pct(), 0);

        // Strict ordering valid: deflate (60) < soft (75) < hard (85).
        let valid = HostPressurePolicy {
            cpu_overcommit_ratio: 4.0,
            memory_overcommit_ratio: 2.0,
            balloon_deflate_mem_pct: 60,
            soft_reclaim_mem_pct: 75,
            hard_cordon_mem_pct: 85,
            hard_cordon_cpu_pct: 90,
            pressure_hysteresis_pct: 5,
            ewma_alpha_pct: 50,
            nvme_domain_min_floor_pct: 15,
            ..HostPressurePolicy::default()
        };
        assert!(valid.validate().is_ok());
        assert_eq!(valid.effective_balloon_deflate_pct(), 60);

        // Derived deflate watermark when omitted with soft_reclaim=75, hysteresis=5 -> 65.
        let derived = HostPressurePolicy {
            soft_reclaim_mem_pct: 75,
            hard_cordon_mem_pct: 85,
            ..HostPressurePolicy::default()
        };
        assert!(derived.validate().is_ok());
        assert_eq!(derived.effective_balloon_deflate_pct(), 65);

        // Reject NaN, Inf, < 1.0, and > upper clamps.
        for bad_cpu in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.5, 16.1] {
            let p = HostPressurePolicy {
                cpu_overcommit_ratio: bad_cpu,
                ..HostPressurePolicy::default()
            };
            assert!(p.validate().is_err(), "cpu={bad_cpu} must fail closed");
            assert!(p.clamped_cpu_ratio().is_finite());
            assert!(p.clamped_cpu_ratio() >= 1.0);
            assert!(p.clamped_cpu_ratio() <= MAX_CPU_OVERCOMMIT_RATIO);
        }
        for bad_mem in [f64::NAN, f64::INFINITY, 0.99, 8.1] {
            let p = HostPressurePolicy {
                memory_overcommit_ratio: bad_mem,
                ..HostPressurePolicy::default()
            };
            assert!(p.validate().is_err(), "mem={bad_mem} must fail closed");
            assert!(p.clamped_memory_ratio().is_finite());
            assert!(p.clamped_memory_ratio() >= 1.0);
            assert!(p.clamped_memory_ratio() <= MAX_MEMORY_OVERCOMMIT_RATIO);
        }

        // Reject colliding or inverted watermarks.
        assert!(
            HostPressurePolicy {
                balloon_deflate_mem_pct: 75,
                soft_reclaim_mem_pct: 75,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                balloon_deflate_mem_pct: 85,
                hard_cordon_mem_pct: 85,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                soft_reclaim_mem_pct: 85,
                hard_cordon_mem_pct: 85,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                balloon_deflate_mem_pct: 100,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                soft_reclaim_mem_pct: 100,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                hard_cordon_mem_pct: 100,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                hard_cordon_cpu_pct: 100,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                pressure_hysteresis_pct: 26,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                ewma_alpha_pct: 0,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                ewma_alpha_pct: 101,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HostPressurePolicy {
                nvme_domain_min_floor_pct: 31,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_err()
        );

        // Monotonic host memory reserve: allocatable = total - reserve must NEVER decrease.
        let mut prev_alloc = 0_u64;
        for total in [0_u64, 1, 2, 256, 511, 512, 513, 514, 1023, 1024, 1025, 4096] {
            let reserve = compute_host_memory_reserve_mib(total, 512);
            let alloc = total.saturating_sub(reserve);
            assert!(
                alloc >= prev_alloc,
                "allocatable dropped at total={total}: {alloc} < {prev_alloc}"
            );
            prev_alloc = alloc;
        }
        assert_eq!(compute_host_memory_reserve_mib(u64::MAX, 512), 512);
        assert_eq!(
            compute_host_memory_reserve_mib(u64::MAX, u64::MAX),
            u64::MAX / 2
        );
    }

    #[test]
    fn pressure_hysteresis_prevents_84_85_flapping_and_supports_balloon_deflation() {
        let policy = HostPressurePolicy {
            balloon_deflate_mem_pct: 60,
            soft_reclaim_mem_pct: 75,
            hard_cordon_mem_pct: 85,
            hard_cordon_cpu_pct: 90,
            pressure_hysteresis_pct: 5,
            ewma_alpha_pct: 100, // exact immediate sample to isolate hysteresis band
            ..HostPressurePolicy::default()
        };
        let th = HostPressureThresholds::from(policy);
        let mut st = HostPressureHysteresisState::new();

        // Cross hard cordon at 85%.
        assert_eq!(
            st.observe_sample(th, Some(85), Some(50)),
            HostPressureAction::ReclaimSoft
        );
        assert!(st.hard_cordon.is_mem_cordoned());
        assert!(st.is_hard_cordoned());

        // Jittering 84 <-> 85 <-> 81 stays latched cordoned (no flapping!).
        for mem in [84, 85, 84, 82, 81] {
            let _ = st.observe_sample(th, Some(mem), Some(50));
            assert!(
                st.hard_cordon.is_mem_cordoned(),
                "must stay cordoned at mem={mem}% within hysteresis band"
            );
        }

        // Dropping to 80% (85 - 5) releases hard cordon cleanly while holding soft reclaim.
        let _ = st.observe_sample(th, Some(80), Some(50));
        assert!(!st.hard_cordon.is_mem_cordoned());
        assert!(st.is_soft_reclaim_active());
        assert!(st.is_balloon_inflated());

        // Inside soft deadband (71..74): Hold without deflating.
        assert_eq!(
            st.observe_sample(th, Some(72), Some(50)),
            HostPressureAction::Hold
        );
        assert!(st.is_soft_reclaim_active());

        // At 65%: soft reclaim releases, still above deflate watermark (60%).
        assert_eq!(
            st.observe_sample(th, Some(65), Some(50)),
            HostPressureAction::Hold
        );
        assert!(!st.is_soft_reclaim_active());
        assert!(st.is_balloon_inflated());

        // At 60%: triggers balloon deflation!
        assert_eq!(
            st.observe_sample(th, Some(60), Some(50)),
            HostPressureAction::DeflateBalloon
        );
        st.mark_balloon_deflated();
        assert!(!st.is_balloon_inflated());
        assert_eq!(
            st.observe_sample(th, Some(55), Some(50)),
            HostPressureAction::Hold
        );

        // CPU cordon hysteresis (enter 90, stay at 86, release at 85).
        let _ = st.observe_sample(th, None, Some(90));
        assert!(st.hard_cordon.is_cpu_cordoned());
        let _ = st.observe_sample(th, None, Some(86));
        assert!(st.hard_cordon.is_cpu_cordoned());
        let _ = st.observe_sample(th, None, Some(85));
        assert!(!st.hard_cordon.is_cpu_cordoned());

        // Disabled thresholds clear latched flags.
        let disabled = HostPressureThresholds::from(HostPressurePolicy::default());
        let _ = st.observe_sample(th, Some(90), Some(95));
        assert_eq!(st.hard_cordon, HardCordonPhase::BothCordoned);
        assert!(st.is_soft_reclaim_active());
        let _ = st.observe_sample(disabled, Some(90), Some(95));
        assert_eq!(st.hard_cordon, HardCordonPhase::Open);
        assert!(!st.is_soft_reclaim_active());
    }

    #[test]
    fn ewma_and_jittered_backoff_extreme_boundaries_and_bfs_verification() {
        // EWMA smoothing dampens single transient spike (50 -> 90 with alpha=50 -> 70).
        assert_eq!(update_ewma_pct(None, 50, 50), 50);
        assert_eq!(update_ewma_pct(Some(50), 90, 50), 70);
        assert_eq!(update_ewma_pct(Some(50), 255, 200), 100);
        assert_eq!(update_ewma_pct(Some(0), 0, 0), 0);

        // Jittered backoff safe under 0, 1, u32::MAX, u64::MAX.
        for (attempt, base, max, seed) in [
            (0, 0, 0, 0),
            (0, 100, 5_000, 1),
            (1, 100, 5_000, 2),
            (5, 100, 5_000, 3),
            (u32::MAX, 100, 5_000, u64::MAX),
            (10, u64::MAX, u64::MAX, 42),
            (3, 5_000, 100, 7),
        ] {
            let d = compute_jittered_backoff_ms(attempt, base, max, seed);
            let ceil = max.max(1);
            let floor = base.max(1).min(ceil);
            assert!(
                d >= floor && d <= ceil,
                "backoff {d} out of [{floor}, {ceil}]"
            );
        }
        // Verify backoff grows across attempts (not stuck at floor).
        let d0 = compute_jittered_backoff_ms(0, 100, 10_000, 0);
        let d4 = compute_jittered_backoff_ms(4, 100, 10_000, 0);
        assert!(d4 > d0);

        // Exhaustive BFS over HostPressureHysteresisFsm.
        let th = HostPressureThresholds {
            balloon_deflate_mem_pct: 60,
            soft_reclaim_mem_pct: 75,
            hard_cordon_mem_pct: 85,
            hard_cordon_cpu_pct: 90,
            pressure_hysteresis_pct: 5,
            ewma_alpha_pct: 100,
        };
        let report = bfs_verify::<HostPressureHysteresisFsm, _>(
            HostPressureHysteresisState::new(),
            |_s| {
                vec![
                    HostPressureEvent::Sample {
                        thresholds: th,
                        raw_mem_pct: Some(55),
                        raw_cpu_pct: Some(50),
                    },
                    HostPressureEvent::Sample {
                        thresholds: th,
                        raw_mem_pct: Some(72),
                        raw_cpu_pct: Some(86),
                    },
                    HostPressureEvent::Sample {
                        thresholds: th,
                        raw_mem_pct: Some(80),
                        raw_cpu_pct: Some(92),
                    },
                    HostPressureEvent::Sample {
                        thresholds: th,
                        raw_mem_pct: Some(88),
                        raw_cpu_pct: Some(84),
                    },
                    HostPressureEvent::MarkBalloonDeflated,
                ]
            },
            500,
        )
        .expect("HostPressureHysteresisFsm BFS must preserve invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 6);

        // Anti-vacuity checks.
        let bad_mem = HostPressureHysteresisState {
            smoothed_mem_pct: Some(101),
            ..HostPressureHysteresisState::new()
        };
        assert_eq!(
            HostPressureHysteresisFsm::check_invariants(&bad_mem),
            Err("SmoothedMemWithinPercentBound")
        );
        let bad_cpu = HostPressureHysteresisState {
            smoothed_cpu_pct: Some(101),
            ..HostPressureHysteresisState::new()
        };
        assert_eq!(
            HostPressureHysteresisFsm::check_invariants(&bad_cpu),
            Err("SmoothedCpuWithinPercentBound")
        );

        // Exact upper boundaries (100%) are valid in check_invariants.
        let ok_bound = HostPressureHysteresisState {
            smoothed_mem_pct: Some(100),
            smoothed_cpu_pct: Some(100),
            ..HostPressureHysteresisState::new()
        };
        assert!(HostPressureHysteresisFsm::check_invariants(&ok_bound).is_ok());
        assert!(!HardCordonPhase::Open.is_cordoned());
        assert!(!HostPressureHysteresisState::new().is_hard_cordoned());
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn host_pressure_exact_boundaries_and_backoff_jitter_distribution() {
        // Exact upper-bound valid values kill `>` -> `>=` in HostPressurePolicy::validate.
        let max_valid = HostPressurePolicy {
            cpu_overcommit_ratio: MAX_CPU_OVERCOMMIT_RATIO,
            memory_overcommit_ratio: MAX_MEMORY_OVERCOMMIT_RATIO,
            host_memory_reserve_mib: 512,
            balloon_deflate_mem_pct: 0,
            soft_reclaim_mem_pct: 0,
            hard_cordon_mem_pct: 99,
            hard_cordon_cpu_pct: 99,
            pressure_hysteresis_pct: MAX_PRESSURE_HYSTERESIS_PCT,
            ewma_alpha_pct: 100,
            nvme_domain_min_floor_pct: MAX_NVME_DOMAIN_MIN_FLOOR_PCT,
        };
        assert!(max_valid.validate().is_ok());
        assert!(
            HostPressurePolicy {
                balloon_deflate_mem_pct: 99,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            HostPressurePolicy {
                soft_reclaim_mem_pct: 99,
                ..HostPressurePolicy::default()
            }
            .validate()
            .is_ok()
        );
        // Single-enabled / paired-with-zero threshold combinations are all valid.
        for (d, s, h) in [
            (0, 75, 0),
            (60, 0, 0),
            (0, 0, 85),
            (0, 75, 85),
            (60, 0, 85),
            (60, 75, 0),
        ] {
            let p = HostPressurePolicy {
                balloon_deflate_mem_pct: d,
                soft_reclaim_mem_pct: s,
                hard_cordon_mem_pct: h,
                ..HostPressurePolicy::default()
            };
            assert!(p.validate().is_ok(), "expected valid for ({d},{s},{h})");
        }

        // Clamped ratio helpers return exact non-1.0 ratios when finite & within range.
        let ratios = HostPressurePolicy {
            cpu_overcommit_ratio: 2.5,
            memory_overcommit_ratio: 3.25,
            ..HostPressurePolicy::default()
        };
        assert!((ratios.clamped_cpu_ratio() - 2.5).abs() < f64::EPSILON);
        assert!((ratios.clamped_memory_ratio() - 3.25).abs() < f64::EPSILON);

        // Jittered backoff stays within 75%..=125% of exp=400 and spans both sides of 400.
        let mut saw_below = false;
        let mut saw_above = false;
        for seed in 0..64_u64 {
            let ms = compute_jittered_backoff_ms(2, 100, 10_000, seed);
            assert!(
                (300..=500).contains(&ms),
                "seed={seed} backoff={ms} outside [300, 500]"
            );
            if ms < 400 {
                saw_below = true;
            }
            if ms > 400 {
                saw_above = true;
            }
        }
        assert!(saw_below && saw_above);

        // Hysteresis deadband exact boundary (`smoothed == soft - hysteresis`) exits
        // `InflatedReclaiming` into `InflatedHolding`, while `soft - hysteresis + 1` stays active.
        let th = HostPressureThresholds {
            balloon_deflate_mem_pct: 60,
            soft_reclaim_mem_pct: 75,
            hard_cordon_mem_pct: 85,
            hard_cordon_cpu_pct: 0,
            pressure_hysteresis_pct: 10,
            ewma_alpha_pct: 100,
        };
        let mut st = HostPressureHysteresisState::new();
        assert_eq!(
            st.observe_sample(th, Some(80), None),
            HostPressureAction::ReclaimSoft
        );
        assert!(st.is_soft_reclaim_active());
        assert_eq!(
            st.observe_sample(th, Some(66), None),
            HostPressureAction::Hold
        );
        assert!(st.is_soft_reclaim_active());
        assert_eq!(
            st.observe_sample(th, Some(65), None),
            HostPressureAction::Hold
        );
        assert!(!st.is_soft_reclaim_active());
        assert!(st.is_balloon_inflated());

        // Disabled `balloon_deflate_mem_pct == 0` MUST NOT emit `DeflateBalloon` even at 0% RAM.
        let th_no_deflate = HostPressureThresholds {
            balloon_deflate_mem_pct: 0,
            ..th
        };
        assert_eq!(
            st.observe_sample(th_no_deflate, Some(0), None),
            HostPressureAction::Hold
        );
    }
}
