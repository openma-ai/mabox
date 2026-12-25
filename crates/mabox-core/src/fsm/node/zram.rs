//! Pure Sans-I/O Per-Cgroup `zram` Overcommit, Anti-KSM Security Guardrail,
//! and Idle-Aware Proactive Anonymous Reclaim FSM (`INV-S7`, `INV-SEC1`).
//!
//! # Security Invariant: Explicit Anti-KSM Non-Interference
//! Cross-tenant Kernel Samepage Merging (`MADV_MERGEABLE` / `/sys/kernel/mm/ksm/run == 1`)
//! merges identical guest pages across untrusted tenant boundaries, introducing
//! copy-on-write timing side channels that violate `MultiTenantIsolation.tla`
//! (`INV-SEC1`). Mabox strictly forbids calling `MADV_MERGEABLE`, and fails
//! closed in multi-tenant production posture whenever host KSM is enabled or
//! unrecognized. Instead, cold anonymous pages are compressed strictly
//! per-page / per-cgroup via host `zram` (`LZ4`/`Zstd`) with zero cross-tenant
//! deduplication.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default maximum share of the host `zram` pool a single sandbox may claim
/// via `cgroup v2` `memory.swap.max` (`25%`), preventing one runaway sandbox
/// from exhausting shared compressed swap for co-located tenants.
pub const DEFAULT_ZRAM_MAX_SANDBOX_POOL_SHARE_PCT: u8 = 25;

/// Default idle duration (ms) without exec or ingress byte flow before gentle
/// proactive `memory.reclaim` pushes cold anonymous pages into `zram`.
pub const DEFAULT_IDLE_RECLAIM_THRESHOLD_MS: u64 = 10_000;

/// Default cooldown (ms) between consecutive proactive reclaim steps on the
/// same idle sandbox so cold pages are not thrashed on every poll tick.
pub const DEFAULT_IDLE_RECLAIM_COOLDOWN_MS: u64 = 30_000;

/// Default percentage of a sandbox's memory limit requested per gentle reclaim step.
pub const DEFAULT_IDLE_RECLAIM_STEP_PCT: u8 = 25;

/// Default cumulative reclaim ceiling as a percentage of a sandbox's memory limit
/// during one continuous idle episode (resets on new exec or ingress activity).
pub const DEFAULT_IDLE_RECLAIM_MAX_TOTAL_PCT: u8 = 50;

/// Default minimum reclaim step size in bytes (`4 MiB`), avoiding tiny noisy writes.
pub const DEFAULT_IDLE_RECLAIM_MIN_STEP_BYTES: u64 = 4 * 1024 * 1024;

/// Observed state of Linux `/sys/kernel/mm/ksm/run`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum KsmHostState {
    /// `/sys/kernel/mm/ksm/run` is absent (KSM disabled at kernel build or non-Linux host).
    Unavailable,
    /// `0`: KSM scanning and cross-process page merging are stopped.
    Disabled,
    /// `2`: KSM is stopped and actively unmerging any previously shared pages.
    Unmerging,
    /// `1`: KSM is actively scanning and merging identical pages across processes.
    Enabled,
    /// Unrecognized sysfs value (treated conservatively in strict multi-tenant mode).
    Unknown,
}

/// Parses the contents of `/sys/kernel/mm/ksm/run` into a typed [`KsmHostState`].
#[must_use]
pub fn parse_ksm_run_value(raw: &str) -> KsmHostState {
    match raw.trim() {
        "0" => KsmHostState::Disabled,
        "1" => KsmHostState::Enabled,
        "2" => KsmHostState::Unmerging,
        _ => KsmHostState::Unknown,
    }
}

/// Host security posture controlling how the anti-KSM guardrail reacts when
/// host KSM is enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum KsmGuardrailMode {
    /// Local developer workstation or node explicitly pinned to a single
    /// `trusted_tenant_scope`: emit a clear security warning without blocking boot.
    SingleTenantDev,
    /// Multi-tenant production node: fail closed before admitting any sandboxes
    /// if host KSM is enabled or unrecognized (`INV-SEC1`).
    MultiTenantStrict,
}

/// Pure decision produced by [`evaluate_ksm_guardrail`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum KsmGuardrailDecision {
    /// Host KSM is absent, disabled, or unmerging; safe to proceed.
    Allow,
    /// Single-tenant / dev host has KSM enabled (or unknown); log loud warning.
    Warn,
    /// Multi-tenant production host has KSM enabled (or unknown); refuse startup.
    DenyCrossTenantKsm,
}

/// Evaluates the explicit anti-KSM security invariant (`INV-SEC1`).
#[must_use]
pub const fn evaluate_ksm_guardrail(
    state: KsmHostState,
    mode: KsmGuardrailMode,
) -> KsmGuardrailDecision {
    match state {
        KsmHostState::Unavailable | KsmHostState::Disabled | KsmHostState::Unmerging => {
            KsmGuardrailDecision::Allow
        }
        KsmHostState::Enabled | KsmHostState::Unknown => match mode {
            KsmGuardrailMode::SingleTenantDev => KsmGuardrailDecision::Warn,
            KsmGuardrailMode::MultiTenantStrict => KsmGuardrailDecision::DenyCrossTenantKsm,
        },
    }
}

/// Computes `pct%` of `total_bytes` without intermediate `u64` overflow.
#[must_use]
pub fn compute_pct_bytes(total_bytes: u64, pct: u8) -> u64 {
    let clamped = u128::from(pct.min(100));
    let product = u128::from(total_bytes).saturating_mul(clamped) / 100;
    u64::try_from(product).unwrap_or(u64::MAX)
}

/// Computes a strictly bounded per-sandbox `cgroup v2` `memory.swap.max` limit
/// in bytes from the sandbox's memory limit, preset swap percentage, and host
/// `zram` pool capacity.
///
/// Guarantees:
/// - Returns `0` whenever `zram` is unavailable (`zram_pool_disksize_bytes == 0`),
///   `swap_max_pct == 0` (e.g. `CiDedicated`), or `memory_limit_bytes == 0`.
/// - Always `<= memory_limit_bytes` and `<= zram_pool_disksize_bytes`.
/// - Always `<= max_pool_share_pct%` of `zram_pool_disksize_bytes` so no single
///   runaway sandbox can exhaust the shared host `zram` pool.
#[must_use]
pub fn compute_sandbox_swap_max_bytes(
    memory_limit_bytes: u64,
    swap_max_pct: u8,
    zram_pool_disksize_bytes: u64,
    max_pool_share_pct: u8,
) -> u64 {
    let sandbox_cap = compute_pct_bytes(memory_limit_bytes, swap_max_pct);
    let pool_cap = compute_pct_bytes(zram_pool_disksize_bytes, max_pool_share_pct);
    sandbox_cap.min(pool_cap)
}

/// Pure policy knobs governing idle-aware proactive anonymous reclaim toward `zram`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct IdleReclaimPolicy {
    /// Minimum idle time (ms) without exec or ingress data flow before proactive reclaim.
    pub idle_threshold_ms: u64,
    /// Minimum interval (ms) between consecutive reclaim writes on the same sandbox.
    pub reclaim_cooldown_ms: u64,
    /// Percentage of sandbox memory limit reclaimed per step (`0` disables proactive reclaim).
    pub step_pct: u8,
    /// Cumulative cap as percentage of sandbox memory limit during one idle episode.
    pub max_total_pct: u8,
    /// Soft host RAM utilization watermark (`1..=99`, `0` disables watermark trigger)
    /// above which proactive reclaim may run even before `idle_threshold_ms` elapses.
    pub soft_host_mem_watermark_pct: u8,
    /// Minimum reclaim chunk in bytes below which a step is skipped.
    pub min_step_bytes: u64,
}

impl Default for IdleReclaimPolicy {
    fn default() -> Self {
        Self {
            idle_threshold_ms: DEFAULT_IDLE_RECLAIM_THRESHOLD_MS,
            reclaim_cooldown_ms: DEFAULT_IDLE_RECLAIM_COOLDOWN_MS,
            step_pct: DEFAULT_IDLE_RECLAIM_STEP_PCT,
            max_total_pct: DEFAULT_IDLE_RECLAIM_MAX_TOTAL_PCT,
            soft_host_mem_watermark_pct: 75,
            min_step_bytes: DEFAULT_IDLE_RECLAIM_MIN_STEP_BYTES,
        }
    }
}

impl IdleReclaimPolicy {
    /// Returns a disabled policy that never triggers proactive idle reclaim
    /// (used for `CiDedicated` and hosts opting out of `zram` overcommit).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            idle_threshold_ms: 0,
            reclaim_cooldown_ms: 0,
            step_pct: 0,
            max_total_pct: 0,
            soft_host_mem_watermark_pct: 0,
            min_step_bytes: 0,
        }
    }

    /// Returns `true` when proactive reclaim is enabled under this policy.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.step_pct > 0 && self.max_total_pct > 0
    }
}

/// Explicit per-sandbox proactive reclaim phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdleReclaimPhase {
    /// Sandbox has observed recent activity and has zero accumulated idle reclaim.
    Active,
    /// Sandbox has had one or more bounded proactive reclaim steps in the current idle episode.
    Reclaimed,
}

/// Reason a proactive reclaim step was authorized.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdleReclaimTriggerReason {
    /// Sandbox has been idle-but-connected beyond `idle_threshold_ms`.
    IdleConnected,
    /// Host physical RAM utilization crossed `soft_host_mem_watermark_pct`.
    HostSoftWatermark,
}

/// Pure Sans-I/O per-sandbox state for [`IdleReclaimFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct IdleReclaimState {
    pub phase: IdleReclaimPhase,
    pub memory_limit_bytes: u64,
    pub max_reclaim_bytes: u64,
    pub last_activity_ms: u64,
    pub last_reclaim_ms: Option<u64>,
    pub cumulative_reclaimed_bytes: u64,
}

impl IdleReclaimState {
    /// Initializes an active sandbox reclaim tracker anchored at `now_ms`.
    #[must_use]
    pub fn new(memory_limit_bytes: u64, max_total_pct: u8, now_ms: u64) -> Self {
        Self {
            phase: IdleReclaimPhase::Active,
            memory_limit_bytes,
            max_reclaim_bytes: compute_pct_bytes(memory_limit_bytes, max_total_pct),
            last_activity_ms: now_ms,
            last_reclaim_ms: None,
            cumulative_reclaimed_bytes: 0,
        }
    }

    /// Records fresh exec, FS RPC, or ingress byte activity.
    ///
    /// Keeps `last_reclaim_ms` strictly monotonic across activity so rapid
    /// active/idle flaps cannot bypass `reclaim_cooldown_ms`, and when
    /// `host_pressured` is `true` preserves `cumulative_reclaimed_bytes` and
    /// `phase` so active sandboxes are never thrashed under `HostSoftWatermark`
    /// (`INV-S40`, Issue #145).
    pub fn observe_activity_with_pressure(&mut self, now_ms: u64, host_pressured: bool) {
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        if !host_pressured {
            self.phase = IdleReclaimPhase::Active;
            self.cumulative_reclaimed_bytes = 0;
        }
    }

    /// Records fresh exec, FS RPC, or ingress byte activity under calm host
    /// conditions, resetting the idle reclaim episode while keeping
    /// `last_activity_ms` and `last_reclaim_ms` monotonic (`INV-S40`).
    pub fn observe_activity(&mut self, now_ms: u64) {
        self.observe_activity_with_pressure(now_ms, false);
    }

    /// Pure read-only evaluation of one periodic tick without mutating state.
    ///
    /// Callers MUST invoke [`Self::commit_reclaim`] only after the underlying
    /// kernel `cgroup v2` `memory.reclaim` write succeeds (`INV-S40`).
    #[must_use]
    pub fn plan_tick(
        &self,
        policy: IdleReclaimPolicy,
        now_ms: u64,
        host_mem_used_pct: u8,
        zram_headroom_bytes: u64,
    ) -> Option<(u64, IdleReclaimTriggerReason)> {
        if !policy.is_enabled() {
            return None;
        }
        if now_ms < self.last_activity_ms {
            return None;
        }
        if let Some(last_reclaim) = self.last_reclaim_ms
            && (now_ms < last_reclaim
                || now_ms.saturating_sub(last_reclaim) < policy.reclaim_cooldown_ms)
        {
            return None;
        }

        let host_pressured = policy.soft_host_mem_watermark_pct > 0
            && host_mem_used_pct >= policy.soft_host_mem_watermark_pct;
        let idle_elapsed = policy.idle_threshold_ms > 0
            && now_ms.saturating_sub(self.last_activity_ms) >= policy.idle_threshold_ms;
        let reason = if host_pressured {
            IdleReclaimTriggerReason::HostSoftWatermark
        } else if idle_elapsed {
            IdleReclaimTriggerReason::IdleConnected
        } else {
            return None;
        };

        let remaining = self
            .max_reclaim_bytes
            .saturating_sub(self.cumulative_reclaimed_bytes);
        if remaining == 0 {
            return None;
        }
        let raw_step = compute_pct_bytes(self.memory_limit_bytes, policy.step_pct);
        let reclaim_bytes = raw_step.min(remaining).min(zram_headroom_bytes);
        if reclaim_bytes == 0 || reclaim_bytes < policy.min_step_bytes {
            return None;
        }
        Some((reclaim_bytes, reason))
    }

    /// Commits a successful kernel reclaim step into the cumulative budget and
    /// monotonic cooldown timestamp (`INV-S40`).
    pub fn commit_reclaim(&mut self, now_ms: u64, reclaim_bytes: u64) {
        if reclaim_bytes == 0 {
            return;
        }
        self.cumulative_reclaimed_bytes = self
            .cumulative_reclaimed_bytes
            .saturating_add(reclaim_bytes)
            .min(self.max_reclaim_bytes);
        self.last_reclaim_ms = Some(self.last_reclaim_ms.map_or(now_ms, |prev| prev.max(now_ms)));
        if self.cumulative_reclaimed_bytes > 0 {
            self.phase = IdleReclaimPhase::Reclaimed;
        }
    }

    /// Evaluates one periodic tick and immediately commits the planned reclaim
    /// step, returning `Some((reclaim_bytes, reason))` when authorized.
    pub fn evaluate_tick(
        &mut self,
        policy: IdleReclaimPolicy,
        now_ms: u64,
        host_mem_used_pct: u8,
        zram_headroom_bytes: u64,
    ) -> Option<(u64, IdleReclaimTriggerReason)> {
        let (reclaim_bytes, reason) =
            self.plan_tick(policy, now_ms, host_mem_used_pct, zram_headroom_bytes)?;
        self.commit_reclaim(now_ms, reclaim_bytes);
        Some((reclaim_bytes, reason))
    }

    /// Checks all safety invariants of [`IdleReclaimState`].
    ///
    /// # Errors
    ///
    /// Returns the name of the violated invariant.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.max_reclaim_bytes > self.memory_limit_bytes {
            return Err("MaxReclaimWithinMemoryLimit");
        }
        if self.cumulative_reclaimed_bytes > self.max_reclaim_bytes {
            return Err("CumulativeReclaimWithinCap");
        }
        match self.phase {
            IdleReclaimPhase::Active => {
                if self.cumulative_reclaimed_bytes != 0 {
                    return Err("ActiveHasZeroReclaim");
                }
            }
            IdleReclaimPhase::Reclaimed => {
                if self.cumulative_reclaimed_bytes == 0 || self.last_reclaim_ms.is_none() {
                    return Err("ReclaimedRequiresBytesAndTimestamp");
                }
            }
        }
        Ok(())
    }
}

/// Input event driving [`IdleReclaimFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdleReclaimEvent {
    ObserveActivity {
        now_ms: u64,
    },
    Tick {
        policy: IdleReclaimPolicy,
        now_ms: u64,
        host_mem_used_pct: u8,
        zram_headroom_bytes: u64,
    },
}

/// Declarative side-effect emitted by [`IdleReclaimFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdleReclaimEffect {
    Noop,
    TriggerReclaim {
        reclaim_bytes: u64,
        reason: IdleReclaimTriggerReason,
    },
}

/// Pure Sans-I/O idle-aware proactive `zram` reclaim FSM.
pub struct IdleReclaimFsm;

impl PureStateMachine for IdleReclaimFsm {
    type State = IdleReclaimState;
    type Event = IdleReclaimEvent;
    type Effect = IdleReclaimEffect;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *event {
            IdleReclaimEvent::ObserveActivity { now_ms } => {
                next.observe_activity(now_ms);
                IdleReclaimEffect::Noop
            }
            IdleReclaimEvent::Tick {
                policy,
                now_ms,
                host_mem_used_pct,
                zram_headroom_bytes,
            } => match next.evaluate_tick(policy, now_ms, host_mem_used_pct, zram_headroom_bytes) {
                Some((reclaim_bytes, reason)) => IdleReclaimEffect::TriggerReclaim {
                    reclaim_bytes,
                    reason,
                },
                None => IdleReclaimEffect::Noop,
            },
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
    fn ksm_guardrail_forbids_cross_tenant_ksm_in_multi_tenant_strict_mode() {
        assert_eq!(parse_ksm_run_value("0\n"), KsmHostState::Disabled);
        assert_eq!(parse_ksm_run_value("1\n"), KsmHostState::Enabled);
        assert_eq!(parse_ksm_run_value("2\n"), KsmHostState::Unmerging);
        assert_eq!(parse_ksm_run_value("weird"), KsmHostState::Unknown);
        assert_eq!(parse_ksm_run_value(""), KsmHostState::Unknown);

        for safe in [
            KsmHostState::Unavailable,
            KsmHostState::Disabled,
            KsmHostState::Unmerging,
        ] {
            assert_eq!(
                evaluate_ksm_guardrail(safe, KsmGuardrailMode::MultiTenantStrict),
                KsmGuardrailDecision::Allow
            );
            assert_eq!(
                evaluate_ksm_guardrail(safe, KsmGuardrailMode::SingleTenantDev),
                KsmGuardrailDecision::Allow
            );
        }

        for unsafe_state in [KsmHostState::Enabled, KsmHostState::Unknown] {
            assert_eq!(
                evaluate_ksm_guardrail(unsafe_state, KsmGuardrailMode::MultiTenantStrict),
                KsmGuardrailDecision::DenyCrossTenantKsm
            );
            assert_eq!(
                evaluate_ksm_guardrail(unsafe_state, KsmGuardrailMode::SingleTenantDev),
                KsmGuardrailDecision::Warn
            );
        }
    }

    #[test]
    fn sandbox_swap_max_is_strictly_bounded_by_limit_and_zram_pool_share() {
        let gib = 1024_u64 * 1024 * 1024;
        // Host without zram -> 0 swap.
        assert_eq!(compute_sandbox_swap_max_bytes(gib, 75, 0, 25), 0);
        // CiDedicated (swap_max_pct == 0) -> 0 swap even when zram is large.
        assert_eq!(compute_sandbox_swap_max_bytes(gib, 0, 16 * gib, 25), 0);
        // Zero memory limit or zero pool share -> 0.
        assert_eq!(compute_sandbox_swap_max_bytes(0, 75, 16 * gib, 25), 0);
        assert_eq!(compute_sandbox_swap_max_bytes(gib, 75, 16 * gib, 0), 0);

        // Normal case: 1 GiB sandbox at 50% swap on 16 GiB zram (25% share = 4 GiB) -> 512 MiB.
        assert_eq!(
            compute_sandbox_swap_max_bytes(gib, 50, 16 * gib, 25),
            gib / 2
        );
        // AgentDensity: 1 GiB sandbox at 75% swap on 16 GiB zram -> 768 MiB.
        assert_eq!(
            compute_sandbox_swap_max_bytes(gib, 75, 16 * gib, 25),
            (gib * 75) / 100
        );
        // Runaway sandbox cap: 8 GiB sandbox at 75% (6 GiB) on 8 GiB zram (25% share = 2 GiB)
        // must be clamped to 2 GiB so one sandbox cannot exhaust shared zram.
        assert_eq!(
            compute_sandbox_swap_max_bytes(8 * gib, 75, 8 * gib, 25),
            2 * gib
        );
        // Percentages above 100 clamp to 100 without overflow.
        assert_eq!(
            compute_sandbox_swap_max_bytes(u64::MAX, 150, u64::MAX, 150),
            u64::MAX
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn idle_reclaim_fsm_exhaustively_preserves_invariants_and_bounds() {
        let policy = IdleReclaimPolicy {
            idle_threshold_ms: 10,
            reclaim_cooldown_ms: 20,
            step_pct: 25,
            max_total_pct: 50,
            soft_host_mem_watermark_pct: 75,
            min_step_bytes: 100,
        };
        let initial = IdleReclaimState::new(1000, policy.max_total_pct, 0);
        let report = bfs_verify::<IdleReclaimFsm, _>(
            initial,
            |_s| {
                vec![
                    IdleReclaimEvent::ObserveActivity { now_ms: 0 },
                    IdleReclaimEvent::ObserveActivity { now_ms: 15 },
                    IdleReclaimEvent::ObserveActivity { now_ms: 40 },
                    IdleReclaimEvent::Tick {
                        policy,
                        now_ms: 5,
                        host_mem_used_pct: 50,
                        zram_headroom_bytes: 500,
                    },
                    IdleReclaimEvent::Tick {
                        policy,
                        now_ms: 10,
                        host_mem_used_pct: 50,
                        zram_headroom_bytes: 500,
                    },
                    IdleReclaimEvent::Tick {
                        policy,
                        now_ms: 20,
                        host_mem_used_pct: 80,
                        zram_headroom_bytes: 150,
                    },
                    IdleReclaimEvent::Tick {
                        policy,
                        now_ms: 35,
                        host_mem_used_pct: 50,
                        zram_headroom_bytes: 500,
                    },
                    IdleReclaimEvent::Tick {
                        policy,
                        now_ms: 60,
                        host_mem_used_pct: 50,
                        zram_headroom_bytes: 50,
                    },
                    IdleReclaimEvent::Tick {
                        policy: IdleReclaimPolicy::disabled(),
                        now_ms: 60,
                        host_mem_used_pct: 90,
                        zram_headroom_bytes: 500,
                    },
                ]
            },
            500,
        )
        .expect("IdleReclaimFsm BFS must preserve all invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 6);

        // Deterministic lifecycle walkthrough verifying exact boundaries.
        let mut s = IdleReclaimState::new(1000, 50, 100);
        // Before idle_threshold_ms (109 - 100 = 9 < 10) and below watermark (74 < 75) -> Noop.
        let r0 = IdleReclaimFsm::step(
            &s,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 109,
                host_mem_used_pct: 74,
                zram_headroom_bytes: 500,
            },
        )
        .unwrap();
        assert_eq!(r0.effects, vec![IdleReclaimEffect::Noop]);

        // At exact idle_threshold_ms (110 - 100 = 10) -> reclaims 25% = 250 bytes.
        let r1 = IdleReclaimFsm::step(
            &s,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 110,
                host_mem_used_pct: 40,
                zram_headroom_bytes: 500,
            },
        )
        .unwrap();
        assert_eq!(
            r1.effects,
            vec![IdleReclaimEffect::TriggerReclaim {
                reclaim_bytes: 250,
                reason: IdleReclaimTriggerReason::IdleConnected,
            }]
        );
        s = r1.state;
        assert_eq!(s.phase, IdleReclaimPhase::Reclaimed);
        assert_eq!(s.cumulative_reclaimed_bytes, 250);
        assert_eq!(s.last_reclaim_ms, Some(110));

        // During cooldown (129 - 110 = 19 < 20) -> Noop even under host watermark.
        let r2 = IdleReclaimFsm::step(
            &s,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 129,
                host_mem_used_pct: 85,
                zram_headroom_bytes: 500,
            },
        )
        .unwrap();
        assert_eq!(r2.effects, vec![IdleReclaimEffect::Noop]);

        // After cooldown (130 - 110 = 20) under host watermark -> second 250-byte step hits cap (500).
        let r3 = IdleReclaimFsm::step(
            &s,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 130,
                host_mem_used_pct: 75,
                zram_headroom_bytes: 500,
            },
        )
        .unwrap();
        assert_eq!(
            r3.effects,
            vec![IdleReclaimEffect::TriggerReclaim {
                reclaim_bytes: 250,
                reason: IdleReclaimTriggerReason::HostSoftWatermark,
            }]
        );
        s = r3.state;
        assert_eq!(s.cumulative_reclaimed_bytes, 500);

        // At cap -> further ticks emit Noop even after cooldown.
        let r4 = IdleReclaimFsm::step(
            &s,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 200,
                host_mem_used_pct: 90,
                zram_headroom_bytes: 500,
            },
        )
        .unwrap();
        assert_eq!(r4.effects, vec![IdleReclaimEffect::Noop]);

        // Fresh calm activity resets cumulative reclaim and phase back to Active
        // while keeping `last_reclaim_ms` monotonic so cooldown cannot be bypassed.
        let r5 =
            IdleReclaimFsm::step(&s, &IdleReclaimEvent::ObserveActivity { now_ms: 210 }).unwrap();
        assert_eq!(r5.effects, vec![IdleReclaimEffect::Noop]);
        assert_eq!(r5.state.phase, IdleReclaimPhase::Active);
        assert_eq!(r5.state.cumulative_reclaimed_bytes, 0);
        assert_eq!(r5.state.last_reclaim_ms, Some(130));
        assert_eq!(r5.state.last_activity_ms, 210);

        // Activity while under HostSoftWatermark MUST NOT clear cooldown or budget!
        let mut pressured = s;
        pressured.observe_activity_with_pressure(135, true);
        assert_eq!(pressured.phase, IdleReclaimPhase::Reclaimed);
        assert_eq!(pressured.cumulative_reclaimed_bytes, 500);
        assert_eq!(pressured.last_reclaim_ms, Some(130));
        assert_eq!(pressured.plan_tick(policy, 140, 85, 500), None);

        // Commit-after-success: plan_tick leaves state untouched until commit_reclaim.
        let mut staged = IdleReclaimState::new(1000, 50, 100);
        assert_eq!(
            staged.plan_tick(policy, 110, 40, 500),
            Some((250, IdleReclaimTriggerReason::IdleConnected))
        );
        assert_eq!(staged.cumulative_reclaimed_bytes, 0);
        assert_eq!(staged.last_reclaim_ms, None);
        staged.commit_reclaim(110, 0);
        assert_eq!(staged.cumulative_reclaimed_bytes, 0);
        staged.commit_reclaim(110, 250);
        assert_eq!(staged.cumulative_reclaimed_bytes, 250);
        assert_eq!(staged.last_reclaim_ms, Some(110));
        assert_eq!(staged.phase, IdleReclaimPhase::Reclaimed);

        // Regressed timestamp before last_activity_ms is safely ignored.
        let r6 = IdleReclaimFsm::step(
            &r5.state,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 100,
                host_mem_used_pct: 95,
                zram_headroom_bytes: 500,
            },
        )
        .unwrap();
        assert_eq!(r6.effects, vec![IdleReclaimEffect::Noop]);

        // Zram headroom below min_step_bytes (99 < 100) skips reclaim cleanly.
        let r7 = IdleReclaimFsm::step(
            &r5.state,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 250,
                host_mem_used_pct: 80,
                zram_headroom_bytes: 99,
            },
        )
        .unwrap();
        assert_eq!(r7.effects, vec![IdleReclaimEffect::Noop]);

        // Zram headroom of 0 (no zram) skips reclaim cleanly.
        let r8 = IdleReclaimFsm::step(
            &r5.state,
            &IdleReclaimEvent::Tick {
                policy,
                now_ms: 250,
                host_mem_used_pct: 80,
                zram_headroom_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(r8.effects, vec![IdleReclaimEffect::Noop]);

        // Anti-vacuity checks for every invariant.
        let mut bad_limit = IdleReclaimState::new(1000, 50, 10);
        bad_limit.max_reclaim_bytes = 1001;
        assert_eq!(
            IdleReclaimFsm::check_invariants(&bad_limit),
            Err("MaxReclaimWithinMemoryLimit")
        );

        let mut bad_cum = s;
        bad_cum.cumulative_reclaimed_bytes = 501;
        assert_eq!(
            IdleReclaimFsm::check_invariants(&bad_cum),
            Err("CumulativeReclaimWithinCap")
        );

        let mut bad_active = IdleReclaimState::new(1000, 50, 10);
        bad_active.cumulative_reclaimed_bytes = 10;
        assert_eq!(
            IdleReclaimFsm::check_invariants(&bad_active),
            Err("ActiveHasZeroReclaim")
        );

        let mut bad_reclaimed = IdleReclaimState::new(1000, 50, 10);
        bad_reclaimed.phase = IdleReclaimPhase::Reclaimed;
        assert_eq!(
            IdleReclaimFsm::check_invariants(&bad_reclaimed),
            Err("ReclaimedRequiresBytesAndTimestamp")
        );

        // Verify default policy values are non-zero and sensible.
        let def = IdleReclaimPolicy::default();
        assert!(def.is_enabled());
        assert_eq!(def.idle_threshold_ms, DEFAULT_IDLE_RECLAIM_THRESHOLD_MS);
        assert_eq!(DEFAULT_IDLE_RECLAIM_MIN_STEP_BYTES, 4_194_304);
        assert!(!IdleReclaimPolicy::disabled().is_enabled());
        assert!(!(IdleReclaimPolicy { step_pct: 0, ..def }).is_enabled());
        assert!(
            !(IdleReclaimPolicy {
                max_total_pct: 0,
                ..def
            })
            .is_enabled()
        );

        // Exact boundary checks for plan_tick, commit_reclaim, and check_invariants.
        let mut st = IdleReclaimState::new(100 * 1024 * 1024, 50, 10_000);
        let p = IdleReclaimPolicy {
            idle_threshold_ms: 5_000,
            reclaim_cooldown_ms: 0,
            step_pct: 25,
            max_total_pct: 50,
            soft_host_mem_watermark_pct: 75,
            min_step_bytes: 25 * 1024 * 1024,
        };
        // Clock skew before last_activity_ms -> None; exact equality with host pressure -> Some.
        assert_eq!(st.plan_tick(p, 9_999, 80, 100 * 1024 * 1024), None);
        assert_eq!(
            st.plan_tick(p, 10_000, 80, 100 * 1024 * 1024),
            Some((
                25 * 1024 * 1024,
                IdleReclaimTriggerReason::HostSoftWatermark
            ))
        );
        // Commit at t=10_000; clock skew before last_reclaim_ms -> None; exact equality (cooldown=0) -> Some.
        st.commit_reclaim(10_000, 25 * 1024 * 1024);
        st.last_activity_ms = 9_000;
        assert_eq!(st.plan_tick(p, 9_999, 80, 100 * 1024 * 1024), None);
        assert_eq!(
            st.plan_tick(p, 10_000, 80, 100 * 1024 * 1024),
            Some((
                25 * 1024 * 1024,
                IdleReclaimTriggerReason::HostSoftWatermark
            ))
        );

        // Disabled triggers (watermark == 0, idle_threshold == 0) never trigger at 0.
        let p_no_triggers = IdleReclaimPolicy {
            idle_threshold_ms: 0,
            soft_host_mem_watermark_pct: 0,
            ..p
        };
        assert_eq!(
            st.plan_tick(p_no_triggers, 10_000, 0, 100 * 1024 * 1024),
            None
        );

        // `commit_reclaim` with `max_reclaim_bytes == 0` stays Active (cumulative stays 0).
        let mut zero_cap = IdleReclaimState::new(1000, 0, 10);
        zero_cap.commit_reclaim(20, 100);
        assert_eq!(zero_cap.phase, IdleReclaimPhase::Active);
        assert_eq!(zero_cap.cumulative_reclaimed_bytes, 0);

        // Exact `max_reclaim_bytes == memory_limit_bytes` is valid in check_invariants.
        let full_cap = IdleReclaimState::new(1000, 100, 10);
        assert!(IdleReclaimFsm::check_invariants(&full_cap).is_ok());

        // Single-clause Reclaimed invariant failures (bytes == 0 with timestamp, and timestamp == None with bytes > 0).
        let mut bad_reclaimed_zero = IdleReclaimState::new(1000, 50, 10);
        bad_reclaimed_zero.phase = IdleReclaimPhase::Reclaimed;
        bad_reclaimed_zero.last_reclaim_ms = Some(10);
        assert_eq!(
            IdleReclaimFsm::check_invariants(&bad_reclaimed_zero),
            Err("ReclaimedRequiresBytesAndTimestamp")
        );
        let mut bad_reclaimed_ts = IdleReclaimState::new(1000, 50, 10);
        bad_reclaimed_ts.phase = IdleReclaimPhase::Reclaimed;
        bad_reclaimed_ts.cumulative_reclaimed_bytes = 100;
        assert_eq!(
            IdleReclaimFsm::check_invariants(&bad_reclaimed_ts),
            Err("ReclaimedRequiresBytesAndTimestamp")
        );
    }
}
