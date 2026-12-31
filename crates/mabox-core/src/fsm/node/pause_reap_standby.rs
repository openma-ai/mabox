//! Pure Sans-I/O FSM for Coupled Pause -> Bounded Async Reaping / Headroom
//! Standby (`Probation + Main + GDSF`) <-> Immediate Resume / Pressure Evict /
//! Crash-Restart Recovery (`Issue #350`, `INV-S53`, `INV-L41`).
//!
//! Formally verified in `formal/ilvm/pause_reap_standby.ilvm` (37/37 mutants
//! killed, 100%, zero `u64_bound_clipped` vacuity).

use std::collections::BTreeMap;

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default maximum number of concurrently queued/in-flight async VM reaping
/// jobs per node before failing closed to synchronous inline eviction.
pub const DEFAULT_ASYNC_REAP_MAX_QUEUED_JOBS: usize = 16;

/// Default maximum aggregate guest RSS (2 GiB) permitted in the background
/// reaping queue before failing closed to synchronous inline eviction.
pub const DEFAULT_ASYNC_REAP_MAX_RAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default host physical memory watermark (%) at or above which async reaping
/// and Standby admission fail closed to synchronous eviction.
pub const DEFAULT_ASYNC_REAP_PRESSURE_PCT: u8 = 75;

/// Default hard host physical memory guardrail (%) that projected
/// `host_used + reaping_ram + candidate_rss` must remain strictly below.
pub const DEFAULT_ASYNC_REAP_HARD_MEM_PCT: u8 = 85;

/// Subdirectory under `<state_dir>/sandboxes/` holding atomically renamed
/// generation-scoped reaping tombstones (`<sandbox_id>-g<runtime_gen>`).
pub const REAPING_TOMBSTONE_SUBDIR: &str = ".reaping";

/// Formats the generation-scoped tombstone directory name placed under
/// `<state_dir>/sandboxes/.reaping/` so an immediate `Resume` or `Create` of
/// `sandbox_id` can reuse `<state_dir>/sandboxes/<sandbox_id>` immediately
/// without racing with old-generation cleanup.
#[must_use]
pub fn format_reaping_tombstone_name(sandbox_id: &str, runtime_generation: u64) -> String {
    format!("{sandbox_id}-g{runtime_generation}")
}

/// Formats the generation-scoped `LayerStore` pin owner tag transferred
/// atomically from `sandbox_id` when handing a paused VM to the async reaper.
#[must_use]
pub fn format_reaping_pin_owner(sandbox_id: &str, runtime_generation: u64) -> String {
    format!("reaping-{sandbox_id}-g{runtime_generation}")
}

/// Formats a generation-scoped per-sandbox cgroup v2 leaf identifier so
/// old-generation reaping never collides with a newly resumed generation's
/// cgroup leaf.
#[must_use]
pub fn format_generation_cgroup_name(sandbox_id: &str, runtime_generation: u64) -> String {
    format!("{sandbox_id}-g{runtime_generation}")
}

/// Configuration bounds for the node-local asynchronous VM reaper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsyncReaperConfig {
    /// Maximum number of concurrently queued + running async reap jobs (`0` disables async reap).
    pub max_queued_jobs: usize,
    /// Maximum aggregate RSS bytes accounted to pending/in-flight reap jobs (`0` disables async reap).
    pub max_reaping_ram_bytes: u64,
    /// Host physical RAM utilization watermark (%) triggering fail-closed sync eviction.
    pub pressure_threshold_pct: u8,
    /// Hard host physical RAM utilization ceiling (%) that projected RAM must stay below.
    pub hard_memory_threshold_pct: u8,
}

impl AsyncReaperConfig {
    /// Returns a fail-closed configuration that forces synchronous inline eviction.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            max_queued_jobs: 0,
            max_reaping_ram_bytes: 0,
            pressure_threshold_pct: DEFAULT_ASYNC_REAP_PRESSURE_PCT,
            hard_memory_threshold_pct: DEFAULT_ASYNC_REAP_HARD_MEM_PCT,
        }
    }
}

impl Default for AsyncReaperConfig {
    fn default() -> Self {
        Self {
            max_queued_jobs: DEFAULT_ASYNC_REAP_MAX_QUEUED_JOBS,
            max_reaping_ram_bytes: DEFAULT_ASYNC_REAP_MAX_RAM_BYTES,
            pressure_threshold_pct: DEFAULT_ASYNC_REAP_PRESSURE_PCT,
            hard_memory_threshold_pct: DEFAULT_ASYNC_REAP_HARD_MEM_PCT,
        }
    }
}

/// Reason why async reaping admission failed closed to synchronous eviction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncFallbackReason {
    Disabled,
    HostMemoryPressure,
    QueueFull,
    ReapingRamCapExceeded,
    ProjectedHardMemoryBreach,
}

/// Pure admission verdict for handing a paused microVM to the background reaper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReapAdmissionDecision {
    EnqueueAsync,
    FallbackSync(SyncFallbackReason),
}

/// Pure Sans-I/O bounded accounting & generation-isolation tracker for the
/// asynchronous VM reaper (`INV-S53`, `INV-L41`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsyncReaperBudgetFsm {
    config: AsyncReaperConfig,
    next_generation: u64,
    in_flight: BTreeMap<u64, u64>,
    accounted_reaping_bytes: u64,
    enqueued_total: u64,
    completed_total: u64,
    sync_fallbacks_total: u64,
}

impl AsyncReaperBudgetFsm {
    /// Creates a new bounded async-reaper accounting FSM.
    #[must_use]
    pub const fn new(config: AsyncReaperConfig) -> Self {
        Self {
            config,
            next_generation: 1,
            in_flight: BTreeMap::new(),
            accounted_reaping_bytes: 0,
            enqueued_total: 0,
            completed_total: 0,
            sync_fallbacks_total: 0,
        }
    }

    /// Allocates the next strictly monotonic per-node runtime generation (`>= 1`).
    pub fn allocate_generation(&mut self) -> u64 {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1).max(1);
        generation
    }

    /// Evaluates fail-closed whether a paused sandbox with `rss_bytes` may be
    /// handed to the background reaper given current host RAM telemetry.
    ///
    /// When `host_total_mem_bytes == 0` (e.g. non-Linux host without `/proc/meminfo`),
    /// only the explicit queue depth, reaping RAM cap, and `host_mem_used_pct`
    /// watermark are enforced.
    #[must_use]
    pub fn evaluate_admission(
        &self,
        rss_bytes: u64,
        host_mem_used_pct: u8,
        host_used_mem_bytes: u64,
        host_total_mem_bytes: u64,
    ) -> ReapAdmissionDecision {
        if self.config.max_queued_jobs == 0 || self.config.max_reaping_ram_bytes == 0 {
            return ReapAdmissionDecision::FallbackSync(SyncFallbackReason::Disabled);
        }
        if host_mem_used_pct >= self.config.pressure_threshold_pct {
            return ReapAdmissionDecision::FallbackSync(SyncFallbackReason::HostMemoryPressure);
        }
        if self.in_flight.len() >= self.config.max_queued_jobs {
            return ReapAdmissionDecision::FallbackSync(SyncFallbackReason::QueueFull);
        }
        let next_reaping = self.accounted_reaping_bytes.saturating_add(rss_bytes);
        if next_reaping > self.config.max_reaping_ram_bytes {
            return ReapAdmissionDecision::FallbackSync(SyncFallbackReason::ReapingRamCapExceeded);
        }
        if host_total_mem_bytes > 0 {
            let projected_used = host_used_mem_bytes.saturating_add(next_reaping);
            let projected_pct =
                u128::from(projected_used).saturating_mul(100) / u128::from(host_total_mem_bytes);
            if projected_pct >= u128::from(self.config.hard_memory_threshold_pct) {
                return ReapAdmissionDecision::FallbackSync(
                    SyncFallbackReason::ProjectedHardMemoryBreach,
                );
            }
        }
        ReapAdmissionDecision::EnqueueAsync
    }

    /// Reserves an async reaping slot for `runtime_generation` (`rss_bytes`).
    ///
    /// # Errors
    ///
    /// Fails closed if `runtime_generation == 0`, is already tracked, or would
    /// exceed the configured queue or RAM cap.
    pub fn record_enqueued(
        &mut self,
        runtime_generation: u64,
        rss_bytes: u64,
    ) -> Result<(), &'static str> {
        if runtime_generation == 0 {
            return Err("runtime_generation must be non-zero");
        }
        if self.in_flight.contains_key(&runtime_generation) {
            return Err("duplicate runtime_generation already reaping");
        }
        if self.in_flight.len() >= self.config.max_queued_jobs {
            return Err("async reaper queue cap exceeded");
        }
        let next_bytes = self.accounted_reaping_bytes.saturating_add(rss_bytes);
        if next_bytes > self.config.max_reaping_ram_bytes {
            return Err("async reaper RAM cap exceeded");
        }
        self.in_flight.insert(runtime_generation, rss_bytes);
        self.accounted_reaping_bytes = next_bytes;
        self.enqueued_total = self.enqueued_total.saturating_add(1);
        Ok(())
    }

    /// Releases the accounted slot and RSS bytes once `runtime_generation`
    /// finishes reaping. Returns `true` if the generation was active.
    pub fn record_completed(&mut self, runtime_generation: u64) -> bool {
        if let Some(rss_bytes) = self.in_flight.remove(&runtime_generation) {
            self.accounted_reaping_bytes = self.accounted_reaping_bytes.saturating_sub(rss_bytes);
            self.completed_total = self.completed_total.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Records a fail-closed synchronous eviction fallback.
    pub fn record_sync_fallback(&mut self) {
        self.sync_fallbacks_total = self.sync_fallbacks_total.saturating_add(1);
    }

    /// Returns whether `runtime_generation` is still actively reaping.
    #[must_use]
    pub fn is_generation_reaping(&self, runtime_generation: u64) -> bool {
        self.in_flight.contains_key(&runtime_generation)
    }

    /// Current number of queued + in-flight reaping jobs.
    #[must_use]
    pub fn queued_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Total RSS bytes currently accounted to queued + in-flight reaping jobs.
    #[must_use]
    pub const fn accounted_reaping_bytes(&self) -> u64 {
        self.accounted_reaping_bytes
    }

    /// Cumulative jobs enqueued onto the async reaper.
    #[must_use]
    pub const fn enqueued_total(&self) -> u64 {
        self.enqueued_total
    }

    /// Cumulative jobs completed by the async reaper.
    #[must_use]
    pub const fn completed_total(&self) -> u64 {
        self.completed_total
    }

    /// Cumulative pauses that failed closed to synchronous eviction.
    #[must_use]
    pub const fn sync_fallbacks_total(&self) -> u64 {
        self.sync_fallbacks_total
    }

    /// Verifies exact conservation and budget bounds across all tracked jobs.
    ///
    /// # Errors
    ///
    /// Returns a static invariant diagnostic if conservation or bounds are broken.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let sum: u64 = self
            .in_flight
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        if sum != self.accounted_reaping_bytes {
            return Err("INV-S53: accounted_reaping_bytes drifted from in_flight sum");
        }
        if self.in_flight.len() > self.config.max_queued_jobs {
            return Err("INV-S53: in_flight reaping jobs exceeded max_queued_jobs");
        }
        if self.accounted_reaping_bytes > self.config.max_reaping_ram_bytes {
            return Err("INV-S53: accounted_reaping_bytes exceeded max_reaping_ram_bytes");
        }
        if self.in_flight.contains_key(&0) {
            return Err("INV-S53: generation 0 must never enter reaping queue");
        }
        let expected_completed = self
            .enqueued_total
            .saturating_sub(self.in_flight.len() as u64);
        if self.completed_total != expected_completed {
            return Err("INV-S53: enqueued/in-flight/completed conservation violated");
        }
        Ok(())
    }
}

/// Phase of a sandbox across coupled `Pause -> AsyncReap / HeadroomStandby <->
/// ImmediateResume / PressureEvict / CrashRestart` (mirrors `pause_reap_standby.ilvm`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PauseReapStandbyPhase {
    Running,
    Paused,
    StandbyProbation,
    StandbyMain,
    EvictedHibernated,
    Destroyed,
}

/// Pure Ring-1 state matching `formal/ilvm/pause_reap_standby.ilvm`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[allow(clippy::struct_excessive_bools)]
pub struct PauseReapStandbyState {
    pub phase: PauseReapStandbyPhase,
    pub runtime_gen: u64,
    pub egress_fenced: bool,
    pub checkpoint_committed: bool,
    pub live_dir_gen: u64,
    pub live_tap_gen: u64,
    pub live_pin_gen: u64,
    pub reaping_tombstone_gen: u64,
    pub reaping_slots: u64,
    pub probation_slots: u64,
    pub main_slots: u64,
    pub ghost_hot: bool,
    pub host_under_pressure: bool,
    pub agent_crashed: bool,
}

impl PauseReapStandbyState {
    /// Initial running generation-1 sandbox state.
    #[must_use]
    pub const fn new_running() -> Self {
        Self {
            phase: PauseReapStandbyPhase::Running,
            runtime_gen: 1,
            egress_fenced: false,
            checkpoint_committed: false,
            live_dir_gen: 1,
            live_tap_gen: 1,
            live_pin_gen: 1,
            reaping_tombstone_gen: 0,
            reaping_slots: 0,
            probation_slots: 0,
            main_slots: 0,
            ghost_hot: false,
            host_under_pressure: false,
            agent_crashed: false,
        }
    }
}

/// Discrete protocol events for [`PauseReapStandbyFsm`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PauseReapStandbyEvent {
    PauseFenceAndCommit,
    EnqueueAsyncReap,
    SyncEvictFallback,
    CompleteAsyncReap,
    ImmediateResumeNewGen,
    AdmitStandbyProbation,
    AdmitStandbyMain,
    WarmResumeFromStandby,
    ProbationScanEvict,
    SetHostPressure(bool),
    AgentCrash,
    CrashRestartSweep,
}

/// Pure Sans-I/O protocol FSM mirroring `formal/ilvm/pause_reap_standby.ilvm`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PauseReapStandbyFsm;

impl PureStateMachine for PauseReapStandbyFsm {
    type State = PauseReapStandbyState;
    type Event = PauseReapStandbyEvent;
    type Effect = &'static str;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        input: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *input {
            PauseReapStandbyEvent::PauseFenceAndCommit => {
                if state.phase != PauseReapStandbyPhase::Running || state.agent_crashed {
                    return Err("pause requires Running and live agent");
                }
                next.egress_fenced = true;
                next.checkpoint_committed = true;
                next.phase = PauseReapStandbyPhase::Paused;
                "fence_egress_and_commit_checkpoint"
            }
            PauseReapStandbyEvent::EnqueueAsyncReap => {
                if state.phase != PauseReapStandbyPhase::Paused
                    || !state.egress_fenced
                    || !state.checkpoint_committed
                    || state.host_under_pressure
                    || state.agent_crashed
                    || state.reaping_slots != 0
                {
                    return Err("async reap admission denied");
                }
                next.reaping_tombstone_gen = state.runtime_gen;
                next.live_dir_gen = 0;
                next.live_tap_gen = 0;
                next.live_pin_gen = 0;
                next.reaping_slots = 1;
                next.phase = PauseReapStandbyPhase::EvictedHibernated;
                "rename_tombstone_and_enqueue_reap"
            }
            PauseReapStandbyEvent::SyncEvictFallback => {
                if !matches!(
                    state.phase,
                    PauseReapStandbyPhase::Paused
                        | PauseReapStandbyPhase::StandbyProbation
                        | PauseReapStandbyPhase::StandbyMain
                ) || !state.egress_fenced
                    || !state.checkpoint_committed
                    || state.agent_crashed
                {
                    return Err("sync evict requires fenced paused/standby state");
                }
                if state.phase == PauseReapStandbyPhase::StandbyProbation {
                    next.probation_slots = 0;
                } else if state.phase == PauseReapStandbyPhase::StandbyMain {
                    next.main_slots = 0;
                }
                next.live_dir_gen = 0;
                next.live_tap_gen = 0;
                next.live_pin_gen = 0;
                next.phase = PauseReapStandbyPhase::EvictedHibernated;
                "evict_vm_synchronously"
            }
            PauseReapStandbyEvent::CompleteAsyncReap => {
                if state.reaping_slots == 0
                    || state.reaping_tombstone_gen == 0
                    || state.agent_crashed
                {
                    return Err("no active async reap job");
                }
                next.reaping_tombstone_gen = 0;
                next.reaping_slots = 0;
                "reap_kill_release_tap_unpin_and_rm_tombstone"
            }
            PauseReapStandbyEvent::ImmediateResumeNewGen => {
                if state.phase != PauseReapStandbyPhase::EvictedHibernated
                    || !state.checkpoint_committed
                    || state.agent_crashed
                    || state.runtime_gen >= 2
                {
                    return Err("immediate resume requires EvictedHibernated gen 1");
                }
                next.runtime_gen = state.runtime_gen + 1;
                next.live_dir_gen = next.runtime_gen;
                next.live_tap_gen = next.runtime_gen;
                next.live_pin_gen = next.runtime_gen;
                next.egress_fenced = false;
                next.phase = PauseReapStandbyPhase::Running;
                "restore_fresh_generation"
            }
            PauseReapStandbyEvent::AdmitStandbyProbation => {
                if state.phase != PauseReapStandbyPhase::Paused
                    || !state.egress_fenced
                    || !state.checkpoint_committed
                    || state.host_under_pressure
                    || state.agent_crashed
                    || state.ghost_hot
                    || state.probation_slots != 0
                {
                    return Err("probation standby admission denied");
                }
                next.probation_slots = 1;
                next.phase = PauseReapStandbyPhase::StandbyProbation;
                "park_standby_probation"
            }
            PauseReapStandbyEvent::AdmitStandbyMain => {
                if state.phase != PauseReapStandbyPhase::Paused
                    || !state.egress_fenced
                    || !state.checkpoint_committed
                    || state.host_under_pressure
                    || state.agent_crashed
                    || !state.ghost_hot
                    || state.main_slots != 0
                {
                    return Err("main standby admission denied");
                }
                next.main_slots = 1;
                next.phase = PauseReapStandbyPhase::StandbyMain;
                "park_standby_main"
            }
            PauseReapStandbyEvent::WarmResumeFromStandby => {
                if !matches!(
                    state.phase,
                    PauseReapStandbyPhase::StandbyProbation | PauseReapStandbyPhase::StandbyMain
                ) || state.agent_crashed
                {
                    return Err("warm resume requires Standby phase");
                }
                next.probation_slots = 0;
                next.main_slots = 0;
                next.ghost_hot = true;
                next.egress_fenced = false;
                next.phase = PauseReapStandbyPhase::Running;
                "patch_vm_resumed_and_unfence"
            }
            PauseReapStandbyEvent::ProbationScanEvict => {
                if state.phase != PauseReapStandbyPhase::StandbyProbation
                    || state.probation_slots == 0
                    || state.agent_crashed
                {
                    return Err("scan eviction only targets Probation tier");
                }
                next.probation_slots = 0;
                next.live_dir_gen = 0;
                next.live_tap_gen = 0;
                next.live_pin_gen = 0;
                next.ghost_hot = true;
                next.phase = PauseReapStandbyPhase::EvictedHibernated;
                "evict_probation_to_ghost"
            }
            PauseReapStandbyEvent::SetHostPressure(under_pressure) => {
                if state.agent_crashed {
                    return Err("cannot toggle pressure while crashed");
                }
                if !under_pressure && (state.probation_slots != 0 || state.main_slots != 0) {
                    return Err("standby must drain before clearing pressure");
                }
                next.host_under_pressure = under_pressure;
                "update_host_pressure"
            }
            PauseReapStandbyEvent::AgentCrash => {
                if state.agent_crashed || state.phase == PauseReapStandbyPhase::Destroyed {
                    return Err("already crashed or destroyed");
                }
                next.agent_crashed = true;
                "record_agent_crash"
            }
            PauseReapStandbyEvent::CrashRestartSweep => {
                if !state.agent_crashed {
                    return Err("not crashed");
                }
                next.reaping_tombstone_gen = 0;
                next.reaping_slots = 0;
                next.probation_slots = 0;
                next.main_slots = 0;
                next.live_dir_gen = 0;
                next.live_tap_gen = 0;
                next.live_pin_gen = 0;
                next.phase = PauseReapStandbyPhase::Destroyed;
                next.agent_crashed = false;
                "sweep_reaping_tombstones_and_orphans"
            }
        };
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if matches!(
            state.phase,
            PauseReapStandbyPhase::Paused
                | PauseReapStandbyPhase::StandbyProbation
                | PauseReapStandbyPhase::StandbyMain
                | PauseReapStandbyPhase::EvictedHibernated
        ) && (!state.egress_fenced || !state.checkpoint_committed)
        {
            return Err(
                "INV-S53: paused/standby/evicted requires egress fence and committed local checkpoint",
            );
        }
        if state.reaping_tombstone_gen > 0
            && (state.reaping_tombstone_gen == state.live_dir_gen
                || state.reaping_tombstone_gen == state.live_tap_gen
                || state.reaping_tombstone_gen == state.live_pin_gen)
        {
            return Err("INV-S53: reaping tombstone generation overlaps live generation resources");
        }
        if state.reaping_slots > 1 || state.probation_slots > 1 || state.main_slots > 1 {
            return Err("INV-S53: slot capacity exceeded");
        }
        if state.reaping_slots + state.probation_slots + state.main_slots > 2 {
            return Err("INV-S53: aggregate reaping + standby RAM budget exceeded");
        }
        if (state.reaping_slots == 0) != (state.reaping_tombstone_gen == 0) {
            return Err("INV-S53: reaping_slots and reaping_tombstone_gen out of sync");
        }
        match state.phase {
            PauseReapStandbyPhase::StandbyProbation => {
                if state.probation_slots != 1 || state.main_slots != 0 {
                    return Err("INV-S53: StandbyProbation slot mismatch");
                }
            }
            PauseReapStandbyPhase::StandbyMain => {
                if state.main_slots != 1 || state.probation_slots != 0 {
                    return Err("INV-S53: StandbyMain slot mismatch");
                }
            }
            _ => {
                if state.probation_slots != 0 || state.main_slots != 0 {
                    return Err("INV-S53: non-standby phase holds leaked standby slots");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_pause_reap_standby_fsm_invariants_and_anti_vacuity() {
        let events = |_s: &PauseReapStandbyState| {
            vec![
                PauseReapStandbyEvent::PauseFenceAndCommit,
                PauseReapStandbyEvent::EnqueueAsyncReap,
                PauseReapStandbyEvent::SyncEvictFallback,
                PauseReapStandbyEvent::CompleteAsyncReap,
                PauseReapStandbyEvent::ImmediateResumeNewGen,
                PauseReapStandbyEvent::AdmitStandbyProbation,
                PauseReapStandbyEvent::AdmitStandbyMain,
                PauseReapStandbyEvent::WarmResumeFromStandby,
                PauseReapStandbyEvent::ProbationScanEvict,
                PauseReapStandbyEvent::SetHostPressure(true),
                PauseReapStandbyEvent::SetHostPressure(false),
                PauseReapStandbyEvent::AgentCrash,
                PauseReapStandbyEvent::CrashRestartSweep,
            ]
        };
        let report = bfs_verify::<PauseReapStandbyFsm, _>(
            PauseReapStandbyState::new_running(),
            events,
            5000,
        )
        .expect("exhaustive BFS must hold all INV-S53 invariants");
        assert!(report.states_explored >= 40);

        // Step-by-step verification of exact effects & anti-vacuity checks.
        let s0 = PauseReapStandbyState::new_running();
        let paused = PauseReapStandbyFsm::step(&s0, &PauseReapStandbyEvent::PauseFenceAndCommit)
            .expect("pause");
        assert_eq!(paused.effects, vec!["fence_egress_and_commit_checkpoint"]);
        assert!(paused.state.egress_fenced && paused.state.checkpoint_committed);

        // Enqueue async reap, immediately resume gen 2 while gen 1 is reaping, then complete reap.
        let enq =
            PauseReapStandbyFsm::step(&paused.state, &PauseReapStandbyEvent::EnqueueAsyncReap)
                .expect("enqueue");
        assert_eq!(enq.effects, vec!["rename_tombstone_and_enqueue_reap"]);
        assert_eq!(enq.state.reaping_tombstone_gen, 1);
        assert_eq!(enq.state.live_dir_gen, 0);

        let resumed =
            PauseReapStandbyFsm::step(&enq.state, &PauseReapStandbyEvent::ImmediateResumeNewGen)
                .expect("immediate resume gen 2");
        assert_eq!(resumed.effects, vec!["restore_fresh_generation"]);
        assert_eq!(resumed.state.runtime_gen, 2);
        assert_eq!(resumed.state.live_dir_gen, 2);
        assert_eq!(resumed.state.reaping_tombstone_gen, 1);
        PauseReapStandbyFsm::check_invariants(&resumed.state).expect("gen 1 reap vs gen 2 live ok");

        let reaped =
            PauseReapStandbyFsm::step(&resumed.state, &PauseReapStandbyEvent::CompleteAsyncReap)
                .expect("complete reap");
        assert_eq!(
            reaped.effects,
            vec!["reap_kill_release_tap_unpin_and_rm_tombstone"]
        );
        assert_eq!(reaped.state.reaping_tombstone_gen, 0);
        assert_eq!(reaped.state.live_dir_gen, 2);

        // Standby Probation -> WarmResume -> ghost_hot -> StandbyMain -> ScanEvict rejected -> SyncEvict
        let prob =
            PauseReapStandbyFsm::step(&paused.state, &PauseReapStandbyEvent::AdmitStandbyProbation)
                .expect("probation");
        assert_eq!(prob.effects, vec!["park_standby_probation"]);
        assert_eq!(prob.state.probation_slots, 1);

        let warm =
            PauseReapStandbyFsm::step(&prob.state, &PauseReapStandbyEvent::WarmResumeFromStandby)
                .expect("warm resume");
        assert_eq!(warm.effects, vec!["patch_vm_resumed_and_unfence"]);
        assert!(warm.state.ghost_hot && !warm.state.egress_fenced);

        let paused2 =
            PauseReapStandbyFsm::step(&warm.state, &PauseReapStandbyEvent::PauseFenceAndCommit)
                .expect("pause2");
        let main =
            PauseReapStandbyFsm::step(&paused2.state, &PauseReapStandbyEvent::AdmitStandbyMain)
                .expect("main");
        assert_eq!(main.effects, vec!["park_standby_main"]);
        assert_eq!(main.state.main_slots, 1);
        // Scan eviction MUST fail closed on StandbyMain.
        assert!(
            PauseReapStandbyFsm::step(&main.state, &PauseReapStandbyEvent::ProbationScanEvict)
                .is_err()
        );
        let pressured =
            PauseReapStandbyFsm::step(&main.state, &PauseReapStandbyEvent::SetHostPressure(true))
                .expect("enter pressure");
        assert!(
            PauseReapStandbyFsm::step(
                &pressured.state,
                &PauseReapStandbyEvent::SetHostPressure(false)
            )
            .is_err()
        );
        let sync_ev =
            PauseReapStandbyFsm::step(&pressured.state, &PauseReapStandbyEvent::SyncEvictFallback)
                .expect("sync evict main");
        assert_eq!(sync_ev.effects, vec!["evict_vm_synchronously"]);
        assert_eq!(sync_ev.state.main_slots, 0);
        let cleared = PauseReapStandbyFsm::step(
            &sync_ev.state,
            &PauseReapStandbyEvent::SetHostPressure(false),
        )
        .expect("clear pressure");
        assert!(!cleared.state.host_under_pressure);

        // Probation scan eviction moves to ghost_hot + EvictedHibernated.
        let scan_ev =
            PauseReapStandbyFsm::step(&prob.state, &PauseReapStandbyEvent::ProbationScanEvict)
                .expect("probation scan evict");
        assert_eq!(scan_ev.effects, vec!["evict_probation_to_ghost"]);
        assert!(scan_ev.state.ghost_hot && scan_ev.state.probation_slots == 0);

        // Crash + restart sweep clears active reaping tombstone cleanly.
        let crashed = PauseReapStandbyFsm::step(&enq.state, &PauseReapStandbyEvent::AgentCrash)
            .expect("crash");
        assert_eq!(crashed.effects, vec!["record_agent_crash"]);
        let swept =
            PauseReapStandbyFsm::step(&crashed.state, &PauseReapStandbyEvent::CrashRestartSweep)
                .expect("sweep");
        assert_eq!(swept.effects, vec!["sweep_reaping_tombstones_and_orphans"]);
        assert_eq!(swept.state.phase, PauseReapStandbyPhase::Destroyed);
        assert_eq!(swept.state.reaping_tombstone_gen, 0);

        // Negative anti-vacuity checks covering every invariant clause.
        let mut unfenced = paused.state;
        unfenced.egress_fenced = false;
        assert!(PauseReapStandbyFsm::check_invariants(&unfenced).is_err());

        let mut uncommitted = paused.state;
        uncommitted.checkpoint_committed = false;
        assert!(PauseReapStandbyFsm::check_invariants(&uncommitted).is_err());

        let mut gen_overlap = resumed.state;
        gen_overlap.reaping_tombstone_gen = 2;
        assert!(PauseReapStandbyFsm::check_invariants(&gen_overlap).is_err());

        let mut tap_overlap = resumed.state;
        tap_overlap.live_tap_gen = 1;
        assert!(PauseReapStandbyFsm::check_invariants(&tap_overlap).is_err());

        let mut pin_overlap = resumed.state;
        pin_overlap.live_pin_gen = 1;
        assert!(PauseReapStandbyFsm::check_invariants(&pin_overlap).is_err());

        let mut over_cap = paused.state;
        over_cap.reaping_slots = 2;
        assert!(
            PauseReapStandbyFsm::check_invariants(&over_cap)
                .unwrap_err()
                .contains("slot capacity")
        );

        let mut over_prob_cap = prob.state;
        over_prob_cap.probation_slots = 2;
        assert!(
            PauseReapStandbyFsm::check_invariants(&over_prob_cap)
                .unwrap_err()
                .contains("slot capacity")
        );

        let mut over_main_cap = main.state;
        over_main_cap.main_slots = 2;
        assert!(
            PauseReapStandbyFsm::check_invariants(&over_main_cap)
                .unwrap_err()
                .contains("slot capacity")
        );

        let mut over_total = prob.state;
        over_total.reaping_slots = 1;
        over_total.reaping_tombstone_gen = 9;
        over_total.main_slots = 1;
        assert!(
            PauseReapStandbyFsm::check_invariants(&over_total)
                .unwrap_err()
                .contains("RAM budget")
        );

        let mut desync = paused.state;
        desync.reaping_tombstone_gen = 1;
        assert!(PauseReapStandbyFsm::check_invariants(&desync).is_err());

        let mut bad_prob = prob.state;
        bad_prob.probation_slots = 0;
        assert!(PauseReapStandbyFsm::check_invariants(&bad_prob).is_err());

        let mut bad_main = main.state;
        bad_main.main_slots = 0;
        assert!(PauseReapStandbyFsm::check_invariants(&bad_main).is_err());

        let mut leaked_slot = paused.state;
        leaked_slot.probation_slots = 1;
        assert!(PauseReapStandbyFsm::check_invariants(&leaked_slot).is_err());

        // Single-clause guard rejection matrix for every event (kills all `|| -> &&` mutants).
        let mut s_crashed = s0;
        s_crashed.agent_crashed = true;
        assert!(
            PauseReapStandbyFsm::step(&s_crashed, &PauseReapStandbyEvent::PauseFenceAndCommit)
                .is_err()
        );

        for bad in [
            {
                let mut x = paused.state;
                x.egress_fenced = false;
                x
            },
            {
                let mut x = paused.state;
                x.checkpoint_committed = false;
                x
            },
            {
                let mut x = paused.state;
                x.host_under_pressure = true;
                x
            },
            {
                let mut x = paused.state;
                x.agent_crashed = true;
                x
            },
            {
                let mut x = paused.state;
                x.reaping_slots = 1;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::EnqueueAsyncReap).is_err()
            );
        }

        for bad in [
            {
                let mut x = paused.state;
                x.egress_fenced = false;
                x
            },
            {
                let mut x = paused.state;
                x.checkpoint_committed = false;
                x
            },
            {
                let mut x = paused.state;
                x.agent_crashed = true;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::SyncEvictFallback).is_err()
            );
        }

        for bad in [
            {
                let mut x = enq.state;
                x.reaping_slots = 0;
                x
            },
            {
                let mut x = enq.state;
                x.reaping_tombstone_gen = 0;
                x
            },
            {
                let mut x = enq.state;
                x.agent_crashed = true;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::CompleteAsyncReap).is_err()
            );
        }

        for bad in [
            {
                let mut x = enq.state;
                x.checkpoint_committed = false;
                x
            },
            {
                let mut x = enq.state;
                x.agent_crashed = true;
                x
            },
            {
                let mut x = enq.state;
                x.runtime_gen = 2;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::ImmediateResumeNewGen)
                    .is_err()
            );
        }

        for bad in [
            {
                let mut x = paused.state;
                x.egress_fenced = false;
                x
            },
            {
                let mut x = paused.state;
                x.checkpoint_committed = false;
                x
            },
            {
                let mut x = paused.state;
                x.host_under_pressure = true;
                x
            },
            {
                let mut x = paused.state;
                x.agent_crashed = true;
                x
            },
            {
                let mut x = paused.state;
                x.ghost_hot = true;
                x
            },
            {
                let mut x = paused.state;
                x.probation_slots = 1;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::AdmitStandbyProbation)
                    .is_err()
            );
        }

        for bad in [
            {
                let mut x = paused2.state;
                x.egress_fenced = false;
                x
            },
            {
                let mut x = paused2.state;
                x.checkpoint_committed = false;
                x
            },
            {
                let mut x = paused2.state;
                x.host_under_pressure = true;
                x
            },
            {
                let mut x = paused2.state;
                x.agent_crashed = true;
                x
            },
            {
                let mut x = paused2.state;
                x.ghost_hot = false;
                x
            },
            {
                let mut x = paused2.state;
                x.main_slots = 1;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::AdmitStandbyMain).is_err()
            );
        }

        let mut crashed_prob = prob.state;
        crashed_prob.agent_crashed = true;
        assert!(
            PauseReapStandbyFsm::step(&crashed_prob, &PauseReapStandbyEvent::WarmResumeFromStandby)
                .is_err()
        );

        for bad in [
            {
                let mut x = prob.state;
                x.probation_slots = 0;
                x
            },
            {
                let mut x = prob.state;
                x.agent_crashed = true;
                x
            },
        ] {
            assert!(
                PauseReapStandbyFsm::step(&bad, &PauseReapStandbyEvent::ProbationScanEvict)
                    .is_err()
            );
        }

        let mut press_prob = prob.state;
        press_prob.host_under_pressure = true;
        assert!(
            PauseReapStandbyFsm::step(&press_prob, &PauseReapStandbyEvent::SetHostPressure(false))
                .is_err()
        );

        assert!(
            PauseReapStandbyFsm::step(&swept.state, &PauseReapStandbyEvent::AgentCrash).is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn async_reaper_budget_fsm_enforces_caps_pressure_and_conservation() {
        assert_eq!(DEFAULT_ASYNC_REAP_MAX_RAM_BYTES, 2_147_483_648);
        assert_eq!(format_reaping_tombstone_name("sb-1", 7), "sb-1-g7");
        assert_eq!(format_reaping_pin_owner("sb-1", 7), "reaping-sb-1-g7");
        assert_eq!(format_generation_cgroup_name("sb-1", 7), "sb-1-g7");

        // Disabled config always fails closed to sync eviction.
        let disabled_cfg = AsyncReaperConfig::disabled();
        assert_eq!(disabled_cfg.max_queued_jobs, 0);
        assert_eq!(disabled_cfg.max_reaping_ram_bytes, 0);
        assert_eq!(
            disabled_cfg.pressure_threshold_pct,
            DEFAULT_ASYNC_REAP_PRESSURE_PCT
        );
        assert_eq!(
            disabled_cfg.hard_memory_threshold_pct,
            DEFAULT_ASYNC_REAP_HARD_MEM_PCT
        );
        let disabled = AsyncReaperBudgetFsm::new(AsyncReaperConfig {
            max_queued_jobs: 0,
            ..AsyncReaperConfig::default()
        });
        assert_eq!(
            disabled.evaluate_admission(128 * 1024 * 1024, 20, 1024, 16 * 1024 * 1024 * 1024),
            ReapAdmissionDecision::FallbackSync(SyncFallbackReason::Disabled)
        );
        let zero_ram = AsyncReaperBudgetFsm::new(AsyncReaperConfig {
            max_reaping_ram_bytes: 0,
            ..AsyncReaperConfig::default()
        });
        assert_eq!(
            zero_ram.evaluate_admission(128, 10, 0, 0),
            ReapAdmissionDecision::FallbackSync(SyncFallbackReason::Disabled)
        );

        let mut fsm = AsyncReaperBudgetFsm::new(AsyncReaperConfig {
            max_queued_jobs: 2,
            max_reaping_ram_bytes: 512,
            pressure_threshold_pct: 75,
            hard_memory_threshold_pct: 85,
        });
        assert_eq!(fsm.enqueued_total(), 0);
        assert_eq!(fsm.completed_total(), 0);
        assert_eq!(fsm.sync_fallbacks_total(), 0);
        assert_eq!(fsm.allocate_generation(), 1);
        assert_eq!(fsm.allocate_generation(), 2);
        assert_eq!(fsm.allocate_generation(), 3);

        // When host_total_mem_bytes == 0 (non-Linux), skip percentage division and admit.
        assert_eq!(
            fsm.evaluate_admission(100, 10, 100, 0),
            ReapAdmissionDecision::EnqueueAsync
        );
        // Exact RAM cap boundary (512 == max_reaping_ram_bytes) admits!
        assert_eq!(
            fsm.evaluate_admission(512, 10, 100, 10_000),
            ReapAdmissionDecision::EnqueueAsync
        );
        // Host pressure at exact threshold fails closed.
        assert_eq!(
            fsm.evaluate_admission(100, 75, 750, 1000),
            ReapAdmissionDecision::FallbackSync(SyncFallbackReason::HostMemoryPressure)
        );
        // Projected hard memory breach (74% now, +11% = 85% >= 85%) fails closed.
        assert_eq!(
            fsm.evaluate_admission(110, 74, 740, 1000),
            ReapAdmissionDecision::FallbackSync(SyncFallbackReason::ProjectedHardMemoryBreach)
        );
        // Just below hard threshold (740 + 109 = 849 -> 84% < 85%) admits!
        assert_eq!(
            fsm.evaluate_admission(109, 74, 740, 1000),
            ReapAdmissionDecision::EnqueueAsync
        );
        // Reaping RAM cap exceeded fails closed.
        assert_eq!(
            fsm.evaluate_admission(513, 10, 100, 10_000),
            ReapAdmissionDecision::FallbackSync(SyncFallbackReason::ReapingRamCapExceeded)
        );

        // Record enqueue + duplicate/zero/cap rejections + completion conservation.
        assert!(fsm.record_enqueued(0, 100).is_err());
        fsm.record_enqueued(1, 256).expect("enqueue gen 1");
        assert!(fsm.record_enqueued(1, 100).is_err());
        assert!(fsm.is_generation_reaping(1));
        assert!(!fsm.is_generation_reaping(2));
        assert_eq!(fsm.queued_count(), 1);
        assert_eq!(fsm.accounted_reaping_bytes(), 256);
        assert_eq!(fsm.enqueued_total(), 1);
        assert_eq!(fsm.completed_total(), 0);
        fsm.check_invariants().expect("invariants hold");

        // Exact boundary RAM (256 + 256 == 512) succeeds; exceeding (256 + 257) fails.
        assert!(fsm.record_enqueued(2, 257).is_err());
        fsm.record_enqueued(2, 256).expect("enqueue gen 2");
        assert_eq!(fsm.queued_count(), 2);
        assert_eq!(fsm.accounted_reaping_bytes(), 512);
        assert_eq!(fsm.enqueued_total(), 2);
        fsm.check_invariants()
            .expect("exact max_queued_jobs and exact max_reaping_ram_bytes valid");
        assert_eq!(
            fsm.evaluate_admission(0, 10, 100, 10_000),
            ReapAdmissionDecision::FallbackSync(SyncFallbackReason::QueueFull)
        );
        assert!(fsm.record_enqueued(3, 0).is_err());
        fsm.record_sync_fallback();
        assert_eq!(fsm.sync_fallbacks_total(), 1);
        fsm.record_sync_fallback();
        assert_eq!(fsm.sync_fallbacks_total(), 2);

        assert!(!fsm.record_completed(99));
        assert!(fsm.record_completed(1));
        assert!(!fsm.is_generation_reaping(1));
        assert!(fsm.is_generation_reaping(2));
        assert_eq!(fsm.queued_count(), 1);
        assert_eq!(fsm.accounted_reaping_bytes(), 256);
        assert_eq!(fsm.completed_total(), 1);
        fsm.check_invariants()
            .expect("invariants after 1st complete");

        assert!(fsm.record_completed(2));
        assert_eq!(fsm.queued_count(), 0);
        assert_eq!(fsm.accounted_reaping_bytes(), 0);
        assert_eq!(fsm.completed_total(), 2);
        fsm.check_invariants().expect("invariants after drain");

        // Anti-vacuity checks on AsyncReaperBudgetFsm::check_invariants.
        let mut drifted = fsm.clone();
        drifted.accounted_reaping_bytes = 1;
        assert!(drifted.check_invariants().unwrap_err().contains("drifted"));

        let mut over_queue = fsm.clone();
        over_queue.in_flight.insert(10, 10);
        over_queue.in_flight.insert(11, 10);
        over_queue.in_flight.insert(12, 10);
        over_queue.accounted_reaping_bytes = 30;
        over_queue.enqueued_total += 3;
        assert!(
            over_queue
                .check_invariants()
                .unwrap_err()
                .contains("max_queued_jobs")
        );

        let mut over_ram = fsm.clone();
        over_ram.in_flight.insert(10, 513);
        over_ram.accounted_reaping_bytes = 513;
        over_ram.enqueued_total += 1;
        assert!(
            over_ram
                .check_invariants()
                .unwrap_err()
                .contains("max_reaping_ram_bytes")
        );

        let mut bad_completed = fsm.clone();
        bad_completed.completed_total = 99;
        assert!(
            bad_completed
                .check_invariants()
                .unwrap_err()
                .contains("conservation")
        );

        let mut zero_gen = fsm.clone();
        zero_gen.in_flight.insert(0, 0);
        zero_gen.enqueued_total += 1;
        assert!(
            zero_gen
                .check_invariants()
                .unwrap_err()
                .contains("generation 0")
        );
    }
}
