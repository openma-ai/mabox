//! Pure Sans-I/O Ring 1 FSM & Pareto Decision Policies for Sub-100ms
//! Strictly-Consistent Live Migration (Issue #246, ADR-025, `INV-S35`, `INV-L22`).
//!
//! Zero I/O, zero wall clock, zero RNG, zero async, zero locks, zero `unsafe`.
//! Mirrors `formal/ilvm/live_migration_pipeline.ilvm` 1-to-1 and implements:
//! 1. [`LiveMigrationPipelineFsm`]: decoupled freeze/prep slot admission,
//!    bounded `/dev/shm` quota with clean `NvmeFallback`, pre-copy round
//!    capping (`<= 2`), verified-transfer-before-hydrate (no Post-Copy), and
//!    monotonic epoch cutover with permanent source fencing.
//! 2. [`decide_precopy_strategy`] & [`decide_next_precopy_round`]: zero-config
//!    closed-form deadline, direct (`<= 100 ms`), and adaptive pulsed pre-copy
//!    ($\rho < 0.5$, $k \le 2$) decision law.
//! 3. [`plan_staging_and_pacing`]: deterministic `/dev/shm` quota + 85% RAM
//!    guardrail admission, decoupled freeze/prep slot bounds, LZ4 worker core
//!    sizing, and `85–90%` NIC pacing cap.
//! 4. [`evaluate_cutover_hold`]: bounded `50–150 ms` Edge Proxy cutover
//!    hold-buffer admission policy.

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Maximum adaptive pulsed pre-copy rounds before mandatory cutover.
pub const MAX_PRECOPY_ROUNDS: u8 = 2;
/// Small/fast Direct Stop-and-Copy threshold in milliseconds (`<= 100 ms`).
pub const DIRECT_CUTOVER_THRESHOLD_MS: u64 = 100;
/// Adaptive pre-copy stop threshold in milliseconds (`<= 50 ms`).
pub const PRECOPY_STOP_THRESHOLD_MS: u64 = 50;
/// Maximum remaining dirty-ratio percentage (`< 50%`) to justify a second pulse.
pub const PRECOPY_MAX_CONVERGENCE_PCT: u64 = 50;
/// Default bounded `/dev/shm` staging pool cap per host (512 MiB).
pub const DEFAULT_SHM_QUOTA_BYTES: u64 = 512 * 1024 * 1024;
/// Host physical RAM utilization guardrail (%) above which `/dev/shm` staging
/// must fall back to local `NVMe` to protect against host OOM.
pub const HOST_RAM_GUARDRAIL_PCT: u8 = 85;
/// Minimum and maximum Edge Proxy cutover hold-buffer durations (ms).
pub const MIN_CUTOVER_HOLD_MS: u64 = 50;
pub const MAX_CUTOVER_HOLD_MS: u64 = 150;
/// Default Edge Proxy cutover hold-buffer duration (ms).
pub const DEFAULT_CUTOVER_HOLD_MS: u64 = 100;

/// Lifecycle phase of a single live-migration pipeline execution.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum LiveMigrationPhase {
    Idle,
    Prepping,
    PreCopying,
    FrozenTransferring,
    VerifiedReady,
    CutoverCommitted,
    ResumedOnTarget,
    AbortedToSource,
}

/// Staging medium chosen for a frozen snapshot diff transfer.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum StagingMedium {
    Unallocated,
    ShmBounded,
    NvmeFallback,
}

/// Complete deterministic state of [`LiveMigrationPipelineFsm`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct LiveMigrationPipelineState {
    pub phase: LiveMigrationPhase,
    pub staging_medium: StagingMedium,
    pub active_writers: u8,
    pub owner_epoch: u64,
    pub source_fenced: bool,
    pub cutover_committed: bool,
    pub prep_slots_held: u8,
    pub freeze_slots_held: u8,
    pub shm_reserved_bytes: u64,
    pub shm_quota_bytes: u64,
    pub deadline_tight: bool,
    pub precopy_rounds: u8,
    pub transfer_verified: bool,
    pub async_cas_queued: bool,
}

impl LiveMigrationPipelineState {
    /// Creates an initial `Idle` pipeline state owned by source at `owner_epoch`.
    #[must_use]
    pub const fn new_idle(owner_epoch: u64, shm_quota_bytes: u64) -> Self {
        Self {
            phase: LiveMigrationPhase::Idle,
            staging_medium: StagingMedium::Unallocated,
            active_writers: 1,
            owner_epoch,
            source_fenced: false,
            cutover_committed: false,
            prep_slots_held: 0,
            freeze_slots_held: 0,
            shm_reserved_bytes: 0,
            shm_quota_bytes,
            deadline_tight: false,
            precopy_rounds: 0,
            transfer_verified: false,
            async_cas_queued: false,
        }
    }
}

/// Pure input events driving [`LiveMigrationPipelineFsm`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum LiveMigrationEvent {
    BeginPrep {
        deadline_tight: bool,
    },
    RunPrecopyPulse {
        expected_round: u8,
    },
    FreezeAndStream {
        diff_bytes: u64,
        host_shm_available: bool,
    },
    CompleteSha256Verify {
        digest_matched: bool,
    },
    CommitMonotonicCutover {
        expected_epoch: u64,
    },
    HydrateAndResumeTarget,
    AbortPreCutover,
}

/// Pure effects emitted by [`LiveMigrationPipelineFsm`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum LiveMigrationEffect {
    DropCleanPageCacheAndWarmTarget,
    StreamPrecopyDiffPulse { round: u8 },
    PauseSourceAndStreamLz4Sha256 { medium: StagingMedium },
    CommitControlPlaneEpoch { new_epoch: u64 },
    HydrateTargetAndEnqueueAsyncCas,
    ReleaseStagingAndResumeSource,
}

/// Pure rejection reasons for invalid or unsafe transitions.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum LiveMigrationError {
    InvalidPhase,
    PrecopyDisallowedUnderTightDeadline,
    PrecopyRoundCapExceeded,
    StalePrecopyRound,
    TransferNotVerified,
    StaleOwnerEpoch,
    RollbackForbiddenAfterCutover,
    ZeroEpochInvalid,
}

/// Pure Sans-I/O state machine mirroring `formal/ilvm/live_migration_pipeline.ilvm`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveMigrationPipelineFsm;

impl PureStateMachine for LiveMigrationPipelineFsm {
    type State = LiveMigrationPipelineState;
    type Event = LiveMigrationEvent;
    type Effect = LiveMigrationEffect;
    type Error = LiveMigrationError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.owner_epoch == 0 {
            return Err(LiveMigrationError::ZeroEpochInvalid);
        }
        let mut next = *state;
        match *event {
            LiveMigrationEvent::BeginPrep { deadline_tight } => {
                if state.phase != LiveMigrationPhase::Idle {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                next.phase = LiveMigrationPhase::Prepping;
                next.deadline_tight = deadline_tight;
                next.prep_slots_held = 1;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LiveMigrationEffect::DropCleanPageCacheAndWarmTarget],
                })
            }
            LiveMigrationEvent::RunPrecopyPulse { expected_round } => {
                if !matches!(
                    state.phase,
                    LiveMigrationPhase::Prepping | LiveMigrationPhase::PreCopying
                ) {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                if state.deadline_tight {
                    return Err(LiveMigrationError::PrecopyDisallowedUnderTightDeadline);
                }
                if state.precopy_rounds >= MAX_PRECOPY_ROUNDS {
                    return Err(LiveMigrationError::PrecopyRoundCapExceeded);
                }
                if expected_round != state.precopy_rounds {
                    return Err(LiveMigrationError::StalePrecopyRound);
                }
                next.precopy_rounds += 1;
                next.phase = LiveMigrationPhase::PreCopying;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LiveMigrationEffect::StreamPrecopyDiffPulse {
                        round: next.precopy_rounds,
                    }],
                })
            }
            LiveMigrationEvent::FreezeAndStream {
                diff_bytes,
                host_shm_available,
            } => {
                if !matches!(
                    state.phase,
                    LiveMigrationPhase::Prepping | LiveMigrationPhase::PreCopying
                ) {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                next.active_writers = 0;
                next.prep_slots_held = 0;
                next.freeze_slots_held = 1;
                let fits_shm = host_shm_available
                    && diff_bytes > 0
                    && state.shm_reserved_bytes.saturating_add(diff_bytes) <= state.shm_quota_bytes;
                if fits_shm {
                    next.shm_reserved_bytes += diff_bytes;
                    next.staging_medium = StagingMedium::ShmBounded;
                } else {
                    next.staging_medium = StagingMedium::NvmeFallback;
                }
                next.phase = LiveMigrationPhase::FrozenTransferring;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LiveMigrationEffect::PauseSourceAndStreamLz4Sha256 {
                        medium: next.staging_medium,
                    }],
                })
            }
            LiveMigrationEvent::CompleteSha256Verify { digest_matched } => {
                if state.phase != LiveMigrationPhase::FrozenTransferring {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                if digest_matched {
                    next.transfer_verified = true;
                    next.phase = LiveMigrationPhase::VerifiedReady;
                    Ok(StepOutcome {
                        state: next,
                        effects: Vec::new(),
                    })
                } else {
                    // Corrupted stream: abort strictly before cutover, release staging, resume source.
                    next.active_writers = 1;
                    next.freeze_slots_held = 0;
                    next.shm_reserved_bytes = 0;
                    next.staging_medium = StagingMedium::Unallocated;
                    next.transfer_verified = false;
                    next.phase = LiveMigrationPhase::AbortedToSource;
                    Ok(StepOutcome {
                        state: next,
                        effects: vec![LiveMigrationEffect::ReleaseStagingAndResumeSource],
                    })
                }
            }
            LiveMigrationEvent::CommitMonotonicCutover { expected_epoch } => {
                if state.phase != LiveMigrationPhase::VerifiedReady {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                if !state.transfer_verified {
                    return Err(LiveMigrationError::TransferNotVerified);
                }
                if expected_epoch != state.owner_epoch {
                    return Err(LiveMigrationError::StaleOwnerEpoch);
                }
                next.owner_epoch = state.owner_epoch.saturating_add(1);
                next.source_fenced = true;
                next.cutover_committed = true;
                next.phase = LiveMigrationPhase::CutoverCommitted;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LiveMigrationEffect::CommitControlPlaneEpoch {
                        new_epoch: next.owner_epoch,
                    }],
                })
            }
            LiveMigrationEvent::HydrateAndResumeTarget => {
                if state.phase != LiveMigrationPhase::CutoverCommitted {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                if !state.transfer_verified || !state.cutover_committed || !state.source_fenced {
                    return Err(LiveMigrationError::TransferNotVerified);
                }
                next.active_writers = 1;
                next.freeze_slots_held = 0;
                next.shm_reserved_bytes = 0;
                next.staging_medium = StagingMedium::Unallocated;
                next.async_cas_queued = true;
                next.phase = LiveMigrationPhase::ResumedOnTarget;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LiveMigrationEffect::HydrateTargetAndEnqueueAsyncCas],
                })
            }
            LiveMigrationEvent::AbortPreCutover => {
                if state.cutover_committed || state.source_fenced {
                    return Err(LiveMigrationError::RollbackForbiddenAfterCutover);
                }
                if !matches!(
                    state.phase,
                    LiveMigrationPhase::Prepping
                        | LiveMigrationPhase::PreCopying
                        | LiveMigrationPhase::FrozenTransferring
                        | LiveMigrationPhase::VerifiedReady
                ) {
                    return Err(LiveMigrationError::InvalidPhase);
                }
                next.active_writers = 1;
                next.prep_slots_held = 0;
                next.freeze_slots_held = 0;
                next.shm_reserved_bytes = 0;
                next.staging_medium = StagingMedium::Unallocated;
                next.transfer_verified = false;
                next.phase = LiveMigrationPhase::AbortedToSource;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LiveMigrationEffect::ReleaseStagingAndResumeSource],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.owner_epoch == 0 {
            return Err("INV-S35: owner_epoch must be >= 1");
        }
        if state.active_writers > 1 {
            return Err("INV-S35: split-brain active_writers > 1");
        }
        if matches!(
            state.phase,
            LiveMigrationPhase::VerifiedReady
                | LiveMigrationPhase::CutoverCommitted
                | LiveMigrationPhase::ResumedOnTarget
        ) && !state.transfer_verified
        {
            return Err("INV-S35: verified/cutover/resumed state without SHA-256 verification");
        }
        if state.cutover_committed && !state.source_fenced {
            return Err("INV-S35: cutover committed without permanent source fence");
        }
        if state.phase == LiveMigrationPhase::ResumedOnTarget
            && (!state.cutover_committed || state.active_writers != 1 || !state.async_cas_queued)
        {
            return Err(
                "INV-S35: ResumedOnTarget requires committed cutover, single writer, and queued async CAS",
            );
        }
        if state.phase == LiveMigrationPhase::AbortedToSource
            && (state.cutover_committed || state.source_fenced || state.active_writers != 1)
        {
            return Err(
                "INV-S35: AbortedToSource cannot occur after cutover/fence and must resume source",
            );
        }
        if state.prep_slots_held > 1 || state.freeze_slots_held > 1 {
            return Err("INV-S35: prep or freeze slot count exceeded bound");
        }
        if state.prep_slots_held > 0 && state.freeze_slots_held > 0 {
            return Err("INV-S35: prep and freeze slots cannot be held simultaneously");
        }
        if state.shm_reserved_bytes > state.shm_quota_bytes {
            return Err("INV-S35: /dev/shm reservation exceeded quota");
        }
        if matches!(
            state.phase,
            LiveMigrationPhase::Idle
                | LiveMigrationPhase::ResumedOnTarget
                | LiveMigrationPhase::AbortedToSource
        ) && (state.prep_slots_held != 0
            || state.freeze_slots_held != 0
            || state.shm_reserved_bytes != 0
            || state.staging_medium != StagingMedium::Unallocated)
        {
            return Err("INV-S35: settled phase leaked prep/freeze slots or /dev/shm");
        }
        if state.precopy_rounds > MAX_PRECOPY_ROUNDS {
            return Err("INV-S35: precopy_rounds exceeded MAX_PRECOPY_ROUNDS");
        }
        if state.deadline_tight && state.precopy_rounds > 0 {
            return Err("INV-S35: precopy occurred under tight evacuation deadline");
        }
        Ok(())
    }
}

/// Input parameters for the zero-config closed-form pre-copy decision law.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrecopyDecisionInput {
    /// Dirty memory diff bytes $M_{\text{diff}}$ relative to Golden Snapshot.
    pub diff_bytes: u64,
    /// Effective pipelined throughput $R_{\text{pipe}}$ in bytes/sec.
    pub pipeline_bytes_per_sec: u64,
    /// Fixed pause + vmstate + restore overhead $t_{\text{fix}}$ in ms.
    pub fixed_overhead_ms: u64,
    /// Overhead of one pulsed pre-copy round $t_{\text{pulse}}$ in ms.
    pub pulse_overhead_ms: u64,
    /// Remaining evacuation deadline budget $T_{\text{rem}}$ in ms (`None` = steady-state).
    pub remaining_deadline_ms: Option<u64>,
    /// True during emergency Spot / bulk host drain.
    pub emergency_drain: bool,
}

/// Zero-config pre-copy decision derived by [`decide_precopy_strategy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PrecopyStrategy {
    /// Force `k = 0` Direct Stop-and-Copy (emergency/tight deadline).
    DirectDeadlineGate { estimated_transfer_ms: u64 },
    /// Force `k = 0` Direct Stop-and-Copy (`M_diff / R_pipe <= 100 ms`).
    DirectSmallFast { estimated_transfer_ms: u64 },
    /// Run adaptive pulsed pre-copy starting at round 1 (hard cap `k <= 2`).
    AdaptivePulsed {
        max_rounds: u8,
        estimated_transfer_ms: u64,
    },
}

/// Computes `ceil(bytes * 1000 / bytes_per_sec)` without overflow or division by zero.
#[must_use]
pub fn estimate_transfer_ms(bytes: u64, bytes_per_sec: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    if bytes_per_sec == 0 {
        return u64::MAX;
    }
    let num = u128::from(bytes).saturating_mul(1_000);
    let den = u128::from(bytes_per_sec);
    let ms = num.div_ceil(den);
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// Zero-config closed-form Pre-Copy & Deadline Decision Law (ADR-025 §2).
#[must_use]
pub fn decide_precopy_strategy(input: &PrecopyDecisionInput) -> PrecopyStrategy {
    let transfer_ms = estimate_transfer_ms(input.diff_bytes, input.pipeline_bytes_per_sec);

    if input.emergency_drain {
        return PrecopyStrategy::DirectDeadlineGate {
            estimated_transfer_ms: transfer_ms,
        };
    }

    if let Some(rem_ms) = input.remaining_deadline_ms {
        // Deadline Gate: T_rem < 1.5 * (t_fix + t_pulse + 1.2 * transfer_ms)
        // Integer exact form: 10 * T_rem < 15 * (t_fix + t_pulse) + 18 * transfer_ms
        let lhs = u128::from(rem_ms).saturating_mul(10);
        let rhs = u128::from(input.fixed_overhead_ms)
            .saturating_add(u128::from(input.pulse_overhead_ms))
            .saturating_mul(15)
            .saturating_add(u128::from(transfer_ms).saturating_mul(18));
        if lhs < rhs {
            return PrecopyStrategy::DirectDeadlineGate {
                estimated_transfer_ms: transfer_ms,
            };
        }
    }

    if transfer_ms <= DIRECT_CUTOVER_THRESHOLD_MS {
        return PrecopyStrategy::DirectSmallFast {
            estimated_transfer_ms: transfer_ms,
        };
    }

    PrecopyStrategy::AdaptivePulsed {
        max_rounds: MAX_PRECOPY_ROUNDS,
        estimated_transfer_ms: transfer_ms,
    }
}

/// Post-round decision for adaptive pulsed pre-copy (`k = 1` → cutover or `k = 2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NextPrecopyDecision {
    CutoverNow,
    RunNextPulse { next_round: u8 },
}

/// Decides whether to run another pulsed pre-copy round or cut over immediately
/// after observing `round_dirty_bytes` relative to `prev_dirty_bytes`.
#[must_use]
pub fn decide_next_precopy_round(
    completed_rounds: u8,
    prev_dirty_bytes: u64,
    round_dirty_bytes: u64,
    pipeline_bytes_per_sec: u64,
) -> NextPrecopyDecision {
    if completed_rounds >= MAX_PRECOPY_ROUNDS || prev_dirty_bytes == 0 {
        return NextPrecopyDecision::CutoverNow;
    }
    let next_transfer_ms = estimate_transfer_ms(round_dirty_bytes, pipeline_bytes_per_sec);
    if next_transfer_ms <= PRECOPY_STOP_THRESHOLD_MS {
        return NextPrecopyDecision::CutoverNow;
    }
    // Cut over immediately if dirty ratio rho = M_k / M_{k-1} >= 0.50 (slow/diverging).
    let lhs = u128::from(round_dirty_bytes).saturating_mul(100);
    let rhs = u128::from(prev_dirty_bytes).saturating_mul(u128::from(PRECOPY_MAX_CONVERGENCE_PCT));
    if lhs >= rhs {
        return NextPrecopyDecision::CutoverNow;
    }
    NextPrecopyDecision::RunNextPulse {
        next_round: completed_rounds + 1,
    }
}

/// Host telemetry used to plan decoupled freeze/prep pacing and staging medium.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostMigrationPacingInput {
    pub host_logical_cpus: usize,
    pub link_capacity_mbps: u64,
    pub host_ram_used_pct: u8,
    pub shm_used_bytes: u64,
    pub shm_quota_bytes: u64,
    pub diff_bytes: u64,
    pub shm_available: bool,
    pub emergency_drain: bool,
}

/// Deterministic decoupled freeze/prep concurrency, staging, and NIC pacing plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MigrationPacingPlan {
    /// Active freeze-transfer slots per source host (`1..=2`).
    pub max_freeze_slots: usize,
    /// Background prep concurrency (`1..=2` steady-state, `4..=8` emergency drain).
    pub max_prep_concurrency: usize,
    /// Multi-core LZ4 worker threads (`min(nproc/4, 8)`, clamped `>= 1`).
    pub lz4_worker_threads: usize,
    /// Paced migration egress cap (`85%` steady-state, `90%` emergency drain).
    pub paced_bandwidth_mbps: u64,
    /// Selected staging medium (`ShmBounded` or `NvmeFallback`).
    pub staging_medium: StagingMedium,
}

/// Computes the zero-config decoupled pacing & staging plan (ADR-025 §3).
#[must_use]
pub fn plan_staging_and_pacing(input: &HostMigrationPacingInput) -> MigrationPacingPlan {
    let cpus = input.host_logical_cpus.max(1);
    let max_freeze_slots = if cpus >= 16 { 2 } else { 1 };
    let max_prep_concurrency = if input.emergency_drain {
        (cpus / 4).clamp(4, 8)
    } else if cpus >= 16 {
        2
    } else {
        1
    };
    let lz4_worker_threads = (cpus / 4).clamp(1, 8);
    let pacing_pct: u64 = if input.emergency_drain { 90 } else { 85 };
    let paced_bandwidth_mbps = if input.link_capacity_mbps == 0 {
        0
    } else {
        u64::try_from(
            ((u128::from(input.link_capacity_mbps) * u128::from(pacing_pct)) / 100).max(1),
        )
        .unwrap_or(u64::MAX)
    };
    let under_ram_guardrail = input.host_ram_used_pct < HOST_RAM_GUARDRAIL_PCT;
    let fits_shm = input.shm_available
        && under_ram_guardrail
        && input.diff_bytes > 0
        && input.shm_used_bytes.saturating_add(input.diff_bytes) <= input.shm_quota_bytes;
    let staging_medium = if fits_shm {
        StagingMedium::ShmBounded
    } else {
        StagingMedium::NvmeFallback
    };
    MigrationPacingPlan {
        max_freeze_slots,
        max_prep_concurrency,
        lz4_worker_threads,
        paced_bandwidth_mbps,
        staging_medium,
    }
}

/// Pure admission decision for Edge Proxy short cutover hold-buffer (`50–150 ms`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CutoverHoldDecision {
    ForwardImmediately,
    ParkUntilCutover { hold_budget_ms: u64 },
    RejectBufferFull,
}

/// Evaluates whether an in-flight Edge Proxy request should park briefly during
/// monotonic `epoch` cutover.
#[must_use]
pub fn evaluate_cutover_hold(
    cutover_in_progress: bool,
    requested_hold_ms: u64,
    parked_waiters: usize,
    max_parked_waiters: usize,
) -> CutoverHoldDecision {
    if !cutover_in_progress {
        return CutoverHoldDecision::ForwardImmediately;
    }
    if parked_waiters >= max_parked_waiters {
        return CutoverHoldDecision::RejectBufferFull;
    }
    CutoverHoldDecision::ParkUntilCutover {
        hold_budget_ms: requested_hold_ms.clamp(MIN_CUTOVER_HOLD_MS, MAX_CUTOVER_HOLD_MS),
    }
}

/// Parses Linux `/proc/meminfo` text into physical RAM utilization percentage (`0..=100`).
#[must_use]
pub fn parse_proc_meminfo_used_pct(meminfo: &str) -> Option<u8> {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            mem_total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    let total = mem_total_kb?;
    if total == 0 {
        return None;
    }
    let avail = mem_avail_kb.unwrap_or(0).min(total);
    let used = total.saturating_sub(avail);
    let pct = ((u128::from(used) * 100) / u128::from(total)).min(100) as u8;
    Some(pct)
}

/// Computes how many microseconds a token-bucket paced writer should sleep to
/// stay within `bytes_per_sec_cap`, ignoring sub-50us jitter.
#[must_use]
pub fn compute_pacing_sleep_micros(
    bytes_written: u64,
    bytes_per_sec_cap: u64,
    elapsed_micros: u128,
) -> u64 {
    if bytes_per_sec_cap == 0 || bytes_written == 0 {
        return 0;
    }
    let expected_micros = (u128::from(bytes_written) * 1_000_000) / u128::from(bytes_per_sec_cap);
    let sleep_micros =
        u64::try_from(expected_micros.saturating_sub(elapsed_micros)).unwrap_or(u64::MAX);
    if sleep_micros >= 50 { sleep_micros } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_live_migration_pipeline_and_anti_vacuity() {
        let init = LiveMigrationPipelineState::new_idle(1, 256);
        let events = [
            LiveMigrationEvent::BeginPrep {
                deadline_tight: false,
            },
            LiveMigrationEvent::BeginPrep {
                deadline_tight: true,
            },
            LiveMigrationEvent::RunPrecopyPulse { expected_round: 0 },
            LiveMigrationEvent::RunPrecopyPulse { expected_round: 1 },
            LiveMigrationEvent::RunPrecopyPulse { expected_round: 2 },
            LiveMigrationEvent::FreezeAndStream {
                diff_bytes: 128,
                host_shm_available: true,
            },
            LiveMigrationEvent::FreezeAndStream {
                diff_bytes: 512,
                host_shm_available: true,
            },
            LiveMigrationEvent::FreezeAndStream {
                diff_bytes: 128,
                host_shm_available: false,
            },
            LiveMigrationEvent::CompleteSha256Verify {
                digest_matched: true,
            },
            LiveMigrationEvent::CompleteSha256Verify {
                digest_matched: false,
            },
            LiveMigrationEvent::CommitMonotonicCutover { expected_epoch: 1 },
            LiveMigrationEvent::CommitMonotonicCutover { expected_epoch: 2 },
            LiveMigrationEvent::HydrateAndResumeTarget,
            LiveMigrationEvent::AbortPreCutover,
        ];
        let stats = bfs_verify::<LiveMigrationPipelineFsm, _>(init, |_| events.to_vec(), 10_000)
            .expect("exhaustive BFS must hold INV-S35 across all reachable states");
        assert!(!stats.truncated);
        assert!(stats.states_explored >= 15);
        assert!(stats.transitions_checked >= 100);

        // Happy path with SHM + 2 precopy rounds + cutover + resume.
        let StepOutcome {
            state: s1,
            effects: e1,
        } = LiveMigrationPipelineFsm::step(
            &init,
            &LiveMigrationEvent::BeginPrep {
                deadline_tight: false,
            },
        )
        .expect("begin prep");
        assert_eq!(
            e1,
            vec![LiveMigrationEffect::DropCleanPageCacheAndWarmTarget]
        );
        let StepOutcome {
            state: s2,
            effects: e2,
        } = LiveMigrationPipelineFsm::step(
            &s1,
            &LiveMigrationEvent::RunPrecopyPulse { expected_round: 0 },
        )
        .expect("round 1");
        assert_eq!(
            e2,
            vec![LiveMigrationEffect::StreamPrecopyDiffPulse { round: 1 }]
        );
        let StepOutcome {
            state: s3,
            effects: e3,
        } = LiveMigrationPipelineFsm::step(
            &s2,
            &LiveMigrationEvent::RunPrecopyPulse { expected_round: 1 },
        )
        .expect("round 2");
        assert_eq!(
            e3,
            vec![LiveMigrationEffect::StreamPrecopyDiffPulse { round: 2 }]
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &s3,
                &LiveMigrationEvent::RunPrecopyPulse { expected_round: 2 }
            ),
            Err(LiveMigrationError::PrecopyRoundCapExceeded)
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &s2,
                &LiveMigrationEvent::RunPrecopyPulse { expected_round: 0 }
            ),
            Err(LiveMigrationError::StalePrecopyRound)
        );

        let StepOutcome {
            state: s4,
            effects: e4,
        } = LiveMigrationPipelineFsm::step(
            &s3,
            &LiveMigrationEvent::FreezeAndStream {
                diff_bytes: 128,
                host_shm_available: true,
            },
        )
        .expect("freeze stream shm");
        assert_eq!(s4.staging_medium, StagingMedium::ShmBounded);
        assert_eq!(s4.shm_reserved_bytes, 128);
        assert_eq!(
            e4,
            vec![LiveMigrationEffect::PauseSourceAndStreamLz4Sha256 {
                medium: StagingMedium::ShmBounded
            }]
        );

        // Cannot commit cutover before SHA-256 verification.
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &s4,
                &LiveMigrationEvent::CommitMonotonicCutover { expected_epoch: 1 }
            ),
            Err(LiveMigrationError::InvalidPhase)
        );

        // Corrupted SHA-256 aborts cleanly to source.
        let StepOutcome {
            state: corrupt,
            effects: ec,
        } = LiveMigrationPipelineFsm::step(
            &s4,
            &LiveMigrationEvent::CompleteSha256Verify {
                digest_matched: false,
            },
        )
        .expect("corrupt verify aborts cleanly");
        assert_eq!(corrupt.phase, LiveMigrationPhase::AbortedToSource);
        assert_eq!(corrupt.shm_reserved_bytes, 0);
        assert_eq!(corrupt.freeze_slots_held, 0);
        assert_eq!(ec, vec![LiveMigrationEffect::ReleaseStagingAndResumeSource]);

        // Valid SHA-256 -> monotonic cutover -> hydrate & resume.
        let StepOutcome { state: s5, .. } = LiveMigrationPipelineFsm::step(
            &s4,
            &LiveMigrationEvent::CompleteSha256Verify {
                digest_matched: true,
            },
        )
        .expect("verify ok");
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &s5,
                &LiveMigrationEvent::CommitMonotonicCutover { expected_epoch: 99 }
            ),
            Err(LiveMigrationError::StaleOwnerEpoch)
        );
        let StepOutcome {
            state: s6,
            effects: e6,
        } = LiveMigrationPipelineFsm::step(
            &s5,
            &LiveMigrationEvent::CommitMonotonicCutover { expected_epoch: 1 },
        )
        .expect("commit cutover");
        assert_eq!(s6.owner_epoch, 2);
        assert!(s6.source_fenced);
        assert!(s6.cutover_committed);
        assert_eq!(
            e6,
            vec![LiveMigrationEffect::CommitControlPlaneEpoch { new_epoch: 2 }]
        );
        // Rollback strictly forbidden once cutover committed.
        assert_eq!(
            LiveMigrationPipelineFsm::step(&s6, &LiveMigrationEvent::AbortPreCutover),
            Err(LiveMigrationError::RollbackForbiddenAfterCutover)
        );
        let StepOutcome {
            state: s7,
            effects: e7,
        } = LiveMigrationPipelineFsm::step(&s6, &LiveMigrationEvent::HydrateAndResumeTarget)
            .expect("hydrate resume");
        assert_eq!(s7.phase, LiveMigrationPhase::ResumedOnTarget);
        assert_eq!(s7.freeze_slots_held, 0);
        assert_eq!(s7.shm_reserved_bytes, 0);
        assert_eq!(s7.staging_medium, StagingMedium::Unallocated);
        assert!(s7.async_cas_queued);
        assert_eq!(
            e7,
            vec![LiveMigrationEffect::HydrateTargetAndEnqueueAsyncCas]
        );

        // Tight deadline blocks precopy; oversized diff falls back to NVMe.
        let StepOutcome { state: dt, .. } = LiveMigrationPipelineFsm::step(
            &init,
            &LiveMigrationEvent::BeginPrep {
                deadline_tight: true,
            },
        )
        .expect("tight prep");
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &dt,
                &LiveMigrationEvent::RunPrecopyPulse { expected_round: 0 }
            ),
            Err(LiveMigrationError::PrecopyDisallowedUnderTightDeadline)
        );
        let StepOutcome { state: nvme, .. } = LiveMigrationPipelineFsm::step(
            &dt,
            &LiveMigrationEvent::FreezeAndStream {
                diff_bytes: 512,
                host_shm_available: true,
            },
        )
        .expect("nvme fallback");
        assert_eq!(nvme.staging_medium, StagingMedium::NvmeFallback);
        assert_eq!(nvme.shm_reserved_bytes, 0);

        // Pre-cutover abort from VerifiedReady resumes source cleanly.
        let StepOutcome {
            state: aborted,
            effects: ea,
        } = LiveMigrationPipelineFsm::step(&s5, &LiveMigrationEvent::AbortPreCutover)
            .expect("pre-cutover abort");
        assert_eq!(aborted.phase, LiveMigrationPhase::AbortedToSource);
        assert_eq!(ea, vec![LiveMigrationEffect::ReleaseStagingAndResumeSource]);

        // Zero-epoch guard & invalid phase guards.
        let mut zero_ep = init;
        zero_ep.owner_epoch = 0;
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &zero_ep,
                &LiveMigrationEvent::BeginPrep {
                    deadline_tight: false
                }
            ),
            Err(LiveMigrationError::ZeroEpochInvalid)
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(&init, &LiveMigrationEvent::AbortPreCutover),
            Err(LiveMigrationError::InvalidPhase)
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(&init, &LiveMigrationEvent::HydrateAndResumeTarget),
            Err(LiveMigrationError::InvalidPhase)
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &init,
                &LiveMigrationEvent::CompleteSha256Verify {
                    digest_matched: true
                }
            ),
            Err(LiveMigrationError::InvalidPhase)
        );

        // Anti-vacuity checks: every invariant branch must reject its exact violation.
        assert!(LiveMigrationPipelineFsm::check_invariants(&zero_ep).is_err());

        let mut split = init;
        split.active_writers = 2;
        assert!(LiveMigrationPipelineFsm::check_invariants(&split).is_err());

        let mut unverified_ready = s5;
        unverified_ready.transfer_verified = false;
        assert!(LiveMigrationPipelineFsm::check_invariants(&unverified_ready).is_err());
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &unverified_ready,
                &LiveMigrationEvent::CommitMonotonicCutover { expected_epoch: 1 }
            ),
            Err(LiveMigrationError::TransferNotVerified)
        );

        let mut unfenced_cutover = s6;
        unfenced_cutover.source_fenced = false;
        assert!(LiveMigrationPipelineFsm::check_invariants(&unfenced_cutover).is_err());
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &unfenced_cutover,
                &LiveMigrationEvent::HydrateAndResumeTarget
            ),
            Err(LiveMigrationError::TransferNotVerified)
        );
        // Each individual guard in HydrateAndResumeTarget and AbortPreCutover must fire alone.
        let mut unverified_cutover = s6;
        unverified_cutover.transfer_verified = false;
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &unverified_cutover,
                &LiveMigrationEvent::HydrateAndResumeTarget
            ),
            Err(LiveMigrationError::TransferNotVerified)
        );
        let mut uncommitted_cutover = s6;
        uncommitted_cutover.cutover_committed = false;
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &uncommitted_cutover,
                &LiveMigrationEvent::HydrateAndResumeTarget
            ),
            Err(LiveMigrationError::TransferNotVerified)
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(&unfenced_cutover, &LiveMigrationEvent::AbortPreCutover),
            Err(LiveMigrationError::RollbackForbiddenAfterCutover)
        );
        assert_eq!(
            LiveMigrationPipelineFsm::step(
                &uncommitted_cutover,
                &LiveMigrationEvent::AbortPreCutover
            ),
            Err(LiveMigrationError::RollbackForbiddenAfterCutover)
        );
        // Zero diff_bytes must fall back to NVMe rather than reserving 0-byte SHM.
        let StepOutcome {
            state: zero_diff, ..
        } = LiveMigrationPipelineFsm::step(
            &s1,
            &LiveMigrationEvent::FreezeAndStream {
                diff_bytes: 0,
                host_shm_available: true,
            },
        )
        .expect("zero diff nvme fallback");
        assert_eq!(zero_diff.staging_medium, StagingMedium::NvmeFallback);

        let mut no_async_cas = s7;
        no_async_cas.async_cas_queued = false;
        assert!(LiveMigrationPipelineFsm::check_invariants(&no_async_cas).is_err());

        let mut resumed_no_cutover = s7;
        resumed_no_cutover.cutover_committed = false;
        assert!(LiveMigrationPipelineFsm::check_invariants(&resumed_no_cutover).is_err());

        let mut resumed_no_writer = s7;
        resumed_no_writer.active_writers = 0;
        assert!(LiveMigrationPipelineFsm::check_invariants(&resumed_no_writer).is_err());

        let mut bad_abort = aborted;
        bad_abort.source_fenced = true;
        assert!(LiveMigrationPipelineFsm::check_invariants(&bad_abort).is_err());

        let mut bad_abort_writer = aborted;
        bad_abort_writer.active_writers = 0;
        assert!(LiveMigrationPipelineFsm::check_invariants(&bad_abort_writer).is_err());

        let mut bad_slots = s1;
        bad_slots.freeze_slots_held = 1;
        assert!(LiveMigrationPipelineFsm::check_invariants(&bad_slots).is_err());

        let mut excess_freeze = s4;
        excess_freeze.freeze_slots_held = 2;
        assert!(LiveMigrationPipelineFsm::check_invariants(&excess_freeze).is_err());

        // Exact quota equality must pass; 1 byte over must fail.
        let mut shm_exact = s4;
        shm_exact.shm_reserved_bytes = shm_exact.shm_quota_bytes;
        assert!(LiveMigrationPipelineFsm::check_invariants(&shm_exact).is_ok());

        let mut shm_over = s4;
        shm_over.shm_reserved_bytes = 257;
        assert!(LiveMigrationPipelineFsm::check_invariants(&shm_over).is_err());

        let mut leaked_settled = s7;
        leaked_settled.shm_reserved_bytes = 1;
        assert!(LiveMigrationPipelineFsm::check_invariants(&leaked_settled).is_err());

        let mut leaked_prep = s7;
        leaked_prep.prep_slots_held = 1;
        assert!(LiveMigrationPipelineFsm::check_invariants(&leaked_prep).is_err());

        let mut leaked_freeze = s7;
        leaked_freeze.freeze_slots_held = 1;
        assert!(LiveMigrationPipelineFsm::check_invariants(&leaked_freeze).is_err());

        let mut leaked_medium = s7;
        leaked_medium.staging_medium = StagingMedium::ShmBounded;
        assert!(LiveMigrationPipelineFsm::check_invariants(&leaked_medium).is_err());

        let mut too_many_pulses = s3;
        too_many_pulses.precopy_rounds = 3;
        assert!(LiveMigrationPipelineFsm::check_invariants(&too_many_pulses).is_err());

        let mut tight_pulse = dt;
        tight_pulse.precopy_rounds = 1;
        assert!(LiveMigrationPipelineFsm::check_invariants(&tight_pulse).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn closed_form_precopy_deadline_and_pacing_laws() {
        assert_eq!(estimate_transfer_ms(0, 1_000), 0);
        assert_eq!(estimate_transfer_ms(100, 0), u64::MAX);
        assert_eq!(estimate_transfer_ms(100_000_000, 2_000_000_000), 50);
        assert_eq!(estimate_transfer_ms(u64::MAX, 1), u64::MAX);
        assert_eq!(estimate_transfer_ms(u64::MAX, 1_000), u64::MAX);

        // Small/fast <= 100 ms -> DirectSmallFast.
        let small = decide_precopy_strategy(&PrecopyDecisionInput {
            diff_bytes: 100_000_000,
            pipeline_bytes_per_sec: 1_000_000_000,
            fixed_overhead_ms: 20,
            pulse_overhead_ms: 30,
            remaining_deadline_ms: None,
            emergency_drain: false,
        });
        assert_eq!(
            small,
            PrecopyStrategy::DirectSmallFast {
                estimated_transfer_ms: 100
            }
        );

        // Large with ample deadline -> AdaptivePulsed (max 2 rounds).
        let large = decide_precopy_strategy(&PrecopyDecisionInput {
            diff_bytes: 300_000_000,
            pipeline_bytes_per_sec: 1_000_000_000,
            fixed_overhead_ms: 20,
            pulse_overhead_ms: 30,
            remaining_deadline_ms: Some(1_000),
            emergency_drain: false,
        });
        assert_eq!(
            large,
            PrecopyStrategy::AdaptivePulsed {
                max_rounds: 2,
                estimated_transfer_ms: 300
            }
        );

        // Tight deadline (< 1.5*(20+30+1.2*300) = 615 ms) -> DirectDeadlineGate.
        let tight = decide_precopy_strategy(&PrecopyDecisionInput {
            diff_bytes: 300_000_000,
            pipeline_bytes_per_sec: 1_000_000_000,
            fixed_overhead_ms: 20,
            pulse_overhead_ms: 30,
            remaining_deadline_ms: Some(614),
            emergency_drain: false,
        });
        assert_eq!(
            tight,
            PrecopyStrategy::DirectDeadlineGate {
                estimated_transfer_ms: 300
            }
        );

        // Exact boundary 615 ms is NOT < 615 ms -> AdaptivePulsed.
        let exact_ok = decide_precopy_strategy(&PrecopyDecisionInput {
            diff_bytes: 300_000_000,
            pipeline_bytes_per_sec: 1_000_000_000,
            fixed_overhead_ms: 20,
            pulse_overhead_ms: 30,
            remaining_deadline_ms: Some(615),
            emergency_drain: false,
        });
        assert_eq!(
            exact_ok,
            PrecopyStrategy::AdaptivePulsed {
                max_rounds: 2,
                estimated_transfer_ms: 300
            }
        );

        // Emergency drain always forces DirectDeadlineGate.
        let emerg = decide_precopy_strategy(&PrecopyDecisionInput {
            diff_bytes: 300_000_000,
            pipeline_bytes_per_sec: 1_000_000_000,
            fixed_overhead_ms: 20,
            pulse_overhead_ms: 30,
            remaining_deadline_ms: None,
            emergency_drain: true,
        });
        assert_eq!(
            emerg,
            PrecopyStrategy::DirectDeadlineGate {
                estimated_transfer_ms: 300
            }
        );

        // Next round convergence law: rho < 0.50 and transfer > 50 ms -> RunNextPulse(2).
        assert_eq!(
            decide_next_precopy_round(1, 400_000_000, 100_000_000, 1_000_000_000),
            NextPrecopyDecision::RunNextPulse { next_round: 2 }
        );
        // Transfer <= 50 ms -> CutoverNow.
        assert_eq!(
            decide_next_precopy_round(1, 400_000_000, 50_000_000, 1_000_000_000),
            NextPrecopyDecision::CutoverNow
        );
        // rho == 0.50 -> CutoverNow (slow convergence).
        assert_eq!(
            decide_next_precopy_round(1, 400_000_000, 200_000_000, 1_000_000_000),
            NextPrecopyDecision::CutoverNow
        );
        // Round cap == 2 -> CutoverNow.
        assert_eq!(
            decide_next_precopy_round(2, 400_000_000, 100_000_000, 1_000_000_000),
            NextPrecopyDecision::CutoverNow
        );
        assert_eq!(
            decide_next_precopy_round(1, 0, 0, 1_000_000_000),
            NextPrecopyDecision::CutoverNow
        );

        // Decoupled staging & pacing planner.
        let steady_64c = plan_staging_and_pacing(&HostMigrationPacingInput {
            host_logical_cpus: 64,
            link_capacity_mbps: 10_000,
            host_ram_used_pct: 60,
            shm_used_bytes: 0,
            shm_quota_bytes: DEFAULT_SHM_QUOTA_BYTES,
            diff_bytes: 128 * 1024 * 1024,
            shm_available: true,
            emergency_drain: false,
        });
        assert_eq!(steady_64c.max_freeze_slots, 2);
        assert_eq!(steady_64c.max_prep_concurrency, 2);
        assert_eq!(steady_64c.lz4_worker_threads, 8);
        assert_eq!(steady_64c.paced_bandwidth_mbps, 8_500);
        assert_eq!(steady_64c.staging_medium, StagingMedium::ShmBounded);

        let emerg_small = plan_staging_and_pacing(&HostMigrationPacingInput {
            host_logical_cpus: 8,
            link_capacity_mbps: 1_000,
            host_ram_used_pct: 85,
            shm_used_bytes: 0,
            shm_quota_bytes: DEFAULT_SHM_QUOTA_BYTES,
            diff_bytes: 64 * 1024 * 1024,
            shm_available: true,
            emergency_drain: true,
        });
        assert_eq!(emerg_small.max_freeze_slots, 1);
        assert_eq!(emerg_small.max_prep_concurrency, 4);
        assert_eq!(emerg_small.lz4_worker_threads, 2);
        assert_eq!(emerg_small.paced_bandwidth_mbps, 900);
        assert_eq!(emerg_small.staging_medium, StagingMedium::NvmeFallback);

        // 24-core emergency drain distinguishes `cpus / 4 == 6` from `cpus % 4 == 0`,
        // and `diff_bytes == 0` must fall back to NvmeFallback.
        let emerg_24c = plan_staging_and_pacing(&HostMigrationPacingInput {
            host_logical_cpus: 24,
            link_capacity_mbps: 0,
            host_ram_used_pct: 40,
            shm_used_bytes: 0,
            shm_quota_bytes: DEFAULT_SHM_QUOTA_BYTES,
            diff_bytes: 0,
            shm_available: true,
            emergency_drain: true,
        });
        assert_eq!(emerg_24c.max_freeze_slots, 2);
        assert_eq!(emerg_24c.max_prep_concurrency, 6);
        assert_eq!(emerg_24c.lz4_worker_threads, 6);
        assert_eq!(emerg_24c.paced_bandwidth_mbps, 0);
        assert_eq!(emerg_24c.staging_medium, StagingMedium::NvmeFallback);

        // Edge Proxy cutover hold-buffer decisions.
        assert_eq!(
            evaluate_cutover_hold(false, 100, 0, 64),
            CutoverHoldDecision::ForwardImmediately
        );
        assert_eq!(
            evaluate_cutover_hold(true, 10, 0, 64),
            CutoverHoldDecision::ParkUntilCutover {
                hold_budget_ms: MIN_CUTOVER_HOLD_MS
            }
        );
        assert_eq!(
            evaluate_cutover_hold(true, 500, 10, 64),
            CutoverHoldDecision::ParkUntilCutover {
                hold_budget_ms: MAX_CUTOVER_HOLD_MS
            }
        );
        assert_eq!(
            evaluate_cutover_hold(true, 100, 64, 64),
            CutoverHoldDecision::RejectBufferFull
        );

        // Pure /proc/meminfo RAM percentage parser.
        let low = "MemTotal:       16000000 kB\nMemAvailable:   12000000 kB\n";
        assert_eq!(parse_proc_meminfo_used_pct(low), Some(25));
        let high = "MemTotal:       16000000 kB\nMemAvailable:    1600000 kB\n";
        assert_eq!(parse_proc_meminfo_used_pct(high), Some(90));
        assert_eq!(parse_proc_meminfo_used_pct("MemTotal: 0 kB\n"), None);
        assert_eq!(parse_proc_meminfo_used_pct("Other: 100 kB\n"), None);

        // Pure token-bucket pacing sleep helper boundaries.
        assert_eq!(compute_pacing_sleep_micros(0, 1_000_000, 0), 0);
        assert_eq!(compute_pacing_sleep_micros(1000, 0, 0), 0);
        assert_eq!(compute_pacing_sleep_micros(100, 1_000_000, 0), 100);
        assert_eq!(compute_pacing_sleep_micros(100, 1_000_000, 50), 50);
        assert_eq!(compute_pacing_sleep_micros(100, 1_000_000, 51), 0);
        assert_eq!(compute_pacing_sleep_micros(100, 1_000_000, 100), 0);
        assert_eq!(compute_pacing_sleep_micros(100, 1_000_000, 200), 0);
    }
}
