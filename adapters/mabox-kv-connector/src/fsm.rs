//! Pure Sans-I/O Ring 1 FSM for Zero-Invasion External AI/RL Adapters
//! (`formal/ilvm/ai_rl_adapter_lifecycle.ilvm`, Issue #237, `INV-S47`, `INV-L35`,
//! `INV-SEC13`).
//!
//! Lives strictly inside `adapters/` so core `mabox` binaries (`mabox-control`,
//! `mabox-node`, `mabox-proxy`) remain 100% domain-agnostic Stateful `FaaS`
//! primitives.

use std::fmt;

use mabox_core::fsm::{PureStateMachine, StepOutcome};

/// Default 2-competitive ski-rental KV offload idle threshold (~250 ms).
pub const DEFAULT_SKI_RENTAL_OFFLOAD_THRESHOLD_MS: u64 = 250;

/// Lifecycle phase of an active RL rollout trajectory's KV cache.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TrajectoryKvPhase {
    Decoding,
    InToolCall,
    Offloading,
    Offloaded,
    Prefetching,
    Reclaimed,
}

/// Lifecycle phase of an atomic multi-rank `PyTorch` DCP checkpoint barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DcpBarrierPhase {
    Idle,
    Staging,
    Committed,
    Aborted,
}

/// Pure discrete state for [`AiRlAdapterLifecycleFsm`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AiRlAdapterLifecycleState {
    pub traj_phase: TrajectoryKvPhase,
    pub idle_ms: u64,
    pub offload_threshold_ms: u64,
    pub traj_gen: u64,
    pub current_gen: u64,
    pub partial_rollout_allowed: bool,
    pub kv_in_tier2: bool,
    pub shared_prefix_pins: u32,
    pub shared_prefix_resident: bool,
    pub dcp_phase: DcpBarrierPhase,
    pub dcp_world_size: u32,
    pub dcp_staged_ranks: u32,
    pub dcp_committed_step: u64,
    pub tenant_salt_valid: bool,
    pub needs_reconcile: bool,
}

impl AiRlAdapterLifecycleState {
    /// Constructs a valid initial adapter lifecycle state.
    #[must_use]
    pub const fn new(offload_threshold_ms: u64, dcp_world_size: u32) -> Self {
        Self {
            traj_phase: TrajectoryKvPhase::Decoding,
            idle_ms: 0,
            offload_threshold_ms,
            traj_gen: 1,
            current_gen: 1,
            partial_rollout_allowed: false,
            kv_in_tier2: false,
            shared_prefix_pins: 0,
            shared_prefix_resident: true,
            dcp_phase: DcpBarrierPhase::Idle,
            dcp_world_size,
            dcp_staged_ranks: 0,
            dcp_committed_step: 0,
            tenant_salt_valid: true,
            needs_reconcile: false,
        }
    }
}

/// Events driving [`AiRlAdapterLifecycleFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AiRlAdapterEvent {
    StartToolCall,
    ObserveToolIdle { elapsed_ms: u64 },
    FinishShortToolCall,
    BeginSkiRentalOffload,
    CompleteOffload,
    AbortOffload,
    ExecExitedTriggerPrefetch,
    CompletePrefetch,
    AbortPrefetch,
    SetPartialRollout { allowed: bool },
    SyncPolicyWeightsEvictTag { new_gen: u64 },
    RestartReclaimedTrajectory,
    PinSharedPrefix,
    UnpinSharedPrefix,
    LruPressureEvictSharedPrefix,
    ReloadSharedPrefix,
    StageDcpRank,
    CommitDcpManifest,
    SpotSigtermAbortPartialDcp,
    SetTenantSaltValid { valid: bool },
    ReconcileAmbiguousRpc,
}

/// Declarative effects emitted by [`AiRlAdapterLifecycleFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AiRlAdapterEffect {
    OffloadKvToTier2 { policy_gen: u64 },
    PrefetchKvToHbm { policy_gen: u64 },
    ReclaimStaleKv { stale_gen: u64 },
    EvictByTag { evicted_gen: u64 },
    CommitDcpManifest { step: u64 },
    AbortPartialDcp { preserved_step: u64 },
}

/// Fail-closed validation errors returned by [`AiRlAdapterLifecycleFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AiRlAdapterError {
    InvalidTenantSalt,
    ReconcilePending,
    PrematureSkiRentalOffload { idle_ms: u64, threshold_ms: u64 },
    PinnedPrefixProtected { pins: u32 },
    IncompleteDcpBarrier { staged: u32, world_size: u32 },
    InvalidTransition(&'static str),
}

impl fmt::Display for AiRlAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTenantSalt => {
                f.write_str("missing or invalid gateway tenant cache_salt (INV-SEC13)")
            }
            Self::ReconcilePending => {
                f.write_str("ambiguous BulkMemory/DCP RPC reconciliation pending")
            }
            Self::PrematureSkiRentalOffload {
                idle_ms,
                threshold_ms,
            } => write!(
                f,
                "premature ski-rental KV offload: idle={idle_ms}ms < threshold={threshold_ms}ms (INV-S47)"
            ),
            Self::PinnedPrefixProtected { pins } => write!(
                f,
                "shared prompt prefix holds {pins} active pin(s) and cannot be LRU-evicted (INV-S47)"
            ),
            Self::IncompleteDcpBarrier { staged, world_size } => write!(
                f,
                "cannot commit DCP manifest: staged_ranks={staged} != world_size={world_size} (INV-S47)"
            ),
            Self::InvalidTransition(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AiRlAdapterError {}

/// Validates gateway-enforced `(tenant_id, cache_salt)` namespace inputs fail-closed
/// (`INV-SEC13`, aligned with `#233` `validate_shared_tenancy_cache_salt`).
///
/// # Errors
///
/// Returns an error if `tenant_id` is empty/contains unsafe separators or if
/// `cache_salt` is not a 64-character lowercase hexadecimal 256-bit token.
pub fn validate_tenant_namespace(tenant_id: &str, cache_salt: &str) -> Result<(), String> {
    if tenant_id.is_empty()
        || tenant_id.len() > 128
        || !tenant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || tenant_id.contains("..")
    {
        return Err(format!(
            "invalid tenant_id {tenant_id:?}: must be 1..=128 ASCII [A-Za-z0-9._-] without '..'"
        ));
    }
    if cache_salt.len() != 64
        || !cache_salt
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid cache_salt: must be a 64-hex-char lowercase 256-bit salt".to_owned());
    }
    Ok(())
}

/// Validates a logical key suffix (block hash, checkpoint step key, or replay chunk ID)
/// against traversal and control characters fail-closed (`INV-SEC13`).
///
/// # Errors
///
/// Returns an error if `key` is empty, exceeds 512 bytes, contains `..`, leading `/`,
/// or non-printable ASCII characters.
pub fn validate_key_component(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 512
        || key.starts_with('/')
        || key.contains("..")
        || key.contains('\0')
        || !key.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(format!("invalid key component {key:?}"));
    }
    Ok(())
}

/// Pure Sans-I/O state machine mirroring `formal/ilvm/ai_rl_adapter_lifecycle.ilvm`.
pub struct AiRlAdapterLifecycleFsm;

impl PureStateMachine for AiRlAdapterLifecycleFsm {
    type State = AiRlAdapterLifecycleState;
    type Event = AiRlAdapterEvent;
    type Effect = AiRlAdapterEffect;
    type Error = AiRlAdapterError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            AiRlAdapterEvent::StartToolCall => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::Decoding {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "start_tool_call requires Decoding",
                    ));
                }
                next.traj_phase = TrajectoryKvPhase::InToolCall;
                next.idle_ms = 0;
            }
            AiRlAdapterEvent::ObserveToolIdle { elapsed_ms } => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::InToolCall {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "observe_tool_idle requires InToolCall",
                    ));
                }
                next.idle_ms = state.idle_ms.saturating_add(*elapsed_ms);
            }
            AiRlAdapterEvent::FinishShortToolCall => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::InToolCall
                    || state.idle_ms >= state.offload_threshold_ms
                {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "finish_short_tool_call requires InToolCall below ski-rental threshold",
                    ));
                }
                next.traj_phase = TrajectoryKvPhase::Decoding;
                next.idle_ms = 0;
            }
            AiRlAdapterEvent::BeginSkiRentalOffload => {
                if !state.tenant_salt_valid {
                    return Err(AiRlAdapterError::InvalidTenantSalt);
                }
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::InToolCall {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "begin_ski_rental_offload requires InToolCall",
                    ));
                }
                if state.idle_ms < state.offload_threshold_ms {
                    return Err(AiRlAdapterError::PrematureSkiRentalOffload {
                        idle_ms: state.idle_ms,
                        threshold_ms: state.offload_threshold_ms,
                    });
                }
                next.traj_phase = TrajectoryKvPhase::Offloading;
                next.needs_reconcile = true;
                effects.push(AiRlAdapterEffect::OffloadKvToTier2 {
                    policy_gen: state.traj_gen,
                });
            }
            AiRlAdapterEvent::CompleteOffload => {
                if state.traj_phase != TrajectoryKvPhase::Offloading {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "complete_offload requires Offloading",
                    ));
                }
                next.kv_in_tier2 = true;
                next.traj_phase = TrajectoryKvPhase::Offloaded;
                next.needs_reconcile = false;
            }
            AiRlAdapterEvent::AbortOffload => {
                if state.traj_phase != TrajectoryKvPhase::Offloading {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "abort_offload requires Offloading",
                    ));
                }
                next.traj_phase = TrajectoryKvPhase::InToolCall;
                next.needs_reconcile = false;
            }
            AiRlAdapterEvent::ExecExitedTriggerPrefetch => {
                if !state.tenant_salt_valid {
                    return Err(AiRlAdapterError::InvalidTenantSalt);
                }
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::Offloaded || !state.kv_in_tier2 {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "exec_exited_trigger_prefetch requires Offloaded KV in Tier-2",
                    ));
                }
                if state.traj_gen < state.current_gen && !state.partial_rollout_allowed {
                    next.kv_in_tier2 = false;
                    next.traj_phase = TrajectoryKvPhase::Reclaimed;
                    next.idle_ms = 0;
                    effects.push(AiRlAdapterEffect::ReclaimStaleKv {
                        stale_gen: state.traj_gen,
                    });
                } else {
                    next.traj_phase = TrajectoryKvPhase::Prefetching;
                    next.needs_reconcile = true;
                    effects.push(AiRlAdapterEffect::PrefetchKvToHbm {
                        policy_gen: state.traj_gen,
                    });
                }
            }
            AiRlAdapterEvent::CompletePrefetch => {
                if state.traj_phase != TrajectoryKvPhase::Prefetching {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "complete_prefetch requires Prefetching",
                    ));
                }
                next.traj_phase = TrajectoryKvPhase::Decoding;
                next.idle_ms = 0;
                next.needs_reconcile = false;
            }
            AiRlAdapterEvent::AbortPrefetch => {
                if state.traj_phase != TrajectoryKvPhase::Prefetching {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "abort_prefetch requires Prefetching",
                    ));
                }
                next.traj_phase = TrajectoryKvPhase::Offloaded;
                next.needs_reconcile = false;
            }
            AiRlAdapterEvent::SetPartialRollout { allowed } => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::Decoding {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "set_partial_rollout requires Decoding",
                    ));
                }
                next.partial_rollout_allowed = *allowed;
            }
            AiRlAdapterEvent::SyncPolicyWeightsEvictTag { new_gen } => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase == TrajectoryKvPhase::Prefetching
                    || *new_gen <= state.current_gen
                {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "sync_policy_weights requires strictly increasing generation outside Prefetching",
                    ));
                }
                let prev_gen = state.current_gen;
                next.current_gen = *new_gen;
                effects.push(AiRlAdapterEffect::EvictByTag {
                    evicted_gen: prev_gen,
                });
                if state.traj_phase == TrajectoryKvPhase::Offloaded
                    && state.traj_gen < *new_gen
                    && !state.partial_rollout_allowed
                {
                    next.kv_in_tier2 = false;
                    next.traj_phase = TrajectoryKvPhase::Reclaimed;
                    next.idle_ms = 0;
                }
            }
            AiRlAdapterEvent::RestartReclaimedTrajectory => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.traj_phase != TrajectoryKvPhase::Reclaimed {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "restart_reclaimed_trajectory requires Reclaimed",
                    ));
                }
                next.traj_gen = state.current_gen;
                next.traj_phase = TrajectoryKvPhase::Decoding;
                next.idle_ms = 0;
            }
            AiRlAdapterEvent::PinSharedPrefix => {
                if !state.tenant_salt_valid {
                    return Err(AiRlAdapterError::InvalidTenantSalt);
                }
                if !state.shared_prefix_resident {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "cannot pin non-resident shared prefix",
                    ));
                }
                next.shared_prefix_pins = state.shared_prefix_pins.saturating_add(1);
            }
            AiRlAdapterEvent::UnpinSharedPrefix => {
                if state.shared_prefix_pins == 0 {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "cannot unpin shared prefix with zero pins",
                    ));
                }
                next.shared_prefix_pins = state.shared_prefix_pins - 1;
            }
            AiRlAdapterEvent::LruPressureEvictSharedPrefix => {
                if !state.shared_prefix_resident {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "shared prefix already evicted",
                    ));
                }
                if state.shared_prefix_pins > 0 {
                    return Err(AiRlAdapterError::PinnedPrefixProtected {
                        pins: state.shared_prefix_pins,
                    });
                }
                next.shared_prefix_resident = false;
            }
            AiRlAdapterEvent::ReloadSharedPrefix => {
                if !state.tenant_salt_valid {
                    return Err(AiRlAdapterError::InvalidTenantSalt);
                }
                if state.shared_prefix_resident {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "shared prefix already resident",
                    ));
                }
                next.shared_prefix_resident = true;
            }
            AiRlAdapterEvent::StageDcpRank => {
                if !state.tenant_salt_valid {
                    return Err(AiRlAdapterError::InvalidTenantSalt);
                }
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.dcp_world_size == 0 || state.dcp_staged_ranks >= state.dcp_world_size {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "all DCP ranks already staged or zero world_size",
                    ));
                }
                next.dcp_phase = DcpBarrierPhase::Staging;
                next.dcp_staged_ranks = state.dcp_staged_ranks + 1;
            }
            AiRlAdapterEvent::CommitDcpManifest => {
                if !state.tenant_salt_valid {
                    return Err(AiRlAdapterError::InvalidTenantSalt);
                }
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.dcp_phase != DcpBarrierPhase::Staging {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "commit_dcp_manifest requires Staging",
                    ));
                }
                if state.dcp_staged_ranks != state.dcp_world_size {
                    return Err(AiRlAdapterError::IncompleteDcpBarrier {
                        staged: state.dcp_staged_ranks,
                        world_size: state.dcp_world_size,
                    });
                }
                next.dcp_committed_step = state.dcp_committed_step.saturating_add(1);
                next.dcp_staged_ranks = 0;
                next.dcp_phase = DcpBarrierPhase::Committed;
                effects.push(AiRlAdapterEffect::CommitDcpManifest {
                    step: next.dcp_committed_step,
                });
            }
            AiRlAdapterEvent::SpotSigtermAbortPartialDcp => {
                if state.needs_reconcile {
                    return Err(AiRlAdapterError::ReconcilePending);
                }
                if state.dcp_phase != DcpBarrierPhase::Staging
                    || state.dcp_staged_ranks >= state.dcp_world_size
                {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "spot_sigterm_abort_partial_dcp requires incomplete Staging barrier",
                    ));
                }
                next.dcp_staged_ranks = 0;
                next.dcp_phase = DcpBarrierPhase::Aborted;
                effects.push(AiRlAdapterEffect::AbortPartialDcp {
                    preserved_step: state.dcp_committed_step,
                });
            }
            AiRlAdapterEvent::SetTenantSaltValid { valid } => {
                if !*valid
                    && (state.needs_reconcile
                        || state.traj_phase != TrajectoryKvPhase::Decoding
                        || state.dcp_phase == DcpBarrierPhase::Staging)
                {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "cannot invalidate tenant salt mid-flight",
                    ));
                }
                next.tenant_salt_valid = *valid;
            }
            AiRlAdapterEvent::ReconcileAmbiguousRpc => {
                if !state.needs_reconcile {
                    return Err(AiRlAdapterError::InvalidTransition(
                        "no ambiguous RPC pending reconciliation",
                    ));
                }
                if state.traj_phase == TrajectoryKvPhase::Offloading {
                    next.traj_phase = if state.kv_in_tier2 {
                        TrajectoryKvPhase::Offloaded
                    } else {
                        TrajectoryKvPhase::InToolCall
                    };
                }
                if state.traj_phase == TrajectoryKvPhase::Prefetching {
                    next.traj_phase = TrajectoryKvPhase::Offloaded;
                }
                if state.dcp_phase == DcpBarrierPhase::Staging {
                    next.dcp_staged_ranks = 0;
                    next.dcp_phase = DcpBarrierPhase::Aborted;
                }
                next.needs_reconcile = false;
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.traj_gen == 0 || state.current_gen == 0 || state.traj_gen > state.current_gen {
            return Err("INV-S47 violated: invalid policy generation ordering");
        }
        if matches!(
            state.traj_phase,
            TrajectoryKvPhase::Offloading | TrajectoryKvPhase::Offloaded
        ) && state.idle_ms < state.offload_threshold_ms
        {
            return Err("INV-S47 violated: premature ski-rental KV offload");
        }
        if state.traj_phase == TrajectoryKvPhase::Offloaded && !state.kv_in_tier2 {
            return Err("INV-S47 violated: Offloaded trajectory missing Tier-2 KV");
        }
        if state.traj_phase == TrajectoryKvPhase::Prefetching
            && (!state.kv_in_tier2
                || (state.traj_gen < state.current_gen && !state.partial_rollout_allowed))
        {
            return Err(
                "INV-S47 violated: stale-generation prefetch admitted without partial rollout",
            );
        }
        if state.shared_prefix_pins > 0 && !state.shared_prefix_resident {
            return Err("INV-S47 violated: pinned shared prompt prefix was evicted");
        }
        if state.dcp_staged_ranks > state.dcp_world_size {
            return Err("INV-S47 violated: DCP staged ranks exceed world_size");
        }
        if state.dcp_phase == DcpBarrierPhase::Committed
            && (state.dcp_staged_ranks != 0 || state.dcp_committed_step == 0)
        {
            return Err("INV-S47 violated: invalid committed DCP manifest barrier");
        }
        if state.dcp_phase == DcpBarrierPhase::Aborted && state.dcp_staged_ranks != 0 {
            return Err("INV-S47 violated: aborted DCP barrier retained staged shards");
        }
        if !state.tenant_salt_valid
            && (matches!(
                state.traj_phase,
                TrajectoryKvPhase::Offloading | TrajectoryKvPhase::Prefetching
            ) || state.dcp_phase == DcpBarrierPhase::Staging)
        {
            return Err(
                "INV-SEC13 violated: active KV/DCP mutation without valid tenant cache_salt",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_core::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_ai_rl_adapter_lifecycle_and_anti_vacuity() {
        let init = AiRlAdapterLifecycleState::new(250, 2);
        let report = bfs_verify::<AiRlAdapterLifecycleFsm, _>(
            init.clone(),
            |state| {
                let mut actions = vec![
                    AiRlAdapterEvent::StartToolCall,
                    AiRlAdapterEvent::FinishShortToolCall,
                    AiRlAdapterEvent::BeginSkiRentalOffload,
                    AiRlAdapterEvent::CompleteOffload,
                    AiRlAdapterEvent::AbortOffload,
                    AiRlAdapterEvent::ExecExitedTriggerPrefetch,
                    AiRlAdapterEvent::CompletePrefetch,
                    AiRlAdapterEvent::AbortPrefetch,
                    AiRlAdapterEvent::SetPartialRollout { allowed: true },
                    AiRlAdapterEvent::SetPartialRollout { allowed: false },
                    AiRlAdapterEvent::RestartReclaimedTrajectory,
                    AiRlAdapterEvent::UnpinSharedPrefix,
                    AiRlAdapterEvent::LruPressureEvictSharedPrefix,
                    AiRlAdapterEvent::ReloadSharedPrefix,
                    AiRlAdapterEvent::StageDcpRank,
                    AiRlAdapterEvent::SpotSigtermAbortPartialDcp,
                    AiRlAdapterEvent::SetTenantSaltValid { valid: false },
                    AiRlAdapterEvent::SetTenantSaltValid { valid: true },
                    AiRlAdapterEvent::ReconcileAmbiguousRpc,
                ];
                if state.idle_ms < state.offload_threshold_ms {
                    actions.push(AiRlAdapterEvent::ObserveToolIdle { elapsed_ms: 125 });
                }
                if state.current_gen < 2 {
                    actions.push(AiRlAdapterEvent::SyncPolicyWeightsEvictTag {
                        new_gen: state.current_gen + 1,
                    });
                }
                if state.shared_prefix_pins < 2 {
                    actions.push(AiRlAdapterEvent::PinSharedPrefix);
                }
                if state.dcp_committed_step < 2 {
                    actions.push(AiRlAdapterEvent::CommitDcpManifest);
                }
                actions
            },
            20_000,
        )
        .expect("exhaustive BFS must satisfy all INV-S47 / INV-SEC13 invariants");
        assert!(!report.truncated);
        assert!(report.states_explored > 500);

        // Anti-vacuity checks: intentionally corrupt state -> check_invariants MUST fail!
        let mut bad_premature = init.clone();
        bad_premature.traj_phase = TrajectoryKvPhase::Offloaded;
        bad_premature.kv_in_tier2 = true;
        bad_premature.idle_ms = 100;
        assert!(AiRlAdapterLifecycleFsm::check_invariants(&bad_premature).is_err());

        let mut bad_pin = init.clone();
        bad_pin.shared_prefix_pins = 1;
        bad_pin.shared_prefix_resident = false;
        assert!(AiRlAdapterLifecycleFsm::check_invariants(&bad_pin).is_err());

        let mut bad_dcp = init.clone();
        bad_dcp.dcp_phase = DcpBarrierPhase::Committed;
        bad_dcp.dcp_staged_ranks = 1;
        assert!(AiRlAdapterLifecycleFsm::check_invariants(&bad_dcp).is_err());

        let mut bad_salt = init;
        bad_salt.tenant_salt_valid = false;
        bad_salt.dcp_phase = DcpBarrierPhase::Staging;
        assert!(AiRlAdapterLifecycleFsm::check_invariants(&bad_salt).is_err());
    }

    #[test]
    fn tenant_namespace_and_key_component_validation_fail_closed() {
        let valid_salt = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(validate_tenant_namespace("acme-prod_1", valid_salt).is_ok());
        assert!(validate_tenant_namespace("", valid_salt).is_err());
        assert!(validate_tenant_namespace("a/../b", valid_salt).is_err());
        assert!(validate_tenant_namespace("acme", "short").is_err());
        assert!(validate_tenant_namespace("acme", &valid_salt.to_uppercase()).is_err());

        assert!(validate_key_component("llama3-8b/layer0/blk_0001").is_ok());
        assert!(validate_key_component("").is_err());
        assert!(validate_key_component("/abs").is_err());
        assert!(validate_key_component("a/../escape").is_err());
    }
}
