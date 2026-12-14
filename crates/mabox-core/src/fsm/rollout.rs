//! Pure Sans-I/O Progressive Rollout, Cumulative Wave Drain Budget,
//! Node Delete Protection, and Autoscaler HA Lease FSM
//! (mirrors `RolloutAutoscalerNodeDrain.tla`, `INV-S6`).
//!
//! Directly delegated by:
//! - `crates/mabox-control/src/releases.rs` (`RolloutStatus`, `promote_rollout`, `pause_rollout`, `resume_rollout`, `rollback_rollout`, `select_wave_drain_nodes`)
//! - `crates/mabox-control/src/k8s_rollout.rs` (`plan_k8s_rollout_sync`)
//! - `crates/mabox-control/src/{lib.rs, lsm_store.rs, normalized_postgres.rs}` (`create_rollout`, `sandbox_blocks_node_drain`, `try_acquire_autoscaler_lease`, `commit_autoscaler_state`)

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};
use crate::{IsolationClass, SandboxState};

/// Minimum autoscaler HA lease TTL (`1_000 ms`) enforced across all persistence backends.
pub const MIN_AUTOSCALER_LEASE_TTL_MS: u64 = 1_000;

/// Pure rollout lifecycle status (1:1 isomorphic to `mabox_control::RolloutStatus`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum RolloutLifecycleStatus {
    InProgress,
    Paused,
    RollingBack,
    RolledBack,
    Succeeded,
    Failed,
}

impl RolloutLifecycleStatus {
    /// Returns `true` for non-terminal statuses that own a pool's rollout lock.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::InProgress | Self::Paused | Self::RollingBack)
    }

    /// Returns `true` iff a rollout in this status may be promoted.
    #[must_use]
    pub const fn can_promote(self) -> bool {
        matches!(self, Self::InProgress)
    }

    /// Returns `true` iff a rollout in this status may be paused.
    #[must_use]
    pub const fn can_pause(self) -> bool {
        matches!(self, Self::InProgress)
    }

    /// Returns `true` iff a rollout in this status may be resumed.
    #[must_use]
    pub const fn can_resume(self) -> bool {
        matches!(self, Self::Paused)
    }

    /// Returns `true` iff a rollout in this status may be rolled back.
    #[must_use]
    pub const fn can_rollback(self) -> bool {
        self.is_active()
    }

    /// Returns `true` iff the Kubernetes sync controller may take active drain
    /// or pod-deletion actions for a rollout in this status.
    #[must_use]
    pub const fn allows_k8s_sync_mutation(self) -> bool {
        matches!(self, Self::InProgress)
    }
}

/// Returns `true` iff creating a new rollout on a pool is allowed given the
/// statuses of existing rollouts on that pool (enforces single active rollout
/// per pool, blocking concurrent creation during `InProgress`, `Paused`, OR
/// `RollingBack`).
#[must_use]
pub fn can_create_rollout_on_pool(existing_statuses: &[RolloutLifecycleStatus]) -> bool {
    !existing_statuses.iter().any(|s| s.is_active())
}

/// Computes the remaining number of `v_old` nodes that may be drained to reach
/// a cumulative wave target `target_percent` without over-draining already
/// `Draining` or `Drained` nodes.
///
/// Mirrors the exact cumulative-budget formula verified in
/// `RolloutAutoscalerNodeDrain.tla` (`WavePercentRespected`):
/// `target_total = ceil(total_old_nodes * target_percent / 100)`,
/// `remaining = target_total.saturating_sub(already_draining_or_drained)`.
#[must_use]
pub fn compute_remaining_wave_drain_budget(
    total_old_nodes: usize,
    already_draining_or_drained: usize,
    target_percent: u8,
) -> usize {
    let clamped_pct = usize::from(target_percent.min(100));
    let target_total = total_old_nodes.saturating_mul(clamped_pct).div_ceil(100);
    target_total.saturating_sub(already_draining_or_drained)
}

/// Authoritative pure check for whether a sandbox assigned to a `Drained` node
/// MUST block node/Pod deletion to prevent data loss or wedged lifecycles.
///
/// Blocks deletion for:
/// - `Creating`, `Running`, `Stopping`, `Dormant` (active or un-flushed state),
/// - `Paused` WITHOUT a confirmed durable remote checkpoint (`!has_durable_checkpoint`).
///
/// Allows deletion only when the sandbox is `Stopped`, `Failed`, or `Paused`
/// with a confirmed durable remote checkpoint.
#[must_use]
pub const fn is_sandbox_blocking_node_delete(
    state: SandboxState,
    has_durable_checkpoint: bool,
) -> bool {
    match state {
        SandboxState::Creating
        | SandboxState::Running
        | SandboxState::Stopping
        | SandboxState::Dormant => true,
        SandboxState::Paused => !has_durable_checkpoint,
        SandboxState::Stopped | SandboxState::Failed => false,
    }
}

/// Pure node lifecycle state mirroring `mabox_control::NodeLifecycleState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureNodeLifecycle {
    Active,
    Cordoned,
    Draining,
    Drained,
    Retired,
}

/// Pure action to apply to a pool node during `<10s` instant rollback (`INV-S6`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum RollbackNodeAction {
    /// Cordon an `Active` `v_new` node (never regressing `Draining`/`Drained`).
    CordonNewNode,
    /// Uncordon a `Cordoned`, `Draining`, or `Drained` `v_old` node back to `Active`.
    UncordonOldNode,
    /// Leave the node unchanged.
    Noop,
}

/// Authoritative pure per-node rollback decision delegated by `releases.rs::rollback_rollout`.
///
/// Enforces `NoPostRollbackOldNodeStuckDrained` (`RolloutAutoscalerNodeDrain.tla`):
/// - `Retired` nodes are never touched.
/// - `v_new` (`is_target_release == true`): only `Active` is cordoned.
/// - `v_old` (`is_target_release == false`): ALL of `Cordoned`, `Draining`, and `Drained`
///   are uncordoned back to `Active`.
#[must_use]
pub const fn evaluate_node_rollback_action(
    lifecycle: PureNodeLifecycle,
    is_target_release: bool,
) -> RollbackNodeAction {
    if matches!(lifecycle, PureNodeLifecycle::Retired) {
        return RollbackNodeAction::Noop;
    }
    if is_target_release {
        if matches!(lifecycle, PureNodeLifecycle::Active) {
            RollbackNodeAction::CordonNewNode
        } else {
            RollbackNodeAction::Noop
        }
    } else if matches!(
        lifecycle,
        PureNodeLifecycle::Cordoned | PureNodeLifecycle::Draining | PureNodeLifecycle::Drained
    ) {
        RollbackNodeAction::UncordonOldNode
    } else {
        RollbackNodeAction::Noop
    }
}

// ---------------------------------------------------------------------------
// Autoscaler HA Leader Lease Guards & Pure FSM (`RolloutAutoscalerNodeDrain.tla`)
// ---------------------------------------------------------------------------

/// Computes the clamped lease expiration timestamp (`now + max(ttl, 1_000 ms)`).
#[must_use]
pub fn compute_autoscaler_lease_expiry(now_unix_ms: u64, lease_ttl_ms: u64) -> u64 {
    now_unix_ms.saturating_add(lease_ttl_ms.max(MIN_AUTOSCALER_LEASE_TTL_MS))
}

/// Authoritative pure CAS acquisition check shared by all control-plane backends
/// (`lib.rs`, `lsm_store.rs`, `normalized_postgres.rs`).
#[must_use]
pub fn can_acquire_autoscaler_lease(
    current_holder: &str,
    current_expires_at: u64,
    candidate_holder: &str,
    now_unix_ms: u64,
) -> bool {
    current_holder.is_empty()
        || current_holder == candidate_holder
        || current_expires_at <= now_unix_ms
}

/// Authoritative pure CAS state-commit check shared by all control-plane backends.
///
/// Prevents a displaced replica from overwriting `idle_since_ms` after its lease
/// was taken over or already released (`NoDualAutoscalerWrite`).
#[must_use]
pub fn can_commit_autoscaler_state(
    current_holder: &str,
    current_expires_at: u64,
    caller_holder: &str,
    release_lease: bool,
) -> bool {
    current_holder == caller_holder && (release_lease || current_expires_at != 0)
}

/// Pure HA autoscaler leader-lease state for exhaustive BFS verification.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AutoscalerLeaseState {
    pub holder: String,
    pub expires_at: u64,
    pub now: u64,
    /// Tracks persisted `idle_since_ms` entries (must survive graceful lease release).
    pub idle_timers_preserved: bool,
    pub lease_epoch: u64,
}

/// Events accepted by [`AutoscalerLeaseFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AutoscalerLeaseEvent {
    Acquire {
        candidate: u8,
        ttl: u64,
    },
    Commit {
        caller: u8,
        release_lease: bool,
        preserve_timers: bool,
    },
    AdvanceTime {
        delta: u64,
    },
}

/// Rejection errors returned by [`AutoscalerLeaseFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AutoscalerLeaseError {
    LeaseHeldByOther,
    NotLeaseHolder,
}

/// Authoritative pure Sans-I/O Autoscaler HA Leader Lease FSM.
pub struct AutoscalerLeaseFsm;

impl AutoscalerLeaseFsm {
    fn holder_name(id: u8) -> String {
        format!("r{id}")
    }
}

impl PureStateMachine for AutoscalerLeaseFsm {
    type State = AutoscalerLeaseState;
    type Event = AutoscalerLeaseEvent;
    type Effect = ();
    type Error = AutoscalerLeaseError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            AutoscalerLeaseEvent::Acquire { candidate, ttl } => {
                let cand = Self::holder_name(candidate);
                if !can_acquire_autoscaler_lease(&next.holder, next.expires_at, &cand, next.now) {
                    return Err(AutoscalerLeaseError::LeaseHeldByOther);
                }
                if next.holder != cand {
                    next.lease_epoch = next.lease_epoch.saturating_add(1);
                }
                next.holder = cand;
                next.expires_at = compute_autoscaler_lease_expiry(next.now, ttl);
            }
            AutoscalerLeaseEvent::Commit {
                caller,
                release_lease,
                preserve_timers,
            } => {
                let caller_name = Self::holder_name(caller);
                if !can_commit_autoscaler_state(
                    &next.holder,
                    next.expires_at,
                    &caller_name,
                    release_lease,
                ) {
                    return Err(AutoscalerLeaseError::NotLeaseHolder);
                }
                next.idle_timers_preserved = next.idle_timers_preserved || preserve_timers;
                if release_lease {
                    next.holder.clear();
                    next.expires_at = 0;
                }
            }
            AutoscalerLeaseEvent::AdvanceTime { delta } => {
                next.now = next.now.saturating_add(delta);
            }
        }
        Ok(StepOutcome {
            state: next,
            effects: Vec::new(),
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.holder.is_empty() && state.expires_at != 0 {
            return Err("EmptyHolderHasZeroExpiry");
        }
        if !state.holder.is_empty() && state.expires_at == 0 {
            return Err("ActiveHolderHasNonZeroExpiry");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Progressive Rollout & Wave Drain Budget FSM
// ---------------------------------------------------------------------------

/// Pure node lifecycle state tracked in [`RolloutClusterState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureNodeState {
    Active,
    Draining,
    Drained,
    Deleted,
}

/// Pure node record tracked in [`RolloutClusterState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PureRolloutNode {
    pub is_old_release: bool,
    pub state: PureNodeState,
    pub has_blocking_sandbox: bool,
}

/// Canonical pure cluster state for exhaustive BFS verification of wave drain
/// budgets, rollback recovery, and safe pod deletion.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct RolloutClusterState {
    pub rollout_status: RolloutLifecycleStatus,
    pub wave_percent: u8,
    pub nodes: BTreeMap<u8, PureRolloutNode>,
}

/// Events accepted by [`RolloutFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RolloutEvent {
    AdvanceWave { target_percent: u8 },
    DrainOneOldNode,
    FinishNodeDrain { node_id: u8 },
    ClearBlockingSandbox { node_id: u8 },
    DeleteDrainedOldNode { node_id: u8 },
    PauseRollout,
    Rollback,
    CompleteRollback,
}

/// Side effects emitted by [`RolloutFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RolloutEffect {
    DrainNode { node_id: u8 },
    UncordonNode { node_id: u8 },
    DeletePod { node_id: u8 },
}

/// Rejection errors for [`RolloutFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RolloutFsmError {
    InvalidRolloutStatus,
    WaveBudgetExhausted,
    NodeBlockedBySandbox,
    NodeNotFound,
    NodeNotDrainable,
}

/// Authoritative pure Sans-I/O Rollout & Node Drain FSM.
pub struct RolloutFsm;

impl PureStateMachine for RolloutFsm {
    type State = RolloutClusterState;
    type Event = RolloutEvent;
    type Effect = RolloutEffect;
    type Error = RolloutFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match *event {
            RolloutEvent::AdvanceWave { target_percent } => {
                if !next.rollout_status.can_promote() || target_percent < next.wave_percent {
                    return Err(RolloutFsmError::InvalidRolloutStatus);
                }
                next.wave_percent = target_percent.min(100);
            }
            RolloutEvent::DrainOneOldNode => {
                if !next.rollout_status.allows_k8s_sync_mutation() {
                    return Err(RolloutFsmError::InvalidRolloutStatus);
                }
                let total_old = next
                    .nodes
                    .values()
                    .filter(|n| n.is_old_release && n.state != PureNodeState::Deleted)
                    .count();
                let already = next
                    .nodes
                    .values()
                    .filter(|n| {
                        n.is_old_release
                            && matches!(n.state, PureNodeState::Draining | PureNodeState::Drained)
                    })
                    .count();
                let remaining =
                    compute_remaining_wave_drain_budget(total_old, already, next.wave_percent);
                if remaining == 0 {
                    return Err(RolloutFsmError::WaveBudgetExhausted);
                }
                let Some((&node_id, node)) = next
                    .nodes
                    .iter_mut()
                    .find(|(_, n)| n.is_old_release && n.state == PureNodeState::Active)
                else {
                    return Err(RolloutFsmError::NodeNotDrainable);
                };
                node.state = PureNodeState::Draining;
                effects.push(RolloutEffect::DrainNode { node_id });
            }
            RolloutEvent::FinishNodeDrain { node_id } => {
                let Some(node) = next.nodes.get_mut(&node_id) else {
                    return Err(RolloutFsmError::NodeNotFound);
                };
                if node.state != PureNodeState::Draining {
                    return Err(RolloutFsmError::NodeNotDrainable);
                }
                node.state = PureNodeState::Drained;
            }
            RolloutEvent::ClearBlockingSandbox { node_id } => {
                let Some(node) = next.nodes.get_mut(&node_id) else {
                    return Err(RolloutFsmError::NodeNotFound);
                };
                if !node.has_blocking_sandbox {
                    return Err(RolloutFsmError::NodeNotDrainable);
                }
                node.has_blocking_sandbox = false;
            }
            RolloutEvent::DeleteDrainedOldNode { node_id } => {
                if !next.rollout_status.allows_k8s_sync_mutation() {
                    return Err(RolloutFsmError::InvalidRolloutStatus);
                }
                let Some(node) = next.nodes.get_mut(&node_id) else {
                    return Err(RolloutFsmError::NodeNotFound);
                };
                if !node.is_old_release || node.state != PureNodeState::Drained {
                    return Err(RolloutFsmError::NodeNotDrainable);
                }
                if node.has_blocking_sandbox {
                    return Err(RolloutFsmError::NodeBlockedBySandbox);
                }
                node.state = PureNodeState::Deleted;
                effects.push(RolloutEffect::DeletePod { node_id });
            }
            RolloutEvent::PauseRollout => {
                if !next.rollout_status.can_pause() {
                    return Err(RolloutFsmError::InvalidRolloutStatus);
                }
                next.rollout_status = RolloutLifecycleStatus::Paused;
            }
            RolloutEvent::Rollback => {
                if !matches!(
                    next.rollout_status,
                    RolloutLifecycleStatus::InProgress | RolloutLifecycleStatus::Paused
                ) {
                    return Err(RolloutFsmError::InvalidRolloutStatus);
                }
                next.rollout_status = RolloutLifecycleStatus::RollingBack;
                // Uncordon both Draining AND Drained v_old nodes so healthy old capacity returns.
                for (&node_id, node) in &mut next.nodes {
                    if node.is_old_release
                        && matches!(node.state, PureNodeState::Draining | PureNodeState::Drained)
                    {
                        node.state = PureNodeState::Active;
                        effects.push(RolloutEffect::UncordonNode { node_id });
                    }
                }
            }
            RolloutEvent::CompleteRollback => {
                if next.rollout_status != RolloutLifecycleStatus::RollingBack {
                    return Err(RolloutFsmError::InvalidRolloutStatus);
                }
                next.rollout_status = RolloutLifecycleStatus::RolledBack;
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // 1. NoPrematureNodeDeletion: a Deleted node must NEVER still host a blocking sandbox.
        for node in state.nodes.values() {
            if node.state == PureNodeState::Deleted && node.has_blocking_sandbox {
                return Err("NoPrematureNodeDeletion");
            }
        }

        // 2. PostRollbackOldNodesUncordoned: once RollingBack or RolledBack, no surviving v_old
        //    node remains Draining or Drained.
        if matches!(
            state.rollout_status,
            RolloutLifecycleStatus::RollingBack | RolloutLifecycleStatus::RolledBack
        ) && state.nodes.values().any(|n| {
            n.is_old_release && matches!(n.state, PureNodeState::Draining | PureNodeState::Drained)
        }) {
            return Err("NoPostRollbackOldNodeStuckDrained");
        }

        // 3. WavePercentRespected: draining + drained v_old nodes never exceed wave target budget
        //    when wave_percent < 100 and no nodes have been deleted yet.
        let deleted_old = state
            .nodes
            .values()
            .filter(|n| n.is_old_release && n.state == PureNodeState::Deleted)
            .count();
        if deleted_old == 0 {
            let total_old = state.nodes.values().filter(|n| n.is_old_release).count();
            let drained_or_draining = state
                .nodes
                .values()
                .filter(|n| {
                    n.is_old_release
                        && matches!(n.state, PureNodeState::Draining | PureNodeState::Drained)
                })
                .count();
            let max_allowed = compute_remaining_wave_drain_budget(total_old, 0, state.wave_percent);
            if drained_or_draining > max_allowed {
                return Err("WavePercentRespected");
            }
        }

        Ok(())
    }
}

/// Grace-window classification of an unregistered booting cloud VM
/// (`RolloutAutoscalerNodeDrain.tla` `StuckBootingVmEventuallyReaped`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BootingVmGrace {
    /// Still within boot grace; counts as in-flight booting spare capacity.
    Booting,
    /// Exceeded boot grace without registering a heartbeat; excluded from
    /// phantom spare capacity and eligible for reaping.
    StuckPastGrace,
}

/// Evaluates whether an unregistered cloud worker VM is still within boot grace
/// or stuck past `boot_grace_ms`. Uses `created_unix_ms` when non-zero, falling
/// back to the autoscaler's persisted `first_seen_ms`.
#[must_use]
pub const fn evaluate_booting_vm_grace(
    created_unix_ms: u64,
    first_seen_ms: u64,
    now_unix_ms: u64,
    boot_grace_ms: u64,
) -> BootingVmGrace {
    let boot_started_ms = if created_unix_ms > 0 {
        created_unix_ms
    } else {
        first_seen_ms
    };
    if now_unix_ms.saturating_sub(boot_started_ms) >= boot_grace_ms {
        BootingVmGrace::StuckPastGrace
    } else {
        BootingVmGrace::Booting
    }
}

/// Action to take on a worker instance's persisted `idle_since_ms` timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdleTimerAction {
    /// Initialize `idle_since_ms` to `now` if absent, or keep the existing timestamp.
    StartOrKeep,
    /// Preserve an existing first-seen timestamp without starting a new idle timer.
    KeepExistingOnly,
    /// Clear the idle timer (registered node is busy or immediately drained).
    Clear,
}

/// Scale-down classification for one worker instance during an autoscaler tick
/// (`NoPrematureNodeDeletion`, `StuckBootingVmEventuallyReaped`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AutoscalerNodeScaleDownDecision {
    /// Node must not be terminated on this tick.
    NotEligible,
    /// Empty `Drained` node (ADR-012) eligible for immediate Track-B retirement.
    ImmediatelyDrained,
    /// Unregistered booting VM stuck past boot grace; eligible for reaping.
    StuckBootingReap,
    /// Empty node that satisfied boot grace and continuous idle cooldown.
    IdleCooldownReady,
}

/// Pure inputs describing one worker VM instance for scale-down evaluation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoscalerNodeScaleDownInput {
    pub is_booting: bool,
    pub is_stuck_booting: bool,
    pub is_drained_and_empty: bool,
    pub is_protected: bool,
    pub active_sandboxes: u64,
    pub pending_demand: bool,
    pub scaling_up: bool,
    pub trigger_rebalance: bool,
    pub blocks_consolidation: bool,
    pub is_preempting: bool,
    pub idle_elapsed_ms: u64,
    pub required_cooldown_ms: u64,
    pub boot_grace_satisfied: bool,
}

/// Combined scale-down classification and idle-timer mutation for one node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoscalerNodeScaleDownOutcome {
    pub decision: AutoscalerNodeScaleDownDecision,
    pub timer: IdleTimerAction,
}

/// Pure Sans-I/O evaluator deciding whether a worker instance may be terminated
/// as `Drained`, reaped as stuck-booting, or scaled down after idle cooldown,
/// and whether its `idle_since_ms` timer must be preserved or cleared.
#[must_use]
pub const fn evaluate_node_scale_down(
    input: AutoscalerNodeScaleDownInput,
) -> AutoscalerNodeScaleDownOutcome {
    if input.is_drained_and_empty && !input.is_protected {
        return AutoscalerNodeScaleDownOutcome {
            decision: AutoscalerNodeScaleDownDecision::ImmediatelyDrained,
            timer: IdleTimerAction::Clear,
        };
    }
    if input.is_booting && input.is_stuck_booting {
        let should_reap = !input.is_protected
            && (input.pending_demand
                || input.scaling_up
                || input.idle_elapsed_ms >= input.required_cooldown_ms);
        return AutoscalerNodeScaleDownOutcome {
            decision: if should_reap {
                AutoscalerNodeScaleDownDecision::StuckBootingReap
            } else {
                AutoscalerNodeScaleDownDecision::NotEligible
            },
            timer: IdleTimerAction::StartOrKeep,
        };
    }
    if input.active_sandboxes == 0
        && !input.is_protected
        && !input.pending_demand
        && !input.scaling_up
        && !input.trigger_rebalance
        && !input.blocks_consolidation
        && !input.is_preempting
    {
        let ready =
            input.boot_grace_satisfied && input.idle_elapsed_ms >= input.required_cooldown_ms;
        return AutoscalerNodeScaleDownOutcome {
            decision: if ready {
                AutoscalerNodeScaleDownDecision::IdleCooldownReady
            } else {
                AutoscalerNodeScaleDownDecision::NotEligible
            },
            timer: IdleTimerAction::StartOrKeep,
        };
    }
    // Keep unregistered booting VMs' first-seen timestamp intact across
    // `pending_demand` / `scaling_up` ticks so a broken VM cannot reset its
    // own boot-grace clock and deadlock the cluster.
    let timer = if input.is_booting {
        IdleTimerAction::KeepExistingOnly
    } else {
        IdleTimerAction::Clear
    };
    AutoscalerNodeScaleDownOutcome {
        decision: AutoscalerNodeScaleDownDecision::NotEligible,
        timer,
    }
}

/// Pure template build lifecycle status mirroring `mabox_control::TemplateStatus`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureTemplateStatus {
    #[default]
    Pending,
    Building,
    Ready,
    Failed,
    Deleting,
}

/// Pure guard deciding whether an incoming `TemplateBuildEvent` is valid for an
/// existing template record: rejects version mismatches, terminal regressions,
/// deleting transitions, `Building -> Pending` rollbacks, and non-owner builder
/// reports while a build is still in progress.
#[must_use]
pub fn validate_template_build_event(
    record_version: u64,
    event_version: u64,
    current_status: PureTemplateStatus,
    incoming_status: PureTemplateStatus,
    assigned_builder: Option<&str>,
    event_node_id: &str,
) -> bool {
    if event_version != record_version {
        return false;
    }
    if matches!(current_status, PureTemplateStatus::Deleting)
        || matches!(incoming_status, PureTemplateStatus::Deleting)
    {
        return false;
    }
    if matches!(current_status, PureTemplateStatus::Failed) {
        return false;
    }
    if matches!(current_status, PureTemplateStatus::Ready)
        && !matches!(incoming_status, PureTemplateStatus::Ready)
    {
        return false;
    }
    if matches!(current_status, PureTemplateStatus::Building)
        && matches!(incoming_status, PureTemplateStatus::Pending)
    {
        return false;
    }
    // Enforce single-builder ownership while a build is in progress; Ready -> Ready
    // stays open to peer nodes for ADR-012 multi-compat Golden Snapshot re-bakes.
    if !matches!(current_status, PureTemplateStatus::Ready)
        && let Some(assigned) = assigned_builder.filter(|s| !s.is_empty())
        && !event_node_id.is_empty()
        && assigned != event_node_id
    {
        return false;
    }
    true
}

/// Canonical pure state for [`TemplateBuildFsm`] exhaustive BFS verification.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TemplateBuildState {
    pub version: u64,
    pub status: PureTemplateStatus,
    pub assigned_builder: Option<u8>,
}

/// Input event for [`TemplateBuildFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TemplateBuildFsmEvent {
    ApplyBuildReport {
        version: u64,
        status: PureTemplateStatus,
        node_id: u8,
    },
    RequestDelete,
}

/// Rejection reason for [`TemplateBuildFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemplateBuildFsmError {
    RejectedByGuard,
}

/// Pure Sans-I/O template build lifecycle state machine.
pub struct TemplateBuildFsm;

impl PureStateMachine for TemplateBuildFsm {
    type State = TemplateBuildState;
    type Event = TemplateBuildFsmEvent;
    type Effect = ();
    type Error = TemplateBuildFsmError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            TemplateBuildFsmEvent::ApplyBuildReport {
                version,
                status,
                node_id,
            } => {
                let assigned_str = state
                    .assigned_builder
                    .map(|b| if b == 1 { "n1" } else { "n2" });
                let node_str = if node_id == 0 {
                    ""
                } else if node_id == 1 {
                    "n1"
                } else {
                    "n2"
                };
                if !validate_template_build_event(
                    state.version,
                    version,
                    state.status,
                    status,
                    assigned_str,
                    node_str,
                ) {
                    return Err(TemplateBuildFsmError::RejectedByGuard);
                }
                next.status = status;
                if node_id != 0 {
                    next.assigned_builder = Some(node_id);
                }
            }
            TemplateBuildFsmEvent::RequestDelete => {
                if state.status == PureTemplateStatus::Deleting {
                    return Err(TemplateBuildFsmError::RejectedByGuard);
                }
                next.status = PureTemplateStatus::Deleting;
            }
        }
        Ok(StepOutcome {
            state: next,
            effects: Vec::new(),
        })
    }

    fn check_invariants(_state: &Self::State) -> Result<(), &'static str> {
        Ok(())
    }
}

/// Fail-closed validation error when deriving an incremental template build from
/// a `base_template_id` parent (Issue #123).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IncrementalTemplateParentError {
    SelfReference,
    CycleDetected,
    ParentNotFound,
    CrossTenantParent,
    ParentNotReady,
    IncompatibleArch,
    IncompatibleIsolationClass,
}

/// Normalizes a Linux CPU architecture identifier into its canonical wire token
/// (`"amd64"` or `"arm64"`), returning `None` for unsupported architectures.
#[must_use]
pub fn normalize_template_arch(arch: &str) -> Option<&'static str> {
    match arch.trim().to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => Some("amd64"),
        "arm64" | "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// Pure fail-closed guard validating that a child incremental template build
/// may CoW-fork from `parent`: enforces same-tenant isolation, forbids self-
/// reference, requires parent `Ready` status, and verifies matching normalized
/// CPU architecture and target [`IsolationClass`].
///
/// # Errors
///
/// Returns [`IncrementalTemplateParentError`] on any safety or compatibility violation.
#[allow(clippy::too_many_arguments)]
pub fn validate_incremental_template_parent(
    child_tenant: &str,
    child_template_id: &str,
    child_alias: Option<&str>,
    child_arch: &str,
    child_isolation: IsolationClass,
    parent_tenant: &str,
    parent_template_id: &str,
    parent_status: PureTemplateStatus,
    parent_arch: &str,
    parent_isolation: IsolationClass,
) -> Result<(), IncrementalTemplateParentError> {
    if child_tenant != parent_tenant {
        return Err(IncrementalTemplateParentError::CrossTenantParent);
    }
    if child_template_id == parent_template_id || child_alias == Some(parent_template_id) {
        return Err(IncrementalTemplateParentError::SelfReference);
    }
    if parent_status != PureTemplateStatus::Ready {
        return Err(IncrementalTemplateParentError::ParentNotReady);
    }
    let Some(c_arch) = normalize_template_arch(child_arch) else {
        return Err(IncrementalTemplateParentError::IncompatibleArch);
    };
    let Some(p_arch) = normalize_template_arch(parent_arch) else {
        return Err(IncrementalTemplateParentError::IncompatibleArch);
    };
    if c_arch != p_arch {
        return Err(IncrementalTemplateParentError::IncompatibleArch);
    }
    if child_isolation != parent_isolation {
        return Err(IncrementalTemplateParentError::IncompatibleIsolationClass);
    }
    Ok(())
}

/// Pure fail-closed guard extending [`validate_incremental_template_parent`] to
/// allow cross-tier `base_template_id` reuse (e.g. L3 `ext4` parent reused by an
/// L1/L2 `erofs` child) once the parent has already materialized the child's
/// required rootfs format (`parent_has_target_format == true`).
///
/// Tenant isolation, self-reference, parent `Ready` status, and CPU architecture
/// matching remain strictly enforced fail-closed.
///
/// # Errors
///
/// Returns [`IncrementalTemplateParentError`] on any safety or compatibility violation.
#[allow(clippy::too_many_arguments)]
pub fn validate_incremental_template_parent_with_format(
    child_tenant: &str,
    child_template_id: &str,
    child_alias: Option<&str>,
    child_arch: &str,
    child_isolation: IsolationClass,
    parent_tenant: &str,
    parent_template_id: &str,
    parent_status: PureTemplateStatus,
    parent_arch: &str,
    parent_isolation: IsolationClass,
    parent_has_target_format: bool,
) -> Result<(), IncrementalTemplateParentError> {
    if child_tenant != parent_tenant {
        return Err(IncrementalTemplateParentError::CrossTenantParent);
    }
    if child_template_id == parent_template_id || child_alias == Some(parent_template_id) {
        return Err(IncrementalTemplateParentError::SelfReference);
    }
    if parent_status != PureTemplateStatus::Ready {
        return Err(IncrementalTemplateParentError::ParentNotReady);
    }
    let Some(c_arch) = normalize_template_arch(child_arch) else {
        return Err(IncrementalTemplateParentError::IncompatibleArch);
    };
    let Some(p_arch) = normalize_template_arch(parent_arch) else {
        return Err(IncrementalTemplateParentError::IncompatibleArch);
    };
    if c_arch != p_arch {
        return Err(IncrementalTemplateParentError::IncompatibleArch);
    }
    if child_isolation != parent_isolation && !parent_has_target_format {
        return Err(IncrementalTemplateParentError::IncompatibleIsolationClass);
    }
    Ok(())
}

/// Pure fail-closed lineage cycle detector walking `parent_edges` from
/// `start_parent_id` up to `max_depth` hops, rejecting self-references,
/// multi-hop cycles, and chains exceeding `max_depth`.
///
/// # Errors
///
/// Returns [`IncrementalTemplateParentError::SelfReference`] or
/// [`IncrementalTemplateParentError::CycleDetected`].
pub fn check_template_lineage_acyclic(
    child_template_id: &str,
    start_parent_id: &str,
    parent_edges: &BTreeMap<&str, &str>,
    max_depth: usize,
) -> Result<(), IncrementalTemplateParentError> {
    if child_template_id == start_parent_id {
        return Err(IncrementalTemplateParentError::SelfReference);
    }
    let mut visited = BTreeSet::new();
    let mut cur = start_parent_id;
    let mut hops = 0_usize;
    loop {
        if cur == child_template_id {
            return Err(IncrementalTemplateParentError::CycleDetected);
        }
        if !visited.insert(cur) {
            return Err(IncrementalTemplateParentError::CycleDetected);
        }
        if let Some(&next) = parent_edges.get(cur) {
            hops = hops.saturating_add(1);
            if hops > max_depth {
                return Err(IncrementalTemplateParentError::CycleDetected);
            }
            cur = next;
        } else {
            return Ok(());
        }
    }
}

/// Pure GC-pin guard returning `true` when `parent_template_id` is actively
/// referenced by an in-flight (`Pending` or `Building`) incremental child build
/// and therefore MUST NOT be deleted.
#[must_use]
pub fn is_template_pinned_by_active_incremental_build(
    parent_template_id: &str,
    candidate_base_template_id: Option<&str>,
    candidate_status: PureTemplateStatus,
) -> bool {
    candidate_base_template_id == Some(parent_template_id)
        && matches!(
            candidate_status,
            PureTemplateStatus::Pending | PureTemplateStatus::Building
        )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        AutoscalerLeaseError, AutoscalerLeaseEvent, AutoscalerLeaseFsm, AutoscalerLeaseState,
        AutoscalerNodeScaleDownDecision, AutoscalerNodeScaleDownInput,
        AutoscalerNodeScaleDownOutcome, BootingVmGrace, IdleTimerAction, PureNodeLifecycle,
        PureNodeState, PureRolloutNode, PureTemplateStatus, RollbackNodeAction,
        RolloutClusterState, RolloutEffect, RolloutEvent, RolloutFsm, RolloutFsmError,
        RolloutLifecycleStatus, TemplateBuildFsm, TemplateBuildFsmError, TemplateBuildFsmEvent,
        TemplateBuildState, can_acquire_autoscaler_lease, can_commit_autoscaler_state,
        can_create_rollout_on_pool, compute_autoscaler_lease_expiry,
        compute_remaining_wave_drain_budget, evaluate_booting_vm_grace,
        evaluate_node_rollback_action, evaluate_node_scale_down, is_sandbox_blocking_node_delete,
        validate_template_build_event,
    };
    use crate::SandboxState;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_autoscaler_lease_fsm_preserves_single_leader_invariants() {
        let init = AutoscalerLeaseState {
            now: 1_000,
            idle_timers_preserved: true,
            ..AutoscalerLeaseState::default()
        };
        let report = bfs_verify::<AutoscalerLeaseFsm, _>(
            init,
            |s| {
                let mut acts = vec![
                    AutoscalerLeaseEvent::Commit {
                        caller: 1,
                        release_lease: false,
                        preserve_timers: true,
                    },
                    AutoscalerLeaseEvent::Commit {
                        caller: 1,
                        release_lease: true,
                        preserve_timers: true,
                    },
                    AutoscalerLeaseEvent::Commit {
                        caller: 2,
                        release_lease: true,
                        preserve_timers: true,
                    },
                ];
                if s.lease_epoch < 3 {
                    acts.push(AutoscalerLeaseEvent::Acquire {
                        candidate: 1,
                        ttl: 2_000,
                    });
                    acts.push(AutoscalerLeaseEvent::Acquire {
                        candidate: 2,
                        ttl: 2_000,
                    });
                }
                if s.now < 5_000 {
                    acts.push(AutoscalerLeaseEvent::AdvanceTime { delta: 2_000 });
                }
                acts
            },
            2_000,
        )
        .expect("AutoscalerLeaseFsm must preserve single-leader invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 15);
    }

    #[test]
    fn exhaustive_bfs_proves_wave_drain_budget_rollback_and_delete_safety() {
        let mut nodes = BTreeMap::new();
        for id in 1_u8..=4 {
            nodes.insert(
                id,
                PureRolloutNode {
                    is_old_release: true,
                    state: PureNodeState::Active,
                    has_blocking_sandbox: id % 2 == 1,
                },
            );
        }
        let init = RolloutClusterState {
            rollout_status: RolloutLifecycleStatus::InProgress,
            wave_percent: 25,
            nodes,
        };

        let report = bfs_verify::<RolloutFsm, _>(
            init,
            |_s| {
                vec![
                    RolloutEvent::DrainOneOldNode,
                    RolloutEvent::AdvanceWave { target_percent: 50 },
                    RolloutEvent::AdvanceWave {
                        target_percent: 100,
                    },
                    RolloutEvent::FinishNodeDrain { node_id: 1 },
                    RolloutEvent::FinishNodeDrain { node_id: 2 },
                    RolloutEvent::ClearBlockingSandbox { node_id: 1 },
                    RolloutEvent::ClearBlockingSandbox { node_id: 3 },
                    RolloutEvent::DeleteDrainedOldNode { node_id: 1 },
                    RolloutEvent::DeleteDrainedOldNode { node_id: 2 },
                    RolloutEvent::PauseRollout,
                    RolloutEvent::Rollback,
                    RolloutEvent::CompleteRollback,
                ]
            },
            10_000,
        )
        .expect("RolloutFsm must preserve all wave/rollback/deletion invariants");

        assert!(report.states_explored >= 100);
        assert!(report.transitions_checked >= 1_000);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pure_rollout_helpers_and_fsm_cover_all_boundaries_and_anti_vacuity() {
        // RolloutLifecycleStatus predicates.
        assert!(RolloutLifecycleStatus::InProgress.is_active());
        assert!(RolloutLifecycleStatus::Paused.is_active());
        assert!(RolloutLifecycleStatus::RollingBack.is_active());
        assert!(!RolloutLifecycleStatus::RolledBack.is_active());
        assert!(!RolloutLifecycleStatus::Succeeded.is_active());
        assert!(!RolloutLifecycleStatus::Failed.is_active());

        assert!(RolloutLifecycleStatus::InProgress.can_promote());
        assert!(!RolloutLifecycleStatus::Paused.can_promote());
        assert!(RolloutLifecycleStatus::InProgress.can_pause());
        assert!(!RolloutLifecycleStatus::Paused.can_pause());
        assert!(RolloutLifecycleStatus::Paused.can_resume());
        assert!(!RolloutLifecycleStatus::InProgress.can_resume());
        assert!(RolloutLifecycleStatus::InProgress.can_rollback());
        assert!(RolloutLifecycleStatus::Paused.can_rollback());
        assert!(!RolloutLifecycleStatus::Succeeded.can_rollback());
        assert!(RolloutLifecycleStatus::InProgress.allows_k8s_sync_mutation());
        assert!(!RolloutLifecycleStatus::RollingBack.allows_k8s_sync_mutation());

        assert!(!can_create_rollout_on_pool(&[
            RolloutLifecycleStatus::RollingBack
        ]));
        assert!(can_create_rollout_on_pool(&[
            RolloutLifecycleStatus::RolledBack,
            RolloutLifecycleStatus::Succeeded,
            RolloutLifecycleStatus::Failed,
        ]));

        // Cumulative wave drain budget boundaries (including 0, >100 clamp, saturation).
        assert_eq!(compute_remaining_wave_drain_budget(0, 0, 50), 0);
        assert_eq!(compute_remaining_wave_drain_budget(4, 0, 0), 0);
        assert_eq!(compute_remaining_wave_drain_budget(4, 0, 25), 1);
        assert_eq!(compute_remaining_wave_drain_budget(4, 1, 25), 0);
        assert_eq!(compute_remaining_wave_drain_budget(4, 1, 50), 1);
        assert_eq!(compute_remaining_wave_drain_budget(4, 0, 100), 4);
        assert_eq!(compute_remaining_wave_drain_budget(4, 0, 150), 4);

        // Sandbox delete-blocking matrix.
        assert!(is_sandbox_blocking_node_delete(
            SandboxState::Creating,
            true
        ));
        assert!(is_sandbox_blocking_node_delete(SandboxState::Running, true));
        assert!(is_sandbox_blocking_node_delete(
            SandboxState::Dormant,
            false
        ));
        assert!(is_sandbox_blocking_node_delete(
            SandboxState::Stopping,
            true
        ));
        assert!(is_sandbox_blocking_node_delete(SandboxState::Paused, false));
        assert!(!is_sandbox_blocking_node_delete(SandboxState::Paused, true));
        assert!(!is_sandbox_blocking_node_delete(
            SandboxState::Stopped,
            false
        ));
        assert!(!is_sandbox_blocking_node_delete(
            SandboxState::Failed,
            false
        ));

        // Node rollback action matrix (including Drained v_old uncordon + Retired no-op).
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Retired, true),
            RollbackNodeAction::Noop
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Retired, false),
            RollbackNodeAction::Noop
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Active, true),
            RollbackNodeAction::CordonNewNode
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Draining, true),
            RollbackNodeAction::Noop
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Cordoned, false),
            RollbackNodeAction::UncordonOldNode
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Draining, false),
            RollbackNodeAction::UncordonOldNode
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Drained, false),
            RollbackNodeAction::UncordonOldNode
        );
        assert_eq!(
            evaluate_node_rollback_action(PureNodeLifecycle::Active, false),
            RollbackNodeAction::Noop
        );

        // Autoscaler HA lease guards & FSM boundaries.
        assert_eq!(compute_autoscaler_lease_expiry(5_000, 100), 6_000);
        assert_eq!(compute_autoscaler_lease_expiry(5_000, 1_000), 6_000);
        assert_eq!(compute_autoscaler_lease_expiry(5_000, 15_000), 20_000);

        assert!(can_acquire_autoscaler_lease("", 0, "r1", 100));
        assert!(can_acquire_autoscaler_lease("r1", 9_999, "r1", 100));
        assert!(!can_acquire_autoscaler_lease("r1", 200, "r2", 199));
        assert!(can_acquire_autoscaler_lease("r1", 200, "r2", 200));

        assert!(can_commit_autoscaler_state("r1", 200, "r1", false));
        assert!(!can_commit_autoscaler_state("r1", 0, "r1", false));
        assert!(can_commit_autoscaler_state("r1", 0, "r1", true));
        assert!(!can_commit_autoscaler_state("r2", 200, "r1", true));

        let ls0 = AutoscalerLeaseState {
            now: 1_000,
            ..AutoscalerLeaseState::default()
        };
        let ls1 = AutoscalerLeaseFsm::step(
            &ls0,
            &AutoscalerLeaseEvent::Acquire {
                candidate: 1,
                ttl: 5_000,
            },
        )
        .unwrap()
        .state;
        assert_eq!(ls1.holder, "r1");
        assert_eq!(ls1.expires_at, 6_000);
        assert_eq!(ls1.lease_epoch, 1);
        // Renewing by same holder keeps epoch unchanged.
        let ls1_renew = AutoscalerLeaseFsm::step(
            &ls1,
            &AutoscalerLeaseEvent::Acquire {
                candidate: 1,
                ttl: 5_000,
            },
        )
        .unwrap()
        .state;
        assert_eq!(ls1_renew.lease_epoch, 1);
        // Contending replica rejected while active.
        assert_eq!(
            AutoscalerLeaseFsm::step(
                &ls1,
                &AutoscalerLeaseEvent::Acquire {
                    candidate: 2,
                    ttl: 5_000,
                },
            ),
            Err(AutoscalerLeaseError::LeaseHeldByOther)
        );
        assert_eq!(
            AutoscalerLeaseFsm::step(
                &ls1,
                &AutoscalerLeaseEvent::Commit {
                    caller: 2,
                    release_lease: false,
                    preserve_timers: true,
                },
            ),
            Err(AutoscalerLeaseError::NotLeaseHolder)
        );
        // Commit with release clears holder & expiry while preserving timers.
        let ls2 = AutoscalerLeaseFsm::step(
            &ls1,
            &AutoscalerLeaseEvent::Commit {
                caller: 1,
                release_lease: true,
                preserve_timers: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(ls2.holder, "");
        assert_eq!(ls2.expires_at, 0);
        assert!(ls2.idle_timers_preserved);
        // Anti-vacuity checks on AutoscalerLeaseFsm::check_invariants.
        assert!(AutoscalerLeaseFsm::check_invariants(&ls1).is_ok());
        let mut bad_empty_exp = ls2;
        bad_empty_exp.expires_at = 10;
        assert!(AutoscalerLeaseFsm::check_invariants(&bad_empty_exp).is_err());
        let mut bad_active_zero = ls1;
        bad_active_zero.expires_at = 0;
        assert!(AutoscalerLeaseFsm::check_invariants(&bad_active_zero).is_err());

        // RolloutFsm direct transition & anti-vacuity checks.
        let mut nodes = BTreeMap::new();
        nodes.insert(
            1,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Active,
                has_blocking_sandbox: true,
            },
        );
        nodes.insert(
            2,
            PureRolloutNode {
                is_old_release: false,
                state: PureNodeState::Drained,
                has_blocking_sandbox: false,
            },
        );
        let rs0 = RolloutClusterState {
            rollout_status: RolloutLifecycleStatus::InProgress,
            wave_percent: 50,
            nodes,
        };
        assert_eq!(
            RolloutFsm::step(&rs0, &RolloutEvent::AdvanceWave { target_percent: 25 }),
            Err(RolloutFsmError::InvalidRolloutStatus)
        );
        // Advancing to equal or higher wave_percent while InProgress succeeds.
        let adv_same = RolloutFsm::step(&rs0, &RolloutEvent::AdvanceWave { target_percent: 50 })
            .unwrap()
            .state;
        assert_eq!(adv_same.wave_percent, 50);
        let adv_up = RolloutFsm::step(&rs0, &RolloutEvent::AdvanceWave { target_percent: 75 })
            .unwrap()
            .state;
        assert_eq!(adv_up.wave_percent, 75);
        // PauseRollout transitions InProgress -> Paused and rejects AdvanceWave/PauseRollout while Paused.
        let paused_ro = RolloutFsm::step(&rs0, &RolloutEvent::PauseRollout)
            .unwrap()
            .state;
        assert_eq!(paused_ro.rollout_status, RolloutLifecycleStatus::Paused);
        assert_eq!(
            RolloutFsm::step(&paused_ro, &RolloutEvent::PauseRollout),
            Err(RolloutFsmError::InvalidRolloutStatus)
        );
        assert_eq!(
            RolloutFsm::step(
                &paused_ro,
                &RolloutEvent::AdvanceWave { target_percent: 75 }
            ),
            Err(RolloutFsmError::InvalidRolloutStatus)
        );
        // DrainOneOldNode ignores Deleted old nodes in budget and never drains v_new Active nodes.
        let mut mixed_nodes = BTreeMap::new();
        mixed_nodes.insert(
            1,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Deleted,
                has_blocking_sandbox: false,
            },
        );
        mixed_nodes.insert(
            2,
            PureRolloutNode {
                is_old_release: false,
                state: PureNodeState::Active,
                has_blocking_sandbox: false,
            },
        );
        let rs_no_old_left = RolloutClusterState {
            rollout_status: RolloutLifecycleStatus::InProgress,
            wave_percent: 100,
            nodes: mixed_nodes,
        };
        assert_eq!(
            RolloutFsm::step(&rs_no_old_left, &RolloutEvent::DrainOneOldNode),
            Err(RolloutFsmError::WaveBudgetExhausted)
        );
        // When an old node is already Draining and a v_new node is Active under 100% wave,
        // DrainOneOldNode must return NodeNotDrainable instead of draining the v_new node.
        let mut new_active_only = BTreeMap::new();
        new_active_only.insert(
            1,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Draining,
                has_blocking_sandbox: false,
            },
        );
        new_active_only.insert(
            2,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Drained,
                has_blocking_sandbox: false,
            },
        );
        new_active_only.insert(
            3,
            PureRolloutNode {
                is_old_release: false,
                state: PureNodeState::Active,
                has_blocking_sandbox: false,
            },
        );
        let rs_only_new_active = RolloutClusterState {
            rollout_status: RolloutLifecycleStatus::InProgress,
            wave_percent: 100,
            nodes: new_active_only,
        };
        assert_eq!(
            RolloutFsm::step(&rs_only_new_active, &RolloutEvent::DrainOneOldNode),
            Err(RolloutFsmError::WaveBudgetExhausted)
        );
        // One old Deleted + one old Draining + one old Active at 50% (remaining budget 0 vs 1):
        // With 1 old Deleted and 2 surviving old (1 Draining, 1 Active) at 50%, ceil(2*50/100)=1 -> exhausted!
        // If Deleted were mistakenly counted, ceil(3*50/100)=2 -> would allow draining a 2nd node!
        let mut deleted_budget_nodes = BTreeMap::new();
        deleted_budget_nodes.insert(
            1,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Deleted,
                has_blocking_sandbox: false,
            },
        );
        deleted_budget_nodes.insert(
            2,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Draining,
                has_blocking_sandbox: false,
            },
        );
        deleted_budget_nodes.insert(
            3,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Active,
                has_blocking_sandbox: false,
            },
        );
        let rs_deleted_budget = RolloutClusterState {
            rollout_status: RolloutLifecycleStatus::InProgress,
            wave_percent: 50,
            nodes: deleted_budget_nodes,
        };
        assert_eq!(
            RolloutFsm::step(&rs_deleted_budget, &RolloutEvent::DrainOneOldNode),
            Err(RolloutFsmError::WaveBudgetExhausted)
        );
        // With 1 surviving old Drained (already=1) and 1 v_new Active at 100% + 1 extra old Active
        // wait: if there is 1 old Active & 1 v_new Active at 100%, draining succeeds on the old node only!
        let mut old_and_new_active = BTreeMap::new();
        old_and_new_active.insert(
            1,
            PureRolloutNode {
                is_old_release: false,
                state: PureNodeState::Active,
                has_blocking_sandbox: false,
            },
        );
        old_and_new_active.insert(
            2,
            PureRolloutNode {
                is_old_release: true,
                state: PureNodeState::Active,
                has_blocking_sandbox: false,
            },
        );
        let rs_old_and_new = RolloutClusterState {
            rollout_status: RolloutLifecycleStatus::InProgress,
            wave_percent: 100,
            nodes: old_and_new_active,
        };
        let drained_old_only =
            RolloutFsm::step(&rs_old_and_new, &RolloutEvent::DrainOneOldNode).unwrap();
        assert_eq!(
            drained_old_only.effects,
            vec![RolloutEffect::DrainNode { node_id: 2 }]
        );
        // Deleting a v_new node (is_old_release == false) is rejected.
        assert_eq!(
            RolloutFsm::step(&rs0, &RolloutEvent::DeleteDrainedOldNode { node_id: 2 }),
            Err(RolloutFsmError::NodeNotDrainable)
        );
        assert_eq!(
            RolloutFsm::step(&rs0, &RolloutEvent::DeleteDrainedOldNode { node_id: 99 }),
            Err(RolloutFsmError::NodeNotFound)
        );
        assert_eq!(
            RolloutFsm::step(&rs0, &RolloutEvent::FinishNodeDrain { node_id: 99 }),
            Err(RolloutFsmError::NodeNotFound)
        );
        assert_eq!(
            RolloutFsm::step(&rs0, &RolloutEvent::ClearBlockingSandbox { node_id: 99 }),
            Err(RolloutFsmError::NodeNotFound)
        );
        let draining = RolloutFsm::step(&rs0, &RolloutEvent::DrainOneOldNode).unwrap();
        assert_eq!(
            draining.effects,
            vec![RolloutEffect::DrainNode { node_id: 1 }]
        );
        let drained = RolloutFsm::step(
            &draining.state,
            &RolloutEvent::FinishNodeDrain { node_id: 1 },
        )
        .unwrap()
        .state;
        assert_eq!(
            RolloutFsm::step(&drained, &RolloutEvent::DeleteDrainedOldNode { node_id: 1 }),
            Err(RolloutFsmError::NodeBlockedBySandbox)
        );
        // Rollback uncordons old Drained node 1 ONLY (not new node 2).
        let rb = RolloutFsm::step(&drained, &RolloutEvent::Rollback).unwrap();
        assert_eq!(rb.effects, vec![RolloutEffect::UncordonNode { node_id: 1 }]);
        assert_eq!(rb.state.nodes[&1].state, PureNodeState::Active);
        assert_eq!(rb.state.nodes[&2].state, PureNodeState::Drained);
        assert!(RolloutFsm::check_invariants(&rb.state).is_ok());

        // Anti-vacuity checks on RolloutFsm::check_invariants.
        let mut bad_deleted_blocking = drained.clone();
        bad_deleted_blocking.nodes.get_mut(&1).unwrap().state = PureNodeState::Deleted;
        assert!(RolloutFsm::check_invariants(&bad_deleted_blocking).is_err());

        let mut bad_post_rb_stuck = rb.state;
        bad_post_rb_stuck.nodes.get_mut(&1).unwrap().state = PureNodeState::Drained;
        assert!(RolloutFsm::check_invariants(&bad_post_rb_stuck).is_err());

        let mut bad_wave_over = drained;
        bad_wave_over.wave_percent = 0;
        assert!(RolloutFsm::check_invariants(&bad_wave_over).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn autoscaler_booting_grace_and_node_scale_down_cover_all_boundaries() {
        // created_unix_ms > 0 takes precedence over first_seen_ms.
        assert_eq!(
            evaluate_booting_vm_grace(1_000, 999_999, 60_999, 60_000),
            BootingVmGrace::Booting
        );
        assert_eq!(
            evaluate_booting_vm_grace(1_000, 999_999, 61_000, 60_000),
            BootingVmGrace::StuckPastGrace
        );
        // created_unix_ms == 0 falls back to first_seen_ms.
        assert_eq!(
            evaluate_booting_vm_grace(0, 5_000, 64_999, 60_000),
            BootingVmGrace::Booting
        );
        assert_eq!(
            evaluate_booting_vm_grace(0, 5_000, 65_000, 60_000),
            BootingVmGrace::StuckPastGrace
        );

        let base = AutoscalerNodeScaleDownInput {
            is_booting: false,
            is_stuck_booting: false,
            is_drained_and_empty: false,
            is_protected: false,
            active_sandboxes: 0,
            pending_demand: false,
            scaling_up: false,
            trigger_rebalance: false,
            blocks_consolidation: false,
            is_preempting: false,
            idle_elapsed_ms: 300_000,
            required_cooldown_ms: 300_000,
            boot_grace_satisfied: true,
        };

        // 1. Drained & empty & unprotected -> ImmediatelyDrained + Clear.
        let drained = evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
            is_drained_and_empty: true,
            ..base
        });
        assert_eq!(
            drained,
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::ImmediatelyDrained,
                timer: IdleTimerAction::Clear,
            }
        );
        // Protected drained node is NOT immediately drained and clears idle timer.
        let protected_drained = evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
            is_drained_and_empty: true,
            is_protected: true,
            ..base
        });
        assert_eq!(
            protected_drained,
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::NotEligible,
                timer: IdleTimerAction::Clear,
            }
        );

        // 2. Stuck booting VM: reaps when pending_demand, scaling_up, or cooldown met;
        //    never reaps when protected; always preserves timer.
        let stuck_base = AutoscalerNodeScaleDownInput {
            is_booting: true,
            is_stuck_booting: true,
            idle_elapsed_ms: 0,
            ..base
        };
        assert_eq!(
            evaluate_node_scale_down(stuck_base),
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::NotEligible,
                timer: IdleTimerAction::StartOrKeep,
            }
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                pending_demand: true,
                ..stuck_base
            })
            .decision,
            AutoscalerNodeScaleDownDecision::StuckBootingReap
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                scaling_up: true,
                ..stuck_base
            })
            .decision,
            AutoscalerNodeScaleDownDecision::StuckBootingReap
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                idle_elapsed_ms: 299_999,
                ..stuck_base
            })
            .decision,
            AutoscalerNodeScaleDownDecision::NotEligible
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                idle_elapsed_ms: 300_000,
                ..stuck_base
            })
            .decision,
            AutoscalerNodeScaleDownDecision::StuckBootingReap
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                pending_demand: true,
                is_protected: true,
                ..stuck_base
            })
            .decision,
            AutoscalerNodeScaleDownDecision::NotEligible
        );

        // 3. Idle cooldown path & every single blocker.
        assert_eq!(
            evaluate_node_scale_down(base),
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::IdleCooldownReady,
                timer: IdleTimerAction::StartOrKeep,
            }
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                idle_elapsed_ms: 299_999,
                ..base
            }),
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::NotEligible,
                timer: IdleTimerAction::StartOrKeep,
            }
        );
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                boot_grace_satisfied: false,
                ..base
            }),
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::NotEligible,
                timer: IdleTimerAction::StartOrKeep,
            }
        );
        for blocked in [
            AutoscalerNodeScaleDownInput {
                active_sandboxes: 1,
                ..base
            },
            AutoscalerNodeScaleDownInput {
                pending_demand: true,
                ..base
            },
            AutoscalerNodeScaleDownInput {
                scaling_up: true,
                ..base
            },
            AutoscalerNodeScaleDownInput {
                trigger_rebalance: true,
                ..base
            },
            AutoscalerNodeScaleDownInput {
                blocks_consolidation: true,
                ..base
            },
            AutoscalerNodeScaleDownInput {
                is_preempting: true,
                ..base
            },
        ] {
            assert_eq!(
                evaluate_node_scale_down(blocked),
                AutoscalerNodeScaleDownOutcome {
                    decision: AutoscalerNodeScaleDownDecision::NotEligible,
                    timer: IdleTimerAction::Clear,
                }
            );
        }
        // Busy non-stuck booting VM preserves existing first-seen timer (KeepExistingOnly).
        assert_eq!(
            evaluate_node_scale_down(AutoscalerNodeScaleDownInput {
                is_booting: true,
                pending_demand: true,
                ..base
            }),
            AutoscalerNodeScaleDownOutcome {
                decision: AutoscalerNodeScaleDownDecision::NotEligible,
                timer: IdleTimerAction::KeepExistingOnly,
            }
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_template_build_fsm_and_guard_boundaries() {
        let init = TemplateBuildState {
            version: 1,
            status: PureTemplateStatus::Pending,
            assigned_builder: None,
        };
        let report = bfs_verify::<TemplateBuildFsm, _>(
            init.clone(),
            |_s| {
                let mut evs = vec![TemplateBuildFsmEvent::RequestDelete];
                for version in [1, 2] {
                    for status in [
                        PureTemplateStatus::Pending,
                        PureTemplateStatus::Building,
                        PureTemplateStatus::Ready,
                        PureTemplateStatus::Failed,
                        PureTemplateStatus::Deleting,
                    ] {
                        for node_id in [0, 1, 2] {
                            evs.push(TemplateBuildFsmEvent::ApplyBuildReport {
                                version,
                                status,
                                node_id,
                            });
                        }
                    }
                }
                evs
            },
            200,
        )
        .expect("TemplateBuildFsm must preserve all build monotonicity invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 10);

        // Direct guard boundary checks.
        assert!(!validate_template_build_event(
            1,
            2,
            PureTemplateStatus::Pending,
            PureTemplateStatus::Building,
            None,
            "n1"
        ));
        assert!(!validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Deleting,
            PureTemplateStatus::Ready,
            None,
            "n1"
        ));
        assert!(!validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Pending,
            PureTemplateStatus::Deleting,
            None,
            "n1"
        ));
        assert!(!validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Failed,
            PureTemplateStatus::Ready,
            None,
            "n1"
        ));
        assert!(!validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Ready,
            PureTemplateStatus::Building,
            Some("n1"),
            "n1"
        ));
        // Ready -> Ready allows a different peer node (ADR-012 multi-compat re-bake).
        assert!(validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Ready,
            PureTemplateStatus::Ready,
            Some("n1"),
            "n2"
        ));
        assert!(!validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Building,
            PureTemplateStatus::Pending,
            Some("n1"),
            "n1"
        ));
        // Single-builder ownership while Building: reject n2, allow n1, empty assigned, or empty node_id.
        assert!(!validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Building,
            PureTemplateStatus::Ready,
            Some("n1"),
            "n2"
        ));
        assert!(validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Building,
            PureTemplateStatus::Ready,
            Some("n1"),
            "n1"
        ));
        assert!(validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Building,
            PureTemplateStatus::Ready,
            Some(""),
            "n2"
        ));
        assert!(validate_template_build_event(
            1,
            1,
            PureTemplateStatus::Building,
            PureTemplateStatus::Ready,
            Some("n1"),
            ""
        ));

        // Direct FSM transitions.
        let b1 = TemplateBuildFsm::step(
            &init,
            &TemplateBuildFsmEvent::ApplyBuildReport {
                version: 1,
                status: PureTemplateStatus::Building,
                node_id: 1,
            },
        )
        .unwrap()
        .state;
        assert_eq!(b1.assigned_builder, Some(1));
        assert_eq!(
            TemplateBuildFsm::step(
                &b1,
                &TemplateBuildFsmEvent::ApplyBuildReport {
                    version: 1,
                    status: PureTemplateStatus::Ready,
                    node_id: 2,
                }
            ),
            Err(TemplateBuildFsmError::RejectedByGuard)
        );
        let del = TemplateBuildFsm::step(&b1, &TemplateBuildFsmEvent::RequestDelete)
            .unwrap()
            .state;
        assert_eq!(del.status, PureTemplateStatus::Deleting);
        assert_eq!(
            TemplateBuildFsm::step(&del, &TemplateBuildFsmEvent::RequestDelete),
            Err(TemplateBuildFsmError::RejectedByGuard)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn incremental_template_parent_lineage_and_pin_guards_cover_all_boundaries() {
        use super::{
            IncrementalTemplateParentError, check_template_lineage_acyclic,
            is_template_pinned_by_active_incremental_build, normalize_template_arch,
            validate_incremental_template_parent, validate_incremental_template_parent_with_format,
        };
        use crate::IsolationClass;

        assert_eq!(normalize_template_arch("amd64"), Some("amd64"));
        assert_eq!(normalize_template_arch("X86_64"), Some("amd64"));
        assert_eq!(normalize_template_arch("arm64"), Some("arm64"));
        assert_eq!(normalize_template_arch(" aarch64 "), Some("arm64"));
        assert_eq!(normalize_template_arch("riscv64"), None);

        // Happy path (including x86_64 <-> amd64 alias normalization).
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v2",
                Some("app-latest"),
                "x86_64",
                IsolationClass::MicroVm,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
            ),
            Ok(())
        );
        // Cross-tenant rejected fail-closed.
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v2",
                None,
                "amd64",
                IsolationClass::MicroVm,
                "t2",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
            ),
            Err(IncrementalTemplateParentError::CrossTenantParent)
        );
        // Self-reference by id or alias rejected.
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v1",
                None,
                "amd64",
                IsolationClass::MicroVm,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
            ),
            Err(IncrementalTemplateParentError::SelfReference)
        );
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v2",
                Some("app-v1"),
                "amd64",
                IsolationClass::MicroVm,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
            ),
            Err(IncrementalTemplateParentError::SelfReference)
        );
        // Non-Ready parent statuses rejected.
        for bad_status in [
            PureTemplateStatus::Pending,
            PureTemplateStatus::Building,
            PureTemplateStatus::Failed,
            PureTemplateStatus::Deleting,
        ] {
            assert_eq!(
                validate_incremental_template_parent(
                    "t1",
                    "app-v2",
                    None,
                    "amd64",
                    IsolationClass::MicroVm,
                    "t1",
                    "app-v1",
                    bad_status,
                    "amd64",
                    IsolationClass::MicroVm,
                ),
                Err(IncrementalTemplateParentError::ParentNotReady)
            );
        }
        // Incompatible arch or unsupported arch rejected.
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v2",
                None,
                "arm64",
                IsolationClass::MicroVm,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
            ),
            Err(IncrementalTemplateParentError::IncompatibleArch)
        );
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v2",
                None,
                "mips",
                IsolationClass::MicroVm,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "mips",
                IsolationClass::MicroVm,
            ),
            Err(IncrementalTemplateParentError::IncompatibleArch)
        );
        // Incompatible IsolationClass rejected.
        assert_eq!(
            validate_incremental_template_parent(
                "t1",
                "app-v2",
                None,
                "amd64",
                IsolationClass::UserKernel,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
            ),
            Err(IncrementalTemplateParentError::IncompatibleIsolationClass)
        );
        // Cross-tier allowed when parent has materialized child's target format; still
        // enforces tenant, status, and arch invariants fail-closed.
        assert_eq!(
            validate_incremental_template_parent_with_format(
                "t1",
                "app-v2",
                None,
                "amd64",
                IsolationClass::UserKernel,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
                false,
            ),
            Err(IncrementalTemplateParentError::IncompatibleIsolationClass)
        );
        assert_eq!(
            validate_incremental_template_parent_with_format(
                "t1",
                "app-v2",
                None,
                "amd64",
                IsolationClass::UserKernel,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
                true,
            ),
            Ok(())
        );
        assert_eq!(
            validate_incremental_template_parent_with_format(
                "t1",
                "app-v2",
                None,
                "arm64",
                IsolationClass::UserKernel,
                "t1",
                "app-v1",
                PureTemplateStatus::Ready,
                "amd64",
                IsolationClass::MicroVm,
                true,
            ),
            Err(IncrementalTemplateParentError::IncompatibleArch)
        );

        // Acyclic lineage checks: valid chain, self-reference, 2-hop cycle, 3-hop cycle, depth overflow.
        let mut edges = BTreeMap::new();
        edges.insert("v2", "v1");
        edges.insert("v3", "v2");
        assert_eq!(
            check_template_lineage_acyclic("v4", "v3", &edges, 8),
            Ok(())
        );
        assert_eq!(
            check_template_lineage_acyclic("v1", "v1", &edges, 8),
            Err(IncrementalTemplateParentError::SelfReference)
        );
        assert_eq!(
            check_template_lineage_acyclic("v1", "v3", &edges, 8),
            Err(IncrementalTemplateParentError::CycleDetected)
        );
        assert_eq!(
            check_template_lineage_acyclic("v4", "v3", &edges, 1),
            Err(IncrementalTemplateParentError::CycleDetected)
        );
        // Existing corrupted loop in ancestor edges is also caught.
        let mut loop_edges = BTreeMap::new();
        loop_edges.insert("a", "b");
        loop_edges.insert("b", "a");
        assert_eq!(
            check_template_lineage_acyclic("c", "a", &loop_edges, 8),
            Err(IncrementalTemplateParentError::CycleDetected)
        );

        // Active incremental build pin guard.
        assert!(is_template_pinned_by_active_incremental_build(
            "base",
            Some("base"),
            PureTemplateStatus::Pending
        ));
        assert!(is_template_pinned_by_active_incremental_build(
            "base",
            Some("base"),
            PureTemplateStatus::Building
        ));
        assert!(!is_template_pinned_by_active_incremental_build(
            "base",
            Some("base"),
            PureTemplateStatus::Ready
        ));
        assert!(!is_template_pinned_by_active_incremental_build(
            "base",
            Some("base"),
            PureTemplateStatus::Failed
        ));
        assert!(!is_template_pinned_by_active_incremental_build(
            "base",
            Some("base"),
            PureTemplateStatus::Deleting
        ));
        assert!(!is_template_pinned_by_active_incremental_build(
            "base",
            Some("other"),
            PureTemplateStatus::Pending
        ));
        assert!(!is_template_pinned_by_active_incremental_build(
            "base",
            None,
            PureTemplateStatus::Building
        ));
    }
}
