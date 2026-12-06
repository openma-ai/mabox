//! Pure Sans-I/O Progressive Rollout, Cumulative Wave Drain Budget, and
//! Node Delete Protection FSM (mirrors `RolloutAutoscalerNodeDrain.tla`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};
use crate::SandboxState;

/// Pure rollout lifecycle status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum RolloutLifecycleStatus {
    InProgress,
    Paused,
    RollingBack,
    RolledBack,
    Succeeded,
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
pub const fn compute_remaining_wave_drain_budget(
    total_old_nodes: usize,
    already_draining_or_drained: usize,
    target_percent: u8,
) -> usize {
    if total_old_nodes == 0 || target_percent == 0 {
        return 0;
    }
    let clamped_pct = if target_percent > 100 {
        100
    } else {
        target_percent as usize
    };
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
                if next.rollout_status != RolloutLifecycleStatus::InProgress {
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
            let max_allowed = if state.wave_percent == 0 {
                0
            } else {
                total_old
                    .saturating_mul(usize::from(state.wave_percent))
                    .div_ceil(100)
            };
            if drained_or_draining > max_allowed {
                return Err("WavePercentRespected");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        PureNodeState, PureRolloutNode, RolloutClusterState, RolloutEvent, RolloutFsm,
        RolloutLifecycleStatus, can_create_rollout_on_pool, compute_remaining_wave_drain_budget,
        is_sandbox_blocking_node_delete,
    };
    use crate::SandboxState;
    use crate::fsm::bfs_verify;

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
    fn pure_rollout_helpers_cover_boundaries() {
        assert!(!can_create_rollout_on_pool(&[
            RolloutLifecycleStatus::RollingBack
        ]));
        assert!(can_create_rollout_on_pool(&[
            RolloutLifecycleStatus::RolledBack,
            RolloutLifecycleStatus::Succeeded,
        ]));
        assert_eq!(compute_remaining_wave_drain_budget(4, 0, 25), 1);
        assert_eq!(compute_remaining_wave_drain_budget(4, 1, 25), 0);
        assert_eq!(compute_remaining_wave_drain_budget(4, 1, 50), 1);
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
    }
}
