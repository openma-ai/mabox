//! Pure Sans-I/O PID-1 `mabox-node-supervisor` handover & drain FSM
//! (`mabox-vm-shim/src/supervisor.rs`, `ShimSupervisorAndGuestVfsBridge.tla`).

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure Sans-I/O state of PID-1 `mabox-node-supervisor` embedded in
/// `crates/mabox-vm-shim/src/supervisor.rs` (`ShimSupervisorAndGuestVfsBridge.tla`
/// `SupervisorNeverKillsDrainingPod`, ADR-012).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodeSupervisorState {
    pub active_running: bool,
    pub draining_count: usize,
    pub has_rollback_binary: bool,
    pub fallback_attempted: bool,
    pub pending_exit_code: Option<i32>,
    pub exited_code: Option<i32>,
}

impl NodeSupervisorState {
    /// Creates the initial PID-1 supervisor state right after spawning the initial agent.
    #[must_use]
    pub const fn initial_running() -> Self {
        Self {
            active_running: true,
            draining_count: 0,
            has_rollback_binary: false,
            fallback_attempted: false,
            pending_exit_code: None,
            exited_code: None,
        }
    }
}

/// Input events driving [`NodeSupervisorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NodeSupervisorEvent {
    /// `SIGTERM` or `SIGINT` received by PID-1 supervisor.
    TerminateSignal,
    /// Non-blocking `try_wait` reaped exited draining agents.
    DrainingCountUpdated { remaining_draining: usize },
    /// Verified `handover.json` (SHA-256 matched).
    HandoverVerified { is_same_release: bool },
    /// `execute_handover_step` succeeded and launched `v_new`.
    HandoverSucceeded { draining_count: usize },
    /// `execute_handover_step` failed before or after moving `v_old` to draining.
    HandoverSpawnFailed {
        active_still_alive: bool,
        draining_count: usize,
    },
    /// Active agent child process exited with `exit_code`.
    ActiveAgentExited { exit_code: i32 },
    /// Outcome of attempting to respawn the previous `rollback_binary`.
    RollbackSpawnOutcome { succeeded: bool },
    /// End-of-tick liveness check determining whether PID-1 may safely exit.
    EvaluateExit,
}

/// Declarative side-effects emitted by [`NodeSupervisorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeSupervisorEffect {
    ForwardSigtermAndWaitAll,
    RemoveHandoverFile,
    ExecuteHandover,
    SpawnRollbackAgent,
    ExitSupervisor(i32),
}

/// Rejection reasons returned by [`NodeSupervisorFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeSupervisorError {
    AlreadyExited,
    NoActiveAgent,
    InvalidRollbackState,
}

/// Pure Sans-I/O PID-1 supervisor state machine ensuring PID-1 NEVER exits while
/// active or draining agents (and their live `mabox-vm-shim` VMs) remain alive.
pub struct NodeSupervisorFsm;

impl PureStateMachine for NodeSupervisorFsm {
    type State = NodeSupervisorState;
    type Event = NodeSupervisorEvent;
    type Effect = NodeSupervisorEffect;
    type Error = NodeSupervisorError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.exited_code.is_some() {
            return Err(NodeSupervisorError::AlreadyExited);
        }
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            NodeSupervisorEvent::TerminateSignal => {
                next.active_running = false;
                next.draining_count = 0;
                next.exited_code = Some(0);
                effects.push(NodeSupervisorEffect::ForwardSigtermAndWaitAll);
                effects.push(NodeSupervisorEffect::ExitSupervisor(0));
            }
            NodeSupervisorEvent::DrainingCountUpdated { remaining_draining } => {
                next.draining_count = remaining_draining;
            }
            NodeSupervisorEvent::HandoverVerified { is_same_release } => {
                if is_same_release {
                    effects.push(NodeSupervisorEffect::RemoveHandoverFile);
                } else {
                    effects.push(NodeSupervisorEffect::ExecuteHandover);
                }
            }
            NodeSupervisorEvent::HandoverSucceeded { draining_count } => {
                next.active_running = true;
                next.draining_count = draining_count;
                next.has_rollback_binary = true;
                next.fallback_attempted = false;
                next.pending_exit_code = None;
                effects.push(NodeSupervisorEffect::RemoveHandoverFile);
            }
            NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive,
                draining_count,
            } => {
                if active_still_alive && !state.active_running {
                    return Err(NodeSupervisorError::NoActiveAgent);
                }
                next.active_running = active_still_alive;
                next.draining_count = draining_count;
                if !active_still_alive && !state.fallback_attempted {
                    next.fallback_attempted = true;
                    effects.push(NodeSupervisorEffect::SpawnRollbackAgent);
                }
            }
            NodeSupervisorEvent::ActiveAgentExited { exit_code } => {
                if !state.active_running {
                    return Err(NodeSupervisorError::NoActiveAgent);
                }
                next.active_running = false;
                next.pending_exit_code = Some(exit_code);
                if state.has_rollback_binary && !state.fallback_attempted {
                    next.fallback_attempted = true;
                    effects.push(NodeSupervisorEffect::SpawnRollbackAgent);
                }
            }
            NodeSupervisorEvent::RollbackSpawnOutcome { succeeded } => {
                if state.active_running || !state.fallback_attempted {
                    return Err(NodeSupervisorError::InvalidRollbackState);
                }
                if succeeded {
                    next.active_running = true;
                    next.pending_exit_code = None;
                } else {
                    next.pending_exit_code = Some(state.pending_exit_code.unwrap_or(1));
                }
            }
            NodeSupervisorEvent::EvaluateExit => {
                if !state.active_running && state.draining_count == 0 {
                    let code = state.pending_exit_code.unwrap_or(1);
                    next.exited_code = Some(code);
                    effects.push(NodeSupervisorEffect::ExitSupervisor(code));
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.exited_code.is_some() && (state.active_running || state.draining_count > 0) {
            return Err("SupervisorNeverKillsDrainingPod");
        }
        if state.active_running && state.pending_exit_code.is_some() {
            return Err("ActiveAgentHasNoPendingExitCode");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_node_supervisor_fsm_and_anti_vacuity() {
        let initial = NodeSupervisorState::initial_running();
        let report = bfs_verify::<NodeSupervisorFsm, _>(
            initial,
            |s| {
                let mut evs = vec![
                    NodeSupervisorEvent::TerminateSignal,
                    NodeSupervisorEvent::DrainingCountUpdated {
                        remaining_draining: s.draining_count.saturating_sub(1),
                    },
                    NodeSupervisorEvent::HandoverVerified {
                        is_same_release: true,
                    },
                    NodeSupervisorEvent::HandoverVerified {
                        is_same_release: false,
                    },
                    NodeSupervisorEvent::ActiveAgentExited { exit_code: 42 },
                    NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: true },
                    NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: false },
                    NodeSupervisorEvent::EvaluateExit,
                ];
                if s.draining_count < 2 {
                    evs.push(NodeSupervisorEvent::HandoverSucceeded {
                        draining_count: s.draining_count + 1,
                    });
                    evs.push(NodeSupervisorEvent::HandoverSpawnFailed {
                        active_still_alive: false,
                        draining_count: s.draining_count + 1,
                    });
                }
                evs.push(NodeSupervisorEvent::HandoverSpawnFailed {
                    active_still_alive: true,
                    draining_count: s.draining_count,
                });
                evs
            },
            1_000,
        )
        .expect("NodeSupervisorFsm must never kill a draining Pod");
        assert!(!report.truncated);
        assert!(report.states_explored >= 15);

        // HandoverVerified branches.
        let same_rel = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverVerified {
                is_same_release: true,
            },
        )
        .unwrap();
        assert_eq!(
            same_rel.effects,
            vec![NodeSupervisorEffect::RemoveHandoverFile]
        );
        let new_rel = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverVerified {
                is_same_release: false,
            },
        )
        .unwrap();
        assert_eq!(new_rel.effects, vec![NodeSupervisorEffect::ExecuteHandover]);

        // HandoverSpawnFailed before signaling active keeps active alive with zero effects.
        let fail_pre_signal = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive: true,
                draining_count: 0,
            },
        )
        .unwrap();
        assert!(fail_pre_signal.state.active_running);
        assert_eq!(fail_pre_signal.effects, Vec::new());

        // ActiveAgentExited without any rollback binary does NOT attempt rollback.
        let init_crash = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::ActiveAgentExited { exit_code: 9 },
        )
        .unwrap();
        assert!(!init_crash.state.active_running);
        assert!(!init_crash.state.fallback_attempted);
        assert_eq!(init_crash.state.pending_exit_code, Some(9));
        assert_eq!(init_crash.effects, Vec::new());

        // HandoverSucceeded -> ActiveAgentExited(42) -> SpawnRollbackAgent -> RollbackSpawnOutcome(false) ->
        // EvaluateExit MUST wait while draining_count > 0 -> DrainingCountUpdated(0) -> EvaluateExit exits 42!
        let handed = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverSucceeded { draining_count: 1 },
        )
        .unwrap();
        assert_eq!(
            handed.effects,
            vec![NodeSupervisorEffect::RemoveHandoverFile]
        );
        assert!(handed.state.has_rollback_binary);
        assert!(!handed.state.fallback_attempted);

        let crashed = NodeSupervisorFsm::step(
            &handed.state,
            &NodeSupervisorEvent::ActiveAgentExited { exit_code: 42 },
        )
        .unwrap();
        assert_eq!(
            crashed.effects,
            vec![NodeSupervisorEffect::SpawnRollbackAgent]
        );
        assert!(!crashed.state.active_running);
        assert_eq!(crashed.state.pending_exit_code, Some(42));
        // Duplicate exit rejected while no active agent.
        assert_eq!(
            NodeSupervisorFsm::step(
                &crashed.state,
                &NodeSupervisorEvent::ActiveAgentExited { exit_code: 1 }
            ),
            Err(NodeSupervisorError::NoActiveAgent)
        );
        assert_eq!(
            NodeSupervisorFsm::step(
                &crashed.state,
                &NodeSupervisorEvent::HandoverSpawnFailed {
                    active_still_alive: true,
                    draining_count: 1,
                }
            ),
            Err(NodeSupervisorError::NoActiveAgent)
        );

        let rb_fail = NodeSupervisorFsm::step(
            &crashed.state,
            &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: false },
        )
        .unwrap();
        assert_eq!(rb_fail.state.pending_exit_code, Some(42));
        // While draining_count == 1, EvaluateExit MUST NOT exit PID 1.
        let stay_alive =
            NodeSupervisorFsm::step(&rb_fail.state, &NodeSupervisorEvent::EvaluateExit).unwrap();
        assert_eq!(stay_alive.effects, Vec::new());
        assert_eq!(stay_alive.state.exited_code, None);

        // Once draining hits 0, EvaluateExit exits with code 42.
        let drained = NodeSupervisorFsm::step(
            &stay_alive.state,
            &NodeSupervisorEvent::DrainingCountUpdated {
                remaining_draining: 0,
            },
        )
        .unwrap()
        .state;
        let exited = NodeSupervisorFsm::step(&drained, &NodeSupervisorEvent::EvaluateExit).unwrap();
        assert_eq!(exited.state.exited_code, Some(42));
        assert_eq!(
            exited.effects,
            vec![NodeSupervisorEffect::ExitSupervisor(42)]
        );
        assert_eq!(
            NodeSupervisorFsm::step(&exited.state, &NodeSupervisorEvent::EvaluateExit),
            Err(NodeSupervisorError::AlreadyExited)
        );

        // HandoverSpawnFailed where old moved to draining -> spawns rollback; rollback succeeds clears pending code.
        let fail_spawn = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive: false,
                draining_count: 1,
            },
        )
        .unwrap();
        assert_eq!(
            fail_spawn.effects,
            vec![NodeSupervisorEffect::SpawnRollbackAgent]
        );
        // RollbackSpawnOutcome(false) with no prior pending_exit_code defaults to 1.
        let fail_rb_default = NodeSupervisorFsm::step(
            &fail_spawn.state,
            &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: false },
        )
        .unwrap();
        assert_eq!(fail_rb_default.state.pending_exit_code, Some(1));
        // RollbackSpawnOutcome(true) restores active_running and clears pending_exit_code.
        let ok_rb = NodeSupervisorFsm::step(
            &fail_spawn.state,
            &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: true },
        )
        .unwrap();
        assert!(ok_rb.state.active_running);
        assert_eq!(ok_rb.state.pending_exit_code, None);
        assert_eq!(
            NodeSupervisorFsm::step(
                &ok_rb.state,
                &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: true }
            ),
            Err(NodeSupervisorError::InvalidRollbackState)
        );
        // Second HandoverSpawnFailed after fallback already attempted does NOT re-attempt rollback.
        let fail_twice = NodeSupervisorFsm::step(
            &ok_rb.state,
            &NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive: false,
                draining_count: 1,
            },
        )
        .unwrap();
        assert_eq!(fail_twice.effects, Vec::new());

        // TerminateSignal exits 0 cleanly.
        let term =
            NodeSupervisorFsm::step(&handed.state, &NodeSupervisorEvent::TerminateSignal).unwrap();
        assert_eq!(
            term.effects,
            vec![
                NodeSupervisorEffect::ForwardSigtermAndWaitAll,
                NodeSupervisorEffect::ExitSupervisor(0),
            ]
        );
        assert_eq!(term.state.exited_code, Some(0));

        // Anti-vacuity checks on invariants.
        let mut kill_draining = handed.state;
        kill_draining.active_running = false;
        kill_draining.exited_code = Some(1);
        assert_eq!(
            NodeSupervisorFsm::check_invariants(&kill_draining),
            Err("SupervisorNeverKillsDrainingPod")
        );

        let mut kill_active = initial;
        kill_active.exited_code = Some(0);
        assert_eq!(
            NodeSupervisorFsm::check_invariants(&kill_active),
            Err("SupervisorNeverKillsDrainingPod")
        );

        let mut active_with_pending = initial;
        active_with_pending.pending_exit_code = Some(1);
        assert_eq!(
            NodeSupervisorFsm::check_invariants(&active_with_pending),
            Err("ActiveAgentHasNoPendingExitCode")
        );
    }
}
