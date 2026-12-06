//! Pure Sans-I/O Trace Validation Engine (`INV-S12`, ADR-017).
//!
//! Bridges production/staging runtime traces directly into the verified pure
//! [`PureStateMachine`] implementations (`SandboxFsm`, `CheckpointDagFsm`,
//! `TunnelReplicaFsm`, etc.), proving zero **Refinement Gap** between observed
//! runtime state transitions and the formally verified mathematical core.

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// One recorded transition step captured from a live or simulated shell.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TraceStep<S, E> {
    pub seq: u64,
    pub event: E,
    pub expected_succeeded: bool,
    pub observed_state_after: S,
}

/// Failure diagnosed when an observed production trace diverges from the pure FSM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceDivergence<S, E> {
    pub step_index: usize,
    pub seq: u64,
    pub event: Option<E>,
    pub reason: String,
    pub model_state: S,
    pub observed_state: S,
}

/// Replays a complete sequence of observed runtime [`TraceStep`] entries against
/// the authoritative pure [`PureStateMachine`] `M` starting from `initial`,
/// verifying at every step:
/// 1. `M::check_invariants(&initial)` holds.
/// 2. The shell's accept/reject outcome matches `M::step(&cur, &step.event)`.
/// 3. The shell's resulting `observed_state_after` equals the pure FSM's `next_state`
///    bit-for-bit (`INV-S12`).
/// 4. `M::check_invariants(&next_state)` holds after every accepted step.
///
/// # Errors
///
/// Returns [`TraceDivergence`] on the exact first step where the runtime trace
/// violates the verified pure FSM or any invariant.
pub fn validate_trace<M>(
    initial: &M::State,
    steps: &[TraceStep<M::State, M::Event>],
) -> Result<M::State, TraceDivergence<M::State, M::Event>>
where
    M: PureStateMachine,
    M::Event: Clone,
{
    if let Err(reason) = M::check_invariants(initial) {
        return Err(TraceDivergence {
            step_index: 0,
            seq: 0,
            event: None,
            reason: format!("initial state violated invariant: {reason}"),
            model_state: initial.clone(),
            observed_state: initial.clone(),
        });
    }

    let mut cur = initial.clone();
    for (idx, step) in steps.iter().enumerate() {
        match M::step(&cur, &step.event) {
            Ok(StepOutcome {
                state: next_state, ..
            }) => {
                if !step.expected_succeeded {
                    return Err(TraceDivergence {
                        step_index: idx,
                        seq: step.seq,
                        event: Some(step.event.clone()),
                        reason: "shell rejected event that pure FSM accepted".to_owned(),
                        model_state: next_state,
                        observed_state: step.observed_state_after.clone(),
                    });
                }
                if let Err(inv_err) = M::check_invariants(&next_state) {
                    return Err(TraceDivergence {
                        step_index: idx,
                        seq: step.seq,
                        event: Some(step.event.clone()),
                        reason: format!("pure FSM invariant failed: {inv_err}"),
                        model_state: next_state,
                        observed_state: step.observed_state_after.clone(),
                    });
                }
                if next_state != step.observed_state_after {
                    return Err(TraceDivergence {
                        step_index: idx,
                        seq: step.seq,
                        event: Some(step.event.clone()),
                        reason: "refinement gap: shell post-state diverged from pure FSM"
                            .to_owned(),
                        model_state: next_state,
                        observed_state: step.observed_state_after.clone(),
                    });
                }
                cur = next_state;
            }
            Err(err) => {
                if step.expected_succeeded {
                    return Err(TraceDivergence {
                        step_index: idx,
                        seq: step.seq,
                        event: Some(step.event.clone()),
                        reason: format!("shell accepted event that pure FSM rejected: {err:?}"),
                        model_state: cur,
                        observed_state: step.observed_state_after.clone(),
                    });
                }
                if cur != step.observed_state_after {
                    return Err(TraceDivergence {
                        step_index: idx,
                        seq: step.seq,
                        event: Some(step.event.clone()),
                        reason: "shell mutated state on rejected event".to_owned(),
                        model_state: cur,
                        observed_state: step.observed_state_after.clone(),
                    });
                }
            }
        }
    }
    Ok(cur)
}

/// Pure wrapper FSM tracking Trace Validation replay status (satisfies FVDD module contract).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TraceValidatorState {
    pub steps_validated: u64,
    pub diverged: bool,
}

/// Events for [`TraceValidatorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TraceValidatorEvent {
    StepMatched,
    StepDiverged,
}

/// Effects for [`TraceValidatorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TraceValidatorEffect {
    AlertRefinementGap,
}

/// Rejection errors for [`TraceValidatorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TraceValidatorError {
    AlreadyDiverged,
}

/// Pure Sans-I/O Trace Validation state machine (`INV-S12`).
pub struct TraceValidatorFsm;

impl PureStateMachine for TraceValidatorFsm {
    type State = TraceValidatorState;
    type Event = TraceValidatorEvent;
    type Effect = TraceValidatorEffect;
    type Error = TraceValidatorError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.diverged {
            return Err(TraceValidatorError::AlreadyDiverged);
        }
        let mut next = state.clone();
        match *event {
            TraceValidatorEvent::StepMatched => {
                next.steps_validated = next.steps_validated.saturating_add(1);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            TraceValidatorEvent::StepDiverged => {
                next.diverged = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![TraceValidatorEffect::AlertRefinementGap],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.steps_validated > 1_000_000_000 {
            return Err("trace step counter overflow");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;
    use crate::fsm::policy::{CheckpointDagEvent, CheckpointDagFsm, CheckpointDagState};

    #[test]
    fn exhaustive_bfs_trace_validator_fsm() {
        let initial = TraceValidatorState::default();
        let events = vec![
            TraceValidatorEvent::StepMatched,
            TraceValidatorEvent::StepDiverged,
        ];
        // Bound states because steps_validated increments; verify fail-closed halting on divergence.
        let report = bfs_verify::<TraceValidatorFsm, _>(initial.clone(), |_| events.clone(), 32)
            .expect("TraceValidatorFsm invariants hold across bounded steps");
        assert!(report.states_explored >= 16);
        let diverged = TraceValidatorFsm::step(&initial, &TraceValidatorEvent::StepDiverged)
            .expect("first divergence transitions");
        assert!(diverged.state.diverged);
        assert_eq!(
            TraceValidatorFsm::step(&diverged.state, &TraceValidatorEvent::StepMatched),
            Err(TraceValidatorError::AlreadyDiverged)
        );
    }

    #[test]
    fn trace_validation_accepts_valid_trace_and_rejects_corrupted_trace() {
        let init = CheckpointDagState::default();
        let s1 = CheckpointDagFsm::step(
            &init,
            &CheckpointDagEvent::AddCheckpoint {
                id: 1,
                parent: None,
            },
        )
        .unwrap()
        .state;
        let s2 = CheckpointDagFsm::step(&s1, &CheckpointDagEvent::Pin { id: 1 })
            .unwrap()
            .state;

        let valid_trace = vec![
            TraceStep {
                seq: 1,
                event: CheckpointDagEvent::AddCheckpoint {
                    id: 1,
                    parent: None,
                },
                expected_succeeded: true,
                observed_state_after: s1.clone(),
            },
            TraceStep {
                seq: 2,
                event: CheckpointDagEvent::Pin { id: 1 },
                expected_succeeded: true,
                observed_state_after: s2.clone(),
            },
            // Negative event rejected by both shell and model:
            TraceStep {
                seq: 3,
                event: CheckpointDagEvent::GarbageCollect { id: 1 },
                expected_succeeded: false,
                observed_state_after: s2.clone(),
            },
        ];
        let final_state = validate_trace::<CheckpointDagFsm>(&init, &valid_trace)
            .expect("valid trace must pass refinement validation");
        assert_eq!(final_state, s2);

        // Anti-vacuity negative test: corrupted shell accepts illegal GC of pinned node!
        let mut corrupted_after = s2.clone();
        corrupted_after.parents.remove(&1);
        let corrupted_trace = vec![
            valid_trace[0].clone(),
            valid_trace[1].clone(),
            TraceStep {
                seq: 3,
                event: CheckpointDagEvent::GarbageCollect { id: 1 },
                expected_succeeded: true,
                observed_state_after: corrupted_after,
            },
        ];
        let err = validate_trace::<CheckpointDagFsm>(&init, &corrupted_trace)
            .expect_err("corrupted trace MUST be caught as refinement gap");
        assert_eq!(err.step_index, 2);
        assert!(err.reason.contains("rejected"));
    }
}
