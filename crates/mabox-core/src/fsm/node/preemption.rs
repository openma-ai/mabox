//! Pure Sans-I/O Host Preemption Monotonic Latch & Network Poll-Throttle FSM
//! (`crates/mabox-node/src/preemption.rs`, `INV-S7`).
//!
//! Directly embedded by [`PreemptionProbeChain`] in `mabox-node` as its single
//! source of truth, guaranteeing by construction:
//! 1. Monotonic severity latching (`None < RebalanceRecommended < Imminent`):
//!    once latched, severity can never regress, and [`PreemptionSeverity::None`]
//!    observations are never erroneously latched (closing Bug #28).
//! 2. Absorbing [`PreemptionSeverity::Imminent`]: once hard termination notice
//!    is observed, all subsequent polls short-circuit (`SkipAllLatchedImminent`)
//!    without issuing further local or network probes, and state never mutates.
//! 3. Local probes run immediately on every active poll while network metadata
//!    probes are throttled to `poll_interval_ms` since the last monotonic
//!    `last_network_poll_ms`.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Severity of a host preemption or rebalance signal.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum PreemptionSeverity {
    /// Host is healthy and not scheduled for interruption.
    #[default]
    None,
    /// Early rebalance warning (e.g., AWS EC2 Rebalance Recommendation, Azure
    /// `Redeploy`, or custom soft-drain hint): stop new placements and start
    /// graceful evacuation ahead of hard termination.
    RebalanceRecommended,
    /// Hard termination notice (e.g., GCP Spot 30 s, AWS Spot 120 s
    /// `instance-action`, Azure `Preempt`/`Terminate`, file/webhook): evacuate
    /// immediately and never detach live microVMs for local restart.
    Imminent,
}

impl PreemptionSeverity {
    /// Returns `true` for either early rebalance warning or imminent termination.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Stable lowercase wire/log representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RebalanceRecommended => "rebalance_recommended",
            Self::Imminent => "imminent",
        }
    }
}

/// Probe-class gating plan emitted at the start of a poll cycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PreemptionPollPlan {
    /// Hard preemption is already latched; skip all local and network probes.
    SkipAllLatchedImminent,
    /// Poll only local probes (e.g., file trigger); network probes are throttled.
    PollLocalOnly,
    /// Poll both local probes and network metadata/webhook probes.
    PollLocalAndNetwork,
}

impl PreemptionPollPlan {
    /// Returns `true` iff network metadata probes are allowed during this poll.
    #[must_use]
    pub const fn allows_network(self) -> bool {
        matches!(self, Self::PollLocalAndNetwork)
    }
}

/// Outcome of feeding one observed probe severity into [`PreemptionLatchState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PreemptionObservationOutcome {
    /// Signal was `None` or did not exceed the currently latched severity.
    Ignored,
    /// Severity strictly escalated to a non-terminal active warning
    /// (`RebalanceRecommended`); latch notice and keep scanning probes.
    EscalatedContinueSweep,
    /// Severity escalated to absorbing `Imminent`; latch notice and stop
    /// scanning remaining probes immediately.
    EscalatedImminentStopSweep,
}

/// Pure Sans-I/O state of a preemption probe chain latch and network throttle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PreemptionLatchState {
    /// Monotonically non-decreasing latched severity.
    pub severity: PreemptionSeverity,
    /// Monotonic millisecond timestamp of the most recent network probe sweep.
    pub last_network_poll_ms: Option<u64>,
    /// Minimum millisecond interval between network probe sweeps.
    pub poll_interval_ms: u64,
}

impl PreemptionLatchState {
    /// Creates a fresh healthy preemption latch with network throttle `poll_interval_ms`.
    #[must_use]
    pub const fn new(poll_interval_ms: u64) -> Self {
        Self {
            severity: PreemptionSeverity::None,
            last_network_poll_ms: None,
            poll_interval_ms,
        }
    }

    /// Plans which probe classes may run at monotonic timestamp `now_ms`.
    #[must_use]
    pub const fn plan_poll(self, now_ms: u64) -> PreemptionPollPlan {
        if matches!(self.severity, PreemptionSeverity::Imminent) {
            return PreemptionPollPlan::SkipAllLatchedImminent;
        }
        match self.last_network_poll_ms {
            None => PreemptionPollPlan::PollLocalAndNetwork,
            Some(last) => {
                if now_ms.saturating_sub(last) >= self.poll_interval_ms {
                    PreemptionPollPlan::PollLocalAndNetwork
                } else {
                    PreemptionPollPlan::PollLocalOnly
                }
            }
        }
    }

    /// Applies an observed probe severity monotonically.
    ///
    /// Returns [`PreemptionObservationOutcome::Ignored`] for non-escalating
    /// signals (including [`PreemptionSeverity::None`] when healthy, closing
    /// Bug #28).
    pub fn observe_signal(&mut self, observed: PreemptionSeverity) -> PreemptionObservationOutcome {
        if observed > self.severity {
            self.severity = observed;
            if observed == PreemptionSeverity::Imminent {
                PreemptionObservationOutcome::EscalatedImminentStopSweep
            } else {
                PreemptionObservationOutcome::EscalatedContinueSweep
            }
        } else {
            PreemptionObservationOutcome::Ignored
        }
    }

    /// Records completion of a network probe sweep at `now_ms` unless already
    /// latched at absorbing [`PreemptionSeverity::Imminent`].
    pub fn complete_network_sweep(&mut self, now_ms: u64) {
        if self.severity == PreemptionSeverity::Imminent {
            return;
        }
        self.last_network_poll_ms = Some(match self.last_network_poll_ms {
            None => now_ms,
            Some(prev) => prev.max(now_ms),
        });
    }
}

/// Input events driving [`PreemptionLatchFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PreemptionLatchEvent {
    BeginPoll { now_ms: u64 },
    ObserveSignal { severity: PreemptionSeverity },
    CompleteNetworkSweep { now_ms: u64 },
}

/// Declarative side-effects emitted by [`PreemptionLatchFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PreemptionLatchEffect {
    PollDecision(PreemptionPollPlan),
    LatchNotice { stop_sweep: bool },
}

/// Pure Sans-I/O host preemption monotonic latch & poll-throttle FSM (`INV-S7`).
pub struct PreemptionLatchFsm;

impl PureStateMachine for PreemptionLatchFsm {
    type State = PreemptionLatchState;
    type Event = PreemptionLatchEvent;
    type Effect = PreemptionLatchEffect;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            PreemptionLatchEvent::BeginPoll { now_ms } => {
                effects.push(PreemptionLatchEffect::PollDecision(next.plan_poll(now_ms)));
            }
            PreemptionLatchEvent::ObserveSignal { severity } => match next.observe_signal(severity)
            {
                PreemptionObservationOutcome::Ignored => {}
                PreemptionObservationOutcome::EscalatedContinueSweep => {
                    effects.push(PreemptionLatchEffect::LatchNotice { stop_sweep: false });
                }
                PreemptionObservationOutcome::EscalatedImminentStopSweep => {
                    effects.push(PreemptionLatchEffect::LatchNotice { stop_sweep: true });
                }
            },
            PreemptionLatchEvent::CompleteNetworkSweep { now_ms } => {
                next.complete_network_sweep(now_ms);
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(_state: &Self::State) -> Result<(), &'static str> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn preemption_latch_fsm_exhaustive_bfs_and_monotonic_contracts() {
        // Severity helpers and stable string labels.
        assert!(!PreemptionSeverity::None.is_active());
        assert!(PreemptionSeverity::RebalanceRecommended.is_active());
        assert!(PreemptionSeverity::Imminent.is_active());
        assert_eq!(PreemptionSeverity::None.as_str(), "none");
        assert_eq!(
            PreemptionSeverity::RebalanceRecommended.as_str(),
            "rebalance_recommended"
        );
        assert_eq!(PreemptionSeverity::Imminent.as_str(), "imminent");
        assert!(!PreemptionPollPlan::SkipAllLatchedImminent.allows_network());
        assert!(!PreemptionPollPlan::PollLocalOnly.allows_network());
        assert!(PreemptionPollPlan::PollLocalAndNetwork.allows_network());

        // Exhaustive BFS over bounded monotonic timestamps {0, 5, 10} with interval=5.
        let events = vec![
            PreemptionLatchEvent::BeginPoll { now_ms: 0 },
            PreemptionLatchEvent::BeginPoll { now_ms: 4 },
            PreemptionLatchEvent::BeginPoll { now_ms: 5 },
            PreemptionLatchEvent::BeginPoll { now_ms: 10 },
            PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::None,
            },
            PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::RebalanceRecommended,
            },
            PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::Imminent,
            },
            PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 0 },
            PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 5 },
            PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 10 },
        ];
        let report = bfs_verify::<PreemptionLatchFsm, _>(
            PreemptionLatchState::new(5),
            |_| events.clone(),
            256,
        )
        .expect("PreemptionLatchFsm BFS must succeed");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 12);

        // Exact boundary checks for throttle, monotonic timestamp, Bug #28, and absorbing Imminent.
        let mut s = PreemptionLatchState::new(5);
        // First poll always allows network even at now_ms=0 with nonzero interval.
        let out =
            PreemptionLatchFsm::step(&s, &PreemptionLatchEvent::BeginPoll { now_ms: 0 }).unwrap();
        assert_eq!(
            out.effects,
            vec![PreemptionLatchEffect::PollDecision(
                PreemptionPollPlan::PollLocalAndNetwork
            )]
        );
        // Bug #28 contract: None observation while healthy is ignored, never latched.
        let none_obs = PreemptionLatchFsm::step(
            &s,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::None,
            },
        )
        .unwrap();
        assert_eq!(none_obs.state, s);
        assert_eq!(none_obs.effects, Vec::new());

        // Complete network sweep at t=10 -> throttled at t=5 (clock jitter) and t=14, open at t=15 and t=16.
        s = PreemptionLatchFsm::step(
            &s,
            &PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 10 },
        )
        .unwrap()
        .state;
        assert_eq!(s.last_network_poll_ms, Some(10));
        // Backward timestamp must not regress last_network_poll_ms.
        let regressed = PreemptionLatchFsm::step(
            &s,
            &PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 5 },
        )
        .unwrap()
        .state;
        assert_eq!(regressed.last_network_poll_ms, Some(10));
        // Forward timestamp advances last_network_poll_ms.
        let advanced = PreemptionLatchFsm::step(
            &s,
            &PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 20 },
        )
        .unwrap()
        .state;
        assert_eq!(advanced.last_network_poll_ms, Some(20));

        assert_eq!(s.plan_poll(5), PreemptionPollPlan::PollLocalOnly);
        assert_eq!(s.plan_poll(14), PreemptionPollPlan::PollLocalOnly);
        assert_eq!(s.plan_poll(15), PreemptionPollPlan::PollLocalAndNetwork);
        assert_eq!(s.plan_poll(16), PreemptionPollPlan::PollLocalAndNetwork);

        // Escalate None -> RebalanceRecommended (continue sweep, duplicate ignored).
        let reb = PreemptionLatchFsm::step(
            &s,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::RebalanceRecommended,
            },
        )
        .unwrap();
        assert_eq!(reb.state.severity, PreemptionSeverity::RebalanceRecommended);
        assert_eq!(
            reb.effects,
            vec![PreemptionLatchEffect::LatchNotice { stop_sweep: false }]
        );
        let dup_reb = PreemptionLatchFsm::step(
            &reb.state,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::RebalanceRecommended,
            },
        )
        .unwrap();
        assert_eq!(dup_reb.state, reb.state);
        assert_eq!(dup_reb.effects, Vec::new());
        let drop_none = PreemptionLatchFsm::step(
            &reb.state,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::None,
            },
        )
        .unwrap();
        assert_eq!(drop_none.state, reb.state);
        assert_eq!(drop_none.effects, Vec::new());

        // Escalate RebalanceRecommended -> Imminent (stop sweep, strictly absorbing across all events).
        let imm = PreemptionLatchFsm::step(
            &reb.state,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::Imminent,
            },
        )
        .unwrap();
        assert_eq!(imm.state.severity, PreemptionSeverity::Imminent);
        assert_eq!(
            imm.effects,
            vec![PreemptionLatchEffect::LatchNotice { stop_sweep: true }]
        );

        let after_poll =
            PreemptionLatchFsm::step(&imm.state, &PreemptionLatchEvent::BeginPoll { now_ms: 999 })
                .unwrap();
        assert_eq!(after_poll.state, imm.state);
        assert_eq!(
            after_poll.effects,
            vec![PreemptionLatchEffect::PollDecision(
                PreemptionPollPlan::SkipAllLatchedImminent
            )]
        );
        let after_sweep = PreemptionLatchFsm::step(
            &imm.state,
            &PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 999 },
        )
        .unwrap();
        assert_eq!(
            after_sweep.state.last_network_poll_ms,
            imm.state.last_network_poll_ms
        );
        let after_obs = PreemptionLatchFsm::step(
            &imm.state,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::Imminent,
            },
        )
        .unwrap();
        assert_eq!(after_obs.state, imm.state);
        assert_eq!(after_obs.effects, Vec::new());

        // Direct None -> Imminent jump also emits stop_sweep=true and stays absorbing when last_network_poll_ms is None.
        let fresh = PreemptionLatchState::new(5);
        let direct_imm = PreemptionLatchFsm::step(
            &fresh,
            &PreemptionLatchEvent::ObserveSignal {
                severity: PreemptionSeverity::Imminent,
            },
        )
        .unwrap();
        assert_eq!(direct_imm.state.severity, PreemptionSeverity::Imminent);
        assert_eq!(
            direct_imm.effects,
            vec![PreemptionLatchEffect::LatchNotice { stop_sweep: true }]
        );
        assert_eq!(
            direct_imm.state.plan_poll(0),
            PreemptionPollPlan::SkipAllLatchedImminent
        );
        let imm_sweep_none = PreemptionLatchFsm::step(
            &direct_imm.state,
            &PreemptionLatchEvent::CompleteNetworkSweep { now_ms: 50 },
        )
        .unwrap();
        assert_eq!(imm_sweep_none.state.last_network_poll_ms, None);
    }
}
