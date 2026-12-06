//! Pure Sans-I/O single-flight peer blob fetch leader guard FSM
//! (`mabox-storage/src/peer.rs` `InFlightLeaderGuard`).

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure lifecycle state of a single-flight peer blob fetch leader guard
/// (`mabox-storage/src/peer.rs` `InFlightLeaderGuard`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum InFlightFetchPhase {
    #[default]
    Pending,
    ReadyPendingDrop,
    SettledReady,
    SettledFailed,
}

/// Input event driving [`InFlightFetchFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum InFlightFetchEvent {
    /// Leader verified and saved the fetched blob before dropping the guard.
    SetReady,
    /// RAII leader guard dropped (normal return, early `?`, or panic unwind).
    DropLeader,
}

/// Side-effect emitted by [`InFlightFetchFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InFlightFetchEffect {
    /// Remove the digest from the in-flight map, publish `Ready`, and wake all followers.
    RemoveAndPublishReady,
    /// Remove the digest from the in-flight map, publish `Failed`, and wake all followers.
    RemoveAndPublishFailed,
}

/// Pure Sans-I/O single-flight peer fetch guard FSM guaranteeing followers never
/// deadlock on leader error or panic unwind.
pub struct InFlightFetchFsm;

impl InFlightFetchFsm {
    /// Zero-allocation `const fn` transition used directly by `InFlightLeaderGuard`.
    #[must_use]
    pub const fn transition(
        state: InFlightFetchPhase,
        event: InFlightFetchEvent,
    ) -> (InFlightFetchPhase, Option<InFlightFetchEffect>) {
        match (state, event) {
            (InFlightFetchPhase::Pending, InFlightFetchEvent::SetReady) => {
                (InFlightFetchPhase::ReadyPendingDrop, None)
            }
            (InFlightFetchPhase::Pending, InFlightFetchEvent::DropLeader) => (
                InFlightFetchPhase::SettledFailed,
                Some(InFlightFetchEffect::RemoveAndPublishFailed),
            ),
            (InFlightFetchPhase::ReadyPendingDrop, InFlightFetchEvent::DropLeader) => (
                InFlightFetchPhase::SettledReady,
                Some(InFlightFetchEffect::RemoveAndPublishReady),
            ),
            (other, InFlightFetchEvent::SetReady | InFlightFetchEvent::DropLeader) => (other, None),
        }
    }
}

impl PureStateMachine for InFlightFetchFsm {
    type State = InFlightFetchPhase;
    type Event = InFlightFetchEvent;
    type Effect = InFlightFetchEffect;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let (next, effect) = Self::transition(*state, *event);
        Ok(StepOutcome {
            state: next,
            effects: effect.into_iter().collect(),
        })
    }

    fn check_invariants(_state: &Self::State) -> Result<(), &'static str> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_in_flight_fetch_fsm_settles_cleanly() {
        // Exhaustive BFS over InFlightFetchFsm.
        let report = bfs_verify::<InFlightFetchFsm, _>(
            InFlightFetchPhase::Pending,
            |_s| vec![InFlightFetchEvent::SetReady, InFlightFetchEvent::DropLeader],
            32,
        )
        .expect("InFlightFetchFsm must settle cleanly without deadlock");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 4);

        let ready_pending =
            InFlightFetchFsm::step(&InFlightFetchPhase::Pending, &InFlightFetchEvent::SetReady)
                .unwrap();
        assert_eq!(ready_pending.state, InFlightFetchPhase::ReadyPendingDrop);
        assert_eq!(ready_pending.effects, Vec::new());
        let settled_ready =
            InFlightFetchFsm::step(&ready_pending.state, &InFlightFetchEvent::DropLeader).unwrap();
        assert_eq!(settled_ready.state, InFlightFetchPhase::SettledReady);
        assert_eq!(
            settled_ready.effects,
            vec![InFlightFetchEffect::RemoveAndPublishReady]
        );
        let settled_noop =
            InFlightFetchFsm::step(&settled_ready.state, &InFlightFetchEvent::DropLeader).unwrap();
        assert_eq!(settled_noop.state, InFlightFetchPhase::SettledReady);
        assert_eq!(settled_noop.effects, Vec::new());

        let settled_failed = InFlightFetchFsm::step(
            &InFlightFetchPhase::Pending,
            &InFlightFetchEvent::DropLeader,
        )
        .unwrap();
        assert_eq!(settled_failed.state, InFlightFetchPhase::SettledFailed);
        assert_eq!(
            settled_failed.effects,
            vec![InFlightFetchEffect::RemoveAndPublishFailed]
        );
    }
}
