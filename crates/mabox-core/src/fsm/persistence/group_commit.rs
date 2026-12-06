//! Pure Sans-I/O Group-Commit / Durability Sync Waiter Barrier FSM
//! (`crates/mabox-control/src/sqlite_store.rs` `CommitWaiter` and
//! `crates/mabox-control/src/lsm_store.rs` `SyncWaiter`, `INV-S9`).
//!
//! Guarantees by construction:
//! 1. Every waiter starts `Pending` and settles into absorbing `Succeeded` or
//!    `Failed` at most once (double completion or drop-after-complete is a no-op).
//! 2. Shutdown, channel close, or writer-thread unwind emits `AbortOnShutdownOrDrop`
//!    -> `PublishAndUnpark(Failed)`, closing Bug #29 where remaining queued/deferred
//!    SQLite group-commit waiters parked forever on `WriterCommand::Shutdown`.
//! 3. `from_u8` fails closed to `Failed` on any corrupted/unknown atomic tag.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure settlement phase of a group-commit or WAL-sync waiter.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum CommitWaiterPhase {
    /// Waiting for the writer/flusher thread to finish durable persistence.
    #[default]
    Pending,
    /// Persistence batch succeeded (absorbing).
    Succeeded,
    /// Persistence failed or writer shut down / unwound before completing (absorbing).
    Failed,
}

impl CommitWaiterPhase {
    /// Canonical `AtomicU8` wire representation (`0 = Pending, 1 = Succeeded, 2 = Failed`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Succeeded => 1,
            Self::Failed => 2,
        }
    }

    /// Decodes an `AtomicU8` tag, failing closed to [`Self::Failed`] on unknown values.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Pending,
            1 => Self::Succeeded,
            _ => Self::Failed,
        }
    }

    /// Returns `true` iff the waiter has reached a terminal settled phase.
    #[must_use]
    pub const fn is_settled(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// Input events driving [`CommitWaiterFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CommitWaiterEvent {
    /// Durability batch committed cleanly.
    CompleteOk,
    /// Durability batch returned an I/O or database error.
    CompleteErr,
    /// Writer/flusher shut down, closed its channel, or unwound before handling this waiter.
    AbortOnShutdownOrDrop,
}

/// Side-effect emitted by [`CommitWaiterFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CommitWaiterEffect {
    /// Store the settled phase with `Ordering::Release` and unpark the caller thread.
    PublishAndUnpark(CommitWaiterPhase),
}

/// Pure Sans-I/O group-commit waiter settlement FSM (`INV-S9`).
pub struct CommitWaiterFsm;

impl CommitWaiterFsm {
    /// Zero-allocation `const fn` transition used directly by `CommitWaiter` / `SyncWaiter`.
    #[must_use]
    pub const fn transition(
        state: CommitWaiterPhase,
        event: CommitWaiterEvent,
    ) -> (CommitWaiterPhase, Option<CommitWaiterEffect>) {
        match (state, event) {
            (CommitWaiterPhase::Pending, CommitWaiterEvent::CompleteOk) => (
                CommitWaiterPhase::Succeeded,
                Some(CommitWaiterEffect::PublishAndUnpark(
                    CommitWaiterPhase::Succeeded,
                )),
            ),
            (
                CommitWaiterPhase::Pending,
                CommitWaiterEvent::CompleteErr | CommitWaiterEvent::AbortOnShutdownOrDrop,
            ) => (
                CommitWaiterPhase::Failed,
                Some(CommitWaiterEffect::PublishAndUnpark(
                    CommitWaiterPhase::Failed,
                )),
            ),
            (
                settled,
                CommitWaiterEvent::CompleteOk
                | CommitWaiterEvent::CompleteErr
                | CommitWaiterEvent::AbortOnShutdownOrDrop,
            ) => (settled, None),
        }
    }
}

impl PureStateMachine for CommitWaiterFsm {
    type State = CommitWaiterPhase;
    type Event = CommitWaiterEvent;
    type Effect = CommitWaiterEffect;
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
    use crate::fsm::bfs_verify;

    #[test]
    fn commit_waiter_fsm_exhaustive_bfs_and_encoding_contracts() {
        assert_eq!(CommitWaiterPhase::Pending.as_u8(), 0);
        assert_eq!(CommitWaiterPhase::Succeeded.as_u8(), 1);
        assert_eq!(CommitWaiterPhase::Failed.as_u8(), 2);
        assert_eq!(CommitWaiterPhase::from_u8(0), CommitWaiterPhase::Pending);
        assert_eq!(CommitWaiterPhase::from_u8(1), CommitWaiterPhase::Succeeded);
        assert_eq!(CommitWaiterPhase::from_u8(2), CommitWaiterPhase::Failed);
        assert_eq!(CommitWaiterPhase::from_u8(99), CommitWaiterPhase::Failed);
        assert!(!CommitWaiterPhase::Pending.is_settled());
        assert!(CommitWaiterPhase::Succeeded.is_settled());
        assert!(CommitWaiterPhase::Failed.is_settled());

        let report = bfs_verify::<CommitWaiterFsm, _>(
            CommitWaiterPhase::Pending,
            |_| {
                vec![
                    CommitWaiterEvent::CompleteOk,
                    CommitWaiterEvent::CompleteErr,
                    CommitWaiterEvent::AbortOnShutdownOrDrop,
                ]
            },
            32,
        )
        .expect("CommitWaiterFsm BFS must succeed");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 3);

        let ok = CommitWaiterFsm::step(&CommitWaiterPhase::Pending, &CommitWaiterEvent::CompleteOk)
            .unwrap();
        assert_eq!(ok.state, CommitWaiterPhase::Succeeded);
        assert_eq!(
            ok.effects,
            vec![CommitWaiterEffect::PublishAndUnpark(
                CommitWaiterPhase::Succeeded
            )]
        );
        // Settled Succeeded is strictly absorbing across all events.
        for ev in [
            CommitWaiterEvent::CompleteOk,
            CommitWaiterEvent::CompleteErr,
            CommitWaiterEvent::AbortOnShutdownOrDrop,
        ] {
            let noop = CommitWaiterFsm::step(&ok.state, &ev).unwrap();
            assert_eq!(noop.state, CommitWaiterPhase::Succeeded);
            assert_eq!(noop.effects, Vec::new());
        }

        let err =
            CommitWaiterFsm::step(&CommitWaiterPhase::Pending, &CommitWaiterEvent::CompleteErr)
                .unwrap();
        assert_eq!(err.state, CommitWaiterPhase::Failed);
        assert_eq!(
            err.effects,
            vec![CommitWaiterEffect::PublishAndUnpark(
                CommitWaiterPhase::Failed
            )]
        );

        let abort = CommitWaiterFsm::step(
            &CommitWaiterPhase::Pending,
            &CommitWaiterEvent::AbortOnShutdownOrDrop,
        )
        .unwrap();
        assert_eq!(abort.state, CommitWaiterPhase::Failed);
        assert_eq!(
            abort.effects,
            vec![CommitWaiterEffect::PublishAndUnpark(
                CommitWaiterPhase::Failed
            )]
        );
        // Settled Failed is strictly absorbing across all events.
        for ev in [
            CommitWaiterEvent::CompleteOk,
            CommitWaiterEvent::CompleteErr,
            CommitWaiterEvent::AbortOnShutdownOrDrop,
        ] {
            let noop = CommitWaiterFsm::step(&abort.state, &ev).unwrap();
            assert_eq!(noop.state, CommitWaiterPhase::Failed);
            assert_eq!(noop.effects, Vec::new());
        }
    }
}
