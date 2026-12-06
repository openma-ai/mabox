//! Pure Sans-I/O Live Exec Stream Buffer & Control-Plane Relay Slot FSMs
//! (`crates/mabox-control/src/live_relay.rs`, `INV-S9`).

use crate::fsm::{PureStateMachine, StepOutcome};

/// Computes how many completed/terminal entries a bounded in-memory relay hub
/// should evict when its table reaches `max_entries` (returns `0` while below cap).
#[must_use]
pub const fn compute_relay_eviction_batch(current_len: usize, max_entries: usize) -> usize {
    if current_len >= max_entries {
        max_entries / 2
    } else {
        0
    }
}

/// Pure terminal outcome for a direct zero-DB exec operation (`DirectExecHub`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DirectExecPhase {
    Running,
    Succeeded,
    Failed,
}

impl DirectExecPhase {
    /// Returns `true` iff this phase is terminal and absorbing.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }

    /// Evaluates a terminal completion attempt; returns `None` when already
    /// terminal so late/duplicate completions never flip `Succeeded <-> Failed`.
    #[must_use]
    pub const fn finish(self, has_error: bool) -> Option<Self> {
        if self.is_terminal() {
            return None;
        }
        Some(if has_error {
            Self::Failed
        } else {
            Self::Succeeded
        })
    }
}

// ---------------------------------------------------------------------------
// 1. Live Exec Stream Buffer Budget FSM (`LiveExecStreamHub`)
// ---------------------------------------------------------------------------

/// Lifecycle phase of one live stdout/stderr exec stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LiveExecStreamPhase {
    #[default]
    Streaming,
    Completed,
}

/// Pure Sans-I/O bounded stream buffer & terminal-absorption state embedded by
/// `mabox-control/src/live_relay.rs` (`LiveExecStreamState`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LiveExecStreamBudgetState {
    pub phase: LiveExecStreamPhase,
    pub max_buffered_bytes: usize,
    pub total_buffered_bytes: usize,
    pub chunk_count: usize,
}

impl LiveExecStreamBudgetState {
    /// Creates an active streaming buffer capped strictly to `max_buffered_bytes`.
    #[must_use]
    pub const fn new(max_buffered_bytes: usize) -> Self {
        Self {
            phase: LiveExecStreamPhase::Streaming,
            max_buffered_bytes,
            total_buffered_bytes: 0,
            chunk_count: 0,
        }
    }

    /// Returns `true` iff the stream has reached terminal [`LiveExecStreamPhase::Completed`].
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        matches!(self.phase, LiveExecStreamPhase::Completed)
    }

    /// Admits up to `chunk_len` bytes into the bounded buffer, returning the
    /// exact prefix byte count accepted (`0` if completed, empty, or full).
    pub fn admit_chunk(&mut self, chunk_len: usize) -> usize {
        if self.is_completed() {
            return 0;
        }
        let remaining = self
            .max_buffered_bytes
            .saturating_sub(self.total_buffered_bytes);
        let accepted = chunk_len.min(remaining);
        if accepted > 0 {
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(accepted);
            self.chunk_count = self.chunk_count.saturating_add(1);
        }
        accepted
    }

    /// Marks the stream completed once. Returns `Some(should_seed_fallback)` on
    /// the first completion (`true` iff zero incremental chunks were buffered),
    /// or `None` if already completed.
    pub fn mark_finished(&mut self) -> Option<bool> {
        if self.is_completed() {
            return None;
        }
        self.phase = LiveExecStreamPhase::Completed;
        Some(self.chunk_count == 0)
    }

    /// Verifies strict buffer ceiling and non-empty chunk accounting.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if self.total_buffered_bytes > self.max_buffered_bytes {
            return Err("BoundedStreamBuffer");
        }
        if self.chunk_count > 0 && self.total_buffered_bytes == 0 {
            return Err("ChunksCarryNonZeroBytes");
        }
        Ok(())
    }
}

/// Input events driving [`LiveExecStreamFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LiveExecStreamEvent {
    PushChunk { len: usize },
    MarkFinished,
}

/// Declarative side-effects emitted by [`LiveExecStreamFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveExecStreamEffect {
    AcceptChunkBytes(usize),
    Complete { seed_fallback: bool },
}

/// Pure Sans-I/O live exec stream FSM (`INV-S9`).
pub struct LiveExecStreamFsm;

impl PureStateMachine for LiveExecStreamFsm {
    type State = LiveExecStreamBudgetState;
    type Event = LiveExecStreamEvent;
    type Effect = LiveExecStreamEffect;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            LiveExecStreamEvent::PushChunk { len } => {
                let accepted = next.admit_chunk(len);
                if accepted > 0 {
                    effects.push(LiveExecStreamEffect::AcceptChunkBytes(accepted));
                }
            }
            LiveExecStreamEvent::MarkFinished => {
                if let Some(seed_fallback) = next.mark_finished() {
                    effects.push(LiveExecStreamEffect::Complete { seed_fallback });
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

// ---------------------------------------------------------------------------
// 2. Single-Delivery Relay Slot FSM (`ExecSignalHub` & `DataRpcHub`)
// ---------------------------------------------------------------------------

/// Lifecycle phase of one queued relay slot (signal or direct data RPC).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RelaySlotPhase {
    #[default]
    QueuedOnNode,
    DispatchedToWorker,
    Completed,
    Cancelled,
}

/// Input event driving [`RelaySlotFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RelaySlotEvent {
    DrainByWorker,
    Complete,
    CancelOrTimeout,
}

/// Declarative side-effect emitted by [`RelaySlotFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelaySlotEffect {
    DeliverOutcomeToWaiter,
    PurgeFromNodeQueueAndDropResources,
    DropInFlightResources,
}

/// Pure Sans-I/O single-delivery relay slot FSM ensuring timed-out undelivered
/// dispatches are purged from node queues before worker reconnect and terminal
/// outcomes are delivered at most once (`INV-S9`).
pub struct RelaySlotFsm;

impl RelaySlotFsm {
    /// Zero-allocation `const fn` transition used directly by `ExecSignalHub`
    /// and `DataRpcHub`.
    #[must_use]
    pub const fn transition(
        phase: RelaySlotPhase,
        event: RelaySlotEvent,
    ) -> (RelaySlotPhase, Option<RelaySlotEffect>) {
        match (phase, event) {
            (RelaySlotPhase::QueuedOnNode, RelaySlotEvent::DrainByWorker) => {
                (RelaySlotPhase::DispatchedToWorker, None)
            }
            (
                RelaySlotPhase::QueuedOnNode | RelaySlotPhase::DispatchedToWorker,
                RelaySlotEvent::Complete,
            ) => (
                RelaySlotPhase::Completed,
                Some(RelaySlotEffect::DeliverOutcomeToWaiter),
            ),
            (RelaySlotPhase::QueuedOnNode, RelaySlotEvent::CancelOrTimeout) => (
                RelaySlotPhase::Cancelled,
                Some(RelaySlotEffect::PurgeFromNodeQueueAndDropResources),
            ),
            (RelaySlotPhase::DispatchedToWorker, RelaySlotEvent::CancelOrTimeout) => (
                RelaySlotPhase::Cancelled,
                Some(RelaySlotEffect::DropInFlightResources),
            ),
            (
                other,
                RelaySlotEvent::DrainByWorker
                | RelaySlotEvent::Complete
                | RelaySlotEvent::CancelOrTimeout,
            ) => (other, None),
        }
    }
}

impl PureStateMachine for RelaySlotFsm {
    type State = RelaySlotPhase;
    type Event = RelaySlotEvent;
    type Effect = RelaySlotEffect;
    type Error = ();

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
    #[allow(clippy::too_many_lines)]
    fn live_exec_stream_and_relay_slot_fsms_exhaustive_bfs_and_boundaries() {
        // Eviction batch and DirectExecPhase terminal absorption checks.
        assert_eq!(compute_relay_eviction_batch(0, 10), 0);
        assert_eq!(compute_relay_eviction_batch(9, 10), 0);
        assert_eq!(compute_relay_eviction_batch(10, 10), 5);
        assert_eq!(compute_relay_eviction_batch(15, 10), 5);

        assert!(!DirectExecPhase::Running.is_terminal());
        assert!(DirectExecPhase::Succeeded.is_terminal());
        assert!(DirectExecPhase::Failed.is_terminal());
        assert_eq!(
            DirectExecPhase::Running.finish(false),
            Some(DirectExecPhase::Succeeded)
        );
        assert_eq!(
            DirectExecPhase::Running.finish(true),
            Some(DirectExecPhase::Failed)
        );
        assert_eq!(DirectExecPhase::Succeeded.finish(true), None);
        assert_eq!(DirectExecPhase::Failed.finish(false), None);

        // Exhaustive BFS over LiveExecStreamFsm.
        let report_stream = bfs_verify::<LiveExecStreamFsm, _>(
            LiveExecStreamBudgetState::new(6),
            |_s| {
                vec![
                    LiveExecStreamEvent::PushChunk { len: 0 },
                    LiveExecStreamEvent::PushChunk { len: 2 },
                    LiveExecStreamEvent::PushChunk { len: 5 },
                    LiveExecStreamEvent::MarkFinished,
                ]
            },
            128,
        )
        .expect("LiveExecStreamFsm must strictly bound buffered bytes");
        assert!(!report_stream.truncated);
        assert!(report_stream.states_explored >= 10);

        // Direct boundary checks on LiveExecStreamBudgetState.
        let mut s = LiveExecStreamBudgetState::new(10);
        assert_eq!(s.admit_chunk(0), 0);
        assert_eq!(s.admit_chunk(4), 4);
        assert_eq!(s.admit_chunk(8), 6);
        assert_eq!(s.total_buffered_bytes, 10);
        assert_eq!(s.chunk_count, 2);
        // Full buffer rejects additional bytes without bumping chunk_count.
        assert_eq!(s.admit_chunk(1), 0);
        assert_eq!(s.chunk_count, 2);
        // First completion reports seed_fallback=false (chunks already streamed); second returns None.
        assert_eq!(s.mark_finished(), Some(false));
        assert_eq!(s.mark_finished(), None);
        assert_eq!(s.admit_chunk(1), 0);
        // Completing an empty stream requests fallback seeding, and further chunks are rejected
        // even when remaining buffer capacity is non-zero.
        let mut empty = LiveExecStreamFsm::step(
            &LiveExecStreamBudgetState::new(10),
            &LiveExecStreamEvent::MarkFinished,
        )
        .unwrap();
        assert_eq!(
            empty.effects,
            vec![LiveExecStreamEffect::Complete {
                seed_fallback: true
            }]
        );
        assert_eq!(empty.state.admit_chunk(4), 0);
        // Step PushChunk emits AcceptChunkBytes when > 0, empty when 0.
        let pushed = LiveExecStreamFsm::step(
            &LiveExecStreamBudgetState::new(10),
            &LiveExecStreamEvent::PushChunk { len: 3 },
        )
        .unwrap();
        assert_eq!(
            pushed.effects,
            vec![LiveExecStreamEffect::AcceptChunkBytes(3)]
        );
        let pushed_zero =
            LiveExecStreamFsm::step(&pushed.state, &LiveExecStreamEvent::PushChunk { len: 0 })
                .unwrap();
        assert_eq!(pushed_zero.effects, Vec::new());

        // Anti-vacuity checks on LiveExecStreamFsm invariants.
        let mut over = pushed.state;
        over.total_buffered_bytes = 11;
        assert_eq!(
            LiveExecStreamFsm::check_invariants(&over),
            Err("BoundedStreamBuffer")
        );

        let mut zero_bytes = pushed.state;
        zero_bytes.total_buffered_bytes = 0;
        assert_eq!(
            LiveExecStreamFsm::check_invariants(&zero_bytes),
            Err("ChunksCarryNonZeroBytes")
        );

        // Exhaustive BFS over RelaySlotFsm.
        let report_relay = bfs_verify::<RelaySlotFsm, _>(
            RelaySlotPhase::QueuedOnNode,
            |_s| {
                vec![
                    RelaySlotEvent::DrainByWorker,
                    RelaySlotEvent::Complete,
                    RelaySlotEvent::CancelOrTimeout,
                ]
            },
            32,
        )
        .expect("RelaySlotFsm must enforce single delivery and clean cancellation");
        assert!(!report_relay.truncated);
        assert_eq!(report_relay.states_explored, 4);

        // Verify every RelaySlotFsm transition & effect.
        assert_eq!(
            RelaySlotFsm::transition(RelaySlotPhase::QueuedOnNode, RelaySlotEvent::DrainByWorker),
            (RelaySlotPhase::DispatchedToWorker, None)
        );
        assert_eq!(
            RelaySlotFsm::transition(
                RelaySlotPhase::QueuedOnNode,
                RelaySlotEvent::CancelOrTimeout
            ),
            (
                RelaySlotPhase::Cancelled,
                Some(RelaySlotEffect::PurgeFromNodeQueueAndDropResources)
            )
        );
        assert_eq!(
            RelaySlotFsm::transition(
                RelaySlotPhase::DispatchedToWorker,
                RelaySlotEvent::CancelOrTimeout
            ),
            (
                RelaySlotPhase::Cancelled,
                Some(RelaySlotEffect::DropInFlightResources)
            )
        );
        assert_eq!(
            RelaySlotFsm::transition(RelaySlotPhase::DispatchedToWorker, RelaySlotEvent::Complete),
            (
                RelaySlotPhase::Completed,
                Some(RelaySlotEffect::DeliverOutcomeToWaiter)
            )
        );
        assert_eq!(
            RelaySlotFsm::transition(RelaySlotPhase::QueuedOnNode, RelaySlotEvent::Complete),
            (
                RelaySlotPhase::Completed,
                Some(RelaySlotEffect::DeliverOutcomeToWaiter)
            )
        );
        assert_eq!(
            RelaySlotFsm::transition(RelaySlotPhase::Completed, RelaySlotEvent::Complete),
            (RelaySlotPhase::Completed, None)
        );
        assert_eq!(
            RelaySlotFsm::transition(RelaySlotPhase::Cancelled, RelaySlotEvent::Complete),
            (RelaySlotPhase::Cancelled, None)
        );
    }
}
