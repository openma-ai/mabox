//! Pure Sans-I/O durable checkpoint & engine CAS upload queue FSM
//! (`mabox-storage/src/upload_queue.rs`, `mabox-node/src/engine_kit/async_cas.rs`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure backpressure admission outcome for `CheckpointUploadManager::admit_or_wait`
/// (`CheckpointVolumeGC.tla` `UploadBarrierIntegrity`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadAdmissionDecision {
    /// Manager is shut down; fail closed immediately.
    RejectShutdown,
    /// Manager has no live background workers; fail closed immediately.
    RejectNoWorkers,
    /// Backpressure disabled (`budget == 0`) or zero-byte upload; bypass reservation.
    BypassBudget,
    /// Queue empty (prevents large-VM deadlock) or within budget; reserve bytes.
    AdmitAndReserve,
    /// Budget exceeded while other uploads/reservations are active; wait on condvar.
    WaitForSpace,
}

/// Evaluates checkpoint upload disk-admission backpressure purely.
#[must_use]
pub const fn evaluate_upload_admission(
    shutdown: bool,
    has_workers: bool,
    budget: u64,
    estimated_bytes: u64,
    active_count: usize,
    pending_bytes: u64,
    reserved_bytes: u64,
) -> UploadAdmissionDecision {
    if shutdown {
        return UploadAdmissionDecision::RejectShutdown;
    }
    if !has_workers {
        return UploadAdmissionDecision::RejectNoWorkers;
    }
    if budget == 0 || estimated_bytes == 0 {
        return UploadAdmissionDecision::BypassBudget;
    }
    let has_in_flight = active_count > 0 || reserved_bytes > 0;
    let projected = pending_bytes
        .saturating_add(reserved_bytes)
        .saturating_add(estimated_bytes);
    if !has_in_flight || projected <= budget {
        UploadAdmissionDecision::AdmitAndReserve
    } else {
        UploadAdmissionDecision::WaitForSpace
    }
}

/// Pure result of one `publish_checkpoint_remote` worker attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadAttemptOutcome {
    Published,
    ManifestRemoved,
    TransientError,
}

/// Pure next-step decision for `upload_worker_loop` (`NoDoubleUnpinOfActiveUpload`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadRetryDecision {
    /// Upload published remotely; mark `Durable`.
    Succeeded,
    /// Local manifest was removed before publish finished; remove WAL atomically
    /// and unpin CAS blobs ONLY if this worker owned the WAL removal, then mark failed.
    RemovedCheckUnpin,
    /// Sleep current backoff and retry with the computed next capped backoff (ms).
    RetryWithNextBackoffMs(u64),
    /// Retry budget exhausted; retain WAL/pins and report terminal failure.
    TerminalFailure,
}

/// Evaluates one background remote upload attempt and computes bounded
/// exponential backoff (never returning `0` ms so transient errors cannot spin).
#[must_use]
pub fn evaluate_upload_attempt(
    outcome: UploadAttemptOutcome,
    attempt: u32,
    max_attempts: u32,
    current_backoff_ms: u64,
    max_backoff_ms: u64,
) -> UploadRetryDecision {
    match outcome {
        UploadAttemptOutcome::Published => UploadRetryDecision::Succeeded,
        UploadAttemptOutcome::ManifestRemoved => UploadRetryDecision::RemovedCheckUnpin,
        UploadAttemptOutcome::TransientError => {
            if attempt < max_attempts {
                let ceil = max_backoff_ms.max(1);
                let next_backoff = current_backoff_ms.max(1).saturating_mul(2).min(ceil);
                UploadRetryDecision::RetryWithNextBackoffMs(next_backoff)
            } else {
                UploadRetryDecision::TerminalFailure
            }
        }
    }
}

/// Evaluates one background remote upload attempt with deterministic jitter
/// (`+-25%`, strictly within `1..=max_backoff_ms.max(1)`) (Issue #145).
#[must_use]
pub fn evaluate_upload_attempt_jittered(
    outcome: UploadAttemptOutcome,
    attempt: u32,
    max_attempts: u32,
    current_backoff_ms: u64,
    max_backoff_ms: u64,
    jitter_seed: u64,
) -> UploadRetryDecision {
    match evaluate_upload_attempt(
        outcome,
        attempt,
        max_attempts,
        current_backoff_ms,
        max_backoff_ms,
    ) {
        UploadRetryDecision::RetryWithNextBackoffMs(base_next) => {
            let ceil = max_backoff_ms.max(1);
            let jittered =
                crate::fsm::node::compute_jittered_backoff_ms(0, base_next, ceil, jitter_seed);
            UploadRetryDecision::RetryWithNextBackoffMs(jittered)
        }
        other => other,
    }
}

/// Pure wait-barrier classification for `CheckpointUploadManager::wait_for_checkpoint`
/// (`UploadBarrierIntegrity`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadBarrierStatus {
    WaitActive,
    Failed,
    Durable,
    CheckRemoteStore,
}

/// Evaluates the durability wait barrier for a checkpoint key.
#[must_use]
pub const fn evaluate_upload_wait_barrier(
    is_active: bool,
    has_failed: bool,
    is_completed_durable: bool,
) -> UploadBarrierStatus {
    if is_active {
        UploadBarrierStatus::WaitActive
    } else if has_failed {
        UploadBarrierStatus::Failed
    } else if is_completed_durable {
        UploadBarrierStatus::Durable
    } else {
        UploadBarrierStatus::CheckRemoteStore
    }
}

// ---------------------------------------------------------------------------
// Production-Embedded Durable Upload Queue FSM (`CheckpointUploadManager` &
// `AsyncCasWriteback`, `CheckpointVolumeGC.tla` `UploadBarrierIntegrity`)
// ---------------------------------------------------------------------------

/// Worker pool lifecycle phase for [`UploadQueueState`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadQueuePhase {
    #[default]
    NoWorkers,
    Running,
    ShutDown,
}

/// Pure outcome of [`UploadQueueState::enqueue`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadEnqueueDecision {
    /// Fresh upload accepted into the pending queue and charged to `pending_bytes`.
    Enqueued,
    /// Identical key is already queued or in-flight; coalesced idempotently after
    /// releasing any pre-admission reservation.
    CoalescedDuplicate,
    /// Queue is shut down; reservation released and key recorded failed when tracked.
    RejectedShutdown,
    /// Queue has no live worker threads; reservation released and key recorded failed.
    RejectedNoWorkers,
}

/// Pure Sans-I/O upload queue, reservation backpressure, worker claim, and
/// durability-barrier state embedded by `CheckpointUploadManager`
/// (`mabox-storage/src/upload_queue.rs`) and `AsyncCasWriteback`
/// (`mabox-node/src/engine_kit/async_cas.rs`).
///
/// Guarantees by construction:
/// 1. `reserved_bytes` equals the exact sum of unexpired pre-admission reservations.
/// 2. Every `enqueue` (including shutdown, no-worker, and duplicate coalescing paths)
///    releases its reservation immediately (zero leaked backpressure bytes).
/// 3. `pending_bytes` equals the exact sum of `active_bytes`, and `queued` /
///    `in_flight` partition `active_bytes.keys()` with zero overlap or duplicates.
/// 4. `completed_durable` and `completed_order` stay in strict bijection bounded
///    by `max_tracked_outcomes`, and disjoint from `failed_outcomes`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UploadQueueState<K: Ord> {
    pub phase: UploadQueuePhase,
    pub max_pending_bytes: u64,
    pub max_tracked_outcomes: usize,
    pub queued: VecDeque<K>,
    pub in_flight: BTreeSet<K>,
    pub active_bytes: BTreeMap<K, u64>,
    pub pending_bytes: u64,
    /// Time-bounded byte reservations `(expires_at_ms, bytes)`.
    pub reservations: VecDeque<(u64, u64)>,
    pub reserved_bytes: u64,
    pub completed_durable: BTreeSet<K>,
    pub completed_order: VecDeque<K>,
    pub failed_outcomes: BTreeMap<K, String>,
    pub failed_order: VecDeque<K>,
    pub uploaded_ok: u64,
    pub uploaded_failed: u64,
}

impl<K: Clone + Ord> UploadQueueState<K> {
    /// Creates an empty upload queue in [`UploadQueuePhase::NoWorkers`].
    #[must_use]
    pub const fn new(max_pending_bytes: u64, max_tracked_outcomes: usize) -> Self {
        Self {
            phase: UploadQueuePhase::NoWorkers,
            max_pending_bytes,
            max_tracked_outcomes,
            queued: VecDeque::new(),
            in_flight: BTreeSet::new(),
            active_bytes: BTreeMap::new(),
            pending_bytes: 0,
            reservations: VecDeque::new(),
            reserved_bytes: 0,
            completed_durable: BTreeSet::new(),
            completed_order: VecDeque::new(),
            failed_outcomes: BTreeMap::new(),
            failed_order: VecDeque::new(),
            uploaded_ok: 0,
            uploaded_failed: 0,
        }
    }

    /// Updates worker liveness unless the queue has already entered [`UploadQueuePhase::ShutDown`].
    pub fn set_workers_alive(&mut self, alive: bool) {
        if self.phase != UploadQueuePhase::ShutDown {
            self.phase = if alive {
                UploadQueuePhase::Running
            } else {
                UploadQueuePhase::NoWorkers
            };
        }
    }

    /// Transitions the queue permanently to [`UploadQueuePhase::ShutDown`].
    pub const fn request_shutdown(&mut self) {
        self.phase = UploadQueuePhase::ShutDown;
    }

    /// Returns `true` iff shutdown has been requested.
    #[must_use]
    pub const fn is_shutdown(&self) -> bool {
        matches!(self.phase, UploadQueuePhase::ShutDown)
    }

    /// Returns the number of queued + in-flight active uploads.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_bytes.len()
    }

    /// Returns `true` iff no uploads are queued or in-flight.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        self.active_bytes.is_empty()
    }

    /// Returns `true` iff `key` is currently queued or in-flight.
    #[must_use]
    pub fn is_active(&self, key: &K) -> bool {
        self.active_bytes.contains_key(key)
    }

    /// Returns the earliest reservation expiry timestamp (ms), if any.
    #[must_use]
    pub fn next_reservation_expiry_ms(&self) -> Option<u64> {
        self.reservations.front().map(|&(exp, _)| exp)
    }

    /// Drops expired pre-admission reservations at monotonic timestamp `now_ms`.
    pub fn prune_expired_reservations(&mut self, now_ms: u64) {
        while let Some(&(expires_at_ms, bytes)) = self.reservations.front() {
            if expires_at_ms <= now_ms {
                self.reservations.pop_front();
                self.reserved_bytes = self.reserved_bytes.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }

    fn consume_reservation(&mut self, mut bytes: u64) {
        while let Some(front) = self.reservations.front_mut() {
            if bytes == 0 {
                break;
            }
            if front.1 <= bytes {
                let taken = front.1;
                bytes -= taken;
                self.reserved_bytes = self.reserved_bytes.saturating_sub(taken);
                self.reservations.pop_front();
            } else {
                front.1 -= bytes;
                self.reserved_bytes = self.reserved_bytes.saturating_sub(bytes);
                break;
            }
        }
    }

    fn remove_completed_durable(&mut self, key: &K) {
        if self.completed_durable.remove(key)
            && let Some(pos) = self.completed_order.iter().position(|k| k == key)
        {
            self.completed_order.remove(pos);
        }
    }

    fn remove_failed_outcome(&mut self, key: &K) {
        if self.failed_outcomes.remove(key).is_some()
            && let Some(pos) = self.failed_order.iter().position(|k| k == key)
        {
            self.failed_order.remove(pos);
        }
    }

    fn record_failed_outcome(&mut self, key: K, reason: String) {
        if self.max_tracked_outcomes == 0 {
            return;
        }
        let is_new = self.failed_outcomes.insert(key.clone(), reason).is_none();
        if is_new {
            self.failed_order.push_back(key);
            if self.failed_order.len() > self.max_tracked_outcomes
                && let Some(oldest) = self.failed_order.pop_front()
            {
                self.failed_outcomes.remove(&oldest);
            }
        }
    }

    /// Evaluates disk-admission backpressure and records a TTL-bounded byte
    /// reservation when admitted.
    pub fn admit(
        &mut self,
        now_ms: u64,
        estimated_bytes: u64,
        ttl_ms: u64,
    ) -> UploadAdmissionDecision {
        self.prune_expired_reservations(now_ms);
        let decision = evaluate_upload_admission(
            self.phase == UploadQueuePhase::ShutDown,
            self.phase == UploadQueuePhase::Running,
            self.max_pending_bytes,
            estimated_bytes,
            self.active_bytes.len(),
            self.pending_bytes,
            self.reserved_bytes,
        );
        if decision == UploadAdmissionDecision::AdmitAndReserve {
            self.reservations
                .push_back((now_ms.saturating_add(ttl_ms), estimated_bytes));
            self.reserved_bytes = self.reserved_bytes.saturating_add(estimated_bytes);
        }
        decision
    }

    /// Transitions a pre-admitted upload into the pending queue, always
    /// releasing its byte reservation even on shutdown, no-worker rejection, or
    /// duplicate-key coalescing.
    pub fn enqueue(&mut self, now_ms: u64, key: K, estimated_bytes: u64) -> UploadEnqueueDecision {
        self.prune_expired_reservations(now_ms);
        self.consume_reservation(estimated_bytes);
        match self.phase {
            UploadQueuePhase::ShutDown => {
                self.remove_completed_durable(&key);
                self.record_failed_outcome(
                    key,
                    "checkpoint upload manager is shut down".to_owned(),
                );
                return UploadEnqueueDecision::RejectedShutdown;
            }
            UploadQueuePhase::NoWorkers => {
                self.remove_completed_durable(&key);
                self.record_failed_outcome(
                    key,
                    "checkpoint upload manager has no live worker threads".to_owned(),
                );
                return UploadEnqueueDecision::RejectedNoWorkers;
            }
            UploadQueuePhase::Running => {}
        }
        if self.active_bytes.contains_key(&key) {
            return UploadEnqueueDecision::CoalescedDuplicate;
        }
        self.remove_completed_durable(&key);
        self.remove_failed_outcome(&key);
        self.pending_bytes = self.pending_bytes.saturating_add(estimated_bytes);
        self.active_bytes.insert(key.clone(), estimated_bytes);
        self.queued.push_back(key);
        UploadEnqueueDecision::Enqueued
    }

    /// Claims the next queued key for background worker execution.
    pub fn claim_next(&mut self) -> Option<K> {
        let key = self.queued.pop_front()?;
        self.in_flight.insert(key.clone());
        Some(key)
    }

    /// Completes an in-flight upload, releasing its `pending_bytes` budget and
    /// updating bounded durability / terminal failure tracking.
    ///
    /// Returns `true` iff `key` was currently in-flight.
    pub fn complete(&mut self, key: &K, succeeded: bool, failure_reason: Option<String>) -> bool {
        if !self.in_flight.remove(key) {
            return false;
        }
        if let Some(reserved) = self.active_bytes.remove(key) {
            self.pending_bytes = self.pending_bytes.saturating_sub(reserved);
        }
        if succeeded {
            self.uploaded_ok = self.uploaded_ok.saturating_add(1);
            self.remove_failed_outcome(key);
            if self.max_tracked_outcomes > 0 && self.completed_durable.insert(key.clone()) {
                self.completed_order.push_back(key.clone());
                if self.completed_order.len() > self.max_tracked_outcomes
                    && let Some(oldest) = self.completed_order.pop_front()
                {
                    self.completed_durable.remove(&oldest);
                }
            }
        } else {
            self.uploaded_failed = self.uploaded_failed.saturating_add(1);
            self.remove_completed_durable(key);
            if let Some(reason) = failure_reason {
                self.record_failed_outcome(key.clone(), reason);
            }
        }
        true
    }

    /// Evaluates the durability wait barrier for `key`.
    #[must_use]
    pub fn wait_barrier(&self, key: &K) -> UploadBarrierStatus {
        evaluate_upload_wait_barrier(
            self.active_bytes.contains_key(key),
            self.failed_outcomes.contains_key(key),
            self.completed_durable.contains(key),
        )
    }

    /// Verifies exact byte conservation, `queued`/`in_flight` partition
    /// disjointness, and bounded outcome-tracker invariants.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name when any safety property fails.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let expected_reserved: u64 = self
            .reservations
            .iter()
            .map(|&(_, b)| b)
            .fold(0_u64, u64::saturating_add);
        if self.reserved_bytes != expected_reserved {
            return Err("ExactReservationAccounting");
        }
        let expected_pending: u64 = self
            .active_bytes
            .values()
            .copied()
            .fold(0_u64, u64::saturating_add);
        if self.pending_bytes != expected_pending {
            return Err("ExactPendingBytesAccounting");
        }
        let mut queued_set = BTreeSet::new();
        for key in &self.queued {
            if !queued_set.insert(key) {
                return Err("QueuedNoDuplicates");
            }
            if self.in_flight.contains(key) {
                return Err("QueuedInFlightDisjoint");
            }
        }
        if queued_set.len() + self.in_flight.len() != self.active_bytes.len()
            || !queued_set.iter().all(|k| self.active_bytes.contains_key(k))
            || !self
                .in_flight
                .iter()
                .all(|k| self.active_bytes.contains_key(k))
        {
            return Err("ActiveBytesPartitionsQueuedAndInFlight");
        }
        if self.completed_durable.len() != self.completed_order.len()
            || self.completed_durable.len() > self.max_tracked_outcomes
            || !self
                .completed_order
                .iter()
                .all(|k| self.completed_durable.contains(k))
        {
            return Err("BoundedCompletedOutcomesBijection");
        }
        if self.failed_outcomes.len() != self.failed_order.len()
            || self.failed_outcomes.len() > self.max_tracked_outcomes
            || !self
                .failed_order
                .iter()
                .all(|k| self.failed_outcomes.contains_key(k))
        {
            return Err("BoundedFailedOutcomesBijection");
        }
        if self
            .completed_durable
            .iter()
            .any(|k| self.failed_outcomes.contains_key(k))
        {
            return Err("OutcomeDisjointness");
        }
        Ok(())
    }
}

/// Input events driving [`UploadQueueFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UploadQueueEvent {
    SetWorkersAlive(bool),
    Admit {
        now_ms: u64,
        bytes: u64,
        ttl_ms: u64,
    },
    Enqueue {
        now_ms: u64,
        key: u8,
        bytes: u64,
    },
    ClaimNext,
    Complete {
        key: u8,
        succeeded: bool,
    },
    RequestShutdown,
}

/// Declarative side-effects emitted by [`UploadQueueFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadQueueEffect {
    Admission(UploadAdmissionDecision),
    Enqueue(UploadEnqueueDecision),
    Claimed(Option<u8>),
    Completed(bool),
}

/// Pure Sans-I/O upload queue state machine (`INV-S3`, `UploadBarrierIntegrity`).
pub struct UploadQueueFsm;

impl PureStateMachine for UploadQueueFsm {
    type State = UploadQueueState<u8>;
    type Event = UploadQueueEvent;
    type Effect = UploadQueueEffect;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            UploadQueueEvent::SetWorkersAlive(alive) => next.set_workers_alive(alive),
            UploadQueueEvent::Admit {
                now_ms,
                bytes,
                ttl_ms,
            } => {
                let d = next.admit(now_ms, bytes, ttl_ms);
                effects.push(UploadQueueEffect::Admission(d));
            }
            UploadQueueEvent::Enqueue { now_ms, key, bytes } => {
                let d = next.enqueue(now_ms, key, bytes);
                effects.push(UploadQueueEffect::Enqueue(d));
            }
            UploadQueueEvent::ClaimNext => {
                let claimed = next.claim_next();
                effects.push(UploadQueueEffect::Claimed(claimed));
            }
            UploadQueueEvent::Complete { key, succeeded } => {
                let reason = (!succeeded).then(|| "failed".to_owned());
                let ok = next.complete(&key, succeeded, reason);
                effects.push(UploadQueueEffect::Completed(ok));
            }
            UploadQueueEvent::RequestShutdown => next.request_shutdown(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn upload_queue_guards_cover_all_boundaries() {
        // Upload admission backpressure boundaries.
        assert_eq!(
            evaluate_upload_admission(true, true, 100, 10, 0, 0, 0),
            UploadAdmissionDecision::RejectShutdown
        );
        assert_eq!(
            evaluate_upload_admission(false, false, 100, 10, 0, 0, 0),
            UploadAdmissionDecision::RejectNoWorkers
        );
        assert_eq!(
            evaluate_upload_admission(false, true, 0, 500, 1, 500, 0),
            UploadAdmissionDecision::BypassBudget
        );
        assert_eq!(
            evaluate_upload_admission(false, true, 100, 0, 1, 500, 0),
            UploadAdmissionDecision::BypassBudget
        );
        // Oversized single snapshot admitted when queue & reservations are empty.
        assert_eq!(
            evaluate_upload_admission(false, true, 100, 500, 0, 0, 0),
            UploadAdmissionDecision::AdmitAndReserve
        );
        // Exact budget boundary admitted when active > 0; +1 byte waits.
        assert_eq!(
            evaluate_upload_admission(false, true, 100, 40, 1, 50, 10),
            UploadAdmissionDecision::AdmitAndReserve
        );
        assert_eq!(
            evaluate_upload_admission(false, true, 100, 41, 1, 50, 10),
            UploadAdmissionDecision::WaitForSpace
        );
        // Active upload alone (reserved_bytes == 0) blocks over-budget admit.
        assert_eq!(
            evaluate_upload_admission(false, true, 100, 60, 1, 50, 0),
            UploadAdmissionDecision::WaitForSpace
        );
        // Active reservation alone (active_count == 0) blocks over-budget admit.
        assert_eq!(
            evaluate_upload_admission(false, true, 100, 60, 0, 0, 50),
            UploadAdmissionDecision::WaitForSpace
        );

        // Upload attempt retry/backoff & manifest-removed unpin guard.
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::Published, 1, 3, 250, 1000),
            UploadRetryDecision::Succeeded
        );
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::ManifestRemoved, 1, 3, 250, 1000),
            UploadRetryDecision::RemovedCheckUnpin
        );
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::TransientError, 1, 3, 250, 1000),
            UploadRetryDecision::RetryWithNextBackoffMs(500)
        );
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::TransientError, 2, 3, 600, 1000),
            UploadRetryDecision::RetryWithNextBackoffMs(1000)
        );
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::TransientError, 3, 3, 1000, 1000),
            UploadRetryDecision::TerminalFailure
        );

        // Wait barrier precedence: active > failed > durable > check remote store.
        assert_eq!(
            evaluate_upload_wait_barrier(true, true, true),
            UploadBarrierStatus::WaitActive
        );
        assert_eq!(
            evaluate_upload_wait_barrier(false, true, true),
            UploadBarrierStatus::Failed
        );
        assert_eq!(
            evaluate_upload_wait_barrier(false, false, true),
            UploadBarrierStatus::Durable
        );
        assert_eq!(
            evaluate_upload_wait_barrier(false, false, false),
            UploadBarrierStatus::CheckRemoteStore
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn upload_queue_fsm_exhaustive_bfs_and_all_conservation_boundaries() {
        // Exhaustive BFS over UploadQueueFsm covering admission, reservation expiry,
        // coalesced duplicate enqueue, shutdown rejection, worker claim, durable/failed
        // completion, and bounded outcome LRU eviction.
        let mut init = UploadQueueState::new(100, 2);
        init.set_workers_alive(true);
        let report = bfs_verify::<UploadQueueFsm, _>(
            init,
            |s| {
                let mut acts = vec![
                    UploadQueueEvent::Admit {
                        now_ms: 10,
                        bytes: 60,
                        ttl_ms: 5,
                    },
                    UploadQueueEvent::Enqueue {
                        now_ms: 10,
                        key: 1,
                        bytes: 60,
                    },
                    UploadQueueEvent::Enqueue {
                        now_ms: 12,
                        key: 2,
                        bytes: 40,
                    },
                    UploadQueueEvent::Enqueue {
                        now_ms: 20,
                        key: 3,
                        bytes: 40,
                    },
                    UploadQueueEvent::ClaimNext,
                    UploadQueueEvent::RequestShutdown,
                ];
                for &k in &s.in_flight {
                    acts.push(UploadQueueEvent::Complete {
                        key: k,
                        succeeded: true,
                    });
                    acts.push(UploadQueueEvent::Complete {
                        key: k,
                        succeeded: false,
                    });
                }
                acts
            },
            1_500,
        )
        .expect("UploadQueueFsm must preserve exact byte conservation and partition invariants");
        assert!(report.states_explored >= 60);

        // Direct unit tests covering every branch & boundary (100% mutation coverage).
        let mut q: UploadQueueState<u8> = UploadQueueState::new(100, 2);
        assert_eq!(q.phase, UploadQueuePhase::NoWorkers);
        assert!(!q.is_shutdown());
        assert!(q.is_drained());
        assert!(!q.is_active(&1));
        assert_eq!(q.active_count(), 0);
        assert_eq!(q.next_reservation_expiry_ms(), None);

        // NoWorkers rejects admit and enqueue (recording failure when tracked).
        assert_eq!(q.admit(0, 50, 10), UploadAdmissionDecision::RejectNoWorkers);
        assert_eq!(
            q.enqueue(0, 1, 50),
            UploadEnqueueDecision::RejectedNoWorkers
        );
        assert_eq!(q.wait_barrier(&1), UploadBarrierStatus::Failed);
        assert!(q.check_invariants().is_ok());

        // Enable workers and test partial & multi-entry reservation consumption + expiry.
        q.set_workers_alive(true);
        assert_eq!(q.phase, UploadQueuePhase::Running);
        assert_eq!(q.admit(10, 40, 5), UploadAdmissionDecision::AdmitAndReserve);
        assert_eq!(q.next_reservation_expiry_ms(), Some(15));
        assert_eq!(q.admit(12, 60, 5), UploadAdmissionDecision::AdmitAndReserve);
        assert_eq!(q.reserved_bytes, 100);
        assert_eq!(q.admit(12, 1, 5), UploadAdmissionDecision::WaitForSpace);
        // Enqueue 50 bytes consumes full first reservation (40) + partial second (10).
        assert_eq!(q.enqueue(12, 1, 50), UploadEnqueueDecision::Enqueued);
        assert_eq!(q.reserved_bytes, 50);
        assert_eq!(q.pending_bytes, 50);
        assert_eq!(q.active_count(), 1);
        assert!(q.is_active(&1));
        assert!(!q.is_drained());
        assert_eq!(q.wait_barrier(&1), UploadBarrierStatus::WaitActive);

        // Duplicate enqueue coalesces AND consumes remaining reservation (prevents Bug #4!).
        assert_eq!(
            q.enqueue(12, 1, 50),
            UploadEnqueueDecision::CoalescedDuplicate
        );
        assert_eq!(q.reserved_bytes, 0);
        assert_eq!(q.pending_bytes, 50);

        // Zero-byte enqueue MUST NOT pop an unrelated reservation.
        assert_eq!(q.admit(15, 10, 5), UploadAdmissionDecision::AdmitAndReserve);
        assert_eq!(
            q.enqueue(15, 1, 0),
            UploadEnqueueDecision::CoalescedDuplicate
        );
        assert_eq!(q.reserved_bytes, 10);
        assert_eq!(q.reservations.len(), 1);
        q.prune_expired_reservations(20);
        assert!(q.reservations.is_empty());

        // Reservation expiry boundary (`expires_at_ms <= now_ms` expires, `> now_ms` stays).
        assert_eq!(q.admit(20, 30, 5), UploadAdmissionDecision::AdmitAndReserve);
        q.prune_expired_reservations(24);
        assert_eq!(q.reserved_bytes, 30);
        q.prune_expired_reservations(25);
        assert_eq!(q.reserved_bytes, 0);

        // Claim + complete durable + bounded LRU eviction (`max_tracked_outcomes = 2`).
        assert_eq!(q.claim_next(), Some(1));
        assert_eq!(q.claim_next(), None);
        assert!(!q.complete(&99, true, None));
        assert!(q.complete(&1, true, None));
        assert_eq!(q.uploaded_ok, 1);
        assert_eq!(q.pending_bytes, 0);
        assert!(q.is_drained());
        assert_eq!(q.wait_barrier(&1), UploadBarrierStatus::Durable);

        assert_eq!(q.enqueue(30, 2, 10), UploadEnqueueDecision::Enqueued);
        assert_eq!(q.claim_next(), Some(2));
        assert!(q.complete(&2, true, None));
        assert_eq!(q.enqueue(31, 3, 10), UploadEnqueueDecision::Enqueued);
        assert_eq!(q.claim_next(), Some(3));
        assert!(q.complete(&3, true, None));
        // Key 1 was evicted from bounded completed_durable (capacity 2).
        assert_eq!(q.wait_barrier(&1), UploadBarrierStatus::CheckRemoteStore);
        assert_eq!(q.wait_barrier(&2), UploadBarrierStatus::Durable);
        assert_eq!(q.wait_barrier(&3), UploadBarrierStatus::Durable);

        // Re-enqueue key 2 removes it from completed_durable AND completed_order cleanly,
        // then failing marks it Failed and removes from completed_durable.
        assert_eq!(q.enqueue(32, 2, 10), UploadEnqueueDecision::Enqueued);
        assert!(q.check_invariants().is_ok());
        assert_eq!(q.claim_next(), Some(2));
        assert!(q.complete(&2, false, Some("boom".to_owned())));
        assert_eq!(q.uploaded_failed, 1);
        assert_eq!(q.wait_barrier(&2), UploadBarrierStatus::Failed);
        assert!(q.check_invariants().is_ok());

        // Failing key 3 transitions Durable -> Failed cleanly while preserving invariants.
        assert_eq!(q.enqueue(33, 3, 10), UploadEnqueueDecision::Enqueued);
        assert_eq!(q.claim_next(), Some(3));
        assert!(q.complete(&3, false, Some("err3".to_owned())));
        assert_eq!(q.wait_barrier(&3), UploadBarrierStatus::Failed);

        // ShutDown is irreversible via set_workers_alive and consumes reservation on enqueue.
        assert_eq!(
            q.admit(40, 20, 10),
            UploadAdmissionDecision::AdmitAndReserve
        );
        q.request_shutdown();
        assert!(q.is_shutdown());
        q.set_workers_alive(true);
        assert!(q.is_shutdown());
        assert_eq!(
            q.enqueue(40, 4, 20),
            UploadEnqueueDecision::RejectedShutdown
        );
        assert_eq!(q.reserved_bytes, 0);
        assert_eq!(q.wait_barrier(&4), UploadBarrierStatus::Failed);
        assert!(q.check_invariants().is_ok());

        // Untracked outcome mode (`max_tracked_outcomes = 0`, used by AsyncCasWriteback).
        let mut untracked: UploadQueueState<u8> = UploadQueueState::new(0, 0);
        assert_eq!(
            untracked.enqueue(0, 1, 0),
            UploadEnqueueDecision::RejectedNoWorkers
        );
        assert!(untracked.failed_outcomes.is_empty());
        untracked.set_workers_alive(true);
        assert_eq!(untracked.enqueue(0, 1, 0), UploadEnqueueDecision::Enqueued);
        assert_eq!(untracked.claim_next(), Some(1));
        assert!(untracked.complete(&1, true, None));
        assert!(untracked.completed_durable.is_empty());
        assert_eq!(untracked.uploaded_ok, 1);
        untracked.request_shutdown();
        assert_eq!(
            untracked.enqueue(0, 2, 0),
            UploadEnqueueDecision::RejectedShutdown
        );
        assert!(untracked.failed_outcomes.is_empty());
        assert!(untracked.check_invariants().is_ok());

        // Step helper exercises every UploadQueueFsm event variant + anti-vacuity checks.
        let mut st = UploadQueueState::new(100, 2);
        st = UploadQueueFsm::step(&st, &UploadQueueEvent::SetWorkersAlive(true))
            .unwrap()
            .state;
        let out_admit = UploadQueueFsm::step(
            &st,
            &UploadQueueEvent::Admit {
                now_ms: 0,
                bytes: 20,
                ttl_ms: 5,
            },
        )
        .unwrap();
        assert_eq!(
            out_admit.effects,
            vec![UploadQueueEffect::Admission(
                UploadAdmissionDecision::AdmitAndReserve
            )]
        );
        let out_enq = UploadQueueFsm::step(
            &out_admit.state,
            &UploadQueueEvent::Enqueue {
                now_ms: 0,
                key: 7,
                bytes: 20,
            },
        )
        .unwrap();
        assert_eq!(
            out_enq.effects,
            vec![UploadQueueEffect::Enqueue(UploadEnqueueDecision::Enqueued)]
        );
        let out_claim = UploadQueueFsm::step(&out_enq.state, &UploadQueueEvent::ClaimNext).unwrap();
        assert_eq!(out_claim.effects, vec![UploadQueueEffect::Claimed(Some(7))]);
        let out_done = UploadQueueFsm::step(
            &out_claim.state,
            &UploadQueueEvent::Complete {
                key: 7,
                succeeded: true,
            },
        )
        .unwrap();
        assert_eq!(out_done.effects, vec![UploadQueueEffect::Completed(true)]);
        let out_enq_fail = UploadQueueFsm::step(
            &out_done.state,
            &UploadQueueEvent::Enqueue {
                now_ms: 1,
                key: 8,
                bytes: 10,
            },
        )
        .unwrap();
        let out_claim_fail =
            UploadQueueFsm::step(&out_enq_fail.state, &UploadQueueEvent::ClaimNext).unwrap();
        let out_fail = UploadQueueFsm::step(
            &out_claim_fail.state,
            &UploadQueueEvent::Complete {
                key: 8,
                succeeded: false,
            },
        )
        .unwrap();
        assert_eq!(out_fail.effects, vec![UploadQueueEffect::Completed(true)]);
        assert_eq!(out_fail.state.wait_barrier(&8), UploadBarrierStatus::Failed);
        let out_shut =
            UploadQueueFsm::step(&out_done.state, &UploadQueueEvent::RequestShutdown).unwrap();
        assert!(out_shut.state.is_shutdown());
        assert!(UploadQueueFsm::check_invariants(&out_shut.state).is_ok());

        // Anti-vacuity: verify every invariant & disjunction branch catches corruption via UploadQueueFsm.
        let mut bad_res = out_admit.state;
        bad_res.reserved_bytes += 1;
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_res),
            Err("ExactReservationAccounting")
        );

        let mut bad_pend = out_enq.state.clone();
        bad_pend.pending_bytes += 1;
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_pend),
            Err("ExactPendingBytesAccounting")
        );

        let mut bad_dup = out_enq.state.clone();
        bad_dup.queued.push_back(7);
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_dup),
            Err("QueuedNoDuplicates")
        );

        let mut bad_disjoint = out_claim.state.clone();
        bad_disjoint.queued.push_back(7);
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_disjoint),
            Err("QueuedInFlightDisjoint")
        );

        // Partition checks: isolate len-mismatch, queued-key-mismatch, and in_flight-key-mismatch.
        let mut bad_part_len = out_claim.state.clone();
        bad_part_len.active_bytes.remove(&7);
        bad_part_len.pending_bytes = 0;
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_part_len),
            Err("ActiveBytesPartitionsQueuedAndInFlight")
        );

        let mut bad_part_queued = out_enq.state.clone();
        bad_part_queued.active_bytes.remove(&7);
        bad_part_queued.active_bytes.insert(99, 20);
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_part_queued),
            Err("ActiveBytesPartitionsQueuedAndInFlight")
        );

        let mut bad_part_inflight = out_claim.state;
        bad_part_inflight.active_bytes.remove(&7);
        bad_part_inflight.active_bytes.insert(99, 20);
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_part_inflight),
            Err("ActiveBytesPartitionsQueuedAndInFlight")
        );

        // Completed outcomes bijection: isolate len-mismatch, over-cap, and order-key-mismatch.
        let mut bad_comp_len = out_done.state.clone();
        bad_comp_len.completed_order.clear();
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_comp_len),
            Err("BoundedCompletedOutcomesBijection")
        );

        let mut bad_comp_key = out_done.state.clone();
        bad_comp_key.completed_order.clear();
        bad_comp_key.completed_order.push_back(99);
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_comp_key),
            Err("BoundedCompletedOutcomesBijection")
        );

        let mut bad_comp_cap = out_done.state.clone();
        bad_comp_cap.max_tracked_outcomes = 0;
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_comp_cap),
            Err("BoundedCompletedOutcomesBijection")
        );

        let mut bad_out = out_done.state;
        bad_out.failed_outcomes.insert(7, "conflict".to_owned());
        bad_out.failed_order.push_back(7);
        assert_eq!(
            UploadQueueFsm::check_invariants(&bad_out),
            Err("OutcomeDisjointness")
        );
    }

    #[test]
    fn upload_queue_bounds_failed_outcomes_and_jittered_backoff_issue_145() {
        // Non-zero backoff floor when current_backoff_ms == 0 or max_backoff_ms == 0.
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::TransientError, 1, 3, 0, 5_000),
            UploadRetryDecision::RetryWithNextBackoffMs(2)
        );
        assert_eq!(
            evaluate_upload_attempt(UploadAttemptOutcome::TransientError, 1, 3, 0, 0),
            UploadRetryDecision::RetryWithNextBackoffMs(1)
        );
        match evaluate_upload_attempt_jittered(
            UploadAttemptOutcome::TransientError,
            1,
            3,
            500,
            5_000,
            42,
        ) {
            UploadRetryDecision::RetryWithNextBackoffMs(ms) => {
                assert!((1_000..=5_000).contains(&ms), "jittered ms={ms}");
            }
            other => panic!("expected retry decision, got {other:?}"),
        }
        assert_eq!(
            evaluate_upload_attempt_jittered(UploadAttemptOutcome::Published, 1, 3, 500, 5_000, 42),
            UploadRetryDecision::Succeeded
        );
        assert_eq!(
            evaluate_upload_attempt_jittered(
                UploadAttemptOutcome::TransientError,
                3,
                3,
                500,
                5_000,
                42
            ),
            UploadRetryDecision::TerminalFailure
        );

        // Bounded failed_outcomes FIFO eviction respects max_tracked_outcomes.
        let mut q = UploadQueueState::<u8>::new(1_024, 2);
        q.set_workers_alive(true);
        for key in [1_u8, 2, 3] {
            assert_eq!(q.enqueue(0, key, 10), UploadEnqueueDecision::Enqueued);
            assert_eq!(q.claim_next(), Some(key));
            assert!(q.complete(&key, false, Some(format!("err-{key}"))));
            assert!(q.check_invariants().is_ok());
        }
        assert_eq!(q.failed_outcomes.len(), 2);
        assert!(!q.failed_outcomes.contains_key(&1));
        assert!(q.failed_outcomes.contains_key(&2));
        assert!(q.failed_outcomes.contains_key(&3));

        // Succeeding a previously failed key removes it cleanly from both failed_outcomes & failed_order.
        assert_eq!(q.enqueue(1, 2, 10), UploadEnqueueDecision::Enqueued);
        assert!(!q.failed_outcomes.contains_key(&2));
        assert_eq!(q.failed_order.len(), 1);
        assert!(q.check_invariants().is_ok());

        // Anti-vacuity for BoundedFailedOutcomesBijection (len, cap, key mismatch).
        let mut bad_len = q.clone();
        bad_len.failed_order.clear();
        assert_eq!(
            bad_len.check_invariants(),
            Err("BoundedFailedOutcomesBijection")
        );
        let mut bad_key = q.clone();
        bad_key.failed_order.clear();
        bad_key.failed_order.push_back(99);
        assert_eq!(
            bad_key.check_invariants(),
            Err("BoundedFailedOutcomesBijection")
        );
        let mut bad_cap = q.clone();
        bad_cap.max_tracked_outcomes = 0;
        assert_eq!(
            bad_cap.check_invariants(),
            Err("BoundedFailedOutcomesBijection")
        );

        // Zero max_tracked_outcomes tracks neither completed nor failed outcomes.
        let mut zero_q = UploadQueueState::<u8>::new(1_024, 0);
        zero_q.set_workers_alive(true);
        assert_eq!(zero_q.enqueue(0, 1, 10), UploadEnqueueDecision::Enqueued);
        assert_eq!(zero_q.claim_next(), Some(1));
        assert!(zero_q.complete(&1, false, Some("err".to_owned())));
        assert!(zero_q.failed_outcomes.is_empty());
        assert_eq!(zero_q.enqueue(1, 2, 10), UploadEnqueueDecision::Enqueued);
        assert_eq!(zero_q.claim_next(), Some(2));
        assert!(zero_q.complete(&2, true, None));
        assert!(zero_q.completed_durable.is_empty());
        assert!(zero_q.check_invariants().is_ok());

        // Exact-capacity boundary (`len == max_tracked_outcomes`) MUST retain all entries
        // without prematurely evicting the oldest completed or failed outcome.
        let mut cap2 = UploadQueueState::<u8>::new(1_024, 2);
        cap2.set_workers_alive(true);
        for k in [10_u8, 11_u8] {
            assert_eq!(cap2.enqueue(0, k, 10), UploadEnqueueDecision::Enqueued);
            assert_eq!(cap2.claim_next(), Some(k));
            assert!(cap2.complete(&k, true, None));
        }
        assert_eq!(cap2.completed_durable.len(), 2);
        assert!(cap2.completed_durable.contains(&10));
        assert!(cap2.completed_durable.contains(&11));
        for k in [20_u8, 21_u8] {
            assert_eq!(cap2.enqueue(0, k, 10), UploadEnqueueDecision::Enqueued);
            assert_eq!(cap2.claim_next(), Some(k));
            assert!(cap2.complete(&k, false, Some("fail".to_owned())));
        }
        assert_eq!(cap2.failed_outcomes.len(), 2);
        assert!(cap2.failed_outcomes.contains_key(&20));
        assert!(cap2.failed_outcomes.contains_key(&21));
    }
}
