//! Pure Sans-I/O UBLK shared-graph lease lifecycle, idempotent kernel device
//! stop guard, and UFFD page-fault retry/abort/partial-progress FSM (`INV-S10`,
//! `UblkLeaseAndUffdFaults.tla`, ADR-008).
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure reference-counted shared-graph lease state embedded in
/// `mabox-ublk`'s `LeaseManager` (`ActiveGraphAlwaysPinnedAndBacked`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UblkGraphLeaseState {
    /// Number of live sandbox leases referencing this deduplicated graph.
    pub active_leases: u32,
    /// Whether the CAS owner pin (`ublk:<digest>`) is currently held.
    pub cas_pinned: bool,
    /// Whether the shared memory backend / file is currently live.
    pub backend_live: bool,
}

impl UblkGraphLeaseState {
    /// Returns an idle, unpinned graph slot with zero active leases.
    #[must_use]
    pub const fn idle() -> Self {
        Self {
            active_leases: 0,
            cas_pinned: false,
            backend_live: false,
        }
    }
}

/// Input event for [`UblkGraphLeaseFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UblkGraphLeaseEvent {
    /// Fast-path reuse of an already-active shared graph.
    AcquireReuse,
    /// Slow-path backend initialization finished and commits under table lock.
    AcquireCommitted,
    /// One active lease is released.
    ReleaseLease,
    /// Daemon shutdown tears down all remaining leases on this graph.
    ForceShutdownAll,
}

/// Declarative side-effect emitted by [`UblkGraphLeaseFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UblkGraphLeaseEffect {
    /// Reuse the existing shared memory backend.
    ReuseExistingBackend,
    /// Register the newly created shared memory backend and keep its CAS pins.
    RegisterNewGraph,
    /// Another acquire already registered the graph: shut down the duplicate
    /// backend ONLY, NEVER unpinning the live graph's CAS pins.
    ShutdownDuplicateBackendKeepPins,
    /// Final lease dropped (or daemon shutdown): shut down the shared backend
    /// and release its CAS owner pins under the per-digest single-flight lock.
    ShutdownBackendAndUnpinCas,
}

/// Rejection reasons returned by [`UblkGraphLeaseFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UblkGraphLeaseError {
    GraphNotActive,
    LeaseCountOverflow,
}

/// Pure Sans-I/O state machine governing a deduplicated `mabox-ublk` graph's
/// reference count, CAS pin lifetime, and backend teardown (`UblkLeaseAndUffdFaults.tla`).
pub struct UblkGraphLeaseFsm;

impl PureStateMachine for UblkGraphLeaseFsm {
    type State = UblkGraphLeaseState;
    type Event = UblkGraphLeaseEvent;
    type Effect = UblkGraphLeaseEffect;
    type Error = UblkGraphLeaseError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            UblkGraphLeaseEvent::AcquireReuse => {
                if state.active_leases == 0 {
                    return Err(UblkGraphLeaseError::GraphNotActive);
                }
                next.active_leases = state
                    .active_leases
                    .checked_add(1)
                    .ok_or(UblkGraphLeaseError::LeaseCountOverflow)?;
                effects.push(UblkGraphLeaseEffect::ReuseExistingBackend);
            }
            UblkGraphLeaseEvent::AcquireCommitted => {
                if state.active_leases == 0 {
                    next.active_leases = 1;
                    next.cas_pinned = true;
                    next.backend_live = true;
                    effects.push(UblkGraphLeaseEffect::RegisterNewGraph);
                } else {
                    next.active_leases = state
                        .active_leases
                        .checked_add(1)
                        .ok_or(UblkGraphLeaseError::LeaseCountOverflow)?;
                    effects.push(UblkGraphLeaseEffect::ShutdownDuplicateBackendKeepPins);
                }
            }
            UblkGraphLeaseEvent::ReleaseLease => {
                if state.active_leases == 0 {
                    return Err(UblkGraphLeaseError::GraphNotActive);
                }
                next.active_leases = state.active_leases - 1;
                if next.active_leases == 0 {
                    next.cas_pinned = false;
                    next.backend_live = false;
                    effects.push(UblkGraphLeaseEffect::ShutdownBackendAndUnpinCas);
                }
            }
            UblkGraphLeaseEvent::ForceShutdownAll => {
                if state.active_leases > 0 {
                    next = UblkGraphLeaseState::idle();
                    effects.push(UblkGraphLeaseEffect::ShutdownBackendAndUnpinCas);
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.active_leases > 0 {
            if !state.cas_pinned || !state.backend_live {
                return Err("ActiveGraphAlwaysPinnedAndBacked");
            }
        } else if state.cas_pinned || state.backend_live {
            return Err("IdleGraphReleasesPinsAndBackend");
        }
        Ok(())
    }
}

/// Idempotent kernel `/dev/ublkb<id>` lifecycle guard preventing double-shutdown
/// (`shutdown()` + `Drop::drop()`) from killing a kernel-recycled `dev_id`
/// (`NeverKillRecycledUblkDevice`) and governing `UBLK_F_USER_RECOVERY`
/// hot-restart detach (`formal/ilvm/ublk_device_recovery.ilvm`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UblkDeviceLifecycle {
    #[default]
    Running,
    /// Detached for hot-restart user recovery (`UBLK_F_USER_RECOVERY_REISSUE`):
    /// the kernel `/dev/ublkb<id>` stays alive with queued I/O, so `Drop` on
    /// the detached handle MUST NOT send `STOP_DEV`/`DEL_DEV`.
    DetachedQuiesced,
    Stopped,
}

impl UblkDeviceLifecycle {
    /// Transitions `Running -> Stopped` and returns `(next_state, should_stop_kernel_dev)`.
    /// Subsequent calls on `Stopped` or `DetachedQuiesced` always return `false`.
    #[must_use]
    pub const fn request_shutdown(self) -> (Self, bool) {
        match self {
            Self::Running => (Self::Stopped, true),
            Self::DetachedQuiesced => (Self::DetachedQuiesced, false),
            Self::Stopped => (Self::Stopped, false),
        }
    }

    /// Transitions `Running -> DetachedQuiesced` when `recovery_enabled` is
    /// `true`, returning `(next_state, should_detach)`. Fails closed (`false`)
    /// when recovery is disabled or the device is already detached/stopped.
    #[must_use]
    pub const fn request_detach_for_recovery(self, recovery_enabled: bool) -> (Self, bool) {
        match (self, recovery_enabled) {
            (Self::Running, true) => (Self::DetachedQuiesced, true),
            (state, _) => (state, false),
        }
    }

    /// Transitions `DetachedQuiesced -> Stopped` for explicit force-deletion
    /// when a replacement daemon fails to recover the device (`should_delete = true`).
    #[must_use]
    pub const fn request_force_delete_detached(self) -> (Self, bool) {
        match self {
            Self::DetachedQuiesced => (Self::Stopped, true),
            state => (state, false),
        }
    }
}

/// Outcome of inspecting a kernel `UFFDIO_COPY` / `UFFDIO_ZEROPAGE` partial
/// transfer (`EEXIST` or `EAGAIN` with `arg.copy > 0`, `UffdSafety`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PartialOpOutcome {
    /// At least one complete page was mapped by the kernel; the bitmap MUST
    /// mark these pages immediately so kernel and bitmap state never diverge.
    MarkPages(usize),
    /// Zero complete pages were transferred; retry after draining control events.
    RetryPendingEvents,
}

/// Evaluates partial kernel progress from `UFFDIO_COPY` / `UFFDIO_ZEROPAGE`
/// (`kernelMappedP1 => bitmapMarkedP1`).
#[must_use]
pub fn evaluate_partial_op_pages(
    bytes_transferred: usize,
    page_size: usize,
    planned_pages: usize,
) -> PartialOpOutcome {
    if page_size == 0 {
        return PartialOpOutcome::RetryPendingEvents;
    }
    let pages = (bytes_transferred / page_size).min(planned_pages);
    if pages > 0 {
        PartialOpOutcome::MarkPages(pages)
    } else {
        PartialOpOutcome::RetryPendingEvents
    }
}

/// Terminal or pending status of one UFFD page fault (`VcpuEventuallyUnblocked`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UffdFaultStatus {
    #[default]
    Pending,
    Resolved,
    AbortedExit,
}

/// Pure retry-and-abort state for one deferred UFFD page fault embedded in
/// `mabox-uffd`'s `UffdEventDispatcher`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UffdFaultState {
    pub idle_retries: u16,
    pub total_retries: u16,
    pub io_retries: u16,
    pub max_idle_retries: u16,
    pub max_total_retries: u16,
    pub max_io_retries: u16,
    pub status: UffdFaultStatus,
}

impl UffdFaultState {
    /// Creates a fresh pending UFFD page fault with explicit retry bounds.
    #[must_use]
    pub const fn new(max_idle_retries: u16, max_total_retries: u16, max_io_retries: u16) -> Self {
        Self {
            idle_retries: 0,
            total_retries: 0,
            io_retries: 0,
            max_idle_retries,
            max_total_retries,
            max_io_retries,
            status: UffdFaultStatus::Pending,
        }
    }

    /// Returns `true` when the dispatcher should yield briefly rather than
    /// sleeping on `poll(2)` while waiting for an imminent kernel control event.
    #[must_use]
    pub const fn should_yield_fast(&self, fast_limit: u16) -> bool {
        self.io_retries == 0 && self.idle_retries <= fast_limit
    }
}

/// Input event produced by attempting to resolve a pending UFFD page fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UffdFaultEvent {
    /// Page fault resolved via `COPY`, `ZEROPAGE`, or `WAKE`.
    Resolved,
    /// Guest process exited (`ESRCH` / `ENOENT`).
    ProcessExited,
    /// Kernel returned `EAGAIN` (`mmap_changing > 0`); `control_events_drained`
    /// reports how many `REMOVE`/`UNMAP` events were drained immediately after.
    RetryPendingEvents { control_events_drained: usize },
    /// `PageSource` or ioctl returned an I/O error (`transient` = retryable).
    IoError { transient: bool },
    /// Permanent unrecoverable fault error (e.g. unmapped address / overflow).
    UnrecoverableError,
}

/// Declarative shell effect emitted by [`UffdFaultFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UffdFaultEffect {
    /// Fault resolved cleanly; continue processing next queued fault.
    CompleteFault,
    /// Control event was drained and applied; push fault to front and retry immediately.
    RequeueFrontAndContinue,
    /// No control event yet or transient I/O retry; push fault to front and wait/yield.
    RequeueFrontAndWait,
    /// EAGAIN retry budget exhausted: record fault + error stats and close UFFD
    /// so the guest vCPU is never silently wedged in D-state.
    RecordExhaustedAndExit,
    /// Guest exited or unrecoverable error: terminate dispatcher and close UFFD.
    ExitDispatcher,
}

/// Rejection reasons returned by [`UffdFaultFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UffdFaultError {
    AlreadyTerminal,
}

/// Pure Sans-I/O UFFD fault retry & fail-fast abort state machine
/// (`UblkLeaseAndUffdFaults.tla` `UffdSafety` + `VcpuEventuallyUnblocked`).
pub struct UffdFaultFsm;

impl PureStateMachine for UffdFaultFsm {
    type State = UffdFaultState;
    type Event = UffdFaultEvent;
    type Effect = UffdFaultEffect;
    type Error = UffdFaultError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.status != UffdFaultStatus::Pending {
            return Err(UffdFaultError::AlreadyTerminal);
        }
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            UffdFaultEvent::Resolved => {
                next.status = UffdFaultStatus::Resolved;
                effects.push(UffdFaultEffect::CompleteFault);
            }
            UffdFaultEvent::ProcessExited | UffdFaultEvent::UnrecoverableError => {
                next.status = UffdFaultStatus::AbortedExit;
                effects.push(UffdFaultEffect::ExitDispatcher);
            }
            UffdFaultEvent::RetryPendingEvents {
                control_events_drained,
            } => {
                next.total_retries = next.total_retries.saturating_add(1);
                if control_events_drained > 0 {
                    next.idle_retries = 0;
                    if next.total_retries <= next.max_total_retries {
                        effects.push(UffdFaultEffect::RequeueFrontAndContinue);
                    } else {
                        next.status = UffdFaultStatus::AbortedExit;
                        effects.push(UffdFaultEffect::RecordExhaustedAndExit);
                    }
                } else {
                    next.idle_retries = next.idle_retries.saturating_add(1);
                    if next.idle_retries <= next.max_idle_retries
                        && next.total_retries <= next.max_total_retries
                    {
                        effects.push(UffdFaultEffect::RequeueFrontAndWait);
                    } else {
                        next.status = UffdFaultStatus::AbortedExit;
                        effects.push(UffdFaultEffect::RecordExhaustedAndExit);
                    }
                }
            }
            UffdFaultEvent::IoError { transient } => {
                if transient && next.io_retries < next.max_io_retries {
                    next.io_retries = next.io_retries.saturating_add(1);
                    effects.push(UffdFaultEffect::RequeueFrontAndWait);
                } else {
                    next.status = UffdFaultStatus::AbortedExit;
                    effects.push(UffdFaultEffect::ExitDispatcher);
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.status == UffdFaultStatus::Pending {
            if state.idle_retries > state.max_idle_retries {
                return Err("IdleRetriesWithinBound");
            }
            if state.total_retries > state.max_total_retries {
                return Err("TotalRetriesWithinBound");
            }
            if state.io_retries > state.max_io_retries {
                return Err("IoRetriesWithinBound");
            }
        }
        Ok(())
    }
}

/// Pure priority-preemption decision for `mabox-uffd`'s event loop when
/// background working-set replay prefetch coexists with foreground demand faults
/// (`DemandAlwaysPreemptsReplay`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UffdReplayScheduleAction {
    /// Foreground demand faults are queued: MUST service demand faults first.
    ServiceDemandFault,
    /// Zero demand faults queued and replay cursor has remaining work: attempt
    /// one bounded non-blocking replay batch from local cache.
    AdvanceReplayBatch,
    /// Replay encountered an uncached page while background storage streaming is
    /// still active: poll `uffd` with a short timeout so arriving demand faults
    /// preempt immediately without busy-spinning.
    WaitForCacheWarmup,
    /// No replay work remains (or remaining chunks are unavailable after
    /// background streaming completed): return to normal idle `poll(2)`.
    IdlePoll,
}

/// State of the background working-set replay queue relative to the local chunk cache.
///
/// Encoding the queue state as an enum makes impossible combinations (such as
/// waiting for cache warmup when no replay work remains) unrepresentable by
/// construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UffdReplayQueueState {
    /// No working-set replay ranges remain.
    Exhausted,
    /// Remaining replay work is ready to probe local cache and issue a bounded batch.
    Ready,
    /// The next replay range is not yet cached locally.
    WaitingForCache {
        /// Whether a background storage prefetch worker is still actively warming the cache.
        prefetch_active: bool,
    },
}

/// Evaluates the next `mabox-uffd` dispatcher action under strict demand-fault
/// preemption (`DemandAlwaysPreemptsReplay`).
#[must_use]
pub const fn evaluate_uffd_replay_schedule(
    has_pending_demand_fault: bool,
    replay_state: UffdReplayQueueState,
) -> UffdReplayScheduleAction {
    if has_pending_demand_fault {
        return UffdReplayScheduleAction::ServiceDemandFault;
    }
    match replay_state {
        UffdReplayQueueState::Ready => UffdReplayScheduleAction::AdvanceReplayBatch,
        UffdReplayQueueState::WaitingForCache {
            prefetch_active: true,
        } => UffdReplayScheduleAction::WaitForCacheWarmup,
        UffdReplayQueueState::Exhausted
        | UffdReplayQueueState::WaitingForCache {
            prefetch_active: false,
        } => UffdReplayScheduleAction::IdlePoll,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_ublk_graph_lease_fsm_and_anti_vacuity() {
        let initial = UblkGraphLeaseState::idle();
        let report = bfs_verify::<UblkGraphLeaseFsm, _>(
            initial,
            |s| {
                let mut evs = vec![
                    UblkGraphLeaseEvent::ReleaseLease,
                    UblkGraphLeaseEvent::ForceShutdownAll,
                ];
                if s.active_leases < 3 {
                    evs.push(UblkGraphLeaseEvent::AcquireReuse);
                    evs.push(UblkGraphLeaseEvent::AcquireCommitted);
                }
                evs
            },
            500,
        )
        .expect("UblkGraphLeaseFsm must preserve all invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 4);

        // Reject reuse/release on idle.
        assert_eq!(
            UblkGraphLeaseFsm::step(&initial, &UblkGraphLeaseEvent::AcquireReuse),
            Err(UblkGraphLeaseError::GraphNotActive)
        );
        assert_eq!(
            UblkGraphLeaseFsm::step(&initial, &UblkGraphLeaseEvent::ReleaseLease),
            Err(UblkGraphLeaseError::GraphNotActive)
        );
        // ForceShutdownAll on idle is a no-op with empty effects.
        let idle_shut =
            UblkGraphLeaseFsm::step(&initial, &UblkGraphLeaseEvent::ForceShutdownAll).unwrap();
        assert_eq!(idle_shut.state, initial);
        assert_eq!(idle_shut.effects, Vec::new());

        // AcquireCommitted registers graph -> AcquireReuse bumps refcount ->
        // concurrent AcquireCommitted shuts down duplicate backend ONLY (keeps pins!).
        let g1 = UblkGraphLeaseFsm::step(&initial, &UblkGraphLeaseEvent::AcquireCommitted).unwrap();
        assert_eq!(g1.effects, vec![UblkGraphLeaseEffect::RegisterNewGraph]);
        assert_eq!(g1.state.active_leases, 1);
        assert!(g1.state.cas_pinned && g1.state.backend_live);

        let g2 = UblkGraphLeaseFsm::step(&g1.state, &UblkGraphLeaseEvent::AcquireReuse).unwrap();
        assert_eq!(g2.effects, vec![UblkGraphLeaseEffect::ReuseExistingBackend]);
        assert_eq!(g2.state.active_leases, 2);

        let g3 =
            UblkGraphLeaseFsm::step(&g2.state, &UblkGraphLeaseEvent::AcquireCommitted).unwrap();
        assert_eq!(
            g3.effects,
            vec![UblkGraphLeaseEffect::ShutdownDuplicateBackendKeepPins]
        );
        assert_eq!(g3.state.active_leases, 3);
        assert!(g3.state.cas_pinned && g3.state.backend_live);

        // Non-final release keeps pins and emits no teardown effect.
        let r2 = UblkGraphLeaseFsm::step(&g3.state, &UblkGraphLeaseEvent::ReleaseLease).unwrap();
        assert_eq!(r2.effects, Vec::new());
        assert_eq!(r2.state.active_leases, 2);

        // ForceShutdownAll on active tears down & unpins.
        let forced =
            UblkGraphLeaseFsm::step(&r2.state, &UblkGraphLeaseEvent::ForceShutdownAll).unwrap();
        assert_eq!(forced.state, UblkGraphLeaseState::idle());
        assert_eq!(
            forced.effects,
            vec![UblkGraphLeaseEffect::ShutdownBackendAndUnpinCas]
        );

        // Final lease release tears down & unpins.
        let r0 = UblkGraphLeaseFsm::step(&g1.state, &UblkGraphLeaseEvent::ReleaseLease).unwrap();
        assert_eq!(r0.state, UblkGraphLeaseState::idle());
        assert_eq!(
            r0.effects,
            vec![UblkGraphLeaseEffect::ShutdownBackendAndUnpinCas]
        );

        // Overflow checks on u32::MAX.
        let maxed = UblkGraphLeaseState {
            active_leases: u32::MAX,
            cas_pinned: true,
            backend_live: true,
        };
        assert_eq!(
            UblkGraphLeaseFsm::step(&maxed, &UblkGraphLeaseEvent::AcquireReuse),
            Err(UblkGraphLeaseError::LeaseCountOverflow)
        );
        assert_eq!(
            UblkGraphLeaseFsm::step(&maxed, &UblkGraphLeaseEvent::AcquireCommitted),
            Err(UblkGraphLeaseError::LeaseCountOverflow)
        );

        // Anti-vacuity invariant checks (all 4 combinations).
        assert_eq!(
            UblkGraphLeaseFsm::check_invariants(&UblkGraphLeaseState {
                active_leases: 1,
                cas_pinned: false,
                backend_live: true,
            }),
            Err("ActiveGraphAlwaysPinnedAndBacked")
        );
        assert_eq!(
            UblkGraphLeaseFsm::check_invariants(&UblkGraphLeaseState {
                active_leases: 1,
                cas_pinned: true,
                backend_live: false,
            }),
            Err("ActiveGraphAlwaysPinnedAndBacked")
        );
        assert_eq!(
            UblkGraphLeaseFsm::check_invariants(&UblkGraphLeaseState {
                active_leases: 0,
                cas_pinned: true,
                backend_live: false,
            }),
            Err("IdleGraphReleasesPinsAndBackend")
        );
        assert_eq!(
            UblkGraphLeaseFsm::check_invariants(&UblkGraphLeaseState {
                active_leases: 0,
                cas_pinned: false,
                backend_live: true,
            }),
            Err("IdleGraphReleasesPinsAndBackend")
        );

        // Idempotent kernel device stop guard.
        let (s1, did_stop) = UblkDeviceLifecycle::Running.request_shutdown();
        assert_eq!(s1, UblkDeviceLifecycle::Stopped);
        assert!(did_stop);
        let (s2, did_stop_again) = s1.request_shutdown();
        assert_eq!(s2, UblkDeviceLifecycle::Stopped);
        assert!(!did_stop_again);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_uffd_fault_fsm_partial_ops_and_anti_vacuity() {
        // Partial progress evaluation boundaries.
        assert_eq!(
            evaluate_partial_op_pages(4096, 0, 4),
            PartialOpOutcome::RetryPendingEvents
        );
        assert_eq!(
            evaluate_partial_op_pages(4095, 4096, 4),
            PartialOpOutcome::RetryPendingEvents
        );
        assert_eq!(
            evaluate_partial_op_pages(4096, 4096, 4),
            PartialOpOutcome::MarkPages(1)
        );
        assert_eq!(
            evaluate_partial_op_pages(8192, 4096, 4),
            PartialOpOutcome::MarkPages(2)
        );
        assert_eq!(
            evaluate_partial_op_pages(65536, 4096, 4),
            PartialOpOutcome::MarkPages(4)
        );

        // Exhaustive BFS over bounded fault retry budgets.
        let initial = UffdFaultState::new(2, 3, 2);
        let report = bfs_verify::<UffdFaultFsm, _>(
            initial,
            |_s| {
                vec![
                    UffdFaultEvent::Resolved,
                    UffdFaultEvent::ProcessExited,
                    UffdFaultEvent::RetryPendingEvents {
                        control_events_drained: 0,
                    },
                    UffdFaultEvent::RetryPendingEvents {
                        control_events_drained: 1,
                    },
                    UffdFaultEvent::IoError { transient: true },
                    UffdFaultEvent::IoError { transient: false },
                    UffdFaultEvent::UnrecoverableError,
                ]
            },
            500,
        )
        .expect("UffdFaultFsm must satisfy all retry and abort invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 10);

        // Fast-yield boundary checks.
        assert!(initial.should_yield_fast(0));
        let mut s_idle = initial;
        s_idle.idle_retries = 2;
        assert!(s_idle.should_yield_fast(2));
        assert!(!s_idle.should_yield_fast(1));
        let mut s_io = initial;
        s_io.io_retries = 1;
        assert!(!s_io.should_yield_fast(10));

        // Explicit retry/abort path verification to kill every boundary mutant.
        // 1. Control event resets idle_retries and requeues immediately until total > max_total.
        let r1 = UffdFaultFsm::step(
            &initial,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 0,
            },
        )
        .unwrap();
        assert_eq!(r1.effects, vec![UffdFaultEffect::RequeueFrontAndWait]);
        assert_eq!(r1.state.idle_retries, 1);
        assert_eq!(r1.state.total_retries, 1);

        let r2 = UffdFaultFsm::step(
            &r1.state,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 1,
            },
        )
        .unwrap();
        assert_eq!(r2.effects, vec![UffdFaultEffect::RequeueFrontAndContinue]);
        assert_eq!(r2.state.idle_retries, 0);
        assert_eq!(r2.state.total_retries, 2);

        let r3 = UffdFaultFsm::step(
            &r2.state,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 1,
            },
        )
        .unwrap();
        assert_eq!(r3.effects, vec![UffdFaultEffect::RequeueFrontAndContinue]);
        assert_eq!(r3.state.total_retries, 3);

        // Exceeding max_total (3 -> 4) with control_events_drained > 0 aborts cleanly.
        let r4 = UffdFaultFsm::step(
            &r3.state,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 1,
            },
        )
        .unwrap();
        assert_eq!(r4.state.status, UffdFaultStatus::AbortedExit);
        assert_eq!(r4.effects, vec![UffdFaultEffect::RecordExhaustedAndExit]);
        assert_eq!(
            UffdFaultFsm::step(&r4.state, &UffdFaultEvent::Resolved),
            Err(UffdFaultError::AlreadyTerminal)
        );

        // Exceeding max_idle (2 -> 3) with control_events_drained == 0 aborts cleanly.
        let i2 = UffdFaultFsm::step(
            &r1.state,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 0,
            },
        )
        .unwrap();
        assert_eq!(i2.effects, vec![UffdFaultEffect::RequeueFrontAndWait]);
        assert_eq!(i2.state.idle_retries, 2);
        let i3 = UffdFaultFsm::step(
            &i2.state,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 0,
            },
        )
        .unwrap();
        assert_eq!(i3.state.status, UffdFaultStatus::AbortedExit);
        assert_eq!(i3.effects, vec![UffdFaultEffect::RecordExhaustedAndExit]);

        // Exceeding max_total via idle path when idle_retries <= max_idle_retries (e.g. max_idle=5, max_total=1).
        let tight_total = UffdFaultState::new(5, 1, 1);
        let t1 = UffdFaultFsm::step(
            &tight_total,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 0,
            },
        )
        .unwrap();
        assert_eq!(t1.effects, vec![UffdFaultEffect::RequeueFrontAndWait]);
        let t2 = UffdFaultFsm::step(
            &t1.state,
            &UffdFaultEvent::RetryPendingEvents {
                control_events_drained: 0,
            },
        )
        .unwrap();
        assert_eq!(t2.state.status, UffdFaultStatus::AbortedExit);
        assert_eq!(t2.effects, vec![UffdFaultEffect::RecordExhaustedAndExit]);

        // Transient IO retries up to max_io_retries (2), then aborts; non-transient aborts immediately.
        let io1 =
            UffdFaultFsm::step(&initial, &UffdFaultEvent::IoError { transient: true }).unwrap();
        assert_eq!(io1.effects, vec![UffdFaultEffect::RequeueFrontAndWait]);
        assert_eq!(io1.state.io_retries, 1);
        let io2 =
            UffdFaultFsm::step(&io1.state, &UffdFaultEvent::IoError { transient: true }).unwrap();
        assert_eq!(io2.effects, vec![UffdFaultEffect::RequeueFrontAndWait]);
        assert_eq!(io2.state.io_retries, 2);
        let io3 =
            UffdFaultFsm::step(&io2.state, &UffdFaultEvent::IoError { transient: true }).unwrap();
        assert_eq!(io3.state.status, UffdFaultStatus::AbortedExit);
        assert_eq!(io3.effects, vec![UffdFaultEffect::ExitDispatcher]);

        let perm_io =
            UffdFaultFsm::step(&initial, &UffdFaultEvent::IoError { transient: false }).unwrap();
        assert_eq!(perm_io.state.status, UffdFaultStatus::AbortedExit);
        assert_eq!(perm_io.effects, vec![UffdFaultEffect::ExitDispatcher]);

        let ok = UffdFaultFsm::step(&initial, &UffdFaultEvent::Resolved).unwrap();
        assert_eq!(ok.state.status, UffdFaultStatus::Resolved);
        assert_eq!(ok.effects, vec![UffdFaultEffect::CompleteFault]);

        let exited = UffdFaultFsm::step(&initial, &UffdFaultEvent::ProcessExited).unwrap();
        assert_eq!(exited.state.status, UffdFaultStatus::AbortedExit);
        assert_eq!(exited.effects, vec![UffdFaultEffect::ExitDispatcher]);

        // Anti-vacuity checks on all 3 retry bounds.
        let mut bad_idle = initial;
        bad_idle.idle_retries = 3;
        assert_eq!(
            UffdFaultFsm::check_invariants(&bad_idle),
            Err("IdleRetriesWithinBound")
        );
        let mut bad_total = initial;
        bad_total.total_retries = 4;
        assert_eq!(
            UffdFaultFsm::check_invariants(&bad_total),
            Err("TotalRetriesWithinBound")
        );
        let mut bad_io = initial;
        bad_io.io_retries = 3;
        assert_eq!(
            UffdFaultFsm::check_invariants(&bad_io),
            Err("IoRetriesWithinBound")
        );
    }

    #[test]
    fn exhaustive_uffd_replay_schedule_strictly_preempts_for_demand_faults() {
        let all_queue_states = [
            UffdReplayQueueState::Exhausted,
            UffdReplayQueueState::Ready,
            UffdReplayQueueState::WaitingForCache {
                prefetch_active: false,
            },
            UffdReplayQueueState::WaitingForCache {
                prefetch_active: true,
            },
        ];
        for has_demand in [false, true] {
            for queue_state in all_queue_states {
                let actual = evaluate_uffd_replay_schedule(has_demand, queue_state);
                let expected = if has_demand {
                    UffdReplayScheduleAction::ServiceDemandFault
                } else {
                    match queue_state {
                        UffdReplayQueueState::Ready => UffdReplayScheduleAction::AdvanceReplayBatch,
                        UffdReplayQueueState::WaitingForCache {
                            prefetch_active: true,
                        } => UffdReplayScheduleAction::WaitForCacheWarmup,
                        UffdReplayQueueState::Exhausted
                        | UffdReplayQueueState::WaitingForCache {
                            prefetch_active: false,
                        } => UffdReplayScheduleAction::IdlePoll,
                    }
                };
                assert_eq!(actual, expected);
            }
        }
        // Explicit spot checks for mutation coverage.
        assert_eq!(
            evaluate_uffd_replay_schedule(true, UffdReplayQueueState::Ready),
            UffdReplayScheduleAction::ServiceDemandFault
        );
        assert_eq!(
            evaluate_uffd_replay_schedule(
                true,
                UffdReplayQueueState::WaitingForCache {
                    prefetch_active: true,
                }
            ),
            UffdReplayScheduleAction::ServiceDemandFault
        );
        assert_eq!(
            evaluate_uffd_replay_schedule(false, UffdReplayQueueState::Ready),
            UffdReplayScheduleAction::AdvanceReplayBatch
        );
        assert_eq!(
            evaluate_uffd_replay_schedule(
                false,
                UffdReplayQueueState::WaitingForCache {
                    prefetch_active: true,
                }
            ),
            UffdReplayScheduleAction::WaitForCacheWarmup
        );
        assert_eq!(
            evaluate_uffd_replay_schedule(
                false,
                UffdReplayQueueState::WaitingForCache {
                    prefetch_active: false,
                }
            ),
            UffdReplayScheduleAction::IdlePoll
        );
        assert_eq!(
            evaluate_uffd_replay_schedule(false, UffdReplayQueueState::Exhausted),
            UffdReplayScheduleAction::IdlePoll
        );
    }

    #[test]
    fn ublk_device_lifecycle_preserves_kernel_dev_on_detach_and_forbids_double_stop() {
        let (stopped, should_stop) = UblkDeviceLifecycle::Running.request_shutdown();
        assert_eq!(stopped, UblkDeviceLifecycle::Stopped);
        assert!(should_stop);
        assert_eq!(
            stopped.request_shutdown(),
            (UblkDeviceLifecycle::Stopped, false)
        );

        assert_eq!(
            UblkDeviceLifecycle::Running.request_detach_for_recovery(false),
            (UblkDeviceLifecycle::Running, false)
        );

        let (detached, should_detach) =
            UblkDeviceLifecycle::Running.request_detach_for_recovery(true);
        assert_eq!(detached, UblkDeviceLifecycle::DetachedQuiesced);
        assert!(should_detach);
        assert_eq!(
            detached.request_shutdown(),
            (UblkDeviceLifecycle::DetachedQuiesced, false)
        );
        assert_eq!(
            detached.request_detach_for_recovery(true),
            (UblkDeviceLifecycle::DetachedQuiesced, false)
        );

        let (deleted, should_del) = detached.request_force_delete_detached();
        assert_eq!(deleted, UblkDeviceLifecycle::Stopped);
        assert!(should_del);
        assert_eq!(
            deleted.request_force_delete_detached(),
            (UblkDeviceLifecycle::Stopped, false)
        );
        assert_eq!(
            deleted.request_detach_for_recovery(true),
            (UblkDeviceLifecycle::Stopped, false)
        );
    }
}
