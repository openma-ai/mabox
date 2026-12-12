//! Pure Sans-I/O Node Worker Fencing, Lease Phase, Capacity, Drain & Bounded Op-Cache FSM
//! (`mabox-node/src/{lib.rs, worker.rs}`, `INV-S1`, `INV-S6`).

use std::collections::{BTreeSet, VecDeque};

use crate::fsm::{FenceStamp, PureStateMachine, StepOutcome};

/// Pure sandbox lease expiration phase mirroring `mabox_node::LeasePhase`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureLeasePhase {
    Active,
    RenewalWindow,
    Expired,
    HardExpired,
}

/// Evaluates the deterministic lease phase at `now_unix_ms`.
#[must_use]
pub fn evaluate_lease_phase(
    now_unix_ms: u64,
    expires_at_unix_ms: Option<u64>,
    hard_deadline_unix_ms: Option<u64>,
    renewal_window_ms: u64,
) -> PureLeasePhase {
    if hard_deadline_unix_ms.is_some_and(|deadline| now_unix_ms >= deadline) {
        PureLeasePhase::HardExpired
    } else if expires_at_unix_ms.is_some_and(|deadline| now_unix_ms >= deadline) {
        PureLeasePhase::Expired
    } else if expires_at_unix_ms
        .is_some_and(|deadline| deadline.saturating_sub(now_unix_ms) <= renewal_window_ms)
    {
        PureLeasePhase::RenewalWindow
    } else {
        PureLeasePhase::Active
    }
}

/// Validates an incoming node command or exec request fence against the highest
/// recorded fence for a sandbox on this node (`INV-S1` monotonic fencing).
///
/// # Errors
///
/// Returns the recorded [`FenceStamp`] when `incoming` is stale in either
/// `generation` or `fence_token`.
pub const fn validate_node_command_fence(
    recorded: Option<FenceStamp>,
    incoming: FenceStamp,
) -> Result<(), FenceStamp> {
    if let Some(rec) = recorded
        && (incoming.generation < rec.generation || incoming.fence_token < rec.fence_token)
    {
        return Err(rec);
    }
    Ok(())
}

/// Monotonically advances a node's recorded fence stamp componentwise.
#[must_use]
pub fn advance_recorded_fence(recorded: Option<FenceStamp>, incoming: FenceStamp) -> FenceStamp {
    match recorded {
        Some(rec) => FenceStamp::new(
            rec.generation.max(incoming.generation),
            rec.fence_token.max(incoming.fence_token),
        ),
        None => incoming,
    }
}

// ---------------------------------------------------------------------------
// Sharded Node Worker Pure FSM & Safety Guards (`mabox-node/src/worker.rs`)
// ---------------------------------------------------------------------------

/// Pure outcome of applying a reported `NodeEvent` to the worker's
/// `active_fences` table (`INV-S1` monotonic fencing + running preservation).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerActiveFenceDecision {
    /// Incoming `(generation, fence_token)` is strictly older than recorded.
    IgnoreStale,
    /// Incoming event carried an error while keeping `Running`; retain existing fence.
    PreserveExisting,
    /// Record or advance the active fence entry for the `Running` sandbox.
    UpsertActive,
    /// Sandbox is no longer `Running`; remove its active fence entry.
    RemoveActive,
}

/// Evaluates how a worker should update its `active_fences` map for a reported
/// node event without losing monotonic fencing or clobbering a live sandbox on
/// transient command errors (`INV-S1`).
#[must_use]
pub const fn evaluate_worker_active_fence(
    existing: Option<FenceStamp>,
    incoming: FenceStamp,
    observed_running: bool,
    has_error: bool,
) -> WorkerActiveFenceDecision {
    if let Some(rec) = existing {
        if incoming.is_older_than(rec) {
            return WorkerActiveFenceDecision::IgnoreStale;
        }
        if has_error && observed_running {
            return WorkerActiveFenceDecision::PreserveExisting;
        }
    }
    if observed_running {
        WorkerActiveFenceDecision::UpsertActive
    } else {
        WorkerActiveFenceDecision::RemoveActive
    }
}

/// Effective capacities advertised by a worker on its poll request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct WorkerEffectivePollCapacity {
    pub cpu: u32,
    pub memory_mib: u64,
    pub cpu_millicores: u64,
    pub gpus: u32,
}

/// Computes the fail-closed advertised poll capacities for a worker.
///
/// Cordoned or zero-CPU workers always advertise zero across all dimensions so
/// the scheduler never places new workloads onto a draining or preempting node
/// (`INV-S6`).
#[must_use]
pub fn evaluate_worker_poll_capacity(
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    configured_cpu_millicores: u64,
    configured_gpus: u32,
    cordoned: bool,
) -> WorkerEffectivePollCapacity {
    if cordoned || capacity_cpu == 0 {
        return WorkerEffectivePollCapacity {
            cpu: 0,
            memory_mib: 0,
            cpu_millicores: 0,
            gpus: 0,
        };
    }
    let cpu_millicores = if configured_cpu_millicores > 0 {
        configured_cpu_millicores
    } else {
        u64::from(capacity_cpu).saturating_mul(1_000)
    };
    WorkerEffectivePollCapacity {
        cpu: capacity_cpu,
        memory_mib: capacity_memory_mib,
        cpu_millicores,
        gpus: configured_gpus,
    }
}

/// Pure mirror of `mabox_control::DrainStrategy` for shutdown upgrade checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerDrainMode {
    Remote,
    Peer,
    Destroy,
}

/// Decides whether graceful shutdown should detach live VMs for an in-place
/// rolling worker restart instead of checkpointing or tearing them down.
///
/// Detach is skipped whenever the host is being spot-preempted OR when the
/// operator explicitly selected [`WorkerDrainMode::Peer`].
#[must_use]
pub const fn should_prepare_worker_upgrade_on_shutdown(
    preserve_on_shutdown: bool,
    host_preempting: bool,
    drain_mode: WorkerDrainMode,
) -> bool {
    preserve_on_shutdown && !host_preempting && !matches!(drain_mode, WorkerDrainMode::Peer)
}

/// Observed local phase of one sandbox when a shard begins shutdown draining.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerSandboxDrainPhase {
    DetachedForReattach,
    Running,
    Paused,
    Other,
}

/// Pure per-sandbox evacuation decision during shard shutdown/preemption drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerDrainSandboxAction {
    SkipDetached,
    CheckpointThenDestroy,
    DestroyOnly,
    Noop,
}

/// Pure shutdown drain & upload-flush plan for graceful rolling restart vs host evacuation
/// (`formal/ilvm/node_reattach_lifecycle.ilvm`, Issue #220).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerShutdownReattachPlan {
    /// Whether the worker must run the per-sandbox evacuation drain loop.
    pub run_evacuation_drain: bool,
    /// Maximum time (in seconds) to wait for pending background remote uploads
    /// before exiting on `SIGTERM`, bounded strictly below systemd `TimeoutStopSec`.
    pub upload_flush_timeout_secs: u64,
}

/// Evaluates the bounded shutdown drain plan after attempting in-place reattach detach.
///
/// When `preserving_for_reattach` is active and every live sandbox was successfully
/// detached (`!has_non_detached`), the worker skips the evacuation loop and caps
/// background upload wait to 2 seconds so rolling restarts complete rapidly without
/// triggering systemd `TimeoutStopSec` `SIGKILL`.
#[must_use]
pub const fn evaluate_worker_shutdown_reattach_plan(
    preserving_for_reattach: bool,
    has_non_detached: bool,
) -> WorkerShutdownReattachPlan {
    if preserving_for_reattach && !has_non_detached {
        WorkerShutdownReattachPlan {
            run_evacuation_drain: false,
            upload_flush_timeout_secs: 2,
        }
    } else {
        WorkerShutdownReattachPlan {
            run_evacuation_drain: true,
            upload_flush_timeout_secs: 30,
        }
    }
}
/// Evaluates the exact evacuation action for one sandbox during shard drain.
#[must_use]
pub const fn evaluate_drain_sandbox_action(
    phase: WorkerSandboxDrainPhase,
    checkpoint_on_shutdown: bool,
    skip_checkpoint: bool,
) -> WorkerDrainSandboxAction {
    match phase {
        WorkerSandboxDrainPhase::DetachedForReattach => WorkerDrainSandboxAction::SkipDetached,
        WorkerSandboxDrainPhase::Running => {
            if checkpoint_on_shutdown && !skip_checkpoint {
                WorkerDrainSandboxAction::CheckpointThenDestroy
            } else {
                WorkerDrainSandboxAction::DestroyOnly
            }
        }
        WorkerSandboxDrainPhase::Paused => WorkerDrainSandboxAction::DestroyOnly,
        WorkerSandboxDrainPhase::Other => WorkerDrainSandboxAction::Noop,
    }
}

/// Bounded server-side long-poll cap (in milliseconds) while lifecycle or exec
/// operations are in-flight on the worker.
///
/// Pairing this bounded wait with `in_flight_operation_ids` filtering allows
/// newly assigned commands to wake the worker in `<1 ms` via `notify_node`
/// instead of sleeping blindly locally for 250 ms, while guaranteeing bounded
/// heartbeat / completion re-entry.
pub const IN_FLIGHT_LONG_POLL_CAP_MS: u64 = 250;

/// Immediate-wake override signal for adaptive worker long-polling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerPollUrgency {
    Normal,
    /// Worker currently has in-flight operations; cap server long-poll to
    /// [`IN_FLIGHT_LONG_POLL_CAP_MS`] so new dispatches wake immediately while
    /// preserving bounded heartbeat flushing.
    InFlightWork,
    ImmediateWake,
}

/// Local sandbox activity class for adaptive worker long-polling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerPollActivity {
    ActiveSandboxes,
    RecentActivity { elapsed_ns: u128 },
    Idle,
}

/// Resolves the worker's next long-poll wait duration in milliseconds.
///
/// - Immediate urgency (`restarted || preempting`) always returns `Some(0)`.
/// - In-flight urgency (`has_in_flight`) caps any configured positive long-poll
///   duration to [`IN_FLIGHT_LONG_POLL_CAP_MS`] (falling back to `Some(0)` when
///   long-polling is disabled).
/// - Explicit `long_poll_ms` overrides adaptive polling.
/// - Otherwise uses `active_long_poll_ms` (when `> 0`) during active sandboxes
///   or within `active_long_poll_grace_ns`, falling back to `None` when idle.
#[must_use]
pub fn evaluate_adaptive_poll_wait_ms(
    urgency: WorkerPollUrgency,
    long_poll_ms: Option<u64>,
    active_long_poll_ms: Option<u64>,
    active_long_poll_grace_ns: u128,
    activity: WorkerPollActivity,
) -> Option<u64> {
    if urgency == WorkerPollUrgency::ImmediateWake {
        return Some(0);
    }
    if urgency == WorkerPollUrgency::InFlightWork {
        let base_wait = long_poll_ms
            .or_else(|| active_long_poll_ms.filter(|&ms| ms > 0))
            .unwrap_or(0);
        return Some(base_wait.min(IN_FLIGHT_LONG_POLL_CAP_MS));
    }
    if let Some(explicit) = long_poll_ms {
        return Some(explicit);
    }
    let active_ms = active_long_poll_ms.filter(|&ms| ms > 0)?;
    match activity {
        WorkerPollActivity::ActiveSandboxes => Some(active_ms),
        WorkerPollActivity::RecentActivity { elapsed_ns }
            if elapsed_ns < active_long_poll_grace_ns =>
        {
            Some(active_ms)
        }
        WorkerPollActivity::RecentActivity { .. } | WorkerPollActivity::Idle => None,
    }
}

/// Safety guard for local-only checkpoint GC on a node worker (`INV-S3`).
///
/// Returns `true` ONLY when `local_only` is set and the source sandbox is
/// currently `Paused` at the exact `target_checkpoint_id` being deleted —
/// ensuring a stale local-only delete can never destroy a sandbox paused at a
/// newer checkpoint.
#[must_use]
pub fn should_destroy_paused_sandbox_for_local_checkpoint_delete(
    local_only: bool,
    sandbox_is_paused: bool,
    sandbox_checkpoint_id: Option<&str>,
    target_checkpoint_id: &str,
) -> bool {
    local_only && sandbox_is_paused && sandbox_checkpoint_id == Some(target_checkpoint_id)
}

/// Pure Sans-I/O bounded FIFO deduplication cache embedded in
/// `mabox-node/src/worker.rs`'s `CompletedOpCache`.
///
/// Prevents a stale in-flight `poll()` response from re-executing a completed
/// lifecycle operation while bounding memory strictly to `max_entries`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CompletedOpCacheState<Id: Ord> {
    pub max_entries: usize,
    pub entries: BTreeSet<Id>,
    pub order: VecDeque<Id>,
}

impl<Id: Ord + Clone> CompletedOpCacheState<Id> {
    /// Creates an empty bounded FIFO cache retaining at most `max_entries` IDs.
    #[must_use]
    pub const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: BTreeSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` iff `id` is currently tracked as completed.
    #[must_use]
    pub fn contains<Q>(&self, id: &Q) -> bool
    where
        Id: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.contains(id)
    }

    /// Records `id`, evicting the oldest entries FIFO when exceeding
    /// `max_entries`, and returns whether `id` was newly accepted together with
    /// any evicted IDs.
    pub fn record(&mut self, id: Id) -> (bool, Vec<Id>) {
        if self.max_entries == 0 {
            return (false, Vec::new());
        }
        if !self.entries.insert(id.clone()) {
            return (false, Vec::new());
        }
        self.order.push_back(id);
        let mut evicted = Vec::new();
        while self.order.len() > self.max_entries
            && let Some(old) = self.order.pop_front()
        {
            self.entries.remove(&old);
            evicted.push(old);
        }
        (true, evicted)
    }

    /// Convenience mutator inserting `id` and returning evicted IDs.
    pub fn insert(&mut self, id: Id) -> Vec<Id> {
        self.record(id).1
    }

    /// Verifies bounded capacity and exact bijection between `entries` and `order`.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.entries.len() > self.max_entries {
            return Err("BoundedEntries");
        }
        if self.order.len() != self.entries.len() {
            return Err("OrderLengthMatchesEntries");
        }
        if self.order.iter().any(|id| !self.entries.contains(id)) {
            return Err("OrderContainsOnlyTrackedEntries");
        }
        let unique_order: BTreeSet<&Id> = self.order.iter().collect();
        if unique_order.len() != self.order.len() {
            return Err("OrderHasNoDuplicates");
        }
        Ok(())
    }
}

/// Input event driving [`CompletedOpCacheFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CompletedOpEvent<Id> {
    Record(Id),
}

/// Declarative effect emitted by [`CompletedOpCacheFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompletedOpEffect<Id> {
    Accepted { evicted: Vec<Id> },
    DuplicateIgnored,
}

/// Pure Sans-I/O bounded FIFO completed-operation cache FSM.
pub struct CompletedOpCacheFsm<Id>(std::marker::PhantomData<Id>);

impl<Id> PureStateMachine for CompletedOpCacheFsm<Id>
where
    Id: Clone + Eq + Ord + std::hash::Hash + std::fmt::Debug,
{
    type State = CompletedOpCacheState<Id>;
    type Event = CompletedOpEvent<Id>;
    type Effect = CompletedOpEffect<Id>;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let effect = match event {
            CompletedOpEvent::Record(id) => {
                let (accepted, evicted) = next.record(id.clone());
                if accepted {
                    CompletedOpEffect::Accepted { evicted }
                } else {
                    CompletedOpEffect::DuplicateIgnored
                }
            }
        };
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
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
    fn lease_phase_and_node_fence_guards_cover_all_boundaries() {
        // HardExpired takes precedence over Expired and RenewalWindow.
        assert_eq!(
            evaluate_lease_phase(100, Some(200), Some(100), 10),
            PureLeasePhase::HardExpired
        );
        assert_eq!(
            evaluate_lease_phase(99, Some(99), Some(100), 10),
            PureLeasePhase::Expired
        );
        assert_eq!(
            evaluate_lease_phase(90, Some(100), Some(200), 10),
            PureLeasePhase::RenewalWindow
        );
        assert_eq!(
            evaluate_lease_phase(89, Some(100), Some(200), 10),
            PureLeasePhase::Active
        );
        assert_eq!(
            evaluate_lease_phase(500, None, None, 10),
            PureLeasePhase::Active
        );

        // Node command fence monotonicity.
        let rec = FenceStamp::new(3, 10);
        assert_eq!(
            validate_node_command_fence(None, FenceStamp::new(0, 0)),
            Ok(())
        );
        assert_eq!(validate_node_command_fence(Some(rec), rec), Ok(()));
        assert_eq!(
            validate_node_command_fence(Some(rec), FenceStamp::new(4, 11)),
            Ok(())
        );
        assert_eq!(
            validate_node_command_fence(Some(rec), FenceStamp::new(2, 10)),
            Err(rec)
        );
        assert_eq!(
            validate_node_command_fence(Some(rec), FenceStamp::new(3, 9)),
            Err(rec)
        );

        assert_eq!(
            advance_recorded_fence(None, FenceStamp::new(1, 2)),
            FenceStamp::new(1, 2)
        );
        assert_eq!(
            advance_recorded_fence(Some(FenceStamp::new(2, 5)), FenceStamp::new(3, 4)),
            FenceStamp::new(3, 5)
        );
        assert_eq!(
            advance_recorded_fence(Some(FenceStamp::new(2, 5)), FenceStamp::new(1, 7)),
            FenceStamp::new(2, 7)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn worker_fence_capacity_drain_poll_and_delete_guards() {
        // Worker active fence monotonicity and error preservation.
        let s1 = FenceStamp::new(1, 2);
        let s2 = FenceStamp::new(1, 3);
        let s_older_gen = FenceStamp::new(0, 99);
        assert_eq!(
            evaluate_worker_active_fence(None, s1, true, false),
            WorkerActiveFenceDecision::UpsertActive
        );
        assert_eq!(
            evaluate_worker_active_fence(None, s1, true, true),
            WorkerActiveFenceDecision::UpsertActive
        );
        assert_eq!(
            evaluate_worker_active_fence(None, s1, false, false),
            WorkerActiveFenceDecision::RemoveActive
        );
        assert_eq!(
            evaluate_worker_active_fence(Some(s2), s1, true, false),
            WorkerActiveFenceDecision::IgnoreStale
        );
        assert_eq!(
            evaluate_worker_active_fence(Some(s1), s_older_gen, false, false),
            WorkerActiveFenceDecision::IgnoreStale
        );
        assert_eq!(
            evaluate_worker_active_fence(Some(s1), s1, true, true),
            WorkerActiveFenceDecision::PreserveExisting
        );
        assert_eq!(
            evaluate_worker_active_fence(Some(s1), s2, true, true),
            WorkerActiveFenceDecision::PreserveExisting
        );
        assert_eq!(
            evaluate_worker_active_fence(Some(s1), s1, true, false),
            WorkerActiveFenceDecision::UpsertActive
        );
        assert_eq!(
            evaluate_worker_active_fence(Some(s1), s1, false, true),
            WorkerActiveFenceDecision::RemoveActive
        );

        // Worker effective poll capacities (fail-closed cordon & default millicores).
        assert_eq!(
            evaluate_worker_poll_capacity(4, 8192, 0, 1, true),
            WorkerEffectivePollCapacity {
                cpu: 0,
                memory_mib: 0,
                cpu_millicores: 0,
                gpus: 0,
            }
        );
        assert_eq!(
            evaluate_worker_poll_capacity(0, 8192, 2000, 1, false),
            WorkerEffectivePollCapacity {
                cpu: 0,
                memory_mib: 0,
                cpu_millicores: 0,
                gpus: 0,
            }
        );
        assert_eq!(
            evaluate_worker_poll_capacity(4, 8192, 0, 2, false),
            WorkerEffectivePollCapacity {
                cpu: 4,
                memory_mib: 8192,
                cpu_millicores: 4000,
                gpus: 2,
            }
        );
        assert_eq!(
            evaluate_worker_poll_capacity(4, 8192, 3500, 1, false),
            WorkerEffectivePollCapacity {
                cpu: 4,
                memory_mib: 8192,
                cpu_millicores: 3500,
                gpus: 1,
            }
        );

        // Shutdown upgrade detach policy.
        assert!(should_prepare_worker_upgrade_on_shutdown(
            true,
            false,
            WorkerDrainMode::Remote
        ));
        assert!(should_prepare_worker_upgrade_on_shutdown(
            true,
            false,
            WorkerDrainMode::Destroy
        ));
        assert!(!should_prepare_worker_upgrade_on_shutdown(
            false,
            false,
            WorkerDrainMode::Remote
        ));
        assert!(!should_prepare_worker_upgrade_on_shutdown(
            true,
            true,
            WorkerDrainMode::Remote
        ));
        assert!(!should_prepare_worker_upgrade_on_shutdown(
            true,
            false,
            WorkerDrainMode::Peer
        ));

        // Rolling-restart shutdown drain plan (`node_reattach_lifecycle.ilvm`, #220).
        assert_eq!(
            evaluate_worker_shutdown_reattach_plan(true, false),
            WorkerShutdownReattachPlan {
                run_evacuation_drain: false,
                upload_flush_timeout_secs: 2,
            }
        );
        assert_eq!(
            evaluate_worker_shutdown_reattach_plan(true, true),
            WorkerShutdownReattachPlan {
                run_evacuation_drain: true,
                upload_flush_timeout_secs: 30,
            }
        );
        assert_eq!(
            evaluate_worker_shutdown_reattach_plan(false, false),
            WorkerShutdownReattachPlan {
                run_evacuation_drain: true,
                upload_flush_timeout_secs: 30,
            }
        );
        // Per-sandbox drain decision.
        assert_eq!(
            evaluate_drain_sandbox_action(
                WorkerSandboxDrainPhase::DetachedForReattach,
                true,
                false
            ),
            WorkerDrainSandboxAction::SkipDetached
        );
        assert_eq!(
            evaluate_drain_sandbox_action(WorkerSandboxDrainPhase::Running, true, false),
            WorkerDrainSandboxAction::CheckpointThenDestroy
        );
        assert_eq!(
            evaluate_drain_sandbox_action(WorkerSandboxDrainPhase::Running, true, true),
            WorkerDrainSandboxAction::DestroyOnly
        );
        assert_eq!(
            evaluate_drain_sandbox_action(WorkerSandboxDrainPhase::Running, false, false),
            WorkerDrainSandboxAction::DestroyOnly
        );
        assert_eq!(
            evaluate_drain_sandbox_action(WorkerSandboxDrainPhase::Paused, true, false),
            WorkerDrainSandboxAction::DestroyOnly
        );
        assert_eq!(
            evaluate_drain_sandbox_action(WorkerSandboxDrainPhase::Other, true, false),
            WorkerDrainSandboxAction::Noop
        );

        // Adaptive long-poll wait resolution.
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::ImmediateWake,
                Some(5000),
                Some(250),
                10_000,
                WorkerPollActivity::Idle,
            ),
            Some(0)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::InFlightWork,
                Some(25_000),
                None,
                10_000,
                WorkerPollActivity::ActiveSandboxes,
            ),
            Some(IN_FLIGHT_LONG_POLL_CAP_MS)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::InFlightWork,
                Some(100),
                None,
                10_000,
                WorkerPollActivity::ActiveSandboxes,
            ),
            Some(100)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::InFlightWork,
                None,
                Some(25_000),
                10_000,
                WorkerPollActivity::Idle,
            ),
            Some(IN_FLIGHT_LONG_POLL_CAP_MS)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::InFlightWork,
                None,
                None,
                10_000,
                WorkerPollActivity::ActiveSandboxes,
            ),
            Some(0)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                Some(5000),
                Some(250),
                10_000,
                WorkerPollActivity::Idle,
            ),
            Some(5000)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                None,
                Some(0),
                10_000,
                WorkerPollActivity::ActiveSandboxes,
            ),
            None
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                None,
                None,
                10_000,
                WorkerPollActivity::ActiveSandboxes,
            ),
            None
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                None,
                Some(250),
                10_000,
                WorkerPollActivity::ActiveSandboxes,
            ),
            Some(250)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                None,
                Some(250),
                10_000,
                WorkerPollActivity::RecentActivity { elapsed_ns: 9_999 },
            ),
            Some(250)
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                None,
                Some(250),
                10_000,
                WorkerPollActivity::RecentActivity { elapsed_ns: 10_000 },
            ),
            None
        );
        assert_eq!(
            evaluate_adaptive_poll_wait_ms(
                WorkerPollUrgency::Normal,
                None,
                Some(250),
                10_000,
                WorkerPollActivity::Idle,
            ),
            None
        );

        // Local-only checkpoint delete paused-sandbox safety guard.
        assert!(should_destroy_paused_sandbox_for_local_checkpoint_delete(
            true,
            true,
            Some("cp-1"),
            "cp-1"
        ));
        assert!(!should_destroy_paused_sandbox_for_local_checkpoint_delete(
            false,
            true,
            Some("cp-1"),
            "cp-1"
        ));
        assert!(!should_destroy_paused_sandbox_for_local_checkpoint_delete(
            true,
            false,
            Some("cp-1"),
            "cp-1"
        ));
        assert!(!should_destroy_paused_sandbox_for_local_checkpoint_delete(
            true,
            true,
            Some("cp-2"),
            "cp-1"
        ));
        assert!(!should_destroy_paused_sandbox_for_local_checkpoint_delete(
            true, true, None, "cp-1"
        ));
    }

    #[test]
    fn exhaustive_bfs_completed_op_cache_fsm_and_anti_vacuity() {
        let initial = CompletedOpCacheState::<u8>::new(2);
        let report = bfs_verify::<CompletedOpCacheFsm<u8>, _>(
            initial.clone(),
            |_s| {
                vec![
                    CompletedOpEvent::Record(1),
                    CompletedOpEvent::Record(2),
                    CompletedOpEvent::Record(3),
                ]
            },
            100,
        )
        .expect("CompletedOpCacheFsm must preserve BoundedEntries and OrderMatchesEntries");
        assert!(!report.truncated);
        assert!(report.states_explored >= 10);

        // Zero-capacity cache accepts nothing and stays bounded.
        let mut zero_cap = CompletedOpCacheState::<u8>::new(0);
        assert_eq!(zero_cap.insert(1), Vec::<u8>::new());
        assert!(!zero_cap.contains(&1));
        assert!(CompletedOpCacheFsm::check_invariants(&zero_cap).is_ok());

        // Direct `insert` mutator returns FIFO evicted IDs once capacity is exceeded.
        let mut direct = CompletedOpCacheState::<u8>::new(2);
        assert_eq!(direct.insert(10), Vec::<u8>::new());
        assert_eq!(direct.insert(20), Vec::<u8>::new());
        assert_eq!(direct.insert(30), vec![10]);
        assert!(!direct.contains(&10));
        assert!(direct.contains(&20));
        assert!(direct.contains(&30));

        // FIFO eviction & duplicate rejection checks.
        let s1 = CompletedOpCacheFsm::step(&initial, &CompletedOpEvent::Record(1)).unwrap();
        assert_eq!(
            s1.effects,
            vec![CompletedOpEffect::Accepted { evicted: vec![] }]
        );
        assert!(s1.state.contains(&1));
        let dup = CompletedOpCacheFsm::step(&s1.state, &CompletedOpEvent::Record(1)).unwrap();
        assert_eq!(dup.effects, vec![CompletedOpEffect::DuplicateIgnored]);
        assert_eq!(dup.state, s1.state);

        let s2 = CompletedOpCacheFsm::step(&s1.state, &CompletedOpEvent::Record(2)).unwrap();
        assert_eq!(
            s2.effects,
            vec![CompletedOpEffect::Accepted { evicted: vec![] }]
        );
        let s3 = CompletedOpCacheFsm::step(&s2.state, &CompletedOpEvent::Record(3)).unwrap();
        assert_eq!(
            s3.effects,
            vec![CompletedOpEffect::Accepted { evicted: vec![1] }]
        );
        assert!(!s3.state.contains(&1));
        assert!(s3.state.contains(&2));
        assert!(s3.state.contains(&3));

        // Anti-vacuity checks for all invariants.
        let mut over = s3.state.clone();
        over.entries.insert(9);
        over.order.push_back(9);
        assert_eq!(
            CompletedOpCacheFsm::check_invariants(&over),
            Err("BoundedEntries")
        );

        let mut mismatch_len = s3.state.clone();
        mismatch_len.order.pop_front();
        assert_eq!(
            CompletedOpCacheFsm::check_invariants(&mismatch_len),
            Err("OrderLengthMatchesEntries")
        );

        let mut stale_order = s3.state.clone();
        stale_order.order.pop_front();
        stale_order.order.push_back(99);
        assert_eq!(
            CompletedOpCacheFsm::check_invariants(&stale_order),
            Err("OrderContainsOnlyTrackedEntries")
        );

        let mut dup_order = s3.state;
        dup_order.order.pop_front();
        dup_order.order.push_back(3);
        assert_eq!(
            CompletedOpCacheFsm::check_invariants(&dup_order),
            Err("OrderHasNoDuplicates")
        );
    }
}
