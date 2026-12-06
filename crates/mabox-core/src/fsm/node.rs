//! Pure Sans-I/O node-agent fencing, sandbox lease phase, and Apple VZ 2-slot
//! physical VM coordinator FSM (`INV-S1`, `INV-S7`, `SandboxLifecycleFencing.tla`,
//! `ShimSupervisorAndGuestVfsBridge.tla` `VzSlotIntegrity`).
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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

/// Lifecycle phase of one resident Apple VZ macOS VM slot (`VzSlotIntegrity`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VzSlotPhase {
    /// Physical slot reserved while `mabox-vz-helper` boots; not evictable.
    Starting,
    /// Resident and running; evictable iff `in_flight_execs == 0`.
    Resident,
    /// LRU `pause -> save -> stop` eviction in flight; rejects exec leases.
    Evicting,
}

/// Pure per-sandbox slot entry inside [`VzSlotTableState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VzSlotEntry {
    pub phase: VzSlotPhase,
    pub last_used_seq: u64,
    pub in_flight_execs: usize,
}

/// Pure deterministic outcome of one `reserve_slot` pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VzReserveDecision<Id> {
    /// Caller already owns a resident/starting slot; marked `Starting` and reused.
    ReusedExisting,
    /// Free physical slot allocated immediately.
    AllocatedFreeSlot,
    /// Selected LRU idle victim and marked it `Evicting`; shell must freeze/save/stop it.
    EvictVictim(Id),
    /// All physical slots are busy (`Starting`, `Evicting`, or `in_flight_execs > 0`).
    AllSlotsBusy,
}

/// Rejection reasons returned by [`VzSlotTableState::acquire_exec`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VzExecLeaseError {
    SlotEvicted,
    SlotEvicting,
}

/// Pure Sans-I/O state table enforcing Apple's physical concurrent macOS VM limit
/// (`<= max_active_slots`) and safe LRU eviction/rollback (`VzSlotIntegrity`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VzSlotTableState<Id: Ord> {
    pub max_active_slots: usize,
    pub next_seq: u64,
    pub evictions_total: u64,
    pub swap_ins_total: u64,
    pub active: BTreeMap<Id, VzSlotEntry>,
}

impl<Id: Clone + Ord> VzSlotTableState<Id> {
    /// Creates an empty slot table capped strictly to `max_active_slots.max(1)`.
    #[must_use]
    pub fn new(max_active_slots: usize) -> Self {
        Self {
            max_active_slots: max_active_slots.max(1),
            next_seq: 1,
            evictions_total: 0,
            swap_ins_total: 0,
            active: BTreeMap::new(),
        }
    }

    /// Executes one pure reservation step: reuse existing slot, allocate a free
    /// slot, mark the LRU idle victim as `Evicting`, or report `AllSlotsBusy`.
    pub fn reserve_step(&mut self, id: Id) -> VzReserveDecision<Id> {
        if let Some(existing) = self.active.get_mut(&id) {
            if existing.phase == VzSlotPhase::Evicting {
                return VzReserveDecision::AllSlotsBusy;
            }
            self.next_seq = self.next_seq.saturating_add(1);
            existing.last_used_seq = self.next_seq;
            existing.phase = VzSlotPhase::Starting;
            return VzReserveDecision::ReusedExisting;
        }

        if self.active.len() < self.max_active_slots {
            self.next_seq = self.next_seq.saturating_add(1);
            let seq = self.next_seq;
            self.active.insert(
                id,
                VzSlotEntry {
                    phase: VzSlotPhase::Starting,
                    last_used_seq: seq,
                    in_flight_execs: 0,
                },
            );
            return VzReserveDecision::AllocatedFreeSlot;
        }

        let victim_id = self
            .active
            .iter()
            .filter(|(_, slot)| slot.phase == VzSlotPhase::Resident && slot.in_flight_execs == 0)
            .min_by_key(|(_, slot)| slot.last_used_seq)
            .map(|(vid, _)| vid.clone());

        if let Some(vid) = victim_id
            && let Some(slot) = self.active.get_mut(&vid)
        {
            slot.phase = VzSlotPhase::Evicting;
            VzReserveDecision::EvictVictim(vid)
        } else {
            VzReserveDecision::AllSlotsBusy
        }
    }

    /// Completes an in-flight eviction attempt: removes the victim and increments
    /// `evictions_total` on success, or restores `Resident` on failure so the
    /// resumed victim VM remains tracked cleanly (`VzSlotIntegrity`).
    pub fn finish_eviction(&mut self, victim_id: &Id, succeeded: bool) {
        if succeeded {
            if self.active.remove(victim_id).is_some() {
                self.evictions_total = self.evictions_total.saturating_add(1);
            }
        } else if let Some(slot) = self.active.get_mut(victim_id) {
            slot.phase = VzSlotPhase::Resident;
        }
    }

    /// Atomically completes a successful eviction AND claims the freed slot for
    /// `new_id` under one critical section so no concurrent waiter can steal the
    /// slot between `finish_eviction` and `reserve_step`.
    ///
    /// Returns `true` iff `new_id` now holds a `Starting` slot; returns `false`
    /// only if `victim_id` was already released concurrently and all physical
    /// slots remain occupied (caller retries/waits).
    pub fn finish_eviction_and_reserve(&mut self, victim_id: &Id, new_id: Id) -> bool {
        self.finish_eviction(victim_id, true);
        if let Some(existing) = self.active.get_mut(&new_id) {
            if existing.phase == VzSlotPhase::Evicting {
                return false;
            }
            self.next_seq = self.next_seq.saturating_add(1);
            existing.last_used_seq = self.next_seq;
            existing.phase = VzSlotPhase::Starting;
            return true;
        }
        if self.active.len() < self.max_active_slots {
            self.next_seq = self.next_seq.saturating_add(1);
            let seq = self.next_seq;
            self.active.insert(
                new_id,
                VzSlotEntry {
                    phase: VzSlotPhase::Starting,
                    last_used_seq: seq,
                    in_flight_execs: 0,
                },
            );
            return true;
        }
        false
    }

    /// Commits a booted/swapped-in slot to `Resident`.
    pub fn commit_slot(&mut self, id: Id, is_swap_in: bool) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if is_swap_in {
            self.swap_ins_total = self.swap_ins_total.saturating_add(1);
        }
        if let Some(slot) = self.active.get_mut(&id) {
            slot.last_used_seq = seq;
            slot.phase = VzSlotPhase::Resident;
        } else {
            self.active.insert(
                id,
                VzSlotEntry {
                    phase: VzSlotPhase::Resident,
                    last_used_seq: seq,
                    in_flight_execs: 0,
                },
            );
        }
    }

    /// Releases a physical slot on destroy, pause-eviction, or boot rollback.
    pub fn release_slot(&mut self, id: &Id) -> bool {
        self.active.remove(id).is_some()
    }

    /// Pins a resident/starting slot against LRU eviction for one in-flight exec.
    ///
    /// # Errors
    ///
    /// Returns [`VzExecLeaseError`] if the slot is evicted or currently evicting.
    pub fn acquire_exec(&mut self, id: &Id) -> Result<(), VzExecLeaseError> {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        let Some(slot) = self.active.get_mut(id) else {
            return Err(VzExecLeaseError::SlotEvicted);
        };
        if slot.phase == VzSlotPhase::Evicting {
            return Err(VzExecLeaseError::SlotEvicting);
        }
        slot.in_flight_execs = slot.in_flight_execs.saturating_add(1);
        slot.last_used_seq = seq;
        Ok(())
    }

    /// Increments `in_flight_execs` when cloning an active exec lease.
    pub fn clone_exec(&mut self, id: &Id) {
        if let Some(slot) = self.active.get_mut(id) {
            slot.in_flight_execs = slot.in_flight_execs.saturating_add(1);
        }
    }

    /// Decrements `in_flight_execs` on exec lease drop; returns `true` iff the
    /// slot just reached zero active execs (so waiters may be notified).
    pub fn release_exec(&mut self, id: &Id) -> bool {
        if let Some(slot) = self.active.get_mut(id) {
            slot.in_flight_execs = slot.in_flight_execs.saturating_sub(1);
            return slot.in_flight_execs == 0;
        }
        false
    }

    /// Verifies physical slot bounds and eviction exclusivity invariants.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name when any safety property fails.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.active.len() > self.max_active_slots {
            return Err("PhysicalSlotLimitRespected");
        }
        for slot in self.active.values() {
            if slot.phase == VzSlotPhase::Evicting && slot.in_flight_execs > 0 {
                return Err("NeverEvictSlotWithInFlightExec");
            }
        }
        Ok(())
    }
}

/// Input events for [`VzSlotCoordinatorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VzSlotEvent {
    Reserve { id: u8 },
    FinishEviction { victim_id: u8, succeeded: bool },
    Commit { id: u8, is_swap_in: bool },
    Release { id: u8 },
    AcquireExec { id: u8 },
    ReleaseExec { id: u8 },
}

/// Declarative side-effects emitted by [`VzSlotCoordinatorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VzSlotEffect {
    ReusedExisting,
    AllocatedFreeSlot,
    FreezeSaveStopVictim(u8),
    WaitAllSlotsBusy,
    NotifyWaiters,
}

/// Pure Sans-I/O Apple VZ 2-slot coordinator state machine (`VzSlotIntegrity`).
pub struct VzSlotCoordinatorFsm;

impl PureStateMachine for VzSlotCoordinatorFsm {
    type State = VzSlotTableState<u8>;
    type Event = VzSlotEvent;
    type Effect = VzSlotEffect;
    type Error = VzExecLeaseError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            VzSlotEvent::Reserve { id } => match next.reserve_step(id) {
                VzReserveDecision::ReusedExisting => effects.push(VzSlotEffect::ReusedExisting),
                VzReserveDecision::AllocatedFreeSlot => {
                    effects.push(VzSlotEffect::AllocatedFreeSlot);
                }
                VzReserveDecision::EvictVictim(vid) => {
                    effects.push(VzSlotEffect::FreezeSaveStopVictim(vid));
                }
                VzReserveDecision::AllSlotsBusy => effects.push(VzSlotEffect::WaitAllSlotsBusy),
            },
            VzSlotEvent::FinishEviction {
                victim_id,
                succeeded,
            } => {
                if state
                    .active
                    .get(&victim_id)
                    .is_none_or(|s| s.phase != VzSlotPhase::Evicting)
                {
                    return Err(VzExecLeaseError::SlotEvicted);
                }
                next.finish_eviction(&victim_id, succeeded);
                effects.push(VzSlotEffect::NotifyWaiters);
            }
            VzSlotEvent::Commit { id, is_swap_in } => {
                if !state.active.contains_key(&id) {
                    return Err(VzExecLeaseError::SlotEvicted);
                }
                next.commit_slot(id, is_swap_in);
                effects.push(VzSlotEffect::NotifyWaiters);
            }
            VzSlotEvent::Release { id } => {
                if next.release_slot(&id) {
                    effects.push(VzSlotEffect::NotifyWaiters);
                }
            }
            VzSlotEvent::AcquireExec { id } => {
                next.acquire_exec(&id)?;
            }
            VzSlotEvent::ReleaseExec { id } => {
                if next.release_exec(&id) {
                    effects.push(VzSlotEffect::NotifyWaiters);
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

/// Immediate-wake override signal for adaptive worker long-polling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkerPollUrgency {
    Normal,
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
/// - Immediate urgency (`restarted || has_in_flight || preempting`) always returns `Some(0)`.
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
    use crate::fsm::bfs_verify;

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
    fn exhaustive_bfs_vz_slot_coordinator_fsm_and_anti_vacuity() {
        let initial = VzSlotTableState::<u8>::new(2);
        let report = bfs_verify::<VzSlotCoordinatorFsm, _>(
            initial.clone(),
            |s| {
                let mut evs = Vec::new();
                if s.next_seq < 5 {
                    for id in 1..=3 {
                        evs.push(VzSlotEvent::Reserve { id });
                        evs.push(VzSlotEvent::FinishEviction {
                            victim_id: id,
                            succeeded: true,
                        });
                        evs.push(VzSlotEvent::FinishEviction {
                            victim_id: id,
                            succeeded: false,
                        });
                        evs.push(VzSlotEvent::Commit {
                            id,
                            is_swap_in: false,
                        });
                        evs.push(VzSlotEvent::Release { id });
                        if s.active.get(&id).is_some_and(|e| e.in_flight_execs < 2) {
                            evs.push(VzSlotEvent::AcquireExec { id });
                        }
                        evs.push(VzSlotEvent::ReleaseExec { id });
                    }
                }
                evs
            },
            3_000,
        )
        .expect("VzSlotCoordinatorFsm must preserve physical slot limit and eviction safety");
        assert!(!report.truncated);
        assert!(report.states_explored >= 20);

        // Zero max_active_slots clamps safely to 1.
        assert_eq!(VzSlotTableState::<u8>::new(0).max_active_slots, 1);

        // Direct step checks: reserve 1 & 2 -> commit both -> pin 1 with exec -> reserve 3 evicts LRU idle 2!
        let s1 = VzSlotCoordinatorFsm::step(&initial, &VzSlotEvent::Reserve { id: 1 }).unwrap();
        assert_eq!(s1.effects, vec![VzSlotEffect::AllocatedFreeSlot]);
        let s1_c = VzSlotCoordinatorFsm::step(
            &s1.state,
            &VzSlotEvent::Commit {
                id: 1,
                is_swap_in: false,
            },
        )
        .unwrap();
        assert_eq!(s1_c.effects, vec![VzSlotEffect::NotifyWaiters]);
        assert_eq!(s1_c.state.swap_ins_total, 0);

        // Commit on unknown slot rejected by FSM, while direct table commit inserts for compat fallback.
        assert_eq!(
            VzSlotCoordinatorFsm::step(
                &s1_c.state,
                &VzSlotEvent::Commit {
                    id: 9,
                    is_swap_in: true,
                }
            ),
            Err(VzExecLeaseError::SlotEvicted)
        );
        let mut direct = VzSlotTableState::<u8>::new(2);
        direct.commit_slot(7, true);
        assert_eq!(direct.swap_ins_total, 1);
        assert_eq!(direct.active[&7].phase, VzSlotPhase::Resident);
        direct.clone_exec(&7);
        assert_eq!(direct.active[&7].in_flight_execs, 1);
        assert!(direct.release_exec(&7));
        assert!(!direct.release_exec(&99));

        // Reuse existing slot 1 refreshes seq and returns ReusedExisting.
        let reused =
            VzSlotCoordinatorFsm::step(&s1_c.state, &VzSlotEvent::Reserve { id: 1 }).unwrap();
        assert_eq!(reused.effects, vec![VzSlotEffect::ReusedExisting]);
        assert_eq!(reused.state.active[&1].phase, VzSlotPhase::Starting);
        let s1_ready = VzSlotCoordinatorFsm::step(
            &reused.state,
            &VzSlotEvent::Commit {
                id: 1,
                is_swap_in: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s1_ready.swap_ins_total, 1);

        // Reserve & commit slot 2 (newer than slot 1, so slot 1 is LRU).
        let s2 = VzSlotCoordinatorFsm::step(&s1_ready, &VzSlotEvent::Reserve { id: 2 })
            .unwrap()
            .state;
        let s2_c = VzSlotCoordinatorFsm::step(
            &s2,
            &VzSlotEvent::Commit {
                id: 2,
                is_swap_in: false,
            },
        )
        .unwrap()
        .state;

        // Pin slot 1 with an active exec so slot 2 becomes the only idle victim!
        let pinned1 = VzSlotCoordinatorFsm::step(&s2_c, &VzSlotEvent::AcquireExec { id: 1 })
            .unwrap()
            .state;
        assert_eq!(pinned1.active[&1].in_flight_execs, 1);

        // Reserve slot 3 selects victim 2 (not pinned slot 1).
        let evicting2 =
            VzSlotCoordinatorFsm::step(&pinned1, &VzSlotEvent::Reserve { id: 3 }).unwrap();
        assert_eq!(
            evicting2.effects,
            vec![VzSlotEffect::FreezeSaveStopVictim(2)]
        );
        assert_eq!(evicting2.state.active[&2].phase, VzSlotPhase::Evicting);

        // While slot 2 is Evicting, reserving slot 2 or acquiring exec on slot 2 is rejected/busy,
        // and reserving slot 3 hits WaitAllSlotsBusy.
        let busy2 =
            VzSlotCoordinatorFsm::step(&evicting2.state, &VzSlotEvent::Reserve { id: 2 }).unwrap();
        assert_eq!(busy2.effects, vec![VzSlotEffect::WaitAllSlotsBusy]);
        let busy3 =
            VzSlotCoordinatorFsm::step(&evicting2.state, &VzSlotEvent::Reserve { id: 3 }).unwrap();
        assert_eq!(busy3.effects, vec![VzSlotEffect::WaitAllSlotsBusy]);
        assert_eq!(
            VzSlotCoordinatorFsm::step(&evicting2.state, &VzSlotEvent::AcquireExec { id: 2 }),
            Err(VzExecLeaseError::SlotEvicting)
        );
        assert_eq!(
            VzSlotCoordinatorFsm::step(&evicting2.state, &VzSlotEvent::AcquireExec { id: 3 }),
            Err(VzExecLeaseError::SlotEvicted)
        );

        // Failed eviction restores slot 2 to Resident cleanly without incrementing evictions_total.
        let evict_fail = VzSlotCoordinatorFsm::step(
            &evicting2.state,
            &VzSlotEvent::FinishEviction {
                victim_id: 2,
                succeeded: false,
            },
        )
        .unwrap();
        assert_eq!(evict_fail.effects, vec![VzSlotEffect::NotifyWaiters]);
        assert_eq!(evict_fail.state.active[&2].phase, VzSlotPhase::Resident);
        assert_eq!(evict_fail.state.evictions_total, 0);

        // Successful eviction removes slot 2 and increments evictions_total.
        let evict_ok = VzSlotCoordinatorFsm::step(
            &evicting2.state,
            &VzSlotEvent::FinishEviction {
                victim_id: 2,
                succeeded: true,
            },
        )
        .unwrap();
        assert_eq!(evict_ok.effects, vec![VzSlotEffect::NotifyWaiters]);
        assert!(!evict_ok.state.active.contains_key(&2));
        assert_eq!(evict_ok.state.evictions_total, 1);

        // Releasing exec on slot 1 emits NotifyWaiters when reaching 0; Release emits NotifyWaiters.
        let rel_exec =
            VzSlotCoordinatorFsm::step(&evict_ok.state, &VzSlotEvent::ReleaseExec { id: 1 })
                .unwrap();
        assert_eq!(rel_exec.effects, vec![VzSlotEffect::NotifyWaiters]);
        let rel_slot =
            VzSlotCoordinatorFsm::step(&rel_exec.state, &VzSlotEvent::Release { id: 1 }).unwrap();
        assert_eq!(rel_slot.effects, vec![VzSlotEffect::NotifyWaiters]);
        let rel_absent =
            VzSlotCoordinatorFsm::step(&rel_slot.state, &VzSlotEvent::Release { id: 1 }).unwrap();
        assert_eq!(rel_absent.effects, Vec::new());

        // Anti-vacuity checks on both invariants.
        let mut over_cap = s2_c.clone();
        over_cap.active.insert(
            3,
            VzSlotEntry {
                phase: VzSlotPhase::Resident,
                last_used_seq: 99,
                in_flight_execs: 0,
            },
        );
        assert_eq!(
            VzSlotCoordinatorFsm::check_invariants(&over_cap),
            Err("PhysicalSlotLimitRespected")
        );

        let mut evict_busy = evicting2.state;
        evict_busy.active.get_mut(&2).unwrap().in_flight_execs = 1;
        assert_eq!(
            VzSlotCoordinatorFsm::check_invariants(&evict_busy),
            Err("NeverEvictSlotWithInFlightExec")
        );

        // Atomic finish_eviction_and_reserve covers free-slot claim, reuse, evicting-target reject, and full-table fallback.
        let mut atomic = VzSlotTableState::<u8>::new(1);
        assert_eq!(atomic.reserve_step(1), VzReserveDecision::AllocatedFreeSlot);
        atomic.commit_slot(1, false);
        assert_eq!(atomic.reserve_step(2), VzReserveDecision::EvictVictim(1));
        assert!(atomic.finish_eviction_and_reserve(&1, 2));
        assert_eq!(atomic.evictions_total, 1);
        assert!(!atomic.active.contains_key(&1));
        assert_eq!(atomic.active[&2].phase, VzSlotPhase::Starting);
        assert_eq!(atomic.active[&2].last_used_seq, atomic.next_seq);
        assert!(atomic.check_invariants().is_ok());

        // Reusing an existing non-evicting slot when victim already vanished.
        atomic.commit_slot(2, false);
        let prev_seq = atomic.active[&2].last_used_seq;
        assert!(atomic.finish_eviction_and_reserve(&99, 2));
        assert_eq!(atomic.active[&2].phase, VzSlotPhase::Starting);
        assert!(atomic.active[&2].last_used_seq > prev_seq);

        // Rejects reusing a target currently Evicting, and returns false if table stays full.
        atomic.commit_slot(2, false);
        assert_eq!(atomic.reserve_step(3), VzReserveDecision::EvictVictim(2));
        assert!(!atomic.finish_eviction_and_reserve(&99, 2));
        assert!(!atomic.finish_eviction_and_reserve(&99, 3));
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
