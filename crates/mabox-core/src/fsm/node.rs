//! Pure Sans-I/O node-agent fencing, sandbox lease phase, and Apple VZ 2-slot
//! physical VM coordinator FSM (`INV-S1`, `INV-S7`, `SandboxLifecycleFencing.tla`,
//! `ShimSupervisorAndGuestVfsBridge.tla` `VzSlotIntegrity`).
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use std::collections::BTreeMap;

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
    }
}
