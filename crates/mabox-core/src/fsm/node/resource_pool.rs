//! Pure Sans-I/O Host Resource & Network Slot Pool FSMs (`INV-S7`).
//!
//! Directly embedded by:
//! - `crates/mabox-node/src/cpu_pinning.rs` (`PhysicalCoreAllocator`) &
//!   `crates/mabox-node/src/engine_kit/resources.rs` (`EngineCpuPinPool`)
//! - `crates/mabox-node/src/gvisor.rs` (NVIDIA GPU exclusive slot allocation)
//! - `crates/mabox-node/src/tap_network.rs` (`TapSlotAllocator`)
//! - `crates/mabox-node/src/engine_kit/net_pool.rs` (`VethSlotPool`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::fsm::{PureStateMachine, StepOutcome};

// ---------------------------------------------------------------------------
// 1. Grouped Discrete Resource Pool FSM (NUMA Physical Cores & Exclusive GPUs)
// ---------------------------------------------------------------------------

/// Pure exclusive allocation over an arbitrary finite universe `universe` and
/// shared `in_use` set (used by `GVisorRuntime`'s shared GPU set).
///
/// Deduplicates `universe` deterministically, verifies at least `requested`
/// distinct free slots exist, and either marks `requested` slots as `in_use`
/// and returns `Ok(allocated)` or leaves `in_use` unchanged and returns
/// `Err(available)`.
///
/// # Errors
///
/// Returns the exact count of currently available slots when `available < requested`.
pub fn allocate_exclusive_from_pool<S: Clone + Ord>(
    universe: &[S],
    in_use: &mut BTreeSet<S>,
    requested: usize,
) -> Result<Vec<S>, usize> {
    if requested == 0 {
        return Ok(Vec::new());
    }
    let mut seen = BTreeSet::new();
    let mut free = Vec::new();
    for slot in universe {
        if seen.insert(slot) && !in_use.contains(slot) {
            free.push(slot.clone());
        }
    }
    if free.len() < requested {
        return Err(free.len());
    }
    let allocated: Vec<S> = free.into_iter().take(requested).collect();
    for slot in &allocated {
        in_use.insert(slot.clone());
    }
    Ok(allocated)
}

/// Pure Sans-I/O grouped discrete resource pool state (e.g. physical host CPU
/// cores grouped by NUMA `socket_id`).
///
/// Guarantees strict subset ownership (`in_use ⊆ slots.keys()`), zero double
/// allocation, exact free-capacity conservation, and single-group locality
/// preference when one group can satisfy an entire reservation.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GroupedResourcePoolState<S: Ord, G: Ord> {
    pub slots: BTreeMap<S, G>,
    pub in_use: BTreeSet<S>,
}

impl<S: Clone + Ord, G: Clone + Ord> GroupedResourcePoolState<S, G> {
    /// Creates a pool from deterministic `(slot, group)` pairs.
    #[must_use]
    pub fn from_entries(entries: impl IntoIterator<Item = (S, G)>) -> Self {
        Self {
            slots: entries.into_iter().collect(),
            in_use: BTreeSet::new(),
        }
    }

    /// Total discrete slots tracked in this pool.
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.slots.len()
    }

    /// Currently unallocated slots available for exclusive reservation.
    #[must_use]
    pub fn free_count(&self) -> usize {
        self.slots.len().saturating_sub(self.in_use.len())
    }

    /// Allocates `count` distinct free slots, preferring a single locality group
    /// `G` when one group has at least `count` free slots; falls back to
    /// deterministic multi-group allocation when no single group suffices.
    pub fn allocate_grouped(&mut self, count: usize) -> Option<Vec<S>> {
        if count == 0 || self.free_count() < count {
            return None;
        }
        let mut free_by_group: BTreeMap<G, Vec<S>> = BTreeMap::new();
        for (slot, group) in &self.slots {
            if !self.in_use.contains(slot) {
                free_by_group
                    .entry(group.clone())
                    .or_default()
                    .push(slot.clone());
            }
        }
        let chosen: Vec<S> = if let Some((_group, slots)) = free_by_group
            .iter()
            .find(|(_group, slots)| slots.len() >= count)
        {
            slots[..count].to_vec()
        } else {
            free_by_group
                .values()
                .flatten()
                .take(count)
                .cloned()
                .collect()
        };
        for slot in &chosen {
            self.in_use.insert(slot.clone());
        }
        Some(chosen)
    }

    /// Releases previously allocated slots back into the free pool.
    pub fn release_many(&mut self, released: &[S]) {
        for slot in released {
            self.in_use.remove(slot);
        }
    }

    /// Verifies that every allocated slot belongs to the pool universe.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.in_use.iter().any(|s| !self.slots.contains_key(s)) {
            return Err("InUseSubsetOfUniverse");
        }
        Ok(())
    }
}

/// Input events driving [`GroupedResourcePoolFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GroupedResourcePoolEvent {
    Allocate(usize),
    Release(Vec<u8>),
}

/// Pure Sans-I/O grouped discrete resource pool FSM.
pub struct GroupedResourcePoolFsm;

impl PureStateMachine for GroupedResourcePoolFsm {
    type State = GroupedResourcePoolState<u8, u8>;
    type Event = GroupedResourcePoolEvent;
    type Effect = Vec<u8>;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let effects = match event {
            GroupedResourcePoolEvent::Allocate(count) => match next.allocate_grouped(*count) {
                Some(slots) => vec![slots],
                None => return Err(()),
            },
            GroupedResourcePoolEvent::Release(slots) => {
                next.release_many(slots);
                Vec::new()
            }
        };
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
// 2. Bounded Network Slot Pool FSM (`TapSlotAllocator` & `VethSlotPool`)
// ---------------------------------------------------------------------------

/// Exclusive lifecycle phase of one bounded `/30` host network slot (`1..=max_slots`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NetworkSlotPhase {
    /// Background pre-warmer is creating the Linux `netns`/`veth` pair.
    Provisioning,
    /// Pre-warmed and waiting in `ready` FIFO queue for O(1) acquire.
    Ready,
    /// Exclusively leased to a live sandbox or Track A reattached container.
    InUse,
    /// Released by a sandbox and queued in `recycle` FIFO for async reset.
    QueuedRecycle,
    /// Popped by background worker and currently executing async reset.
    /// Remains owned in `slots` so no concurrent cold allocation can double-allocate it.
    Recycling,
}

/// Pure Sans-I/O bounded network slot pool state (`1..=max_slots`) embedded by
/// `TapSlotAllocator` (`mabox-node/src/tap_network.rs`) and `VethSlotPool`
/// (`mabox-node/src/engine_kit/net_pool.rs`).
///
/// Guarantees by construction:
/// 1. Every tracked slot is strictly within `1..=max_slots`.
/// 2. Every tracked slot has exactly one [`NetworkSlotPhase`] (a slot can NEVER
///    be simultaneously `InUse` and `Ready`, or reallocated while `Recycling`).
/// 3. `ready` and `recycle` queues stay in exact duplicate-free bijection with
///    `NetworkSlotPhase::Ready` and `NetworkSlotPhase::QueuedRecycle` entries.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NetworkSlotPoolState {
    pub max_slots: u32,
    pub slots: BTreeMap<u32, NetworkSlotPhase>,
    pub ready: VecDeque<u32>,
    pub recycle: VecDeque<u32>,
    pub next_hint: u32,
    pub shutdown: bool,
}

impl NetworkSlotPoolState {
    /// Creates an empty network slot pool over `1..=max_slots`.
    #[must_use]
    pub const fn new(max_slots: u32) -> Self {
        Self {
            max_slots,
            slots: BTreeMap::new(),
            ready: VecDeque::new(),
            recycle: VecDeque::new(),
            next_hint: 1,
            shutdown: false,
        }
    }

    /// Returns every slot ID currently owned in ANY active phase (`InUse`,
    /// `Ready`, `QueuedRecycle`, `Provisioning`, or `Recycling`) so orphan
    /// reclaim never deletes live or mid-reset host interfaces.
    #[must_use]
    pub fn active_slot_ids(&self) -> BTreeSet<u32> {
        self.slots.keys().copied().collect()
    }

    /// Returns the number of slots currently leased (`NetworkSlotPhase::InUse`).
    #[must_use]
    pub fn in_use_count(&self) -> usize {
        self.slots
            .values()
            .filter(|&&phase| phase == NetworkSlotPhase::InUse)
            .count()
    }

    /// Returns the number of pre-warmed slots ready for O(1) acquire.
    #[must_use]
    pub fn ready_count(&self) -> usize {
        self.ready.len()
    }

    /// Returns the number of released slots queued for async recycle.
    #[must_use]
    pub fn pending_recycle_count(&self) -> usize {
        self.recycle.len()
    }

    fn remove_from_ready(&mut self, slot: u32) {
        if let Some(pos) = self.ready.iter().position(|&s| s == slot) {
            self.ready.remove(pos);
        }
    }

    fn remove_from_recycle(&mut self, slot: u32) {
        if let Some(pos) = self.recycle.iter().position(|&s| s == slot) {
            self.recycle.remove(pos);
        }
    }

    fn find_free_slot<F: FnMut(u32) -> bool>(&mut self, mut is_external_busy: F) -> Option<u32> {
        if self.slots.len() >= self.max_slots as usize {
            return None;
        }
        let mut candidate = self.next_hint.clamp(1, self.max_slots);
        for _ in 0..self.max_slots {
            if !self.slots.contains_key(&candidate) && !is_external_busy(candidate) {
                self.next_hint = if candidate >= self.max_slots {
                    1
                } else {
                    candidate + 1
                };
                return Some(candidate);
            }
            candidate = if candidate >= self.max_slots {
                1
            } else {
                candidate + 1
            };
        }
        None
    }

    /// Reserves an already-live slot discovered during Track A reattach so
    /// future allocations never collide with it. Returns `false` if out of
    /// bounds or already `InUse`.
    pub fn reserve_reattached(&mut self, slot: u32) -> bool {
        if slot == 0 || slot > self.max_slots {
            return false;
        }
        if self.slots.get(&slot) == Some(&NetworkSlotPhase::InUse) {
            return false;
        }
        self.remove_from_ready(slot);
        self.remove_from_recycle(slot);
        self.slots.insert(slot, NetworkSlotPhase::InUse);
        true
    }

    /// Pops the oldest pre-warmed slot from `ready` and marks it `InUse`.
    pub fn pop_ready_for_use(&mut self) -> Option<u32> {
        let slot = self.ready.pop_front()?;
        self.slots.insert(slot, NetworkSlotPhase::InUse);
        Some(slot)
    }

    /// Allocates the next free slot starting from `next_hint`, skipping any
    /// slot currently busy externally (e.g. existing Linux host TAP device),
    /// and marks it `InUse`.
    pub fn allocate_cold_skipping<F: FnMut(u32) -> bool>(
        &mut self,
        is_external_busy: F,
    ) -> Option<u32> {
        let slot = self.find_free_slot(is_external_busy)?;
        self.slots.insert(slot, NetworkSlotPhase::InUse);
        Some(slot)
    }

    /// Immediately frees an `InUse` slot without recycling (used by
    /// `TapSlotAllocator::release`, unhealthy ready-slot discard, or failed
    /// cold provisioning rollback).
    pub fn release_direct(&mut self, slot: u32) -> bool {
        if self.slots.get(&slot) == Some(&NetworkSlotPhase::InUse) {
            self.slots.remove(&slot);
            true
        } else {
            false
        }
    }

    /// Releases an `InUse` slot either into the async recycle queue (returning
    /// `true` when `keep_for_pool && !shutdown`) or directly to `Free`
    /// (returning `false`, indicating the caller should tear it down).
    pub fn release_to_recycle(&mut self, slot: u32, keep_for_pool: bool) -> bool {
        if self.slots.get(&slot) != Some(&NetworkSlotPhase::InUse) {
            return false;
        }
        if keep_for_pool && !self.shutdown {
            self.slots.insert(slot, NetworkSlotPhase::QueuedRecycle);
            self.recycle.push_back(slot);
            true
        } else {
            self.slots.remove(&slot);
            false
        }
    }

    /// Claims one slot from `recycle` for off-lock reset, transitioning it to
    /// `Recycling` so no concurrent allocation can steal or double-allocate it.
    pub fn begin_recycle(&mut self) -> Option<u32> {
        let slot = self.recycle.pop_front()?;
        self.slots.insert(slot, NetworkSlotPhase::Recycling);
        Some(slot)
    }

    /// Completes an off-lock recycle attempt. Returns `true` iff the slot
    /// transitioned cleanly into `Ready`; returns `false` if the slot was
    /// reclaimed/dropped (caller should tear down if not stolen by reattach).
    pub fn finish_recycle(&mut self, slot: u32, reset_ok: bool, below_target: bool) -> bool {
        if self.slots.get(&slot) != Some(&NetworkSlotPhase::Recycling) {
            return false;
        }
        if reset_ok && below_target && !self.shutdown {
            self.slots.insert(slot, NetworkSlotPhase::Ready);
            self.ready.push_back(slot);
            true
        } else {
            self.slots.remove(&slot);
            false
        }
    }

    /// Returns `true` iff the pool is running, below `target` ready slots, AND
    /// still has at least one free slot below `max_slots` for pre-warming (`INV-S41`).
    #[must_use]
    pub fn has_prewarm_capacity(&self, target: usize) -> bool {
        !self.shutdown && self.ready.len() < target && self.slots.len() < self.max_slots as usize
    }

    /// Returns `true` iff the background pool worker should park on `cv.wait`
    /// rather than spin (no pending recycles AND either ready target met OR pool
    /// exhausted at `max_slots`) (`INV-S41`, `INV-L28`, Issue #145).
    #[must_use]
    pub fn worker_should_wait(&self, prewarm_target: usize) -> bool {
        !self.shutdown && self.recycle.is_empty() && !self.has_prewarm_capacity(prewarm_target)
    }

    /// Reserves a fresh slot in `Provisioning` phase for background pre-warming
    /// when `ready.len() < target` and the pool is not shut down.
    pub fn begin_prewarm(&mut self, target: usize) -> Option<u32> {
        if self.shutdown || self.ready.len() >= target {
            return None;
        }
        let slot = self.find_free_slot(|_| false)?;
        self.slots.insert(slot, NetworkSlotPhase::Provisioning);
        Some(slot)
    }

    /// Completes an off-lock pre-warm attempt. Returns `true` iff the slot
    /// entered `Ready`; returns `false` if it was dropped or shut down.
    pub fn finish_prewarm(&mut self, slot: u32, provision_ok: bool) -> bool {
        if self.slots.get(&slot) != Some(&NetworkSlotPhase::Provisioning) {
            return false;
        }
        if provision_ok && !self.shutdown {
            self.slots.insert(slot, NetworkSlotPhase::Ready);
            self.ready.push_back(slot);
            true
        } else {
            self.slots.remove(&slot);
            false
        }
    }

    /// Transitions the pool to `shutdown`, draining all idle `Ready` and
    /// `QueuedRecycle` slots for host teardown while leaving `InUse` slots
    /// untouched for Track A zero-pause upgrade handover.
    pub fn shutdown_drain_idle(&mut self) -> Vec<u32> {
        self.shutdown = true;
        let mut idle = Vec::with_capacity(self.ready.len() + self.recycle.len());
        while let Some(slot) = self.ready.pop_front() {
            self.slots.remove(&slot);
            idle.push(slot);
        }
        while let Some(slot) = self.recycle.pop_front() {
            self.slots.remove(&slot);
            idle.push(slot);
        }
        idle
    }

    /// Verifies slot bounds and exact phase-to-queue bijections.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        for &slot in self.slots.keys() {
            if slot == 0 || slot > self.max_slots {
                return Err("SlotBoundsRespected");
            }
        }
        let ready_phase_count = self
            .slots
            .values()
            .filter(|&&p| p == NetworkSlotPhase::Ready)
            .count();
        let ready_unique: BTreeSet<u32> = self.ready.iter().copied().collect();
        if ready_unique.len() != self.ready.len()
            || self.ready.len() != ready_phase_count
            || !self
                .ready
                .iter()
                .all(|s| self.slots.get(s) == Some(&NetworkSlotPhase::Ready))
        {
            return Err("ReadyQueueBijection");
        }
        let recycle_phase_count = self
            .slots
            .values()
            .filter(|&&p| p == NetworkSlotPhase::QueuedRecycle)
            .count();
        let recycle_unique: BTreeSet<u32> = self.recycle.iter().copied().collect();
        if recycle_unique.len() != self.recycle.len()
            || self.recycle.len() != recycle_phase_count
            || !self
                .recycle
                .iter()
                .all(|s| self.slots.get(s) == Some(&NetworkSlotPhase::QueuedRecycle))
        {
            return Err("RecycleQueueBijection");
        }
        Ok(())
    }
}

/// Input events driving [`NetworkSlotPoolFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NetworkSlotPoolEvent {
    ReserveReattached(u32),
    PopReady,
    AllocateCold,
    ReleaseDirect(u32),
    ReleaseToRecycle {
        slot: u32,
        keep_for_pool: bool,
    },
    BeginRecycle,
    FinishRecycle {
        slot: u32,
        ok: bool,
        below_target: bool,
    },
    BeginPrewarm {
        target: usize,
    },
    FinishPrewarm {
        slot: u32,
        ok: bool,
    },
    Shutdown,
}

/// Declarative side-effects emitted by [`NetworkSlotPoolFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkSlotPoolEffect {
    SlotAllocated(Option<u32>),
    Reserved(bool),
    QueuedForRecycle(bool),
    KeptInReady(bool),
    TeardownIdle(Vec<u32>),
}

/// Pure Sans-I/O bounded network slot pool FSM (`INV-S7`).
pub struct NetworkSlotPoolFsm;

impl PureStateMachine for NetworkSlotPoolFsm {
    type State = NetworkSlotPoolState;
    type Event = NetworkSlotPoolEvent;
    type Effect = NetworkSlotPoolEffect;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let effect = match *event {
            NetworkSlotPoolEvent::ReserveReattached(slot) => {
                NetworkSlotPoolEffect::Reserved(next.reserve_reattached(slot))
            }
            NetworkSlotPoolEvent::PopReady => {
                NetworkSlotPoolEffect::SlotAllocated(next.pop_ready_for_use())
            }
            NetworkSlotPoolEvent::AllocateCold => {
                NetworkSlotPoolEffect::SlotAllocated(next.allocate_cold_skipping(|_| false))
            }
            NetworkSlotPoolEvent::ReleaseDirect(slot) => {
                NetworkSlotPoolEffect::Reserved(next.release_direct(slot))
            }
            NetworkSlotPoolEvent::ReleaseToRecycle {
                slot,
                keep_for_pool,
            } => NetworkSlotPoolEffect::QueuedForRecycle(
                next.release_to_recycle(slot, keep_for_pool),
            ),
            NetworkSlotPoolEvent::BeginRecycle => {
                NetworkSlotPoolEffect::SlotAllocated(next.begin_recycle())
            }
            NetworkSlotPoolEvent::FinishRecycle {
                slot,
                ok,
                below_target,
            } => NetworkSlotPoolEffect::KeptInReady(next.finish_recycle(slot, ok, below_target)),
            NetworkSlotPoolEvent::BeginPrewarm { target } => {
                NetworkSlotPoolEffect::SlotAllocated(next.begin_prewarm(target))
            }
            NetworkSlotPoolEvent::FinishPrewarm { slot, ok } => {
                NetworkSlotPoolEffect::KeptInReady(next.finish_prewarm(slot, ok))
            }
            NetworkSlotPoolEvent::Shutdown => {
                NetworkSlotPoolEffect::TeardownIdle(next.shutdown_drain_idle())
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

// ---------------------------------------------------------------------------
// 3. Pooled TAP Slot Cross-Tenant Security Sanitization FSM (`TapSlotPool`)
// ---------------------------------------------------------------------------

/// Explicit cross-tenant firewall & egress-fence sanitization phase of one
/// pooled L2/L3 TAP/veth slot (`crates/mabox-node/src/tap_network.rs::PooledSlot`).
///
/// Guarantees by construction that NO slot with residual custom tenant
/// `nftables` rules or active egress fencing can ever enter `CleanReady`
/// (`reused_slots`) for another tenant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TapSlotSecurityPhase {
    /// Clean default anti-SSRF ruleset, host interface UP; safe for `new_slots` or `reused_slots`.
    #[default]
    CleanReady,
    /// Exclusively leased to a live sandbox with explicit dirty-bit tracking.
    InUse { custom_firewall: bool, fenced: bool },
    /// Released / failed-acquire / unknown-origin reattached slot queued for
    /// teardown sanitization. Cannot return to `CleanReady` until every
    /// required kernel reset succeeds.
    PendingSanitize {
        needs_firewall_reset: bool,
        needs_unfence: bool,
    },
    /// Permanently destroyed (failed sanitization, unhealthy kernel device, or
    /// capacity/shutdown drop). Absorbing terminal state.
    Destroyed,
}

impl TapSlotSecurityPhase {
    /// Conservative sanitization posture for a released slot of unknown origin
    /// (e.g. Track A reattached slot): forces BOTH firewall reset AND unfence.
    #[must_use]
    pub const fn unknown_origin_release() -> Self {
        Self::PendingSanitize {
            needs_firewall_reset: true,
            needs_unfence: true,
        }
    }

    /// Returns `true` iff this slot is sanitized and eligible to reside in `new_slots`/`reused_slots`.
    #[must_use]
    pub const fn is_clean_ready(self) -> bool {
        matches!(self, Self::CleanReady)
    }

    /// Returns `true` iff teardown must reset custom `nftables` rules back to default anti-SSRF.
    #[must_use]
    pub const fn needs_firewall_reset(self) -> bool {
        matches!(
            self,
            Self::PendingSanitize {
                needs_firewall_reset: true,
                ..
            }
        )
    }

    /// Returns `true` iff teardown must bring a fenced host interface back `UP`.
    #[must_use]
    pub const fn needs_unfence(self) -> bool {
        matches!(
            self,
            Self::PendingSanitize {
                needs_unfence: true,
                ..
            }
        )
    }

    /// Transitions a `CleanReady` slot to `InUse` upon acquisition.
    /// Returns `false` if the slot was not `CleanReady`.
    pub const fn begin_acquire(&mut self) -> bool {
        if matches!(*self, Self::CleanReady) {
            *self = Self::InUse {
                custom_firewall: false,
                fenced: false,
            };
            true
        } else {
            false
        }
    }

    /// Records that a non-default tenant firewall ruleset was installed on an `InUse` slot.
    pub const fn mark_custom_firewall(&mut self) {
        if let Self::InUse {
            custom_firewall, ..
        } = self
        {
            *custom_firewall = true;
        }
    }

    /// Records that an `InUse` slot has been egress-fenced (`DOWN` + conntrack flush;
    /// legacy non-`netns` slots also install a drop ruleset requiring firewall reset).
    pub const fn mark_fenced(&mut self, uses_netns_host_table: bool) {
        if let Self::InUse {
            custom_firewall,
            fenced,
        } = self
        {
            *fenced = true;
            if !uses_netns_host_table {
                *custom_firewall = true;
            }
        }
    }

    /// Records that a live same-node `resume` unfenced the `InUse` slot and
    /// restored either default or custom firewall rules.
    pub const fn mark_unfenced(&mut self, custom_firewall_applied: bool) {
        if let Self::InUse {
            custom_firewall,
            fenced,
        } = self
        {
            *fenced = false;
            *custom_firewall = custom_firewall_applied;
        }
    }

    /// Transitions a released or failed-acquire slot into `PendingSanitize`,
    /// preserving any dirty firewall/fence bits that teardown must clear.
    pub const fn release_for_sanitize(&mut self) {
        *self = match *self {
            Self::CleanReady => Self::PendingSanitize {
                needs_firewall_reset: false,
                needs_unfence: false,
            },
            Self::InUse {
                custom_firewall,
                fenced,
            } => Self::PendingSanitize {
                needs_firewall_reset: custom_firewall,
                needs_unfence: fenced,
            },
            Self::PendingSanitize {
                needs_firewall_reset,
                needs_unfence,
            } => Self::PendingSanitize {
                needs_firewall_reset,
                needs_unfence,
            },
            Self::Destroyed => Self::Destroyed,
        };
    }

    /// Clears `needs_firewall_reset` ONLY when the kernel firewall reset succeeded (`ok == true`).
    /// On failure (`ok == false`), the dirty bit stays `true` so recycling is strictly forbidden.
    pub const fn complete_firewall_reset(&mut self, ok: bool) {
        if ok
            && let Self::PendingSanitize {
                needs_firewall_reset,
                ..
            } = self
        {
            *needs_firewall_reset = false;
        }
    }

    /// Clears `needs_unfence` ONLY when bringing the host interface `UP` succeeded (`ok == true`).
    /// On failure (`ok == false`), the dirty bit stays `true` so recycling is strictly forbidden.
    pub const fn complete_unfence(&mut self, ok: bool) {
        if ok && let Self::PendingSanitize { needs_unfence, .. } = self {
            *needs_unfence = false;
        }
    }

    /// Finalizes teardown sanitization: returns `true` and transitions to
    /// `CleanReady` IFF all dirty bits have been confirmed cleared, kernel
    /// health passed, and pool capacity allows recycling; otherwise transitions
    /// to absorbing `Destroyed` and returns `false`.
    #[must_use]
    pub const fn finish_sanitize(
        &mut self,
        kernel_healthy: bool,
        can_recycle_into_pool: bool,
    ) -> bool {
        if matches!(
            *self,
            Self::PendingSanitize {
                needs_firewall_reset: false,
                needs_unfence: false,
            }
        ) && kernel_healthy
            && can_recycle_into_pool
        {
            *self = Self::CleanReady;
            true
        } else {
            *self = Self::Destroyed;
            false
        }
    }
}

/// Input events driving [`TapSlotSecurityFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TapSlotSecurityEvent {
    BeginAcquire,
    MarkCustomFirewall,
    MarkFenced {
        uses_netns_host_table: bool,
    },
    MarkUnfenced {
        custom_firewall: bool,
    },
    ReleaseForSanitize,
    CompleteFirewallReset {
        ok: bool,
    },
    CompleteUnfence {
        ok: bool,
    },
    FinishSanitize {
        kernel_healthy: bool,
        can_recycle_into_pool: bool,
    },
}

/// Pure Sans-I/O cross-tenant TAP slot sanitization FSM (`INV-S7`, `INV-SEC1`).
pub struct TapSlotSecurityFsm;

impl PureStateMachine for TapSlotSecurityFsm {
    type State = TapSlotSecurityPhase;
    type Event = TapSlotSecurityEvent;
    type Effect = bool;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            TapSlotSecurityEvent::BeginAcquire => {
                effects.push(next.begin_acquire());
            }
            TapSlotSecurityEvent::MarkCustomFirewall => next.mark_custom_firewall(),
            TapSlotSecurityEvent::MarkFenced {
                uses_netns_host_table,
            } => next.mark_fenced(uses_netns_host_table),
            TapSlotSecurityEvent::MarkUnfenced { custom_firewall } => {
                next.mark_unfenced(custom_firewall);
            }
            TapSlotSecurityEvent::ReleaseForSanitize => next.release_for_sanitize(),
            TapSlotSecurityEvent::CompleteFirewallReset { ok } => next.complete_firewall_reset(ok),
            TapSlotSecurityEvent::CompleteUnfence { ok } => next.complete_unfence(ok),
            TapSlotSecurityEvent::FinishSanitize {
                kernel_healthy,
                can_recycle_into_pool,
            } => {
                effects.push(next.finish_sanitize(kernel_healthy, can_recycle_into_pool));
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
    fn grouped_resource_pool_fsm_exhaustive_bfs_and_exclusive_gpu_allocation() {
        // Exhaustive BFS over a 2-socket, 4-core grouped pool.
        let init = GroupedResourcePoolState::from_entries([(0, 0), (1, 0), (2, 1), (3, 1)]);
        let report = bfs_verify::<GroupedResourcePoolFsm, _>(
            init.clone(),
            |s| {
                let mut evs = vec![
                    GroupedResourcePoolEvent::Allocate(0),
                    GroupedResourcePoolEvent::Allocate(1),
                    GroupedResourcePoolEvent::Allocate(2),
                    GroupedResourcePoolEvent::Allocate(3),
                ];
                for &slot in &s.in_use {
                    evs.push(GroupedResourcePoolEvent::Release(vec![slot]));
                }
                evs
            },
            256,
        )
        .expect("GroupedResourcePoolFsm must preserve subset & capacity invariants");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 16);

        // Single-group NUMA preference + cross-group fallback + release.
        let mut pool = init;
        assert_eq!(pool.total_count(), 4);
        assert_eq!(pool.free_count(), 4);
        assert_eq!(pool.allocate_grouped(0), None);
        assert_eq!(pool.allocate_grouped(5), None);

        // Take 1 core from socket 0 -> socket 0 has 1 left, socket 1 has 2 left.
        let c0 = pool.allocate_grouped(1).expect("alloc 1");
        assert_eq!(c0, vec![0]);
        assert_eq!(pool.free_count(), 3);
        // Requesting 2 cores MUST prefer socket 1 ([2, 3]) instead of splitting sockets!
        let c1 = pool.allocate_grouped(2).expect("alloc 2 same socket");
        assert_eq!(c1, vec![2, 3]);
        assert_eq!(pool.free_count(), 1);
        // Release core 2 so socket 0 has [1] and socket 1 has [2]; allocating 2 combines across sockets.
        pool.release_many(&[2]);
        let cross = pool.allocate_grouped(2).expect("alloc 2 cross-socket");
        assert_eq!(cross, vec![1, 2]);
        assert_eq!(pool.free_count(), 0);
        assert!(pool.check_invariants().is_ok());

        // Anti-vacuity invariant check via GroupedResourcePoolFsm.
        let mut bad = pool;
        bad.in_use.insert(99);
        assert_eq!(
            GroupedResourcePoolFsm::check_invariants(&bad),
            Err("InUseSubsetOfUniverse")
        );

        // Direct GroupedResourcePoolFsm::step checks.
        let step_ok = GroupedResourcePoolFsm::step(
            &GroupedResourcePoolState::from_entries([(0, 0), (1, 0)]),
            &GroupedResourcePoolEvent::Allocate(2),
        )
        .unwrap();
        assert_eq!(step_ok.effects, vec![vec![0, 1]]);
        let step_rel = GroupedResourcePoolFsm::step(
            &step_ok.state,
            &GroupedResourcePoolEvent::Release(vec![0]),
        )
        .unwrap();
        assert_eq!(step_rel.state.free_count(), 1);

        // Exclusive GPU pool helper: deduplicates universe, exact shortage reporting, zero request.
        let universe = vec![
            "gpu0".to_owned(),
            "gpu0".to_owned(),
            "gpu1".to_owned(),
            "gpu2".to_owned(),
        ];
        let mut gpu_in_use = BTreeSet::new();
        assert_eq!(
            allocate_exclusive_from_pool(&universe, &mut gpu_in_use, 0),
            Ok(Vec::new())
        );
        assert_eq!(
            allocate_exclusive_from_pool(&universe, &mut gpu_in_use, 2),
            Ok(vec!["gpu0".to_owned(), "gpu1".to_owned()])
        );
        assert_eq!(
            allocate_exclusive_from_pool(&universe, &mut gpu_in_use, 2),
            Err(1)
        );
        assert_eq!(
            allocate_exclusive_from_pool(&universe, &mut gpu_in_use, 1),
            Ok(vec!["gpu2".to_owned()])
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn network_slot_pool_fsm_exhaustive_bfs_and_recycling_disjointness() {
        // Exhaustive BFS over 2-slot network pool exercising prewarm, cold alloc,
        // pop ready, release->recycle, mid-recycle reattach, and shutdown!
        let report = bfs_verify::<NetworkSlotPoolFsm, _>(
            NetworkSlotPoolState::new(2),
            |s| {
                let mut evs = vec![
                    NetworkSlotPoolEvent::PopReady,
                    NetworkSlotPoolEvent::AllocateCold,
                    NetworkSlotPoolEvent::BeginRecycle,
                    NetworkSlotPoolEvent::BeginPrewarm { target: 2 },
                    NetworkSlotPoolEvent::Shutdown,
                ];
                for slot in 1..=2 {
                    evs.push(NetworkSlotPoolEvent::ReserveReattached(slot));
                    evs.push(NetworkSlotPoolEvent::ReleaseDirect(slot));
                    evs.push(NetworkSlotPoolEvent::ReleaseToRecycle {
                        slot,
                        keep_for_pool: true,
                    });
                    evs.push(NetworkSlotPoolEvent::ReleaseToRecycle {
                        slot,
                        keep_for_pool: false,
                    });
                    evs.push(NetworkSlotPoolEvent::FinishRecycle {
                        slot,
                        ok: true,
                        below_target: true,
                    });
                    evs.push(NetworkSlotPoolEvent::FinishRecycle {
                        slot,
                        ok: false,
                        below_target: true,
                    });
                    evs.push(NetworkSlotPoolEvent::FinishPrewarm { slot, ok: true });
                    evs.push(NetworkSlotPoolEvent::FinishPrewarm { slot, ok: false });
                }
                if s.shutdown {
                    evs.retain(|e| !matches!(e, NetworkSlotPoolEvent::Shutdown));
                }
                evs
            },
            3_000,
        )
        .expect("NetworkSlotPoolFsm must uphold slot bounds and disjoint phase bijections");
        assert!(!report.truncated);
        assert!(report.states_explored >= 40);

        // Zero-slot pool fails closed on allocation and reattach.
        let mut zero = NetworkSlotPoolState::new(0);
        assert_eq!(zero.allocate_cold_skipping(|_| false), None);
        assert!(!zero.reserve_reattached(1));

        // Regression proof for Bug #16: slot in `Recycling` is NEVER double-allocated
        // by `allocate_cold_skipping` and remains in `active_slot_ids()`.
        let mut pool = NetworkSlotPoolState::new(2);
        assert!(!pool.reserve_reattached(0));
        assert!(!pool.reserve_reattached(3));
        assert_eq!(pool.allocate_cold_skipping(|s| s == 1), Some(2));
        // Circular wrap of next_hint: slot 2 wrapped hint back to 1.
        assert_eq!(pool.next_hint, 1);
        assert_eq!(pool.in_use_count(), 1);
        assert_eq!(pool.pending_recycle_count(), 0);
        assert!(pool.release_to_recycle(2, true));
        assert_eq!(pool.pending_recycle_count(), 1);
        assert_eq!(pool.begin_recycle(), Some(2));
        assert_eq!(pool.pending_recycle_count(), 0);
        // Slot 2 is now Recycling: active_slot_ids MUST still include 2, and cold alloc MUST pick 1!
        assert!(pool.active_slot_ids().contains(&2));
        assert_eq!(pool.allocate_cold_skipping(|_| false), Some(1));
        // Now all 2 slots are occupied (1=InUse, 2=Recycling): another cold alloc returns None!
        assert_eq!(pool.allocate_cold_skipping(|_| false), None);

        // If Track A reattach claims slot 2 while Recycling, finish_recycle MUST NOT push it to ready!
        assert!(pool.reserve_reattached(2));
        assert!(!pool.reserve_reattached(2));
        assert!(!pool.finish_recycle(2, true, true));
        assert_eq!(pool.ready_count(), 0);
        assert_eq!(pool.in_use_count(), 2);

        // Release slot 2 without pooling -> Free; prewarm slot 2 -> Ready; pop ready -> InUse.
        assert!(!pool.release_to_recycle(2, false));
        assert!(!pool.release_to_recycle(2, true));
        assert_eq!(pool.begin_prewarm(0), None);
        assert_eq!(pool.begin_prewarm(1), Some(2));
        assert!(pool.finish_prewarm(2, true));
        assert!(!pool.finish_prewarm(2, true));
        assert_eq!(pool.ready_count(), 1);
        // Reattach removes from ready cleanly.
        assert!(pool.reserve_reattached(2));
        assert_eq!(pool.ready_count(), 0);
        // Release slot 2 -> recycle -> begin_recycle -> finish_recycle(ok=true, below_target=true) -> Ready.
        assert!(pool.release_to_recycle(2, true));
        assert_eq!(pool.begin_recycle(), Some(2));
        assert!(pool.finish_recycle(2, true, true));
        assert_eq!(pool.pop_ready_for_use(), Some(2));
        // Release direct frees InUse slot and returns false on absent/non-InUse slot.
        assert!(pool.release_direct(2));
        assert!(!pool.release_direct(2));

        // Prewarm fail frees slot; recycle over-target frees slot.
        assert_eq!(pool.begin_prewarm(1), Some(2));
        assert!(!pool.finish_prewarm(2, false));
        assert!(!pool.active_slot_ids().contains(&2));
        assert_eq!(pool.allocate_cold_skipping(|_| false), Some(2));
        assert!(pool.release_to_recycle(2, true));
        assert_eq!(pool.begin_recycle(), Some(2));
        assert!(!pool.finish_recycle(2, true, false));
        assert!(!pool.active_slot_ids().contains(&2));

        // Shutdown drains Ready + QueuedRecycle while preserving InUse (slot 1).
        assert_eq!(pool.begin_prewarm(1), Some(2));
        assert!(pool.finish_prewarm(2, true));
        let drained = pool.shutdown_drain_idle();
        assert_eq!(drained, vec![2]);
        assert!(pool.shutdown);
        assert_eq!(pool.in_use_count(), 1);
        assert_eq!(pool.begin_prewarm(2), None);
        // After shutdown, releasing InUse slot 1 returns false (do not recycle).
        assert!(!pool.release_to_recycle(1, true));
        assert!(pool.check_invariants().is_ok());

        // Shutdown draining QueuedRecycle slot as well.
        let mut pool2 = NetworkSlotPoolState::new(2);
        assert_eq!(pool2.allocate_cold_skipping(|_| false), Some(1));
        assert!(pool2.release_to_recycle(1, true));
        assert_eq!(pool2.shutdown_drain_idle(), vec![1]);
        assert!(pool2.active_slot_ids().is_empty());

        // Zero-capacity pool rejects cold alloc; 3-slot pool verifies sequential hint advance (+1).
        let mut zero_pool = NetworkSlotPoolState::new(0);
        assert_eq!(zero_pool.allocate_cold_skipping(|_| false), None);
        let mut three_pool = NetworkSlotPoolState::new(3);
        assert_eq!(three_pool.allocate_cold_skipping(|_| false), Some(1));
        assert_eq!(three_pool.next_hint, 2);
        assert_eq!(three_pool.allocate_cold_skipping(|_| false), Some(2));
        assert_eq!(three_pool.next_hint, 3);
        assert_eq!(three_pool.allocate_cold_skipping(|_| false), Some(3));
        assert_eq!(three_pool.next_hint, 1);

        // Anti-vacuity checks on all NetworkSlotPoolFsm invariants & disjunction branches.
        let mut bad_bounds = NetworkSlotPoolState::new(2);
        bad_bounds.slots.insert(3, NetworkSlotPhase::InUse);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_bounds),
            Err("SlotBoundsRespected")
        );

        let mut bad_zero = NetworkSlotPoolState::new(2);
        bad_zero.slots.insert(0, NetworkSlotPhase::InUse);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_zero),
            Err("SlotBoundsRespected")
        );

        // ReadyQueueBijection: isolate duplicate, length mismatch, and wrong-phase member.
        let mut bad_ready_dup = NetworkSlotPoolState::new(2);
        bad_ready_dup.slots.insert(1, NetworkSlotPhase::Ready);
        bad_ready_dup.slots.insert(2, NetworkSlotPhase::Ready);
        bad_ready_dup.ready.push_back(1);
        bad_ready_dup.ready.push_back(1);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_ready_dup),
            Err("ReadyQueueBijection")
        );

        let mut bad_ready_len = NetworkSlotPoolState::new(2);
        bad_ready_len.slots.insert(1, NetworkSlotPhase::Ready);
        bad_ready_len.slots.insert(2, NetworkSlotPhase::Ready);
        bad_ready_len.ready.push_back(1);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_ready_len),
            Err("ReadyQueueBijection")
        );

        let mut bad_ready_phase = NetworkSlotPoolState::new(2);
        bad_ready_phase.slots.insert(1, NetworkSlotPhase::InUse);
        bad_ready_phase.slots.insert(2, NetworkSlotPhase::Ready);
        bad_ready_phase.ready.push_back(1);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_ready_phase),
            Err("ReadyQueueBijection")
        );

        // RecycleQueueBijection: isolate duplicate, length mismatch, and wrong-phase member.
        let mut bad_rec_dup = NetworkSlotPoolState::new(2);
        bad_rec_dup.slots.insert(1, NetworkSlotPhase::QueuedRecycle);
        bad_rec_dup.slots.insert(2, NetworkSlotPhase::QueuedRecycle);
        bad_rec_dup.recycle.push_back(1);
        bad_rec_dup.recycle.push_back(1);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_rec_dup),
            Err("RecycleQueueBijection")
        );

        let mut bad_rec_len = NetworkSlotPoolState::new(2);
        bad_rec_len.slots.insert(1, NetworkSlotPhase::QueuedRecycle);
        bad_rec_len.slots.insert(2, NetworkSlotPhase::QueuedRecycle);
        bad_rec_len.recycle.push_back(1);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_rec_len),
            Err("RecycleQueueBijection")
        );

        let mut bad_rec_phase = NetworkSlotPoolState::new(2);
        bad_rec_phase.slots.insert(1, NetworkSlotPhase::InUse);
        bad_rec_phase
            .slots
            .insert(2, NetworkSlotPhase::QueuedRecycle);
        bad_rec_phase.recycle.push_back(1);
        assert_eq!(
            NetworkSlotPoolFsm::check_invariants(&bad_rec_phase),
            Err("RecycleQueueBijection")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tap_slot_security_fsm_exhaustive_bfs_and_zero_cross_tenant_residue() {
        let report = bfs_verify::<TapSlotSecurityFsm, _>(
            TapSlotSecurityPhase::CleanReady,
            |_| {
                vec![
                    TapSlotSecurityEvent::BeginAcquire,
                    TapSlotSecurityEvent::MarkCustomFirewall,
                    TapSlotSecurityEvent::MarkFenced {
                        uses_netns_host_table: true,
                    },
                    TapSlotSecurityEvent::MarkFenced {
                        uses_netns_host_table: false,
                    },
                    TapSlotSecurityEvent::MarkUnfenced {
                        custom_firewall: false,
                    },
                    TapSlotSecurityEvent::MarkUnfenced {
                        custom_firewall: true,
                    },
                    TapSlotSecurityEvent::ReleaseForSanitize,
                    TapSlotSecurityEvent::CompleteFirewallReset { ok: false },
                    TapSlotSecurityEvent::CompleteFirewallReset { ok: true },
                    TapSlotSecurityEvent::CompleteUnfence { ok: false },
                    TapSlotSecurityEvent::CompleteUnfence { ok: true },
                    TapSlotSecurityEvent::FinishSanitize {
                        kernel_healthy: true,
                        can_recycle_into_pool: true,
                    },
                    TapSlotSecurityEvent::FinishSanitize {
                        kernel_healthy: false,
                        can_recycle_into_pool: true,
                    },
                    TapSlotSecurityEvent::FinishSanitize {
                        kernel_healthy: true,
                        can_recycle_into_pool: false,
                    },
                ]
            },
            64,
        )
        .expect("TapSlotSecurityFsm invariants hold across all reachable states");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 10);

        // Fresh prewarmed slot: CleanReady -> InUse -> custom firewall + netns fence -> release.
        let mut s = TapSlotSecurityPhase::default();
        assert!(s.is_clean_ready());
        assert!(!s.needs_firewall_reset());
        assert!(!s.needs_unfence());
        assert!(s.begin_acquire());
        assert!(!s.is_clean_ready());
        assert!(!s.begin_acquire());
        s.mark_custom_firewall();
        assert_eq!(
            s,
            TapSlotSecurityPhase::InUse {
                custom_firewall: true,
                fenced: false,
            }
        );
        s.mark_fenced(true);
        assert_eq!(
            s,
            TapSlotSecurityPhase::InUse {
                custom_firewall: true,
                fenced: true,
            }
        );
        // Unfence with default policy clears both flags.
        s.mark_unfenced(false);
        assert_eq!(
            s,
            TapSlotSecurityPhase::InUse {
                custom_firewall: false,
                fenced: false,
            }
        );
        // Legacy non-netns fence sets custom_firewall = true automatically!
        s.mark_fenced(false);
        assert_eq!(
            s,
            TapSlotSecurityPhase::InUse {
                custom_firewall: true,
                fenced: true,
            }
        );
        // Release preserves BOTH dirty bits.
        s.release_for_sanitize();
        assert!(s.needs_firewall_reset());
        assert!(s.needs_unfence());

        // Failed firewall reset MUST NOT clear needs_firewall_reset, so finish_sanitize MUST destroy!
        let mut fail_fw = s;
        fail_fw.complete_firewall_reset(false);
        assert!(fail_fw.needs_firewall_reset());
        fail_fw.complete_unfence(true);
        assert!(!fail_fw.needs_unfence());
        assert!(!fail_fw.finish_sanitize(true, true));
        assert_eq!(fail_fw, TapSlotSecurityPhase::Destroyed);

        // Failed unfence MUST NOT clear needs_unfence, so finish_sanitize MUST destroy!
        let mut fail_unfence = s;
        fail_unfence.complete_firewall_reset(true);
        assert!(!fail_unfence.needs_firewall_reset());
        fail_unfence.complete_unfence(false);
        assert!(fail_unfence.needs_unfence());
        assert!(!fail_unfence.finish_sanitize(true, true));
        assert_eq!(fail_unfence, TapSlotSecurityPhase::Destroyed);

        // Destroyed is absorbing even under release_for_sanitize / begin_acquire.
        fail_unfence.release_for_sanitize();
        assert_eq!(fail_unfence, TapSlotSecurityPhase::Destroyed);
        assert!(!fail_unfence.begin_acquire());

        // Clean sanitize with both resets ok + kernel healthy + capacity -> returns to CleanReady!
        s.complete_firewall_reset(true);
        s.complete_unfence(true);
        assert!(!s.needs_firewall_reset());
        assert!(!s.needs_unfence());
        assert!(s.finish_sanitize(true, true));
        assert!(s.is_clean_ready());

        // Unknown-origin release forces both resets.
        let mut unknown = TapSlotSecurityPhase::unknown_origin_release();
        assert!(unknown.needs_firewall_reset());
        assert!(unknown.needs_unfence());
        unknown.complete_firewall_reset(true);
        unknown.complete_unfence(true);
        // Unhealthy kernel OR no pool capacity -> Destroyed.
        let mut unhealthy = unknown;
        assert!(!unhealthy.finish_sanitize(false, true));
        assert_eq!(unhealthy, TapSlotSecurityPhase::Destroyed);
        assert!(!unknown.finish_sanitize(true, false));
        assert_eq!(unknown, TapSlotSecurityPhase::Destroyed);

        // CleanReady released directly (e.g. failed acquire before custom firewall) needs no resets.
        let mut clean_rel = TapSlotSecurityPhase::CleanReady;
        clean_rel.release_for_sanitize();
        assert!(!clean_rel.needs_firewall_reset());
        assert!(!clean_rel.needs_unfence());
        assert!(clean_rel.finish_sanitize(true, true));
        assert!(clean_rel.is_clean_ready());

        // Step coverage check.
        let step_acq = TapSlotSecurityFsm::step(
            &TapSlotSecurityPhase::CleanReady,
            &TapSlotSecurityEvent::BeginAcquire,
        )
        .unwrap();
        assert_eq!(step_acq.effects, vec![true]);
    }

    #[test]
    fn network_slot_pool_worker_should_wait_prevents_exhaustion_busy_spin_issue_145() {
        let mut pool = NetworkSlotPoolState::new(2);
        // Empty pool with target 1: has capacity -> worker should NOT wait.
        assert!(pool.has_prewarm_capacity(1));
        assert!(!pool.worker_should_wait(1));

        // Fill all 2 slots as InUse (pool exhausted, ready == 0 < target 1):
        // worker MUST park on cv.wait instead of spinning at 100% CPU!
        assert_eq!(pool.allocate_cold_skipping(|_| false), Some(1));
        assert!(pool.has_prewarm_capacity(1));
        assert!(!pool.worker_should_wait(1));

        assert_eq!(pool.allocate_cold_skipping(|_| false), Some(2));
        assert!(!pool.has_prewarm_capacity(1));
        assert!(pool.worker_should_wait(1));

        // Releasing one slot into recycle wakes the worker immediately.
        assert!(pool.release_to_recycle(1, true));
        assert!(!pool.worker_should_wait(1));
        assert_eq!(pool.begin_recycle(), Some(1));
        assert!(pool.finish_recycle(1, true, true));

        // Ready target (1) satisfied and no pending recycles -> park on cv.wait.
        assert!(!pool.has_prewarm_capacity(1));
        assert!(pool.worker_should_wait(1));

        // Exact boundary `ready.len() == target` while `slots.len() < max_slots`:
        // release slot 2 and destroy it so slots.len() == 1 < max_slots (2), ready.len() == 1 == target.
        assert!(!pool.release_to_recycle(2, false));
        assert_eq!(pool.ready.len(), 1);
        assert_eq!(pool.slots.len(), 1);
        assert!(!pool.has_prewarm_capacity(1));
        assert!(pool.worker_should_wait(1));

        // Shutdown wakes worker out of wait immediately.
        let _ = pool.shutdown_drain_idle();
        assert!(!pool.has_prewarm_capacity(1));
        assert!(!pool.worker_should_wait(1));
    }
}
