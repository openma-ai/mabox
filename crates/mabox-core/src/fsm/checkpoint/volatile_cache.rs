//! Pure Sans-I/O Tier-1 Pinned/Unpinned RAM Slab & Tier-2 `VolatileCache` Lifecycle FSM
//! (`INV-S32`, `INV-L19`, `formal/ilvm/volatile_cache_lifecycle.ilvm`, Issue #231).
//!
//! Enforces:
//! - Tier-1 Pinned DMA/RDMA slab hard-cap non-OOM invariant (`pinned_used_bytes <= pinned_cap_bytes`)
//!   with zero underflow on release.
//! - `VolatileCache` `Pin(ref_count, lease_ttl)` safety: entries holding active unexpired pins
//!   (`pin_refs > 0 && !lease_expired`) are NEVER LRU-evicted.
//! - `EvictByTag(gen)` completeness: advancing `current_tag_gen` immediately prevents stale-tag
//!   reads and reclaims obsolete entries once unpinned or lease-expired.
//! - Non-blocking cold Tier-3 OSS spillover failure isolation: spillover `Rejected`/`Ambiguous`
//!   failures settle back to `SpillIdle` without blocking hot writes, corrupting local cache
//!   accounting, or resurrecting evicted/stale slots.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Lifecycle phase of a single slot in Tier-2 `VolatileCache`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VolatileSlotPhase {
    /// Slot is empty / not resident in Tier-2 `NVMe`.
    #[default]
    Absent,
    /// Slot is resident in Tier-2 `NVMe` with a valid generation tag.
    Live,
}

/// Lifecycle phase of optional non-blocking background cold spillover to Tier-3 OSS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ColdSpilloverPhase {
    /// No spillover active or recorded for the current slot generation.
    #[default]
    Idle,
    /// Background Tier-3 OSS upload is in flight (never blocks hot reads/writes).
    InFlight,
    /// Confirmed cold copy exists in Tier-3 OSS for the current live slot generation.
    Spilled,
}

/// Pure Sans-I/O state mirroring `formal/ilvm/volatile_cache_lifecycle.ilvm`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VolatileCacheLifecycleState {
    pub pinned_cap: u64,
    pub pinned_used: u64,
    pub phase: VolatileSlotPhase,
    pub pin_refs: u32,
    pub max_pin_refs: u32,
    pub lease_expired: bool,
    pub current_tag_gen: u64,
    pub slot_tag_gen: u64,
    pub spill_phase: ColdSpilloverPhase,
}

impl VolatileCacheLifecycleState {
    /// Creates an initial empty Tier-2 `VolatileCache` slot with the given Tier-1 pinned hard cap.
    #[must_use]
    pub const fn new(pinned_cap: u64, max_pin_refs: u32) -> Self {
        Self {
            pinned_cap,
            pinned_used: 0,
            phase: VolatileSlotPhase::Absent,
            pin_refs: 0,
            max_pin_refs,
            lease_expired: false,
            current_tag_gen: 1,
            slot_tag_gen: 0,
            spill_phase: ColdSpilloverPhase::Idle,
        }
    }
}

/// Events driving [`VolatileCacheLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VolatileCacheLifecycleEvent {
    /// Allocate `bytes` in Tier-1 Pinned DMA/RDMA slab (fail-closed if `pinned_used + bytes > pinned_cap`).
    AllocPinned { bytes: u64 },
    /// Release `bytes` from Tier-1 Pinned DMA/RDMA slab.
    FreePinned { bytes: u64 },
    /// Insert a volatile entry stamped with `current_tag_gen`.
    PutVolatile,
    /// Serve a read hit (fails closed if absent or `slot_tag_gen < current_tag_gen`).
    ReadVolatile,
    /// Acquire a reference-counted pin on a live current-tag entry and refresh its lease.
    PinEntry,
    /// Release one pin reference on a live entry.
    UnpinEntry,
    /// Ambient clock tick marking an active pin lease expired.
    ExpirePinLease,
    /// Attempt LRU ring eviction (strictly rejected if `pin_refs > 0 && !lease_expired`).
    LruEvict,
    /// Advance `current_tag_gen` (`EvictByTag`), invalidating stale spillover and reclaiming
    /// obsolete entries immediately if unpinned or lease-expired.
    EvictByTag,
    /// Begin non-blocking background Tier-3 cold spillover for the current live generation.
    StartColdSpillover,
    /// Complete background cold spillover stamped with `expected_tag`.
    CompleteColdSpillover { expected_tag: u64 },
    /// Isolate a failed/ambiguous cold spillover back to `Idle` without touching local cache.
    FailColdSpillover,
}

/// Observable decisions emitted by [`VolatileCacheLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolatileCacheLifecycleEffect {
    PinnedAllocated {
        used: u64,
    },
    PinnedFreed {
        used: u64,
    },
    VolatileStored {
        tag_gen: u64,
    },
    VolatileReadHit {
        tag_gen: u64,
    },
    PinAcquired {
        pin_refs: u32,
    },
    PinReleased {
        pin_refs: u32,
    },
    PinLeaseExpired,
    LruEvicted,
    TagGenerationInvalidated {
        new_tag_gen: u64,
        reclaimed_immediately: bool,
    },
    ColdSpilloverStarted {
        expected_tag: u64,
    },
    ColdSpilloverCommitted,
    ColdSpilloverIgnoredStale,
    ColdSpilloverFailedIsolated,
}

/// Pure guard checking whether allocating `request_bytes` fits inside the Tier-1 Pinned hard cap.
#[must_use]
pub const fn evaluate_pinned_slab_alloc(
    pinned_used: u64,
    pinned_cap: u64,
    request_bytes: u64,
) -> Option<u64> {
    if request_bytes == 0 {
        return None;
    }
    match pinned_used.checked_add(request_bytes) {
        Some(next) if next <= pinned_cap => Some(next),
        _ => None,
    }
}

/// Pure guard checking whether a `VolatileCache` entry is eligible for LRU eviction.
///
/// Returns `true` iff the entry has zero active pins OR its pin lease has expired.
#[must_use]
pub const fn evaluate_volatile_eviction_guard(pin_refs: u32, lease_expired: bool) -> bool {
    pin_refs == 0 || lease_expired
}

/// Pure Sans-I/O state machine for Tier-1 Pinned slab + Tier-2 `VolatileCache` (`INV-S32`).
pub struct VolatileCacheLifecycleFsm;

impl PureStateMachine for VolatileCacheLifecycleFsm {
    type State = VolatileCacheLifecycleState;
    type Event = VolatileCacheLifecycleEvent;
    type Effect = VolatileCacheLifecycleEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *event {
            VolatileCacheLifecycleEvent::AllocPinned { bytes } => {
                let Some(next_used) =
                    evaluate_pinned_slab_alloc(state.pinned_used, state.pinned_cap, bytes)
                else {
                    return Err("pinned_slab_hard_cap_exceeded");
                };
                next.pinned_used = next_used;
                VolatileCacheLifecycleEffect::PinnedAllocated { used: next_used }
            }
            VolatileCacheLifecycleEvent::FreePinned { bytes } => {
                if bytes == 0 || bytes > state.pinned_used {
                    return Err("pinned_slab_free_underflow");
                }
                next.pinned_used -= bytes;
                VolatileCacheLifecycleEffect::PinnedFreed {
                    used: next.pinned_used,
                }
            }
            VolatileCacheLifecycleEvent::PutVolatile => {
                if state.phase != VolatileSlotPhase::Absent {
                    return Err("volatile_slot_already_occupied");
                }
                next.phase = VolatileSlotPhase::Live;
                next.pin_refs = 0;
                next.lease_expired = false;
                next.slot_tag_gen = state.current_tag_gen;
                next.spill_phase = ColdSpilloverPhase::Idle;
                VolatileCacheLifecycleEffect::VolatileStored {
                    tag_gen: next.slot_tag_gen,
                }
            }
            VolatileCacheLifecycleEvent::ReadVolatile => {
                if state.phase != VolatileSlotPhase::Live
                    || state.slot_tag_gen < state.current_tag_gen
                {
                    return Err("volatile_cache_miss_or_stale_tag");
                }
                VolatileCacheLifecycleEffect::VolatileReadHit {
                    tag_gen: state.slot_tag_gen,
                }
            }
            VolatileCacheLifecycleEvent::PinEntry => {
                if state.phase != VolatileSlotPhase::Live
                    || state.slot_tag_gen < state.current_tag_gen
                    || state.pin_refs >= state.max_pin_refs
                {
                    return Err("cannot_pin_absent_stale_or_maxed_entry");
                }
                next.pin_refs += 1;
                next.lease_expired = false;
                VolatileCacheLifecycleEffect::PinAcquired {
                    pin_refs: next.pin_refs,
                }
            }
            VolatileCacheLifecycleEvent::UnpinEntry => {
                if state.phase != VolatileSlotPhase::Live || state.pin_refs == 0 {
                    return Err("cannot_unpin_absent_or_unpinned_entry");
                }
                next.pin_refs -= 1;
                if next.pin_refs == 0 {
                    next.lease_expired = false;
                }
                VolatileCacheLifecycleEffect::PinReleased {
                    pin_refs: next.pin_refs,
                }
            }
            VolatileCacheLifecycleEvent::ExpirePinLease => {
                if state.phase != VolatileSlotPhase::Live
                    || state.pin_refs == 0
                    || state.lease_expired
                {
                    return Err("pin_lease_expiry_requires_live_unexpired_pin");
                }
                next.lease_expired = true;
                VolatileCacheLifecycleEffect::PinLeaseExpired
            }
            VolatileCacheLifecycleEvent::LruEvict => {
                if state.phase != VolatileSlotPhase::Live {
                    return Err("cannot_lru_evict_absent_slot");
                }
                if !evaluate_volatile_eviction_guard(state.pin_refs, state.lease_expired) {
                    return Err("refusing_to_lru_evict_actively_pinned_entry");
                }
                next.phase = VolatileSlotPhase::Absent;
                next.pin_refs = 0;
                next.lease_expired = false;
                next.slot_tag_gen = 0;
                next.spill_phase = ColdSpilloverPhase::Idle;
                VolatileCacheLifecycleEffect::LruEvicted
            }
            VolatileCacheLifecycleEvent::EvictByTag => {
                let Some(next_gen) = state.current_tag_gen.checked_add(1) else {
                    return Err("tag_generation_overflow");
                };
                next.current_tag_gen = next_gen;
                let mut reclaimed_immediately = false;
                if state.phase == VolatileSlotPhase::Live {
                    next.spill_phase = ColdSpilloverPhase::Idle;
                    if evaluate_volatile_eviction_guard(state.pin_refs, state.lease_expired) {
                        next.phase = VolatileSlotPhase::Absent;
                        next.pin_refs = 0;
                        next.lease_expired = false;
                        next.slot_tag_gen = 0;
                        reclaimed_immediately = true;
                    }
                }
                VolatileCacheLifecycleEffect::TagGenerationInvalidated {
                    new_tag_gen: next_gen,
                    reclaimed_immediately,
                }
            }
            VolatileCacheLifecycleEvent::StartColdSpillover => {
                if state.phase != VolatileSlotPhase::Live
                    || state.slot_tag_gen < state.current_tag_gen
                    || state.spill_phase != ColdSpilloverPhase::Idle
                {
                    return Err("cold_spillover_requires_live_current_tag_idle_slot");
                }
                next.spill_phase = ColdSpilloverPhase::InFlight;
                VolatileCacheLifecycleEffect::ColdSpilloverStarted {
                    expected_tag: state.slot_tag_gen,
                }
            }
            VolatileCacheLifecycleEvent::CompleteColdSpillover { expected_tag } => {
                if state.spill_phase != ColdSpilloverPhase::InFlight {
                    return Err("cold_spillover_completion_requires_in_flight");
                }
                if state.phase == VolatileSlotPhase::Live
                    && state.slot_tag_gen == expected_tag
                    && state.slot_tag_gen == state.current_tag_gen
                {
                    next.spill_phase = ColdSpilloverPhase::Spilled;
                    VolatileCacheLifecycleEffect::ColdSpilloverCommitted
                } else {
                    next.spill_phase = ColdSpilloverPhase::Idle;
                    VolatileCacheLifecycleEffect::ColdSpilloverIgnoredStale
                }
            }
            VolatileCacheLifecycleEvent::FailColdSpillover => {
                if state.spill_phase != ColdSpilloverPhase::InFlight {
                    return Err("cold_spillover_failure_requires_in_flight");
                }
                next.spill_phase = ColdSpilloverPhase::Idle;
                VolatileCacheLifecycleEffect::ColdSpilloverFailedIsolated
            }
        };

        Self::check_invariants(&next)?;
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.pinned_used > state.pinned_cap {
            return Err("INV-S32: pinned_used exceeded pinned_cap");
        }
        if state.current_tag_gen == 0 {
            return Err("INV-S32: current_tag_gen must be >= 1");
        }
        if state.pin_refs > state.max_pin_refs {
            return Err("INV-S32: pin_refs exceeded max_pin_refs");
        }
        if state.pin_refs == 0 && state.lease_expired {
            return Err("INV-S32: unpinned slot cannot have expired lease");
        }
        if state.slot_tag_gen > state.current_tag_gen {
            return Err("INV-S32: slot_tag_gen exceeded current_tag_gen");
        }
        match state.phase {
            VolatileSlotPhase::Absent => {
                if state.pin_refs != 0
                    || state.slot_tag_gen != 0
                    || state.spill_phase != ColdSpilloverPhase::Idle
                {
                    return Err("INV-S32: Absent slot has non-zero pin/tag/spill state");
                }
            }
            VolatileSlotPhase::Live => {
                if state.slot_tag_gen == 0 {
                    return Err("INV-S32: Live slot must have slot_tag_gen >= 1");
                }
            }
        }
        if state.spill_phase == ColdSpilloverPhase::Spilled
            && (state.phase != VolatileSlotPhase::Live
                || state.slot_tag_gen != state.current_tag_gen)
        {
            return Err("INV-S32: Spilled state requires live current-generation slot");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn bfs_exhaustively_verifies_volatile_cache_lifecycle_invariants() {
        let initial = VolatileCacheLifecycleState::new(2, 2);
        let events = [
            VolatileCacheLifecycleEvent::AllocPinned { bytes: 1 },
            VolatileCacheLifecycleEvent::FreePinned { bytes: 1 },
            VolatileCacheLifecycleEvent::PutVolatile,
            VolatileCacheLifecycleEvent::ReadVolatile,
            VolatileCacheLifecycleEvent::PinEntry,
            VolatileCacheLifecycleEvent::UnpinEntry,
            VolatileCacheLifecycleEvent::ExpirePinLease,
            VolatileCacheLifecycleEvent::LruEvict,
            VolatileCacheLifecycleEvent::EvictByTag,
            VolatileCacheLifecycleEvent::StartColdSpillover,
            VolatileCacheLifecycleEvent::CompleteColdSpillover { expected_tag: 1 },
            VolatileCacheLifecycleEvent::CompleteColdSpillover { expected_tag: 2 },
            VolatileCacheLifecycleEvent::FailColdSpillover,
        ];
        let stats = bfs_verify::<VolatileCacheLifecycleFsm, _>(
            initial,
            |s| {
                if s.current_tag_gen >= 2 {
                    events
                        .iter()
                        .copied()
                        .filter(|e| !matches!(e, VolatileCacheLifecycleEvent::EvictByTag))
                        .collect()
                } else {
                    events.to_vec()
                }
            },
            50_000,
        )
        .expect("exhaustive BFS must uphold all INV-S32 invariants");
        assert!(!stats.truncated);
        assert!(stats.states_explored > 40);
        assert!(stats.transitions_checked > 200);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pinned_slab_cap_and_volatile_pin_eviction_and_tag_guards() {
        let mut st = VolatileCacheLifecycleState::new(1024, 2);
        assert_eq!(evaluate_pinned_slab_alloc(0, 1024, 0), None);
        assert_eq!(evaluate_pinned_slab_alloc(512, 1024, 512), Some(1024));
        assert_eq!(evaluate_pinned_slab_alloc(512, 1024, 513), None);
        assert_eq!(evaluate_pinned_slab_alloc(u64::MAX, u64::MAX, 1), None);

        assert!(
            VolatileCacheLifecycleFsm::step(
                &st,
                &VolatileCacheLifecycleEvent::AllocPinned { bytes: 0 }
            )
            .is_err()
        );
        let out = VolatileCacheLifecycleFsm::step(
            &st,
            &VolatileCacheLifecycleEvent::AllocPinned { bytes: 600 },
        )
        .expect("alloc 600");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::PinnedAllocated { used: 600 }]
        );
        st = out.state;
        assert!(
            VolatileCacheLifecycleFsm::step(
                &st,
                &VolatileCacheLifecycleEvent::AllocPinned { bytes: 425 }
            )
            .is_err()
        );
        assert!(
            VolatileCacheLifecycleFsm::step(
                &st,
                &VolatileCacheLifecycleEvent::FreePinned { bytes: 0 }
            )
            .is_err()
        );
        assert!(
            VolatileCacheLifecycleFsm::step(
                &st,
                &VolatileCacheLifecycleEvent::FreePinned { bytes: 601 }
            )
            .is_err()
        );
        let out = VolatileCacheLifecycleFsm::step(
            &st,
            &VolatileCacheLifecycleEvent::FreePinned { bytes: 600 },
        )
        .expect("free 600");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::PinnedFreed { used: 0 }]
        );
        st = out.state;

        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::ReadVolatile)
                .is_err()
        );
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::LruEvict).is_err()
        );
        let out = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PutVolatile)
            .expect("put");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::VolatileStored { tag_gen: 1 }]
        );
        st = out.state;
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PutVolatile)
                .is_err()
        );
        let out = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::ReadVolatile)
            .expect("read hit");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::VolatileReadHit { tag_gen: 1 }]
        );

        let out = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PinEntry)
            .expect("pin 1");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::PinAcquired { pin_refs: 1 }]
        );
        st = out.state;
        assert!(!evaluate_volatile_eviction_guard(1, false));
        assert!(evaluate_volatile_eviction_guard(1, true));
        assert!(evaluate_volatile_eviction_guard(0, false));
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::LruEvict).is_err()
        );

        st = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PinEntry)
            .expect("pin 2")
            .state;
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PinEntry).is_err()
        );

        let out =
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::StartColdSpillover)
                .expect("start spillover");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::ColdSpilloverStarted { expected_tag: 1 }]
        );
        st = out.state;
        let out =
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::FailColdSpillover)
                .expect("fail spillover isolated");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::ColdSpilloverFailedIsolated]
        );
        st = out.state;
        assert_eq!(st.phase, VolatileSlotPhase::Live);
        assert_eq!(st.pin_refs, 2);

        st = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::StartColdSpillover)
            .expect("restart spillover")
            .state;
        let out = VolatileCacheLifecycleFsm::step(
            &st,
            &VolatileCacheLifecycleEvent::CompleteColdSpillover { expected_tag: 1 },
        )
        .expect("commit spillover");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::ColdSpilloverCommitted]
        );
        st = out.state;
        assert_eq!(st.spill_phase, ColdSpilloverPhase::Spilled);

        let out = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::EvictByTag)
            .expect("evict by tag");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::TagGenerationInvalidated {
                new_tag_gen: 2,
                reclaimed_immediately: false,
            }]
        );
        st = out.state;
        assert_eq!(st.spill_phase, ColdSpilloverPhase::Idle);
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::ReadVolatile)
                .is_err()
        );
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PinEntry).is_err()
        );

        let out =
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::ExpirePinLease)
                .expect("expire lease");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::PinLeaseExpired]
        );
        st = out.state;
        assert!(
            VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::ExpirePinLease)
                .is_err()
        );
        let out = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::LruEvict)
            .expect("evict expired pin");
        assert_eq!(out.effects, vec![VolatileCacheLifecycleEffect::LruEvicted]);
        st = out.state;
        assert_eq!(st.phase, VolatileSlotPhase::Absent);

        st = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::PutVolatile)
            .expect("put gen 2")
            .state;
        let out = VolatileCacheLifecycleFsm::step(&st, &VolatileCacheLifecycleEvent::EvictByTag)
            .expect("evict gen 2 immediately");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::TagGenerationInvalidated {
                new_tag_gen: 3,
                reclaimed_immediately: true,
            }]
        );
        assert_eq!(out.state.phase, VolatileSlotPhase::Absent);

        let mut stale_spill = VolatileCacheLifecycleState::new(1024, 2);
        stale_spill = VolatileCacheLifecycleFsm::step(
            &stale_spill,
            &VolatileCacheLifecycleEvent::PutVolatile,
        )
        .expect("put")
        .state;
        stale_spill = VolatileCacheLifecycleFsm::step(
            &stale_spill,
            &VolatileCacheLifecycleEvent::StartColdSpillover,
        )
        .expect("start spill")
        .state;
        let out = VolatileCacheLifecycleFsm::step(
            &stale_spill,
            &VolatileCacheLifecycleEvent::CompleteColdSpillover { expected_tag: 99 },
        )
        .expect("stale spill ignored");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::ColdSpilloverIgnoredStale]
        );
        assert_eq!(out.state.spill_phase, ColdSpilloverPhase::Idle);

        let mut unpin_st = VolatileCacheLifecycleState::new(1024, 2);
        assert!(
            VolatileCacheLifecycleFsm::step(&unpin_st, &VolatileCacheLifecycleEvent::UnpinEntry)
                .is_err()
        );
        unpin_st =
            VolatileCacheLifecycleFsm::step(&unpin_st, &VolatileCacheLifecycleEvent::PutVolatile)
                .expect("put")
                .state;
        unpin_st =
            VolatileCacheLifecycleFsm::step(&unpin_st, &VolatileCacheLifecycleEvent::PinEntry)
                .expect("pin")
                .state;
        unpin_st = VolatileCacheLifecycleFsm::step(
            &unpin_st,
            &VolatileCacheLifecycleEvent::ExpirePinLease,
        )
        .expect("expire")
        .state;
        let out =
            VolatileCacheLifecycleFsm::step(&unpin_st, &VolatileCacheLifecycleEvent::UnpinEntry)
                .expect("unpin");
        assert_eq!(
            out.effects,
            vec![VolatileCacheLifecycleEffect::PinReleased { pin_refs: 0 }]
        );
        assert!(!out.state.lease_expired);

        let mut max_gen = VolatileCacheLifecycleState::new(1024, 2);
        max_gen.current_tag_gen = u64::MAX;
        assert!(
            VolatileCacheLifecycleFsm::step(&max_gen, &VolatileCacheLifecycleEvent::EvictByTag)
                .is_err()
        );
    }

    #[test]
    fn isolated_single_condition_rejection_guards_for_pin_expire_tag_and_spillover() {
        // 1. Absent slot rejections (PinEntry, ExpirePinLease, StartColdSpillover, EvictByTag).
        let absent = VolatileCacheLifecycleState::new(1024, 2);
        assert_eq!(
            VolatileCacheLifecycleFsm::step(&absent, &VolatileCacheLifecycleEvent::PinEntry),
            Err("cannot_pin_absent_stale_or_maxed_entry")
        );
        assert_eq!(
            VolatileCacheLifecycleFsm::step(&absent, &VolatileCacheLifecycleEvent::ExpirePinLease),
            Err("pin_lease_expiry_requires_live_unexpired_pin")
        );
        assert_eq!(
            VolatileCacheLifecycleFsm::step(
                &absent,
                &VolatileCacheLifecycleEvent::StartColdSpillover,
            ),
            Err("cold_spillover_requires_live_current_tag_idle_slot")
        );
        let absent_evict =
            VolatileCacheLifecycleFsm::step(&absent, &VolatileCacheLifecycleEvent::EvictByTag)
                .expect("evict by tag on absent slot advances gen without reclaiming");
        assert_eq!(
            absent_evict.effects,
            vec![VolatileCacheLifecycleEffect::TagGenerationInvalidated {
                new_tag_gen: 2,
                reclaimed_immediately: false,
            }]
        );
        assert_eq!(absent_evict.state.phase, VolatileSlotPhase::Absent);

        // 2. Live + unpinned + current-tag slot: ExpirePinLease rejected by step guard (not post-invariant).
        let live_unpinned =
            VolatileCacheLifecycleFsm::step(&absent, &VolatileCacheLifecycleEvent::PutVolatile)
                .expect("put")
                .state;
        assert_eq!(
            VolatileCacheLifecycleFsm::step(
                &live_unpinned,
                &VolatileCacheLifecycleEvent::ExpirePinLease,
            ),
            Err("pin_lease_expiry_requires_live_unexpired_pin")
        );

        // 3. Live + obsolete-tag (slot_tag_gen < current_tag_gen) + pin_refs < max_pin_refs + Idle:
        //    PinEntry and StartColdSpillover MUST both fail solely due to stale tag generation.
        let live_pinned_once =
            VolatileCacheLifecycleFsm::step(&live_unpinned, &VolatileCacheLifecycleEvent::PinEntry)
                .expect("pin 1")
                .state;
        let stale_pinned_once = VolatileCacheLifecycleFsm::step(
            &live_pinned_once,
            &VolatileCacheLifecycleEvent::EvictByTag,
        )
        .expect("evict by tag leaves actively pinned slot obsolete")
        .state;
        assert_eq!(stale_pinned_once.phase, VolatileSlotPhase::Live);
        assert_eq!(stale_pinned_once.slot_tag_gen, 1);
        assert_eq!(stale_pinned_once.current_tag_gen, 2);
        assert_eq!(stale_pinned_once.pin_refs, 1);
        assert!(stale_pinned_once.pin_refs < stale_pinned_once.max_pin_refs);
        assert_eq!(stale_pinned_once.spill_phase, ColdSpilloverPhase::Idle);
        assert!(
            VolatileCacheLifecycleFsm::step(
                &stale_pinned_once,
                &VolatileCacheLifecycleEvent::PinEntry,
            )
            .is_err()
        );
        assert!(
            VolatileCacheLifecycleFsm::step(
                &stale_pinned_once,
                &VolatileCacheLifecycleEvent::StartColdSpillover,
            )
            .is_err()
        );

        // 4. Live + current-tag + non-Idle spillover: StartColdSpillover rejected solely by spill_phase.
        let in_flight = VolatileCacheLifecycleFsm::step(
            &live_unpinned,
            &VolatileCacheLifecycleEvent::StartColdSpillover,
        )
        .expect("start spill")
        .state;
        assert!(
            VolatileCacheLifecycleFsm::step(
                &in_flight,
                &VolatileCacheLifecycleEvent::StartColdSpillover,
            )
            .is_err()
        );
        let spilled = VolatileCacheLifecycleFsm::step(
            &in_flight,
            &VolatileCacheLifecycleEvent::CompleteColdSpillover { expected_tag: 1 },
        )
        .expect("complete spill")
        .state;
        assert!(
            VolatileCacheLifecycleFsm::step(
                &spilled,
                &VolatileCacheLifecycleEvent::StartColdSpillover,
            )
            .is_err()
        );
    }

    #[test]
    fn negative_anti_vacuity_rejects_corrupted_volatile_cache_states() {
        let base = VolatileCacheLifecycleState::new(100, 2);
        assert!(VolatileCacheLifecycleFsm::check_invariants(&base).is_ok());

        // Exact-cap / exact-max boundaries must remain valid (`>` vs `>=` anti-mutation).
        let mut exact_boundaries = base;
        exact_boundaries.pinned_used = 100;
        exact_boundaries.phase = VolatileSlotPhase::Live;
        exact_boundaries.slot_tag_gen = 1;
        exact_boundaries.pin_refs = 2;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&exact_boundaries).is_ok());

        let mut bad_cap = base;
        bad_cap.pinned_used = 101;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_cap).is_err());

        let mut bad_gen = base;
        bad_gen.current_tag_gen = 0;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_gen).is_err());

        let mut bad_refs = base;
        bad_refs.phase = VolatileSlotPhase::Live;
        bad_refs.slot_tag_gen = 1;
        bad_refs.pin_refs = 3;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_refs).is_err());

        let mut bad_lease = base;
        bad_lease.phase = VolatileSlotPhase::Live;
        bad_lease.slot_tag_gen = 1;
        bad_lease.lease_expired = true;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_lease).is_err());

        let mut bad_slot_tag = base;
        bad_slot_tag.phase = VolatileSlotPhase::Live;
        bad_slot_tag.slot_tag_gen = 2;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_slot_tag).is_err());

        let mut bad_absent_pin = base;
        bad_absent_pin.pin_refs = 1;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_absent_pin).is_err());

        let mut bad_absent = base;
        bad_absent.slot_tag_gen = 1;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_absent).is_err());

        let mut bad_absent_spill = base;
        bad_absent_spill.spill_phase = ColdSpilloverPhase::InFlight;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_absent_spill).is_err());

        let mut bad_live_zero_tag = base;
        bad_live_zero_tag.phase = VolatileSlotPhase::Live;
        bad_live_zero_tag.slot_tag_gen = 0;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_live_zero_tag).is_err());

        let mut bad_spilled = base;
        bad_spilled.phase = VolatileSlotPhase::Live;
        bad_spilled.current_tag_gen = 2;
        bad_spilled.slot_tag_gen = 1;
        bad_spilled.spill_phase = ColdSpilloverPhase::Spilled;
        assert!(VolatileCacheLifecycleFsm::check_invariants(&bad_spilled).is_err());
    }
}
