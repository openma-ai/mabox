//! Pure Sans-I/O Lock-Free Packed Graceful-Drain Barrier FSM
//! (`crates/mabox-proxy/src/edge_proxy.rs` `EdgeProxyState`,
//! `crates/mabox-proxy/src/ingress_tunnel.rs` `WorkerIngressRegistry`, and
//! `crates/mabox-control/src/http_server.rs` `ServerRuntime`, `INV-S8`, `INV-L3`).
//!
//! Packs `(draining: bool, active: u64)` into a single 64-bit word
//! (`[bit 63: draining | bits 0..63: active]`) so hot-path request/stream guards
//! stay 100% lock-free while guaranteeing:
//! 1. `draining` is monotonic/absorbing once entered (`BeginDrain`).
//! 2. `Leave` never underflows `active` and emits `NotifyActiveZero` **iff**
//!    `active` transitions `1 -> 0`.
//! 3. `is_drained()` holds iff `draining && active == 0` without torn reads
//!    between separate `AtomicBool` and `AtomicU64` words.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// High-bit flag marking graceful drain in the packed `AtomicU64` barrier word.
pub const DRAIN_BARRIER_FLAG_BIT: u64 = 1_u64 << 63;
/// 63-bit mask for the active request/stream count.
pub const DRAIN_BARRIER_ACTIVE_MASK: u64 = DRAIN_BARRIER_FLAG_BIT - 1;

/// Pure Sans-I/O state of a lock-free graceful-drain barrier.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct DrainBarrierState {
    pub draining: bool,
    pub active: u64,
}

impl DrainBarrierState {
    /// Creates an open barrier with zero active streams/requests.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            draining: false,
            active: 0,
        }
    }

    /// Packs `(draining, active)` into a single `AtomicU64` word.
    #[must_use]
    pub fn to_packed(self) -> u64 {
        let clamped = self.active.min(DRAIN_BARRIER_ACTIVE_MASK);
        if self.draining {
            DRAIN_BARRIER_FLAG_BIT + clamped
        } else {
            clamped
        }
    }

    /// Decodes `(draining, active)` from a single `AtomicU64` word.
    #[must_use]
    pub const fn from_packed(raw: u64) -> Self {
        Self {
            draining: (raw & DRAIN_BARRIER_FLAG_BIT) != 0,
            active: raw & DRAIN_BARRIER_ACTIVE_MASK,
        }
    }

    /// Returns `true` iff graceful drain is active and zero streams/requests remain.
    #[must_use]
    pub const fn is_drained(self) -> bool {
        self.draining && self.active == 0
    }

    /// Verifies the 63-bit active-count packing invariant.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if `active` exceeds the 63-bit mask.
    pub const fn check_invariants(self) -> Result<(), &'static str> {
        if self.active > DRAIN_BARRIER_ACTIVE_MASK {
            return Err("ActiveCountWithin63BitMask");
        }
        Ok(())
    }
}

/// Input events driving [`DrainBarrierFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DrainBarrierEvent {
    Enter,
    Leave,
    BeginDrain,
}

/// Side-effect emitted by [`DrainBarrierFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DrainBarrierEffect {
    NotifyActiveZero,
}

/// Pure Sans-I/O graceful-drain barrier FSM (`INV-S8`, `INV-L3`).
pub struct DrainBarrierFsm;

impl DrainBarrierFsm {
    /// Zero-allocation `const fn` transition used directly in lock-free CAS loops.
    #[must_use]
    pub const fn transition(
        state: DrainBarrierState,
        event: DrainBarrierEvent,
    ) -> (DrainBarrierState, Option<DrainBarrierEffect>) {
        match event {
            DrainBarrierEvent::Enter => {
                let next_active = if state.active < DRAIN_BARRIER_ACTIVE_MASK {
                    state.active + 1
                } else {
                    DRAIN_BARRIER_ACTIVE_MASK
                };
                (
                    DrainBarrierState {
                        draining: state.draining,
                        active: next_active,
                    },
                    None,
                )
            }
            DrainBarrierEvent::Leave => {
                if state.active == 0 {
                    (state, None)
                } else {
                    let next_active = state.active - 1;
                    let effect = if next_active == 0 {
                        Some(DrainBarrierEffect::NotifyActiveZero)
                    } else {
                        None
                    };
                    (
                        DrainBarrierState {
                            draining: state.draining,
                            active: next_active,
                        },
                        effect,
                    )
                }
            }
            DrainBarrierEvent::BeginDrain => {
                let next = DrainBarrierState {
                    draining: true,
                    active: state.active,
                };
                let effect = if !state.draining && state.active == 0 {
                    Some(DrainBarrierEffect::NotifyActiveZero)
                } else {
                    None
                };
                (next, effect)
            }
        }
    }
}

impl PureStateMachine for DrainBarrierFsm {
    type State = DrainBarrierState;
    type Event = DrainBarrierEvent;
    type Effect = DrainBarrierEffect;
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

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn drain_barrier_fsm_exhaustive_bfs_packing_and_notify_contracts() {
        // Pack / unpack round-trip and clamping.
        let s_open = DrainBarrierState {
            draining: false,
            active: 7,
        };
        assert_eq!(DrainBarrierState::from_packed(s_open.to_packed()), s_open);
        let s_drain = DrainBarrierState {
            draining: true,
            active: 42,
        };
        assert_eq!(DrainBarrierState::from_packed(s_drain.to_packed()), s_drain);
        let s_over = DrainBarrierState {
            draining: true,
            active: u64::MAX,
        };
        assert_eq!(
            DrainBarrierState::from_packed(s_over.to_packed()),
            DrainBarrierState {
                draining: true,
                active: DRAIN_BARRIER_ACTIVE_MASK,
            }
        );

        // Exhaustive BFS over bounded active <= 2.
        let report = bfs_verify::<DrainBarrierFsm, _>(
            DrainBarrierState::new(),
            |s| {
                let mut evs = vec![DrainBarrierEvent::Leave, DrainBarrierEvent::BeginDrain];
                if s.active < 2 {
                    evs.push(DrainBarrierEvent::Enter);
                }
                evs
            },
            32,
        )
        .expect("DrainBarrierFsm BFS must succeed");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 6);

        // BeginDrain at active=0 notifies once; repeated BeginDrain is a no-op.
        let s0 = DrainBarrierState::new();
        assert!(!s0.is_drained());
        let d0 = DrainBarrierFsm::step(&s0, &DrainBarrierEvent::BeginDrain).unwrap();
        assert!(d0.state.is_drained());
        assert_eq!(d0.effects, vec![DrainBarrierEffect::NotifyActiveZero]);
        let d0_again = DrainBarrierFsm::step(&d0.state, &DrainBarrierEvent::BeginDrain).unwrap();
        assert_eq!(d0_again.effects, Vec::new());

        // Enter twice -> BeginDrain (no notify while active=2) -> Leave (active=1, no notify)
        // -> Leave (active=0, NotifyActiveZero!) -> extra Leave (no underflow, no notify).
        let e1 = DrainBarrierFsm::step(&s0, &DrainBarrierEvent::Enter).unwrap();
        assert_eq!(e1.state.active, 1);
        let e2 = DrainBarrierFsm::step(&e1.state, &DrainBarrierEvent::Enter).unwrap();
        assert_eq!(e2.state.active, 2);
        let draining = DrainBarrierFsm::step(&e2.state, &DrainBarrierEvent::BeginDrain).unwrap();
        assert!(draining.state.draining);
        assert!(!draining.state.is_drained());
        assert_eq!(draining.effects, Vec::new());

        let l1 = DrainBarrierFsm::step(&draining.state, &DrainBarrierEvent::Leave).unwrap();
        assert_eq!(l1.state.active, 1);
        assert_eq!(l1.effects, Vec::new());
        let l2 = DrainBarrierFsm::step(&l1.state, &DrainBarrierEvent::Leave).unwrap();
        assert_eq!(l2.state.active, 0);
        assert!(l2.state.is_drained());
        assert_eq!(l2.effects, vec![DrainBarrierEffect::NotifyActiveZero]);
        let l3 = DrainBarrierFsm::step(&l2.state, &DrainBarrierEvent::Leave).unwrap();
        assert_eq!(l3.state.active, 0);
        assert_eq!(l3.effects, Vec::new());

        // Saturation at DRAIN_BARRIER_ACTIVE_MASK never overflows into draining bit.
        let sat = DrainBarrierState {
            draining: false,
            active: DRAIN_BARRIER_ACTIVE_MASK,
        };
        assert_eq!(DrainBarrierFsm::check_invariants(&sat), Ok(()));
        let sat_next = DrainBarrierFsm::step(&sat, &DrainBarrierEvent::Enter).unwrap();
        assert!(!sat_next.state.draining);
        assert_eq!(sat_next.state.active, DRAIN_BARRIER_ACTIVE_MASK);

        // Anti-vacuity invariant check.
        assert_eq!(
            DrainBarrierFsm::check_invariants(&s_over),
            Err("ActiveCountWithin63BitMask")
        );
    }
}
