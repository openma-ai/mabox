//! Pure Sans-I/O Bidirectional Multiplexed Stream Flow-Control & Half-Close FSM
//! (`crates/mabox-proxy/src/ingress_tunnel.rs` `StreamSlot` + `active_halves`, `INV-S8`, `INV-L3`).
//!
//! Guarantees by construction:
//! 1. Receive credit never underflows (`consume_recv_credit` fails closed and
//!    marks `closed = true` on credit violation, emitting `CloseAndReset`).
//! 2. Receive window replenishment caps at `initial_window` and never mutates
//!    after `closed = true` (closing Bug #32).
//! 3. Outbound `WINDOW_UPDATE` ignores zero-delta frames (zero spurious wakeups)
//!    and caps `send_window <= max_send_window` so a peer cannot overflow credit
//!    to `u32::MAX` (closing Bug #32).
//! 4. Two-half close tracking (`active_halves: 2 -> 1 -> 0`) emits
//!    `RemoveStream` **exactly once** on the final half exit (`1 -> 0`).

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure Sans-I/O state of one bidirectional `MaboxMux` stream slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct MuxStreamFlowState {
    pub initial_window: u32,
    pub max_send_window: u32,
    pub recv_window: u32,
    pub send_window: u32,
    pub unacked_recv: u32,
    pub active_halves: u8,
    pub closed: bool,
}

impl MuxStreamFlowState {
    /// Creates an open bidirectional stream with 2 active halves and symmetric initial credit.
    #[must_use]
    pub const fn new(initial_window: u32, max_send_window: u32) -> Self {
        let max_send = if max_send_window < initial_window {
            initial_window
        } else {
            max_send_window
        };
        Self {
            initial_window,
            max_send_window: max_send,
            recv_window: initial_window,
            send_window: initial_window,
            unacked_recv: 0,
            active_halves: 2,
            closed: false,
        }
    }

    /// Consumes `len` bytes of peer receive credit on an inbound `FRAME_DATA`.
    ///
    /// Returns `false` (and latches `closed = true`) when already closed or
    /// when `len > recv_window`, signaling the shell to emit `FRAME_RST`.
    pub const fn consume_recv_credit(&mut self, len: u32) -> bool {
        if self.closed || len > self.recv_window {
            self.closed = true;
            return false;
        }
        self.recv_window -= len;
        true
    }

    /// Records `len` inbound bytes successfully written to the local stream and
    /// returns `Some(grant)` when accumulated `unacked_recv >= threshold` should
    /// trigger `FRAME_WINDOW_UPDATE`.
    pub fn record_inbound_delivered(&mut self, len: u32, threshold: u32) -> Option<u32> {
        if self.closed {
            return None;
        }
        self.unacked_recv = self.unacked_recv.saturating_add(len);
        if self.unacked_recv >= threshold && self.unacked_recv > 0 {
            let grant = self.unacked_recv;
            self.unacked_recv = 0;
            self.recv_window = self
                .recv_window
                .saturating_add(grant)
                .min(self.initial_window);
            Some(grant)
        } else {
            None
        }
    }

    /// Applies an inbound `FRAME_WINDOW_UPDATE(delta)` from the remote peer.
    ///
    /// Returns `true` iff credit was added to an open stream and blocked
    /// outbound writers should be notified (Bug #32: ignores `delta == 0`,
    /// ignores closed streams, and caps `send_window <= max_send_window`).
    pub fn apply_window_update(&mut self, delta: u32) -> bool {
        if self.closed || delta == 0 {
            return false;
        }
        self.send_window = self
            .send_window
            .saturating_add(delta)
            .min(self.max_send_window);
        true
    }

    /// Grants up to `min(wanted, max_payload, send_window)` outbound bytes.
    #[must_use]
    pub fn take_send_credit(&mut self, wanted: u32, max_payload: u32) -> u32 {
        if self.closed || self.send_window == 0 {
            return 0;
        }
        let grant = self.send_window.min(wanted.min(max_payload));
        self.send_window -= grant;
        grant
    }

    /// Permanently marks this stream closed (absorbing). Returns `true` on the
    /// first transition `false -> true`.
    pub const fn mark_closed(&mut self) -> bool {
        if self.closed {
            false
        } else {
            self.closed = true;
            true
        }
    }

    /// Records exit of one pump half (`inbound` or `outbound`).
    ///
    /// Returns `true` **exactly once** when `active_halves` drops `1 -> 0`,
    /// instructing the shell to remove `stream_id` from the active stream table.
    pub const fn close_half(&mut self) -> bool {
        if self.active_halves == 0 {
            return false;
        }
        self.active_halves -= 1;
        self.active_halves == 0
    }

    /// Checks flow-control window and half-close invariants.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if any window bound or half-count is violated.
    pub const fn check_invariants(self) -> Result<(), &'static str> {
        if self.recv_window > self.initial_window {
            return Err("RecvWindowWithinInitialCap");
        }
        if self.send_window > self.max_send_window {
            return Err("SendWindowWithinMaxCap");
        }
        if self.active_halves > 2 {
            return Err("ActiveHalvesAtMostTwo");
        }
        Ok(())
    }
}

/// Input events driving [`MuxStreamFlowFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MuxStreamFlowEvent {
    InboundData { len: u32 },
    InboundDelivered { len: u32, threshold: u32 },
    PeerWindowUpdate { delta: u32 },
    TakeSendCredit { wanted: u32, max_payload: u32 },
    MarkClosed,
    CloseHalf,
}

/// Declarative side-effects emitted by [`MuxStreamFlowFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MuxStreamFlowEffect {
    CloseAndReset,
    SendWindowUpdate(u32),
    NotifySendWaiters,
    GrantSendBytes(u32),
    RemoveStreamFromRegistry,
}

/// Pure Sans-I/O multiplexed stream flow-control & half-close FSM (`INV-S8`, `INV-L3`).
pub struct MuxStreamFlowFsm;

impl PureStateMachine for MuxStreamFlowFsm {
    type State = MuxStreamFlowState;
    type Event = MuxStreamFlowEvent;
    type Effect = MuxStreamFlowEffect;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            MuxStreamFlowEvent::InboundData { len } => {
                if !next.consume_recv_credit(len) {
                    effects.push(MuxStreamFlowEffect::CloseAndReset);
                }
            }
            MuxStreamFlowEvent::InboundDelivered { len, threshold } => {
                if let Some(grant) = next.record_inbound_delivered(len, threshold) {
                    effects.push(MuxStreamFlowEffect::SendWindowUpdate(grant));
                }
            }
            MuxStreamFlowEvent::PeerWindowUpdate { delta } => {
                if next.apply_window_update(delta) {
                    effects.push(MuxStreamFlowEffect::NotifySendWaiters);
                }
            }
            MuxStreamFlowEvent::TakeSendCredit {
                wanted,
                max_payload,
            } => {
                let grant = next.take_send_credit(wanted, max_payload);
                if grant > 0 {
                    effects.push(MuxStreamFlowEffect::GrantSendBytes(grant));
                }
            }
            MuxStreamFlowEvent::MarkClosed => {
                if next.mark_closed() {
                    effects.push(MuxStreamFlowEffect::NotifySendWaiters);
                }
            }
            MuxStreamFlowEvent::CloseHalf => {
                if next.close_half() {
                    effects.push(MuxStreamFlowEffect::RemoveStreamFromRegistry);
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
    #[allow(clippy::too_many_lines)]
    fn mux_stream_flow_fsm_exhaustive_bfs_and_bug_32_contracts() {
        // max_send_window < initial_window clamps up to initial_window.
        let clamped_init = MuxStreamFlowState::new(8, 4);
        assert_eq!(clamped_init.max_send_window, 8);
        assert_eq!(clamped_init.recv_window, 8);
        assert_eq!(clamped_init.send_window, 8);
        assert_eq!(clamped_init.active_halves, 2);

        // Exhaustive BFS over small window (initial=4, max_send=6, threshold=2).
        let report = bfs_verify::<MuxStreamFlowFsm, _>(
            MuxStreamFlowState::new(4, 6),
            |_| {
                vec![
                    MuxStreamFlowEvent::InboundData { len: 2 },
                    MuxStreamFlowEvent::InboundData { len: 3 },
                    MuxStreamFlowEvent::InboundDelivered {
                        len: 2,
                        threshold: 2,
                    },
                    MuxStreamFlowEvent::PeerWindowUpdate { delta: 0 },
                    MuxStreamFlowEvent::PeerWindowUpdate { delta: 4 },
                    MuxStreamFlowEvent::TakeSendCredit {
                        wanted: 3,
                        max_payload: 2,
                    },
                    MuxStreamFlowEvent::MarkClosed,
                    MuxStreamFlowEvent::CloseHalf,
                ]
            },
            4096,
        )
        .expect("MuxStreamFlowFsm BFS must succeed");
        assert!(!report.truncated);
        assert!(report.states_explored >= 32);

        // Exact credit accounting + Bug #32 contracts.
        let mut s = MuxStreamFlowState::new(8, 12);
        // Consume 6 of 8 bytes recv credit, then exact remaining 2 bytes (len == recv_window succeeds).
        let d1 = MuxStreamFlowFsm::step(&s, &MuxStreamFlowEvent::InboundData { len: 6 }).unwrap();
        assert_eq!(d1.effects, Vec::new());
        assert_eq!(d1.state.recv_window, 2);
        let d_exact =
            MuxStreamFlowFsm::step(&d1.state, &MuxStreamFlowEvent::InboundData { len: 2 }).unwrap();
        assert_eq!(d_exact.effects, Vec::new());
        assert_eq!(d_exact.state.recv_window, 0);
        s = d1.state;

        // Deliver 3 bytes (< threshold 4): accumulates unacked, no WINDOW_UPDATE yet.
        let del1 = MuxStreamFlowFsm::step(
            &s,
            &MuxStreamFlowEvent::InboundDelivered {
                len: 3,
                threshold: 4,
            },
        )
        .unwrap();
        assert_eq!(del1.effects, Vec::new());
        assert_eq!(del1.state.unacked_recv, 3);
        s = del1.state;

        // Deliver 0 bytes at threshold 0: must NOT emit zero-byte WINDOW_UPDATE.
        let zero_del = MuxStreamFlowFsm::step(
            &MuxStreamFlowState::new(8, 12),
            &MuxStreamFlowEvent::InboundDelivered {
                len: 0,
                threshold: 0,
            },
        )
        .unwrap();
        assert_eq!(zero_del.effects, Vec::new());

        // Deliver 1 more byte (3 + 1 == 4 >= threshold 4): replenishes recv_window (2+4=6) and emits update.
        let del2 = MuxStreamFlowFsm::step(
            &s,
            &MuxStreamFlowEvent::InboundDelivered {
                len: 1,
                threshold: 4,
            },
        )
        .unwrap();
        assert_eq!(del2.effects, vec![MuxStreamFlowEffect::SendWindowUpdate(4)]);
        assert_eq!(del2.state.recv_window, 6);
        assert_eq!(del2.state.unacked_recv, 0);
        s = del2.state;

        // Over-delivery replenishment clamps recv_window <= initial_window (8).
        let del_cap = MuxStreamFlowFsm::step(
            &s,
            &MuxStreamFlowEvent::InboundDelivered {
                len: 10,
                threshold: 4,
            },
        )
        .unwrap();
        assert_eq!(del_cap.state.recv_window, 8);

        // Bug #32: zero-delta WINDOW_UPDATE must NOT wake waiters.
        let wu0 =
            MuxStreamFlowFsm::step(&s, &MuxStreamFlowEvent::PeerWindowUpdate { delta: 0 }).unwrap();
        assert_eq!(wu0.effects, Vec::new());

        // Bug #32: huge WINDOW_UPDATE caps send_window at max_send_window (12) and notifies once.
        let wu_big =
            MuxStreamFlowFsm::step(&s, &MuxStreamFlowEvent::PeerWindowUpdate { delta: 100 })
                .unwrap();
        assert_eq!(wu_big.state.send_window, 12);
        assert_eq!(wu_big.effects, vec![MuxStreamFlowEffect::NotifySendWaiters]);
        s = wu_big.state;

        // TakeSendCredit caps by max_payload (4 < wanted 10) and decrements send_window (12 -> 8).
        let tk1 = MuxStreamFlowFsm::step(
            &s,
            &MuxStreamFlowEvent::TakeSendCredit {
                wanted: 10,
                max_payload: 4,
            },
        )
        .unwrap();
        assert_eq!(tk1.effects, vec![MuxStreamFlowEffect::GrantSendBytes(4)]);
        assert_eq!(tk1.state.send_window, 8);
        // TakeSendCredit when wanted < max_payload and send_window < wanted grants send_window.
        let mut low_send = tk1.state;
        low_send.send_window = 2;
        let tk2 = MuxStreamFlowFsm::step(
            &low_send,
            &MuxStreamFlowEvent::TakeSendCredit {
                wanted: 5,
                max_payload: 10,
            },
        )
        .unwrap();
        assert_eq!(tk2.effects, vec![MuxStreamFlowEffect::GrantSendBytes(2)]);
        assert_eq!(tk2.state.send_window, 0);
        // Exhausted send_window yields 0 (no GrantSendBytes effect).
        let tk0 = MuxStreamFlowFsm::step(
            &tk2.state,
            &MuxStreamFlowEvent::TakeSendCredit {
                wanted: 5,
                max_payload: 10,
            },
        )
        .unwrap();
        assert_eq!(tk0.effects, Vec::new());

        // Receive credit violation (> recv_window=6) closes stream and emits CloseAndReset.
        let viol = MuxStreamFlowFsm::step(&s, &MuxStreamFlowEvent::InboundData { len: 7 }).unwrap();
        assert!(viol.state.closed);
        assert_eq!(viol.effects, vec![MuxStreamFlowEffect::CloseAndReset]);
        let closed_s = viol.state;
        // Once closed: MarkClosed is no-op, InboundData rejects, InboundDelivered/PeerWindowUpdate/TakeSendCredit no-op.
        assert_eq!(
            MuxStreamFlowFsm::step(&closed_s, &MuxStreamFlowEvent::MarkClosed)
                .unwrap()
                .effects,
            Vec::new()
        );
        assert_eq!(
            MuxStreamFlowFsm::step(
                &closed_s,
                &MuxStreamFlowEvent::InboundDelivered {
                    len: 4,
                    threshold: 1
                }
            )
            .unwrap()
            .effects,
            Vec::new()
        );
        assert_eq!(
            MuxStreamFlowFsm::step(
                &closed_s,
                &MuxStreamFlowEvent::PeerWindowUpdate { delta: 4 }
            )
            .unwrap()
            .effects,
            Vec::new()
        );
        assert_eq!(
            MuxStreamFlowFsm::step(
                &closed_s,
                &MuxStreamFlowEvent::TakeSendCredit {
                    wanted: 4,
                    max_payload: 4
                }
            )
            .unwrap()
            .effects,
            Vec::new()
        );

        // Explicit MarkClosed on open stream notifies waiters once.
        let mc = MuxStreamFlowFsm::step(&s, &MuxStreamFlowEvent::MarkClosed).unwrap();
        assert!(mc.state.closed);
        assert_eq!(mc.effects, vec![MuxStreamFlowEffect::NotifySendWaiters]);

        // Two-half close emits RemoveStreamFromRegistry strictly on 1 -> 0, never on 2 -> 1 or 0 -> 0.
        let h1 = MuxStreamFlowFsm::step(&closed_s, &MuxStreamFlowEvent::CloseHalf).unwrap();
        assert_eq!(h1.state.active_halves, 1);
        assert_eq!(h1.effects, Vec::new());
        let h2 = MuxStreamFlowFsm::step(&h1.state, &MuxStreamFlowEvent::CloseHalf).unwrap();
        assert_eq!(h2.state.active_halves, 0);
        assert_eq!(
            h2.effects,
            vec![MuxStreamFlowEffect::RemoveStreamFromRegistry]
        );
        let h3 = MuxStreamFlowFsm::step(&h2.state, &MuxStreamFlowEvent::CloseHalf).unwrap();
        assert_eq!(h3.state.active_halves, 0);
        assert_eq!(h3.effects, Vec::new());

        // Anti-vacuity invariant checks on corrupted states.
        let mut bad_recv = MuxStreamFlowState::new(8, 12);
        bad_recv.recv_window = 9;
        assert_eq!(
            MuxStreamFlowFsm::check_invariants(&bad_recv),
            Err("RecvWindowWithinInitialCap")
        );
        let mut bad_send = MuxStreamFlowState::new(8, 12);
        bad_send.send_window = 13;
        assert_eq!(
            MuxStreamFlowFsm::check_invariants(&bad_send),
            Err("SendWindowWithinMaxCap")
        );
        let mut bad_halves = MuxStreamFlowState::new(8, 12);
        bad_halves.active_halves = 3;
        assert_eq!(
            MuxStreamFlowFsm::check_invariants(&bad_halves),
            Err("ActiveHalvesAtMostTwo")
        );
    }
}
