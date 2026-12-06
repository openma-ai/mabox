//! Pure Sans-I/O Reverse-Tunnel Stream Lifecycle & Replica Drain FSM
//! (mirrors `formal/tla/ProxyTunnelResumeDrain.tla`, `INV-S8`, `INV-L3`).
//!
//! Delegated by `crates/mabox-proxy/src/ingress_tunnel.rs` to enforce:
//! - Reserved guest-agent port `0` is strictly blocked from browser preview traffic.
//! - Draining replicas reject all new stream opens immediately (`DRAINING:`).
//! - Hard concurrency ceilings are enforced atomically (`BUSY:`).
//! - Cancelling a pending stream open cleans up pending state with zero leaks.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Reserved `MaboxMux` port that targets `mabox-guest-agent` (never exposed to browser preview).
pub const RESERVED_GUEST_AGENT_MUX_PORT: u16 = 0;

/// Replica lifecycle phase as observed by the edge reverse-tunnel router.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum ReplicaTunnelPhase {
    Active,
    Draining,
    Closed,
}

/// Pure admission verdict for a single `MaboxMux` stream open request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TunnelOpenDecision {
    Admit,
    RejectReservedGuestAgentPort,
    RejectDraining,
    RejectClosed,
    RejectBusy,
    RejectStaleFence,
    RejectWakeRequired,
}

/// Pure admission guard shared between edge proxy and worker reverse-tunnel acceptor (`INV-S8`).
#[must_use]
#[allow(clippy::fn_params_excessive_bools, clippy::too_many_arguments)]
pub const fn evaluate_tunnel_stream_open(
    is_browser_preview: bool,
    guest_port: u16,
    phase: ReplicaTunnelPhase,
    is_dormant: bool,
    active_streams: u32,
    hard_concurrency: Option<u32>,
    expected_fence: Option<u64>,
    observed_fence: u64,
) -> TunnelOpenDecision {
    if is_browser_preview && guest_port == RESERVED_GUEST_AGENT_MUX_PORT {
        return TunnelOpenDecision::RejectReservedGuestAgentPort;
    }
    match phase {
        ReplicaTunnelPhase::Closed => return TunnelOpenDecision::RejectClosed,
        ReplicaTunnelPhase::Draining => return TunnelOpenDecision::RejectDraining,
        ReplicaTunnelPhase::Active => {}
    }
    if let Some(exp) = expected_fence
        && exp != observed_fence
    {
        return TunnelOpenDecision::RejectStaleFence;
    }
    if is_dormant && guest_port != RESERVED_GUEST_AGENT_MUX_PORT {
        return TunnelOpenDecision::RejectWakeRequired;
    }
    if let Some(limit) = hard_concurrency
        && active_streams >= limit
    {
        return TunnelOpenDecision::RejectBusy;
    }
    TunnelOpenDecision::Admit
}

/// Pure state for one worker replica reverse-tunnel endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TunnelReplicaState {
    pub phase: ReplicaTunnelPhase,
    pub fence_token: u64,
    pub hard_concurrency: u32,
    pub pending_opens: BTreeSet<u32>,
    pub active_streams: BTreeSet<u32>,
}

impl TunnelReplicaState {
    /// Creates an active replica tunnel with the given concurrency ceiling.
    #[must_use]
    pub const fn new(hard_concurrency: u32, fence_token: u64) -> Self {
        Self {
            phase: ReplicaTunnelPhase::Active,
            fence_token,
            hard_concurrency,
            pending_opens: BTreeSet::new(),
            active_streams: BTreeSet::new(),
        }
    }

    /// Total in-flight streams (pending + active).
    #[must_use]
    pub fn in_flight_count(&self) -> u32 {
        u32::try_from(
            self.pending_opens
                .len()
                .saturating_add(self.active_streams.len()),
        )
        .unwrap_or(u32::MAX)
    }
}

/// Events driving [`TunnelReplicaFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TunnelReplicaEvent {
    BeginOpen {
        stream_id: u32,
        guest_port: u16,
        is_browser_preview: bool,
        fence: u64,
    },
    AckOpen {
        stream_id: u32,
    },
    /// Async cancel-safety event: caller dropped the `open_stream` future mid-`.await`.
    CancelOpen {
        stream_id: u32,
    },
    CloseStream {
        stream_id: u32,
    },
    BeginDrain,
    FinishDrain,
}

/// Declarative effects emitted by [`TunnelReplicaFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TunnelReplicaEffect {
    SendOpenFrame { stream_id: u32 },
    SendRstFrame { stream_id: u32 },
    BroadcastReplicaDraining,
    EvictReplicaFromPool,
}

/// Rejection errors returned by [`TunnelReplicaFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum TunnelReplicaError {
    Rejected(TunnelOpenDecision),
    DuplicateStreamId,
    UnknownPendingStream,
    UnknownActiveStream,
    DrainStillHasInFlightStreams,
}

/// Pure Sans-I/O reverse-tunnel & drain state machine (`INV-S8`, `INV-L3`).
pub struct TunnelReplicaFsm;

impl PureStateMachine for TunnelReplicaFsm {
    type State = TunnelReplicaState;
    type Event = TunnelReplicaEvent;
    type Effect = TunnelReplicaEffect;
    type Error = TunnelReplicaError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            TunnelReplicaEvent::BeginOpen {
                stream_id,
                guest_port,
                is_browser_preview,
                fence,
            } => {
                if next.pending_opens.contains(&stream_id)
                    || next.active_streams.contains(&stream_id)
                {
                    return Err(TunnelReplicaError::DuplicateStreamId);
                }
                let decision = evaluate_tunnel_stream_open(
                    is_browser_preview,
                    guest_port,
                    next.phase,
                    false,
                    next.in_flight_count(),
                    Some(next.hard_concurrency),
                    Some(fence),
                    next.fence_token,
                );
                if decision != TunnelOpenDecision::Admit {
                    return Err(TunnelReplicaError::Rejected(decision));
                }
                next.pending_opens.insert(stream_id);
                effects.push(TunnelReplicaEffect::SendOpenFrame { stream_id });
            }
            TunnelReplicaEvent::AckOpen { stream_id } => {
                if !next.pending_opens.remove(&stream_id) {
                    return Err(TunnelReplicaError::UnknownPendingStream);
                }
                next.active_streams.insert(stream_id);
            }
            TunnelReplicaEvent::CancelOpen { stream_id } => {
                if !next.pending_opens.remove(&stream_id) {
                    return Err(TunnelReplicaError::UnknownPendingStream);
                }
                effects.push(TunnelReplicaEffect::SendRstFrame { stream_id });
            }
            TunnelReplicaEvent::CloseStream { stream_id } => {
                if !next.active_streams.remove(&stream_id) {
                    return Err(TunnelReplicaError::UnknownActiveStream);
                }
            }
            TunnelReplicaEvent::BeginDrain => {
                if next.phase == ReplicaTunnelPhase::Active {
                    next.phase = ReplicaTunnelPhase::Draining;
                    effects.push(TunnelReplicaEffect::BroadcastReplicaDraining);
                }
            }
            TunnelReplicaEvent::FinishDrain => {
                if next.phase != ReplicaTunnelPhase::Draining {
                    return Err(TunnelReplicaError::Rejected(
                        TunnelOpenDecision::RejectClosed,
                    ));
                }
                if !next.pending_opens.is_empty() || !next.active_streams.is_empty() {
                    return Err(TunnelReplicaError::DrainStillHasInFlightStreams);
                }
                next.phase = ReplicaTunnelPhase::Closed;
                effects.push(TunnelReplicaEffect::EvictReplicaFromPool);
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // INV-S8a: Pending and active stream sets are strictly disjoint.
        if !state.pending_opens.is_disjoint(&state.active_streams) {
            return Err("INV-S8: stream appears in both pending and active sets");
        }
        // INV-S8b: Total in-flight streams never exceed hard_concurrency.
        if state.in_flight_count() > state.hard_concurrency {
            return Err("INV-S8: in_flight exceeds hard_concurrency");
        }
        // INV-S8c: Closed replicas have zero remaining pending or active streams.
        if state.phase == ReplicaTunnelPhase::Closed && state.in_flight_count() != 0 {
            return Err("INV-S8: Closed replica retains leaked streams");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_tunnel_replica_lifecycle_and_cancel_safety() {
        let initial = TunnelReplicaState::new(2, 1);
        let events = vec![
            TunnelReplicaEvent::BeginOpen {
                stream_id: 1,
                guest_port: 8080,
                is_browser_preview: true,
                fence: 1,
            },
            TunnelReplicaEvent::BeginOpen {
                stream_id: 2,
                guest_port: 0,
                is_browser_preview: true,
                fence: 1,
            },
            TunnelReplicaEvent::BeginOpen {
                stream_id: 2,
                guest_port: 3000,
                is_browser_preview: false,
                fence: 1,
            },
            TunnelReplicaEvent::BeginOpen {
                stream_id: 3,
                guest_port: 3000,
                is_browser_preview: false,
                fence: 0,
            },
            TunnelReplicaEvent::AckOpen { stream_id: 1 },
            TunnelReplicaEvent::AckOpen { stream_id: 2 },
            TunnelReplicaEvent::CancelOpen { stream_id: 1 },
            TunnelReplicaEvent::CancelOpen { stream_id: 2 },
            TunnelReplicaEvent::CloseStream { stream_id: 1 },
            TunnelReplicaEvent::CloseStream { stream_id: 2 },
            TunnelReplicaEvent::BeginDrain,
            TunnelReplicaEvent::FinishDrain,
        ];
        let stats = bfs_verify::<TunnelReplicaFsm, _>(initial, |_| events.clone(), 5_000)
            .expect("TunnelReplicaFsm must preserve INV-S8 across all reachable states");
        assert!(!stats.truncated);
        assert!(stats.states_explored >= 15);
        assert!(stats.transitions_checked >= 100);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tunnel_admission_drain_and_anti_vacuity_invariants() {
        // Dormant replica blocks app ports (wake required) but allows control mux port 0.
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                8080,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                Some(1),
                1,
            ),
            TunnelOpenDecision::RejectWakeRequired
        );
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                RESERVED_GUEST_AGENT_MUX_PORT,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                Some(1),
                1,
            ),
            TunnelOpenDecision::Admit
        );

        let s0 = TunnelReplicaState::new(2, 7);
        assert_eq!(s0.in_flight_count(), 0);
        // FinishDrain before BeginDrain is rejected.
        assert_eq!(
            TunnelReplicaFsm::step(&s0, &TunnelReplicaEvent::FinishDrain),
            Err(TunnelReplicaError::Rejected(
                TunnelOpenDecision::RejectClosed
            ))
        );
        assert_eq!(
            TunnelReplicaFsm::step(&s0, &TunnelReplicaEvent::CancelOpen { stream_id: 99 }),
            Err(TunnelReplicaError::UnknownPendingStream)
        );
        assert_eq!(
            TunnelReplicaFsm::step(&s0, &TunnelReplicaEvent::CloseStream { stream_id: 99 }),
            Err(TunnelReplicaError::UnknownActiveStream)
        );

        let s1 = TunnelReplicaFsm::step(
            &s0,
            &TunnelReplicaEvent::BeginOpen {
                stream_id: 1,
                guest_port: 8080,
                is_browser_preview: false,
                fence: 7,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s1.in_flight_count(), 1);
        let s2 = TunnelReplicaFsm::step(
            &s1,
            &TunnelReplicaEvent::BeginOpen {
                stream_id: 2,
                guest_port: 8080,
                is_browser_preview: false,
                fence: 7,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s2.in_flight_count(), 2);
        // Third concurrent stream hits hard_concurrency ceiling.
        assert_eq!(
            TunnelReplicaFsm::step(
                &s2,
                &TunnelReplicaEvent::BeginOpen {
                    stream_id: 3,
                    guest_port: 8080,
                    is_browser_preview: false,
                    fence: 7,
                },
            ),
            Err(TunnelReplicaError::Rejected(TunnelOpenDecision::RejectBusy))
        );

        let s3 =
            TunnelReplicaFsm::step(&s2, &TunnelReplicaEvent::CancelOpen { stream_id: 2 }).unwrap();
        assert_eq!(
            s3.effects,
            vec![TunnelReplicaEffect::SendRstFrame { stream_id: 2 }]
        );
        assert_eq!(s3.state.in_flight_count(), 1);

        let s4 = TunnelReplicaFsm::step(&s3.state, &TunnelReplicaEvent::AckOpen { stream_id: 1 })
            .unwrap()
            .state;
        let draining = TunnelReplicaFsm::step(&s4, &TunnelReplicaEvent::BeginDrain)
            .unwrap()
            .state;
        assert_eq!(
            TunnelReplicaFsm::step(&draining, &TunnelReplicaEvent::FinishDrain),
            Err(TunnelReplicaError::DrainStillHasInFlightStreams)
        );
        let drained =
            TunnelReplicaFsm::step(&draining, &TunnelReplicaEvent::CloseStream { stream_id: 1 })
                .unwrap()
                .state;
        let closed = TunnelReplicaFsm::step(&drained, &TunnelReplicaEvent::FinishDrain).unwrap();
        assert_eq!(closed.state.phase, ReplicaTunnelPhase::Closed);
        assert_eq!(
            closed.effects,
            vec![TunnelReplicaEffect::EvictReplicaFromPool]
        );

        // Anti-vacuity: corrupted states violate check_invariants.
        let mut overlap = s0.clone();
        overlap.pending_opens.insert(1);
        overlap.active_streams.insert(1);
        assert!(TunnelReplicaFsm::check_invariants(&overlap).is_err());

        let mut overloaded = s0.clone();
        overloaded.active_streams.extend([1, 2, 3]);
        assert!(TunnelReplicaFsm::check_invariants(&overloaded).is_err());

        let mut leaked_closed = closed.state;
        leaked_closed.pending_opens.insert(5);
        assert!(TunnelReplicaFsm::check_invariants(&leaked_closed).is_err());
    }
}
