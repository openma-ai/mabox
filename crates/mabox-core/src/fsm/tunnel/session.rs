//! Pure Sans-I/O Reverse-Tunnel Stream Lifecycle & Replica Drain FSM
//! (mirrors `formal/tla/ProxyTunnelResumeDrain.tla`, `INV-S8`, `INV-L3`).
//!
//! Delegated by `crates/mabox-proxy/src/ingress_tunnel.rs` to enforce:
//! - Reserved guest-agent port `0` is strictly blocked from browser preview traffic.
//! - Draining replicas reject all new stream opens immediately (`DRAINING:`).
//! - Hard concurrency ceilings are enforced atomically (`BUSY:`).
//! - Dormant sandboxes require compute wake for non-zero ports (`WAKE_REQUIRED:`)
//!   and strictly reject missing or stale fences when fenced (`E_STALE_FENCE:`).
//! - Edge `PendingOpenGuard` cancel-safety is driven by [`EdgeStreamOpenFsm`] so
//!   cancelling a pending open mid-`.await` cleans up slots and emits `FRAME_RST`
//!   with zero leaks.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Reserved `MaboxMux` port that targets `mabox-guest-agent` (never exposed to browser preview).
pub const RESERVED_GUEST_AGENT_MUX_PORT: u16 = 0;

/// Wire error prefix when a replica's authoritative `hard_concurrency` ceiling is saturated.
pub const MUX_OPEN_ERR_BUSY_PREFIX: &str = "BUSY:";
/// Wire error prefix when a worker or replica is draining.
pub const MUX_OPEN_ERR_DRAINING_PREFIX: &str = "DRAINING:";
/// Wire error prefix when a `Dormant` sandbox receives a non-zero business port stream.
pub const MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX: &str = "WAKE_REQUIRED:";
/// Wire error prefix when a `Dormant` stream carries a missing or stale `fence_token`.
pub const MUX_OPEN_ERR_STALE_FENCE_PREFIX: &str = "E_STALE_FENCE:";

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

impl TunnelOpenDecision {
    /// Returns the canonical wire error prefix for decisions that produce
    /// structured pre-first-byte worker rejections.
    #[must_use]
    pub const fn wire_error_prefix(self) -> Option<&'static str> {
        match self {
            Self::RejectBusy => Some(MUX_OPEN_ERR_BUSY_PREFIX),
            Self::RejectDraining => Some(MUX_OPEN_ERR_DRAINING_PREFIX),
            Self::RejectWakeRequired => Some(MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX),
            Self::RejectStaleFence => Some(MUX_OPEN_ERR_STALE_FENCE_PREFIX),
            Self::Admit | Self::RejectReservedGuestAgentPort | Self::RejectClosed => None,
        }
    }

    /// Returns `true` iff this verdict represents a pre-first-byte rejection
    /// that is safe to retry on another healthy replica.
    #[must_use]
    pub const fn is_pre_first_byte_retryable(self) -> bool {
        matches!(self, Self::RejectBusy | Self::RejectDraining)
    }
}

/// Returns `true` iff a worker `FRAME_OPEN_ERR` message indicates a retryable
/// pre-first-byte saturation or drain rejection (`BUSY:` or `DRAINING:`).
#[must_use]
pub fn is_pre_first_byte_retryable_open_message(message: &str) -> bool {
    message.contains(MUX_OPEN_ERR_BUSY_PREFIX) || message.contains(MUX_OPEN_ERR_DRAINING_PREFIX)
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
    if is_dormant && guest_port != RESERVED_GUEST_AGENT_MUX_PORT {
        return TunnelOpenDecision::RejectWakeRequired;
    }
    if let Some(exp) = expected_fence {
        if exp != observed_fence {
            return TunnelOpenDecision::RejectStaleFence;
        }
    } else if is_dormant && observed_fence > 0 {
        // A fenced Dormant sandbox must reject unfenced stream opens.
        return TunnelOpenDecision::RejectStaleFence;
    }
    if let Some(limit) = hard_concurrency
        && active_streams >= limit
    {
        return TunnelOpenDecision::RejectBusy;
    }
    TunnelOpenDecision::Admit
}

// ---------------------------------------------------------------------------
// Edge-Side Pending Stream Open Cancel-Safety FSM (`PendingOpenGuard`)
// ---------------------------------------------------------------------------

/// Lifecycle phase of a single edge-side `open_raw_stream` handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum EdgeOpenPhase {
    /// Stream slot and pending reply entry are registered; `FRAME_OPEN` is not queued yet.
    Allocated,
    /// `FRAME_OPEN` has been queued on the tunnel writer; cancellation MUST emit `FRAME_RST`.
    FrameQueued,
    /// Worker replied `FRAME_OPEN_OK`; pending entry removed and stream slot handed to pumps.
    Active,
    /// Handshake terminated (rejected, timed out, cancelled, or transport closed); all maps clean.
    Closed,
}

/// Pure state of one edge-side `PendingOpenGuard` (`INV-S8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct EdgeStreamOpenState {
    pub phase: EdgeOpenPhase,
    pub pending_registered: bool,
    pub slot_registered: bool,
}

impl EdgeStreamOpenState {
    /// Creates an initially allocated pending-open guard state.
    #[must_use]
    pub const fn allocated() -> Self {
        Self {
            phase: EdgeOpenPhase::Allocated,
            pending_registered: true,
            slot_registered: true,
        }
    }
}

/// Events driving [`EdgeStreamOpenFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum EdgeStreamOpenEvent {
    /// `FRAME_OPEN` was successfully enqueued on the outbound mux channel.
    OpenFrameQueued,
    /// Worker accepted the stream (`FRAME_OPEN_OK`).
    ReceiveOpenOk,
    /// Worker explicitly rejected the stream (`FRAME_OPEN_ERR`) or the tunnel closed.
    ReceiveOpenErrOrTunnelClosed,
    /// Future dropped (cancellation, timeout, or early error exit).
    DropGuard,
}

/// Declarative cleanup effects emitted by [`EdgeStreamOpenFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum EdgeStreamOpenEffect {
    RemovePending,
    RemoveAndCloseSlot,
    SendRst,
}

/// Rejection errors returned by [`EdgeStreamOpenFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum EdgeStreamOpenError {
    InvalidPhaseTransition,
}

/// Pure Sans-I/O cancel-safety FSM embedded directly in `PendingOpenGuard` (`INV-S8`).
pub struct EdgeStreamOpenFsm;

impl PureStateMachine for EdgeStreamOpenFsm {
    type State = EdgeStreamOpenState;
    type Event = EdgeStreamOpenEvent;
    type Effect = EdgeStreamOpenEffect;
    type Error = EdgeStreamOpenError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match (state.phase, *event) {
            (EdgeOpenPhase::Allocated, EdgeStreamOpenEvent::OpenFrameQueued) => {
                next.phase = EdgeOpenPhase::FrameQueued;
            }
            (EdgeOpenPhase::FrameQueued, EdgeStreamOpenEvent::ReceiveOpenOk) => {
                next.phase = EdgeOpenPhase::Active;
                next.pending_registered = false;
                effects.push(EdgeStreamOpenEffect::RemovePending);
            }
            (
                EdgeOpenPhase::Allocated | EdgeOpenPhase::FrameQueued,
                EdgeStreamOpenEvent::ReceiveOpenErrOrTunnelClosed,
            )
            | (EdgeOpenPhase::Allocated, EdgeStreamOpenEvent::DropGuard) => {
                next.phase = EdgeOpenPhase::Closed;
                next.pending_registered = false;
                next.slot_registered = false;
                effects.push(EdgeStreamOpenEffect::RemovePending);
                effects.push(EdgeStreamOpenEffect::RemoveAndCloseSlot);
            }
            (EdgeOpenPhase::FrameQueued, EdgeStreamOpenEvent::DropGuard) => {
                next.phase = EdgeOpenPhase::Closed;
                next.pending_registered = false;
                next.slot_registered = false;
                effects.push(EdgeStreamOpenEffect::RemovePending);
                effects.push(EdgeStreamOpenEffect::RemoveAndCloseSlot);
                effects.push(EdgeStreamOpenEffect::SendRst);
            }
            (EdgeOpenPhase::Active | EdgeOpenPhase::Closed, EdgeStreamOpenEvent::DropGuard) => {}
            _ => return Err(EdgeStreamOpenError::InvalidPhaseTransition),
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        match state.phase {
            EdgeOpenPhase::Allocated | EdgeOpenPhase::FrameQueued => {
                if !state.pending_registered || !state.slot_registered {
                    return Err("INV-S8: pending open must keep both pending and slot entries");
                }
            }
            EdgeOpenPhase::Active => {
                if state.pending_registered || !state.slot_registered {
                    return Err("INV-S8: active stream must clear pending entry and keep slot");
                }
            }
            EdgeOpenPhase::Closed => {
                if state.pending_registered || state.slot_registered {
                    return Err("INV-S8: closed handshake leaked pending or slot entry");
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Worker-Side Replica Stream & Drain FSM
// ---------------------------------------------------------------------------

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
    fn exhaustive_bfs_edge_stream_open_cancel_safety() {
        let initial = EdgeStreamOpenState::allocated();
        let events = vec![
            EdgeStreamOpenEvent::OpenFrameQueued,
            EdgeStreamOpenEvent::ReceiveOpenOk,
            EdgeStreamOpenEvent::ReceiveOpenErrOrTunnelClosed,
            EdgeStreamOpenEvent::DropGuard,
        ];
        let stats = bfs_verify::<EdgeStreamOpenFsm, _>(initial, |_| events.clone(), 128)
            .expect("EdgeStreamOpenFsm must preserve INV-S8 cancel-safety");
        assert!(!stats.truncated);
        assert_eq!(stats.states_explored, 4);
    }

    #[test]
    fn edge_stream_open_fsm_covers_all_effects_and_anti_vacuity() {
        let s0 = EdgeStreamOpenState::allocated();
        // ReceiveOpenOk before OpenFrameQueued is invalid.
        assert_eq!(
            EdgeStreamOpenFsm::step(&s0, &EdgeStreamOpenEvent::ReceiveOpenOk),
            Err(EdgeStreamOpenError::InvalidPhaseTransition)
        );
        // Drop before OpenFrameQueued cleans up without sending FRAME_RST.
        let drop_early = EdgeStreamOpenFsm::step(&s0, &EdgeStreamOpenEvent::DropGuard).unwrap();
        assert_eq!(drop_early.state.phase, EdgeOpenPhase::Closed);
        assert_eq!(
            drop_early.effects,
            vec![
                EdgeStreamOpenEffect::RemovePending,
                EdgeStreamOpenEffect::RemoveAndCloseSlot,
            ]
        );
        // Dropping an already-closed guard is a no-op.
        let drop_closed =
            EdgeStreamOpenFsm::step(&drop_early.state, &EdgeStreamOpenEvent::DropGuard).unwrap();
        assert_eq!(drop_closed.effects, Vec::new());

        // Queue FRAME_OPEN, then cancel/timeout -> MUST send FRAME_RST!
        let queued = EdgeStreamOpenFsm::step(&s0, &EdgeStreamOpenEvent::OpenFrameQueued)
            .unwrap()
            .state;
        assert_eq!(queued.phase, EdgeOpenPhase::FrameQueued);
        let cancelled = EdgeStreamOpenFsm::step(&queued, &EdgeStreamOpenEvent::DropGuard).unwrap();
        assert_eq!(cancelled.state.phase, EdgeOpenPhase::Closed);
        assert_eq!(
            cancelled.effects,
            vec![
                EdgeStreamOpenEffect::RemovePending,
                EdgeStreamOpenEffect::RemoveAndCloseSlot,
                EdgeStreamOpenEffect::SendRst,
            ]
        );

        // Worker explicit error cleans up without sending redundant FRAME_RST.
        let err_closed =
            EdgeStreamOpenFsm::step(&queued, &EdgeStreamOpenEvent::ReceiveOpenErrOrTunnelClosed)
                .unwrap();
        assert_eq!(err_closed.state.phase, EdgeOpenPhase::Closed);
        assert_eq!(
            err_closed.effects,
            vec![
                EdgeStreamOpenEffect::RemovePending,
                EdgeStreamOpenEffect::RemoveAndCloseSlot,
            ]
        );

        // Worker OpenOk removes pending only, hands off slot, and subsequent DropGuard is no-op.
        let active = EdgeStreamOpenFsm::step(&queued, &EdgeStreamOpenEvent::ReceiveOpenOk).unwrap();
        assert_eq!(active.state.phase, EdgeOpenPhase::Active);
        assert_eq!(active.effects, vec![EdgeStreamOpenEffect::RemovePending]);
        let drop_active =
            EdgeStreamOpenFsm::step(&active.state, &EdgeStreamOpenEvent::DropGuard).unwrap();
        assert_eq!(drop_active.effects, Vec::new());

        // Anti-vacuity checks on corrupted EdgeStreamOpenState.
        let mut bad_alloc_pending = s0;
        bad_alloc_pending.pending_registered = false;
        assert!(EdgeStreamOpenFsm::check_invariants(&bad_alloc_pending).is_err());

        let mut bad_alloc_slot = s0;
        bad_alloc_slot.slot_registered = false;
        assert!(EdgeStreamOpenFsm::check_invariants(&bad_alloc_slot).is_err());

        let mut bad_active_pending = active.state;
        bad_active_pending.pending_registered = true;
        assert!(EdgeStreamOpenFsm::check_invariants(&bad_active_pending).is_err());

        let mut bad_active_slot = active.state;
        bad_active_slot.slot_registered = false;
        assert!(EdgeStreamOpenFsm::check_invariants(&bad_active_slot).is_err());

        let mut bad_closed_pending = cancelled.state;
        bad_closed_pending.pending_registered = true;
        assert!(EdgeStreamOpenFsm::check_invariants(&bad_closed_pending).is_err());

        let mut bad_closed_slot = cancelled.state;
        bad_closed_slot.slot_registered = true;
        assert!(EdgeStreamOpenFsm::check_invariants(&bad_closed_slot).is_err());
    }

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
        // Wire prefixes and pre-first-byte retryability classification.
        assert_eq!(
            TunnelOpenDecision::RejectBusy.wire_error_prefix(),
            Some(MUX_OPEN_ERR_BUSY_PREFIX)
        );
        assert_eq!(
            TunnelOpenDecision::RejectDraining.wire_error_prefix(),
            Some(MUX_OPEN_ERR_DRAINING_PREFIX)
        );
        assert_eq!(
            TunnelOpenDecision::RejectWakeRequired.wire_error_prefix(),
            Some(MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX)
        );
        assert_eq!(
            TunnelOpenDecision::RejectStaleFence.wire_error_prefix(),
            Some(MUX_OPEN_ERR_STALE_FENCE_PREFIX)
        );
        assert_eq!(TunnelOpenDecision::Admit.wire_error_prefix(), None);
        assert_eq!(
            TunnelOpenDecision::RejectReservedGuestAgentPort.wire_error_prefix(),
            None
        );
        assert_eq!(TunnelOpenDecision::RejectClosed.wire_error_prefix(), None);

        assert!(TunnelOpenDecision::RejectBusy.is_pre_first_byte_retryable());
        assert!(TunnelOpenDecision::RejectDraining.is_pre_first_byte_retryable());
        assert!(!TunnelOpenDecision::Admit.is_pre_first_byte_retryable());
        assert!(!TunnelOpenDecision::RejectStaleFence.is_pre_first_byte_retryable());
        assert!(!TunnelOpenDecision::RejectWakeRequired.is_pre_first_byte_retryable());
        assert!(is_pre_first_byte_retryable_open_message("BUSY: cap"));
        assert!(is_pre_first_byte_retryable_open_message("DRAINING: node"));
        assert!(!is_pre_first_byte_retryable_open_message(
            "E_STALE_FENCE: 1"
        ));

        // Dormant replica blocks app ports (wake required) even before fence check.
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                8080,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                None,
                7,
            ),
            TunnelOpenDecision::RejectWakeRequired
        );
        // Fenced Dormant replica rejects missing fence_token (`None`) and mismatched fence.
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                RESERVED_GUEST_AGENT_MUX_PORT,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                None,
                7,
            ),
            TunnelOpenDecision::RejectStaleFence
        );
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                RESERVED_GUEST_AGENT_MUX_PORT,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                Some(6),
                7,
            ),
            TunnelOpenDecision::RejectStaleFence
        );
        // Unfenced Dormant replica (observed_fence == 0) accepts None or Some(0) on port 0.
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                RESERVED_GUEST_AGENT_MUX_PORT,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                None,
                0,
            ),
            TunnelOpenDecision::Admit
        );
        // Matching fence on Dormant port 0 admits.
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                RESERVED_GUEST_AGENT_MUX_PORT,
                ReplicaTunnelPhase::Active,
                true,
                0,
                Some(2),
                Some(7),
                7,
            ),
            TunnelOpenDecision::Admit
        );
        // Non-dormant unfenced request (expected_fence == None) is admitted even when observed_fence > 0.
        assert_eq!(
            evaluate_tunnel_stream_open(
                false,
                8080,
                ReplicaTunnelPhase::Active,
                false,
                0,
                Some(2),
                None,
                7,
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
