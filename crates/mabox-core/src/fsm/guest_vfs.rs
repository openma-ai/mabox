//! Pure Sans-I/O Guest VFS Bridge Quiesce, Fence & Disconnect Watchdog FSM
//! (mirrors `formal/tla/ShimSupervisorAndGuestVfsBridge.tla`, `INV-S7`, `INV-L4`).
//!
//! Delegated by `crates/mabox-guest-agent/src/vfs_bridge.rs` to enforce:
//! - Monotonic host `(generation, fence_token)` handshake prevents stale host
//!   connections from hijacking mounted guest FUSE sessions.
//! - Planned quiesce drains `in_flight` FUSE requests before pause/snapshot.
//! - Unplanned disconnect without quiesce aborts mounted FUSE sessions (`-EIO`)
//!   so guest kernel threads NEVER wedge indefinitely in D-state (`INV-L4`).

use serde::{Deserialize, Serialize};

use super::{FenceStamp, PureStateMachine, StepOutcome};

/// Pure state of the guest-side FUSE-over-vsock VFS bridge.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GuestVfsBridgeState {
    pub connected: bool,
    pub quiesced: bool,
    pub mounted: bool,
    pub aborted_for_dstate_safety: bool,
    pub in_flight: u32,
    pub max_in_flight: u32,
    pub disconnect_epoch: u64,
    pub fence: FenceStamp,
}

impl GuestVfsBridgeState {
    /// Creates an initial disconnected bridge with bounded concurrency `max_in_flight`.
    #[must_use]
    pub const fn new(max_in_flight: u32) -> Self {
        Self {
            connected: false,
            quiesced: false,
            mounted: false,
            aborted_for_dstate_safety: false,
            in_flight: 0,
            max_in_flight,
            disconnect_epoch: 0,
            fence: FenceStamp::new(0, 0),
        }
    }
}

/// Pure fence validation verdict for an incoming host `VfsBridge` handshake or frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestVfsFenceDecision {
    Accept,
    RejectStaleFence,
}

/// Authoritative pure fence check delegated by `mabox-guest-agent/src/vfs_bridge.rs`.
///
/// Enforces component-wise monotonic `(generation, fence_token)` so neither
/// generation nor fence token may ever regress across pause/restore handshakes.
#[must_use]
pub const fn evaluate_guest_vfs_fence(
    current_generation: u64,
    current_fence: u64,
    incoming_generation: u64,
    incoming_fence: u64,
) -> GuestVfsFenceDecision {
    if incoming_generation < current_generation || incoming_fence < current_fence {
        GuestVfsFenceDecision::RejectStaleFence
    } else {
        GuestVfsFenceDecision::Accept
    }
}

/// Events driving [`GuestVfsBridgeFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestVfsBridgeEvent {
    HostConnect { generation: u64, fence_token: u64 },
    MountAttach,
    BeginFuseRequest,
    CompleteFuseRequest,
    Quiesce,
    ResumeAfterRestore { generation: u64, fence_token: u64 },
    HostDisconnect,
    WatchdogExpired,
    Unmount,
}

/// Declarative effects emitted by [`GuestVfsBridgeFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestVfsBridgeEffect {
    EmitFuseEioForPending { count: u32 },
    AbortAllMountedFuseConns,
    AckQuiesced,
}

/// Rejection errors returned by [`GuestVfsBridgeFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestVfsBridgeError {
    StaleFence,
    NotConnected,
    NotMounted,
    Quiesced,
    MaxInFlightReached,
    NoInFlightRequests,
    QuiesceBlockedByInFlight,
}

/// Pure Sans-I/O Guest VFS Bridge FSM (`INV-S7`, `INV-L4`).
pub struct GuestVfsBridgeFsm;

impl PureStateMachine for GuestVfsBridgeFsm {
    type State = GuestVfsBridgeState;
    type Event = GuestVfsBridgeEvent;
    type Effect = GuestVfsBridgeEffect;
    type Error = GuestVfsBridgeError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            GuestVfsBridgeEvent::HostConnect {
                generation,
                fence_token,
            } => {
                if evaluate_guest_vfs_fence(
                    next.fence.generation,
                    next.fence.fence_token,
                    generation,
                    fence_token,
                ) == GuestVfsFenceDecision::RejectStaleFence
                {
                    return Err(GuestVfsBridgeError::StaleFence);
                }
                next.fence = FenceStamp::new(generation, fence_token);
                next.connected = true;
                next.aborted_for_dstate_safety = false;
            }
            GuestVfsBridgeEvent::MountAttach => {
                if !next.connected {
                    return Err(GuestVfsBridgeError::NotConnected);
                }
                next.mounted = true;
                next.aborted_for_dstate_safety = false;
            }
            GuestVfsBridgeEvent::BeginFuseRequest => {
                if !next.mounted || !next.connected {
                    return Err(GuestVfsBridgeError::NotConnected);
                }
                if next.quiesced {
                    return Err(GuestVfsBridgeError::Quiesced);
                }
                if next.in_flight >= next.max_in_flight {
                    return Err(GuestVfsBridgeError::MaxInFlightReached);
                }
                next.in_flight += 1;
            }
            GuestVfsBridgeEvent::CompleteFuseRequest => {
                if next.in_flight == 0 {
                    return Err(GuestVfsBridgeError::NoInFlightRequests);
                }
                next.in_flight -= 1;
            }
            GuestVfsBridgeEvent::Quiesce => {
                if next.in_flight > 0 {
                    return Err(GuestVfsBridgeError::QuiesceBlockedByInFlight);
                }
                next.quiesced = true;
                effects.push(GuestVfsBridgeEffect::AckQuiesced);
            }
            GuestVfsBridgeEvent::ResumeAfterRestore {
                generation,
                fence_token,
            } => {
                if evaluate_guest_vfs_fence(
                    next.fence.generation,
                    next.fence.fence_token,
                    generation,
                    fence_token,
                ) == GuestVfsFenceDecision::RejectStaleFence
                {
                    return Err(GuestVfsBridgeError::StaleFence);
                }
                next.fence = FenceStamp::new(generation, fence_token);
                next.connected = true;
                next.quiesced = false;
                next.aborted_for_dstate_safety = false;
            }
            GuestVfsBridgeEvent::HostDisconnect => {
                if next.connected {
                    next.connected = false;
                    next.disconnect_epoch = next.disconnect_epoch.saturating_add(1);
                    if next.in_flight > 0 {
                        effects.push(GuestVfsBridgeEffect::EmitFuseEioForPending {
                            count: next.in_flight,
                        });
                        next.in_flight = 0;
                    }
                }
            }
            GuestVfsBridgeEvent::WatchdogExpired => {
                if !next.connected && !next.quiesced && next.mounted {
                    next.mounted = false;
                    next.in_flight = 0;
                    next.aborted_for_dstate_safety = true;
                    effects.push(GuestVfsBridgeEffect::AbortAllMountedFuseConns);
                }
            }
            GuestVfsBridgeEvent::Unmount => {
                if !next.mounted {
                    return Err(GuestVfsBridgeError::NotMounted);
                }
                if next.in_flight > 0 {
                    effects.push(GuestVfsBridgeEffect::EmitFuseEioForPending {
                        count: next.in_flight,
                    });
                    next.in_flight = 0;
                }
                next.mounted = false;
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.in_flight > state.max_in_flight {
            return Err("INV-S7: in_flight exceeds max_in_flight");
        }
        if state.quiesced && state.in_flight != 0 {
            return Err("INV-S7: quiesced bridge still has in-flight requests");
        }
        if !state.connected && state.in_flight != 0 {
            return Err("INV-L4: disconnected bridge left in-flight requests without -EIO");
        }
        if state.aborted_for_dstate_safety && state.mounted {
            return Err("INV-L4: aborted bridge still marked mounted");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_guest_vfs_bridge_quiesce_and_dstate_watchdog() {
        let initial = GuestVfsBridgeState::new(2);
        let events = vec![
            GuestVfsBridgeEvent::HostConnect {
                generation: 1,
                fence_token: 1,
            },
            GuestVfsBridgeEvent::HostConnect {
                generation: 1,
                fence_token: 0,
            },
            GuestVfsBridgeEvent::MountAttach,
            GuestVfsBridgeEvent::BeginFuseRequest,
            GuestVfsBridgeEvent::CompleteFuseRequest,
            GuestVfsBridgeEvent::Quiesce,
            GuestVfsBridgeEvent::HostDisconnect,
            GuestVfsBridgeEvent::WatchdogExpired,
            GuestVfsBridgeEvent::ResumeAfterRestore {
                generation: 2,
                fence_token: 2,
            },
            GuestVfsBridgeEvent::Unmount,
        ];
        let stats = bfs_verify::<GuestVfsBridgeFsm, _>(initial, |_| events.clone(), 5_000)
            .expect("GuestVfsBridgeFsm must preserve INV-S7 and INV-L4");
        assert!(stats.states_explored > 25);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn guest_vfs_fence_and_transitions_cover_all_guard_boundaries() {
        // Component-wise monotonic fence boundaries.
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 2, 5),
            GuestVfsFenceDecision::Accept
        );
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 3, 5),
            GuestVfsFenceDecision::Accept
        );
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 2, 6),
            GuestVfsFenceDecision::Accept
        );
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 1, 5),
            GuestVfsFenceDecision::RejectStaleFence
        );
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 2, 4),
            GuestVfsFenceDecision::RejectStaleFence
        );
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 1, 9),
            GuestVfsFenceDecision::RejectStaleFence
        );
        assert_eq!(
            evaluate_guest_vfs_fence(2, 5, 9, 4),
            GuestVfsFenceDecision::RejectStaleFence
        );

        let s0 = GuestVfsBridgeState::new(2);
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::MountAttach),
            Err(GuestVfsBridgeError::NotConnected)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::Unmount),
            Err(GuestVfsBridgeError::NotMounted)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::CompleteFuseRequest),
            Err(GuestVfsBridgeError::NoInFlightRequests)
        );

        // Connect at (2, 2), reject stale connect/resume.
        let s1 = GuestVfsBridgeFsm::step(
            &s0,
            &GuestVfsBridgeEvent::HostConnect {
                generation: 2,
                fence_token: 2,
            },
        )
        .unwrap()
        .state;
        assert!(s1.connected);
        assert_eq!(
            GuestVfsBridgeFsm::step(
                &s1,
                &GuestVfsBridgeEvent::HostConnect {
                    generation: 1,
                    fence_token: 2,
                },
            ),
            Err(GuestVfsBridgeError::StaleFence)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(
                &s1,
                &GuestVfsBridgeEvent::ResumeAfterRestore {
                    generation: 2,
                    fence_token: 1,
                },
            ),
            Err(GuestVfsBridgeError::StaleFence)
        );
        // Not mounted yet -> BeginFuseRequest rejected even when connected.
        assert_eq!(
            GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::NotConnected)
        );

        // Watchdog does not fire when not mounted.
        let disconnected_unmounted =
            GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::HostDisconnect)
                .unwrap()
                .state;
        let wd_unmounted = GuestVfsBridgeFsm::step(
            &disconnected_unmounted,
            &GuestVfsBridgeEvent::WatchdogExpired,
        )
        .unwrap();
        assert_eq!(wd_unmounted.effects, Vec::new());
        assert!(!wd_unmounted.state.aborted_for_dstate_safety);

        // Mount and saturate in_flight up to max_in_flight = 2.
        let mounted = GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::MountAttach)
            .unwrap()
            .state;
        assert!(mounted.mounted);
        // Watchdog does not fire while connected.
        let wd_connected =
            GuestVfsBridgeFsm::step(&mounted, &GuestVfsBridgeEvent::WatchdogExpired).unwrap();
        assert_eq!(wd_connected.effects, Vec::new());
        assert!(wd_connected.state.mounted);

        let req1 = GuestVfsBridgeFsm::step(&mounted, &GuestVfsBridgeEvent::BeginFuseRequest)
            .unwrap()
            .state;
        assert_eq!(req1.in_flight, 1);
        let req2 = GuestVfsBridgeFsm::step(&req1, &GuestVfsBridgeEvent::BeginFuseRequest)
            .unwrap()
            .state;
        assert_eq!(req2.in_flight, 2);
        assert_eq!(
            GuestVfsBridgeFsm::step(&req2, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::MaxInFlightReached)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&req2, &GuestVfsBridgeEvent::Quiesce),
            Err(GuestVfsBridgeError::QuiesceBlockedByInFlight)
        );

        // Unmount with 2 in-flight emits EIO for count=2; unmount with 0 in-flight emits no effects.
        let unmount_busy = GuestVfsBridgeFsm::step(&req2, &GuestVfsBridgeEvent::Unmount).unwrap();
        assert_eq!(
            unmount_busy.effects,
            vec![GuestVfsBridgeEffect::EmitFuseEioForPending { count: 2 }]
        );
        assert_eq!(unmount_busy.state.in_flight, 0);
        assert!(!unmount_busy.state.mounted);

        let unmount_idle =
            GuestVfsBridgeFsm::step(&mounted, &GuestVfsBridgeEvent::Unmount).unwrap();
        assert_eq!(unmount_idle.effects, Vec::new());
        assert!(!unmount_idle.state.mounted);

        // CompleteFuseRequest decrements 2 -> 1 -> 0.
        let after_c1 = GuestVfsBridgeFsm::step(&req2, &GuestVfsBridgeEvent::CompleteFuseRequest)
            .unwrap()
            .state;
        assert_eq!(after_c1.in_flight, 1);
        let after_c2 =
            GuestVfsBridgeFsm::step(&after_c1, &GuestVfsBridgeEvent::CompleteFuseRequest)
                .unwrap()
                .state;
        assert_eq!(after_c2.in_flight, 0);

        // Disconnect with 0 in-flight emits no EIO; with 1 in-flight emits EIO(1).
        let disc_idle =
            GuestVfsBridgeFsm::step(&after_c2, &GuestVfsBridgeEvent::HostDisconnect).unwrap();
        assert_eq!(disc_idle.effects, Vec::new());
        let disc_busy =
            GuestVfsBridgeFsm::step(&req1, &GuestVfsBridgeEvent::HostDisconnect).unwrap();
        assert_eq!(
            disc_busy.effects,
            vec![GuestVfsBridgeEffect::EmitFuseEioForPending { count: 1 }]
        );
        // Mounted but disconnected -> BeginFuseRequest fails.
        assert_eq!(
            GuestVfsBridgeFsm::step(&disc_idle.state, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::NotConnected)
        );

        // Unplanned disconnect + WatchdogExpired aborts mounted FUSE conns.
        let wd_abort =
            GuestVfsBridgeFsm::step(&disc_idle.state, &GuestVfsBridgeEvent::WatchdogExpired)
                .unwrap();
        assert!(wd_abort.state.aborted_for_dstate_safety);
        assert!(!wd_abort.state.mounted);
        assert_eq!(
            wd_abort.effects,
            vec![GuestVfsBridgeEffect::AbortAllMountedFuseConns]
        );

        // Planned Quiesce + Disconnect + WatchdogExpired does NOT abort.
        let quiesced = GuestVfsBridgeFsm::step(&after_c2, &GuestVfsBridgeEvent::Quiesce).unwrap();
        assert_eq!(quiesced.effects, vec![GuestVfsBridgeEffect::AckQuiesced]);
        assert_eq!(
            GuestVfsBridgeFsm::step(&quiesced.state, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::Quiesced)
        );
        let quiesced_disc =
            GuestVfsBridgeFsm::step(&quiesced.state, &GuestVfsBridgeEvent::HostDisconnect)
                .unwrap()
                .state;
        let wd_quiesced =
            GuestVfsBridgeFsm::step(&quiesced_disc, &GuestVfsBridgeEvent::WatchdogExpired).unwrap();
        assert_eq!(wd_quiesced.effects, Vec::new());
        assert!(wd_quiesced.state.mounted);
        assert!(!wd_quiesced.state.aborted_for_dstate_safety);

        // ResumeAfterRestore with newer fence clears quiesced and reconnects.
        let resumed = GuestVfsBridgeFsm::step(
            &quiesced_disc,
            &GuestVfsBridgeEvent::ResumeAfterRestore {
                generation: 3,
                fence_token: 3,
            },
        )
        .unwrap()
        .state;
        assert!(resumed.connected);
        assert!(!resumed.quiesced);

        // Anti-vacuity invariant checks on corrupted states.
        let mut bad_max = mounted.clone();
        bad_max.in_flight = 3;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_max).is_err());

        let mut bad_quiesce = quiesced.state;
        bad_quiesce.in_flight = 1;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_quiesce).is_err());

        let mut bad_disc = disc_idle.state;
        bad_disc.in_flight = 1;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_disc).is_err());

        let mut bad_abort = wd_abort.state;
        bad_abort.mounted = true;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_abort).is_err());
    }
}
