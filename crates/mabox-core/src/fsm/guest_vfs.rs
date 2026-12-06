//! Pure Sans-I/O Guest VFS Bridge Quiesce, Fence & Disconnect Watchdog FSM
//! (mirrors `formal/tla/ShimSupervisorAndGuestVfsBridge.tla`, `INV-S7`, `INV-L4`).
//!
//! Directly embedded and stepped by `crates/mabox-guest-agent/src/vfs_bridge.rs`
//! as its single source of truth to enforce:
//! - Monotonic host `(generation, fence_token)` handshake prevents stale host
//!   connections from hijacking mounted guest FUSE sessions.
//! - Two-phase draining quiesce stops new FUSE requests immediately while
//!   draining in-flight requests and emitting `EmitQuiesceAck` once drained (or
//!   when the shell drain deadline expires).
//! - Unplanned disconnect without quiesce arms an epoch-tagged watchdog that
//!   aborts mounted FUSE sessions (`-EIO`) so guest kernel threads NEVER wedge
//!   indefinitely in D-state (`INV-L4`), while stale watchdogs from earlier
//!   epochs are deterministically ignored after reconnect.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{FenceStamp, PureStateMachine, StepOutcome};

/// Pure state of the guest-side FUSE-over-vsock VFS bridge.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GuestVfsBridgeState {
    pub connected: bool,
    pub quiesced: bool,
    /// Active mounted guest `mount_id`s (canonical sorted set).
    pub active_mounts: BTreeSet<u32>,
    /// `Some(initial_in_flight)` while a `QuiesceReq` is waiting for in-flight
    /// FUSE requests to drain before sending `QuiesceAck`.
    pub pending_quiesce_initial_in_flight: Option<u32>,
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
            active_mounts: BTreeSet::new(),
            pending_quiesce_initial_in_flight: None,
            aborted_for_dstate_safety: false,
            in_flight: 0,
            max_in_flight,
            disconnect_epoch: 0,
            fence: FenceStamp::new(0, 0),
        }
    }

    /// Returns `true` iff a guest FUSE reader pump may currently admit a new request.
    #[must_use]
    pub fn can_begin_fuse_request(&self) -> bool {
        self.connected
            && !self.quiesced
            && !self.active_mounts.is_empty()
            && self.in_flight < self.max_in_flight
    }

    /// Returns `true` iff an unplanned-disconnect watchdog for `expected_epoch`
    /// is still armed and waiting for reconnect/quiesce.
    #[must_use]
    pub fn should_wait_watchdog(&self, expected_epoch: u64) -> bool {
        !self.connected
            && !self.quiesced
            && self.disconnect_epoch == expected_epoch
            && !self.active_mounts.is_empty()
    }
}

/// Pure fence validation verdict for an incoming host `VfsBridge` handshake or frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestVfsFenceDecision {
    Accept,
    RejectStaleFence,
}

/// Authoritative pure fence check shared by `GuestVfsBridgeFsm` and `mabox-guest-agent`.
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
    /// Raw host vsock transport accepted; advances `disconnect_epoch` to
    /// disarm any prior disconnect watchdog while preserving `quiesced` and `fence`.
    HostTransportConnected,
    /// Host connected and presented explicit `(generation, fence_token)`.
    HostConnect { generation: u64, fence_token: u64 },
    /// Guest mounted a `/dev/fuse` descriptor for `mount_id`.
    MountAttach { mount_id: u32 },
    /// Guest detached `mount_id`.
    MountDetach { mount_id: u32 },
    /// Guest FUSE reader pump admitted a new in-flight request.
    BeginFuseRequest,
    /// Host delivered `FuseResponse` (or vsock send failed with synthesized `-EIO`).
    CompleteFuseRequest,
    /// Host sent `QuiesceReq { fence_token }` prior to snapshot/pause.
    QuiesceReq { fence_token: u64 },
    /// Shell drain timer expired while `pending_quiesce_initial_in_flight` was active.
    QuiesceDrainDeadlineExpired,
    /// Host sent `PostRestoreHandshake` after resume/fork/restore.
    ResumeAfterRestore { generation: u64, fence_token: u64 },
    /// Host vsock stream reached EOF or errored.
    HostDisconnect,
    /// Disconnect watchdog timer elapsed for `expected_epoch`.
    WatchdogExpired { expected_epoch: u64 },
}

/// Declarative effects emitted by [`GuestVfsBridgeFsm`] for the shell to execute
/// outside the state lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestVfsBridgeEffect {
    EmitFuseEioForPending { count: u32 },
    ArmQuiesceDrainDeadline,
    EmitQuiesceAck { drained_in_flight: u32 },
    ArmDisconnectWatchdog { disconnect_epoch: u64 },
    AbortAllMountedFuseConns,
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
            GuestVfsBridgeEvent::HostTransportConnected => {
                next.connected = true;
                next.disconnect_epoch = next.disconnect_epoch.saturating_add(1);
                next.aborted_for_dstate_safety = false;
            }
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
                next.disconnect_epoch = next.disconnect_epoch.saturating_add(1);
                next.aborted_for_dstate_safety = false;
            }
            GuestVfsBridgeEvent::MountAttach { mount_id } => {
                if !next.connected {
                    return Err(GuestVfsBridgeError::NotConnected);
                }
                next.active_mounts.insert(mount_id);
                next.aborted_for_dstate_safety = false;
            }
            GuestVfsBridgeEvent::MountDetach { mount_id } => {
                if !next.active_mounts.remove(&mount_id) {
                    return Err(GuestVfsBridgeError::NotMounted);
                }
                if next.active_mounts.is_empty() && next.in_flight > 0 {
                    effects.push(GuestVfsBridgeEffect::EmitFuseEioForPending {
                        count: next.in_flight,
                    });
                    next.in_flight = 0;
                    if let Some(initial) = next.pending_quiesce_initial_in_flight.take() {
                        effects.push(GuestVfsBridgeEffect::EmitQuiesceAck {
                            drained_in_flight: initial,
                        });
                    }
                }
            }
            GuestVfsBridgeEvent::BeginFuseRequest => {
                if !next.connected || next.active_mounts.is_empty() {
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
                if next.in_flight == 0
                    && let Some(initial) = next.pending_quiesce_initial_in_flight.take()
                {
                    effects.push(GuestVfsBridgeEffect::EmitQuiesceAck {
                        drained_in_flight: initial,
                    });
                }
            }
            GuestVfsBridgeEvent::QuiesceReq { fence_token } => {
                if !next.connected {
                    return Err(GuestVfsBridgeError::NotConnected);
                }
                if evaluate_guest_vfs_fence(
                    next.fence.generation,
                    next.fence.fence_token,
                    next.fence.generation,
                    fence_token,
                ) == GuestVfsFenceDecision::RejectStaleFence
                {
                    return Err(GuestVfsBridgeError::StaleFence);
                }
                next.fence.fence_token = fence_token;
                next.quiesced = true;
                if next.in_flight == 0 {
                    next.pending_quiesce_initial_in_flight = None;
                    effects.push(GuestVfsBridgeEffect::EmitQuiesceAck {
                        drained_in_flight: 0,
                    });
                } else {
                    next.pending_quiesce_initial_in_flight = Some(next.in_flight);
                    effects.push(GuestVfsBridgeEffect::ArmQuiesceDrainDeadline);
                }
            }
            GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired => {
                if let Some(initial) = next.pending_quiesce_initial_in_flight.take() {
                    effects.push(GuestVfsBridgeEffect::EmitQuiesceAck {
                        drained_in_flight: initial,
                    });
                }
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
                next.pending_quiesce_initial_in_flight = None;
                next.in_flight = 0;
                next.aborted_for_dstate_safety = false;
            }
            GuestVfsBridgeEvent::HostDisconnect => {
                if next.connected {
                    next.connected = false;
                    next.pending_quiesce_initial_in_flight = None;
                    next.disconnect_epoch = next.disconnect_epoch.saturating_add(1);
                    if next.in_flight > 0 {
                        effects.push(GuestVfsBridgeEffect::EmitFuseEioForPending {
                            count: next.in_flight,
                        });
                        next.in_flight = 0;
                    }
                    if !next.quiesced && !next.active_mounts.is_empty() {
                        effects.push(GuestVfsBridgeEffect::ArmDisconnectWatchdog {
                            disconnect_epoch: next.disconnect_epoch,
                        });
                    }
                }
            }
            GuestVfsBridgeEvent::WatchdogExpired { expected_epoch } => {
                if next.should_wait_watchdog(expected_epoch) {
                    next.active_mounts.clear();
                    next.in_flight = 0;
                    next.aborted_for_dstate_safety = true;
                    effects.push(GuestVfsBridgeEffect::AbortAllMountedFuseConns);
                }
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
        if state.pending_quiesce_initial_in_flight.is_some()
            && (!state.quiesced || !state.connected || state.in_flight == 0)
        {
            return Err(
                "INV-S7: pending quiesce requires connected quiesced bridge with in-flight",
            );
        }
        if !state.connected
            && (state.in_flight != 0 || state.pending_quiesce_initial_in_flight.is_some())
        {
            return Err("INV-L4: disconnected bridge left in-flight requests or pending quiesce");
        }
        if state.active_mounts.is_empty() && state.in_flight != 0 {
            return Err("INV-S7: unmounted bridge still tracks in-flight requests");
        }
        if state.aborted_for_dstate_safety && !state.active_mounts.is_empty() {
            return Err("INV-L4: aborted bridge still marked mounted");
        }
        Ok(())
    }
}

/// Pure Sans-I/O state of PID-1 `mabox-node-supervisor` embedded in
/// `crates/mabox-vm-shim/src/supervisor.rs` (`ShimSupervisorAndGuestVfsBridge.tla`
/// `SupervisorNeverKillsDrainingPod`, ADR-012).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodeSupervisorState {
    pub active_running: bool,
    pub draining_count: usize,
    pub has_rollback_binary: bool,
    pub fallback_attempted: bool,
    pub pending_exit_code: Option<i32>,
    pub exited_code: Option<i32>,
}

impl NodeSupervisorState {
    /// Creates the initial PID-1 supervisor state right after spawning the initial agent.
    #[must_use]
    pub const fn initial_running() -> Self {
        Self {
            active_running: true,
            draining_count: 0,
            has_rollback_binary: false,
            fallback_attempted: false,
            pending_exit_code: None,
            exited_code: None,
        }
    }
}

/// Input events driving [`NodeSupervisorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NodeSupervisorEvent {
    /// `SIGTERM` or `SIGINT` received by PID-1 supervisor.
    TerminateSignal,
    /// Non-blocking `try_wait` reaped exited draining agents.
    DrainingCountUpdated { remaining_draining: usize },
    /// Verified `handover.json` (SHA-256 matched).
    HandoverVerified { is_same_release: bool },
    /// `execute_handover_step` succeeded and launched `v_new`.
    HandoverSucceeded { draining_count: usize },
    /// `execute_handover_step` failed before or after moving `v_old` to draining.
    HandoverSpawnFailed {
        active_still_alive: bool,
        draining_count: usize,
    },
    /// Active agent child process exited with `exit_code`.
    ActiveAgentExited { exit_code: i32 },
    /// Outcome of attempting to respawn the previous `rollback_binary`.
    RollbackSpawnOutcome { succeeded: bool },
    /// End-of-tick liveness check determining whether PID-1 may safely exit.
    EvaluateExit,
}

/// Declarative side-effects emitted by [`NodeSupervisorFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeSupervisorEffect {
    ForwardSigtermAndWaitAll,
    RemoveHandoverFile,
    ExecuteHandover,
    SpawnRollbackAgent,
    ExitSupervisor(i32),
}

/// Rejection reasons returned by [`NodeSupervisorFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeSupervisorError {
    AlreadyExited,
    NoActiveAgent,
    InvalidRollbackState,
}

/// Pure Sans-I/O PID-1 supervisor state machine ensuring PID-1 NEVER exits while
/// active or draining agents (and their live `mabox-vm-shim` VMs) remain alive.
pub struct NodeSupervisorFsm;

impl PureStateMachine for NodeSupervisorFsm {
    type State = NodeSupervisorState;
    type Event = NodeSupervisorEvent;
    type Effect = NodeSupervisorEffect;
    type Error = NodeSupervisorError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.exited_code.is_some() {
            return Err(NodeSupervisorError::AlreadyExited);
        }
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            NodeSupervisorEvent::TerminateSignal => {
                next.active_running = false;
                next.draining_count = 0;
                next.exited_code = Some(0);
                effects.push(NodeSupervisorEffect::ForwardSigtermAndWaitAll);
                effects.push(NodeSupervisorEffect::ExitSupervisor(0));
            }
            NodeSupervisorEvent::DrainingCountUpdated { remaining_draining } => {
                next.draining_count = remaining_draining;
            }
            NodeSupervisorEvent::HandoverVerified { is_same_release } => {
                if is_same_release {
                    effects.push(NodeSupervisorEffect::RemoveHandoverFile);
                } else {
                    effects.push(NodeSupervisorEffect::ExecuteHandover);
                }
            }
            NodeSupervisorEvent::HandoverSucceeded { draining_count } => {
                next.active_running = true;
                next.draining_count = draining_count;
                next.has_rollback_binary = true;
                next.fallback_attempted = false;
                next.pending_exit_code = None;
                effects.push(NodeSupervisorEffect::RemoveHandoverFile);
            }
            NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive,
                draining_count,
            } => {
                if active_still_alive && !state.active_running {
                    return Err(NodeSupervisorError::NoActiveAgent);
                }
                next.active_running = active_still_alive;
                next.draining_count = draining_count;
                if !active_still_alive && !state.fallback_attempted {
                    next.fallback_attempted = true;
                    effects.push(NodeSupervisorEffect::SpawnRollbackAgent);
                }
            }
            NodeSupervisorEvent::ActiveAgentExited { exit_code } => {
                if !state.active_running {
                    return Err(NodeSupervisorError::NoActiveAgent);
                }
                next.active_running = false;
                next.pending_exit_code = Some(exit_code);
                if state.has_rollback_binary && !state.fallback_attempted {
                    next.fallback_attempted = true;
                    effects.push(NodeSupervisorEffect::SpawnRollbackAgent);
                }
            }
            NodeSupervisorEvent::RollbackSpawnOutcome { succeeded } => {
                if state.active_running || !state.fallback_attempted {
                    return Err(NodeSupervisorError::InvalidRollbackState);
                }
                if succeeded {
                    next.active_running = true;
                    next.pending_exit_code = None;
                } else {
                    next.pending_exit_code = Some(state.pending_exit_code.unwrap_or(1));
                }
            }
            NodeSupervisorEvent::EvaluateExit => {
                if !state.active_running && state.draining_count == 0 {
                    let code = state.pending_exit_code.unwrap_or(1);
                    next.exited_code = Some(code);
                    effects.push(NodeSupervisorEffect::ExitSupervisor(code));
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.exited_code.is_some() && (state.active_running || state.draining_count > 0) {
            return Err("SupervisorNeverKillsDrainingPod");
        }
        if state.active_running && state.pending_exit_code.is_some() {
            return Err("ActiveAgentHasNoPendingExitCode");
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
        let stats = bfs_verify::<GuestVfsBridgeFsm, _>(
            initial,
            |s| {
                let mut actions = vec![
                    GuestVfsBridgeEvent::MountAttach { mount_id: 1 },
                    GuestVfsBridgeEvent::MountDetach { mount_id: 1 },
                    GuestVfsBridgeEvent::BeginFuseRequest,
                    GuestVfsBridgeEvent::CompleteFuseRequest,
                    GuestVfsBridgeEvent::QuiesceReq { fence_token: 1 },
                    GuestVfsBridgeEvent::QuiesceReq { fence_token: 0 },
                    GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired,
                    GuestVfsBridgeEvent::ResumeAfterRestore {
                        generation: 2,
                        fence_token: 2,
                    },
                    GuestVfsBridgeEvent::WatchdogExpired {
                        expected_epoch: s.disconnect_epoch,
                    },
                    GuestVfsBridgeEvent::WatchdogExpired {
                        expected_epoch: s.disconnect_epoch.saturating_sub(1),
                    },
                ];
                if s.disconnect_epoch < 3 {
                    actions.push(GuestVfsBridgeEvent::HostTransportConnected);
                    actions.push(GuestVfsBridgeEvent::HostConnect {
                        generation: 1,
                        fence_token: 1,
                    });
                    actions.push(GuestVfsBridgeEvent::HostDisconnect);
                }
                actions
            },
            5_000,
        )
        .expect("GuestVfsBridgeFsm must preserve INV-S7 and INV-L4");
        assert!(!stats.truncated);
        assert!(stats.states_explored > 50);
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
        assert!(!s0.can_begin_fuse_request());
        assert!(!s0.should_wait_watchdog(0));
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::MountAttach { mount_id: 1 }),
            Err(GuestVfsBridgeError::NotConnected)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::MountDetach { mount_id: 1 }),
            Err(GuestVfsBridgeError::NotMounted)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::CompleteFuseRequest),
            Err(GuestVfsBridgeError::NoInFlightRequests)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::QuiesceReq { fence_token: 1 }),
            Err(GuestVfsBridgeError::NotConnected)
        );

        // Raw transport connect bumps epoch and marks connected without changing fence.
        let transport = GuestVfsBridgeFsm::step(&s0, &GuestVfsBridgeEvent::HostTransportConnected)
            .unwrap()
            .state;
        assert!(transport.connected);
        assert_eq!(transport.disconnect_epoch, 1);
        assert_eq!(transport.fence, FenceStamp::new(0, 0));

        // Connect at (2, 2), reject stale connect/resume/quiesce.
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
        assert_eq!(s1.disconnect_epoch, 1);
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
        assert_eq!(
            GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::QuiesceReq { fence_token: 1 }),
            Err(GuestVfsBridgeError::StaleFence)
        );
        assert_eq!(
            GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::NotConnected)
        );
        assert!(!s1.can_begin_fuse_request());

        // Disconnect when unmounted does NOT arm watchdog and watchdog is no-op.
        let disc_unmounted =
            GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::HostDisconnect).unwrap();
        assert_eq!(disc_unmounted.effects, Vec::new());
        let wd_unmounted = GuestVfsBridgeFsm::step(
            &disc_unmounted.state,
            &GuestVfsBridgeEvent::WatchdogExpired {
                expected_epoch: disc_unmounted.state.disconnect_epoch,
            },
        )
        .unwrap();
        assert_eq!(wd_unmounted.effects, Vec::new());
        assert!(!wd_unmounted.state.aborted_for_dstate_safety);

        // Mount and saturate in_flight up to max_in_flight = 2.
        let mounted =
            GuestVfsBridgeFsm::step(&s1, &GuestVfsBridgeEvent::MountAttach { mount_id: 7 })
                .unwrap()
                .state;
        assert!(mounted.active_mounts.contains(&7));
        assert!(mounted.can_begin_fuse_request());
        assert!(!mounted.should_wait_watchdog(mounted.disconnect_epoch));
        // Watchdog does not fire while connected.
        let wd_connected = GuestVfsBridgeFsm::step(
            &mounted,
            &GuestVfsBridgeEvent::WatchdogExpired {
                expected_epoch: mounted.disconnect_epoch,
            },
        )
        .unwrap();
        assert_eq!(wd_connected.effects, Vec::new());
        assert!(wd_connected.state.active_mounts.contains(&7));

        let req1 = GuestVfsBridgeFsm::step(&mounted, &GuestVfsBridgeEvent::BeginFuseRequest)
            .unwrap()
            .state;
        assert_eq!(req1.in_flight, 1);
        assert!(req1.can_begin_fuse_request());
        let req2 = GuestVfsBridgeFsm::step(&req1, &GuestVfsBridgeEvent::BeginFuseRequest)
            .unwrap()
            .state;
        assert_eq!(req2.in_flight, 2);
        assert!(!req2.can_begin_fuse_request());
        assert_eq!(
            GuestVfsBridgeFsm::step(&req2, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::MaxInFlightReached)
        );

        // Two-phase draining quiesce while in_flight == 2:
        // 1. QuiesceReq arms deadline and blocks new FUSE requests.
        let q_draining =
            GuestVfsBridgeFsm::step(&req2, &GuestVfsBridgeEvent::QuiesceReq { fence_token: 3 })
                .unwrap();
        assert!(q_draining.state.quiesced);
        assert_eq!(q_draining.state.fence.fence_token, 3);
        assert_eq!(q_draining.state.pending_quiesce_initial_in_flight, Some(2));
        assert_eq!(
            q_draining.effects,
            vec![GuestVfsBridgeEffect::ArmQuiesceDrainDeadline]
        );
        assert!(!q_draining.state.can_begin_fuse_request());
        assert_eq!(
            GuestVfsBridgeFsm::step(&q_draining.state, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::Quiesced)
        );
        // 2. First CompleteFuseRequest drops 2 -> 1 (still draining, no ack yet).
        let q_one_left =
            GuestVfsBridgeFsm::step(&q_draining.state, &GuestVfsBridgeEvent::CompleteFuseRequest)
                .unwrap();
        assert_eq!(q_one_left.state.in_flight, 1);
        assert_eq!(q_one_left.effects, Vec::new());
        // 3. Second CompleteFuseRequest drops 1 -> 0 and emits EmitQuiesceAck(2).
        let q_done =
            GuestVfsBridgeFsm::step(&q_one_left.state, &GuestVfsBridgeEvent::CompleteFuseRequest)
                .unwrap();
        assert_eq!(q_done.state.in_flight, 0);
        assert_eq!(q_done.state.pending_quiesce_initial_in_flight, None);
        assert_eq!(
            q_done.effects,
            vec![GuestVfsBridgeEffect::EmitQuiesceAck {
                drained_in_flight: 2,
            }]
        );

        // Quiesce drain deadline expiry also flushes EmitQuiesceAck cleanly.
        let q_timeout = GuestVfsBridgeFsm::step(
            &q_one_left.state,
            &GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired,
        )
        .unwrap();
        assert_eq!(q_timeout.state.pending_quiesce_initial_in_flight, None);
        assert_eq!(
            q_timeout.effects,
            vec![GuestVfsBridgeEffect::EmitQuiesceAck {
                drained_in_flight: 2,
            }]
        );
        // Calling QuiesceDrainDeadlineExpired again when none pending is a no-op.
        let q_timeout_noop = GuestVfsBridgeFsm::step(
            &q_timeout.state,
            &GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired,
        )
        .unwrap();
        assert_eq!(q_timeout_noop.effects, Vec::new());

        // Detaching last mount during draining quiesce emits EIO + QuiesceAck.
        let detach_draining = GuestVfsBridgeFsm::step(
            &q_one_left.state,
            &GuestVfsBridgeEvent::MountDetach { mount_id: 7 },
        )
        .unwrap();
        assert_eq!(
            detach_draining.effects,
            vec![
                GuestVfsBridgeEffect::EmitFuseEioForPending { count: 1 },
                GuestVfsBridgeEffect::EmitQuiesceAck {
                    drained_in_flight: 2,
                },
            ]
        );
        assert_eq!(detach_draining.state.in_flight, 0);
        assert!(detach_draining.state.active_mounts.is_empty());

        // Detach while idle emits no effects.
        let detach_idle =
            GuestVfsBridgeFsm::step(&mounted, &GuestVfsBridgeEvent::MountDetach { mount_id: 7 })
                .unwrap();
        assert_eq!(detach_idle.effects, Vec::new());
        assert!(detach_idle.state.active_mounts.is_empty());

        // Unplanned disconnect with 0 in-flight arms watchdog; with 1 in-flight emits EIO + arms watchdog.
        let disc_idle =
            GuestVfsBridgeFsm::step(&mounted, &GuestVfsBridgeEvent::HostDisconnect).unwrap();
        let disc_epoch = disc_idle.state.disconnect_epoch;
        assert_eq!(
            disc_idle.effects,
            vec![GuestVfsBridgeEffect::ArmDisconnectWatchdog {
                disconnect_epoch: disc_epoch,
            }]
        );
        assert!(disc_idle.state.should_wait_watchdog(disc_epoch));
        assert!(!disc_idle.state.should_wait_watchdog(disc_epoch - 1));
        assert!(!disc_idle.state.can_begin_fuse_request());
        // Stale watchdog epoch is ignored!
        let wd_stale = GuestVfsBridgeFsm::step(
            &disc_idle.state,
            &GuestVfsBridgeEvent::WatchdogExpired {
                expected_epoch: disc_epoch - 1,
            },
        )
        .unwrap();
        assert_eq!(wd_stale.effects, Vec::new());
        assert!(!wd_stale.state.active_mounts.is_empty());

        let disc_busy =
            GuestVfsBridgeFsm::step(&req1, &GuestVfsBridgeEvent::HostDisconnect).unwrap();
        assert_eq!(
            disc_busy.effects,
            vec![
                GuestVfsBridgeEffect::EmitFuseEioForPending { count: 1 },
                GuestVfsBridgeEffect::ArmDisconnectWatchdog {
                    disconnect_epoch: disc_busy.state.disconnect_epoch,
                },
            ]
        );
        // Mounted but disconnected -> BeginFuseRequest fails.
        assert_eq!(
            GuestVfsBridgeFsm::step(&disc_idle.state, &GuestVfsBridgeEvent::BeginFuseRequest),
            Err(GuestVfsBridgeError::NotConnected)
        );

        // Matching WatchdogExpired aborts mounted FUSE conns.
        let wd_abort = GuestVfsBridgeFsm::step(
            &disc_idle.state,
            &GuestVfsBridgeEvent::WatchdogExpired {
                expected_epoch: disc_epoch,
            },
        )
        .unwrap();
        assert!(wd_abort.state.aborted_for_dstate_safety);
        assert!(wd_abort.state.active_mounts.is_empty());
        assert_eq!(
            wd_abort.effects,
            vec![GuestVfsBridgeEffect::AbortAllMountedFuseConns]
        );

        // Planned Quiesce (in_flight == 0) + Disconnect does NOT arm watchdog and WatchdogExpired does NOT abort.
        let quiesced = GuestVfsBridgeFsm::step(
            &mounted,
            &GuestVfsBridgeEvent::QuiesceReq { fence_token: 4 },
        )
        .unwrap();
        assert_eq!(
            quiesced.effects,
            vec![GuestVfsBridgeEffect::EmitQuiesceAck {
                drained_in_flight: 0,
            }]
        );
        let quiesced_disc =
            GuestVfsBridgeFsm::step(&quiesced.state, &GuestVfsBridgeEvent::HostDisconnect).unwrap();
        assert_eq!(quiesced_disc.effects, Vec::new());
        assert!(
            !quiesced_disc
                .state
                .should_wait_watchdog(quiesced_disc.state.disconnect_epoch)
        );
        let wd_quiesced = GuestVfsBridgeFsm::step(
            &quiesced_disc.state,
            &GuestVfsBridgeEvent::WatchdogExpired {
                expected_epoch: quiesced_disc.state.disconnect_epoch,
            },
        )
        .unwrap();
        assert_eq!(wd_quiesced.effects, Vec::new());
        assert!(wd_quiesced.state.active_mounts.contains(&7));
        assert!(!wd_quiesced.state.aborted_for_dstate_safety);

        // ResumeAfterRestore with newer fence clears quiesced and reconnects.
        let resumed = GuestVfsBridgeFsm::step(
            &quiesced_disc.state,
            &GuestVfsBridgeEvent::ResumeAfterRestore {
                generation: 3,
                fence_token: 5,
            },
        )
        .unwrap()
        .state;
        assert!(resumed.connected);
        assert!(!resumed.quiesced);
        assert_eq!(resumed.fence, FenceStamp::new(3, 5));

        // Anti-vacuity invariant checks on corrupted states.
        let mut bad_max = mounted.clone();
        bad_max.in_flight = 3;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_max).is_err());

        let mut bad_pending_unquiesced = req1.clone();
        bad_pending_unquiesced.pending_quiesce_initial_in_flight = Some(1);
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_pending_unquiesced).is_err());

        let mut bad_pending_zero = quiesced.state.clone();
        bad_pending_zero.pending_quiesce_initial_in_flight = Some(1);
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_pending_zero).is_err());

        let mut bad_disc = disc_idle.state.clone();
        bad_disc.in_flight = 1;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_disc).is_err());

        let mut bad_disc_pending = disc_idle.state;
        bad_disc_pending.pending_quiesce_initial_in_flight = Some(1);
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_disc_pending).is_err());

        let mut bad_unmounted_inflight = s1;
        bad_unmounted_inflight.in_flight = 1;
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_unmounted_inflight).is_err());

        let mut bad_abort = wd_abort.state;
        bad_abort.active_mounts.insert(7);
        assert!(GuestVfsBridgeFsm::check_invariants(&bad_abort).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_node_supervisor_fsm_and_anti_vacuity() {
        let initial = NodeSupervisorState::initial_running();
        let report = bfs_verify::<NodeSupervisorFsm, _>(
            initial,
            |s| {
                let mut evs = vec![
                    NodeSupervisorEvent::TerminateSignal,
                    NodeSupervisorEvent::DrainingCountUpdated {
                        remaining_draining: s.draining_count.saturating_sub(1),
                    },
                    NodeSupervisorEvent::HandoverVerified {
                        is_same_release: true,
                    },
                    NodeSupervisorEvent::HandoverVerified {
                        is_same_release: false,
                    },
                    NodeSupervisorEvent::ActiveAgentExited { exit_code: 42 },
                    NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: true },
                    NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: false },
                    NodeSupervisorEvent::EvaluateExit,
                ];
                if s.draining_count < 2 {
                    evs.push(NodeSupervisorEvent::HandoverSucceeded {
                        draining_count: s.draining_count + 1,
                    });
                    evs.push(NodeSupervisorEvent::HandoverSpawnFailed {
                        active_still_alive: false,
                        draining_count: s.draining_count + 1,
                    });
                }
                evs.push(NodeSupervisorEvent::HandoverSpawnFailed {
                    active_still_alive: true,
                    draining_count: s.draining_count,
                });
                evs
            },
            1_000,
        )
        .expect("NodeSupervisorFsm must never kill a draining Pod");
        assert!(!report.truncated);
        assert!(report.states_explored >= 15);

        // HandoverVerified branches.
        let same_rel = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverVerified {
                is_same_release: true,
            },
        )
        .unwrap();
        assert_eq!(
            same_rel.effects,
            vec![NodeSupervisorEffect::RemoveHandoverFile]
        );
        let new_rel = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverVerified {
                is_same_release: false,
            },
        )
        .unwrap();
        assert_eq!(new_rel.effects, vec![NodeSupervisorEffect::ExecuteHandover]);

        // HandoverSpawnFailed before signaling active keeps active alive with zero effects.
        let fail_pre_signal = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive: true,
                draining_count: 0,
            },
        )
        .unwrap();
        assert!(fail_pre_signal.state.active_running);
        assert_eq!(fail_pre_signal.effects, Vec::new());

        // ActiveAgentExited without any rollback binary does NOT attempt rollback.
        let init_crash = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::ActiveAgentExited { exit_code: 9 },
        )
        .unwrap();
        assert!(!init_crash.state.active_running);
        assert!(!init_crash.state.fallback_attempted);
        assert_eq!(init_crash.state.pending_exit_code, Some(9));
        assert_eq!(init_crash.effects, Vec::new());

        // HandoverSucceeded -> ActiveAgentExited(42) -> SpawnRollbackAgent -> RollbackSpawnOutcome(false) ->
        // EvaluateExit MUST wait while draining_count > 0 -> DrainingCountUpdated(0) -> EvaluateExit exits 42!
        let handed = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverSucceeded { draining_count: 1 },
        )
        .unwrap();
        assert_eq!(
            handed.effects,
            vec![NodeSupervisorEffect::RemoveHandoverFile]
        );
        assert!(handed.state.has_rollback_binary);
        assert!(!handed.state.fallback_attempted);

        let crashed = NodeSupervisorFsm::step(
            &handed.state,
            &NodeSupervisorEvent::ActiveAgentExited { exit_code: 42 },
        )
        .unwrap();
        assert_eq!(
            crashed.effects,
            vec![NodeSupervisorEffect::SpawnRollbackAgent]
        );
        assert!(!crashed.state.active_running);
        assert_eq!(crashed.state.pending_exit_code, Some(42));
        // Duplicate exit rejected while no active agent.
        assert_eq!(
            NodeSupervisorFsm::step(
                &crashed.state,
                &NodeSupervisorEvent::ActiveAgentExited { exit_code: 1 }
            ),
            Err(NodeSupervisorError::NoActiveAgent)
        );
        assert_eq!(
            NodeSupervisorFsm::step(
                &crashed.state,
                &NodeSupervisorEvent::HandoverSpawnFailed {
                    active_still_alive: true,
                    draining_count: 1,
                }
            ),
            Err(NodeSupervisorError::NoActiveAgent)
        );

        let rb_fail = NodeSupervisorFsm::step(
            &crashed.state,
            &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: false },
        )
        .unwrap();
        assert_eq!(rb_fail.state.pending_exit_code, Some(42));
        // While draining_count == 1, EvaluateExit MUST NOT exit PID 1.
        let stay_alive =
            NodeSupervisorFsm::step(&rb_fail.state, &NodeSupervisorEvent::EvaluateExit).unwrap();
        assert_eq!(stay_alive.effects, Vec::new());
        assert_eq!(stay_alive.state.exited_code, None);

        // Once draining hits 0, EvaluateExit exits with code 42.
        let drained = NodeSupervisorFsm::step(
            &stay_alive.state,
            &NodeSupervisorEvent::DrainingCountUpdated {
                remaining_draining: 0,
            },
        )
        .unwrap()
        .state;
        let exited = NodeSupervisorFsm::step(&drained, &NodeSupervisorEvent::EvaluateExit).unwrap();
        assert_eq!(exited.state.exited_code, Some(42));
        assert_eq!(
            exited.effects,
            vec![NodeSupervisorEffect::ExitSupervisor(42)]
        );
        assert_eq!(
            NodeSupervisorFsm::step(&exited.state, &NodeSupervisorEvent::EvaluateExit),
            Err(NodeSupervisorError::AlreadyExited)
        );

        // HandoverSpawnFailed where old moved to draining -> spawns rollback; rollback succeeds clears pending code.
        let fail_spawn = NodeSupervisorFsm::step(
            &initial,
            &NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive: false,
                draining_count: 1,
            },
        )
        .unwrap();
        assert_eq!(
            fail_spawn.effects,
            vec![NodeSupervisorEffect::SpawnRollbackAgent]
        );
        // RollbackSpawnOutcome(false) with no prior pending_exit_code defaults to 1.
        let fail_rb_default = NodeSupervisorFsm::step(
            &fail_spawn.state,
            &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: false },
        )
        .unwrap();
        assert_eq!(fail_rb_default.state.pending_exit_code, Some(1));
        // RollbackSpawnOutcome(true) restores active_running and clears pending_exit_code.
        let ok_rb = NodeSupervisorFsm::step(
            &fail_spawn.state,
            &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: true },
        )
        .unwrap();
        assert!(ok_rb.state.active_running);
        assert_eq!(ok_rb.state.pending_exit_code, None);
        assert_eq!(
            NodeSupervisorFsm::step(
                &ok_rb.state,
                &NodeSupervisorEvent::RollbackSpawnOutcome { succeeded: true }
            ),
            Err(NodeSupervisorError::InvalidRollbackState)
        );
        // Second HandoverSpawnFailed after fallback already attempted does NOT re-attempt rollback.
        let fail_twice = NodeSupervisorFsm::step(
            &ok_rb.state,
            &NodeSupervisorEvent::HandoverSpawnFailed {
                active_still_alive: false,
                draining_count: 1,
            },
        )
        .unwrap();
        assert_eq!(fail_twice.effects, Vec::new());

        // TerminateSignal exits 0 cleanly.
        let term =
            NodeSupervisorFsm::step(&handed.state, &NodeSupervisorEvent::TerminateSignal).unwrap();
        assert_eq!(
            term.effects,
            vec![
                NodeSupervisorEffect::ForwardSigtermAndWaitAll,
                NodeSupervisorEffect::ExitSupervisor(0),
            ]
        );
        assert_eq!(term.state.exited_code, Some(0));

        // Anti-vacuity checks on invariants.
        let mut kill_draining = handed.state;
        kill_draining.active_running = false;
        kill_draining.exited_code = Some(1);
        assert_eq!(
            NodeSupervisorFsm::check_invariants(&kill_draining),
            Err("SupervisorNeverKillsDrainingPod")
        );

        let mut kill_active = initial;
        kill_active.exited_code = Some(0);
        assert_eq!(
            NodeSupervisorFsm::check_invariants(&kill_active),
            Err("SupervisorNeverKillsDrainingPod")
        );

        let mut active_with_pending = initial;
        active_with_pending.pending_exit_code = Some(1);
        assert_eq!(
            NodeSupervisorFsm::check_invariants(&active_with_pending),
            Err("ActiveAgentHasNoPendingExitCode")
        );
    }
}
