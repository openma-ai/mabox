//! Pure Sans-I/O Intent-Aware `Dormant` Edge Routing & Coalesced Auto-Wake FSM
//! (ADR-020 Stage C, `INV-S8`, `INV-L3`).
//!
//! Guarantees by construction:
//! 1. Pure FS/search intents (`fs/read`, `fs/write`, `fs/stat`, `fs/list`,
//!    `fs/walk`, `fs/grep`, `codex-exec-server` `fs/*`) arriving while
//!    `Dormant` route directly to `DormantLocal` at `0` vCPU / `0` RAM and
//!    **never** trigger a compute wake (`wake_triggers_total` stays unchanged).
//! 2. Compute intents (`exec`, `pty`, `stdio`, `process/start`) or explicit
//!    `DormantFsWakeRequired` escalations (e.g. `/proc` read or `dormant_upper/`
//!    quota breach) transition `Dormant -> Waking` with **exactly one**
//!    `TriggerCoalescedWake` effect; all concurrent arrivals coalesce as
//!    `JoinCoalescedWake` waiters bounded by [`MAX_COALESCED_WAKE_WAITERS`].
//! 3. `auto_wake_enabled == false` fails closed without waking compute.
//! 4. Terminal / unavailable sandboxes never trigger spurious wakes.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Hard ceiling on concurrent waiters coalesced behind one in-flight wake.
pub const MAX_COALESCED_WAKE_WAITERS: u16 = 4096;

/// Classification of an incoming Edge agent request for intent-aware `Dormant` routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum DormantRequestIntent {
    /// Pure filesystem / search operation executable directly against
    /// `DormantRootfsStore` (`0` vCPU / `0` guest RAM).
    PureFsPushdown,
    /// Operation requiring a live guest kernel / running process (`exec`,
    /// `pty`, `stdio`, `process/start`, archive streaming, etc.).
    LiveComputeRequired,
}

/// Pure edge-observed phase of a sandbox for intent-aware routing and wake coalescing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum EdgeDormantPhase {
    Dormant,
    Waking { coalesced_waiters: u16 },
    Running,
    Paused,
    Unavailable,
}

/// Pure Sans-I/O state tracking intent-aware routing and coalesced auto-wake.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DormantEdgeRoutingState {
    pub phase: EdgeDormantPhase,
    pub auto_wake_enabled: bool,
    pub wake_triggers_total: u64,
    pub coalesced_waiters_total: u64,
    pub dormant_fs_routed_total: u64,
}

impl DormantEdgeRoutingState {
    /// Creates an initial routing state in the given `phase`.
    #[must_use]
    pub const fn new(phase: EdgeDormantPhase, auto_wake_enabled: bool) -> Self {
        Self {
            phase,
            auto_wake_enabled,
            wake_triggers_total: 0,
            coalesced_waiters_total: 0,
            dormant_fs_routed_total: 0,
        }
    }

    /// Checks all structural and safety invariants of the routing FSM.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on corruption.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if let EdgeDormantPhase::Waking { coalesced_waiters } = self.phase {
            if !self.auto_wake_enabled {
                return Err("WakingRequiresAutoWakeEnabled");
            }
            if coalesced_waiters > MAX_COALESCED_WAKE_WAITERS {
                return Err("CoalescedWaitersWithinBound");
            }
            if self.wake_triggers_total == 0 {
                return Err("WakingRequiresAtLeastOneTrigger");
            }
        }
        Ok(())
    }
}

/// Input events driving [`DormantEdgeRoutingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DormantEdgeRoutingEvent {
    RequestArrived {
        intent: DormantRequestIntent,
    },
    /// A `PureFsPushdown` call returned `wake_required` (e.g. `/proc` or quota breach).
    DormantFsWakeRequired,
    /// The single coalesced wake leader observed `Running`.
    WakeSucceeded,
    /// The single coalesced wake leader failed and rolled back to `fallback_phase`.
    WakeFailed {
        fallback_phase: EdgeDormantPhase,
    },
    /// Control-plane route observation updated the sandbox's steady phase.
    ObservedPhaseChanged(EdgeDormantPhase),
}

/// Declarative side-effects emitted by [`DormantEdgeRoutingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DormantEdgeRoutingEffect {
    RouteDormantPushdown,
    RouteLiveGuest,
    TriggerCoalescedWake,
    JoinCoalescedWake,
    RejectUnavailable,
}

/// Rejection reasons returned by [`DormantEdgeRoutingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DormantEdgeRoutingError {
    AutoWakeDisabled,
    WaiterLimitExceeded,
    NotWaking,
    InvalidFallbackPhase,
    Unavailable,
}

/// Pure Sans-I/O intent-aware `Dormant` edge routing and wake coalescing FSM.
pub struct DormantEdgeRoutingFsm;

impl PureStateMachine for DormantEdgeRoutingFsm {
    type State = DormantEdgeRoutingState;
    type Event = DormantEdgeRoutingEvent;
    type Effect = DormantEdgeRoutingEffect;
    type Error = DormantEdgeRoutingError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();

        match *event {
            DormantEdgeRoutingEvent::RequestArrived { intent } => match state.phase {
                EdgeDormantPhase::Dormant => match intent {
                    DormantRequestIntent::PureFsPushdown => {
                        next.dormant_fs_routed_total =
                            next.dormant_fs_routed_total.saturating_add(1);
                        effects.push(DormantEdgeRoutingEffect::RouteDormantPushdown);
                    }
                    DormantRequestIntent::LiveComputeRequired => {
                        if !state.auto_wake_enabled {
                            return Err(DormantEdgeRoutingError::AutoWakeDisabled);
                        }
                        next.phase = EdgeDormantPhase::Waking {
                            coalesced_waiters: 0,
                        };
                        next.wake_triggers_total = next.wake_triggers_total.saturating_add(1);
                        effects.push(DormantEdgeRoutingEffect::TriggerCoalescedWake);
                    }
                },
                EdgeDormantPhase::Waking { coalesced_waiters } => {
                    if coalesced_waiters >= MAX_COALESCED_WAKE_WAITERS {
                        return Err(DormantEdgeRoutingError::WaiterLimitExceeded);
                    }
                    next.phase = EdgeDormantPhase::Waking {
                        coalesced_waiters: coalesced_waiters + 1,
                    };
                    next.coalesced_waiters_total = next.coalesced_waiters_total.saturating_add(1);
                    effects.push(DormantEdgeRoutingEffect::JoinCoalescedWake);
                }
                EdgeDormantPhase::Running => {
                    effects.push(DormantEdgeRoutingEffect::RouteLiveGuest);
                }
                EdgeDormantPhase::Paused => {
                    if !state.auto_wake_enabled {
                        return Err(DormantEdgeRoutingError::AutoWakeDisabled);
                    }
                    next.phase = EdgeDormantPhase::Waking {
                        coalesced_waiters: 0,
                    };
                    next.wake_triggers_total = next.wake_triggers_total.saturating_add(1);
                    effects.push(DormantEdgeRoutingEffect::TriggerCoalescedWake);
                }
                EdgeDormantPhase::Unavailable => {
                    effects.push(DormantEdgeRoutingEffect::RejectUnavailable);
                    return Err(DormantEdgeRoutingError::Unavailable);
                }
            },
            DormantEdgeRoutingEvent::DormantFsWakeRequired => match state.phase {
                EdgeDormantPhase::Dormant | EdgeDormantPhase::Paused => {
                    if !state.auto_wake_enabled {
                        return Err(DormantEdgeRoutingError::AutoWakeDisabled);
                    }
                    next.phase = EdgeDormantPhase::Waking {
                        coalesced_waiters: 0,
                    };
                    next.wake_triggers_total = next.wake_triggers_total.saturating_add(1);
                    effects.push(DormantEdgeRoutingEffect::TriggerCoalescedWake);
                }
                EdgeDormantPhase::Waking { coalesced_waiters } => {
                    if coalesced_waiters >= MAX_COALESCED_WAKE_WAITERS {
                        return Err(DormantEdgeRoutingError::WaiterLimitExceeded);
                    }
                    next.phase = EdgeDormantPhase::Waking {
                        coalesced_waiters: coalesced_waiters + 1,
                    };
                    next.coalesced_waiters_total = next.coalesced_waiters_total.saturating_add(1);
                    effects.push(DormantEdgeRoutingEffect::JoinCoalescedWake);
                }
                EdgeDormantPhase::Running => {
                    effects.push(DormantEdgeRoutingEffect::RouteLiveGuest);
                }
                EdgeDormantPhase::Unavailable => {
                    return Err(DormantEdgeRoutingError::Unavailable);
                }
            },
            DormantEdgeRoutingEvent::WakeSucceeded => {
                if !matches!(state.phase, EdgeDormantPhase::Waking { .. }) {
                    return Err(DormantEdgeRoutingError::NotWaking);
                }
                next.phase = EdgeDormantPhase::Running;
                effects.push(DormantEdgeRoutingEffect::RouteLiveGuest);
            }
            DormantEdgeRoutingEvent::WakeFailed { fallback_phase } => {
                if !matches!(state.phase, EdgeDormantPhase::Waking { .. }) {
                    return Err(DormantEdgeRoutingError::NotWaking);
                }
                if matches!(fallback_phase, EdgeDormantPhase::Waking { .. }) {
                    return Err(DormantEdgeRoutingError::InvalidFallbackPhase);
                }
                next.phase = fallback_phase;
            }
            DormantEdgeRoutingEvent::ObservedPhaseChanged(phase) => {
                if matches!(phase, EdgeDormantPhase::Waking { .. }) {
                    return Err(DormantEdgeRoutingError::InvalidFallbackPhase);
                }
                next.phase = phase;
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

/// Stateless routing decision produced by [`evaluate_dormant_edge_route`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DormantRouteDecision {
    /// Serve zero-compute FS/search directly via `DormantLocal` port 0.
    ServeDormantPushdown,
    /// Serve directly against the live `Running` guest agent.
    ServeLiveGuest,
    /// Enter coalesced auto-wake / auto-resume until `Running`.
    TriggerOrCoalesceWake,
    /// Fail closed (`503 Service Unavailable`) without triggering any wake.
    RejectUnavailable,
}

/// Classifies an Edge agent route or `codex-exec-server` JSON-RPC method name
/// into [`DormantRequestIntent`]. Unknown methods fail closed toward
/// [`DormantRequestIntent::LiveComputeRequired`].
#[must_use]
pub fn classify_edge_agent_intent(method_or_route: &str) -> DormantRequestIntent {
    match method_or_route {
        "fs/read" | "fs/write" | "fs/stat" | "fs/list" | "fs/walk" | "fs/glob" | "fs/grep"
        | "fs/readFile" | "fs/writeFile" | "fs/getMetadata" | "fs/readDirectory" | "initialize"
        | "initialized" => DormantRequestIntent::PureFsPushdown,
        _ => DormantRequestIntent::LiveComputeRequired,
    }
}

/// Pure Sans-I/O decision function embedded by `mabox-proxy` (`edge_proxy.rs`)
/// to decide whether a sandbox route snapshot should serve `Dormant` pushdown,
/// live guest compute, enter coalesced auto-wake/resume, or fail closed.
#[must_use]
pub fn evaluate_dormant_edge_route(
    observed: &str,
    desired: Option<&str>,
    has_assigned_node: bool,
    intent: DormantRequestIntent,
    auto_wake_enabled: bool,
) -> DormantRouteDecision {
    let is_pausing = observed.eq_ignore_ascii_case("pausing")
        || (observed.eq_ignore_ascii_case("running")
            && desired.is_some_and(|d| d.eq_ignore_ascii_case("paused")));
    if is_pausing {
        return if auto_wake_enabled {
            DormantRouteDecision::TriggerOrCoalesceWake
        } else {
            DormantRouteDecision::RejectUnavailable
        };
    }

    if observed.eq_ignore_ascii_case("running") && has_assigned_node {
        return DormantRouteDecision::ServeLiveGuest;
    }

    if observed.eq_ignore_ascii_case("dormant") {
        return match intent {
            DormantRequestIntent::PureFsPushdown if has_assigned_node => {
                DormantRouteDecision::ServeDormantPushdown
            }
            DormantRequestIntent::PureFsPushdown | DormantRequestIntent::LiveComputeRequired => {
                if auto_wake_enabled {
                    DormantRouteDecision::TriggerOrCoalesceWake
                } else {
                    DormantRouteDecision::RejectUnavailable
                }
            }
        };
    }

    let is_starting_or_restoring = observed.eq_ignore_ascii_case("creating")
        && desired.is_none_or(|d| d.eq_ignore_ascii_case("running"));
    if (observed.eq_ignore_ascii_case("paused") || is_starting_or_restoring) && auto_wake_enabled {
        return DormantRouteDecision::TriggerOrCoalesceWake;
    }

    DormantRouteDecision::RejectUnavailable
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dormant_edge_routing_fsm_exhaustive_bfs_and_intent_invariants() {
        for auto_wake in [true, false] {
            let init = DormantEdgeRoutingState::new(EdgeDormantPhase::Dormant, auto_wake);
            let report = bfs_verify::<DormantEdgeRoutingFsm, _>(
                init,
                |s| {
                    let mut evs = vec![
                        DormantEdgeRoutingEvent::WakeSucceeded,
                        DormantEdgeRoutingEvent::WakeFailed {
                            fallback_phase: EdgeDormantPhase::Dormant,
                        },
                        DormantEdgeRoutingEvent::WakeFailed {
                            fallback_phase: EdgeDormantPhase::Unavailable,
                        },
                        DormantEdgeRoutingEvent::ObservedPhaseChanged(EdgeDormantPhase::Dormant),
                        DormantEdgeRoutingEvent::ObservedPhaseChanged(EdgeDormantPhase::Paused),
                        DormantEdgeRoutingEvent::ObservedPhaseChanged(EdgeDormantPhase::Running),
                        DormantEdgeRoutingEvent::ObservedPhaseChanged(
                            EdgeDormantPhase::Unavailable,
                        ),
                    ];
                    if s.dormant_fs_routed_total < 2
                        && s.wake_triggers_total < 2
                        && s.coalesced_waiters_total < 2
                    {
                        evs.push(DormantEdgeRoutingEvent::RequestArrived {
                            intent: DormantRequestIntent::PureFsPushdown,
                        });
                    }
                    if s.wake_triggers_total < 2 && s.coalesced_waiters_total < 2 {
                        evs.push(DormantEdgeRoutingEvent::RequestArrived {
                            intent: DormantRequestIntent::LiveComputeRequired,
                        });
                        evs.push(DormantEdgeRoutingEvent::DormantFsWakeRequired);
                    }
                    evs
                },
                1024,
            )
            .expect("DormantEdgeRoutingFsm must uphold all invariants");
            assert!(!report.truncated);
            assert!(report.states_explored >= 6);
        }

        // Pure FS pushdown stays in Dormant with 0 wake triggers.
        let s0 = DormantEdgeRoutingState::new(EdgeDormantPhase::Dormant, true);
        let s1 = DormantEdgeRoutingFsm::step(
            &s0,
            &DormantEdgeRoutingEvent::RequestArrived {
                intent: DormantRequestIntent::PureFsPushdown,
            },
        )
        .expect("pure fs pushdown");
        assert_eq!(s1.state.phase, EdgeDormantPhase::Dormant);
        assert_eq!(s1.state.wake_triggers_total, 0);
        assert_eq!(s1.state.dormant_fs_routed_total, 1);
        assert_eq!(
            s1.effects,
            vec![DormantEdgeRoutingEffect::RouteDormantPushdown]
        );

        // First LiveComputeRequired triggers ONE wake; concurrent calls coalesce!
        let s2 = DormantEdgeRoutingFsm::step(
            &s1.state,
            &DormantEdgeRoutingEvent::RequestArrived {
                intent: DormantRequestIntent::LiveComputeRequired,
            },
        )
        .expect("leader wake");
        assert_eq!(
            s2.state.phase,
            EdgeDormantPhase::Waking {
                coalesced_waiters: 0
            }
        );
        assert_eq!(s2.state.wake_triggers_total, 1);
        assert_eq!(
            s2.effects,
            vec![DormantEdgeRoutingEffect::TriggerCoalescedWake]
        );

        let s3 = DormantEdgeRoutingFsm::step(
            &s2.state,
            &DormantEdgeRoutingEvent::RequestArrived {
                intent: DormantRequestIntent::LiveComputeRequired,
            },
        )
        .expect("follower coalesces");
        assert_eq!(
            s3.state.phase,
            EdgeDormantPhase::Waking {
                coalesced_waiters: 1
            }
        );
        assert_eq!(s3.state.wake_triggers_total, 1);
        assert_eq!(s3.state.coalesced_waiters_total, 1);
        assert_eq!(
            s3.effects,
            vec![DormantEdgeRoutingEffect::JoinCoalescedWake]
        );

        let s4 = DormantEdgeRoutingFsm::step(&s3.state, &DormantEdgeRoutingEvent::WakeSucceeded)
            .expect("wake succeeded");
        assert_eq!(s4.state.phase, EdgeDormantPhase::Running);
        assert_eq!(s4.effects, vec![DormantEdgeRoutingEffect::RouteLiveGuest]);

        // Stateless route evaluator matches intent-aware Dormant semantics.
        assert_eq!(
            evaluate_dormant_edge_route(
                "dormant",
                Some("running"),
                true,
                DormantRequestIntent::PureFsPushdown,
                true,
            ),
            DormantRouteDecision::ServeDormantPushdown
        );
        assert_eq!(
            evaluate_dormant_edge_route(
                "dormant",
                Some("running"),
                true,
                DormantRequestIntent::LiveComputeRequired,
                true,
            ),
            DormantRouteDecision::TriggerOrCoalesceWake
        );
        assert_eq!(
            evaluate_dormant_edge_route(
                "dormant",
                Some("running"),
                true,
                DormantRequestIntent::LiveComputeRequired,
                false,
            ),
            DormantRouteDecision::RejectUnavailable
        );
        assert_eq!(
            classify_edge_agent_intent("fs/grep"),
            DormantRequestIntent::PureFsPushdown
        );
        assert_eq!(
            classify_edge_agent_intent("process/start"),
            DormantRequestIntent::LiveComputeRequired
        );

        // Anti-vacuity invariant check.
        let bad = DormantEdgeRoutingState {
            phase: EdgeDormantPhase::Waking {
                coalesced_waiters: 0,
            },
            auto_wake_enabled: false,
            wake_triggers_total: 1,
            coalesced_waiters_total: 0,
            dormant_fs_routed_total: 0,
        };
        assert_eq!(
            DormantEdgeRoutingFsm::check_invariants(&bad),
            Err("WakingRequiresAutoWakeEnabled")
        );
    }
}
