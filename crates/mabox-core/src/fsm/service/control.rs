//! Pure Sans-I/O Serverless service control, replica health sync, multi-Edge
//! demand stabilization, and fail-closed Edge service auth FSM (`INV-S9`,
//! `ServerlessServiceControl.tla`, ADR-014 §3.3).
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure replica lifecycle health state mirroring `mabox_control::ReplicaHealthState`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureReplicaHealth {
    #[default]
    Starting,
    Ready,
    Draining,
    Unhealthy,
    Paused,
    Stopped,
}

impl PureReplicaHealth {
    /// Returns `true` when Edge Proxy may route live traffic to this replica.
    #[must_use]
    pub const fn is_routable(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Returns `true` when the replica counts toward active/provisioning capacity.
    #[must_use]
    pub const fn is_active_capacity(self) -> bool {
        matches!(self, Self::Starting | Self::Ready)
    }
}

/// Pure observed state of the underlying sandbox backing a Serverless replica.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ObservedReplicaSandbox {
    Running,
    Creating,
    Paused,
    Dormant,
    Stopping,
    Stopped,
    Failed,
    Missing,
}

/// Deterministic Pass-1 health-synchronization decision for a tracked replica.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReplicaHealthSyncDecision {
    /// Keep the replica's current health state unchanged.
    NoChange,
    /// Promote (or refresh routing metadata for) a `Ready` replica.
    PromoteReady {
        /// `true` iff the replica was not previously `Ready`.
        newly_ready: bool,
    },
    /// Demote the replica to `Unhealthy` so Edge stops routing to it immediately
    /// (`NoPermanentZombieReadyReplica`).
    MarkUnhealthy,
}

/// Evaluates Pass-1 health synchronization between a tracked replica and its
/// underlying sandbox record (`ServerlessServiceControl.tla` `ReconcilePass1SyncHealth`).
#[must_use]
pub const fn evaluate_replica_health_sync(
    current: PureReplicaHealth,
    observed: ObservedReplicaSandbox,
    node_changed: bool,
    replica_age_ms: u64,
    unhealthy_gc_ms: u64,
) -> ReplicaHealthSyncDecision {
    if matches!(current, PureReplicaHealth::Draining) {
        return ReplicaHealthSyncDecision::NoChange;
    }
    match observed {
        ObservedReplicaSandbox::Running => {
            let newly_ready = !matches!(current, PureReplicaHealth::Ready);
            if newly_ready || node_changed {
                ReplicaHealthSyncDecision::PromoteReady { newly_ready }
            } else {
                ReplicaHealthSyncDecision::NoChange
            }
        }
        ObservedReplicaSandbox::Failed
        | ObservedReplicaSandbox::Stopped
        | ObservedReplicaSandbox::Stopping => {
            if matches!(current, PureReplicaHealth::Unhealthy) {
                ReplicaHealthSyncDecision::NoChange
            } else {
                ReplicaHealthSyncDecision::MarkUnhealthy
            }
        }
        ObservedReplicaSandbox::Paused | ObservedReplicaSandbox::Dormant => {
            if matches!(current, PureReplicaHealth::Ready) {
                ReplicaHealthSyncDecision::MarkUnhealthy
            } else {
                ReplicaHealthSyncDecision::NoChange
            }
        }
        ObservedReplicaSandbox::Missing => {
            let expired_starting =
                matches!(current, PureReplicaHealth::Starting) && replica_age_ms >= unhealthy_gc_ms;
            if matches!(current, PureReplicaHealth::Ready) || expired_starting {
                ReplicaHealthSyncDecision::MarkUnhealthy
            } else {
                ReplicaHealthSyncDecision::NoChange
            }
        }
        ObservedReplicaSandbox::Creating => ReplicaHealthSyncDecision::NoChange,
    }
}

/// Returns whether a `Draining` or `Unhealthy` replica has exceeded its grace
/// window and should be destroyed.
#[must_use]
pub const fn should_destroy_replica(
    health: PureReplicaHealth,
    idle_ms: u64,
    drain_grace_ms: u64,
    unhealthy_gc_ms: u64,
) -> bool {
    match health {
        PureReplicaHealth::Draining => idle_ms >= drain_grace_ms,
        PureReplicaHealth::Unhealthy => idle_ms >= unhealthy_gc_ms,
        PureReplicaHealth::Starting
        | PureReplicaHealth::Ready
        | PureReplicaHealth::Paused
        | PureReplicaHealth::Stopped => false,
    }
}

/// Clamps a client/Edge-supplied observation timestamp so a forged future clock
/// can never poison demand TTLs or expire another tenant's samples (`ClockIsolation`).
#[must_use]
pub fn clamp_observed_timestamp(observed_unix_ms: u64, server_now_unix_ms: u64) -> u64 {
    observed_unix_ms.min(server_now_unix_ms)
}

/// Pure output of multi-Edge target-state concurrency demand scaling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DemandScalingOutcome {
    pub raw_desired_replicas: u32,
    pub stabilized_desired_replicas: u32,
    pub scale_up_delta: u32,
    pub drain_delta: u32,
}

/// Evaluates raw and scale-down-stabilized desired replica counts strictly
/// bounded by `[effective_min_replicas.min(max_replicas), max_replicas]`
/// (`MaxReplicasRespected`).
#[must_use]
pub fn evaluate_service_demand_scaling(
    total_demand: u64,
    target_concurrency: u32,
    effective_min_replicas: u32,
    max_replicas: u32,
    window_history_max: Option<u32>,
    current_active_replicas: u32,
) -> DemandScalingOutcome {
    let target_c = u64::from(target_concurrency.max(1));
    let needed = total_demand.div_ceil(target_c);
    let min_r = effective_min_replicas.min(max_replicas);
    let raw_desired = u32::try_from(needed)
        .unwrap_or(u32::MAX)
        .clamp(min_r, max_replicas);
    let window_max = window_history_max.unwrap_or(raw_desired);
    let stabilized_desired = raw_desired.max(window_max).clamp(min_r, max_replicas);
    DemandScalingOutcome {
        raw_desired_replicas: raw_desired,
        stabilized_desired_replicas: stabilized_desired,
        scale_up_delta: stabilized_desired.saturating_sub(current_active_replicas),
        drain_delta: current_active_replicas.saturating_sub(stabilized_desired),
    }
}

/// Selects a weighted revision index given per-target `weights` and a uniform
/// sample `bucket` (reduced modulo 100). Returns `None` if all weights are zero.
#[must_use]
pub fn select_weighted_revision_index(weights: &[u8], bucket: u8) -> Option<usize> {
    let roll = u16::from(bucket % 100);
    let mut cumulative = 0_u16;
    let mut last_nonzero: Option<usize> = None;
    for (idx, &weight) in weights.iter().enumerate() {
        if weight == 0 {
            continue;
        }
        last_nonzero = Some(idx);
        cumulative = cumulative.saturating_add(u16::from(weight));
        if roll < cumulative {
            return Some(idx);
        }
    }
    last_nonzero
}

/// Computes an Edge Proxy replica's local soft concurrency cap across
/// `active_edge_count` stateless Edges (`ceil(target / edges)`).
#[must_use]
pub const fn compute_local_soft_cap(target_concurrency: u32, active_edge_count: u32) -> u32 {
    let target = if target_concurrency == 0 {
        1
    } else {
        target_concurrency
    };
    let edges = if active_edge_count == 0 {
        1
    } else {
        active_edge_count
    };
    target.div_ceil(edges)
}

/// Fail-closed parsed authentication mode for public Serverless service traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureServiceAuthMode {
    Public,
    BearerToken,
    HmacPreview,
}

/// Parses a wire `auth_mode` string fail-closed (`FailClosedServiceAuth`): any
/// unknown or future auth mode returns `None` and MUST be rejected with 403.
#[must_use]
pub fn parse_service_auth_mode(raw: &str) -> Option<PureServiceAuthMode> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("public") {
        Some(PureServiceAuthMode::Public)
    } else if trimmed.eq_ignore_ascii_case("bearer_token") {
        Some(PureServiceAuthMode::BearerToken)
    } else if trimmed.eq_ignore_ascii_case("hmac_preview") {
        Some(PureServiceAuthMode::HmacPreview)
    } else {
        None
    }
}

/// Checks whether a token's `claim_tenant` matches the target service's
/// `route_tenant` (empty claim or route tenant is treated as unscoped).
#[must_use]
pub fn service_claim_tenant_matches(claim_tenant: &str, route_tenant: &str) -> bool {
    claim_tenant.is_empty() || route_tenant.is_empty() || claim_tenant == route_tenant
}

/// Pure fail-closed control-plane authentication enforcement policy
/// (`auth_fail_closed.ilvm`, `INV_CONTROL_CRED_NEVER_SILENTLY_IGNORED`).
///
/// Whenever any control-plane API credential (`MABOX_CONTROL_API_TOKEN`,
/// `MABOX_JWT_SECRET`, or `MABOX_API_KEYS_JSON`) is configured, or auth is
/// explicitly required by profile/config (`cloud`, `MABOX_REQUIRE_DATABASE`,
/// `MABOX_REQUIRE_AUTH`), bearer/JWT/API-key authentication MUST be enforced
/// across every deployment profile (`local`, `default`, `cloud`, etc.).
#[must_use]
pub const fn evaluate_control_auth_enforcement(
    explicit_require_auth: bool,
    has_configured_credentials: bool,
) -> bool {
    explicit_require_auth || has_configured_credentials
}

/// Pure fail-closed access policy for `/metrics` and `/_mabox/metrics` on the
/// public Edge Proxy listener (`auth_fail_closed.ilvm`,
/// `INV_EDGE_METRICS_FAIL_CLOSED`).
///
/// Unauthenticated scrapes on `MABOX_EDGE_PUBLIC_ADDR` are never admitted,
/// even when no bearer token is configured. Operators who want unauthenticated
/// local scraping must bind a dedicated internal listener (`MABOX_EDGE_METRICS_ADDR`).
#[must_use]
pub const fn evaluate_edge_public_metrics_access(
    has_configured_token: bool,
    bearer_matches: bool,
) -> bool {
    has_configured_token && bearer_matches
}

/// Canonical pure state modeling `ServerlessServiceControl.tla` for exhaustive
/// BFS verification of tenant isolation, single-flight reconciliation,
/// hard-concurrency enforcement, and fail-closed auth.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ServiceControlState {
    pub service_exists: bool,
    pub owner_tenant: u8,
    pub replica_state: Option<PureReplicaHealth>,
    pub sandbox_state: ObservedReplicaSandbox,
    pub sandbox_exists_in_db: bool,
    pub max_replicas: u8,
    pub provisioned_count: u8,
    pub reconcile_in_flight: bool,
    pub hard_concurrency: u8,
    pub inflight_count: u8,
    pub unauth_admitted: bool,
}

impl ServiceControlState {
    /// Creates an initial healthy service owned by `owner_tenant` with 1 `Ready` replica.
    #[must_use]
    pub const fn initial(owner_tenant: u8, max_replicas: u8, hard_concurrency: u8) -> Self {
        Self {
            service_exists: true,
            owner_tenant,
            replica_state: Some(PureReplicaHealth::Ready),
            sandbox_state: ObservedReplicaSandbox::Running,
            sandbox_exists_in_db: true,
            max_replicas,
            provisioned_count: 1,
            reconcile_in_flight: false,
            hard_concurrency,
            inflight_count: 0,
            unauth_admitted: false,
        }
    }
}

/// Input event for [`ServiceControlFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ServiceControlEvent {
    /// Another tenant attempts to upsert a replica referencing this service's sandbox.
    UpsertReplica { caller_tenant: u8 },
    /// Underlying sandbox changes observed state (e.g. autopause or failure).
    SandboxObservedChanged { observed: ObservedReplicaSandbox },
    /// Pass-1 reconciler syncs replica health from observed sandbox state.
    ReconcilePass1SyncHealth,
    /// Unhealthy replica is reaped to 0 so scale-up can replace it.
    ReapUnhealthyReplica,
    /// Single-flight reconcile tick starts provisioning a replacement replica.
    StartReconcileScaleUp,
    /// In-flight reconcile provisioning completes.
    FinishReconcileScaleUp,
    /// Service is deleted (must tear down underlying sandbox atomically).
    DeleteService,
    /// Edge router admits one request under CAS `hard_concurrency`.
    RouteRequestAdmit,
    /// Edge router completes one in-flight request.
    RouteRequestComplete,
    /// Untrusted request arrives with wire `auth_mode` and whether credentials verified.
    EvaluateEdgeAuth {
        mode_raw: &'static str,
        credential_valid: bool,
    },
}

/// Declarative side-effect emitted by [`ServiceControlFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceControlEffect {
    UpdateReplicaHealth(PureReplicaHealth),
    DestroyBackingSandbox,
    ProvisionReplicaSandbox,
    AdmitEdgeRequest,
    RejectEdgeRequest,
}

/// Rejection reasons returned by [`ServiceControlFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceControlError {
    ServiceDeleted,
    CrossTenantReplicaHijack,
    ReconcileAlreadyInFlight,
    MaxReplicasReached,
    HardConcurrencyExhausted,
    NoInflightRequest,
    InvalidState,
}

/// Pure Sans-I/O Serverless service control state machine (`ServerlessServiceControl.tla`).
pub struct ServiceControlFsm;

impl PureStateMachine for ServiceControlFsm {
    type State = ServiceControlState;
    type Event = ServiceControlEvent;
    type Effect = ServiceControlEffect;
    type Error = ServiceControlError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            ServiceControlEvent::UpsertReplica { caller_tenant } => {
                if !state.service_exists {
                    return Err(ServiceControlError::ServiceDeleted);
                }
                if caller_tenant != state.owner_tenant {
                    return Err(ServiceControlError::CrossTenantReplicaHijack);
                }
            }
            ServiceControlEvent::SandboxObservedChanged { observed } => {
                if !state.sandbox_exists_in_db {
                    return Err(ServiceControlError::InvalidState);
                }
                next.sandbox_state = observed;
            }
            ServiceControlEvent::ReconcilePass1SyncHealth => {
                let Some(current) = state.replica_state else {
                    return Err(ServiceControlError::InvalidState);
                };
                match evaluate_replica_health_sync(current, state.sandbox_state, false, 0, 1) {
                    ReplicaHealthSyncDecision::PromoteReady { .. } => {
                        next.replica_state = Some(PureReplicaHealth::Ready);
                        effects.push(ServiceControlEffect::UpdateReplicaHealth(
                            PureReplicaHealth::Ready,
                        ));
                    }
                    ReplicaHealthSyncDecision::MarkUnhealthy => {
                        next.replica_state = Some(PureReplicaHealth::Unhealthy);
                        effects.push(ServiceControlEffect::UpdateReplicaHealth(
                            PureReplicaHealth::Unhealthy,
                        ));
                    }
                    ReplicaHealthSyncDecision::NoChange => {}
                }
            }
            ServiceControlEvent::ReapUnhealthyReplica => {
                if !state.service_exists
                    || state.reconcile_in_flight
                    || state.inflight_count > 0
                    || state.replica_state != Some(PureReplicaHealth::Unhealthy)
                {
                    return Err(ServiceControlError::InvalidState);
                }
                next.replica_state = None;
                next.provisioned_count = 0;
                next.sandbox_exists_in_db = false;
                next.sandbox_state = ObservedReplicaSandbox::Missing;
                effects.push(ServiceControlEffect::DestroyBackingSandbox);
            }
            ServiceControlEvent::StartReconcileScaleUp => {
                if !state.service_exists {
                    return Err(ServiceControlError::ServiceDeleted);
                }
                if state.reconcile_in_flight {
                    return Err(ServiceControlError::ReconcileAlreadyInFlight);
                }
                if state.provisioned_count >= state.max_replicas {
                    return Err(ServiceControlError::MaxReplicasReached);
                }
                next.reconcile_in_flight = true;
                effects.push(ServiceControlEffect::ProvisionReplicaSandbox);
            }
            ServiceControlEvent::FinishReconcileScaleUp => {
                if !state.reconcile_in_flight {
                    return Err(ServiceControlError::InvalidState);
                }
                next.reconcile_in_flight = false;
                next.provisioned_count = next.provisioned_count.saturating_add(1);
                next.replica_state = Some(PureReplicaHealth::Ready);
                next.sandbox_state = ObservedReplicaSandbox::Running;
                next.sandbox_exists_in_db = true;
            }
            ServiceControlEvent::DeleteService => {
                if !state.service_exists || state.reconcile_in_flight {
                    return Err(ServiceControlError::InvalidState);
                }
                next.service_exists = false;
                next.replica_state = None;
                next.provisioned_count = 0;
                next.inflight_count = 0;
                if next.sandbox_exists_in_db {
                    next.sandbox_exists_in_db = false;
                    next.sandbox_state = ObservedReplicaSandbox::Stopped;
                    effects.push(ServiceControlEffect::DestroyBackingSandbox);
                }
            }
            ServiceControlEvent::RouteRequestAdmit => {
                if !state
                    .replica_state
                    .is_some_and(PureReplicaHealth::is_routable)
                {
                    return Err(ServiceControlError::InvalidState);
                }
                if state.inflight_count >= state.hard_concurrency {
                    return Err(ServiceControlError::HardConcurrencyExhausted);
                }
                next.inflight_count = next.inflight_count.saturating_add(1);
                effects.push(ServiceControlEffect::AdmitEdgeRequest);
            }
            ServiceControlEvent::RouteRequestComplete => {
                if state.inflight_count == 0 {
                    return Err(ServiceControlError::NoInflightRequest);
                }
                next.inflight_count -= 1;
            }
            ServiceControlEvent::EvaluateEdgeAuth {
                mode_raw,
                credential_valid,
            } => {
                let admitted = match parse_service_auth_mode(mode_raw) {
                    Some(PureServiceAuthMode::Public) => true,
                    Some(PureServiceAuthMode::BearerToken | PureServiceAuthMode::HmacPreview) => {
                        credential_valid
                    }
                    None => false,
                };
                if admitted {
                    effects.push(ServiceControlEffect::AdmitEdgeRequest);
                } else {
                    effects.push(ServiceControlEffect::RejectEdgeRequest);
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if !state.service_exists && state.sandbox_exists_in_db {
            return Err("NoOrphanSandboxAfterDelete");
        }
        if state.provisioned_count > state.max_replicas {
            return Err("MaxReplicasRespected");
        }
        if state.inflight_count > state.hard_concurrency {
            return Err("HardConcurrencyStrict");
        }
        if state.unauth_admitted {
            return Err("FailClosedServiceAuth");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn replica_health_sync_and_destroy_cover_all_boundaries() {
        // Draining is never overwritten during Pass 1.
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Draining,
                ObservedReplicaSandbox::Running,
                true,
                100,
                10
            ),
            ReplicaHealthSyncDecision::NoChange
        );
        // Starting -> Ready on Running.
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Starting,
                ObservedReplicaSandbox::Running,
                false,
                0,
                10
            ),
            ReplicaHealthSyncDecision::PromoteReady { newly_ready: true }
        );
        // Ready with unchanged node -> NoChange; with changed node -> PromoteReady { newly_ready: false }.
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Ready,
                ObservedReplicaSandbox::Running,
                false,
                0,
                10
            ),
            ReplicaHealthSyncDecision::NoChange
        );
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Ready,
                ObservedReplicaSandbox::Running,
                true,
                0,
                10
            ),
            ReplicaHealthSyncDecision::PromoteReady { newly_ready: false }
        );
        // Failed / Stopped / Stopping demotes non-Unhealthy, no-ops on Unhealthy.
        for obs in [
            ObservedReplicaSandbox::Failed,
            ObservedReplicaSandbox::Stopped,
            ObservedReplicaSandbox::Stopping,
        ] {
            assert_eq!(
                evaluate_replica_health_sync(PureReplicaHealth::Starting, obs, false, 0, 10),
                ReplicaHealthSyncDecision::MarkUnhealthy
            );
            assert_eq!(
                evaluate_replica_health_sync(PureReplicaHealth::Unhealthy, obs, false, 0, 10),
                ReplicaHealthSyncDecision::NoChange
            );
        }
        // Paused / Dormant demotes Ready, leaves Starting untouched.
        for obs in [
            ObservedReplicaSandbox::Paused,
            ObservedReplicaSandbox::Dormant,
        ] {
            assert_eq!(
                evaluate_replica_health_sync(PureReplicaHealth::Ready, obs, false, 0, 10),
                ReplicaHealthSyncDecision::MarkUnhealthy
            );
            assert_eq!(
                evaluate_replica_health_sync(PureReplicaHealth::Starting, obs, false, 0, 10),
                ReplicaHealthSyncDecision::NoChange
            );
        }
        // Missing demotes Ready immediately, and Starting only at age >= unhealthy_gc_ms.
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Ready,
                ObservedReplicaSandbox::Missing,
                false,
                0,
                30
            ),
            ReplicaHealthSyncDecision::MarkUnhealthy
        );
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Starting,
                ObservedReplicaSandbox::Missing,
                false,
                29,
                30
            ),
            ReplicaHealthSyncDecision::NoChange
        );
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Starting,
                ObservedReplicaSandbox::Missing,
                false,
                30,
                30
            ),
            ReplicaHealthSyncDecision::MarkUnhealthy
        );
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Unhealthy,
                ObservedReplicaSandbox::Missing,
                false,
                100,
                30
            ),
            ReplicaHealthSyncDecision::NoChange
        );
        assert_eq!(
            evaluate_replica_health_sync(
                PureReplicaHealth::Starting,
                ObservedReplicaSandbox::Creating,
                false,
                100,
                30
            ),
            ReplicaHealthSyncDecision::NoChange
        );

        // Destroy grace boundaries.
        assert!(!should_destroy_replica(
            PureReplicaHealth::Draining,
            14,
            15,
            30
        ));
        assert!(should_destroy_replica(
            PureReplicaHealth::Draining,
            15,
            15,
            30
        ));
        assert!(!should_destroy_replica(
            PureReplicaHealth::Unhealthy,
            29,
            15,
            30
        ));
        assert!(should_destroy_replica(
            PureReplicaHealth::Unhealthy,
            30,
            15,
            30
        ));
        for non_reapable in [
            PureReplicaHealth::Starting,
            PureReplicaHealth::Ready,
            PureReplicaHealth::Paused,
            PureReplicaHealth::Stopped,
        ] {
            assert!(!should_destroy_replica(non_reapable, 1000, 0, 0));
        }

        // Routability & active capacity helpers.
        assert!(PureReplicaHealth::Ready.is_routable());
        assert!(!PureReplicaHealth::Starting.is_routable());
        assert!(PureReplicaHealth::Starting.is_active_capacity());
        assert!(PureReplicaHealth::Ready.is_active_capacity());
        assert!(!PureReplicaHealth::Draining.is_active_capacity());
    }

    #[test]
    fn demand_scaling_routing_soft_cap_and_auth_helpers_are_exact() {
        assert_eq!(clamp_observed_timestamp(500, 1_000), 500);
        assert_eq!(clamp_observed_timestamp(1_000, 1_000), 1_000);
        assert_eq!(clamp_observed_timestamp(u64::MAX, 1_000), 1_000);

        // Zero demand scales down to effective_min, stabilized by history window.
        let stabilized = evaluate_service_demand_scaling(0, 50, 0, 10, Some(3), 2);
        assert_eq!(
            stabilized,
            DemandScalingOutcome {
                raw_desired_replicas: 0,
                stabilized_desired_replicas: 3,
                scale_up_delta: 1,
                drain_delta: 0,
            }
        );
        // Demand > capacity clamps to max_replicas, min > max clamps to max.
        let clamped = evaluate_service_demand_scaling(101, 50, 5, 2, None, 4);
        assert_eq!(
            clamped,
            DemandScalingOutcome {
                raw_desired_replicas: 2,
                stabilized_desired_replicas: 2,
                scale_up_delta: 0,
                drain_delta: 2,
            }
        );
        // target_concurrency == 0 safely floors at 1.
        let zero_target = evaluate_service_demand_scaling(3, 0, 0, 10, None, 1);
        assert_eq!(zero_target.raw_desired_replicas, 3);
        assert_eq!(zero_target.scale_up_delta, 2);

        // Weighted revision selection (modulo 100, skips 0-weight targets).
        assert_eq!(select_weighted_revision_index(&[], 0), None);
        assert_eq!(select_weighted_revision_index(&[0, 0], 50), None);
        assert_eq!(select_weighted_revision_index(&[0, 80, 20], 0), Some(1));
        assert_eq!(select_weighted_revision_index(&[0, 80, 20], 79), Some(1));
        assert_eq!(select_weighted_revision_index(&[0, 80, 20], 80), Some(2));
        assert_eq!(select_weighted_revision_index(&[0, 80, 20], 100), Some(1));
        assert_eq!(select_weighted_revision_index(&[30, 0], 99), Some(0));

        // Local soft cap.
        assert_eq!(compute_local_soft_cap(0, 0), 1);
        assert_eq!(compute_local_soft_cap(50, 1), 50);
        assert_eq!(compute_local_soft_cap(50, 3), 17);
        assert_eq!(compute_local_soft_cap(10, 2), 5);

        // Fail-closed auth_mode parser & tenant claim check.
        assert_eq!(
            parse_service_auth_mode(" Public "),
            Some(PureServiceAuthMode::Public)
        );
        assert_eq!(
            parse_service_auth_mode("bearer_token"),
            Some(PureServiceAuthMode::BearerToken)
        );
        assert_eq!(
            parse_service_auth_mode("HMAC_PREVIEW"),
            Some(PureServiceAuthMode::HmacPreview)
        );
        assert_eq!(parse_service_auth_mode("unknown_future_mode"), None);
        assert_eq!(parse_service_auth_mode(""), None);

        assert!(service_claim_tenant_matches("", "acme"));
        assert!(service_claim_tenant_matches("acme", ""));
        assert!(service_claim_tenant_matches("acme", "acme"));
        assert!(!service_claim_tenant_matches("evil", "acme"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_service_control_fsm_and_anti_vacuity_invariants() {
        let initial = ServiceControlState::initial(1, 1, 1);
        let report = bfs_verify::<ServiceControlFsm, _>(
            initial.clone(),
            |_s| {
                vec![
                    ServiceControlEvent::UpsertReplica { caller_tenant: 1 },
                    ServiceControlEvent::UpsertReplica { caller_tenant: 2 },
                    ServiceControlEvent::SandboxObservedChanged {
                        observed: ObservedReplicaSandbox::Paused,
                    },
                    ServiceControlEvent::SandboxObservedChanged {
                        observed: ObservedReplicaSandbox::Running,
                    },
                    ServiceControlEvent::ReconcilePass1SyncHealth,
                    ServiceControlEvent::ReapUnhealthyReplica,
                    ServiceControlEvent::StartReconcileScaleUp,
                    ServiceControlEvent::FinishReconcileScaleUp,
                    ServiceControlEvent::RouteRequestAdmit,
                    ServiceControlEvent::RouteRequestComplete,
                    ServiceControlEvent::EvaluateEdgeAuth {
                        mode_raw: "public",
                        credential_valid: false,
                    },
                    ServiceControlEvent::EvaluateEdgeAuth {
                        mode_raw: "bearer_token",
                        credential_valid: false,
                    },
                    ServiceControlEvent::EvaluateEdgeAuth {
                        mode_raw: "hmac_preview",
                        credential_valid: true,
                    },
                    ServiceControlEvent::EvaluateEdgeAuth {
                        mode_raw: "unknown_future_mode",
                        credential_valid: true,
                    },
                    ServiceControlEvent::DeleteService,
                ]
            },
            2_000,
        )
        .expect("ServiceControlFsm must satisfy all invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 10);

        // Explicit assertions on rejections & effects to kill every mutant.
        assert_eq!(
            ServiceControlFsm::step(
                &initial,
                &ServiceControlEvent::UpsertReplica { caller_tenant: 2 }
            ),
            Err(ServiceControlError::CrossTenantReplicaHijack)
        );
        let pub_auth = ServiceControlFsm::step(
            &initial,
            &ServiceControlEvent::EvaluateEdgeAuth {
                mode_raw: "public",
                credential_valid: false,
            },
        )
        .unwrap();
        assert_eq!(
            pub_auth.effects,
            vec![ServiceControlEffect::AdmitEdgeRequest]
        );

        let bad_bearer = ServiceControlFsm::step(
            &initial,
            &ServiceControlEvent::EvaluateEdgeAuth {
                mode_raw: "bearer_token",
                credential_valid: false,
            },
        )
        .unwrap();
        assert_eq!(
            bad_bearer.effects,
            vec![ServiceControlEffect::RejectEdgeRequest]
        );
        let good_hmac = ServiceControlFsm::step(
            &initial,
            &ServiceControlEvent::EvaluateEdgeAuth {
                mode_raw: "hmac_preview",
                credential_valid: true,
            },
        )
        .unwrap();
        assert_eq!(
            good_hmac.effects,
            vec![ServiceControlEffect::AdmitEdgeRequest]
        );
        let unknown_mode = ServiceControlFsm::step(
            &initial,
            &ServiceControlEvent::EvaluateEdgeAuth {
                mode_raw: "unknown",
                credential_valid: true,
            },
        )
        .unwrap();
        assert_eq!(
            unknown_mode.effects,
            vec![ServiceControlEffect::RejectEdgeRequest]
        );

        // Pause -> Pass1 -> Unhealthy -> Reap -> StartScaleUp -> FinishScaleUp -> Admit -> Delete.
        let paused = ServiceControlFsm::step(
            &initial,
            &ServiceControlEvent::SandboxObservedChanged {
                observed: ObservedReplicaSandbox::Paused,
            },
        )
        .unwrap()
        .state;
        let unhealthy =
            ServiceControlFsm::step(&paused, &ServiceControlEvent::ReconcilePass1SyncHealth)
                .unwrap();
        assert_eq!(
            unhealthy.effects,
            vec![ServiceControlEffect::UpdateReplicaHealth(
                PureReplicaHealth::Unhealthy
            )]
        );
        // Back to Running promotes Ready.
        let resumed = ServiceControlFsm::step(
            &unhealthy.state,
            &ServiceControlEvent::SandboxObservedChanged {
                observed: ObservedReplicaSandbox::Running,
            },
        )
        .unwrap()
        .state;
        let promoted =
            ServiceControlFsm::step(&resumed, &ServiceControlEvent::ReconcilePass1SyncHealth)
                .unwrap();
        assert_eq!(
            promoted.effects,
            vec![ServiceControlEffect::UpdateReplicaHealth(
                PureReplicaHealth::Ready
            )]
        );

        // ReapUnhealthyReplica rejects when service deleted, reconcile in flight, inflight > 0, or Ready.
        assert_eq!(
            ServiceControlFsm::step(&initial, &ServiceControlEvent::ReapUnhealthyReplica),
            Err(ServiceControlError::InvalidState)
        );
        let mut unhealthy_busy = unhealthy.state.clone();
        unhealthy_busy.inflight_count = 1;
        assert_eq!(
            ServiceControlFsm::step(&unhealthy_busy, &ServiceControlEvent::ReapUnhealthyReplica),
            Err(ServiceControlError::InvalidState)
        );
        let mut unhealthy_reconciling = unhealthy.state.clone();
        unhealthy_reconciling.reconcile_in_flight = true;
        assert_eq!(
            ServiceControlFsm::step(
                &unhealthy_reconciling,
                &ServiceControlEvent::ReapUnhealthyReplica
            ),
            Err(ServiceControlError::InvalidState)
        );
        let mut unhealthy_deleted = unhealthy.state.clone();
        unhealthy_deleted.service_exists = false;
        assert_eq!(
            ServiceControlFsm::step(
                &unhealthy_deleted,
                &ServiceControlEvent::ReapUnhealthyReplica
            ),
            Err(ServiceControlError::InvalidState)
        );

        // Reap -> Start -> duplicate Start rejected -> Finish -> Admit -> duplicate Admit rejected -> Complete -> Delete.
        let reaped =
            ServiceControlFsm::step(&unhealthy.state, &ServiceControlEvent::ReapUnhealthyReplica)
                .unwrap();
        assert_eq!(
            reaped.effects,
            vec![ServiceControlEffect::DestroyBackingSandbox]
        );
        assert_eq!(
            ServiceControlFsm::step(
                &reaped.state,
                &ServiceControlEvent::ReconcilePass1SyncHealth
            ),
            Err(ServiceControlError::InvalidState)
        );
        let scaling =
            ServiceControlFsm::step(&reaped.state, &ServiceControlEvent::StartReconcileScaleUp)
                .unwrap();
        assert_eq!(
            scaling.effects,
            vec![ServiceControlEffect::ProvisionReplicaSandbox]
        );
        assert_eq!(
            ServiceControlFsm::step(&scaling.state, &ServiceControlEvent::StartReconcileScaleUp),
            Err(ServiceControlError::ReconcileAlreadyInFlight)
        );
        assert_eq!(
            ServiceControlFsm::step(&scaling.state, &ServiceControlEvent::DeleteService),
            Err(ServiceControlError::InvalidState)
        );
        let scaled =
            ServiceControlFsm::step(&scaling.state, &ServiceControlEvent::FinishReconcileScaleUp)
                .unwrap()
                .state;
        assert_eq!(
            ServiceControlFsm::step(&scaled, &ServiceControlEvent::StartReconcileScaleUp),
            Err(ServiceControlError::MaxReplicasReached)
        );
        let admitted =
            ServiceControlFsm::step(&scaled, &ServiceControlEvent::RouteRequestAdmit).unwrap();
        assert_eq!(
            admitted.effects,
            vec![ServiceControlEffect::AdmitEdgeRequest]
        );
        assert_eq!(
            ServiceControlFsm::step(&admitted.state, &ServiceControlEvent::RouteRequestAdmit),
            Err(ServiceControlError::HardConcurrencyExhausted)
        );
        let completed =
            ServiceControlFsm::step(&admitted.state, &ServiceControlEvent::RouteRequestComplete)
                .unwrap()
                .state;
        assert_eq!(completed.inflight_count, 0);
        assert_eq!(
            ServiceControlFsm::step(&completed, &ServiceControlEvent::RouteRequestComplete),
            Err(ServiceControlError::NoInflightRequest)
        );
        let deleted =
            ServiceControlFsm::step(&completed, &ServiceControlEvent::DeleteService).unwrap();
        assert_eq!(
            deleted.effects,
            vec![ServiceControlEffect::DestroyBackingSandbox]
        );
        assert_eq!(
            ServiceControlFsm::step(
                &deleted.state,
                &ServiceControlEvent::UpsertReplica { caller_tenant: 1 }
            ),
            Err(ServiceControlError::ServiceDeleted)
        );
        assert_eq!(
            ServiceControlFsm::step(&deleted.state, &ServiceControlEvent::StartReconcileScaleUp),
            Err(ServiceControlError::ServiceDeleted)
        );
        assert_eq!(
            ServiceControlFsm::step(&deleted.state, &ServiceControlEvent::DeleteService),
            Err(ServiceControlError::InvalidState)
        );

        // Anti-vacuity checks for all 4 invariants.
        let mut orphan = deleted.state.clone();
        orphan.sandbox_exists_in_db = true;
        assert_eq!(
            ServiceControlFsm::check_invariants(&orphan),
            Err("NoOrphanSandboxAfterDelete")
        );

        let mut over_rep = initial.clone();
        over_rep.provisioned_count = 2;
        assert_eq!(
            ServiceControlFsm::check_invariants(&over_rep),
            Err("MaxReplicasRespected")
        );

        let mut over_conc = initial.clone();
        over_conc.inflight_count = 2;
        assert_eq!(
            ServiceControlFsm::check_invariants(&over_conc),
            Err("HardConcurrencyStrict")
        );

        let mut unauth = initial;
        unauth.unauth_admitted = true;
        assert_eq!(
            ServiceControlFsm::check_invariants(&unauth),
            Err("FailClosedServiceAuth")
        );
    }

    #[test]
    fn fail_closed_control_auth_and_edge_public_metrics_policies() {
        // Control auth stays open only when nothing requires auth and zero credentials exist.
        assert!(!evaluate_control_auth_enforcement(false, false));
        // Any configured credential or explicit requirement flips control auth to fail-closed.
        assert!(evaluate_control_auth_enforcement(true, false));
        assert!(evaluate_control_auth_enforcement(false, true));
        assert!(evaluate_control_auth_enforcement(true, true));

        // Edge public /metrics requires BOTH a configured token and a matching bearer.
        assert!(!evaluate_edge_public_metrics_access(false, false));
        assert!(!evaluate_edge_public_metrics_access(false, true));
        assert!(!evaluate_edge_public_metrics_access(true, false));
        assert!(evaluate_edge_public_metrics_access(true, true));
    }
}
