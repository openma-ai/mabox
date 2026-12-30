//! Pure Sans-I/O Zero-`sudo` `vsock:1030` `PrivateMesh` Auto-Wake, Compose
//! Dependency Health-Gate DAG, and Disjoint RWO Volume Stack Fork FSM
//! (Issue #240, `INV-S39`, `INV-L26`, mirrors
//! `formal/ilvm/vsock_mesh_and_compose_stack.ilvm`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Dependency readiness condition declared in `compose.yaml` `depends_on`.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ComposeDependencyCondition {
    #[default]
    ServiceStarted,
    ServiceHealthy,
}

/// Lifecycle phase of a middleware/Stateful-FaaS dependency service.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ComposeServicePhase {
    #[default]
    Stopped,
    Starting,
    Healthy,
    Paused,
    Waking,
}

/// Lifecycle phase of a dependent application service.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ComposeAppPhase {
    #[default]
    Stopped,
    Running,
}

/// Deterministic errors produced by compose DAG ordering, dependency gating,
/// stack volume forking, or `vsock:1030` mesh auto-wake transitions.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ComposeMeshError {
    UnknownDependency { service: String, dependency: String },
    DependencyCycleDetected,
    DependencyNotReady,
    EmptyVolumeOrForkName,
    ForkVolumeCollidesWithParent,
    CrossTenantOrCrossNetworkDialDenied,
    InvalidPhase,
    WakeWaiterBudgetExceeded,
    RelayNotBound,
}

impl fmt::Display for ComposeMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDependency {
                service,
                dependency,
            } => write!(
                f,
                "compose service `{service}` depends on unknown service `{dependency}`"
            ),
            Self::DependencyCycleDetected => {
                f.write_str("compose dependency graph contains a cycle")
            }
            Self::DependencyNotReady => {
                f.write_str("compose dependency has not satisfied its readiness condition")
            }
            Self::EmptyVolumeOrForkName => {
                f.write_str("parent volume ID and fork target name must be non-empty")
            }
            Self::ForkVolumeCollidesWithParent => {
                f.write_str("forked compose volume ID must be strictly disjoint from parent volume")
            }
            Self::CrossTenantOrCrossNetworkDialDenied => {
                f.write_str("vsock:1030 PrivateMesh denied cross-tenant or cross-network dial")
            }
            Self::InvalidPhase => f.write_str("invalid compose/mesh service lifecycle phase"),
            Self::WakeWaiterBudgetExceeded => {
                f.write_str("single-flight auto-wake waiter budget exceeded")
            }
            Self::RelayNotBound => f.write_str("vsock:1030 PrivateMesh relay is not bound"),
        }
    }
}

impl std::error::Error for ComposeMeshError {}

/// Computes a deterministic topological startup order (Kahn's algorithm over
/// canonical `BTreeMap`/`BTreeSet`) for a compose dependency graph (`INV-S39`).
///
/// # Errors
///
/// Fails closed on unknown dependencies or dependency cycles.
pub fn evaluate_compose_topological_order(
    dependencies: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<String>, ComposeMeshError> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in dependencies.keys() {
        in_degree.insert(name.clone(), 0);
        dependents.insert(name.clone(), Vec::new());
    }
    for (svc, deps) in dependencies {
        let mut seen = BTreeSet::new();
        for dep in deps {
            if !dependencies.contains_key(dep) {
                return Err(ComposeMeshError::UnknownDependency {
                    service: svc.clone(),
                    dependency: dep.clone(),
                });
            }
            if seen.insert(dep.clone()) {
                if let Some(deg) = in_degree.get_mut(svc) {
                    *deg += 1;
                }
                if let Some(children) = dependents.get_mut(dep) {
                    children.push(svc.clone());
                }
            }
        }
    }

    let mut ready: VecDeque<String> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(dependencies.len());

    while let Some(node) = ready.pop_front() {
        order.push(node.clone());
        if let Some(children) = dependents.get(&node) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push_back(child.clone());
                    }
                }
            }
        }
    }

    if order.len() != dependencies.len() {
        return Err(ComposeMeshError::DependencyCycleDetected);
    }
    Ok(order)
}

/// Validates whether a dependency service satisfies a `depends_on` condition
/// (`INV-S39`).
///
/// # Errors
///
/// Returns [`ComposeMeshError::DependencyNotReady`] if the dependency has not
/// reached the required phase.
pub const fn evaluate_compose_dependency_ready(
    dep_phase: ComposeServicePhase,
    condition: ComposeDependencyCondition,
) -> Result<(), ComposeMeshError> {
    match condition {
        ComposeDependencyCondition::ServiceStarted => match dep_phase {
            ComposeServicePhase::Starting
            | ComposeServicePhase::Healthy
            | ComposeServicePhase::Paused
            | ComposeServicePhase::Waking => Ok(()),
            ComposeServicePhase::Stopped => Err(ComposeMeshError::DependencyNotReady),
        },
        ComposeDependencyCondition::ServiceHealthy => match dep_phase {
            ComposeServicePhase::Healthy => Ok(()),
            ComposeServicePhase::Stopped
            | ComposeServicePhase::Starting
            | ComposeServicePhase::Paused
            | ComposeServicePhase::Waking => Err(ComposeMeshError::DependencyNotReady),
        },
    }
}

/// Derives a strictly disjoint child volume identifier for `mabox compose fork`
/// (`INV-S39`: parent and forked stack NEVER collide on the same RWO volume).
///
/// # Errors
///
/// Fails closed if either input is blank or if the derived child volume ID
/// would collide with `parent_volume_id`.
pub fn evaluate_forked_volume_id(
    parent_volume_id: &str,
    fork_project: &str,
) -> Result<String, ComposeMeshError> {
    let parent = parent_volume_id.trim();
    let fork_clean: String = fork_project
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let fork_clean = fork_clean.trim_matches('-');
    if parent.is_empty() || fork_clean.is_empty() {
        return Err(ComposeMeshError::EmptyVolumeOrForkName);
    }
    let child = format!("{fork_clean}-{parent}");
    if child == parent {
        return Err(ComposeMeshError::ForkVolumeCollidesWithParent);
    }
    Ok(child)
}

/// Maximum bounded coalesced waiters modeled by [`VsockMeshComposeFsm`].
pub const MAX_COALESCED_MESH_WAKE_WAITERS: u64 = 2;

/// Pure state mirroring `formal/ilvm/vsock_mesh_and_compose_stack.ilvm`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct VsockMeshComposeState {
    pub db_phase: ComposeServicePhase,
    pub app_phase: ComposeAppPhase,
    pub relay_bound: bool,
    pub wake_inflight: bool,
    pub wake_waiters: u64,
    pub wake_rounds: u64,
    pub flow_served: bool,
    pub parent_vol_id: u64,
    pub fork_vol_id: Option<u64>,
}

impl Default for VsockMeshComposeState {
    fn default() -> Self {
        Self::new()
    }
}

impl VsockMeshComposeState {
    /// Creates an initial stopped compose stack with parent RWO volume `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            db_phase: ComposeServicePhase::Stopped,
            app_phase: ComposeAppPhase::Stopped,
            relay_bound: false,
            wake_inflight: false,
            wake_waiters: 0,
            wake_rounds: 0,
            flow_served: false,
            parent_vol_id: 1,
            fork_vol_id: None,
        }
    }
}

/// Events accepted by [`VsockMeshComposeFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VsockMeshComposeEvent {
    BootDbAndBindRelay,
    DbHealthPassed,
    StartDependentApp {
        condition: ComposeDependencyCondition,
    },
    AutopauseIdleDb,
    VsockDial {
        same_tenant_and_network: bool,
    },
    CompleteDbWake,
    FailDbWake,
    ForkStack {
        requested_child_vol_id: u64,
    },
}

/// Pure effects emitted by [`VsockMeshComposeFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VsockMeshComposeEffect {
    BindVsockMeshRelay,
    MarkDbHealthy,
    StartAppSandbox,
    PauseIdleDbSandbox,
    StartSingleFlightWake {
        round: u64,
    },
    CoalesceOntoInflightWake {
        waiters: u64,
    },
    WakeSettled {
        healthy: bool,
    },
    ForwardVerifiedMeshFlow,
    CloneRwoVolumeForFork {
        parent_vol_id: u64,
        child_vol_id: u64,
    },
}

/// Pure Sans-I/O state machine for zero-`sudo` `vsock:1030` `PrivateMesh`
/// auto-wake, compose health-gate DAG, and RWO-disjoint stack fork (`INV-S39`,
/// `INV-L26`).
pub struct VsockMeshComposeFsm;

impl PureStateMachine for VsockMeshComposeFsm {
    type State = VsockMeshComposeState;
    type Event = VsockMeshComposeEvent;
    type Effect = VsockMeshComposeEffect;
    type Error = ComposeMeshError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            VsockMeshComposeEvent::BootDbAndBindRelay => {
                if state.db_phase != ComposeServicePhase::Stopped {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                next.db_phase = ComposeServicePhase::Starting;
                next.relay_bound = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::BindVsockMeshRelay],
                })
            }
            VsockMeshComposeEvent::DbHealthPassed => {
                if state.db_phase != ComposeServicePhase::Starting {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                next.db_phase = ComposeServicePhase::Healthy;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::MarkDbHealthy],
                })
            }
            VsockMeshComposeEvent::StartDependentApp { condition } => {
                if state.app_phase != ComposeAppPhase::Stopped {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                if !state.relay_bound {
                    return Err(ComposeMeshError::RelayNotBound);
                }
                evaluate_compose_dependency_ready(state.db_phase, condition)?;
                next.app_phase = ComposeAppPhase::Running;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::StartAppSandbox],
                })
            }
            VsockMeshComposeEvent::AutopauseIdleDb => {
                if state.db_phase != ComposeServicePhase::Healthy
                    || state.wake_inflight
                    || state.wake_waiters != 0
                {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                next.db_phase = ComposeServicePhase::Paused;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::PauseIdleDbSandbox],
                })
            }
            VsockMeshComposeEvent::VsockDial {
                same_tenant_and_network,
            } => {
                if !same_tenant_and_network {
                    return Err(ComposeMeshError::CrossTenantOrCrossNetworkDialDenied);
                }
                if !state.relay_bound {
                    return Err(ComposeMeshError::RelayNotBound);
                }
                match state.db_phase {
                    ComposeServicePhase::Healthy => {
                        if state.app_phase != ComposeAppPhase::Running {
                            return Err(ComposeMeshError::InvalidPhase);
                        }
                        next.flow_served = true;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![VsockMeshComposeEffect::ForwardVerifiedMeshFlow],
                        })
                    }
                    ComposeServicePhase::Paused => {
                        if state.wake_inflight {
                            return Err(ComposeMeshError::InvalidPhase);
                        }
                        let round = state.wake_rounds.saturating_add(1);
                        next.db_phase = ComposeServicePhase::Waking;
                        next.wake_inflight = true;
                        next.wake_waiters = 1;
                        next.wake_rounds = round;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![VsockMeshComposeEffect::StartSingleFlightWake { round }],
                        })
                    }
                    ComposeServicePhase::Waking => {
                        if !state.wake_inflight
                            || state.wake_waiters >= MAX_COALESCED_MESH_WAKE_WAITERS
                        {
                            return Err(ComposeMeshError::WakeWaiterBudgetExceeded);
                        }
                        let waiters = state.wake_waiters + 1;
                        next.wake_waiters = waiters;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![VsockMeshComposeEffect::CoalesceOntoInflightWake {
                                waiters,
                            }],
                        })
                    }
                    ComposeServicePhase::Stopped | ComposeServicePhase::Starting => {
                        Err(ComposeMeshError::DependencyNotReady)
                    }
                }
            }
            VsockMeshComposeEvent::CompleteDbWake => {
                if state.db_phase != ComposeServicePhase::Waking || !state.wake_inflight {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                next.db_phase = ComposeServicePhase::Healthy;
                next.wake_inflight = false;
                next.wake_waiters = 0;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::WakeSettled { healthy: true }],
                })
            }
            VsockMeshComposeEvent::FailDbWake => {
                if state.db_phase != ComposeServicePhase::Waking || !state.wake_inflight {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                next.db_phase = ComposeServicePhase::Paused;
                next.wake_inflight = false;
                next.wake_waiters = 0;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::WakeSettled { healthy: false }],
                })
            }
            VsockMeshComposeEvent::ForkStack {
                requested_child_vol_id,
            } => {
                if state.fork_vol_id.is_some()
                    || !matches!(
                        state.db_phase,
                        ComposeServicePhase::Healthy | ComposeServicePhase::Paused
                    )
                {
                    return Err(ComposeMeshError::InvalidPhase);
                }
                if requested_child_vol_id == 0 || requested_child_vol_id == state.parent_vol_id {
                    return Err(ComposeMeshError::ForkVolumeCollidesWithParent);
                }
                next.fork_vol_id = Some(requested_child_vol_id);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VsockMeshComposeEffect::CloneRwoVolumeForFork {
                        parent_vol_id: state.parent_vol_id,
                        child_vol_id: requested_child_vol_id,
                    }],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.app_phase == ComposeAppPhase::Running
            && (matches!(
                state.db_phase,
                ComposeServicePhase::Stopped | ComposeServicePhase::Starting
            ) || !state.relay_bound)
        {
            return Err("INV-S39: dependent app cannot run before db is healthy with bound relay");
        }
        if state.wake_waiters > MAX_COALESCED_MESH_WAKE_WAITERS {
            return Err("INV-S39: single-flight wake waiter budget exceeded");
        }
        if (state.wake_waiters > 0) != state.wake_inflight {
            return Err("INV-S39: wake waiters and wake_inflight latch must match");
        }
        if (state.db_phase == ComposeServicePhase::Waking) != state.wake_inflight {
            return Err("INV-S39: Waking phase and wake_inflight latch must match");
        }
        if state.flow_served && (!state.relay_bound || state.app_phase != ComposeAppPhase::Running)
        {
            return Err("INV-S39: served mesh flow requires bound relay and running app");
        }
        if let Some(child_id) = state.fork_vol_id
            && (child_id == 0 || child_id == state.parent_vol_id)
        {
            return Err("INV-S39: forked compose stack must allocate a disjoint RWO volume ID");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_vsock_mesh_and_compose_stack_invariants() {
        let report = bfs_verify::<VsockMeshComposeFsm, _>(
            VsockMeshComposeState::new(),
            |state| {
                if state.wake_rounds >= 2 {
                    return vec![
                        VsockMeshComposeEvent::CompleteDbWake,
                        VsockMeshComposeEvent::FailDbWake,
                        VsockMeshComposeEvent::VsockDial {
                            same_tenant_and_network: false,
                        },
                        VsockMeshComposeEvent::ForkStack {
                            requested_child_vol_id: 2,
                        },
                    ];
                }
                vec![
                    VsockMeshComposeEvent::BootDbAndBindRelay,
                    VsockMeshComposeEvent::DbHealthPassed,
                    VsockMeshComposeEvent::StartDependentApp {
                        condition: ComposeDependencyCondition::ServiceHealthy,
                    },
                    VsockMeshComposeEvent::AutopauseIdleDb,
                    VsockMeshComposeEvent::VsockDial {
                        same_tenant_and_network: true,
                    },
                    VsockMeshComposeEvent::VsockDial {
                        same_tenant_and_network: false,
                    },
                    VsockMeshComposeEvent::CompleteDbWake,
                    VsockMeshComposeEvent::FailDbWake,
                    VsockMeshComposeEvent::ForkStack {
                        requested_child_vol_id: 1,
                    },
                    VsockMeshComposeEvent::ForkStack {
                        requested_child_vol_id: 2,
                    },
                ]
            },
            5_000,
        )
        .expect("exhaustive BFS invariants hold");
        assert!(report.states_explored >= 25);
    }

    #[test]
    fn compose_dag_order_cycle_detection_and_disjoint_fork_volumes() {
        let mut graph = BTreeMap::new();
        graph.insert("db".to_owned(), vec![]);
        graph.insert("cache".to_owned(), vec![]);
        graph.insert("api".to_owned(), vec!["db".to_owned(), "cache".to_owned()]);
        graph.insert("web".to_owned(), vec!["api".to_owned()]);
        let order = evaluate_compose_topological_order(&graph).expect("acyclic DAG");
        assert_eq!(order, vec!["cache", "db", "api", "web"]);

        let mut cyclic = BTreeMap::new();
        cyclic.insert("a".to_owned(), vec!["b".to_owned()]);
        cyclic.insert("b".to_owned(), vec!["a".to_owned()]);
        assert_eq!(
            evaluate_compose_topological_order(&cyclic),
            Err(ComposeMeshError::DependencyCycleDetected)
        );

        let mut unknown = BTreeMap::new();
        unknown.insert("api".to_owned(), vec!["missing".to_owned()]);
        assert_eq!(
            evaluate_compose_topological_order(&unknown),
            Err(ComposeMeshError::UnknownDependency {
                service: "api".to_owned(),
                dependency: "missing".to_owned(),
            })
        );

        let forked = evaluate_forked_volume_id("demo-pgdata", "staging_1").expect("disjoint fork");
        assert_eq!(forked, "staging-1-demo-pgdata");
        assert_ne!(forked, "demo-pgdata");
        assert_eq!(
            evaluate_forked_volume_id("demo-pgdata", "   "),
            Err(ComposeMeshError::EmptyVolumeOrForkName)
        );
    }

    #[test]
    fn negative_anti_vacuity_rejects_corrupted_compose_mesh_states() {
        let mut premature_app = VsockMeshComposeState::new();
        premature_app.db_phase = ComposeServicePhase::Starting;
        premature_app.relay_bound = true;
        premature_app.app_phase = ComposeAppPhase::Running;
        assert!(VsockMeshComposeFsm::check_invariants(&premature_app).is_err());

        let mut colliding_fork = VsockMeshComposeState::new();
        colliding_fork.db_phase = ComposeServicePhase::Healthy;
        colliding_fork.fork_vol_id = Some(1);
        assert!(VsockMeshComposeFsm::check_invariants(&colliding_fork).is_err());

        let mut leaked_waiter = VsockMeshComposeState::new();
        leaked_waiter.db_phase = ComposeServicePhase::Healthy;
        leaked_waiter.wake_waiters = 1;
        assert!(VsockMeshComposeFsm::check_invariants(&leaked_waiter).is_err());
    }

    #[test]
    fn step_guards_and_single_condition_invariants_are_strict() {
        let healthy = VsockMeshComposeState {
            db_phase: ComposeServicePhase::Healthy,
            relay_bound: true,
            app_phase: ComposeAppPhase::Running,
            ..VsockMeshComposeState::new()
        };

        // AutopauseIdleDb rejects non-Healthy, wake_inflight, or wake_waiters != 0
        assert_eq!(
            VsockMeshComposeFsm::step(&healthy, &VsockMeshComposeEvent::AutopauseIdleDb)
                .expect("healthy idle db pauses")
                .state
                .db_phase,
            ComposeServicePhase::Paused
        );
        let mut bad = healthy.clone();
        bad.db_phase = ComposeServicePhase::Paused;
        assert_eq!(
            VsockMeshComposeFsm::step(&bad, &VsockMeshComposeEvent::AutopauseIdleDb),
            Err(ComposeMeshError::InvalidPhase)
        );
        let mut bad = healthy.clone();
        bad.wake_inflight = true;
        assert_eq!(
            VsockMeshComposeFsm::step(&bad, &VsockMeshComposeEvent::AutopauseIdleDb),
            Err(ComposeMeshError::InvalidPhase)
        );
        let mut bad = healthy.clone();
        bad.wake_waiters = 1;
        assert_eq!(
            VsockMeshComposeFsm::step(&bad, &VsockMeshComposeEvent::AutopauseIdleDb),
            Err(ComposeMeshError::InvalidPhase)
        );

        // Cross-tenant / cross-network VsockDial rejected
        assert_eq!(
            VsockMeshComposeFsm::step(
                &healthy,
                &VsockMeshComposeEvent::VsockDial {
                    same_tenant_and_network: false,
                },
            ),
            Err(ComposeMeshError::CrossTenantOrCrossNetworkDialDenied)
        );

        // Waking coalescing: !wake_inflight rejected, waiter increment 1 -> 2, cap rejected
        let waking_no_flag = VsockMeshComposeState {
            db_phase: ComposeServicePhase::Waking,
            relay_bound: true,
            wake_inflight: false,
            wake_waiters: 1,
            ..VsockMeshComposeState::new()
        };
        assert_eq!(
            VsockMeshComposeFsm::step(
                &waking_no_flag,
                &VsockMeshComposeEvent::VsockDial {
                    same_tenant_and_network: true,
                },
            ),
            Err(ComposeMeshError::WakeWaiterBudgetExceeded)
        );
        let waking_one = VsockMeshComposeState {
            db_phase: ComposeServicePhase::Waking,
            relay_bound: true,
            wake_inflight: true,
            wake_waiters: 1,
            ..VsockMeshComposeState::new()
        };
        let coalesced = VsockMeshComposeFsm::step(
            &waking_one,
            &VsockMeshComposeEvent::VsockDial {
                same_tenant_and_network: true,
            },
        )
        .expect("second waiter coalesces");
        assert_eq!(coalesced.state.wake_waiters, 2);
        let waking_full = VsockMeshComposeState {
            wake_waiters: MAX_COALESCED_MESH_WAKE_WAITERS,
            ..waking_one.clone()
        };
        assert_eq!(
            VsockMeshComposeFsm::step(
                &waking_full,
                &VsockMeshComposeEvent::VsockDial {
                    same_tenant_and_network: true,
                },
            ),
            Err(ComposeMeshError::WakeWaiterBudgetExceeded)
        );

        // CompleteDbWake and FailDbWake require BOTH Waking and wake_inflight
        for ev in [
            VsockMeshComposeEvent::CompleteDbWake,
            VsockMeshComposeEvent::FailDbWake,
        ] {
            assert!(VsockMeshComposeFsm::step(&waking_one, &ev).is_ok());
            assert_eq!(
                VsockMeshComposeFsm::step(&waking_no_flag, &ev),
                Err(ComposeMeshError::InvalidPhase)
            );
            let mut wrong_phase = waking_one.clone();
            wrong_phase.db_phase = ComposeServicePhase::Paused;
            assert_eq!(
                VsockMeshComposeFsm::step(&wrong_phase, &ev),
                Err(ComposeMeshError::InvalidPhase)
            );
        }
    }

    #[test]
    fn fork_stack_and_single_condition_invariants_are_strict() {
        let healthy = VsockMeshComposeState {
            db_phase: ComposeServicePhase::Healthy,
            relay_bound: true,
            app_phase: ComposeAppPhase::Running,
            ..VsockMeshComposeState::new()
        };
        let waking_one = VsockMeshComposeState {
            db_phase: ComposeServicePhase::Waking,
            relay_bound: true,
            wake_inflight: true,
            wake_waiters: 1,
            ..VsockMeshComposeState::new()
        };

        // ForkStack guards
        let mut already_forked = healthy.clone();
        already_forked.fork_vol_id = Some(2);
        assert_eq!(
            VsockMeshComposeFsm::step(
                &already_forked,
                &VsockMeshComposeEvent::ForkStack {
                    requested_child_vol_id: 3,
                },
            ),
            Err(ComposeMeshError::InvalidPhase)
        );
        let stopped = VsockMeshComposeState::new();
        assert_eq!(
            VsockMeshComposeFsm::step(
                &stopped,
                &VsockMeshComposeEvent::ForkStack {
                    requested_child_vol_id: 2,
                },
            ),
            Err(ComposeMeshError::InvalidPhase)
        );
        assert_eq!(
            VsockMeshComposeFsm::step(
                &healthy,
                &VsockMeshComposeEvent::ForkStack {
                    requested_child_vol_id: 0,
                },
            ),
            Err(ComposeMeshError::ForkVolumeCollidesWithParent)
        );
        assert!(
            VsockMeshComposeFsm::step(
                &healthy,
                &VsockMeshComposeEvent::ForkStack {
                    requested_child_vol_id: 2,
                },
            )
            .is_ok()
        );

        // Single-condition check_invariants assertions
        let mut s = waking_one.clone();
        s.db_phase = ComposeServicePhase::Healthy;
        assert!(VsockMeshComposeFsm::check_invariants(&s).is_err());

        let mut s = waking_one.clone();
        s.wake_waiters = 0;
        assert!(VsockMeshComposeFsm::check_invariants(&s).is_err());

        let mut s = healthy.clone();
        s.flow_served = true;
        s.relay_bound = false;
        assert!(VsockMeshComposeFsm::check_invariants(&s).is_err());

        let mut s = healthy;
        s.flow_served = true;
        s.app_phase = ComposeAppPhase::Stopped;
        assert!(VsockMeshComposeFsm::check_invariants(&s).is_err());
    }
}
