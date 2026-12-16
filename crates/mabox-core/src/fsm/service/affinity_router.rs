//! Pure Sans-I/O Bounded Affinity-First Service Routing & Shared-Tenancy
//! `cache_salt` Admission FSM (Issue #233, `INV-S37` / `INV-L24`).
//!
//! Formally modeled in `formal/ilvm/service_affinity_router.ilvm` (246 states,
//! 16/16 mutants killed).
//!
//! Provides domain-agnostic routing primitives without embedding any LLM
//! tokenization or protocol parsing inside `mabox-proxy`:
//! - **Rendezvous / Highest-Random-Weight (HRW) Consistent Hashing**: hashes
//!   an opaque `X-Mabox-Affinity-Key` (e.g., conversation prefix hash, tenant/
//!   session key, or `LoRA` adapter ID) deterministically across all stateless
//!   Edge proxies onto healthy replicas, minimizing cache remapping (`1/N`) on
//!   replica churn.
//! - **Bounded Load Spillover**: routes to the affinity-preferred replica while
//!   its local in-flight load is strictly below `local_soft_cap` (and `hard_cap`),
//!   automatically spilling over to least-loaded / P2C peers when saturated or
//!   draining so hot keys never cause replica meltdown.
//! - **Shared-Tenancy Fail-Closed `cache_salt` Gate**: enforces that multi-tenant
//!   `Shared` services above `L1 crun` NEVER admit a request without a valid
//!   gateway-injected 256-bit `X-Mabox-Tenant-Cache-Salt`.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Domain-agnostic HTTP header carrying an opaque routing affinity key
/// (e.g., conversation prefix hash, session key, or `LoRA` adapter ID).
pub const AFFINITY_KEY_HEADER: &str = "X-Mabox-Affinity-Key";

/// Gateway-injected HTTP header carrying a per-tenant 256-bit hex cache salt
/// isolating KV/prefix caches when a service runs with `ServiceTenancyMode::Shared`.
pub const TENANT_CACHE_SALT_HEADER: &str = "X-Mabox-Tenant-Cache-Salt";

/// Minimum required length (in hex/ASCII characters) for a gateway-injected
/// 256-bit tenant cache salt (`64` hex chars = `32` bytes = `256` bits).
pub const MIN_SHARED_CACHE_SALT_HEX_LEN: usize = 64;

/// Tenancy posture for a Serverless Service route above `L1 crun` / `L2` / `L3`.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTenancyMode {
    /// Single-tenant / dedicated pool (default; zero extra gateway salt required).
    #[default]
    Dedicated,
    /// Multi-tenant shared inference pool requiring a fail-closed gateway-injected
    /// 256-bit per-tenant `cache_salt` on every forwarded request (`INV-S37`).
    Shared,
}

impl ServiceTenancyMode {
    /// Canonical lowercase `snake_case` wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::Shared => "shared",
        }
    }

    /// Returns `true` when fail-closed per-tenant `cache_salt` enforcement applies.
    #[must_use]
    pub const fn is_shared(self) -> bool {
        matches!(self, Self::Shared)
    }
}

/// Validates whether a request satisfies `INV-S37`'s fail-closed shared-tenancy
/// `cache_salt` requirement.
///
/// - `ServiceTenancyMode::Dedicated`: always passes (`Ok(())`).
/// - `ServiceTenancyMode::Shared`: requires a non-empty 256-bit hex string
///   (`>= 64` ASCII hex characters) injected by the trusted gateway; missing,
///   short, or non-hex values fail closed with `Err(...)`.
///
/// # Errors
///
/// Returns an error string when `tenancy == ServiceTenancyMode::Shared` and
/// `cache_salt` is missing or not a valid `>= 64`-char hex string.
pub fn validate_shared_tenancy_cache_salt(
    tenancy: ServiceTenancyMode,
    cache_salt: Option<&str>,
) -> Result<(), &'static str> {
    if !tenancy.is_shared() {
        return Ok(());
    }
    let Some(raw) = cache_salt else {
        return Err("shared tenancy service requires gateway-injected 256-bit cache_salt");
    };
    let trimmed = raw.trim();
    if trimmed.len() < MIN_SHARED_CACHE_SALT_HEX_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("shared tenancy cache_salt must be a >= 64-char hex 256-bit token");
    }
    Ok(())
}

/// Deterministic 64-bit FNV-1a + `SplitMix64` score for Rendezvous (HRW)
/// consistent hashing across stateless Edge proxies.
#[must_use]
pub fn rendezvous_replica_score(affinity_key: &str, replica_id: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in affinity_key.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
    for &b in replica_id.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // SplitMix64 avalanche finalizer for uniform key distribution across replicas.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Selects the highest-weight replica index for `affinity_key` using
/// order-independent Rendezvous (HRW) consistent hashing.
///
/// Returns `None` when `replica_ids` is empty or `affinity_key.trim()` is empty.
#[must_use]
pub fn bounded_consistent_hash_index(affinity_key: &str, replica_ids: &[&str]) -> Option<usize> {
    let key = affinity_key.trim();
    if key.is_empty() || replica_ids.is_empty() {
        return None;
    }
    let mut best_idx = 0usize;
    let mut best_score = rendezvous_replica_score(key, replica_ids[0]);
    for (idx, &replica_id) in replica_ids.iter().enumerate().skip(1) {
        let score = rendezvous_replica_score(key, replica_id);
        if score > best_score {
            best_score = score;
            best_idx = idx;
        }
    }
    Some(best_idx)
}

/// Pure affinity-first candidate selection result before falling back to P2C.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AffinityRoutingDecision {
    /// Route directly to the HRW affinity-preferred replica (`index` in `candidates`)
    /// because its current load is strictly below `local_soft_cap` and `hard_cap`.
    AffinityHit { index: usize },
    /// Affinity-preferred replica reached `local_soft_cap` (or `hard_cap`); spill
    /// over to the P2C / least-loaded selector to avoid hot-spot saturation.
    SpilloverToP2c,
    /// No affinity key provided (or empty candidate list); use standard P2C.
    NoAffinityKey,
}

/// Evaluates bounded affinity-first selection over `(replica_id, current_inflight)`
/// candidates given `affinity_key`, `local_soft_cap`, and `hard_cap`.
#[must_use]
pub fn evaluate_bounded_affinity_route(
    affinity_key: Option<&str>,
    candidates: &[(&str, u32)],
    local_soft_cap: u32,
    hard_cap: u32,
) -> AffinityRoutingDecision {
    let Some(raw_key) = affinity_key else {
        return AffinityRoutingDecision::NoAffinityKey;
    };
    let ids: Vec<&str> = candidates.iter().map(|&(id, _)| id).collect();
    let Some(preferred_idx) = bounded_consistent_hash_index(raw_key, &ids) else {
        return AffinityRoutingDecision::NoAffinityKey;
    };
    let load = candidates[preferred_idx].1;
    let effective_soft = local_soft_cap.max(1);
    let effective_hard = hard_cap.max(1);
    if load < effective_soft && load < effective_hard {
        AffinityRoutingDecision::AffinityHit {
            index: preferred_idx,
        }
    } else {
        AffinityRoutingDecision::SpilloverToP2c
    }
}

/// Dispatch phase mirroring `formal/ilvm/service_affinity_router.ilvm`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AffinityDispatchPhase {
    #[default]
    Idle,
    OpeningR0,
    OpeningR1,
}

/// Deterministic side-effect intent emitted by [`ServiceAffinityRouterFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ServiceAffinityEffect {
    OpenReplica0,
    OpenReplica1,
    SpilloverToReplica1,
    RetryOnReplica1AfterBusy,
    RejectMissingSharedSalt,
    RejectAllSaturated,
}

/// Authoritative pure Sans-I/O state isomorphic to `service_affinity_router.ilvm`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ServiceAffinityRouterState {
    pub dispatch: AffinityDispatchPhase,
    pub soft_cap: u32,
    pub hard_cap: u32,
    pub r0_inflight: u32,
    pub r1_inflight: u32,
    pub r0_draining: bool,
    pub r1_draining: bool,
    pub r0_excluded: bool,
    pub tenancy: ServiceTenancyMode,
    pub salt_valid: bool,
}

impl ServiceAffinityRouterState {
    /// Creates a new 2-replica bounded affinity router state with `(soft_cap, hard_cap)`.
    ///
    /// # Errors
    ///
    /// Returns an error if `soft_cap == 0` or `hard_cap < soft_cap`.
    pub fn new(soft_cap: u32, hard_cap: u32) -> Result<Self, &'static str> {
        if soft_cap == 0 || hard_cap < soft_cap {
            return Err("soft_cap must be >= 1 and hard_cap >= soft_cap");
        }
        Ok(Self {
            dispatch: AffinityDispatchPhase::Idle,
            soft_cap,
            hard_cap,
            r0_inflight: 0,
            r1_inflight: 0,
            r0_draining: false,
            r1_draining: false,
            r0_excluded: false,
            tenancy: ServiceTenancyMode::Dedicated,
            salt_valid: false,
        })
    }
}

/// Events accepted by [`ServiceAffinityRouterFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ServiceAffinityEvent {
    SetSharedTenancy { salt_valid: bool },
    SetDedicatedTenancy,
    SetR0Draining(bool),
    SetR1Draining(bool),
    RouteAffinityRequest,
    UpstreamOpenSucceeded,
    UpstreamOpenRetryableBusy,
    ReleaseR0Lease,
    ReleaseR1Lease,
}

/// Pure Ring-1 FSM verifying `INV-S37` and `INV-L24`.
pub struct ServiceAffinityRouterFsm;

impl PureStateMachine for ServiceAffinityRouterFsm {
    type State = ServiceAffinityRouterState;
    type Event = ServiceAffinityEvent;
    type Effect = ServiceAffinityEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            ServiceAffinityEvent::SetSharedTenancy { salt_valid } => {
                if next.dispatch != AffinityDispatchPhase::Idle {
                    return Err("cannot mutate tenancy mid-dispatch");
                }
                next.tenancy = ServiceTenancyMode::Shared;
                next.salt_valid = salt_valid;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            ServiceAffinityEvent::SetDedicatedTenancy => {
                if next.dispatch != AffinityDispatchPhase::Idle {
                    return Err("cannot mutate tenancy mid-dispatch");
                }
                next.tenancy = ServiceTenancyMode::Dedicated;
                next.salt_valid = false;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            ServiceAffinityEvent::SetR0Draining(draining) => {
                if next.dispatch != AffinityDispatchPhase::Idle {
                    return Err("cannot mutate drain mid-dispatch");
                }
                next.r0_draining = draining;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            ServiceAffinityEvent::SetR1Draining(draining) => {
                if next.dispatch != AffinityDispatchPhase::Idle {
                    return Err("cannot mutate drain mid-dispatch");
                }
                next.r1_draining = draining;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            ServiceAffinityEvent::RouteAffinityRequest => {
                if next.dispatch != AffinityDispatchPhase::Idle {
                    return Err("dispatch already in progress");
                }
                if next.tenancy.is_shared() && !next.salt_valid {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![ServiceAffinityEffect::RejectMissingSharedSalt],
                    });
                }
                let r0_under_soft =
                    !next.r0_draining && !next.r0_excluded && next.r0_inflight < next.soft_cap;
                let r1_under_soft = !next.r1_draining && next.r1_inflight < next.soft_cap;
                let r0_under_hard =
                    !next.r0_draining && !next.r0_excluded && next.r0_inflight < next.hard_cap;
                let r1_under_hard = !next.r1_draining && next.r1_inflight < next.hard_cap;

                if r0_under_soft {
                    next.r0_inflight = next.r0_inflight.saturating_add(1);
                    next.dispatch = AffinityDispatchPhase::OpeningR0;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![ServiceAffinityEffect::OpenReplica0],
                    });
                }
                if r1_under_soft {
                    next.r1_inflight = next.r1_inflight.saturating_add(1);
                    next.dispatch = AffinityDispatchPhase::OpeningR1;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![ServiceAffinityEffect::SpilloverToReplica1],
                    });
                }
                if r0_under_hard && (!r1_under_hard || next.r0_inflight <= next.r1_inflight) {
                    next.r0_inflight = next.r0_inflight.saturating_add(1);
                    next.dispatch = AffinityDispatchPhase::OpeningR0;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![ServiceAffinityEffect::OpenReplica0],
                    });
                }
                if r1_under_hard {
                    next.r1_inflight = next.r1_inflight.saturating_add(1);
                    next.dispatch = AffinityDispatchPhase::OpeningR1;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![ServiceAffinityEffect::OpenReplica1],
                    });
                }
                Ok(StepOutcome {
                    state: next,
                    effects: vec![ServiceAffinityEffect::RejectAllSaturated],
                })
            }
            ServiceAffinityEvent::UpstreamOpenSucceeded => {
                if next.dispatch == AffinityDispatchPhase::Idle {
                    return Err("no upstream open in progress");
                }
                next.dispatch = AffinityDispatchPhase::Idle;
                next.r0_excluded = false;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            ServiceAffinityEvent::UpstreamOpenRetryableBusy => match next.dispatch {
                AffinityDispatchPhase::OpeningR0 => {
                    next.r0_inflight = next.r0_inflight.saturating_sub(1);
                    next.r0_excluded = true;
                    if !next.r1_draining && next.r1_inflight < next.hard_cap {
                        next.r1_inflight = next.r1_inflight.saturating_add(1);
                        next.dispatch = AffinityDispatchPhase::OpeningR1;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![ServiceAffinityEffect::RetryOnReplica1AfterBusy],
                        })
                    } else {
                        next.dispatch = AffinityDispatchPhase::Idle;
                        next.r0_excluded = false;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![ServiceAffinityEffect::RejectAllSaturated],
                        })
                    }
                }
                AffinityDispatchPhase::OpeningR1 => {
                    next.r1_inflight = next.r1_inflight.saturating_sub(1);
                    next.dispatch = AffinityDispatchPhase::Idle;
                    next.r0_excluded = false;
                    Ok(StepOutcome {
                        state: next,
                        effects: vec![ServiceAffinityEffect::RejectAllSaturated],
                    })
                }
                AffinityDispatchPhase::Idle => Err("no upstream open in progress"),
            },
            ServiceAffinityEvent::ReleaseR0Lease => {
                if next.dispatch != AffinityDispatchPhase::Idle || next.r0_inflight == 0 {
                    return Err("cannot release r0 lease");
                }
                next.r0_inflight = next.r0_inflight.saturating_sub(1);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            ServiceAffinityEvent::ReleaseR1Lease => {
                if next.dispatch != AffinityDispatchPhase::Idle || next.r1_inflight == 0 {
                    return Err("cannot release r1 lease");
                }
                next.r1_inflight = next.r1_inflight.saturating_sub(1);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.r0_inflight > state.hard_cap || state.r1_inflight > state.hard_cap {
            return Err("INV-S37 hard concurrency breach");
        }
        if state.dispatch == AffinityDispatchPhase::OpeningR0 && state.r0_inflight == 0 {
            return Err("INV-S37 OpeningR0 requires r0_inflight >= 1");
        }
        if state.dispatch == AffinityDispatchPhase::OpeningR1 && state.r1_inflight == 0 {
            return Err("INV-S37 OpeningR1 requires r1_inflight >= 1");
        }
        if state.tenancy.is_shared()
            && !state.salt_valid
            && state.dispatch != AffinityDispatchPhase::Idle
        {
            return Err(
                "INV-S37 shared tenancy admitted dispatch without valid 256-bit cache_salt",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn service_affinity_router_fsm_exhaustive_bfs_and_anti_vacuity() {
        let initial = ServiceAffinityRouterState::new(1, 2).expect("init");
        let events = vec![
            ServiceAffinityEvent::SetSharedTenancy { salt_valid: false },
            ServiceAffinityEvent::SetSharedTenancy { salt_valid: true },
            ServiceAffinityEvent::SetDedicatedTenancy,
            ServiceAffinityEvent::SetR0Draining(true),
            ServiceAffinityEvent::SetR0Draining(false),
            ServiceAffinityEvent::SetR1Draining(true),
            ServiceAffinityEvent::SetR1Draining(false),
            ServiceAffinityEvent::RouteAffinityRequest,
            ServiceAffinityEvent::UpstreamOpenSucceeded,
            ServiceAffinityEvent::UpstreamOpenRetryableBusy,
            ServiceAffinityEvent::ReleaseR0Lease,
            ServiceAffinityEvent::ReleaseR1Lease,
        ];
        let report =
            bfs_verify::<ServiceAffinityRouterFsm, _>(initial.clone(), |_| events.clone(), 4_096)
                .expect("exhaustive BFS must pass all INV-S37 invariants");
        assert!(report.states_explored >= 100);

        // Anti-vacuity: verify every invariant branch actively fires on corrupted states.
        let mut breach_r0 = initial.clone();
        breach_r0.r0_inflight = 3;
        assert!(ServiceAffinityRouterFsm::check_invariants(&breach_r0).is_err());

        let mut breach_r1 = initial.clone();
        breach_r1.r1_inflight = 3;
        assert!(ServiceAffinityRouterFsm::check_invariants(&breach_r1).is_err());

        let mut bad_open_r0 = initial.clone();
        bad_open_r0.dispatch = AffinityDispatchPhase::OpeningR0;
        assert!(ServiceAffinityRouterFsm::check_invariants(&bad_open_r0).is_err());

        let mut bad_open_r1 = initial.clone();
        bad_open_r1.dispatch = AffinityDispatchPhase::OpeningR1;
        assert!(ServiceAffinityRouterFsm::check_invariants(&bad_open_r1).is_err());

        let mut bad_salt = initial;
        bad_salt.tenancy = ServiceTenancyMode::Shared;
        bad_salt.salt_valid = false;
        bad_salt.dispatch = AffinityDispatchPhase::OpeningR0;
        bad_salt.r0_inflight = 1;
        assert!(ServiceAffinityRouterFsm::check_invariants(&bad_salt).is_err());
    }

    #[test]
    fn bounded_affinity_hashing_spillover_and_shared_salt_validation() {
        assert!(ServiceAffinityRouterState::new(0, 2).is_err());
        assert!(ServiceAffinityRouterState::new(3, 2).is_err());
        assert!(ServiceAffinityRouterState::new(2, 2).is_ok());

        // Tenancy mode helpers & fail-closed 256-bit hex salt validation.
        assert_eq!(ServiceTenancyMode::Dedicated.as_str(), "dedicated");
        assert_eq!(ServiceTenancyMode::Shared.as_str(), "shared");
        assert!(validate_shared_tenancy_cache_salt(ServiceTenancyMode::Dedicated, None).is_ok());
        assert!(validate_shared_tenancy_cache_salt(ServiceTenancyMode::Shared, None).is_err());
        let short_salt = "a".repeat(63);
        assert!(
            validate_shared_tenancy_cache_salt(ServiceTenancyMode::Shared, Some(&short_salt))
                .is_err()
        );
        let non_hex = format!("{}z", "a".repeat(63));
        assert!(
            validate_shared_tenancy_cache_salt(ServiceTenancyMode::Shared, Some(&non_hex)).is_err()
        );
        let valid_salt = "0123456789abcdef".repeat(4);
        assert!(
            validate_shared_tenancy_cache_salt(ServiceTenancyMode::Shared, Some(&valid_salt))
                .is_ok()
        );

        // Golden HRW hash score & delimiter collision resistance.
        assert_eq!(
            rendezvous_replica_score("conv-42", "sb-0"),
            9_239_536_093_066_387_339_u64
        );
        assert_ne!(
            rendezvous_replica_score("ab", "c"),
            rendezvous_replica_score("a", "bc")
        );

        // Rendezvous consistent hashing is deterministic, order-independent, and uniform.
        let reps_a = ["sb-0", "sb-1", "sb-2", "sb-3"];
        let reps_b = ["sb-3", "sb-1", "sb-0", "sb-2"];
        assert_eq!(bounded_consistent_hash_index("", &reps_a), None);
        assert_eq!(bounded_consistent_hash_index("   ", &reps_a), None);
        assert_eq!(bounded_consistent_hash_index("conv-42", &[]), None);
        let picked_a = reps_a[bounded_consistent_hash_index("conv-42", &reps_a).expect("a")];
        let picked_b = reps_b[bounded_consistent_hash_index("conv-42", &reps_b).expect("b")];
        assert_eq!(picked_a, picked_b);
        // Must pick strictly highest score (kills `> -> <`) and preserve earliest index on exact tie (kills `> -> >=`).
        let max_score = reps_a
            .iter()
            .map(|rep| rendezvous_replica_score("conv-42", rep))
            .max()
            .expect("max");
        assert_eq!(rendezvous_replica_score("conv-42", picked_a), max_score);
        assert_eq!(
            bounded_consistent_hash_index("conv-42", &["sb-0", "sb-0"]),
            Some(0)
        );

        let mut distinct = std::collections::BTreeSet::new();
        for k in 0..64 {
            let key = format!("prefix-key-{k}");
            let idx = bounded_consistent_hash_index(&key, &reps_a).expect("idx");
            distinct.insert(idx);
        }
        assert_eq!(distinct.len(), reps_a.len());

        // Bounded spillover: hit while load < soft_cap && load < hard_cap; zero caps clamp to 1.
        assert_eq!(
            evaluate_bounded_affinity_route(None, &[("sb-0", 0)], 2, 4),
            AffinityRoutingDecision::NoAffinityKey
        );
        assert_eq!(
            evaluate_bounded_affinity_route(Some("  "), &[("sb-0", 0)], 2, 4),
            AffinityRoutingDecision::NoAffinityKey
        );
        assert_eq!(
            evaluate_bounded_affinity_route(Some("k1"), &[], 2, 4),
            AffinityRoutingDecision::NoAffinityKey
        );
        let pref = bounded_consistent_hash_index("conv-42", &["sb-0", "sb-1"]).expect("pref");
        assert_eq!(
            evaluate_bounded_affinity_route(Some("conv-42"), &[("sb-0", 0), ("sb-1", 0)], 0, 0),
            AffinityRoutingDecision::AffinityHit { index: pref }
        );
        assert_eq!(
            evaluate_bounded_affinity_route(Some("conv-42"), &[("sb-0", 1), ("sb-1", 1)], 2, 4),
            AffinityRoutingDecision::AffinityHit { index: pref }
        );
        assert_eq!(
            evaluate_bounded_affinity_route(Some("conv-42"), &[("sb-0", 2), ("sb-1", 2)], 2, 4),
            AffinityRoutingDecision::SpilloverToP2c
        );
        assert_eq!(
            evaluate_bounded_affinity_route(Some("conv-42"), &[("sb-0", 1), ("sb-1", 1)], 4, 1),
            AffinityRoutingDecision::SpilloverToP2c
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn service_affinity_router_fsm_step_transitions_and_guards() {
        let mut st = ServiceAffinityRouterState::new(1, 2).expect("init");
        st = ServiceAffinityRouterFsm::step(
            &st,
            &ServiceAffinityEvent::SetSharedTenancy { salt_valid: false },
        )
        .expect("shared")
        .state;
        let rej = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
            .expect("reject missing salt");
        assert_eq!(
            rej.effects,
            vec![ServiceAffinityEffect::RejectMissingSharedSalt]
        );
        st = ServiceAffinityRouterFsm::step(
            &st,
            &ServiceAffinityEvent::SetSharedTenancy { salt_valid: true },
        )
        .expect("salt ok")
        .state;

        // 1st request -> AffinityHit on r0; mid-dispatch mutations must error.
        let o1 = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
            .expect("r0 hit");
        assert_eq!(o1.effects, vec![ServiceAffinityEffect::OpenReplica0]);
        assert!(
            ServiceAffinityRouterFsm::step(&o1.state, &ServiceAffinityEvent::RouteAffinityRequest)
                .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(&o1.state, &ServiceAffinityEvent::SetR0Draining(true))
                .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(&o1.state, &ServiceAffinityEvent::SetR1Draining(true))
                .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(&o1.state, &ServiceAffinityEvent::SetDedicatedTenancy)
                .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(
                &o1.state,
                &ServiceAffinityEvent::SetSharedTenancy { salt_valid: false }
            )
            .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(&o1.state, &ServiceAffinityEvent::ReleaseR0Lease)
                .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(&o1.state, &ServiceAffinityEvent::ReleaseR1Lease)
                .is_err()
        );

        // BUSY on r0 sets r0_excluded and retries onto r1.
        let busy1 = ServiceAffinityRouterFsm::step(
            &o1.state,
            &ServiceAffinityEvent::UpstreamOpenRetryableBusy,
        )
        .expect("retry r1");
        assert_eq!(
            busy1.effects,
            vec![ServiceAffinityEffect::RetryOnReplica1AfterBusy]
        );
        assert!(busy1.state.r0_excluded);
        assert_eq!(busy1.state.r0_inflight, 0);
        assert_eq!(busy1.state.r1_inflight, 1);
        st = ServiceAffinityRouterFsm::step(
            &busy1.state,
            &ServiceAffinityEvent::UpstreamOpenSucceeded,
        )
        .expect("r1 ok")
        .state;
        assert!(!st.r0_excluded);

        // Next hits r0 (0 < soft=1), then at r0=1,r1=1 picks r0 (r0 <= r1), then r1, then saturates.
        let o2 = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
            .expect("r0 hit 2");
        assert_eq!(o2.effects, vec![ServiceAffinityEffect::OpenReplica0]);
        st =
            ServiceAffinityRouterFsm::step(&o2.state, &ServiceAffinityEvent::UpstreamOpenSucceeded)
                .expect("r0 ok 2")
                .state;
        let o3 = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
            .expect("r0 hard");
        assert_eq!(o3.effects, vec![ServiceAffinityEffect::OpenReplica0]);
        st =
            ServiceAffinityRouterFsm::step(&o3.state, &ServiceAffinityEvent::UpstreamOpenSucceeded)
                .expect("r0 hard ok")
                .state;
        let o4 = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
            .expect("r1 hard");
        assert_eq!(o4.effects, vec![ServiceAffinityEffect::OpenReplica1]);
        st =
            ServiceAffinityRouterFsm::step(&o4.state, &ServiceAffinityEvent::UpstreamOpenSucceeded)
                .expect("r1 hard ok")
                .state;
        let sat = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
            .expect("saturated");
        assert_eq!(sat.effects, vec![ServiceAffinityEffect::RejectAllSaturated]);

        // Release leases, test soft spillover and retryable BUSY on OpeningR1 / draining r1.
        st = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::ReleaseR0Lease)
            .expect("rel r0")
            .state;
        st = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::ReleaseR1Lease)
            .expect("rel r1 a")
            .state;
        st = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::ReleaseR1Lease)
            .expect("rel r1 b")
            .state;
        let spill =
            ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
                .expect("spill to r1");
        assert_eq!(
            spill.effects,
            vec![ServiceAffinityEffect::SpilloverToReplica1]
        );
        let busy_r1 = ServiceAffinityRouterFsm::step(
            &spill.state,
            &ServiceAffinityEvent::UpstreamOpenRetryableBusy,
        )
        .expect("r1 busy");
        assert_eq!(
            busy_r1.effects,
            vec![ServiceAffinityEffect::RejectAllSaturated]
        );
        assert_eq!(busy_r1.state.r1_inflight, 0);

        let mut st_r1_drain =
            ServiceAffinityRouterFsm::step(&busy_r1.state, &ServiceAffinityEvent::ReleaseR0Lease)
                .expect("rel r0 final")
                .state;
        st_r1_drain = ServiceAffinityRouterFsm::step(
            &st_r1_drain,
            &ServiceAffinityEvent::SetR1Draining(true),
        )
        .expect("drain r1")
        .state;
        let o5 = ServiceAffinityRouterFsm::step(
            &st_r1_drain,
            &ServiceAffinityEvent::RouteAffinityRequest,
        )
        .expect("open r0");
        let busy_drain = ServiceAffinityRouterFsm::step(
            &o5.state,
            &ServiceAffinityEvent::UpstreamOpenRetryableBusy,
        )
        .expect("r0 busy with r1 draining");
        assert_eq!(
            busy_drain.effects,
            vec![ServiceAffinityEffect::RejectAllSaturated]
        );
        assert_eq!(busy_drain.state.dispatch, AffinityDispatchPhase::Idle);
        assert!(
            ServiceAffinityRouterFsm::step(
                &busy_drain.state,
                &ServiceAffinityEvent::UpstreamOpenSucceeded
            )
            .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(
                &busy_drain.state,
                &ServiceAffinityEvent::UpstreamOpenRetryableBusy
            )
            .is_err()
        );
    }

    #[test]
    fn service_affinity_router_fsm_exclusion_drain_and_hard_tiebreak_edges() {
        // Explicit r0_excluded skips r0 on soft & hard paths; SetDedicatedTenancy clears salt_valid.
        let mut st = ServiceAffinityRouterState::new(1, 3).expect("init");
        st = ServiceAffinityRouterFsm::step(
            &st,
            &ServiceAffinityEvent::SetSharedTenancy { salt_valid: true },
        )
        .expect("shared")
        .state;
        st = ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::SetDedicatedTenancy)
            .expect("dedicated")
            .state;
        assert_eq!(st.tenancy, ServiceTenancyMode::Dedicated);
        assert!(!st.salt_valid);

        st.r0_excluded = true;
        let skip_soft =
            ServiceAffinityRouterFsm::step(&st, &ServiceAffinityEvent::RouteAffinityRequest)
                .expect("skip excluded r0 soft");
        assert_eq!(
            skip_soft.effects,
            vec![ServiceAffinityEffect::SpilloverToReplica1]
        );
        let mut st_hard = skip_soft.state;
        st_hard.dispatch = AffinityDispatchPhase::Idle;
        let skip_hard =
            ServiceAffinityRouterFsm::step(&st_hard, &ServiceAffinityEvent::RouteAffinityRequest)
                .expect("skip excluded r0 hard");
        assert_eq!(skip_hard.effects, vec![ServiceAffinityEffect::OpenReplica1]);

        // r0_inflight (2) > r1_inflight (1) while both under hard_cap (3) picks r1.
        let mut st_cmp = ServiceAffinityRouterState::new(1, 3).expect("init");
        st_cmp.r0_inflight = 2;
        st_cmp.r1_inflight = 1;
        let pick_r1 =
            ServiceAffinityRouterFsm::step(&st_cmp, &ServiceAffinityEvent::RouteAffinityRequest)
                .expect("r1 lower load");
        assert_eq!(pick_r1.effects, vec![ServiceAffinityEffect::OpenReplica1]);

        // r0_inflight (1) > r1_inflight (0) with r1 draining still picks r0 under hard_cap.
        let mut st_r1_drain = ServiceAffinityRouterState::new(1, 2).expect("init");
        st_r1_drain.r0_inflight = 1;
        st_r1_drain.r1_draining = true;
        let pick_r0 = ServiceAffinityRouterFsm::step(
            &st_r1_drain,
            &ServiceAffinityEvent::RouteAffinityRequest,
        )
        .expect("r0 when r1 draining");
        assert_eq!(pick_r0.effects, vec![ServiceAffinityEffect::OpenReplica0]);

        // r0 draining skips r0 even at 0 inflight; idle release at 0 inflight errors.
        let mut st_r0_drain = ServiceAffinityRouterState::new(1, 2).expect("init");
        st_r0_drain = ServiceAffinityRouterFsm::step(
            &st_r0_drain,
            &ServiceAffinityEvent::SetR0Draining(true),
        )
        .expect("drain r0")
        .state;
        assert!(
            ServiceAffinityRouterFsm::step(&st_r0_drain, &ServiceAffinityEvent::ReleaseR0Lease)
                .is_err()
        );
        assert!(
            ServiceAffinityRouterFsm::step(&st_r0_drain, &ServiceAffinityEvent::ReleaseR1Lease)
                .is_err()
        );
        let skip_r0 = ServiceAffinityRouterFsm::step(
            &st_r0_drain,
            &ServiceAffinityEvent::RouteAffinityRequest,
        )
        .expect("r0 draining -> r1");
        assert_eq!(
            skip_r0.effects,
            vec![ServiceAffinityEffect::SpilloverToReplica1]
        );
    }
}
