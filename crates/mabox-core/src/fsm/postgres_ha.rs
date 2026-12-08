//! Pure Sans-I/O Cross-Node / Cross-AZ Anti-Affinity Placement & Linearizable
//! 5-Step PostgreSQL Branch-to-Production Promotion FSMs (`INV-S14`).
//!
//! Guarantees by construction:
//! 1. **Fail-Closed Cross-Node & Cross-AZ Anti-Affinity**:
//!    - Under `AntiAffinityEnforcement::Hard`, a candidate node sharing the same
//!      `node_id` (for `Node` and `AvailabilityZone` domains) or the same
//!      normalized `availability_zone` (for `AvailabilityZone` domain) with any
//!      existing active peer in the same `(tenant, anti_affinity_key)` group is
//!      strictly rejected (`AntiAffinityDecision::Rejected`).
//!    - Under `Hard` + `AvailabilityZone`, any candidate lacking normalized AZ
//!      metadata fails closed (`MissingAvailabilityZone`) so an HA group can
//!      never place two replicas into an unknown or shared failure domain.
//!    - Dedicated Tier-2 `CacheOnly` nodes are ALWAYS rejected fail-closed
//!      (`CacheOnlyNodeRejected`) regardless of enforcement mode.
//!    - Under `AntiAffinityEnforcement::Soft`, candidates are never excluded for
//!      topology overlap (only `CacheOnly` is rejected), and lower
//!      [`AntiAffinityPenalty`] strictly prefers unoccupied AZs and nodes.
//! 2. **Linearizable 5-Step Planned Switchover / Promotion (`PgPromotionFsm`)**:
//!    - Enforces the exact barrier sequence:
//!      `Idle -> ProxyPaused -> OldPrimaryFenced { final_lsn } -> ReplicaCaughtUp { replayed_lsn >= final_lsn } -> Promoted { route_generation } -> Resumed`.
//!    - **Zero Dual-Writes**: [`WriteAuthority`] is an exclusive 3-state enum
//!      (`OldPrimary | FencedNone | NewPrimary`); `NewPrimary` is reachable ONLY
//!      after `OldPrimary` is fenced (`FencedNone`) AND `replayed_lsn >= final_lsn`.
//!    - **Zero Lost Commits**: `ConfirmReplicaCaughtUp` strictly rejects any
//!      `replayed_lsn < final_lsn`.
//!    - **Fail-Closed Rollback Boundary**: `Rollback` is permitted strictly
//!      before promotion commit (`ProxyPaused`, `OldPrimaryFenced`,
//!      `ReplicaCaughtUp`) and strictly forbidden once `Promoted` or `Resumed`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Maximum length in bytes for an anti-affinity group key.
pub const MAX_ANTI_AFFINITY_KEY_BYTES: usize = 200;

/// Failure-domain granularity enforced by an [`AntiAffinityPolicy`].
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TopologyDomain {
    /// Prevent replicas in the same group from sharing the same worker `node_id`.
    Node,
    /// Prevent replicas in the same group from sharing either the same
    /// `availability_zone` or the same worker `node_id` (strictest HA posture).
    #[default]
    AvailabilityZone,
}

impl TopologyDomain {
    /// Stable lowercase wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::AvailabilityZone => "availability_zone",
        }
    }
}

/// Enforcement strictness for an [`AntiAffinityPolicy`].
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AntiAffinityEnforcement {
    /// Fail closed (`NoEligibleNode`) if no candidate satisfies the topology spread.
    #[default]
    Hard,
    /// Prefer unoccupied topology domains/nodes best-effort, falling back to
    /// least-crowded candidates when capacity/domains are exhausted.
    Soft,
}

impl AntiAffinityEnforcement {
    /// Stable lowercase wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Soft => "soft",
        }
    }
}

/// Declarative anti-affinity placement rule attached to a sandbox or service
/// revision (`SandboxPolicy::anti_affinity`, backward-compatible `#[serde(default)]`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AntiAffinityPolicy {
    /// Tenant-scoped group key shared by peer replicas (e.g. `"pg-prod-cluster"`).
    pub key: String,
    /// Failure domain across which peers must spread (`Node` or `AvailabilityZone`).
    #[serde(default)]
    pub topology_domain: TopologyDomain,
    /// Hard fail-closed vs Soft best-effort spread enforcement.
    #[serde(default)]
    pub enforcement: AntiAffinityEnforcement,
}

impl AntiAffinityPolicy {
    /// Convenience constructor for a fail-closed cross-AZ anti-affinity rule.
    #[must_use]
    pub fn hard_az(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            topology_domain: TopologyDomain::AvailabilityZone,
            enforcement: AntiAffinityEnforcement::Hard,
        }
    }

    /// Convenience constructor for a fail-closed cross-node anti-affinity rule.
    #[must_use]
    pub fn hard_node(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            topology_domain: TopologyDomain::Node,
            enforcement: AntiAffinityEnforcement::Hard,
        }
    }

    /// Convenience constructor for a soft best-effort cross-AZ anti-affinity rule.
    #[must_use]
    pub fn soft_az(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            topology_domain: TopologyDomain::AvailabilityZone,
            enforcement: AntiAffinityEnforcement::Soft,
        }
    }

    /// Returns the trimmed canonical key string used for peer group matching.
    #[must_use]
    pub fn normalized_key(&self) -> &str {
        self.key.trim()
    }

    /// Validates that `key` is non-empty, bounded, and free of ASCII control bytes.
    ///
    /// # Errors
    ///
    /// Returns a human-readable validation message if `key` is invalid.
    pub fn validate(&self) -> Result<(), String> {
        let trimmed = self.key.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_ANTI_AFFINITY_KEY_BYTES
            || trimmed.bytes().any(|b| b.is_ascii_control())
        {
            return Err(format!(
                "policy.anti_affinity.key must be non-empty, <= {MAX_ANTI_AFFINITY_KEY_BYTES} bytes, and contain no control characters"
            ));
        }
        Ok(())
    }
}

/// Normalizes an optional cloud availability zone label purely (trimmed lowercase
/// ASCII `[a-z0-9._-]`, matching `mabox-protocol::normalize_availability_zone`).
#[must_use]
pub fn normalize_az_label(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Node placement role projected into the pure anti-affinity evaluator.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PlacementNodeRole {
    /// Standard compute worker eligible to host sandboxes & HA DB replicas.
    #[default]
    Compute,
    /// Dedicated Tier-2 CAS cache node (`#85`): NEVER eligible for workload placement.
    CacheOnly,
}

/// Snapshot of one active peer already placed in the same `(tenant, anti_affinity_key)` group.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PlacedPeer {
    pub node_id: String,
    pub availability_zone: Option<String>,
}

/// Candidate node attributes evaluated by [`evaluate_anti_affinity_candidate`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AntiAffinityCandidate {
    pub node_id: String,
    pub availability_zone: Option<String>,
    pub role: PlacementNodeRole,
}

/// Lexicographic spread penalty for an eligible candidate (smaller is strictly better).
///
/// Ordering priority:
/// 1. `domain_peers`: fewer active peers in the candidate's target topology domain
///    (AZ for `AvailabilityZone`, node for `Node`);
/// 2. `missing_topology_label`: verified AZ label (`false`) beats unknown AZ (`true`)
///    under `Soft` `AvailabilityZone` rules;
/// 3. `node_peers`: fewer active peers on the exact candidate `node_id`;
/// 4. `az_peers`: fewer active peers in the candidate's AZ (secondary spread bonus
///    even for `Node` domain rules).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AntiAffinityPenalty {
    pub domain_peers: u32,
    pub missing_topology_label: bool,
    pub node_peers: u32,
    pub az_peers: u32,
}

/// Deterministic fail-closed rejection reason from [`evaluate_anti_affinity_candidate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AntiAffinityRejection {
    /// Dedicated `CacheOnly` nodes never receive compute or database placements.
    CacheOnlyNode,
    /// Candidate node already hosts an active peer in this `Hard` anti-affinity group.
    SameNodeConflict,
    /// Candidate availability zone already hosts an active peer in this `Hard` cross-AZ group.
    SameAvailabilityZoneConflict,
    /// Candidate lacks normalized `availability_zone` metadata required by `Hard` cross-AZ placement.
    MissingAvailabilityZone,
}

/// Outcome of evaluating a single candidate node against an [`AntiAffinityPolicy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AntiAffinityDecision {
    Eligible { spread_penalty: AntiAffinityPenalty },
    Rejected(AntiAffinityRejection),
}

impl AntiAffinityDecision {
    /// Returns the spread penalty when eligible, or `None` when rejected.
    #[must_use]
    pub const fn penalty(self) -> Option<AntiAffinityPenalty> {
        match self {
            Self::Eligible { spread_penalty } => Some(spread_penalty),
            Self::Rejected(_) => None,
        }
    }
}

/// Pure, deterministic candidate evaluator for cross-node & cross-AZ anti-affinity (`INV-S14`).
#[must_use]
pub fn evaluate_anti_affinity_candidate(
    policy: &AntiAffinityPolicy,
    candidate_node_id: &str,
    candidate_az: Option<&str>,
    candidate_role: PlacementNodeRole,
    existing_peers: &[PlacedPeer],
) -> AntiAffinityDecision {
    if candidate_role == PlacementNodeRole::CacheOnly {
        return AntiAffinityDecision::Rejected(AntiAffinityRejection::CacheOnlyNode);
    }

    let cand_az = normalize_az_label(candidate_az);
    let mut node_peers = 0_u32;
    let mut az_peers = 0_u32;

    for peer in existing_peers {
        if peer.node_id == candidate_node_id {
            node_peers = node_peers.saturating_add(1);
        }
        if let (Some(c_az), Some(p_az)) = (
            cand_az.as_deref(),
            normalize_az_label(peer.availability_zone.as_deref()).as_deref(),
        ) && c_az == p_az
        {
            az_peers = az_peers.saturating_add(1);
        }
    }

    match policy.enforcement {
        AntiAffinityEnforcement::Hard => {
            if node_peers > 0 {
                return AntiAffinityDecision::Rejected(AntiAffinityRejection::SameNodeConflict);
            }
            if policy.topology_domain == TopologyDomain::AvailabilityZone {
                if cand_az.is_none() {
                    return AntiAffinityDecision::Rejected(
                        AntiAffinityRejection::MissingAvailabilityZone,
                    );
                }
                if az_peers > 0 {
                    return AntiAffinityDecision::Rejected(
                        AntiAffinityRejection::SameAvailabilityZoneConflict,
                    );
                }
            }
            AntiAffinityDecision::Eligible {
                spread_penalty: AntiAffinityPenalty {
                    domain_peers: 0,
                    missing_topology_label: false,
                    node_peers: 0,
                    az_peers,
                },
            }
        }
        AntiAffinityEnforcement::Soft => {
            let (domain_peers, missing_topology_label) = match policy.topology_domain {
                TopologyDomain::Node => (node_peers, false),
                TopologyDomain::AvailabilityZone => (az_peers, cand_az.is_none()),
            };
            AntiAffinityDecision::Eligible {
                spread_penalty: AntiAffinityPenalty {
                    domain_peers,
                    missing_topology_label,
                    node_peers,
                    az_peers,
                },
            }
        }
    }
}

/// Ranked candidate produced by [`rank_candidates_for_anti_affinity`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RankedAntiAffinityCandidate {
    pub node_id: String,
    pub availability_zone: Option<String>,
    pub spread_penalty: AntiAffinityPenalty,
}

/// Batch placement error returned when no eligible node satisfies anti-affinity constraints.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AntiAffinityPlacementError {
    /// No eligible candidate node remained after applying anti-affinity & role guards.
    NoEligibleNode,
    /// Replica identifier is already placed in the group.
    DuplicateReplica,
    /// Replica identifier does not exist in the group.
    UnknownReplica,
    /// Candidate node rejected by anti-affinity constraint.
    Rejected(AntiAffinityRejection),
}

/// Evaluates and ranks `candidates` from best to worst spread penalty, failing
/// closed with [`AntiAffinityPlacementError::NoEligibleNode`] if none are eligible.
///
/// # Errors
///
/// Returns [`AntiAffinityPlacementError::NoEligibleNode`] when no candidate passes
/// [`evaluate_anti_affinity_candidate`].
pub fn rank_candidates_for_anti_affinity(
    policy: &AntiAffinityPolicy,
    candidates: &[AntiAffinityCandidate],
    existing_peers: &[PlacedPeer],
) -> Result<Vec<RankedAntiAffinityCandidate>, AntiAffinityPlacementError> {
    let mut ranked = Vec::new();
    for cand in candidates {
        if let AntiAffinityDecision::Eligible { spread_penalty } = evaluate_anti_affinity_candidate(
            policy,
            &cand.node_id,
            cand.availability_zone.as_deref(),
            cand.role,
            existing_peers,
        ) {
            ranked.push(RankedAntiAffinityCandidate {
                node_id: cand.node_id.clone(),
                availability_zone: normalize_az_label(cand.availability_zone.as_deref()),
                spread_penalty,
            });
        }
    }
    if ranked.is_empty() {
        return Err(AntiAffinityPlacementError::NoEligibleNode);
    }
    ranked.sort_by(|left, right| {
        left.spread_penalty
            .cmp(&right.spread_penalty)
            .then_with(|| left.node_id.cmp(&right.node_id))
    });
    Ok(ranked)
}

/// Pure Sans-I/O state of one tenant-scoped anti-affinity replica group (`INV-S14`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AntiAffinityGroupState {
    pub policy: AntiAffinityPolicy,
    /// Active placements keyed deterministically by replica ID.
    pub placements: BTreeMap<String, PlacedPeer>,
}

impl AntiAffinityGroupState {
    /// Creates an empty group enforcing `policy`.
    #[must_use]
    pub const fn new(policy: AntiAffinityPolicy) -> Self {
        Self {
            policy,
            placements: BTreeMap::new(),
        }
    }
}

/// Input events for [`AntiAffinityGroupFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AntiAffinityGroupEvent {
    /// Attempt to place `replica_id` onto a specific candidate node.
    PlaceReplica {
        replica_id: String,
        node_id: String,
        availability_zone: Option<String>,
        role: PlacementNodeRole,
    },
    /// Remove/stop an active replica, freeing its node and AZ domain.
    RemoveReplica { replica_id: String },
}

/// Side-effect intents emitted by [`AntiAffinityGroupFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AntiAffinityGroupEffect {
    AssignReplicaToNode {
        replica_id: String,
        node_id: String,
        spread_penalty: AntiAffinityPenalty,
    },
    ReleaseReplicaPlacement {
        replica_id: String,
        node_id: String,
    },
}

/// Pure Sans-I/O Anti-Affinity Group Placement FSM (`INV-S14`).
pub struct AntiAffinityGroupFsm;

impl AntiAffinityGroupFsm {
    /// Applies a placement or removal event purely without I/O.
    ///
    /// # Errors
    ///
    /// Returns [`AntiAffinityPlacementError`] if the placement violates hard
    /// anti-affinity, targets a `CacheOnly` node, or duplicates/misses a replica.
    #[allow(clippy::too_many_lines)]
    pub fn transition(
        state: &AntiAffinityGroupState,
        event: &AntiAffinityGroupEvent,
    ) -> Result<
        StepOutcome<AntiAffinityGroupState, AntiAffinityGroupEffect>,
        AntiAffinityPlacementError,
    > {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            AntiAffinityGroupEvent::PlaceReplica {
                replica_id,
                node_id,
                availability_zone,
                role,
            } => {
                if next.placements.contains_key(replica_id) {
                    return Err(AntiAffinityPlacementError::DuplicateReplica);
                }
                let existing: Vec<PlacedPeer> = next.placements.values().cloned().collect();
                let decision = evaluate_anti_affinity_candidate(
                    &next.policy,
                    node_id,
                    availability_zone.as_deref(),
                    *role,
                    &existing,
                );
                let spread_penalty = match decision {
                    AntiAffinityDecision::Eligible { spread_penalty } => spread_penalty,
                    AntiAffinityDecision::Rejected(reason) => {
                        return Err(AntiAffinityPlacementError::Rejected(reason));
                    }
                };
                next.placements.insert(
                    replica_id.clone(),
                    PlacedPeer {
                        node_id: node_id.clone(),
                        availability_zone: normalize_az_label(availability_zone.as_deref()),
                    },
                );
                effects.push(AntiAffinityGroupEffect::AssignReplicaToNode {
                    replica_id: replica_id.clone(),
                    node_id: node_id.clone(),
                    spread_penalty,
                });
            }
            AntiAffinityGroupEvent::RemoveReplica { replica_id } => {
                let Some(removed) = next.placements.remove(replica_id) else {
                    return Err(AntiAffinityPlacementError::UnknownReplica);
                };
                effects.push(AntiAffinityGroupEffect::ReleaseReplicaPlacement {
                    replica_id: replica_id.clone(),
                    node_id: removed.node_id,
                });
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }
}

impl PureStateMachine for AntiAffinityGroupFsm {
    type State = AntiAffinityGroupState;
    type Event = AntiAffinityGroupEvent;
    type Effect = AntiAffinityGroupEffect;
    type Error = AntiAffinityPlacementError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        Self::transition(state, event)
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.policy.enforcement == AntiAffinityEnforcement::Hard {
            let mut seen_nodes: BTreeSet<&str> = BTreeSet::new();
            let mut seen_azs: BTreeSet<&str> = BTreeSet::new();
            for peer in state.placements.values() {
                if !seen_nodes.insert(peer.node_id.as_str()) {
                    return Err("HardAntiAffinityDuplicateNode");
                }
                if state.policy.topology_domain == TopologyDomain::AvailabilityZone {
                    let Some(az) = peer.availability_zone.as_deref() else {
                        return Err("HardAzAntiAffinityMissingZone");
                    };
                    if !seen_azs.insert(az) {
                        return Err("HardAzAntiAffinityDuplicateZone");
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Linearizable 5-Step Planned Switchover / Branch-to-Production Promotion FSM
// ============================================================================

/// Exclusive write authority across the switchover boundary (`INV-S14`).
///
/// Using a single 3-state enum eliminates dual-write states by construction.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WriteAuthority {
    /// Old primary / source branch is the sole authorized writer.
    #[default]
    OldPrimary,
    /// Old primary is stopped & egress-fenced; target replica has NOT been promoted yet.
    FencedNone,
    /// Target durable primary has been promoted after verifying `replayed_lsn >= final_lsn`.
    NewPrimary,
}

/// Proxy traffic gate state across the switchover boundary (`INV-S14`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProxyGateState {
    /// Proxy routes live traffic to the old primary at `base_route_generation`.
    #[default]
    OpenOldPrimary,
    /// Proxy queues/pauses new requests while draining, fencing, verifying replay, and promoting.
    Paused,
    /// Proxy routes live traffic to the promoted durable primary at `base_route_generation + 1`.
    OpenNewPrimary,
}

/// Deterministic abort reason when a planned switchover rolls back before promotion commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionAbortReason {
    ProxyPauseFailed,
    OldPrimaryFenceFailed,
    ReplicaCatchupTimeout,
    PromoteFailedBeforeCommit,
    OperatorCancelled,
}

/// Explicit 5-step phase of [`PgPromotionFsm`] (`INV-S14`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PgPromotionPhase {
    /// Ready to begin planned switchover / branch-to-production promotion.
    #[default]
    Idle,
    /// Step 1 complete: `PgBouncer` / `mabox-edge-proxy` paused new traffic.
    ProxyPaused,
    /// Step 2 complete: old primary cleanly stopped (`pg_ctl stop -m fast`) +
    /// host egress fenced, capturing authoritative `final_lsn`.
    OldPrimaryFenced { final_lsn: u64 },
    /// Step 3 complete: durable target replica verified `replayed_lsn >= final_lsn`.
    ReplicaCaughtUp { final_lsn: u64, replayed_lsn: u64 },
    /// Step 4 complete: `pg_promote(wait => true)` succeeded AND route generation
    /// atomically bumped (`route_generation == base_route_generation + 1`).
    Promoted {
        final_lsn: u64,
        replayed_lsn: u64,
        route_generation: u64,
    },
    /// Step 5 complete: proxy resumed traffic strictly to the new durable primary.
    Resumed { route_generation: u64 },
    /// Fail-closed rollback completed strictly prior to promotion commit.
    RolledBack { reason: PromotionAbortReason },
}

/// Pure Sans-I/O state for linearizable 5-step PostgreSQL switchover / promotion (`INV-S14`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PgPromotionState {
    pub phase: PgPromotionPhase,
    pub base_route_generation: u64,
    pub active_route_generation: u64,
    pub write_authority: WriteAuthority,
    pub proxy_gate: ProxyGateState,
    pub captured_final_lsn: Option<u64>,
    pub verified_replayed_lsn: Option<u64>,
}

impl PgPromotionState {
    /// Initializes an idle switchover anchored at `base_route_generation`.
    #[must_use]
    pub const fn new(base_route_generation: u64) -> Self {
        Self {
            phase: PgPromotionPhase::Idle,
            base_route_generation,
            active_route_generation: base_route_generation,
            write_authority: WriteAuthority::OldPrimary,
            proxy_gate: ProxyGateState::OpenOldPrimary,
            captured_final_lsn: None,
            verified_replayed_lsn: None,
        }
    }
}

/// Input events driving [`PgPromotionFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PgPromotionEvent {
    /// Step 1: pause/queue new client traffic at proxy / `PgBouncer`.
    BeginPauseProxy,
    /// Step 2: confirm old primary stopped cleanly + egress-fenced with `final_lsn`.
    ConfirmOldPrimaryFenced { final_lsn: u64 },
    /// Step 3: confirm durable replica replayed up to `replayed_lsn` (must be `>= final_lsn`).
    ConfirmReplicaCaughtUp { replayed_lsn: u64 },
    /// Step 4: confirm `pg_promote(wait => true)` + atomic route bump to `new_route_generation`.
    ConfirmPromoted { new_route_generation: u64 },
    /// Step 5: confirm proxy resumed traffic at `route_generation`.
    ConfirmProxyResumed { route_generation: u64 },
    /// Fail-closed rollback strictly BEFORE promotion commit (`ProxyPaused`,
    /// `OldPrimaryFenced`, or `ReplicaCaughtUp`).
    Rollback { reason: PromotionAbortReason },
}

/// Side-effect intents emitted by [`PgPromotionFsm`] for the impure shell to execute.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PgPromotionEffect {
    PauseProxyTraffic,
    StopAndFenceOldPrimary,
    VerifyReplicaReplay { min_lsn: u64 },
    PromoteReplicaAndBumpRoute { next_route_generation: u64 },
    ResumeProxyToNewPrimary { route_generation: u64 },
    UnfenceAndRestartOldPrimary,
    ResumeProxyToOldPrimary { route_generation: u64 },
}

/// Deterministic rejection reasons returned by [`PgPromotionFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PgPromotionError {
    InvalidPhaseForEvent,
    InvalidFinalLsn,
    ReplicaBehindFinalLsn { final_lsn: u64, replayed_lsn: u64 },
    RouteGenerationMismatch { expected: u64, actual: u64 },
    RouteGenerationOverflow,
    CannotRollbackAfterPromotion,
}

/// Pure Sans-I/O 5-Step Linearizable PostgreSQL Promotion FSM (`INV-S14`).
pub struct PgPromotionFsm;

impl PgPromotionFsm {
    /// Applies a single promotion event purely without I/O.
    ///
    /// # Errors
    ///
    /// Returns [`PgPromotionError`] when the transition violates barrier order,
    /// `replayed_lsn < final_lsn`, non-monotonic route generation, or attempts
    /// rollback after promotion commit.
    #[allow(clippy::too_many_lines)]
    pub fn transition(
        state: &PgPromotionState,
        event: &PgPromotionEvent,
    ) -> Result<StepOutcome<PgPromotionState, PgPromotionEffect>, PgPromotionError> {
        let mut next = *state;
        let mut effects = Vec::new();

        match *event {
            PgPromotionEvent::BeginPauseProxy => {
                if next.phase != PgPromotionPhase::Idle {
                    return Err(PgPromotionError::InvalidPhaseForEvent);
                }
                next.phase = PgPromotionPhase::ProxyPaused;
                next.proxy_gate = ProxyGateState::Paused;
                effects.push(PgPromotionEffect::PauseProxyTraffic);
                effects.push(PgPromotionEffect::StopAndFenceOldPrimary);
            }
            PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn } => {
                if next.phase != PgPromotionPhase::ProxyPaused {
                    return Err(PgPromotionError::InvalidPhaseForEvent);
                }
                if final_lsn == 0 {
                    return Err(PgPromotionError::InvalidFinalLsn);
                }
                next.phase = PgPromotionPhase::OldPrimaryFenced { final_lsn };
                next.write_authority = WriteAuthority::FencedNone;
                next.captured_final_lsn = Some(final_lsn);
                effects.push(PgPromotionEffect::VerifyReplicaReplay { min_lsn: final_lsn });
            }
            PgPromotionEvent::ConfirmReplicaCaughtUp { replayed_lsn } => {
                let PgPromotionPhase::OldPrimaryFenced { final_lsn } = next.phase else {
                    return Err(PgPromotionError::InvalidPhaseForEvent);
                };
                if replayed_lsn < final_lsn {
                    return Err(PgPromotionError::ReplicaBehindFinalLsn {
                        final_lsn,
                        replayed_lsn,
                    });
                }
                let Some(next_route_generation) = next.base_route_generation.checked_add(1) else {
                    return Err(PgPromotionError::RouteGenerationOverflow);
                };
                next.phase = PgPromotionPhase::ReplicaCaughtUp {
                    final_lsn,
                    replayed_lsn,
                };
                next.verified_replayed_lsn = Some(replayed_lsn);
                effects.push(PgPromotionEffect::PromoteReplicaAndBumpRoute {
                    next_route_generation,
                });
            }
            PgPromotionEvent::ConfirmPromoted {
                new_route_generation,
            } => {
                let PgPromotionPhase::ReplicaCaughtUp {
                    final_lsn,
                    replayed_lsn,
                } = next.phase
                else {
                    return Err(PgPromotionError::InvalidPhaseForEvent);
                };
                let Some(expected_gen) = next.base_route_generation.checked_add(1) else {
                    return Err(PgPromotionError::RouteGenerationOverflow);
                };
                if new_route_generation != expected_gen {
                    return Err(PgPromotionError::RouteGenerationMismatch {
                        expected: expected_gen,
                        actual: new_route_generation,
                    });
                }
                next.phase = PgPromotionPhase::Promoted {
                    final_lsn,
                    replayed_lsn,
                    route_generation: new_route_generation,
                };
                next.write_authority = WriteAuthority::NewPrimary;
                next.active_route_generation = new_route_generation;
                effects.push(PgPromotionEffect::ResumeProxyToNewPrimary {
                    route_generation: new_route_generation,
                });
            }
            PgPromotionEvent::ConfirmProxyResumed { route_generation } => {
                let PgPromotionPhase::Promoted {
                    route_generation: expected,
                    ..
                } = next.phase
                else {
                    return Err(PgPromotionError::InvalidPhaseForEvent);
                };
                if route_generation != expected {
                    return Err(PgPromotionError::RouteGenerationMismatch {
                        expected,
                        actual: route_generation,
                    });
                }
                next.phase = PgPromotionPhase::Resumed { route_generation };
                next.proxy_gate = ProxyGateState::OpenNewPrimary;
            }
            PgPromotionEvent::Rollback { reason } => match next.phase {
                PgPromotionPhase::ProxyPaused => {
                    next.phase = PgPromotionPhase::RolledBack { reason };
                    next.proxy_gate = ProxyGateState::OpenOldPrimary;
                    next.write_authority = WriteAuthority::OldPrimary;
                    effects.push(PgPromotionEffect::ResumeProxyToOldPrimary {
                        route_generation: next.base_route_generation,
                    });
                }
                PgPromotionPhase::OldPrimaryFenced { .. }
                | PgPromotionPhase::ReplicaCaughtUp { .. } => {
                    next.phase = PgPromotionPhase::RolledBack { reason };
                    next.write_authority = WriteAuthority::OldPrimary;
                    next.proxy_gate = ProxyGateState::OpenOldPrimary;
                    effects.push(PgPromotionEffect::UnfenceAndRestartOldPrimary);
                    effects.push(PgPromotionEffect::ResumeProxyToOldPrimary {
                        route_generation: next.base_route_generation,
                    });
                }
                PgPromotionPhase::Promoted { .. } | PgPromotionPhase::Resumed { .. } => {
                    return Err(PgPromotionError::CannotRollbackAfterPromotion);
                }
                PgPromotionPhase::Idle | PgPromotionPhase::RolledBack { .. } => {
                    return Err(PgPromotionError::InvalidPhaseForEvent);
                }
            },
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }
}

impl PureStateMachine for PgPromotionFsm {
    type State = PgPromotionState;
    type Event = PgPromotionEvent;
    type Effect = PgPromotionEffect;
    type Error = PgPromotionError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        Self::transition(state, event)
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        match state.phase {
            PgPromotionPhase::Idle => {
                if state.write_authority != WriteAuthority::OldPrimary
                    || state.proxy_gate != ProxyGateState::OpenOldPrimary
                    || state.active_route_generation != state.base_route_generation
                    || state.captured_final_lsn.is_some()
                    || state.verified_replayed_lsn.is_some()
                {
                    return Err("IdleStateInvariantViolated");
                }
            }
            PgPromotionPhase::ProxyPaused => {
                if state.write_authority != WriteAuthority::OldPrimary
                    || state.proxy_gate != ProxyGateState::Paused
                    || state.active_route_generation != state.base_route_generation
                    || state.captured_final_lsn.is_some()
                    || state.verified_replayed_lsn.is_some()
                {
                    return Err("ProxyPausedStateInvariantViolated");
                }
            }
            PgPromotionPhase::OldPrimaryFenced { final_lsn } => {
                if final_lsn == 0
                    || state.write_authority != WriteAuthority::FencedNone
                    || state.proxy_gate != ProxyGateState::Paused
                    || state.active_route_generation != state.base_route_generation
                    || state.captured_final_lsn != Some(final_lsn)
                    || state.verified_replayed_lsn.is_some()
                {
                    return Err("OldPrimaryFencedInvariantViolated");
                }
            }
            PgPromotionPhase::ReplicaCaughtUp {
                final_lsn,
                replayed_lsn,
            } => {
                if final_lsn == 0
                    || replayed_lsn < final_lsn
                    || state.write_authority != WriteAuthority::FencedNone
                    || state.proxy_gate != ProxyGateState::Paused
                    || state.active_route_generation != state.base_route_generation
                    || state.captured_final_lsn != Some(final_lsn)
                    || state.verified_replayed_lsn != Some(replayed_lsn)
                {
                    return Err("ReplicaCaughtUpInvariantViolated");
                }
            }
            PgPromotionPhase::Promoted {
                final_lsn,
                replayed_lsn,
                route_generation,
            } => {
                if final_lsn == 0
                    || replayed_lsn < final_lsn
                    || state.write_authority != WriteAuthority::NewPrimary
                    || state.proxy_gate != ProxyGateState::Paused
                    || state.base_route_generation.checked_add(1) != Some(route_generation)
                    || state.active_route_generation != route_generation
                    || state.captured_final_lsn != Some(final_lsn)
                    || state.verified_replayed_lsn != Some(replayed_lsn)
                {
                    return Err("PromotedInvariantViolated");
                }
            }
            PgPromotionPhase::Resumed { route_generation } => {
                let (Some(final_lsn), Some(replayed_lsn)) =
                    (state.captured_final_lsn, state.verified_replayed_lsn)
                else {
                    return Err("ResumedMissingLsnProof");
                };
                if final_lsn == 0
                    || replayed_lsn < final_lsn
                    || state.write_authority != WriteAuthority::NewPrimary
                    || state.proxy_gate != ProxyGateState::OpenNewPrimary
                    || state.base_route_generation.checked_add(1) != Some(route_generation)
                    || state.active_route_generation != route_generation
                {
                    return Err("ResumedInvariantViolated");
                }
            }
            PgPromotionPhase::RolledBack { .. } => {
                if state.write_authority != WriteAuthority::OldPrimary
                    || state.proxy_gate != ProxyGateState::OpenOldPrimary
                    || state.active_route_generation != state.base_route_generation
                {
                    return Err("RolledBackInvariantViolated");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn anti_affinity_policy_validation_and_helpers() {
        let p_az = AntiAffinityPolicy::hard_az("pg-prod");
        assert_eq!(p_az.normalized_key(), "pg-prod");
        assert_eq!(p_az.topology_domain, TopologyDomain::AvailabilityZone);
        assert_eq!(p_az.topology_domain.as_str(), "availability_zone");
        assert_eq!(p_az.enforcement, AntiAffinityEnforcement::Hard);
        assert_eq!(p_az.enforcement.as_str(), "hard");
        assert_eq!(p_az.validate(), Ok(()));

        let p_node = AntiAffinityPolicy::hard_node("  svc-api  ");
        assert_eq!(p_node.normalized_key(), "svc-api");
        assert_eq!(p_node.topology_domain.as_str(), "node");
        assert_eq!(p_node.validate(), Ok(()));

        let p_soft = AntiAffinityPolicy::soft_az("pg-dev");
        assert_eq!(p_soft.enforcement.as_str(), "soft");
        assert_eq!(p_soft.validate(), Ok(()));

        // Blank, oversized, or control-character keys MUST fail validation.
        assert!(AntiAffinityPolicy::hard_az("   ").validate().is_err());
        assert!(
            AntiAffinityPolicy::hard_az("a".repeat(MAX_ANTI_AFFINITY_KEY_BYTES))
                .validate()
                .is_ok()
        );
        assert!(
            AntiAffinityPolicy::hard_az("a".repeat(MAX_ANTI_AFFINITY_KEY_BYTES + 1))
                .validate()
                .is_err()
        );
        assert!(AntiAffinityPolicy::hard_az("pg\nprod").validate().is_err());

        // AZ label normalization checks empty, length, and invalid characters.
        assert_eq!(
            normalize_az_label(Some("  US-East_1.a  ")),
            Some("us-east_1.a".to_owned())
        );
        assert_eq!(normalize_az_label(Some("   ")), None);
        assert_eq!(normalize_az_label(None), None);
        assert_eq!(normalize_az_label(Some("us-east/1a")), None);
        let max_az = "a".repeat(128);
        assert_eq!(normalize_az_label(Some(&max_az)), Some(max_az));
        let over_az = "a".repeat(129);
        assert_eq!(normalize_az_label(Some(&over_az)), None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluate_hard_and_soft_anti_affinity_candidates() {
        let peers = vec![PlacedPeer {
            node_id: "node-a1".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
        }];

        // Hard AZ: rejects CacheOnly, same node, same AZ, and missing AZ; accepts distinct AZ.
        let hard_az = AntiAffinityPolicy::hard_az("pg-prod");
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_az,
                "cache-c",
                Some("us-east-1c"),
                PlacementNodeRole::CacheOnly,
                &peers,
            ),
            AntiAffinityDecision::Rejected(AntiAffinityRejection::CacheOnlyNode)
        );
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_az,
                "node-a1",
                Some("us-east-1a"),
                PlacementNodeRole::Compute,
                &peers,
            ),
            AntiAffinityDecision::Rejected(AntiAffinityRejection::SameNodeConflict)
        );
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_az,
                "node-a2",
                Some("US-EAST-1A"),
                PlacementNodeRole::Compute,
                &peers,
            ),
            AntiAffinityDecision::Rejected(AntiAffinityRejection::SameAvailabilityZoneConflict)
        );
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_az,
                "node-no-az",
                None,
                PlacementNodeRole::Compute,
                &peers,
            ),
            AntiAffinityDecision::Rejected(AntiAffinityRejection::MissingAvailabilityZone)
        );
        let ok_az = evaluate_anti_affinity_candidate(
            &hard_az,
            "node-b1",
            Some("us-east-1b"),
            PlacementNodeRole::Compute,
            &peers,
        );
        assert_eq!(
            ok_az.penalty(),
            Some(AntiAffinityPenalty {
                domain_peers: 0,
                missing_topology_label: false,
                node_peers: 0,
                az_peers: 0,
            })
        );
        assert_eq!(
            AntiAffinityDecision::Rejected(AntiAffinityRejection::CacheOnlyNode).penalty(),
            None
        );

        // Hard Node: allows same AZ on different node, allows missing AZ, rejects same node.
        let hard_node = AntiAffinityPolicy::hard_node("svc-web");
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_node,
                "node-a1",
                Some("us-east-1a"),
                PlacementNodeRole::Compute,
                &peers,
            ),
            AntiAffinityDecision::Rejected(AntiAffinityRejection::SameNodeConflict)
        );
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_node,
                "node-a2",
                Some("us-east-1a"),
                PlacementNodeRole::Compute,
                &peers,
            ),
            AntiAffinityDecision::Eligible {
                spread_penalty: AntiAffinityPenalty {
                    domain_peers: 0,
                    missing_topology_label: false,
                    node_peers: 0,
                    az_peers: 1,
                },
            }
        );
        assert_eq!(
            evaluate_anti_affinity_candidate(
                &hard_node,
                "node-no-az",
                None,
                PlacementNodeRole::Compute,
                &peers,
            ),
            AntiAffinityDecision::Eligible {
                spread_penalty: AntiAffinityPenalty {
                    domain_peers: 0,
                    missing_topology_label: false,
                    node_peers: 0,
                    az_peers: 0,
                },
            }
        );

        // Soft AZ: ranks distinct AZ < unknown AZ < occupied AZ (different node) < occupied node.
        let soft_az = AntiAffinityPolicy::soft_az("pg-staging");
        let candidates = vec![
            AntiAffinityCandidate {
                node_id: "node-a1".to_owned(),
                availability_zone: Some("us-east-1a".to_owned()),
                role: PlacementNodeRole::Compute,
            },
            AntiAffinityCandidate {
                node_id: "node-a2".to_owned(),
                availability_zone: Some("us-east-1a".to_owned()),
                role: PlacementNodeRole::Compute,
            },
            AntiAffinityCandidate {
                node_id: "node-unknown".to_owned(),
                availability_zone: None,
                role: PlacementNodeRole::Compute,
            },
            AntiAffinityCandidate {
                node_id: "node-b1".to_owned(),
                availability_zone: Some("us-east-1b".to_owned()),
                role: PlacementNodeRole::Compute,
            },
            AntiAffinityCandidate {
                node_id: "cache-c1".to_owned(),
                availability_zone: Some("us-east-1c".to_owned()),
                role: PlacementNodeRole::CacheOnly,
            },
        ];
        let ranked =
            rank_candidates_for_anti_affinity(&soft_az, &candidates, &peers).expect("ranked");
        let ordered_ids: Vec<&str> = ranked.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(
            ordered_ids,
            vec!["node-b1", "node-unknown", "node-a2", "node-a1"]
        );

        // Soft Node ranks node-peers = 0 before node-peers = 1, and breaks ties by AZ spread.
        let soft_node = AntiAffinityPolicy {
            key: "svc-soft".to_owned(),
            topology_domain: TopologyDomain::Node,
            enforcement: AntiAffinityEnforcement::Soft,
        };
        let ranked_soft_node =
            rank_candidates_for_anti_affinity(&soft_node, &candidates, &peers).expect("soft node");
        assert_eq!(ranked_soft_node[0].node_id, "node-b1");
        assert_eq!(ranked_soft_node.last().unwrap().node_id, "node-a1");

        // Tie-break identical spread penalties deterministically by node_id.
        let tie_candidates = vec![
            AntiAffinityCandidate {
                node_id: "node-z".to_owned(),
                availability_zone: Some("us-east-1c".to_owned()),
                role: PlacementNodeRole::Compute,
            },
            AntiAffinityCandidate {
                node_id: "node-b".to_owned(),
                availability_zone: Some("us-east-1b".to_owned()),
                role: PlacementNodeRole::Compute,
            },
        ];
        let tie_ranked =
            rank_candidates_for_anti_affinity(&hard_az, &tie_candidates, &peers).expect("tie");
        assert_eq!(tie_ranked[0].node_id, "node-b");
        assert_eq!(tie_ranked[1].node_id, "node-z");
        assert_eq!(
            rank_candidates_for_anti_affinity(&hard_az, &[], &peers),
            Err(AntiAffinityPlacementError::NoEligibleNode)
        );

        // Hard AZ fails closed with NoEligibleNode when all Compute AZs are occupied.
        let two_az_peers = vec![
            PlacedPeer {
                node_id: "node-a1".to_owned(),
                availability_zone: Some("us-east-1a".to_owned()),
            },
            PlacedPeer {
                node_id: "node-b1".to_owned(),
                availability_zone: Some("us-east-1b".to_owned()),
            },
        ];
        assert_eq!(
            rank_candidates_for_anti_affinity(&hard_az, &candidates, &two_az_peers),
            Err(AntiAffinityPlacementError::NoEligibleNode)
        );
    }

    #[test]
    fn anti_affinity_group_fsm_exhaustive_bfs() {
        let nodes: [(&str, Option<&str>, PlacementNodeRole); 5] = [
            ("n1", Some("az-a"), PlacementNodeRole::Compute),
            ("n2", Some("az-a"), PlacementNodeRole::Compute),
            ("n3", Some("az-b"), PlacementNodeRole::Compute),
            ("n4", None, PlacementNodeRole::Compute),
            ("c1", Some("az-c"), PlacementNodeRole::CacheOnly),
        ];
        let replicas = ["r1", "r2", "r3"];

        for policy in [
            AntiAffinityPolicy::hard_az("pg-ha"),
            AntiAffinityPolicy::hard_node("svc-ha"),
            AntiAffinityPolicy::soft_az("pg-soft"),
        ] {
            let report = bfs_verify::<AntiAffinityGroupFsm, _>(
                AntiAffinityGroupState::new(policy),
                |_state| {
                    let mut events = Vec::new();
                    for r in replicas {
                        events.push(AntiAffinityGroupEvent::RemoveReplica {
                            replica_id: r.to_owned(),
                        });
                        for (n, az, role) in nodes {
                            events.push(AntiAffinityGroupEvent::PlaceReplica {
                                replica_id: r.to_owned(),
                                node_id: n.to_owned(),
                                availability_zone: az.map(str::to_owned),
                                role,
                            });
                        }
                    }
                    events
                },
                8_000,
            )
            .expect("anti-affinity group invariants must hold across all reachable states");
            assert!(report.states_explored >= 4);
            assert!(report.rejected_transitions > 0);
        }
    }

    #[test]
    fn anti_affinity_group_fsm_rejects_duplicate_unknown_and_detects_corrupt_invariants() {
        let mut s = AntiAffinityGroupState::new(AntiAffinityPolicy::hard_az("pg-1"));
        let out = AntiAffinityGroupFsm::step(
            &s,
            &AntiAffinityGroupEvent::PlaceReplica {
                replica_id: "r1".to_owned(),
                node_id: "n1".to_owned(),
                availability_zone: Some("az-a".to_owned()),
                role: PlacementNodeRole::Compute,
            },
        )
        .expect("place r1");
        assert_eq!(out.effects.len(), 1);
        s = out.state;

        assert_eq!(
            AntiAffinityGroupFsm::step(
                &s,
                &AntiAffinityGroupEvent::PlaceReplica {
                    replica_id: "r1".to_owned(),
                    node_id: "n2".to_owned(),
                    availability_zone: Some("az-b".to_owned()),
                    role: PlacementNodeRole::Compute,
                }
            ),
            Err(AntiAffinityPlacementError::DuplicateReplica)
        );
        assert_eq!(
            AntiAffinityGroupFsm::step(
                &s,
                &AntiAffinityGroupEvent::RemoveReplica {
                    replica_id: "missing".to_owned(),
                }
            ),
            Err(AntiAffinityPlacementError::UnknownReplica)
        );
        let removed = AntiAffinityGroupFsm::step(
            &s,
            &AntiAffinityGroupEvent::RemoveReplica {
                replica_id: "r1".to_owned(),
            },
        )
        .expect("remove r1");
        assert!(removed.state.placements.is_empty());
        assert_eq!(
            removed.effects,
            vec![AntiAffinityGroupEffect::ReleaseReplicaPlacement {
                replica_id: "r1".to_owned(),
                node_id: "n1".to_owned(),
            }]
        );

        // Negative anti-vacuity invariant checks on corrupted states.
        let mut dup_node = AntiAffinityGroupState::new(AntiAffinityPolicy::hard_node("g"));
        dup_node.placements.insert(
            "r1".to_owned(),
            PlacedPeer {
                node_id: "n1".to_owned(),
                availability_zone: Some("az-a".to_owned()),
            },
        );
        dup_node.placements.insert(
            "r2".to_owned(),
            PlacedPeer {
                node_id: "n1".to_owned(),
                availability_zone: Some("az-b".to_owned()),
            },
        );
        assert_eq!(
            AntiAffinityGroupFsm::check_invariants(&dup_node),
            Err("HardAntiAffinityDuplicateNode")
        );

        let mut missing_az = AntiAffinityGroupState::new(AntiAffinityPolicy::hard_az("g"));
        missing_az.placements.insert(
            "r1".to_owned(),
            PlacedPeer {
                node_id: "n1".to_owned(),
                availability_zone: None,
            },
        );
        assert_eq!(
            AntiAffinityGroupFsm::check_invariants(&missing_az),
            Err("HardAzAntiAffinityMissingZone")
        );

        let mut dup_az = AntiAffinityGroupState::new(AntiAffinityPolicy::hard_az("g"));
        dup_az.placements.insert(
            "r1".to_owned(),
            PlacedPeer {
                node_id: "n1".to_owned(),
                availability_zone: Some("az-a".to_owned()),
            },
        );
        dup_az.placements.insert(
            "r2".to_owned(),
            PlacedPeer {
                node_id: "n2".to_owned(),
                availability_zone: Some("az-a".to_owned()),
            },
        );
        assert_eq!(
            AntiAffinityGroupFsm::check_invariants(&dup_az),
            Err("HardAzAntiAffinityDuplicateZone")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pg_promotion_fsm_happy_path_rollback_and_guards() {
        let s0 = PgPromotionState::new(10);
        assert_eq!(PgPromotionFsm::check_invariants(&s0), Ok(()));

        // Cannot rollback or jump ahead from Idle.
        assert_eq!(
            PgPromotionFsm::step(
                &s0,
                &PgPromotionEvent::Rollback {
                    reason: PromotionAbortReason::OperatorCancelled
                }
            ),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );
        assert_eq!(
            PgPromotionFsm::step(
                &s0,
                &PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn: 100 }
            ),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );

        // Step 1: pause proxy.
        let o1 = PgPromotionFsm::step(&s0, &PgPromotionEvent::BeginPauseProxy).expect("step 1");
        assert_eq!(o1.state.phase, PgPromotionPhase::ProxyPaused);
        assert_eq!(o1.state.proxy_gate, ProxyGateState::Paused);
        assert_eq!(o1.state.write_authority, WriteAuthority::OldPrimary);
        assert_eq!(
            o1.effects,
            vec![
                PgPromotionEffect::PauseProxyTraffic,
                PgPromotionEffect::StopAndFenceOldPrimary,
            ]
        );
        assert_eq!(
            PgPromotionFsm::step(&o1.state, &PgPromotionEvent::BeginPauseProxy),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );

        // Rollback from ProxyPaused does NOT unfence old primary (it was not fenced yet).
        let rb1 = PgPromotionFsm::step(
            &o1.state,
            &PgPromotionEvent::Rollback {
                reason: PromotionAbortReason::ProxyPauseFailed,
            },
        )
        .expect("rollback from paused");
        assert_eq!(
            rb1.effects,
            vec![PgPromotionEffect::ResumeProxyToOldPrimary {
                route_generation: 10
            }]
        );
        assert_eq!(rb1.state.active_route_generation, 10);
        assert_eq!(PgPromotionFsm::check_invariants(&rb1.state), Ok(()));

        // Step 2: zero LSN rejected; positive LSN fences old primary.
        assert_eq!(
            PgPromotionFsm::step(
                &o1.state,
                &PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn: 0 }
            ),
            Err(PgPromotionError::InvalidFinalLsn)
        );
        let o2 = PgPromotionFsm::step(
            &o1.state,
            &PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn: 5_000 },
        )
        .expect("step 2");
        assert_eq!(
            o2.state.phase,
            PgPromotionPhase::OldPrimaryFenced { final_lsn: 5_000 }
        );
        assert_eq!(o2.state.write_authority, WriteAuthority::FencedNone);
        assert_eq!(
            o2.effects,
            vec![PgPromotionEffect::VerifyReplicaReplay { min_lsn: 5_000 }]
        );

        // Step 3: lagging replica strictly rejected (zero lost commits!).
        assert_eq!(
            PgPromotionFsm::step(
                &o2.state,
                &PgPromotionEvent::ConfirmReplicaCaughtUp {
                    replayed_lsn: 4_999
                }
            ),
            Err(PgPromotionError::ReplicaBehindFinalLsn {
                final_lsn: 5_000,
                replayed_lsn: 4_999,
            })
        );
        // Rollback from OldPrimaryFenced unfences old primary & resumes proxy at base gen.
        let rb2 = PgPromotionFsm::step(
            &o2.state,
            &PgPromotionEvent::Rollback {
                reason: PromotionAbortReason::ReplicaCatchupTimeout,
            },
        )
        .expect("rollback from fenced");
        assert_eq!(
            rb2.effects,
            vec![
                PgPromotionEffect::UnfenceAndRestartOldPrimary,
                PgPromotionEffect::ResumeProxyToOldPrimary {
                    route_generation: 10
                },
            ]
        );
        assert_eq!(rb2.state.write_authority, WriteAuthority::OldPrimary);
        assert_eq!(rb2.state.proxy_gate, ProxyGateState::OpenOldPrimary);

        // Step 3 succeeds at exact boundary replayed_lsn == final_lsn.
        let o3 = PgPromotionFsm::step(
            &o2.state,
            &PgPromotionEvent::ConfirmReplicaCaughtUp {
                replayed_lsn: 5_000,
            },
        )
        .expect("step 3");
        assert_eq!(
            o3.effects,
            vec![PgPromotionEffect::PromoteReplicaAndBumpRoute {
                next_route_generation: 11,
            }]
        );
        // Rollback still permitted before promotion commit.
        let rb3 = PgPromotionFsm::step(
            &o3.state,
            &PgPromotionEvent::Rollback {
                reason: PromotionAbortReason::PromoteFailedBeforeCommit,
            },
        )
        .expect("rollback before commit");
        assert_eq!(rb3.state.active_route_generation, 10);

        // Step 4: mismatched route generation rejected; exact base+1 commits promotion.
        assert_eq!(
            PgPromotionFsm::step(
                &o3.state,
                &PgPromotionEvent::ConfirmPromoted {
                    new_route_generation: 10,
                }
            ),
            Err(PgPromotionError::RouteGenerationMismatch {
                expected: 11,
                actual: 10,
            })
        );
        let o4 = PgPromotionFsm::step(
            &o3.state,
            &PgPromotionEvent::ConfirmPromoted {
                new_route_generation: 11,
            },
        )
        .expect("step 4");
        assert_eq!(o4.state.write_authority, WriteAuthority::NewPrimary);
        assert_eq!(o4.state.proxy_gate, ProxyGateState::Paused);
        assert_eq!(o4.state.active_route_generation, 11);
        assert_eq!(
            o4.effects,
            vec![PgPromotionEffect::ResumeProxyToNewPrimary {
                route_generation: 11,
            }]
        );

        // Rollback strictly forbidden after promotion commit!
        assert_eq!(
            PgPromotionFsm::step(
                &o4.state,
                &PgPromotionEvent::Rollback {
                    reason: PromotionAbortReason::OperatorCancelled,
                }
            ),
            Err(PgPromotionError::CannotRollbackAfterPromotion)
        );

        // Step 5: mismatched generation rejected; exact generation resumes proxy.
        assert_eq!(
            PgPromotionFsm::step(
                &o4.state,
                &PgPromotionEvent::ConfirmProxyResumed {
                    route_generation: 10,
                }
            ),
            Err(PgPromotionError::RouteGenerationMismatch {
                expected: 11,
                actual: 10,
            })
        );
        let o5 = PgPromotionFsm::step(
            &o4.state,
            &PgPromotionEvent::ConfirmProxyResumed {
                route_generation: 11,
            },
        )
        .expect("step 5");
        assert_eq!(
            o5.state.phase,
            PgPromotionPhase::Resumed {
                route_generation: 11,
            }
        );
        assert_eq!(o5.state.proxy_gate, ProxyGateState::OpenNewPrimary);
        assert_eq!(o5.state.write_authority, WriteAuthority::NewPrimary);
        assert_eq!(
            PgPromotionFsm::step(
                &o5.state,
                &PgPromotionEvent::Rollback {
                    reason: PromotionAbortReason::OperatorCancelled,
                }
            ),
            Err(PgPromotionError::CannotRollbackAfterPromotion)
        );

        // Step 3 succeeds when replayed_lsn > final_lsn as well.
        let o3_ahead = PgPromotionFsm::step(
            &o2.state,
            &PgPromotionEvent::ConfirmReplicaCaughtUp {
                replayed_lsn: 5_050,
            },
        )
        .expect("step 3 ahead");
        assert_eq!(o3_ahead.state.verified_replayed_lsn, Some(5_050));

        // Wrong-phase rejections for steps 3, 4, 5, and double rollback.
        assert_eq!(
            PgPromotionFsm::step(
                &s0,
                &PgPromotionEvent::ConfirmReplicaCaughtUp { replayed_lsn: 100 }
            ),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );
        assert_eq!(
            PgPromotionFsm::step(
                &o2.state,
                &PgPromotionEvent::ConfirmPromoted {
                    new_route_generation: 11,
                }
            ),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );
        assert_eq!(
            PgPromotionFsm::step(
                &o3.state,
                &PgPromotionEvent::ConfirmProxyResumed {
                    route_generation: 11,
                }
            ),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );
        assert_eq!(
            PgPromotionFsm::step(
                &rb3.state,
                &PgPromotionEvent::Rollback {
                    reason: PromotionAbortReason::OperatorCancelled,
                }
            ),
            Err(PgPromotionError::InvalidPhaseForEvent)
        );

        // Route generation overflow fails closed cleanly in both step 3 and step 4.
        let s_max = PgPromotionState::new(u64::MAX);
        let m1 = PgPromotionFsm::step(&s_max, &PgPromotionEvent::BeginPauseProxy).expect("m1");
        let m2 = PgPromotionFsm::step(
            &m1.state,
            &PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn: 10 },
        )
        .expect("m2");
        assert_eq!(
            PgPromotionFsm::step(
                &m2.state,
                &PgPromotionEvent::ConfirmReplicaCaughtUp { replayed_lsn: 10 }
            ),
            Err(PgPromotionError::RouteGenerationOverflow)
        );
        let synth_max_caught_up = PgPromotionState {
            phase: PgPromotionPhase::ReplicaCaughtUp {
                final_lsn: 10,
                replayed_lsn: 10,
            },
            base_route_generation: u64::MAX,
            active_route_generation: u64::MAX,
            write_authority: WriteAuthority::FencedNone,
            proxy_gate: ProxyGateState::Paused,
            captured_final_lsn: Some(10),
            verified_replayed_lsn: Some(10),
        };
        assert_eq!(
            PgPromotionFsm::step(
                &synth_max_caught_up,
                &PgPromotionEvent::ConfirmPromoted {
                    new_route_generation: u64::MAX,
                }
            ),
            Err(PgPromotionError::RouteGenerationOverflow)
        );
    }

    #[test]
    fn pg_promotion_fsm_exhaustive_bfs() {
        let report = bfs_verify::<PgPromotionFsm, _>(
            PgPromotionState::new(1),
            |_state| {
                vec![
                    PgPromotionEvent::BeginPauseProxy,
                    PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn: 0 },
                    PgPromotionEvent::ConfirmOldPrimaryFenced { final_lsn: 100 },
                    PgPromotionEvent::ConfirmReplicaCaughtUp { replayed_lsn: 99 },
                    PgPromotionEvent::ConfirmReplicaCaughtUp { replayed_lsn: 100 },
                    PgPromotionEvent::ConfirmReplicaCaughtUp { replayed_lsn: 120 },
                    PgPromotionEvent::ConfirmPromoted {
                        new_route_generation: 1,
                    },
                    PgPromotionEvent::ConfirmPromoted {
                        new_route_generation: 2,
                    },
                    PgPromotionEvent::ConfirmProxyResumed {
                        route_generation: 1,
                    },
                    PgPromotionEvent::ConfirmProxyResumed {
                        route_generation: 2,
                    },
                    PgPromotionEvent::Rollback {
                        reason: PromotionAbortReason::ReplicaCatchupTimeout,
                    },
                    PgPromotionEvent::Rollback {
                        reason: PromotionAbortReason::OperatorCancelled,
                    },
                ]
            },
            2_000,
        )
        .expect("5-step promotion FSM must preserve all invariants across every reachable trace");
        assert!(report.states_explored >= 7);
        assert!(report.rejected_transitions > 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pg_promotion_fsm_check_invariants_rejects_corrupted_states() {
        // Idle: violate each individual clause.
        let base_idle = PgPromotionState::new(5);
        for bad in [
            PgPromotionState {
                write_authority: WriteAuthority::NewPrimary,
                ..base_idle
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::Paused,
                ..base_idle
            },
            PgPromotionState {
                active_route_generation: 6,
                ..base_idle
            },
            PgPromotionState {
                captured_final_lsn: Some(1),
                ..base_idle
            },
            PgPromotionState {
                verified_replayed_lsn: Some(1),
                ..base_idle
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("IdleStateInvariantViolated")
            );
        }

        // ProxyPaused: violate each individual clause.
        let base_paused = PgPromotionState {
            phase: PgPromotionPhase::ProxyPaused,
            proxy_gate: ProxyGateState::Paused,
            ..base_idle
        };
        assert_eq!(PgPromotionFsm::check_invariants(&base_paused), Ok(()));
        for bad in [
            PgPromotionState {
                write_authority: WriteAuthority::FencedNone,
                ..base_paused
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::OpenOldPrimary,
                ..base_paused
            },
            PgPromotionState {
                active_route_generation: 6,
                ..base_paused
            },
            PgPromotionState {
                captured_final_lsn: Some(1),
                ..base_paused
            },
            PgPromotionState {
                verified_replayed_lsn: Some(1),
                ..base_paused
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("ProxyPausedStateInvariantViolated")
            );
        }

        // OldPrimaryFenced: violate each individual clause.
        let base_fenced = PgPromotionState {
            phase: PgPromotionPhase::OldPrimaryFenced { final_lsn: 10 },
            write_authority: WriteAuthority::FencedNone,
            proxy_gate: ProxyGateState::Paused,
            captured_final_lsn: Some(10),
            ..base_idle
        };
        assert_eq!(PgPromotionFsm::check_invariants(&base_fenced), Ok(()));
        for bad in [
            PgPromotionState {
                phase: PgPromotionPhase::OldPrimaryFenced { final_lsn: 0 },
                captured_final_lsn: Some(0),
                ..base_fenced
            },
            PgPromotionState {
                write_authority: WriteAuthority::OldPrimary,
                ..base_fenced
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::OpenOldPrimary,
                ..base_fenced
            },
            PgPromotionState {
                active_route_generation: 6,
                ..base_fenced
            },
            PgPromotionState {
                captured_final_lsn: Some(11),
                ..base_fenced
            },
            PgPromotionState {
                verified_replayed_lsn: Some(10),
                ..base_fenced
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("OldPrimaryFencedInvariantViolated")
            );
        }

        // ReplicaCaughtUp: violate each individual clause.
        let base_caught = PgPromotionState {
            phase: PgPromotionPhase::ReplicaCaughtUp {
                final_lsn: 10,
                replayed_lsn: 10,
            },
            verified_replayed_lsn: Some(10),
            ..base_fenced
        };
        assert_eq!(PgPromotionFsm::check_invariants(&base_caught), Ok(()));
        for bad in [
            PgPromotionState {
                phase: PgPromotionPhase::ReplicaCaughtUp {
                    final_lsn: 0,
                    replayed_lsn: 0,
                },
                captured_final_lsn: Some(0),
                verified_replayed_lsn: Some(0),
                ..base_caught
            },
            PgPromotionState {
                phase: PgPromotionPhase::ReplicaCaughtUp {
                    final_lsn: 10,
                    replayed_lsn: 9,
                },
                verified_replayed_lsn: Some(9),
                ..base_caught
            },
            PgPromotionState {
                write_authority: WriteAuthority::NewPrimary,
                ..base_caught
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::OpenNewPrimary,
                ..base_caught
            },
            PgPromotionState {
                active_route_generation: 6,
                ..base_caught
            },
            PgPromotionState {
                captured_final_lsn: Some(9),
                ..base_caught
            },
            PgPromotionState {
                verified_replayed_lsn: Some(11),
                ..base_caught
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("ReplicaCaughtUpInvariantViolated")
            );
        }

        // Promoted: violate each individual clause.
        let base_promoted = PgPromotionState {
            phase: PgPromotionPhase::Promoted {
                final_lsn: 10,
                replayed_lsn: 10,
                route_generation: 6,
            },
            active_route_generation: 6,
            write_authority: WriteAuthority::NewPrimary,
            proxy_gate: ProxyGateState::Paused,
            ..base_caught
        };
        assert_eq!(PgPromotionFsm::check_invariants(&base_promoted), Ok(()));
        for bad in [
            PgPromotionState {
                phase: PgPromotionPhase::Promoted {
                    final_lsn: 0,
                    replayed_lsn: 0,
                    route_generation: 6,
                },
                captured_final_lsn: Some(0),
                verified_replayed_lsn: Some(0),
                ..base_promoted
            },
            PgPromotionState {
                phase: PgPromotionPhase::Promoted {
                    final_lsn: 10,
                    replayed_lsn: 9,
                    route_generation: 6,
                },
                verified_replayed_lsn: Some(9),
                ..base_promoted
            },
            PgPromotionState {
                write_authority: WriteAuthority::FencedNone,
                ..base_promoted
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::OpenNewPrimary,
                ..base_promoted
            },
            PgPromotionState {
                phase: PgPromotionPhase::Promoted {
                    final_lsn: 10,
                    replayed_lsn: 10,
                    route_generation: 5,
                },
                active_route_generation: 5,
                ..base_promoted
            },
            PgPromotionState {
                active_route_generation: 5,
                ..base_promoted
            },
            PgPromotionState {
                captured_final_lsn: Some(9),
                ..base_promoted
            },
            PgPromotionState {
                verified_replayed_lsn: Some(11),
                ..base_promoted
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("PromotedInvariantViolated")
            );
        }

        // Resumed: missing LSN proof & each individual clause.
        let base_resumed = PgPromotionState {
            phase: PgPromotionPhase::Resumed {
                route_generation: 6,
            },
            proxy_gate: ProxyGateState::OpenNewPrimary,
            ..base_promoted
        };
        assert_eq!(PgPromotionFsm::check_invariants(&base_resumed), Ok(()));
        assert_eq!(
            PgPromotionFsm::check_invariants(&PgPromotionState {
                captured_final_lsn: None,
                ..base_resumed
            }),
            Err("ResumedMissingLsnProof")
        );
        assert_eq!(
            PgPromotionFsm::check_invariants(&PgPromotionState {
                verified_replayed_lsn: None,
                ..base_resumed
            }),
            Err("ResumedMissingLsnProof")
        );
        for bad in [
            PgPromotionState {
                captured_final_lsn: Some(0),
                verified_replayed_lsn: Some(0),
                ..base_resumed
            },
            PgPromotionState {
                captured_final_lsn: Some(10),
                verified_replayed_lsn: Some(9),
                ..base_resumed
            },
            PgPromotionState {
                write_authority: WriteAuthority::OldPrimary,
                ..base_resumed
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::Paused,
                ..base_resumed
            },
            PgPromotionState {
                phase: PgPromotionPhase::Resumed {
                    route_generation: 7,
                },
                active_route_generation: 7,
                ..base_resumed
            },
            PgPromotionState {
                active_route_generation: 5,
                ..base_resumed
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("ResumedInvariantViolated")
            );
        }

        // RolledBack: violate each individual clause.
        let base_rb = PgPromotionState {
            phase: PgPromotionPhase::RolledBack {
                reason: PromotionAbortReason::OperatorCancelled,
            },
            ..base_idle
        };
        assert_eq!(PgPromotionFsm::check_invariants(&base_rb), Ok(()));
        for bad in [
            PgPromotionState {
                write_authority: WriteAuthority::FencedNone,
                ..base_rb
            },
            PgPromotionState {
                proxy_gate: ProxyGateState::Paused,
                ..base_rb
            },
            PgPromotionState {
                active_route_generation: 6,
                ..base_rb
            },
        ] {
            assert_eq!(
                PgPromotionFsm::check_invariants(&bad),
                Err("RolledBackInvariantViolated")
            );
        }
    }
}
