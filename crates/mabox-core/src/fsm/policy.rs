//! Pure Sans-I/O Security Policy & Arbitrary-Depth Checkpoint DAG Kernel
//! (Ring 1 — 1:1 isomorphic to the unbounded Lean 4 proofs under
//! `formal/lean/MaboxProofs/{Auth,Isolation,Egress,CheckpointDag}.lean`).
//!
//! Every decision function and state transition in this module is:
//! - Total, deterministic, zero-I/O, zero-allocation where possible, and
//!   `unsafe`-free (`#![forbid(unsafe_code)]`).
//! - Directly verified for **unbounded** inputs/depths by Lean 4 inductive
//!   theorems AND cross-checked via Differential Random Testing (DRT) against
//!   the compiled Lean 4 oracle.
//! - Directly delegated to by `mabox-control/src/auth.rs`,
//!   `mabox-core/src/isolation.rs`, and `mabox-proxy/src/lib.rs`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::isolation::{IsolationClass, IsolationUpgradePolicy, RuntimeCapability};

use super::{PureStateMachine, StepOutcome};

// ---------------------------------------------------------------------------
// 1. Pure RBAC & Multi-Tenant Non-Interference Kernel (INV-SEC1, INV-SEC2)
//    Mirrors `formal/lean/MaboxProofs/Auth.lean`
// ---------------------------------------------------------------------------

/// Pure RBAC role mirroring `mabox_control::auth::Role`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRole {
    Admin,
    Tenant,
    Builder,
    ReadOnly,
}

impl PolicyRole {
    /// Returns the numeric privilege rank (`ReadOnly < Builder < Tenant < Admin`).
    #[must_use]
    pub const fn privilege_rank(self) -> u8 {
        match self {
            Self::ReadOnly => 0,
            Self::Builder => 1,
            Self::Tenant => 2,
            Self::Admin => 3,
        }
    }
}

/// Logical action class evaluated by the RBAC policy engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Read-only inspection (`GET` endpoints, `op: "get"`).
    Read,
    /// Template build/list/delete operations.
    BuildTemplate,
    /// Sandbox / checkpoint / volume lifecycle mutations within a tenant.
    MutateSandbox,
    /// Cluster-wide administrative operations (nodes, keys, autoscaler, cross-tenant).
    ClusterAdmin,
}

/// Pure authenticated (or unauthenticated) caller identity.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PolicyPrincipal {
    pub authenticated: bool,
    pub role: PolicyRole,
    /// `None` only for cluster-wide `Admin`; `Some(tenant)` for tenant-scoped callers.
    pub bound_tenant: Option<String>,
}

/// Deterministic denial reason returned by [`evaluate_authorization`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthDenyReason {
    Unauthenticated,
    MissingBoundTenant,
    CrossTenantForbidden,
    InsufficientRole,
}

/// Outcome of pure RBAC + tenant-binding evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum AuthDecision {
    Allow { effective_tenant: Option<String> },
    Deny(AuthDenyReason),
}

/// Returns whether `role` is permitted to perform `action` (ignoring tenant binding).
#[must_use]
pub const fn role_permits_action(role: PolicyRole, action: PolicyAction) -> bool {
    match (role, action) {
        (PolicyRole::Admin, _)
        | (_, PolicyAction::Read)
        | (PolicyRole::Tenant, PolicyAction::MutateSandbox | PolicyAction::BuildTemplate)
        | (PolicyRole::Builder, PolicyAction::BuildTemplate) => true,
        (PolicyRole::Tenant | PolicyRole::Builder | PolicyRole::ReadOnly, _) => false,
    }
}

/// Authoritative pure RBAC & multi-tenant non-interference evaluator
/// (`INV-SEC1`, `INV-SEC2`).
///
/// Exact semantic contract proven in `formal/lean/MaboxProofs/Auth.lean`:
/// 1. Unauthenticated callers are always denied (`AuthDenyReason::Unauthenticated`).
/// 2. Non-admin principals MUST carry a non-empty `bound_tenant`; otherwise denied
///    fail-closed (`AuthDenyReason::MissingBoundTenant`).
/// 3. Role capability check (`role_permits_action`) must pass.
/// 4. If the principal has a `bound_tenant` (including a tenant-pinned admin),
///    any non-empty `requested_tenant` that differs from `bound_tenant` is
///    rejected (`AuthDenyReason::CrossTenantForbidden`); otherwise the effective
///    tenant is pinned to `Some(bound_tenant)`.
/// 5. Only an unbound `Admin` may operate on arbitrary `requested_tenant` values
///    (or `None` for cluster-wide queries).
#[must_use]
pub fn evaluate_authorization(
    principal: &PolicyPrincipal,
    action: PolicyAction,
    requested_tenant: Option<&str>,
) -> AuthDecision {
    if !principal.authenticated {
        return AuthDecision::Deny(AuthDenyReason::Unauthenticated);
    }
    let bound = principal
        .bound_tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if principal.role != PolicyRole::Admin && bound.is_none() {
        return AuthDecision::Deny(AuthDenyReason::MissingBoundTenant);
    }
    if !role_permits_action(principal.role, action) {
        return AuthDecision::Deny(AuthDenyReason::InsufficientRole);
    }
    let requested = requested_tenant.map(str::trim).filter(|s| !s.is_empty());
    if let Some(bound_t) = bound {
        if let Some(req_t) = requested
            && req_t != bound_t
        {
            return AuthDecision::Deny(AuthDenyReason::CrossTenantForbidden);
        }
        return AuthDecision::Allow {
            effective_tenant: Some(bound_t.to_owned()),
        };
    }
    AuthDecision::Allow {
        effective_tenant: requested.map(ToOwned::to_owned),
    }
}

// ---------------------------------------------------------------------------
// 2. Pure Isolation Tier Matching Kernel (INV-SEC3)
//    Mirrors `formal/lean/MaboxProofs/Isolation.lean`
// ---------------------------------------------------------------------------

/// Pure isolation requirement matching function delegated by
/// `mabox_core::isolation::IsolationRequirement::resolve_matching_class`.
///
/// Guarantees proven for all unbounded inputs in `Isolation.lean`:
/// - Never returns a tier weaker than `min_class` (`matched >= min_class`).
/// - Never exceeds `max_class` when specified (`matched <= max_class`).
/// - Under `PinExact`, returns `Some(min_class)` iff offered and valid.
/// - Under `AutoUpgrade`, `Isolate` never upgrades onto shared-kernel `Container`.
/// - Every capability in `required_capabilities` is present in `node_capabilities`.
#[must_use]
pub fn evaluate_isolation_match(
    min_class: IsolationClass,
    max_class: Option<IsolationClass>,
    upgrade_policy: IsolationUpgradePolicy,
    required_capabilities: &[RuntimeCapability],
    node_classes: &[IsolationClass],
    node_capabilities: &[RuntimeCapability],
) -> Option<IsolationClass> {
    if let Some(max_c) = max_class {
        if max_c < min_class {
            return None;
        }
        if upgrade_policy == IsolationUpgradePolicy::PinExact && max_c != min_class {
            return None;
        }
    }
    for required in required_capabilities {
        if !node_capabilities.contains(required) {
            return None;
        }
    }
    let mut best: Option<IsolationClass> = None;
    for &candidate in node_classes {
        let allowed = match upgrade_policy {
            IsolationUpgradePolicy::PinExact => candidate == min_class,
            IsolationUpgradePolicy::AutoUpgrade => {
                candidate >= min_class
                    && max_class.is_none_or(|max_c| candidate <= max_c)
                    && !(min_class == IsolationClass::Isolate
                        && candidate == IsolationClass::Container)
            }
        };
        if allowed {
            best = Some(best.map_or(candidate, |cur| cur.min(candidate)));
        }
    }
    if let Some(matched) = best {
        crate::invariant!(
            matched >= min_class,
            "INV-SEC3 isolation tier downgrade: matched={matched:?} < min={min_class:?}"
        );
        crate::invariant!(
            !(min_class == IsolationClass::Isolate && matched == IsolationClass::Container),
            "INV-SEC3 isolate workload must never auto-upgrade to shared-kernel Container"
        );
    }
    best
}

// ---------------------------------------------------------------------------
// 3. Pure Egress / SSRF Fail-Closed Policy Kernel (INV-SEC4)
//    Mirrors `formal/lean/MaboxProofs/Egress.lean`
// ---------------------------------------------------------------------------

/// Classification of the resolved destination host/IP for egress policy evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressHostKind {
    /// Publicly routable internet address / hostname.
    Public,
    /// RFC1918 private, loopback, CGNAT, or non-metadata reserved address.
    PrivateOrLoopback,
    /// Cloud metadata / link-local (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`).
    LinkLocalOrMetadata,
    /// Malformed, empty, or unresolvable destination.
    Invalid,
}

/// Inputs to the pure egress policy decision function.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct EgressPolicyInput {
    pub egress_fenced: bool,
    pub host_kind: EgressHostKind,
    pub allow_private_ips: bool,
    pub default_allow: bool,
    pub matched_blocklist: bool,
    pub matched_allowlist: bool,
}

/// Deterministic egress policy verdict (`INV-SEC4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressVerdict {
    Allow,
    DenyFenced,
    DenyInvalidHost,
    DenySsrf,
    DenyBlockedHost,
    DenyDefault,
}

impl EgressVerdict {
    /// Returns `true` iff traffic is permitted.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Authoritative pure egress / SSRF fail-closed evaluator (`INV-SEC4`).
///
/// Exact precedence proven for arbitrary rule lists in `Egress.lean`:
/// 1. `egress_fenced` → `DenyFenced`
/// 2. `host_kind == Invalid` → `DenyInvalidHost`
/// 3. `host_kind == LinkLocalOrMetadata` → `DenySsrf` (ALWAYS blocked)
/// 4. `host_kind == PrivateOrLoopback && !allow_private_ips` → `DenySsrf`
/// 5. `matched_blocklist` → `DenyBlockedHost` (blocklist dominates allowlist)
/// 6. `default_allow || matched_allowlist` → `Allow`
/// 7. Otherwise → `DenyDefault` (fail closed)
#[must_use]
pub const fn evaluate_egress_decision(input: EgressPolicyInput) -> EgressVerdict {
    if input.egress_fenced {
        return EgressVerdict::DenyFenced;
    }
    match input.host_kind {
        EgressHostKind::Invalid => return EgressVerdict::DenyInvalidHost,
        EgressHostKind::LinkLocalOrMetadata => return EgressVerdict::DenySsrf,
        EgressHostKind::PrivateOrLoopback if !input.allow_private_ips => {
            return EgressVerdict::DenySsrf;
        }
        EgressHostKind::PrivateOrLoopback | EgressHostKind::Public => {}
    }
    if input.matched_blocklist {
        return EgressVerdict::DenyBlockedHost;
    }
    if input.default_allow || input.matched_allowlist {
        EgressVerdict::Allow
    } else {
        EgressVerdict::DenyDefault
    }
}

/// Whether an upstream proxy is configured and applies to the current destination host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxySelection {
    /// No upstream proxy is configured.
    None,
    /// An upstream proxy is configured, but the destination matched `bypass_hosts`.
    Bypassed,
    /// The destination should chain through the configured upstream proxy.
    Chained,
}

/// Operator policy for private/loopback upstream proxy endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateUpstreamAccess {
    /// Fail-closed default: reject private, loopback, or reserved upstream proxy IPs.
    Denied,
    /// Explicitly opted in via operator allowlist (`MABOX_PROXY_ALLOWED_PRIVATE_UPSTREAMS`
    /// or `allowed_private_upstreams`). Link-local / cloud metadata remains unconditionally denied.
    ExplicitlyAllowed,
}

/// Inputs to the dual-layer upstream proxy routing & SSRF evaluator (`INV-SEC4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct UpstreamRouteInput {
    pub target: EgressPolicyInput,
    pub selection: UpstreamProxySelection,
    pub upstream_host_kind: EgressHostKind,
    pub private_upstream_access: PrivateUpstreamAccess,
}

/// Deterministic dual-layer routing verdict (`INV-SEC4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamRouteVerdict {
    /// Route directly to the target host (no upstream proxy or matched `bypass_hosts`).
    Direct,
    /// Chain traffic through the configured upstream proxy.
    ChainUpstream,
    /// Target host/IP rejected by base egress or SSRF policy before touching the upstream proxy.
    DenyTarget(EgressVerdict),
    /// Configured upstream proxy endpoint itself failed SSRF validation (fail closed).
    DenyUpstreamSsrf,
}

/// Authoritative pure dual-layer egress & upstream proxy routing evaluator (`INV-SEC4`).
///
/// Exact precedence:
/// 1. Base target egress / fence / SSRF / blocklist check (`evaluate_egress_decision`).
///    Any target denial dominates upstream routing so private/metadata targets are NEVER
///    forwarded to an upstream proxy.
/// 2. If `selection` is `None` or `Bypassed` -> `Direct`.
/// 3. If `selection` is `Chained`, validate the upstream proxy endpoint itself:
///    - `Invalid` or `LinkLocalOrMetadata` -> `DenyUpstreamSsrf` (UNCONDITIONALLY denied).
///    - `PrivateOrLoopback` with `PrivateUpstreamAccess::Denied` -> `DenyUpstreamSsrf`.
///    - Otherwise -> `ChainUpstream`.
#[must_use]
pub const fn evaluate_upstream_route_decision(input: UpstreamRouteInput) -> UpstreamRouteVerdict {
    let target_verdict = evaluate_egress_decision(input.target);
    if !target_verdict.is_allowed() {
        return UpstreamRouteVerdict::DenyTarget(target_verdict);
    }
    match input.selection {
        UpstreamProxySelection::None | UpstreamProxySelection::Bypassed => {
            UpstreamRouteVerdict::Direct
        }
        UpstreamProxySelection::Chained => match input.upstream_host_kind {
            EgressHostKind::Invalid | EgressHostKind::LinkLocalOrMetadata => {
                UpstreamRouteVerdict::DenyUpstreamSsrf
            }
            EgressHostKind::PrivateOrLoopback => match input.private_upstream_access {
                PrivateUpstreamAccess::Denied => UpstreamRouteVerdict::DenyUpstreamSsrf,
                PrivateUpstreamAccess::ExplicitlyAllowed => UpstreamRouteVerdict::ChainUpstream,
            },
            EgressHostKind::Public => UpstreamRouteVerdict::ChainUpstream,
        },
    }
}

// ---------------------------------------------------------------------------
// 4. Pure Arbitrary-Depth Checkpoint DAG & Safe GC FSM (INV-S4, INV-L2)
//    Mirrors `formal/lean/MaboxProofs/CheckpointDag.lean`
// ---------------------------------------------------------------------------

/// Pure state of an arbitrary-depth checkpoint lineage DAG and its live pins.
///
/// Every edge `child -> Some(parent)` satisfies strict well-foundedness
/// (`parent < child`) so cycles are structurally impossible and ancestor
/// induction holds for arbitrary chain depths `k >= 0`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct CheckpointDagState {
    /// Map of existing `checkpoint_id -> optional parent_checkpoint_id`.
    pub parents: BTreeMap<u32, Option<u32>>,
    /// Checkpoints directly pinned by live sandboxes or golden templates.
    pub live_pins: BTreeSet<u32>,
}

impl CheckpointDagState {
    /// Returns `true` iff `target` is reachable from `start` via `0..=nodes.len()`
    /// parent hops (`start == target` or `parent(start)` reaches `target`).
    #[must_use]
    pub fn reaches(&self, start: u32, target: u32) -> bool {
        let mut cur = start;
        let max_hops = self.parents.len();
        for _ in 0..=max_hops {
            if cur == target {
                return true;
            }
            match self.parents.get(&cur).copied().flatten() {
                Some(parent) => cur = parent,
                None => return false,
            }
        }
        false
    }

    /// Returns `true` iff ANY live pin can reach `checkpoint_id` through a
    /// parent chain of arbitrary depth.
    #[must_use]
    pub fn is_protected(&self, checkpoint_id: u32) -> bool {
        self.live_pins
            .iter()
            .any(|&pin| self.reaches(pin, checkpoint_id))
    }

    /// Returns `true` iff `checkpoint_id` exists in the DAG, has no surviving
    /// child checkpoints depending on it, and is NOT reachable from any live
    /// sandbox or golden template pin (`INV-S4`).
    #[must_use]
    pub fn is_gc_eligible(&self, checkpoint_id: u32) -> bool {
        self.parents.contains_key(&checkpoint_id)
            && !self.is_protected(checkpoint_id)
            && !self.parents.values().any(|p| *p == Some(checkpoint_id))
    }

    /// Returns the complete set of all checkpoints currently protected by `live_pins`.
    #[must_use]
    pub fn reachable_from_live_pins(&self) -> BTreeSet<u32> {
        let mut protected = BTreeSet::new();
        for &pin in &self.live_pins {
            let mut cur = Some(pin);
            while let Some(node) = cur {
                if !protected.insert(node) {
                    break;
                }
                cur = self.parents.get(&node).copied().flatten();
            }
        }
        protected
    }
}

/// Inputs for the pure Checkpoint DAG GC state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum CheckpointDagEvent {
    /// Create a new checkpoint node (optional `parent` must already exist and satisfy `parent < id`).
    AddCheckpoint { id: u32, parent: Option<u32> },
    /// Pin an existing checkpoint to a live sandbox or golden template.
    Pin { id: u32 },
    /// Release a live pin.
    Unpin { id: u32 },
    /// Attempt to garbage-collect `id`.
    GarbageCollect { id: u32 },
}

/// Declarative effects emitted by [`CheckpointDagFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum CheckpointDagEffect {
    PersistNode { id: u32, parent: Option<u32> },
    DeleteStorageBlob { id: u32 },
}

/// Rejection errors for [`CheckpointDagFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum CheckpointDagError {
    DuplicateCheckpoint,
    MissingParent,
    NonMonotonicParentOrder,
    NotFound,
    ProtectedByLiveAncestorChain,
}

/// Pure Sans-I/O state machine for arbitrary-depth checkpoint DAG GC (`INV-S4`).
pub struct CheckpointDagFsm;

impl PureStateMachine for CheckpointDagFsm {
    type State = CheckpointDagState;
    type Event = CheckpointDagEvent;
    type Effect = CheckpointDagEffect;
    type Error = CheckpointDagError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            CheckpointDagEvent::AddCheckpoint { id, parent } => {
                if next.parents.contains_key(&id) {
                    return Err(CheckpointDagError::DuplicateCheckpoint);
                }
                if let Some(p) = parent {
                    if p >= id {
                        return Err(CheckpointDagError::NonMonotonicParentOrder);
                    }
                    if !next.parents.contains_key(&p) {
                        return Err(CheckpointDagError::MissingParent);
                    }
                }
                next.parents.insert(id, parent);
                effects.push(CheckpointDagEffect::PersistNode { id, parent });
            }
            CheckpointDagEvent::Pin { id } => {
                if !next.parents.contains_key(&id) {
                    return Err(CheckpointDagError::NotFound);
                }
                next.live_pins.insert(id);
            }
            CheckpointDagEvent::Unpin { id } => {
                next.live_pins.remove(&id);
            }
            CheckpointDagEvent::GarbageCollect { id } => {
                if !next.parents.contains_key(&id) {
                    return Err(CheckpointDagError::NotFound);
                }
                if !next.is_gc_eligible(id) {
                    return Err(CheckpointDagError::ProtectedByLiveAncestorChain);
                }
                next.parents.remove(&id);
                effects.push(CheckpointDagEffect::DeleteStorageBlob { id });
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // INV-S4a: Strict well-founded DAG order (parent < child) and every parent exists.
        for (&id, &parent) in &state.parents {
            if let Some(p) = parent {
                if p >= id {
                    return Err("INV-S4: non-monotonic parent edge");
                }
                if !state.parents.contains_key(&p) {
                    return Err("INV-S4: checkpoint has dangling missing parent");
                }
            }
        }
        // INV-S4b: Every live pin must exist; because INV-S4a already establishes
        // strict well-foundedness (`parent < child`) and closure of `parents`,
        // existence of `pin` inductively guarantees its entire ancestor chain exists.
        for &pin in &state.live_pins {
            if !state.parents.contains_key(&pin) {
                return Err("INV-S4: live pin references missing checkpoint");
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
    fn exhaustive_bfs_checkpoint_dag_gc_preserves_ancestors() {
        let initial = CheckpointDagState::default();
        let events = vec![
            CheckpointDagEvent::AddCheckpoint {
                id: 1,
                parent: None,
            },
            CheckpointDagEvent::AddCheckpoint {
                id: 2,
                parent: Some(1),
            },
            CheckpointDagEvent::AddCheckpoint {
                id: 3,
                parent: Some(2),
            },
            CheckpointDagEvent::AddCheckpoint {
                id: 4,
                parent: Some(1),
            },
            CheckpointDagEvent::Pin { id: 1 },
            CheckpointDagEvent::Pin { id: 2 },
            CheckpointDagEvent::Pin { id: 3 },
            CheckpointDagEvent::Pin { id: 4 },
            CheckpointDagEvent::Unpin { id: 1 },
            CheckpointDagEvent::Unpin { id: 2 },
            CheckpointDagEvent::Unpin { id: 3 },
            CheckpointDagEvent::Unpin { id: 4 },
            CheckpointDagEvent::GarbageCollect { id: 1 },
            CheckpointDagEvent::GarbageCollect { id: 2 },
            CheckpointDagEvent::GarbageCollect { id: 3 },
            CheckpointDagEvent::GarbageCollect { id: 4 },
        ];
        let stats = bfs_verify::<CheckpointDagFsm, _>(initial, |_| events.clone(), 10_000)
            .expect("CheckpointDagFsm must satisfy INV-S4 across every reachable DAG state");
        assert!(!stats.truncated);
        assert!(stats.states_explored >= 20);
        assert!(stats.transitions_checked >= 200);
    }

    #[test]
    fn auth_policy_enforces_non_interference_and_role_bounds() {
        assert_eq!(PolicyRole::ReadOnly.privilege_rank(), 0);
        assert_eq!(PolicyRole::Builder.privilege_rank(), 1);
        assert_eq!(PolicyRole::Tenant.privilege_rank(), 2);
        assert_eq!(PolicyRole::Admin.privilege_rank(), 3);

        let unauth = PolicyPrincipal {
            authenticated: false,
            role: PolicyRole::Admin,
            bound_tenant: None,
        };
        assert_eq!(
            evaluate_authorization(&unauth, PolicyAction::Read, Some("acme")),
            AuthDecision::Deny(AuthDenyReason::Unauthenticated)
        );

        let scoped_ro = PolicyPrincipal {
            authenticated: true,
            role: PolicyRole::ReadOnly,
            bound_tenant: Some("acme".to_owned()),
        };
        assert_eq!(
            evaluate_authorization(&scoped_ro, PolicyAction::Read, None),
            AuthDecision::Allow {
                effective_tenant: Some("acme".to_owned())
            }
        );
        assert_eq!(
            evaluate_authorization(&scoped_ro, PolicyAction::Read, Some("evil")),
            AuthDecision::Deny(AuthDenyReason::CrossTenantForbidden)
        );
        assert_eq!(
            evaluate_authorization(&scoped_ro, PolicyAction::MutateSandbox, Some("acme")),
            AuthDecision::Deny(AuthDenyReason::InsufficientRole)
        );

        let broken_non_admin = PolicyPrincipal {
            authenticated: true,
            role: PolicyRole::Tenant,
            bound_tenant: None,
        };
        assert_eq!(
            evaluate_authorization(&broken_non_admin, PolicyAction::Read, Some("acme")),
            AuthDecision::Deny(AuthDenyReason::MissingBoundTenant)
        );
    }

    #[test]
    fn isolation_match_covers_exact_bounds_and_lowest_tier_selection() {
        // Equal min == max succeeds under both AutoUpgrade and PinExact.
        assert_eq!(
            evaluate_isolation_match(
                IsolationClass::MicroVm,
                Some(IsolationClass::MicroVm),
                IsolationUpgradePolicy::AutoUpgrade,
                &[],
                &[IsolationClass::MicroVm],
                &[],
            ),
            Some(IsolationClass::MicroVm)
        );
        assert_eq!(
            evaluate_isolation_match(
                IsolationClass::Container,
                Some(IsolationClass::Container),
                IsolationUpgradePolicy::PinExact,
                &[],
                &[IsolationClass::Container],
                &[],
            ),
            Some(IsolationClass::Container)
        );
        // Inverted bounds or PinExact with max != min strictly fail closed.
        assert_eq!(
            evaluate_isolation_match(
                IsolationClass::MicroVm,
                Some(IsolationClass::Container),
                IsolationUpgradePolicy::AutoUpgrade,
                &[],
                &[IsolationClass::MicroVm],
                &[],
            ),
            None
        );
        assert_eq!(
            evaluate_isolation_match(
                IsolationClass::Container,
                Some(IsolationClass::MicroVm),
                IsolationUpgradePolicy::PinExact,
                &[],
                &[IsolationClass::Container],
                &[],
            ),
            None
        );
        // Selects the lowest qualifying tier regardless of input order.
        assert_eq!(
            evaluate_isolation_match(
                IsolationClass::Container,
                Some(IsolationClass::MicroVm),
                IsolationUpgradePolicy::AutoUpgrade,
                &[],
                &[IsolationClass::MicroVm, IsolationClass::UserKernel],
                &[],
            ),
            Some(IsolationClass::UserKernel)
        );
        assert_eq!(
            evaluate_isolation_match(
                IsolationClass::Container,
                Some(IsolationClass::MicroVm),
                IsolationUpgradePolicy::AutoUpgrade,
                &[],
                &[IsolationClass::UserKernel, IsolationClass::MicroVm],
                &[],
            ),
            Some(IsolationClass::UserKernel)
        );
    }

    #[test]
    fn egress_policy_enforces_ssrf_and_blocklist_precedence() {
        assert!(EgressVerdict::Allow.is_allowed());
        assert!(!EgressVerdict::DenyDefault.is_allowed());
        assert!(!EgressVerdict::DenySsrf.is_allowed());

        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: true,
                host_kind: EgressHostKind::Public,
                allow_private_ips: true,
                default_allow: true,
                matched_blocklist: false,
                matched_allowlist: true,
            }),
            EgressVerdict::DenyFenced
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::Invalid,
                allow_private_ips: true,
                default_allow: true,
                matched_blocklist: false,
                matched_allowlist: true,
            }),
            EgressVerdict::DenyInvalidHost
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::LinkLocalOrMetadata,
                allow_private_ips: true,
                default_allow: true,
                matched_blocklist: false,
                matched_allowlist: true,
            }),
            EgressVerdict::DenySsrf
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::PrivateOrLoopback,
                allow_private_ips: false,
                default_allow: true,
                matched_blocklist: false,
                matched_allowlist: true,
            }),
            EgressVerdict::DenySsrf
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::PrivateOrLoopback,
                allow_private_ips: true,
                default_allow: true,
                matched_blocklist: false,
                matched_allowlist: false,
            }),
            EgressVerdict::Allow
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::Public,
                allow_private_ips: false,
                default_allow: true,
                matched_blocklist: true,
                matched_allowlist: true,
            }),
            EgressVerdict::DenyBlockedHost
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::Public,
                allow_private_ips: false,
                default_allow: false,
                matched_blocklist: false,
                matched_allowlist: true,
            }),
            EgressVerdict::Allow
        );
        assert_eq!(
            evaluate_egress_decision(EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::Public,
                allow_private_ips: false,
                default_allow: false,
                matched_blocklist: false,
                matched_allowlist: false,
            }),
            EgressVerdict::DenyDefault
        );
    }

    #[test]
    fn upstream_route_decision_exhaustively_enforces_dual_layer_ssrf() {
        let host_kinds = [
            EgressHostKind::Public,
            EgressHostKind::PrivateOrLoopback,
            EgressHostKind::LinkLocalOrMetadata,
            EgressHostKind::Invalid,
        ];
        let selections = [
            UpstreamProxySelection::None,
            UpstreamProxySelection::Bypassed,
            UpstreamProxySelection::Chained,
        ];
        let private_accesses = [
            PrivateUpstreamAccess::Denied,
            PrivateUpstreamAccess::ExplicitlyAllowed,
        ];

        for fenced in [false, true] {
            for target_kind in host_kinds {
                for allow_private_ips in [false, true] {
                    for default_allow in [false, true] {
                        for matched_blocklist in [false, true] {
                            for matched_allowlist in [false, true] {
                                let target = EgressPolicyInput {
                                    egress_fenced: fenced,
                                    host_kind: target_kind,
                                    allow_private_ips,
                                    default_allow,
                                    matched_blocklist,
                                    matched_allowlist,
                                };
                                let expected_target = evaluate_egress_decision(target);
                                for selection in selections {
                                    for upstream_host_kind in host_kinds {
                                        for private_upstream_access in private_accesses {
                                            let verdict = evaluate_upstream_route_decision(
                                                UpstreamRouteInput {
                                                    target,
                                                    selection,
                                                    upstream_host_kind,
                                                    private_upstream_access,
                                                },
                                            );
                                            if !expected_target.is_allowed() {
                                                assert_eq!(
                                                    verdict,
                                                    UpstreamRouteVerdict::DenyTarget(
                                                        expected_target
                                                    ),
                                                    "target denial must dominate upstream routing"
                                                );
                                            } else if selection != UpstreamProxySelection::Chained {
                                                assert_eq!(verdict, UpstreamRouteVerdict::Direct);
                                            } else if matches!(
                                                upstream_host_kind,
                                                EgressHostKind::Invalid
                                                    | EgressHostKind::LinkLocalOrMetadata
                                            ) {
                                                assert_eq!(
                                                    verdict,
                                                    UpstreamRouteVerdict::DenyUpstreamSsrf,
                                                    "invalid or link-local/metadata upstream must ALWAYS be denied"
                                                );
                                            } else if upstream_host_kind
                                                == EgressHostKind::PrivateOrLoopback
                                                && private_upstream_access
                                                    == PrivateUpstreamAccess::Denied
                                            {
                                                assert_eq!(
                                                    verdict,
                                                    UpstreamRouteVerdict::DenyUpstreamSsrf,
                                                    "unapproved private upstream must fail closed"
                                                );
                                            } else {
                                                assert_eq!(
                                                    verdict,
                                                    UpstreamRouteVerdict::ChainUpstream
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn checkpoint_dag_queries_gc_and_anti_vacuity_invariants() {
        let s0 = CheckpointDagState::default();
        assert_eq!(s0.reachable_from_live_pins(), BTreeSet::new());
        assert_eq!(
            CheckpointDagFsm::step(&s0, &CheckpointDagEvent::GarbageCollect { id: 99 }),
            Err(CheckpointDagError::NotFound)
        );

        let s1 = CheckpointDagFsm::step(
            &s0,
            &CheckpointDagEvent::AddCheckpoint {
                id: 1,
                parent: None,
            },
        )
        .unwrap()
        .state;
        let s2 = CheckpointDagFsm::step(
            &s1,
            &CheckpointDagEvent::AddCheckpoint {
                id: 2,
                parent: Some(1),
            },
        )
        .unwrap()
        .state;
        let s3 = CheckpointDagFsm::step(
            &s2,
            &CheckpointDagEvent::AddCheckpoint {
                id: 3,
                parent: Some(2),
            },
        )
        .unwrap()
        .state;
        let pinned = CheckpointDagFsm::step(&s3, &CheckpointDagEvent::Pin { id: 3 })
            .unwrap()
            .state;

        assert!(pinned.reaches(3, 1));
        assert!(!pinned.reaches(1, 3));
        assert!(pinned.is_protected(1));
        assert!(pinned.is_protected(2));
        assert!(pinned.is_protected(3));
        assert!(!pinned.is_protected(4));
        assert_eq!(
            pinned.reachable_from_live_pins(),
            BTreeSet::from([1_u32, 2, 3])
        );
        assert!(!pinned.is_gc_eligible(1));
        assert!(!pinned.is_gc_eligible(3));

        // Unpin leaf 3: only 3 is GC-eligible; 2 is still blocked by child 3.
        let unpinned = CheckpointDagFsm::step(&pinned, &CheckpointDagEvent::Unpin { id: 3 })
            .unwrap()
            .state;
        assert!(!unpinned.is_protected(1));
        assert!(!unpinned.is_gc_eligible(2));
        assert!(unpinned.is_gc_eligible(3));
        assert!(!unpinned.is_gc_eligible(99));

        let gc3 = CheckpointDagFsm::step(&unpinned, &CheckpointDagEvent::GarbageCollect { id: 3 })
            .unwrap();
        assert_eq!(
            gc3.effects,
            vec![CheckpointDagEffect::DeleteStorageBlob { id: 3 }]
        );
        assert!(!gc3.state.parents.contains_key(&3));
        assert!(gc3.state.is_gc_eligible(2));

        // Anti-vacuity: check_invariants rejects corrupted states.
        let mut bad_order = CheckpointDagState::default();
        bad_order.parents.insert(1, Some(1));
        assert!(CheckpointDagFsm::check_invariants(&bad_order).is_err());

        let mut bad_dangling = CheckpointDagState::default();
        bad_dangling.parents.insert(2, Some(1));
        assert!(CheckpointDagFsm::check_invariants(&bad_dangling).is_err());

        let mut bad_pin = s1;
        bad_pin.live_pins.insert(99);
        assert!(CheckpointDagFsm::check_invariants(&bad_pin).is_err());
    }
}
