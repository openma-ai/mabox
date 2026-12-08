//! Pure Sans-I/O East-West Private Mesh Isolation, Split-Horizon DNS &
//! L4 Policy Lifecycle FSM (`INV-SEC1`, `INV-SEC4`, `INV-SEC7`, Issue #87).
//!
//! Directly delegated by:
//! - `crates/mabox-control/src/networks.rs` (tenant-scoped private network
//!   prefix validation, clone isolation, and endpoint authorization)
//! - `crates/mabox-proxy/src/private_mesh.rs` (host-side split-horizon DNS
//!   responder, same-host fast path, cross-host authenticated tunnel
//!   verification, and immediate fence/teardown)
//! - `crates/mabox-node/src/tap_network.rs` (anti-spoofing, IMDS/RFC1918
//!   host-block, and constant-IP snapshot-safe L3/L4 validation)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure, `std::net`-free IPv4 / IPv6 address representation for Sans-I/O
/// verification inside the FVDD core.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureMeshIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// L4 transport protocol evaluated by intra-network mesh policy rules.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PureMeshProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
}

/// Action taken when an intra-network L4 rule matches a flow.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PureMeshRuleAction {
    #[default]
    Allow,
    Deny,
}

/// Default intra-network L4 policy mode for a `PrivateNetwork`.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PureMeshDefaultPolicy {
    /// Zero-config default: all members attached to the same `network_id` may
    /// communicate over TCP/UDP unless explicitly denied by an L4 rule.
    #[default]
    AllowAll,
    /// Zero-trust mode: intra-network flows are denied unless matched by an
    /// explicit `Allow` L4 rule.
    DenyByDefault,
}

/// Lifecycle phase of an endpoint attached to a private mesh network.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PureMeshEndpointPhase {
    #[default]
    Running,
    Paused,
    Starting,
    Fenced,
    Stopped,
}

/// Pure intra-network L4 rule evaluated in order (first match wins).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PureMeshL4Rule {
    pub action: PureMeshRuleAction,
    pub protocol: PureMeshProtocol,
    /// Inclusive port range start (`0` with `port_end == 0` matches any port).
    pub port_start: u16,
    /// Inclusive port range end (`0` with `port_start == 0` matches any port).
    pub port_end: u16,
    /// Optional source sandbox/service DNS label (`None` or `Some("*")` matches any).
    pub from_name: Option<String>,
    /// Optional destination sandbox/service DNS label (`None` or `Some("*")` matches any).
    pub to_name: Option<String>,
}

impl PureMeshL4Rule {
    /// Returns `true` when this rule matches `(protocol, dst_port, src_name, dst_name)`.
    #[must_use]
    pub fn matches(
        &self,
        protocol: PureMeshProtocol,
        dst_port: u16,
        src_name: &str,
        dst_name: &str,
    ) -> bool {
        let proto_ok = match self.protocol {
            PureMeshProtocol::Any => true,
            expected => expected == protocol,
        };
        if !proto_ok {
            return false;
        }
        let port_ok = if self.port_start == 0 && self.port_end == 0 {
            true
        } else {
            dst_port >= self.port_start && dst_port <= self.port_end
        };
        if !port_ok {
            return false;
        }
        let from_ok = match self.from_name.as_deref() {
            None | Some("" | "*") => true,
            Some(expected) => expected.eq_ignore_ascii_case(src_name),
        };
        if !from_ok {
            return false;
        }
        match self.to_name.as_deref() {
            None | Some("" | "*") => true,
            Some(expected) => expected.eq_ignore_ascii_case(dst_name),
        }
    }
}

/// Deterministic fail-closed denial reasons for DNS and L4 mesh evaluations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshDenyReason {
    CallerNotAttached,
    CallerFenced,
    SourceSpoofed,
    HostOrMetadataBlocked,
    InvalidDestinationPrefix,
    CrossTenantDenied,
    CrossNetworkDenied,
    StaleGenerationFenced,
    TargetFenced,
    TargetPaused,
    TargetStopped,
    L4PolicyDenied,
}

/// Outcome of pure split-horizon `*.internal` DNS query evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum MeshDnsDecision {
    /// Target is `Running` in the same `(tenant, network_id)`.
    ResolveDirect,
    /// Target is `Paused` in the same `(tenant, network_id)` with auto-wake enabled.
    ResolveAutoWake,
    /// Query fails closed with `NXDOMAIN` (zero cross-tenant/cross-network leakage).
    NxDomain(MeshDenyReason),
}

/// Outcome of pure East-West L4 flow admission evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum MeshFlowDecision {
    /// Forward immediately to the live target endpoint.
    AllowDirect,
    /// Target is `Paused` with TCP auto-wake enabled; trigger resume and hold handshake.
    AllowAutoWake,
    /// Reject fail-closed without delivering any packets to the destination.
    Deny(MeshDenyReason),
}

/// Returns `true` if `ip` lies in any forbidden host, loopback, link-local,
/// cloud IMDS (`169.254.169.254` / `169.254.0.0/16`), host RFC1918
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 link-local
/// (`fe80::/10`), multicast, IPv4-mapped IPv6 (`::ffff:0:0/96`), or NAT64
/// (`64:ff9b::/96`) range (`INV-SEC4`, `INV-SEC7`).
#[must_use]
pub const fn is_mesh_blocked_host_or_metadata_ip(ip: PureMeshIp) -> bool {
    match ip {
        PureMeshIp::V4(o) => {
            // 0.0.0.0/8 (unspecified)
            o[0] == 0
                // 10.0.0.0/8 (host RFC1918)
                || o[0] == 10
                // 127.0.0.0/8 (loopback)
                || o[0] == 127
                // 169.254.0.0/16 (link-local & cloud IMDS 169.254.169.254)
                || (o[0] == 169 && o[1] == 254)
                // 172.16.0.0/12 (host RFC1918)
                || (o[0] == 172 && (o[1] & 0xf0) == 16)
                // 192.168.0.0/16 (host RFC1918)
                || (o[0] == 192 && o[1] == 168)
                // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
                || o[0] >= 224
        }
        PureMeshIp::V6(o) => {
            let v = u128::from_be_bytes(o);
            // ::/128 (unspecified) or ::1/128 (loopback)
            if v == 0 || v == 1 {
                return true;
            }
            // ::ffff:0:0/96 (IPv4-mapped IPv6 smuggling)
            if (v >> 32) == 0xffff {
                return true;
            }
            // 64:ff9b::/96 (NAT64 well-known prefix)
            if (v >> 32) == 0x0064_ff9b_0000_0000_0000_0000 {
                return true;
            }
            // fe80::/10 (IPv6 link-local)
            if o[0] == 0xfe && (o[1] & 0xc0) == 0x80 {
                return true;
            }
            // ff00::/8 (multicast)
            o[0] == 0xff
        }
    }
}

/// Returns `true` when `ip` is strictly inside the RFC 6598 private mesh
/// IPv4 space (`100.64.0.0/10`) and not host/IMDS/RFC1918-blocked.
#[must_use]
pub const fn is_valid_mesh_ipv4_address(ip: [u8; 4]) -> bool {
    ip[0] == 100 && (ip[1] & 0xc0) == 64 && !is_mesh_blocked_host_or_metadata_ip(PureMeshIp::V4(ip))
}

/// Returns `true` when `ip` is strictly inside Fly 6PN-style IPv6 ULA space
/// (`fc00::/7`, specifically `fd00::/8` local ULA) and not host/link-local blocked.
#[must_use]
pub const fn is_valid_mesh_ipv6_ula_address(ip: [u8; 16]) -> bool {
    ip[0] == 0xfd && !is_mesh_blocked_host_or_metadata_ip(PureMeshIp::V6(ip))
}

/// Returns `true` when `ip` falls inside the network prefix `(prefix_net, prefix_len)`.
#[must_use]
pub const fn is_ip_in_mesh_prefix(ip: PureMeshIp, prefix_net: PureMeshIp, prefix_len: u8) -> bool {
    match (ip, prefix_net) {
        (PureMeshIp::V4(a), PureMeshIp::V4(net)) => {
            if prefix_len == 0 || prefix_len > 32 {
                return false;
            }
            let mask = u32::MAX << (32 - prefix_len as u32);
            (u32::from_be_bytes(a) & mask) == (u32::from_be_bytes(net) & mask)
        }
        (PureMeshIp::V6(a), PureMeshIp::V6(net)) => {
            if prefix_len == 0 || prefix_len > 128 {
                return false;
            }
            let mask = u128::MAX << (128 - prefix_len as u32);
            (u128::from_be_bytes(a) & mask) == (u128::from_be_bytes(net) & mask)
        }
        _ => false,
    }
}

/// Input parameters for pure split-horizon DNS authorization (`*.internal`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshDnsQueryContext<'a> {
    pub caller_tenant: &'a str,
    pub caller_network_id: Option<&'a str>,
    pub caller_phase: PureMeshEndpointPhase,
    /// Explicit network segment from `<name>.<network>.internal`, or `None` for
    /// short `<name>.internal` (implicitly scoped to `caller_network_id`).
    pub requested_network_id: Option<&'a str>,
    pub target_tenant: &'a str,
    pub target_network_id: &'a str,
    pub target_phase: PureMeshEndpointPhase,
    pub auto_wake_enabled: bool,
}

/// Authoritative pure split-horizon DNS isolation evaluator (`INV-SEC1`, `INV-SEC7`).
///
/// Guarantees:
/// - Air-gapped / detached callers (`caller_network_id == None`) ALWAYS receive `NXDOMAIN`.
/// - Fenced / paused / stopped callers ALWAYS receive `NXDOMAIN`.
/// - Any cross-tenant or cross-network query ALWAYS returns `NXDOMAIN` (zero existence oracle).
/// - Stopped / starting / fenced targets return `NXDOMAIN`; paused targets resolve
///   only when `auto_wake_enabled == true`.
#[must_use]
pub fn evaluate_mesh_dns_query(ctx: &MeshDnsQueryContext<'_>) -> MeshDnsDecision {
    let Some(caller_net) = ctx.caller_network_id.filter(|s| !s.is_empty()) else {
        return MeshDnsDecision::NxDomain(MeshDenyReason::CallerNotAttached);
    };
    if ctx.caller_tenant.is_empty() || ctx.target_tenant.is_empty() {
        return MeshDnsDecision::NxDomain(MeshDenyReason::CrossTenantDenied);
    }
    if ctx.caller_phase != PureMeshEndpointPhase::Running {
        return MeshDnsDecision::NxDomain(MeshDenyReason::CallerFenced);
    }
    if let Some(req_net) = ctx.requested_network_id
        && req_net != caller_net
    {
        return MeshDnsDecision::NxDomain(MeshDenyReason::CrossNetworkDenied);
    }
    if ctx.caller_tenant != ctx.target_tenant {
        return MeshDnsDecision::NxDomain(MeshDenyReason::CrossTenantDenied);
    }
    if caller_net != ctx.target_network_id {
        return MeshDnsDecision::NxDomain(MeshDenyReason::CrossNetworkDenied);
    }
    match ctx.target_phase {
        PureMeshEndpointPhase::Running => MeshDnsDecision::ResolveDirect,
        PureMeshEndpointPhase::Paused => {
            if ctx.auto_wake_enabled {
                MeshDnsDecision::ResolveAutoWake
            } else {
                MeshDnsDecision::NxDomain(MeshDenyReason::TargetPaused)
            }
        }
        PureMeshEndpointPhase::Fenced => MeshDnsDecision::NxDomain(MeshDenyReason::TargetFenced),
        PureMeshEndpointPhase::Starting | PureMeshEndpointPhase::Stopped => {
            MeshDnsDecision::NxDomain(MeshDenyReason::TargetStopped)
        }
    }
}

/// Input parameters for pure East-West L4 flow admission evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshFlowRequest<'a> {
    pub caller_tenant: &'a str,
    pub caller_network_id: Option<&'a str>,
    pub caller_phase: PureMeshEndpointPhase,
    pub caller_name: &'a str,
    pub packet_src_ip: PureMeshIp,
    pub expected_src_ip: PureMeshIp,
    pub dst_ip: PureMeshIp,
    pub caller_network_prefix: PureMeshIp,
    pub caller_network_prefix_len: u8,
    pub target_tenant: &'a str,
    pub target_network_id: &'a str,
    pub target_name: &'a str,
    pub target_phase: PureMeshEndpointPhase,
    pub claimed_target_generation: u64,
    pub live_target_generation: u64,
    pub protocol: PureMeshProtocol,
    pub dst_port: u16,
    pub default_policy: PureMeshDefaultPolicy,
    pub intra_rules: &'a [PureMeshL4Rule],
    pub auto_wake_enabled: bool,
}

/// Authoritative pure East-West L4 isolation, anti-spoofing, IMDS/RFC1918 block,
/// stale-generation fence, and intra-network policy evaluator (`INV-SEC1`,
/// `INV-SEC4`, `INV-SEC7`).
#[must_use]
pub fn evaluate_mesh_flow(req: &MeshFlowRequest<'_>) -> MeshFlowDecision {
    // 1. Caller must be attached to a private mesh network and live (not fenced).
    let Some(caller_net) = req.caller_network_id.filter(|s| !s.is_empty()) else {
        return MeshFlowDecision::Deny(MeshDenyReason::CallerNotAttached);
    };
    if req.caller_phase != PureMeshEndpointPhase::Running {
        return MeshFlowDecision::Deny(MeshDenyReason::CallerFenced);
    }

    // 2. Source IP anti-spoofing (protects against compromised L3 guest crafting packets).
    if req.packet_src_ip != req.expected_src_ip {
        return MeshFlowDecision::Deny(MeshDenyReason::SourceSpoofed);
    }

    // 3. Hard fail-closed block of IMDS (169.254.169.254 / 169.254.0.0/16),
    //    host RFC1918 (10/8, 172.16/12, 192.168/16), loopback, fe80::/10, and mapped v6.
    if is_mesh_blocked_host_or_metadata_ip(req.dst_ip) {
        return MeshFlowDecision::Deny(MeshDenyReason::HostOrMetadataBlocked);
    }

    // 4. Destination IP must lie strictly inside the caller's own allocated network prefix.
    if !is_ip_in_mesh_prefix(
        req.dst_ip,
        req.caller_network_prefix,
        req.caller_network_prefix_len,
    ) {
        return MeshFlowDecision::Deny(MeshDenyReason::InvalidDestinationPrefix);
    }

    // 5. Strict tenant & private network equality.
    if req.caller_tenant.is_empty()
        || req.target_tenant.is_empty()
        || req.caller_tenant != req.target_tenant
    {
        return MeshFlowDecision::Deny(MeshDenyReason::CrossTenantDenied);
    }
    if caller_net != req.target_network_id {
        return MeshFlowDecision::Deny(MeshDenyReason::CrossNetworkDenied);
    }

    // 6. Monotonic target generation fencing (prevents stale/recycled target injection).
    if req.live_target_generation == 0
        || req.claimed_target_generation != req.live_target_generation
    {
        return MeshFlowDecision::Deny(MeshDenyReason::StaleGenerationFenced);
    }

    // 7. Target lifecycle liveness / TCP auto-wake eligibility.
    let needs_wake = match req.target_phase {
        PureMeshEndpointPhase::Running => false,
        PureMeshEndpointPhase::Paused => {
            if req.auto_wake_enabled && req.protocol == PureMeshProtocol::Tcp {
                true
            } else {
                return MeshFlowDecision::Deny(MeshDenyReason::TargetPaused);
            }
        }
        PureMeshEndpointPhase::Fenced => {
            return MeshFlowDecision::Deny(MeshDenyReason::TargetFenced);
        }
        PureMeshEndpointPhase::Starting | PureMeshEndpointPhase::Stopped => {
            return MeshFlowDecision::Deny(MeshDenyReason::TargetStopped);
        }
    };

    // 8. Ordered L4 intra-network rules (first match wins), falling back to default policy.
    let mut matched_action: Option<PureMeshRuleAction> = None;
    for rule in req.intra_rules {
        if rule.matches(req.protocol, req.dst_port, req.caller_name, req.target_name) {
            matched_action = Some(rule.action);
            break;
        }
    }
    let allowed = match matched_action {
        Some(PureMeshRuleAction::Allow) => true,
        Some(PureMeshRuleAction::Deny) => false,
        None => req.default_policy == PureMeshDefaultPolicy::AllowAll,
    };
    if !allowed {
        return MeshFlowDecision::Deny(MeshDenyReason::L4PolicyDenied);
    }

    if needs_wake {
        MeshFlowDecision::AllowAutoWake
    } else {
        MeshFlowDecision::AllowDirect
    }
}

// ---------------------------------------------------------------------------
// Bounded Pure State Machine (`MeshIsolationFsm`) for Exhaustive BFS Checking
// ---------------------------------------------------------------------------

/// Compact pure network descriptor stored in [`MeshTopologyState`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PureMeshNetwork {
    pub network_id: u8,
    pub tenant_id: u8,
    /// Distinct `/20` RFC6598 block index inside `100.64.0.0/10` (`100.64.<prefix_slot>.0/24`).
    pub prefix_slot: u8,
    pub default_policy: PureMeshDefaultPolicy,
    /// Optional single allowed TCP port when `default_policy == DenyByDefault`.
    pub allowed_tcp_port: Option<u16>,
    pub auto_wake_enabled: bool,
}

impl PureMeshNetwork {
    /// Deterministic RFC6598 `/24` prefix base for this compact model network.
    #[must_use]
    pub const fn ipv4_prefix(&self) -> PureMeshIp {
        PureMeshIp::V4([100, 64, self.prefix_slot, 0])
    }
}

/// Compact endpoint state stored in [`MeshTopologyState`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PureMeshEndpoint {
    pub endpoint_id: u8,
    pub tenant_id: u8,
    pub network_id: u8,
    pub ip_host_octet: u8,
    pub generation: u64,
    pub phase: PureMeshEndpointPhase,
}

/// Active East-West flow tracked by [`MeshTopologyState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ActiveMeshFlow {
    pub flow_id: u8,
    pub src_endpoint: u8,
    pub dst_endpoint: u8,
    pub dst_generation: u64,
    pub protocol: PureMeshProtocol,
    pub dst_port: u16,
}

/// Canonical, hashable, ordered state of the East-West private mesh topology.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MeshTopologyState {
    pub networks: BTreeMap<u8, PureMeshNetwork>,
    pub endpoints: BTreeMap<u8, PureMeshEndpoint>,
    pub active_flows: BTreeMap<u8, ActiveMeshFlow>,
}

impl MeshTopologyState {
    /// Verifies all East-West isolation, prefix-disjointness, generation-fence,
    /// and immediate-teardown invariants (`INV-SEC1`, `INV-SEC4`, `INV-SEC7`).
    ///
    /// # Errors
    ///
    /// Returns the static name of the first violated invariant.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        // 1. Every network prefix slot must be unique (clone/sibling prefix disjointness).
        let mut seen_slots = std::collections::BTreeSet::new();
        for net in self.networks.values() {
            if !seen_slots.insert(net.prefix_slot) {
                return Err("INV-SEC7: overlapping network prefix slots");
            }
            if !is_valid_mesh_ipv4_address([100, 64, net.prefix_slot, 2]) {
                return Err("INV-SEC7: network prefix outside RFC6598 mesh space");
            }
        }

        // 2. Every endpoint must reference an existing network of the exact same tenant
        //    and hold a positive generation.
        for ep in self.endpoints.values() {
            if ep.generation == 0 {
                return Err("INV-S1: endpoint generation must be >= 1");
            }
            let Some(net) = self.networks.get(&ep.network_id) else {
                return Err("INV-SEC7: endpoint attached to missing network");
            };
            if ep.tenant_id != net.tenant_id {
                return Err("INV-SEC1: cross-tenant endpoint attachment");
            }
        }

        // 3. Every active flow must obey strict tenant/network/liveness/generation/L4 invariants.
        for flow in self.active_flows.values() {
            let Some(src) = self.endpoints.get(&flow.src_endpoint) else {
                return Err("INV-SEC7: active flow references missing source endpoint");
            };
            let Some(dst) = self.endpoints.get(&flow.dst_endpoint) else {
                return Err("INV-SEC7: active flow references missing destination endpoint");
            };
            if src.tenant_id != dst.tenant_id {
                return Err("INV-SEC1: cross-tenant active East-West flow");
            }
            if src.network_id != dst.network_id {
                return Err("INV-SEC7: cross-network active East-West flow");
            }
            if src.phase != PureMeshEndpointPhase::Running
                || dst.phase != PureMeshEndpointPhase::Running
            {
                return Err("INV-SEC7: active flow survived pause/fence/destroy teardown");
            }
            if flow.dst_generation != dst.generation {
                return Err("INV-S1: active flow carries stale target generation");
            }
            let Some(net) = self.networks.get(&src.network_id) else {
                return Err("INV-SEC7: active flow network missing");
            };
            if net.default_policy == PureMeshDefaultPolicy::DenyByDefault
                && !(flow.protocol == PureMeshProtocol::Tcp
                    && net.allowed_tcp_port == Some(flow.dst_port))
            {
                return Err("INV-SEC7: active flow violates DenyByDefault L4 policy");
            }
        }
        Ok(())
    }
}

/// Pure input events driving [`MeshIsolationFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MeshFsmEvent {
    CreateNetwork {
        network_id: u8,
        tenant_id: u8,
        prefix_slot: u8,
        default_policy: PureMeshDefaultPolicy,
        allowed_tcp_port: Option<u16>,
        auto_wake_enabled: bool,
    },
    CloneNetwork {
        tenant_id: u8,
        source_network_id: u8,
        target_network_id: u8,
        target_prefix_slot: u8,
    },
    AttachEndpoint {
        endpoint_id: u8,
        tenant_id: u8,
        network_id: u8,
        ip_host_octet: u8,
    },
    OpenFlow {
        flow_id: u8,
        src_endpoint: u8,
        dst_endpoint: u8,
        claimed_dst_generation: u64,
        protocol: PureMeshProtocol,
        dst_port: u16,
        spoofed_src: bool,
        dst_imds_or_rfc1918: bool,
    },
    CloseFlow {
        flow_id: u8,
    },
    PauseEndpoint {
        endpoint_id: u8,
    },
    ResumeEndpoint {
        endpoint_id: u8,
    },
    FenceEndpoint {
        endpoint_id: u8,
    },
    DestroyEndpoint {
        endpoint_id: u8,
    },
}

/// Declarative side-effects emitted by [`MeshIsolationFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MeshFsmEffect {
    /// Admit and forward flow `flow_id` immediately.
    ForwardFlow { flow_id: u8 },
    /// Trigger auto-wake for paused target `dst_endpoint` before admitting TCP flow.
    TriggerAutoWake { flow_id: u8, dst_endpoint: u8 },
    /// Immediately sever all active East-West flows touching `endpoint_id`.
    SeverEndpointFlows {
        endpoint_id: u8,
        severed_count: usize,
    },
}

/// Deterministic error returned when [`MeshIsolationFsm::step`] rejects an event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MeshFsmError {
    NetworkAlreadyExists,
    NetworkNotFound,
    PrefixSlotInUse,
    EndpointAlreadyExists,
    EndpointNotFound,
    FlowAlreadyExists,
    FlowNotFound,
    InvalidStateTransition,
    Denied(MeshDenyReason),
}

/// Pure Sans-I/O state machine governing tenant-scoped East-West private mesh
/// isolation, clone network separation, generation fencing, and immediate
/// lifecycle teardown.
pub struct MeshIsolationFsm;

impl PureStateMachine for MeshIsolationFsm {
    type State = MeshTopologyState;
    type Event = MeshFsmEvent;
    type Effect = MeshFsmEffect;
    type Error = MeshFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            MeshFsmEvent::CreateNetwork {
                network_id,
                tenant_id,
                prefix_slot,
                default_policy,
                allowed_tcp_port,
                auto_wake_enabled,
            } => {
                if next.networks.contains_key(&network_id) {
                    return Err(MeshFsmError::NetworkAlreadyExists);
                }
                if next.networks.values().any(|n| n.prefix_slot == prefix_slot) {
                    return Err(MeshFsmError::PrefixSlotInUse);
                }
                next.networks.insert(
                    network_id,
                    PureMeshNetwork {
                        network_id,
                        tenant_id,
                        prefix_slot,
                        default_policy,
                        allowed_tcp_port,
                        auto_wake_enabled,
                    },
                );
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            MeshFsmEvent::CloneNetwork {
                tenant_id,
                source_network_id,
                target_network_id,
                target_prefix_slot,
            } => {
                let Some(src_net) = next.networks.get(&source_network_id).cloned() else {
                    return Err(MeshFsmError::NetworkNotFound);
                };
                if src_net.tenant_id != tenant_id {
                    return Err(MeshFsmError::Denied(MeshDenyReason::CrossTenantDenied));
                }
                if next.networks.contains_key(&target_network_id) {
                    return Err(MeshFsmError::NetworkAlreadyExists);
                }
                if next
                    .networks
                    .values()
                    .any(|n| n.prefix_slot == target_prefix_slot)
                {
                    return Err(MeshFsmError::PrefixSlotInUse);
                }
                next.networks.insert(
                    target_network_id,
                    PureMeshNetwork {
                        network_id: target_network_id,
                        tenant_id,
                        prefix_slot: target_prefix_slot,
                        default_policy: src_net.default_policy,
                        allowed_tcp_port: src_net.allowed_tcp_port,
                        auto_wake_enabled: src_net.auto_wake_enabled,
                    },
                );
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            MeshFsmEvent::AttachEndpoint {
                endpoint_id,
                tenant_id,
                network_id,
                ip_host_octet,
            } => {
                if next.endpoints.contains_key(&endpoint_id) {
                    return Err(MeshFsmError::EndpointAlreadyExists);
                }
                let Some(network) = next.networks.get(&network_id) else {
                    return Err(MeshFsmError::NetworkNotFound);
                };
                if network.tenant_id != tenant_id {
                    return Err(MeshFsmError::Denied(MeshDenyReason::CrossTenantDenied));
                }
                let host_octet = ip_host_octet.clamp(2, 254);
                next.endpoints.insert(
                    endpoint_id,
                    PureMeshEndpoint {
                        endpoint_id,
                        tenant_id,
                        network_id,
                        ip_host_octet: host_octet,
                        generation: 1,
                        phase: PureMeshEndpointPhase::Running,
                    },
                );
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            MeshFsmEvent::OpenFlow {
                flow_id,
                src_endpoint,
                dst_endpoint,
                claimed_dst_generation,
                protocol,
                dst_port,
                spoofed_src,
                dst_imds_or_rfc1918,
            } => {
                if next.active_flows.contains_key(&flow_id) {
                    return Err(MeshFsmError::FlowAlreadyExists);
                }
                let Some(src) = next.endpoints.get(&src_endpoint).cloned() else {
                    return Err(MeshFsmError::EndpointNotFound);
                };
                let Some(dst) = next.endpoints.get(&dst_endpoint).cloned() else {
                    return Err(MeshFsmError::EndpointNotFound);
                };
                let Some(src_net) = next.networks.get(&src.network_id).cloned() else {
                    return Err(MeshFsmError::NetworkNotFound);
                };
                let Some(dst_net) = next.networks.get(&dst.network_id).cloned() else {
                    return Err(MeshFsmError::NetworkNotFound);
                };

                let expected_src_ip =
                    PureMeshIp::V4([100, 64, src_net.prefix_slot, src.ip_host_octet]);
                let packet_src_ip = if spoofed_src {
                    PureMeshIp::V4([
                        100,
                        64,
                        src_net.prefix_slot,
                        src.ip_host_octet.wrapping_add(1),
                    ])
                } else {
                    expected_src_ip
                };
                let dst_ip = if dst_imds_or_rfc1918 {
                    PureMeshIp::V4([169, 254, 169, 254])
                } else {
                    PureMeshIp::V4([100, 64, dst_net.prefix_slot, dst.ip_host_octet])
                };

                let rules: Vec<PureMeshL4Rule> = match src_net.allowed_tcp_port {
                    Some(port) => vec![PureMeshL4Rule {
                        action: PureMeshRuleAction::Allow,
                        protocol: PureMeshProtocol::Tcp,
                        port_start: port,
                        port_end: port,
                        from_name: None,
                        to_name: None,
                    }],
                    None => Vec::new(),
                };
                let src_t = format!("t{}", src.tenant_id);
                let dst_t = format!("t{}", dst.tenant_id);
                let src_n = format!("n{}", src.network_id);
                let dst_n = format!("n{}", dst.network_id);
                let decision = evaluate_mesh_flow(&MeshFlowRequest {
                    caller_tenant: &src_t,
                    caller_network_id: Some(&src_n),
                    caller_phase: src.phase,
                    caller_name: "src",
                    packet_src_ip,
                    expected_src_ip,
                    dst_ip,
                    caller_network_prefix: src_net.ipv4_prefix(),
                    caller_network_prefix_len: 24,
                    target_tenant: &dst_t,
                    target_network_id: &dst_n,
                    target_name: "dst",
                    target_phase: dst.phase,
                    claimed_target_generation: claimed_dst_generation,
                    live_target_generation: dst.generation,
                    protocol,
                    dst_port,
                    default_policy: src_net.default_policy,
                    intra_rules: &rules,
                    auto_wake_enabled: src_net.auto_wake_enabled,
                });

                match decision {
                    MeshFlowDecision::AllowDirect => {
                        next.active_flows.insert(
                            flow_id,
                            ActiveMeshFlow {
                                flow_id,
                                src_endpoint,
                                dst_endpoint,
                                dst_generation: dst.generation,
                                protocol,
                                dst_port,
                            },
                        );
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![MeshFsmEffect::ForwardFlow { flow_id }],
                        })
                    }
                    MeshFlowDecision::AllowAutoWake => {
                        // Hold TCP handshake until target resumes (do not insert active flow yet).
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![MeshFsmEffect::TriggerAutoWake {
                                flow_id,
                                dst_endpoint,
                            }],
                        })
                    }
                    MeshFlowDecision::Deny(reason) => Err(MeshFsmError::Denied(reason)),
                }
            }
            MeshFsmEvent::CloseFlow { flow_id } => {
                if next.active_flows.remove(&flow_id).is_none() {
                    return Err(MeshFsmError::FlowNotFound);
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            MeshFsmEvent::PauseEndpoint { endpoint_id } => {
                let Some(ep) = next.endpoints.get_mut(&endpoint_id) else {
                    return Err(MeshFsmError::EndpointNotFound);
                };
                if ep.phase != PureMeshEndpointPhase::Running {
                    return Err(MeshFsmError::InvalidStateTransition);
                }
                ep.phase = PureMeshEndpointPhase::Paused;
                let severed = sever_flows_for_endpoint(&mut next.active_flows, endpoint_id);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![MeshFsmEffect::SeverEndpointFlows {
                        endpoint_id,
                        severed_count: severed,
                    }],
                })
            }
            MeshFsmEvent::ResumeEndpoint { endpoint_id } => {
                let Some(ep) = next.endpoints.get_mut(&endpoint_id) else {
                    return Err(MeshFsmError::EndpointNotFound);
                };
                if ep.phase != PureMeshEndpointPhase::Paused {
                    return Err(MeshFsmError::InvalidStateTransition);
                }
                ep.phase = PureMeshEndpointPhase::Running;
                ep.generation = ep.generation.saturating_add(1);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            MeshFsmEvent::FenceEndpoint { endpoint_id } => {
                let Some(ep) = next.endpoints.get_mut(&endpoint_id) else {
                    return Err(MeshFsmError::EndpointNotFound);
                };
                if ep.phase == PureMeshEndpointPhase::Stopped {
                    return Err(MeshFsmError::InvalidStateTransition);
                }
                ep.phase = PureMeshEndpointPhase::Fenced;
                let severed = sever_flows_for_endpoint(&mut next.active_flows, endpoint_id);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![MeshFsmEffect::SeverEndpointFlows {
                        endpoint_id,
                        severed_count: severed,
                    }],
                })
            }
            MeshFsmEvent::DestroyEndpoint { endpoint_id } => {
                let Some(ep) = next.endpoints.get_mut(&endpoint_id) else {
                    return Err(MeshFsmError::EndpointNotFound);
                };
                ep.phase = PureMeshEndpointPhase::Stopped;
                let severed = sever_flows_for_endpoint(&mut next.active_flows, endpoint_id);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![MeshFsmEffect::SeverEndpointFlows {
                        endpoint_id,
                        severed_count: severed,
                    }],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

fn sever_flows_for_endpoint(
    active_flows: &mut BTreeMap<u8, ActiveMeshFlow>,
    endpoint_id: u8,
) -> usize {
    let before = active_flows.len();
    active_flows.retain(|_, f| f.src_endpoint != endpoint_id && f.dst_endpoint != endpoint_id);
    before.saturating_sub(active_flows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn blocks_imds_rfc1918_loopback_and_v6_link_local() {
        let blocked = [
            PureMeshIp::V4([169, 254, 169, 254]),
            PureMeshIp::V4([169, 254, 0, 21]),
            PureMeshIp::V4([10, 0, 0, 1]),
            PureMeshIp::V4([172, 16, 0, 1]),
            PureMeshIp::V4([172, 31, 255, 254]),
            PureMeshIp::V4([192, 168, 1, 1]),
            PureMeshIp::V4([127, 0, 0, 1]),
            PureMeshIp::V4([0, 0, 0, 0]),
            PureMeshIp::V4([224, 0, 0, 1]),
            PureMeshIp::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            PureMeshIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            PureMeshIp::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254]),
            PureMeshIp::V6([
                0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254,
            ]),
        ];
        for ip in blocked {
            assert!(
                is_mesh_blocked_host_or_metadata_ip(ip),
                "expected {ip:?} to be blocked"
            );
        }

        assert!(is_valid_mesh_ipv4_address([100, 64, 1, 2]));
        assert!(is_valid_mesh_ipv4_address([100, 127, 255, 254]));
        assert!(!is_valid_mesh_ipv4_address([10, 0, 0, 1]));
        assert!(!is_valid_mesh_ipv4_address([169, 254, 169, 254]));

        let ula = [
            0xfd, 0xaa, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        assert!(is_valid_mesh_ipv6_ula_address(ula));
        assert!(!is_valid_mesh_ipv6_ula_address([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        ]));
    }

    #[test]
    fn split_horizon_dns_enforces_tenant_and_network_isolation() {
        let base = MeshDnsQueryContext {
            caller_tenant: "tenant-a",
            caller_network_id: Some("net-a"),
            caller_phase: PureMeshEndpointPhase::Running,
            requested_network_id: None,
            target_tenant: "tenant-a",
            target_network_id: "net-a",
            target_phase: PureMeshEndpointPhase::Running,
            auto_wake_enabled: true,
        };
        assert_eq!(
            evaluate_mesh_dns_query(&base),
            MeshDnsDecision::ResolveDirect
        );

        // Air-gapped caller always gets NXDOMAIN.
        let mut detached = base.clone();
        detached.caller_network_id = None;
        assert_eq!(
            evaluate_mesh_dns_query(&detached),
            MeshDnsDecision::NxDomain(MeshDenyReason::CallerNotAttached)
        );

        // Cross-tenant always gets NXDOMAIN.
        let mut cross_tenant = base.clone();
        cross_tenant.target_tenant = "tenant-b";
        assert_eq!(
            evaluate_mesh_dns_query(&cross_tenant),
            MeshDnsDecision::NxDomain(MeshDenyReason::CrossTenantDenied)
        );

        // Cross-network always gets NXDOMAIN.
        let mut cross_net = base.clone();
        cross_net.requested_network_id = Some("net-b");
        assert_eq!(
            evaluate_mesh_dns_query(&cross_net),
            MeshDnsDecision::NxDomain(MeshDenyReason::CrossNetworkDenied)
        );

        // Paused target resolves only when auto-wake is enabled.
        let mut paused = base.clone();
        paused.target_phase = PureMeshEndpointPhase::Paused;
        assert_eq!(
            evaluate_mesh_dns_query(&paused),
            MeshDnsDecision::ResolveAutoWake
        );
        paused.auto_wake_enabled = false;
        assert_eq!(
            evaluate_mesh_dns_query(&paused),
            MeshDnsDecision::NxDomain(MeshDenyReason::TargetPaused)
        );
    }

    #[test]
    fn flow_evaluator_enforces_l4_rules_spoofing_generation_and_wake() {
        let rule_allow_pg = PureMeshL4Rule {
            action: PureMeshRuleAction::Allow,
            protocol: PureMeshProtocol::Tcp,
            port_start: 5432,
            port_end: 5432,
            from_name: Some("api".to_owned()),
            to_name: Some("db".to_owned()),
        };
        let rules = [rule_allow_pg];
        let base = MeshFlowRequest {
            caller_tenant: "acme",
            caller_network_id: Some("prod"),
            caller_phase: PureMeshEndpointPhase::Running,
            caller_name: "api",
            packet_src_ip: PureMeshIp::V4([100, 64, 1, 2]),
            expected_src_ip: PureMeshIp::V4([100, 64, 1, 2]),
            dst_ip: PureMeshIp::V4([100, 64, 1, 3]),
            caller_network_prefix: PureMeshIp::V4([100, 64, 1, 0]),
            caller_network_prefix_len: 24,
            target_tenant: "acme",
            target_network_id: "prod",
            target_name: "db",
            target_phase: PureMeshEndpointPhase::Running,
            claimed_target_generation: 2,
            live_target_generation: 2,
            protocol: PureMeshProtocol::Tcp,
            dst_port: 5432,
            default_policy: PureMeshDefaultPolicy::DenyByDefault,
            intra_rules: &rules,
            auto_wake_enabled: true,
        };
        assert_eq!(evaluate_mesh_flow(&base), MeshFlowDecision::AllowDirect);

        // Wrong port denied under DenyByDefault.
        let mut bad_port = base.clone();
        bad_port.dst_port = 6379;
        assert_eq!(
            evaluate_mesh_flow(&bad_port),
            MeshFlowDecision::Deny(MeshDenyReason::L4PolicyDenied)
        );

        // Spoofed source IP denied.
        let mut spoofed = base.clone();
        spoofed.packet_src_ip = PureMeshIp::V4([100, 64, 1, 99]);
        assert_eq!(
            evaluate_mesh_flow(&spoofed),
            MeshFlowDecision::Deny(MeshDenyReason::SourceSpoofed)
        );

        // IMDS destination denied even if prefix/rules were manipulated.
        let mut imds = base.clone();
        imds.dst_ip = PureMeshIp::V4([169, 254, 169, 254]);
        assert_eq!(
            evaluate_mesh_flow(&imds),
            MeshFlowDecision::Deny(MeshDenyReason::HostOrMetadataBlocked)
        );

        // Stale generation denied.
        let mut stale = base.clone();
        stale.claimed_target_generation = 1;
        assert_eq!(
            evaluate_mesh_flow(&stale),
            MeshFlowDecision::Deny(MeshDenyReason::StaleGenerationFenced)
        );

        // Paused target allows TCP auto-wake, rejects UDP.
        let mut paused = base.clone();
        paused.target_phase = PureMeshEndpointPhase::Paused;
        assert_eq!(evaluate_mesh_flow(&paused), MeshFlowDecision::AllowAutoWake);
        paused.protocol = PureMeshProtocol::Udp;
        assert_eq!(
            evaluate_mesh_flow(&paused),
            MeshFlowDecision::Deny(MeshDenyReason::TargetPaused)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_verifies_mesh_isolation_fencing_and_teardown() {
        let mut initial = MeshTopologyState::default();
        // Seed Tenant 1 (net 1: AllowAll, net 2: DenyByDefault port 5432) and Tenant 2 (net 3).
        initial = MeshIsolationFsm::step(
            &initial,
            &MeshFsmEvent::CreateNetwork {
                network_id: 1,
                tenant_id: 1,
                prefix_slot: 1,
                default_policy: PureMeshDefaultPolicy::AllowAll,
                allowed_tcp_port: None,
                auto_wake_enabled: true,
            },
        )
        .expect("net 1")
        .state;
        initial = MeshIsolationFsm::step(
            &initial,
            &MeshFsmEvent::CloneNetwork {
                tenant_id: 1,
                source_network_id: 1,
                target_network_id: 2,
                target_prefix_slot: 2,
            },
        )
        .expect("clone net 2")
        .state;
        initial = MeshIsolationFsm::step(
            &initial,
            &MeshFsmEvent::CreateNetwork {
                network_id: 3,
                tenant_id: 2,
                prefix_slot: 3,
                default_policy: PureMeshDefaultPolicy::DenyByDefault,
                allowed_tcp_port: Some(5432),
                auto_wake_enabled: true,
            },
        )
        .expect("net 3")
        .state;
        // Attach ep 1 & ep 2 to net 1 (tenant 1), ep 3 to cloned net 2 (tenant 1), ep 4 to net 3 (tenant 2).
        for (ep, t, n, oct) in [(1, 1, 1, 2), (2, 1, 1, 3), (3, 1, 2, 2), (4, 2, 3, 2)] {
            initial = MeshIsolationFsm::step(
                &initial,
                &MeshFsmEvent::AttachEndpoint {
                    endpoint_id: ep,
                    tenant_id: t,
                    network_id: n,
                    ip_host_octet: oct,
                },
            )
            .expect("attach")
            .state;
        }

        let report = bfs_verify::<MeshIsolationFsm, _>(
            initial,
            |state| {
                let ep2_gen = state.endpoints.get(&2).map_or(1, |e| e.generation);
                let mut actions = vec![
                    // Valid same-network TCP & UDP flows (current gen & stale gen)
                    MeshFsmEvent::OpenFlow {
                        flow_id: 1,
                        src_endpoint: 1,
                        dst_endpoint: 2,
                        claimed_dst_generation: ep2_gen,
                        protocol: PureMeshProtocol::Tcp,
                        dst_port: 5432,
                        spoofed_src: false,
                        dst_imds_or_rfc1918: false,
                    },
                    MeshFsmEvent::OpenFlow {
                        flow_id: 2,
                        src_endpoint: 1,
                        dst_endpoint: 2,
                        claimed_dst_generation: 1, // becomes stale after pause+resume!
                        protocol: PureMeshProtocol::Udp,
                        dst_port: 5353,
                        spoofed_src: false,
                        dst_imds_or_rfc1918: false,
                    },
                    // Adversarial cross-network (prod -> cloned preview)
                    MeshFsmEvent::OpenFlow {
                        flow_id: 3,
                        src_endpoint: 1,
                        dst_endpoint: 3,
                        claimed_dst_generation: 1,
                        protocol: PureMeshProtocol::Tcp,
                        dst_port: 5432,
                        spoofed_src: false,
                        dst_imds_or_rfc1918: false,
                    },
                    // Adversarial cross-tenant
                    MeshFsmEvent::OpenFlow {
                        flow_id: 4,
                        src_endpoint: 1,
                        dst_endpoint: 4,
                        claimed_dst_generation: 1,
                        protocol: PureMeshProtocol::Tcp,
                        dst_port: 5432,
                        spoofed_src: false,
                        dst_imds_or_rfc1918: false,
                    },
                    // Adversarial spoofed source IP & IMDS destination
                    MeshFsmEvent::OpenFlow {
                        flow_id: 5,
                        src_endpoint: 1,
                        dst_endpoint: 2,
                        claimed_dst_generation: ep2_gen,
                        protocol: PureMeshProtocol::Tcp,
                        dst_port: 80,
                        spoofed_src: true,
                        dst_imds_or_rfc1918: false,
                    },
                    MeshFsmEvent::OpenFlow {
                        flow_id: 6,
                        src_endpoint: 1,
                        dst_endpoint: 2,
                        claimed_dst_generation: ep2_gen,
                        protocol: PureMeshProtocol::Tcp,
                        dst_port: 80,
                        spoofed_src: false,
                        dst_imds_or_rfc1918: true,
                    },
                    // Lifecycle & teardown events (cap gen at 3 to keep BFS finite)
                    MeshFsmEvent::CloseFlow { flow_id: 1 },
                    MeshFsmEvent::CloseFlow { flow_id: 2 },
                    MeshFsmEvent::PauseEndpoint { endpoint_id: 2 },
                    MeshFsmEvent::FenceEndpoint { endpoint_id: 1 },
                    MeshFsmEvent::DestroyEndpoint { endpoint_id: 2 },
                ];
                if ep2_gen < 3 {
                    actions.push(MeshFsmEvent::ResumeEndpoint { endpoint_id: 2 });
                }
                actions
            },
            4_096,
        )
        .expect("MeshIsolationFsm BFS must satisfy all invariants");

        assert!(report.states_explored >= 12);
        assert!(report.rejected_transitions > 0);
        assert!(!report.truncated);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn anti_vacuity_detects_corrupted_cross_tenant_or_paused_flow_invariants() {
        let mut state = MeshTopologyState::default();
        state.networks.insert(
            1,
            PureMeshNetwork {
                network_id: 1,
                tenant_id: 1,
                prefix_slot: 1,
                default_policy: PureMeshDefaultPolicy::AllowAll,
                allowed_tcp_port: None,
                auto_wake_enabled: true,
            },
        );
        state.networks.insert(
            2,
            PureMeshNetwork {
                network_id: 2,
                tenant_id: 2,
                prefix_slot: 2,
                default_policy: PureMeshDefaultPolicy::AllowAll,
                allowed_tcp_port: None,
                auto_wake_enabled: true,
            },
        );
        state.endpoints.insert(
            1,
            PureMeshEndpoint {
                endpoint_id: 1,
                tenant_id: 1,
                network_id: 1,
                ip_host_octet: 2,
                generation: 1,
                phase: PureMeshEndpointPhase::Running,
            },
        );
        state.endpoints.insert(
            2,
            PureMeshEndpoint {
                endpoint_id: 2,
                tenant_id: 2,
                network_id: 2,
                ip_host_octet: 2,
                generation: 1,
                phase: PureMeshEndpointPhase::Running,
            },
        );
        state.active_flows.insert(
            1,
            ActiveMeshFlow {
                flow_id: 1,
                src_endpoint: 1,
                dst_endpoint: 2,
                dst_generation: 1,
                protocol: PureMeshProtocol::Tcp,
                dst_port: 5432,
            },
        );
        assert!(MeshIsolationFsm::check_invariants(&state).is_err());

        // Surviving flow on a paused endpoint must also fail check_invariants.
        let mut paused_state = MeshTopologyState::default();
        paused_state.networks.insert(
            1,
            PureMeshNetwork {
                network_id: 1,
                tenant_id: 1,
                prefix_slot: 1,
                default_policy: PureMeshDefaultPolicy::AllowAll,
                allowed_tcp_port: None,
                auto_wake_enabled: true,
            },
        );
        paused_state.endpoints.insert(
            1,
            PureMeshEndpoint {
                endpoint_id: 1,
                tenant_id: 1,
                network_id: 1,
                ip_host_octet: 2,
                generation: 1,
                phase: PureMeshEndpointPhase::Running,
            },
        );
        paused_state.endpoints.insert(
            2,
            PureMeshEndpoint {
                endpoint_id: 2,
                tenant_id: 1,
                network_id: 1,
                ip_host_octet: 3,
                generation: 1,
                phase: PureMeshEndpointPhase::Paused,
            },
        );
        paused_state.active_flows.insert(
            1,
            ActiveMeshFlow {
                flow_id: 1,
                src_endpoint: 1,
                dst_endpoint: 2,
                dst_generation: 1,
                protocol: PureMeshProtocol::Tcp,
                dst_port: 5432,
            },
        );
        assert!(MeshIsolationFsm::check_invariants(&paused_state).is_err());
    }
}
