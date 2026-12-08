//! Portable wire types for tenant-scoped East-West private mesh networking
//! (Fly 6PN-style), internal split-horizon DNS (`*.internal`), and scoped
//! node endpoint synchronization (Issue #87).
//!
//! Shared across `mabox-control`, `mabox-node`, and `mabox-cli` with zero
//! extra crate dependencies and strict `#[serde(default)]` backward
//! compatibility.

use serde::{Deserialize, Serialize};

/// Internal DNS suffix served exclusively by the host-side split-horizon DNS
/// responder for sandboxes attached to a `PrivateNetwork`.
pub const PRIVATE_MESH_DNS_SUFFIX: &str = "internal";

const fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_true(val: &bool) -> bool {
    *val
}

/// Default intra-network L4 policy mode for a tenant-scoped `PrivateNetwork`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateNetworkPolicyMode {
    /// Zero-config default: all sandboxes and services attached to the same
    /// `network_id` can communicate freely over private TCP/UDP unless denied
    /// by an explicit rule in `intra_rules`.
    #[default]
    AllowAll,
    /// Zero-trust mode: intra-network TCP/UDP traffic is denied unless matched
    /// by an explicit `allow` rule in `intra_rules`.
    DenyByDefault,
}

impl PrivateNetworkPolicyMode {
    /// Returns the canonical snake-case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowAll => "allow_all",
            Self::DenyByDefault => "deny_by_default",
        }
    }
}

/// Action taken when an intra-network L4 rule matches a flow.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateNetworkRuleAction {
    #[default]
    Allow,
    Deny,
}

/// Transport protocol matched by an intra-network L4 rule.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateMeshProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
}

/// Ordered L4 intra-network rule evaluated within a single `PrivateNetwork`
/// (first match wins).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PrivateNetworkL4Rule {
    #[serde(default)]
    pub action: PrivateNetworkRuleAction,
    #[serde(default)]
    pub protocol: PrivateMeshProtocol,
    /// Inclusive port range start (`0` with `port_end == 0` matches any port).
    #[serde(default)]
    pub port_start: u16,
    /// Inclusive port range end (`0` with `port_start == 0` matches any port).
    #[serde(default)]
    pub port_end: u16,
    /// Optional source sandbox/service DNS label (`None` or `"*"` matches any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    /// Optional destination sandbox/service DNS label (`None` or `"*"` matches any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_name: Option<String>,
}

/// Tenant-scoped East-West private mesh network resource (`PrivateNetwork`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrivateNetworkRecord {
    pub tenant: String,
    pub network_id: String,
    /// Optional branch or preview environment scope (e.g. `"pr-42"`, `"staging"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Allocated private IPv6 ULA `/48` prefix (Fly 6PN-style, e.g. `fdaa:1a2b:3c4d::/48`).
    pub ipv6_prefix: String,
    /// Allocated private IPv4 RFC 6598 CIDR (e.g. `100.64.16.0/20`) for dual-stack parity.
    pub ipv4_cidr: String,
    #[serde(default)]
    pub default_intra_policy: PrivateNetworkPolicyMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intra_rules: Vec<PrivateNetworkL4Rule>,
    /// Whether dialing a `Paused` internal TCP target triggers transparent auto-resume.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub auto_wake_paused: bool,
    /// Optional source `network_id` when created via preview network clone/fork.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloned_from_network_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// Request to create a tenant-scoped `PrivateNetwork`.
///
/// Zero-config by default: only `tenant` and `network_id` are required; IPv6
/// ULA `/48` and IPv4 RFC 6598 CIDRs are deterministically allocated without
/// collisions when omitted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreatePrivateNetworkRequest {
    pub tenant: String,
    pub network_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_cidr: Option<String>,
    #[serde(default)]
    pub default_intra_policy: PrivateNetworkPolicyMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intra_rules: Vec<PrivateNetworkL4Rule>,
    #[serde(default = "default_true")]
    pub auto_wake_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub now_unix_ms: u64,
}

/// Request to clone/fork an existing tenant `PrivateNetwork` into a fresh
/// isolated `target_network_id` (e.g. PR preview environment) with newly
/// allocated non-overlapping IPv6/IPv4 prefixes and inherited L4 policies.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClonePrivateNetworkRequest {
    pub tenant: String,
    pub source_network_id: String,
    pub target_network_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub now_unix_ms: u64,
}

/// Kind of member registered in a `PrivateNetwork` internal DNS directory.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateNetworkEndpointKind {
    #[default]
    Sandbox,
    Service,
}

/// Live lifecycle state of a `PrivateNetworkEndpoint`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateNetworkEndpointState {
    #[default]
    Running,
    Paused,
    Starting,
    Stopped,
}

/// One live internal DNS and private IP binding propagated to participating
/// worker nodes for a `PrivateNetwork`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrivateNetworkEndpoint {
    pub tenant: String,
    pub network_id: String,
    #[serde(default)]
    pub kind: PrivateNetworkEndpointKind,
    /// DNS label inside the network (e.g. `"db"`, `"api"`).
    pub dns_label: String,
    /// Fully qualified internal name (`<dns_label>.<network_id>.internal`).
    pub fqdn: String,
    /// Short network-local internal name (`<dns_label>.internal`).
    pub short_name: String,
    /// Deterministic private IPv6 ULA address inside `network.ipv6_prefix`.
    pub ipv6: String,
    /// Deterministic private IPv4 RFC 6598 address inside `network.ipv4_cidr`.
    pub ipv4: String,
    /// Assigned worker node hosting this sandbox/replica (if scheduled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<String>,
    /// Reachable encrypted mesh transport address (`host:port`) of `target_node_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_addr: Option<String>,
    /// Backing sandbox identifier.
    pub sandbox_id: String,
    /// Owning `ADR-014` service identifier when `kind == Service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Default target service port when `kind == Service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    /// Monotonic runtime generation of `sandbox_id` (stale-generation fencing).
    #[serde(default)]
    pub generation: u64,
    /// Monotonic fence token of `sandbox_id`.
    #[serde(default)]
    pub fence_token: u64,
    #[serde(default)]
    pub state: PrivateNetworkEndpointState,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub auto_wake_enabled: bool,
}

/// Scoped private network routing snapshot pushed to a worker node on poll /
/// heartbeat sync strictly for networks that have at least one active sandbox
/// on that worker node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodePrivateNetworkSync {
    pub network: PrivateNetworkRecord,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<PrivateNetworkEndpoint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_network_record_round_trips_with_defaults() {
        let json = r#"{
            "tenant": "acme",
            "network_id": "prod",
            "ipv6_prefix": "fdaa:1234:5678::/48",
            "ipv4_cidr": "100.64.16.0/20",
            "created_at_unix_ms": 1000,
            "updated_at_unix_ms": 1000
        }"#;
        let rec: PrivateNetworkRecord = serde_json::from_str(json).expect("decode");
        assert_eq!(rec.default_intra_policy, PrivateNetworkPolicyMode::AllowAll);
        assert!(rec.auto_wake_paused);
        assert_eq!(rec.intra_rules.len(), 0);
        assert_eq!(rec.environment, None);
        let reencoded = serde_json::to_string(&rec).expect("encode");
        let decoded: PrivateNetworkRecord = serde_json::from_str(&reencoded).expect("redecode");
        assert_eq!(decoded, rec);
    }
}
