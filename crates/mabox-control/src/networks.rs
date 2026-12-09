//! Tenant-scoped East-West private mesh network directory, deterministic
//! collision-free Fly 6PN-style IPv6 ULA / IPv4 RFC 6598 prefix allocation,
//! PR-preview network cloning, and worker-scoped endpoint projection (Issue #87).
//!
//! All four `ControlRepository` backends (`ControlPlane`/Memory/File,
//! `LsmStore`, `SqliteStore`, and `NormalizedPostgresStore`) share this single
//! implementation and delegate isolation & prefix checks to the pure FVDD
//! kernel (`mabox_core::fsm::mesh`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use mabox_core::fsm::mesh::{
    MeshDnsDecision, MeshDnsQueryContext, PureMeshEndpointPhase, PureMeshIp,
    evaluate_mesh_dns_query, is_mesh_blocked_host_or_metadata_ip, is_valid_mesh_ipv4_address,
    is_valid_mesh_ipv6_ula_address,
};
pub use mabox_protocol::mesh::{
    ClonePrivateNetworkRequest, CreatePrivateNetworkRequest, NodePrivateNetworkSync,
    PRIVATE_MESH_DNS_SUFFIX, PrivateMeshProtocol, PrivateNetworkEndpoint,
    PrivateNetworkEndpointKind, PrivateNetworkEndpointState, PrivateNetworkL4Rule,
    PrivateNetworkPolicyMode, PrivateNetworkRecord, PrivateNetworkRuleAction,
};
use openssl::sha::sha256;

use crate::{
    ControlError, PersistedNode, PersistedSandbox, ReplicaHealthState, SandboxStateWire,
    ServiceRecord, ServiceReplica, ServiceRevision,
};

/// Maximum number of L4 intra-network rules per `PrivateNetwork`.
pub const MAX_PRIVATE_NETWORK_L4_RULES: usize = 128;

/// Validates a DNS-safe private network identifier (`[a-z0-9-]`, 1..=63 chars).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `id` is not a valid DNS label.
pub fn validate_private_network_id(id: &str) -> Result<(), ControlError> {
    validate_dns_label(id, "network_id")
}

/// Validates a DNS-safe internal hostname label (`[a-z0-9-]`, 1..=63 chars).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `label` is invalid.
pub fn validate_private_dns_label(label: &str) -> Result<(), ControlError> {
    validate_dns_label(label, "private_dns_name")
}

fn validate_dns_label(label: &str, field: &str) -> Result<(), ControlError> {
    if label.is_empty() || label.len() > 63 {
        return Err(ControlError::InvalidSpec(format!(
            "{field} {label:?} must be 1..=63 characters"
        )));
    }
    let bytes = label.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(ControlError::InvalidSpec(format!(
            "{field} {label:?} must not start or end with '-'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ControlError::InvalidSpec(format!(
            "{field} {label:?} must contain only lowercase ASCII [a-z0-9-]"
        )));
    }
    Ok(())
}

/// Derives a valid lowercase DNS label (`1..=63` `[a-z0-9-]`) from an arbitrary
/// sandbox identifier.
#[must_use]
pub fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut last_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "sb".to_owned()
    } else {
        trimmed
    }
}

/// Validates and canonicalizes a Fly 6PN-style IPv6 ULA prefix (`fd00::/8`,
/// prefix length `/48..=/64`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if malformed, non-ULA, link-local, or
/// out of allowed prefix length bounds.
pub fn normalize_ipv6_ula_prefix(raw: &str) -> Result<String, ControlError> {
    let (addr_str, prefix_str) = raw.trim().split_once('/').ok_or_else(|| {
        ControlError::InvalidSpec(format!(
            "ipv6_prefix {raw:?} must be in CIDR notation (e.g. fdaa:1234:5678::/48)"
        ))
    })?;
    let addr: Ipv6Addr = addr_str.parse().map_err(|_| {
        ControlError::InvalidSpec(format!("invalid IPv6 address in ipv6_prefix {raw:?}"))
    })?;
    let prefix: u8 = prefix_str.parse().map_err(|_| {
        ControlError::InvalidSpec(format!("invalid prefix length in ipv6_prefix {raw:?}"))
    })?;
    if !(48..=64).contains(&prefix) {
        return Err(ControlError::InvalidSpec(format!(
            "ipv6_prefix {raw:?} prefix length /{prefix} must be between /48 and /64"
        )));
    }
    let mask = u128::MAX << (128 - u32::from(prefix));
    let network = Ipv6Addr::from(u128::from(addr) & mask);
    let octets = network.octets();
    if !is_valid_mesh_ipv6_ula_address(octets)
        || is_mesh_blocked_host_or_metadata_ip(PureMeshIp::V6(octets))
    {
        return Err(ControlError::InvalidSpec(format!(
            "ipv6_prefix {raw:?} must lie strictly within private IPv6 ULA fd00::/8"
        )));
    }
    Ok(format!("{network}/{prefix}"))
}

/// Validates and canonicalizes a private mesh IPv4 CIDR strictly within
/// RFC 6598 (`100.64.0.0/10`, prefix length `/16..=/28`).
///
/// Host RFC1918 (`10/8`, `172.16/12`, `192.168/16`), cloud IMDS
/// (`169.254.0.0/16`), and loopback (`127/8`) are unconditionally forbidden.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when outside `100.64.0.0/10` or malformed.
pub fn normalize_ipv4_mesh_cidr(raw: &str) -> Result<String, ControlError> {
    let (addr_str, prefix_str) = raw.trim().split_once('/').ok_or_else(|| {
        ControlError::InvalidSpec(format!(
            "ipv4_cidr {raw:?} must be in CIDR notation (e.g. 100.64.16.0/20)"
        ))
    })?;
    let addr: Ipv4Addr = addr_str.parse().map_err(|_| {
        ControlError::InvalidSpec(format!("invalid IPv4 address in ipv4_cidr {raw:?}"))
    })?;
    let prefix: u8 = prefix_str.parse().map_err(|_| {
        ControlError::InvalidSpec(format!("invalid prefix length in ipv4_cidr {raw:?}"))
    })?;
    if !(16..=28).contains(&prefix) {
        return Err(ControlError::InvalidSpec(format!(
            "ipv4_cidr {raw:?} prefix length /{prefix} must be between /16 and /28"
        )));
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    let octets = network.octets();
    if !is_valid_mesh_ipv4_address(octets)
        || is_mesh_blocked_host_or_metadata_ip(PureMeshIp::V4(octets))
    {
        return Err(ControlError::InvalidSpec(format!(
            "ipv4_cidr {raw:?} must lie strictly within RFC 6598 100.64.0.0/10 (host RFC1918 and IMDS are forbidden)"
        )));
    }
    Ok(format!("{network}/{prefix}"))
}

fn parse_v4_cidr_raw(cidr: &str) -> Option<(u32, u8)> {
    let (addr_str, prefix_str) = cidr.split_once('/')?;
    let addr: Ipv4Addr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix == 0 || prefix > 32 {
        return None;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    Some((u32::from(addr) & mask, prefix))
}

fn parse_v6_cidr_raw(cidr: &str) -> Option<(u128, u8)> {
    let (addr_str, prefix_str) = cidr.split_once('/')?;
    let addr: Ipv6Addr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix == 0 || prefix > 128 {
        return None;
    }
    let mask = u128::MAX << (128 - u32::from(prefix));
    Some((u128::from(addr) & mask, prefix))
}

fn v4_cidrs_overlap(a: &str, b: &str) -> bool {
    let (Some((net_a, p_a)), Some((net_b, p_b))) = (parse_v4_cidr_raw(a), parse_v4_cidr_raw(b))
    else {
        return false;
    };
    let min_p = p_a.min(p_b);
    let mask = u32::MAX << (32 - u32::from(min_p));
    (net_a & mask) == (net_b & mask)
}

fn v6_cidrs_overlap(a: &str, b: &str) -> bool {
    let (Some((net_a, p_a)), Some((net_b, p_b))) = (parse_v6_cidr_raw(a), parse_v6_cidr_raw(b))
    else {
        return false;
    };
    let min_p = p_a.min(p_b);
    let mask = u128::MAX << (128 - u32::from(min_p));
    (net_a & mask) == (net_b & mask)
}

/// Deterministically allocates a non-overlapping Fly 6PN-style IPv6 ULA `/48`
/// prefix (`fdaa:XXXX:YYYY::/48`) for `(tenant, network_id)`.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if no free prefix can be found.
pub fn allocate_ipv6_ula_prefix(
    tenant: &str,
    network_id: &str,
    existing: &[PrivateNetworkRecord],
) -> Result<String, ControlError> {
    for salt in 0_u32..4096 {
        let seed = format!("mabox-6pn-v6\0{tenant}\0{network_id}\0{salt}");
        let digest = sha256(seed.as_bytes());
        let h1 = u16::from_be_bytes([digest[0], digest[1]]);
        let h2 = u16::from_be_bytes([digest[2], digest[3]]);
        let addr = Ipv6Addr::new(0xfdaa, h1, h2, 0, 0, 0, 0, 0);
        let candidate = format!("{addr}/48");
        if !existing
            .iter()
            .any(|net| v6_cidrs_overlap(&net.ipv6_prefix, &candidate))
        {
            return Ok(candidate);
        }
    }
    Err(ControlError::InvalidSpec(
        "exhausted IPv6 ULA /48 prefix allocation space".into(),
    ))
}

/// Deterministically allocates a non-overlapping RFC 6598 IPv4 `/20` CIDR
/// inside `100.64.0.0/10` (1,024 disjoint `/20` blocks, 4,094 hosts each).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if all 1,024 `/20` blocks are exhausted.
pub fn allocate_ipv4_mesh_cidr(
    tenant: &str,
    network_id: &str,
    existing: &[PrivateNetworkRecord],
) -> Result<String, ControlError> {
    let seed = format!("mabox-6pn-v4\0{tenant}\0{network_id}");
    let digest = sha256(seed.as_bytes());
    let start_slot = u32::from(u16::from_be_bytes([digest[0], digest[1]])) % 1024;
    let base: u32 = u32::from(Ipv4Addr::new(100, 64, 0, 0));
    for offset in 0_u32..1024 {
        let slot = (start_slot + offset) % 1024;
        let net_addr = Ipv4Addr::from(base + (slot << 12));
        let candidate = format!("{net_addr}/20");
        if !existing
            .iter()
            .any(|net| v4_cidrs_overlap(&net.ipv4_cidr, &candidate))
        {
            return Ok(candidate);
        }
    }
    Err(ControlError::InvalidSpec(
        "exhausted RFC 6598 IPv4 /20 allocation space".into(),
    ))
}

/// Validates an ordered intra-network L4 rule.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if port range or endpoint name labels are invalid.
pub fn validate_private_l4_rule(rule: &PrivateNetworkL4Rule) -> Result<(), ControlError> {
    if rule.port_start > rule.port_end && !(rule.port_start == 0 && rule.port_end == 0) {
        return Err(ControlError::InvalidSpec(format!(
            "invalid intra_rule port range {}..={}",
            rule.port_start, rule.port_end
        )));
    }
    if (rule.port_start == 0) ^ (rule.port_end == 0) {
        return Err(ControlError::InvalidSpec(
            "intra_rule port_start and port_end must either both be 0 (any) or both be > 0".into(),
        ));
    }
    if let Some(from) = rule.from_name.as_deref()
        && !from.is_empty()
        && from != "*"
    {
        validate_dns_label(from, "intra_rule.from_name")?;
    }
    if let Some(to) = rule.to_name.as_deref()
        && !to.is_empty()
        && to != "*"
    {
        validate_dns_label(to, "intra_rule.to_name")?;
    }
    Ok(())
}

/// Validates and applies `create_private_network` against all existing
/// networks in the control plane (ensuring cross-network prefix disjointness
/// and idempotency).
///
/// Returns `(record, created_new)`.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] or [`ControlError::IdempotencyConflict`].
#[allow(clippy::too_many_lines)]
pub fn apply_create_private_network(
    existing_all: &[PrivateNetworkRecord],
    req: &CreatePrivateNetworkRequest,
) -> Result<(PrivateNetworkRecord, bool), ControlError> {
    let tenant = req.tenant.trim();
    if tenant.is_empty() {
        return Err(ControlError::InvalidSpec(
            "private network tenant must not be empty".into(),
        ));
    }
    validate_private_network_id(&req.network_id)?;
    if let Some(env_name) = req.environment.as_deref() {
        let trimmed = env_name.trim();
        if trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
            return Err(ControlError::InvalidSpec(format!(
                "invalid network environment {env_name:?}"
            )));
        }
    }
    if req.intra_rules.len() > MAX_PRIVATE_NETWORK_L4_RULES {
        return Err(ControlError::InvalidSpec(format!(
            "intra_rules count {} exceeds maximum {MAX_PRIVATE_NETWORK_L4_RULES}",
            req.intra_rules.len()
        )));
    }
    for rule in &req.intra_rules {
        validate_private_l4_rule(rule)?;
    }

    let req_idem = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let environment = req
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let requested_v6 = req
        .ipv6_prefix
        .as_deref()
        .map(normalize_ipv6_ula_prefix)
        .transpose()?;
    let requested_v4 = req
        .ipv4_cidr
        .as_deref()
        .map(normalize_ipv4_mesh_cidr)
        .transpose()?;

    if let Some(prev) = existing_all
        .iter()
        .find(|n| n.tenant == tenant && n.network_id == req.network_id)
    {
        let prefix_matches = requested_v6
            .as_deref()
            .is_none_or(|v6| v6 == prev.ipv6_prefix)
            && requested_v4
                .as_deref()
                .is_none_or(|v4| v4 == prev.ipv4_cidr);
        let same_spec = prefix_matches
            && prev.environment == environment
            && prev.default_intra_policy == req.default_intra_policy
            && prev.intra_rules == req.intra_rules
            && prev.auto_wake_paused == req.auto_wake_paused;
        let idem_matches = match (&req_idem, &prev.idempotency_key) {
            (Some(a), Some(b)) => a == b,
            (None, _) => same_spec,
            (Some(_), None) => false,
        };
        if same_spec && idem_matches {
            return Ok((prev.clone(), false));
        }
        return Err(ControlError::IdempotencyConflict);
    }

    let ipv6_prefix = match requested_v6 {
        Some(v6) => {
            if existing_all
                .iter()
                .any(|n| v6_cidrs_overlap(&n.ipv6_prefix, &v6))
            {
                return Err(ControlError::InvalidSpec(format!(
                    "ipv6_prefix {v6} overlaps an existing private network"
                )));
            }
            v6
        }
        None => allocate_ipv6_ula_prefix(tenant, &req.network_id, existing_all)?,
    };
    let ipv4_cidr = match requested_v4 {
        Some(v4) => {
            if existing_all
                .iter()
                .any(|n| v4_cidrs_overlap(&n.ipv4_cidr, &v4))
            {
                return Err(ControlError::InvalidSpec(format!(
                    "ipv4_cidr {v4} overlaps an existing private network"
                )));
            }
            v4
        }
        None => allocate_ipv4_mesh_cidr(tenant, &req.network_id, existing_all)?,
    };

    let created = PrivateNetworkRecord {
        tenant: tenant.to_owned(),
        network_id: req.network_id.clone(),
        environment,
        ipv6_prefix,
        ipv4_cidr,
        default_intra_policy: req.default_intra_policy,
        intra_rules: req.intra_rules.clone(),
        auto_wake_paused: req.auto_wake_paused,
        cloned_from_network_id: None,
        idempotency_key: req_idem,
        created_at_unix_ms: req.now_unix_ms,
        updated_at_unix_ms: req.now_unix_ms,
    };
    Ok((created, true))
}

/// Validates and applies `clone_private_network` for PR preview environments,
/// cloning policy and auto-wake configuration into a brand-new isolated
/// `target_network_id` with freshly allocated non-overlapping IPv6/IPv4 prefixes.
///
/// # Errors
///
/// Returns [`ControlError::PrivateNetworkNotFound`], [`ControlError::InvalidSpec`],
/// or [`ControlError::IdempotencyConflict`].
pub fn apply_clone_private_network(
    existing_all: &[PrivateNetworkRecord],
    req: &ClonePrivateNetworkRequest,
) -> Result<(PrivateNetworkRecord, bool), ControlError> {
    let tenant = req.tenant.trim();
    if tenant.is_empty() {
        return Err(ControlError::InvalidSpec(
            "private network tenant must not be empty".into(),
        ));
    }
    validate_private_network_id(&req.source_network_id)?;
    validate_private_network_id(&req.target_network_id)?;
    if req.source_network_id == req.target_network_id {
        return Err(ControlError::InvalidSpec(
            "target_network_id must differ from source_network_id".into(),
        ));
    }

    let Some(source) = existing_all
        .iter()
        .find(|n| n.tenant == tenant && n.network_id == req.source_network_id)
    else {
        return Err(ControlError::PrivateNetworkNotFound {
            tenant: tenant.to_owned(),
            network_id: req.source_network_id.clone(),
        });
    };

    let req_idem = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let environment = req
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(prev) = existing_all
        .iter()
        .find(|n| n.tenant == tenant && n.network_id == req.target_network_id)
    {
        let same_clone = prev.cloned_from_network_id.as_deref()
            == Some(req.source_network_id.as_str())
            && prev.environment == environment;
        let idem_matches = match (&req_idem, &prev.idempotency_key) {
            (Some(a), Some(b)) => a == b,
            (None, _) => same_clone,
            (Some(_), None) => false,
        };
        if same_clone && idem_matches {
            return Ok((prev.clone(), false));
        }
        return Err(ControlError::IdempotencyConflict);
    }

    let ipv6_prefix = allocate_ipv6_ula_prefix(tenant, &req.target_network_id, existing_all)?;
    let ipv4_cidr = allocate_ipv4_mesh_cidr(tenant, &req.target_network_id, existing_all)?;

    let cloned = PrivateNetworkRecord {
        tenant: tenant.to_owned(),
        network_id: req.target_network_id.clone(),
        environment,
        ipv6_prefix,
        ipv4_cidr,
        default_intra_policy: source.default_intra_policy,
        intra_rules: source.intra_rules.clone(),
        auto_wake_paused: source.auto_wake_paused,
        cloned_from_network_id: Some(source.network_id.clone()),
        idempotency_key: req_idem,
        created_at_unix_ms: req.now_unix_ms,
        updated_at_unix_ms: req.now_unix_ms,
    };
    Ok((cloned, true))
}

/// Deterministically derives collision-free `(ipv6, ipv4)` private endpoint
/// addresses inside `network`'s allocated prefixes.
#[must_use]
pub fn derive_endpoint_ips(
    network: &PrivateNetworkRecord,
    seed_key: &str,
    used_v4: &mut BTreeSet<String>,
    used_v6: &mut BTreeSet<String>,
) -> (String, String) {
    let (v6_base, v6_prefix) =
        parse_v6_cidr_raw(&network.ipv6_prefix).unwrap_or((0xfdaa_u128 << 112, 48));
    let (v4_base, v4_prefix) = parse_v4_cidr_raw(&network.ipv4_cidr)
        .unwrap_or((u32::from(Ipv4Addr::new(100, 64, 0, 0)), 20));
    let v4_host_bits = 32_u32.saturating_sub(u32::from(v4_prefix));
    let v4_host_space = (1_u32 << v4_host_bits).saturating_sub(3).max(1); // skip .0, .1 (gw), broadcast
    let v6_host_mask = if v6_prefix >= 128 {
        0_u128
    } else {
        (1_u128 << (128 - u32::from(v6_prefix))) - 1
    };

    let mut chosen_v6 = None;
    let mut chosen_v4 = None;
    for salt in 0_u32..4096 {
        let seed = format!(
            "mabox-mesh-ep\0{}\0{}\0{}\0{salt}",
            network.tenant, network.network_id, seed_key
        );
        let digest = sha256(seed.as_bytes());
        if chosen_v6.is_none() {
            let mut host_bytes = [0_u8; 16];
            host_bytes.copy_from_slice(&digest[..16]);
            let mut host_part = u128::from_be_bytes(host_bytes) & v6_host_mask;
            if host_part < 2 {
                host_part = 2;
            }
            let ip6 = Ipv6Addr::from(v6_base | host_part).to_string();
            if used_v6.insert(ip6.clone()) {
                chosen_v6 = Some(ip6);
            }
        }
        if chosen_v4.is_none() {
            let raw = u32::from_be_bytes([digest[16], digest[17], digest[18], digest[19]]);
            let host_offset = 2 + (raw % v4_host_space);
            let ip4 = Ipv4Addr::from(v4_base + host_offset).to_string();
            if used_v4.insert(ip4.clone()) {
                chosen_v4 = Some(ip4);
            }
        }
        if chosen_v6.is_some() && chosen_v4.is_some() {
            break;
        }
    }
    (
        chosen_v6.unwrap_or_else(|| Ipv6Addr::from(v6_base | 2).to_string()),
        chosen_v4.unwrap_or_else(|| Ipv4Addr::from(v4_base + 2).to_string()),
    )
}

const fn sandbox_wire_to_endpoint_state(state: SandboxStateWire) -> PrivateNetworkEndpointState {
    match state {
        SandboxStateWire::Running => PrivateNetworkEndpointState::Running,
        SandboxStateWire::Paused | SandboxStateWire::Dormant => PrivateNetworkEndpointState::Paused,
        SandboxStateWire::Creating => PrivateNetworkEndpointState::Starting,
        SandboxStateWire::Stopping | SandboxStateWire::Stopped | SandboxStateWire::Failed => {
            PrivateNetworkEndpointState::Stopped
        }
    }
}

const fn endpoint_state_to_pure_phase(state: PrivateNetworkEndpointState) -> PureMeshEndpointPhase {
    match state {
        PrivateNetworkEndpointState::Running => PureMeshEndpointPhase::Running,
        PrivateNetworkEndpointState::Paused => PureMeshEndpointPhase::Paused,
        PrivateNetworkEndpointState::Starting => PureMeshEndpointPhase::Starting,
        PrivateNetworkEndpointState::Stopped => PureMeshEndpointPhase::Stopped,
    }
}

/// Projects all live sandbox and `ADR-014` Service internal DNS bindings for a
/// single tenant-scoped `PrivateNetwork`, enforcing pure FVDD DNS authorization
/// (`mabox_core::fsm::mesh::evaluate_mesh_dns_query`) so stopped, failed, or
/// cross-tenant entities are never exported.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_private_network_endpoints(
    network: &PrivateNetworkRecord,
    sandboxes: &[PersistedSandbox],
    services: &[ServiceRecord],
    service_revisions: &[ServiceRevision],
    service_replicas: &[ServiceReplica],
    nodes: &[PersistedNode],
) -> Vec<PrivateNetworkEndpoint> {
    let node_mesh_addrs: BTreeMap<&str, &str> = nodes
        .iter()
        .filter_map(|n| {
            n.mesh_advertise_addr
                .as_deref()
                .filter(|a| !a.trim().is_empty())
                .map(|a| (n.id.as_str(), a))
        })
        .collect();

    let mut used_v4 = BTreeSet::new();
    let mut used_v6 = BTreeSet::new();
    let mut endpoints = Vec::new();

    // 1. Sandbox endpoints strictly belonging to (network.tenant, network.network_id).
    let mut matching_sandboxes: Vec<&PersistedSandbox> = sandboxes
        .iter()
        .filter(|sb| {
            sb.tenant == network.tenant
                && sb.policy.network.private_network_id.as_deref()
                    == Some(network.network_id.as_str())
        })
        .collect();
    matching_sandboxes.sort_by(|a, b| a.sandbox.cmp(&b.sandbox));

    let mut sandbox_by_id: BTreeMap<&str, &PersistedSandbox> = BTreeMap::new();
    for sb in sandboxes {
        if sb.tenant == network.tenant {
            sandbox_by_id.insert(sb.sandbox.as_str(), sb);
        }
    }

    for sb in matching_sandboxes {
        let ep_state = sandbox_wire_to_endpoint_state(sb.observed);
        let decision = evaluate_mesh_dns_query(&MeshDnsQueryContext {
            caller_tenant: &network.tenant,
            caller_network_id: Some(&network.network_id),
            caller_phase: PureMeshEndpointPhase::Running,
            requested_network_id: Some(&network.network_id),
            target_tenant: &sb.tenant,
            target_network_id: network.network_id.as_str(),
            target_phase: endpoint_state_to_pure_phase(ep_state),
            auto_wake_enabled: network.auto_wake_paused,
        });
        if matches!(decision, MeshDnsDecision::NxDomain(_)) {
            continue;
        }
        let dns_label = sb
            .policy
            .network
            .private_dns_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| sanitize_dns_label(&sb.sandbox), ToOwned::to_owned);
        let (ipv6, ipv4) = derive_endpoint_ips(
            network,
            &format!("sb:{}", sb.sandbox),
            &mut used_v4,
            &mut used_v6,
        );
        let target_node_addr = sb
            .assigned_node
            .as_deref()
            .and_then(|nid| node_mesh_addrs.get(nid).copied())
            .map(ToOwned::to_owned);
        endpoints.push(PrivateNetworkEndpoint {
            tenant: network.tenant.clone(),
            network_id: network.network_id.clone(),
            kind: PrivateNetworkEndpointKind::Sandbox,
            fqdn: format!(
                "{dns_label}.{}.{PRIVATE_MESH_DNS_SUFFIX}",
                network.network_id
            ),
            short_name: format!("{dns_label}.{PRIVATE_MESH_DNS_SUFFIX}"),
            dns_label,
            ipv6,
            ipv4,
            target_node_id: sb.assigned_node.clone(),
            target_node_addr,
            sandbox_id: sb.sandbox.clone(),
            service_id: None,
            service_port: None,
            generation: sb.runtime_generation,
            fence_token: sb.fence_token,
            state: ep_state,
            auto_wake_enabled: network.auto_wake_paused,
        });
    }

    // 2. ADR-014 Service endpoints attached to (network.tenant, network.network_id).
    let mut matching_services: Vec<&ServiceRecord> = services
        .iter()
        .filter(|svc| {
            svc.tenant == network.tenant
                && svc.private_network_id.as_deref() == Some(network.network_id.as_str())
        })
        .collect();
    matching_services.sort_by(|a, b| a.service_id.cmp(&b.service_id));

    for svc in matching_services {
        let rev_ports: BTreeMap<&str, u16> = service_revisions
            .iter()
            .filter(|r| r.tenant == svc.tenant && r.service_id == svc.service_id)
            .map(|r| (r.revision_id.as_str(), r.port))
            .collect();

        let mut replicas: Vec<&ServiceReplica> = service_replicas
            .iter()
            .filter(|rep| rep.tenant == svc.tenant && rep.service_id == svc.service_id)
            .collect();
        replicas.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));

        // Prefer Ready replicas; fall back to Paused replicas when auto-wake is enabled.
        let ready: Vec<&ServiceReplica> = replicas
            .iter()
            .copied()
            .filter(|r| r.health_state == ReplicaHealthState::Ready)
            .collect();
        let selected: Vec<&ServiceReplica> = if !ready.is_empty() {
            ready
        } else if network.auto_wake_paused {
            replicas
                .iter()
                .copied()
                .filter(|r| r.health_state == ReplicaHealthState::Paused)
                .collect()
        } else {
            Vec::new()
        };

        let (svc_ipv6, svc_ipv4) = derive_endpoint_ips(
            network,
            &format!("svc:{}", svc.service_id),
            &mut used_v4,
            &mut used_v6,
        );
        for rep in selected {
            let sb_opt = sandbox_by_id.get(rep.sandbox_id.as_str()).copied();
            let ep_state = match rep.health_state {
                ReplicaHealthState::Ready => PrivateNetworkEndpointState::Running,
                ReplicaHealthState::Paused => PrivateNetworkEndpointState::Paused,
                _ => continue,
            };
            let target_node_id = rep
                .node_id
                .clone()
                .or_else(|| sb_opt.and_then(|sb| sb.assigned_node.clone()));
            let target_node_addr = target_node_id
                .as_deref()
                .and_then(|nid| node_mesh_addrs.get(nid).copied())
                .map(ToOwned::to_owned);
            let generation = sb_opt.map_or(1, |sb| sb.runtime_generation);
            let fence_token = sb_opt.map_or(0, |sb| sb.fence_token);
            let service_port = rev_ports.get(rep.revision_id.as_str()).copied();
            let dns_label = svc.service_id.clone();
            endpoints.push(PrivateNetworkEndpoint {
                tenant: network.tenant.clone(),
                network_id: network.network_id.clone(),
                kind: PrivateNetworkEndpointKind::Service,
                fqdn: format!(
                    "{dns_label}.{}.{PRIVATE_MESH_DNS_SUFFIX}",
                    network.network_id
                ),
                short_name: format!("{dns_label}.{PRIVATE_MESH_DNS_SUFFIX}"),
                dns_label,
                ipv6: svc_ipv6.clone(),
                ipv4: svc_ipv4.clone(),
                target_node_id,
                target_node_addr,
                sandbox_id: rep.sandbox_id.clone(),
                service_id: Some(svc.service_id.clone()),
                service_port,
                generation,
                fence_token,
                state: ep_state,
                auto_wake_enabled: network.auto_wake_paused,
            });
        }
    }

    endpoints
}

/// Builds the strictly scoped list of [`NodePrivateNetworkSync`] payloads for
/// `node_id`: ONLY includes networks that currently have at least one live or
/// paused sandbox assigned to `node_id` so control-plane fan-out stays bounded.
#[must_use]
pub fn build_node_private_network_syncs(
    node_id: &str,
    networks: &[PrivateNetworkRecord],
    sandboxes: &[PersistedSandbox],
    services: &[ServiceRecord],
    service_revisions: &[ServiceRevision],
    service_replicas: &[ServiceReplica],
    nodes: &[PersistedNode],
) -> Vec<NodePrivateNetworkSync> {
    let mut active_nets: BTreeSet<(&str, &str)> = BTreeSet::new();
    for sb in sandboxes {
        if sb.assigned_node.as_deref() == Some(node_id)
            && !matches!(
                sb.observed,
                SandboxStateWire::Stopped | SandboxStateWire::Failed
            )
            && let Some(net_id) = sb.policy.network.private_network_id.as_deref()
        {
            active_nets.insert((sb.tenant.as_str(), net_id));
        }
    }
    if active_nets.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for net in networks {
        if !active_nets.contains(&(net.tenant.as_str(), net.network_id.as_str())) {
            continue;
        }
        let endpoints = build_private_network_endpoints(
            net,
            sandboxes,
            services,
            service_revisions,
            service_replicas,
            nodes,
        );
        out.push(NodePrivateNetworkSync {
            network: net.clone(),
            endpoints,
        });
    }
    out.sort_by(|a, b| {
        a.network
            .tenant
            .cmp(&b.network.tenant)
            .then_with(|| a.network.network_id.cmp(&b.network.network_id))
    });
    out
}

/// Validates that a `PrivateNetwork` has no active (non-stopped, non-failed)
/// sandboxes or services still attached before deletion.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when live members are still attached.
pub fn ensure_private_network_deletable(
    tenant: &str,
    network_id: &str,
    sandboxes: &[PersistedSandbox],
    services: &[ServiceRecord],
) -> Result<(), ControlError> {
    if let Some(sb) = sandboxes.iter().find(|sb| {
        sb.tenant == tenant
            && sb.policy.network.private_network_id.as_deref() == Some(network_id)
            && !matches!(
                sb.observed,
                SandboxStateWire::Stopped | SandboxStateWire::Failed
            )
    }) {
        return Err(ControlError::InvalidSpec(format!(
            "cannot delete private network {network_id:?}: sandbox {:?} is still attached",
            sb.sandbox
        )));
    }
    if let Some(svc) = services
        .iter()
        .find(|svc| svc.tenant == tenant && svc.private_network_id.as_deref() == Some(network_id))
    {
        return Err(ControlError::InvalidSpec(format!(
            "cannot delete private network {network_id:?}: service {:?} is still attached",
            svc.service_id
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_non_overlapping_ipv6_ula_and_rfc6598_ipv4_prefixes() {
        let mut nets = Vec::new();
        for idx in 0..8 {
            let req = CreatePrivateNetworkRequest {
                tenant: "acme".to_owned(),
                network_id: format!("net-{idx}"),
                environment: Some("prod".to_owned()),
                ipv6_prefix: None,
                ipv4_cidr: None,
                default_intra_policy: PrivateNetworkPolicyMode::AllowAll,
                intra_rules: Vec::new(),
                auto_wake_paused: true,
                idempotency_key: None,
                now_unix_ms: 1_000,
            };
            let (rec, created) = apply_create_private_network(&nets, &req).expect("create");
            assert!(created);
            assert!(rec.ipv6_prefix.starts_with("fdaa:"));
            assert!(rec.ipv6_prefix.ends_with("/48"));
            assert!(rec.ipv4_cidr.starts_with("100."));
            assert!(rec.ipv4_cidr.ends_with("/20"));
            for existing in &nets {
                assert!(!v6_cidrs_overlap(&existing.ipv6_prefix, &rec.ipv6_prefix));
                assert!(!v4_cidrs_overlap(&existing.ipv4_cidr, &rec.ipv4_cidr));
            }
            nets.push(rec);
        }
    }

    #[test]
    fn rejects_rfc1918_imds_and_link_local_prefixes() {
        for bad_v4 in [
            "10.0.0.0/20",
            "172.16.0.0/20",
            "192.168.0.0/24",
            "169.254.0.0/16",
            "127.0.0.0/24",
        ] {
            assert!(
                normalize_ipv4_mesh_cidr(bad_v4).is_err(),
                "expected {bad_v4} rejected"
            );
        }
        for bad_v6 in ["fe80::/48", "::1/64", "2001:db8::/48", "fdaa::/32"] {
            assert!(
                normalize_ipv6_ula_prefix(bad_v6).is_err(),
                "expected {bad_v6} rejected"
            );
        }
    }

    #[test]
    fn clone_network_inherits_policy_with_fresh_isolated_prefixes() {
        let req = CreatePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            network_id: "prod".to_owned(),
            environment: Some("main".to_owned()),
            ipv6_prefix: None,
            ipv4_cidr: None,
            default_intra_policy: PrivateNetworkPolicyMode::DenyByDefault,
            intra_rules: vec![PrivateNetworkL4Rule {
                action: PrivateNetworkRuleAction::Allow,
                protocol: PrivateMeshProtocol::Tcp,
                port_start: 5432,
                port_end: 5432,
                from_name: Some("api".to_owned()),
                to_name: Some("db".to_owned()),
            }],
            auto_wake_paused: true,
            idempotency_key: None,
            now_unix_ms: 1_000,
        };
        let (prod, _) = apply_create_private_network(&[], &req).expect("prod");
        let clone_req = ClonePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            source_network_id: "prod".to_owned(),
            target_network_id: "pr-42".to_owned(),
            environment: Some("pr-42".to_owned()),
            idempotency_key: Some("clone-42".to_owned()),
            now_unix_ms: 2_000,
        };
        let (preview, created) =
            apply_clone_private_network(std::slice::from_ref(&prod), &clone_req).expect("clone");
        assert!(created);
        assert_eq!(preview.cloned_from_network_id.as_deref(), Some("prod"));
        assert_eq!(preview.default_intra_policy, prod.default_intra_policy);
        assert_eq!(preview.intra_rules, prod.intra_rules);
        assert!(!v6_cidrs_overlap(&prod.ipv6_prefix, &preview.ipv6_prefix));
        assert!(!v4_cidrs_overlap(&prod.ipv4_cidr, &preview.ipv4_cidr));

        // Cross-tenant clone must fail closed.
        let cross_req = ClonePrivateNetworkRequest {
            tenant: "evil".to_owned(),
            ..clone_req
        };
        assert!(matches!(
            apply_clone_private_network(&[prod], &cross_req),
            Err(ControlError::PrivateNetworkNotFound { .. })
        ));
    }
}
