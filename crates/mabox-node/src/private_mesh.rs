//! Node-side bridge connecting control-plane [`NodePrivateNetworkSync`] state
//! and sandbox lifecycle transitions to the host-side East-West [`PrivateMeshNode`].
//!
//! Invariants preserved:
//! - Guest `eth0` IP (`NETNS_GUEST_IP = 169.254.0.21`) and MAC (`NETNS_GUEST_MAC`)
//!   are **never** mutated across `pause`/`resume`/`fork` (ADR-013).
//! - All private network addressing, split-horizon `*.internal` DNS, L4 policy
//!   enforcement, encrypted cross-host mTLS+HMAC forwarding, and flow teardown
//!   execute strictly on the host side.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::sync::Mutex;
use std::sync::RwLock;

use mabox_control::{
    NodePrivateNetworkSync, PrivateMeshProtocol, PrivateNetworkEndpoint,
    PrivateNetworkEndpointState, PrivateNetworkL4Rule, PrivateNetworkPolicyMode,
    PrivateNetworkRecord,
};
use mabox_core::fsm::mesh::{
    PureMeshDefaultPolicy, PureMeshEndpointPhase, PureMeshL4Rule, PureMeshProtocol,
    PureMeshRuleAction,
};
use mabox_proxy::ingress_tunnel::SandboxIngressTarget;
pub use mabox_proxy::private_mesh::{
    LocalMeshBackend, LocalMeshSandbox, MeshAutoWakeCallback, MeshAutoWakeRequest,
    MeshCallerContext, MeshDialTarget, MeshEndpointTarget, MeshError, MeshNetworkPolicy,
    MeshNetworkSync, PrivateMeshNode, PrivateMeshNodeConfig, SplitHorizonDnsHandle,
    generate_mesh_cluster_mtls, generate_mesh_cluster_secret,
};

use crate::tap_network::NETNS_GUEST_IP;

/// Converts a control-plane [`PrivateNetworkPolicyMode`] into the pure FVDD enum.
#[must_use]
pub const fn to_pure_default_policy(mode: PrivateNetworkPolicyMode) -> PureMeshDefaultPolicy {
    match mode {
        PrivateNetworkPolicyMode::AllowAll => PureMeshDefaultPolicy::AllowAll,
        PrivateNetworkPolicyMode::DenyByDefault => PureMeshDefaultPolicy::DenyByDefault,
    }
}

/// Converts a control-plane [`PrivateNetworkEndpointState`] into the pure FVDD phase.
#[must_use]
pub const fn to_pure_endpoint_phase(state: PrivateNetworkEndpointState) -> PureMeshEndpointPhase {
    match state {
        PrivateNetworkEndpointState::Running => PureMeshEndpointPhase::Running,
        PrivateNetworkEndpointState::Paused => PureMeshEndpointPhase::Paused,
        PrivateNetworkEndpointState::Starting => PureMeshEndpointPhase::Starting,
        PrivateNetworkEndpointState::Stopped => PureMeshEndpointPhase::Stopped,
    }
}

/// Converts a control-plane [`PrivateNetworkL4Rule`] into the pure FVDD rule.
#[must_use]
pub fn to_pure_l4_rule(rule: &PrivateNetworkL4Rule) -> PureMeshL4Rule {
    PureMeshL4Rule {
        action: match rule.action {
            mabox_control::PrivateNetworkRuleAction::Allow => PureMeshRuleAction::Allow,
            mabox_control::PrivateNetworkRuleAction::Deny => PureMeshRuleAction::Deny,
        },
        protocol: match rule.protocol {
            PrivateMeshProtocol::Any => PureMeshProtocol::Any,
            PrivateMeshProtocol::Tcp => PureMeshProtocol::Tcp,
            PrivateMeshProtocol::Udp => PureMeshProtocol::Udp,
        },
        port_start: rule.port_start,
        port_end: rule.port_end,
        from_name: rule.from_name.clone(),
        to_name: rule.to_name.clone(),
    }
}

/// Converts a control-plane [`NodePrivateNetworkSync`] payload into the
/// host-side [`MeshNetworkSync`] representation consumed by [`PrivateMeshNode`].
#[must_use]
pub fn convert_control_sync_to_mesh(sync: &NodePrivateNetworkSync) -> MeshNetworkSync {
    let network = MeshNetworkPolicy {
        tenant: sync.network.tenant.clone(),
        network_id: sync.network.network_id.clone(),
        ipv6_prefix: sync.network.ipv6_prefix.clone(),
        ipv4_cidr: sync.network.ipv4_cidr.clone(),
        default_policy: to_pure_default_policy(sync.network.default_intra_policy),
        intra_rules: sync
            .network
            .intra_rules
            .iter()
            .map(to_pure_l4_rule)
            .collect(),
        auto_wake_paused: sync.network.auto_wake_paused,
    };

    let mut endpoints = Vec::with_capacity(sync.endpoints.len());
    for ep in &sync.endpoints {
        if let Some(target) = convert_endpoint_to_target(ep) {
            endpoints.push(target);
        }
    }

    MeshNetworkSync { network, endpoints }
}

/// Converts one control-plane [`PrivateNetworkEndpoint`] into a data-plane
/// [`MeshEndpointTarget`].
#[must_use]
pub fn convert_endpoint_to_target(ep: &PrivateNetworkEndpoint) -> Option<MeshEndpointTarget> {
    let ipv4 = ep.ipv4.parse::<Ipv4Addr>().ok()?;
    let ipv6 = ep.ipv6.parse::<Ipv6Addr>().ok()?;
    Some(MeshEndpointTarget {
        tenant: ep.tenant.clone(),
        network_id: ep.network_id.clone(),
        dns_label: ep.dns_label.clone(),
        fqdn: ep.fqdn.clone(),
        short_name: ep.short_name.clone(),
        ipv6,
        ipv4,
        target_node_id: ep.target_node_id.clone(),
        target_node_addr: ep.target_node_addr.clone(),
        sandbox_id: ep.sandbox_id.clone(),
        service_id: ep.service_id.clone(),
        service_port: ep.service_port,
        generation: ep.generation,
        fence_token: ep.fence_token,
        phase: to_pure_endpoint_phase(ep.state),
        auto_wake_enabled: ep.auto_wake_enabled,
    })
}

/// Node-wide coordinator bridging control-plane `PrivateNetwork` sync state and
/// worker sandbox lifecycle hooks to [`PrivateMeshNode`].
pub struct NodePrivateMeshManager {
    node: PrivateMeshNode,
    advertise_addr: String,
    /// Last synced control-plane network metadata keyed by `(tenant, network_id)`.
    synced_networks: RwLock<HashMap<(String, String), PrivateNetworkRecord>>,
    /// Last synced endpoint IPs keyed by `sandbox_id`.
    synced_sandbox_ips: RwLock<HashMap<String, (Ipv4Addr, Ipv6Addr)>>,
    /// Tokio runtime handle captured when the manager is constructed on an async runtime.
    tokio_handle: Option<tokio::runtime::Handle>,
    /// Active per-sandbox host Unix-socket relays for `HOST_MESH_VSOCK_PORT` (`1030`).
    #[cfg(unix)]
    vsock_relays: Mutex<HashMap<String, mabox_proxy::private_mesh::MeshVsockRelayHandle>>,
}

impl std::fmt::Debug for NodePrivateMeshManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodePrivateMeshManager")
            .field("node_id", &self.node.node_id())
            .field("advertise_addr", &self.advertise_addr)
            .finish_non_exhaustive()
    }
}

impl NodePrivateMeshManager {
    /// Wraps an already-started [`PrivateMeshNode`] (e.g. a multi-node cluster
    /// sharing a common mTLS CA and HMAC secret) together with the reachable
    /// `host:port` advertised to the control plane.
    #[must_use]
    pub fn from_mesh_node(node: PrivateMeshNode, advertise_addr: String) -> Self {
        Self {
            node,
            advertise_addr,
            synced_networks: RwLock::new(HashMap::new()),
            synced_sandbox_ips: RwLock::new(HashMap::new()),
            tokio_handle: tokio::runtime::Handle::try_current().ok(),
            #[cfg(unix)]
            vsock_relays: Mutex::new(HashMap::new()),
        }
    }

    /// Starts a zero-config loopback private mesh node for single-node
    /// `mabox dev` parity (`ADR-010`).
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] if ephemeral mTLS certificate generation or socket
    /// binding fails.
    pub async fn start_local_single_node(
        node_id: &str,
        auto_wake: Option<MeshAutoWakeCallback>,
    ) -> Result<Self, MeshError> {
        let mut identities = generate_mesh_cluster_mtls(&[node_id])?;
        let tls_identity = identities
            .pop()
            .ok_or_else(|| MeshError::Tls("failed to generate local mesh identity".into()))?;
        let cluster_secret = generate_mesh_cluster_secret()?;
        let node = PrivateMeshNode::start(PrivateMeshNodeConfig {
            node_id: node_id.to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            cluster_secret,
            tls_identity,
            auto_wake,
            auto_wake_timeout: std::time::Duration::from_secs(10),
        })
        .await?;
        let advertise_addr = format!("127.0.0.1:{}", node.listen_addr().port());
        Ok(Self::from_mesh_node(node, advertise_addr))
    }

    /// Returns the underlying [`PrivateMeshNode`] data-plane handle.
    #[must_use]
    pub const fn mesh_node(&self) -> &PrivateMeshNode {
        &self.node
    }

    /// Returns the `host:port` address advertised on worker heartbeats for
    /// cross-host encrypted mesh forwarding.
    #[must_use]
    pub fn advertise_addr(&self) -> &str {
        &self.advertise_addr
    }

    /// Applies the latest scoped `private_networks` list received in a worker
    /// poll response, refreshing routing tables and backfilling deterministic
    /// private IPs on locally registered sandboxes.
    pub fn apply_control_sync(&self, syncs: &[NodePrivateNetworkSync]) {
        let mesh_syncs: Vec<MeshNetworkSync> =
            syncs.iter().map(convert_control_sync_to_mesh).collect();
        let mut next_nets = HashMap::with_capacity(syncs.len());
        let mut next_ips = HashMap::new();
        for (raw, converted) in syncs.iter().zip(&mesh_syncs) {
            next_nets.insert(
                (raw.network.tenant.clone(), raw.network.network_id.clone()),
                raw.network.clone(),
            );
            for ep in &converted.endpoints {
                if ep.service_id.is_none() {
                    next_ips.insert(ep.sandbox_id.clone(), (ep.ipv4, ep.ipv6));
                }
            }
        }
        if let Ok(mut guard) = self.synced_networks.write() {
            *guard = next_nets;
        }
        if let Ok(mut guard) = self.synced_sandbox_ips.write() {
            (*guard).clone_from(&next_ips);
        }
        self.node.sync_networks(mesh_syncs);

        // Backfill synced private IPs on any locally registered sandboxes that
        // started before their first poll sync completed (never touching guest eth0).
        for (sb_id, (ipv4, ipv6)) in next_ips {
            if let Some(existing) = self.node.get_local_sandbox(&sb_id)
                && (existing.assigned_ipv4 != ipv4 || existing.assigned_ipv6 != ipv6)
            {
                let mut updated = (*existing).clone();
                updated.assigned_ipv4 = ipv4;
                updated.assigned_ipv6 = ipv6;
                self.node.register_local_sandbox(updated);
            }
        }
    }

    /// Registers or refreshes a locally `Running` sandbox attached to a
    /// `PrivateNetwork`, preserving constant `guest_constant_ip = NETNS_GUEST_IP`
    /// (`169.254.0.21`) and any pre-bound test `LocalPorts` backend when no
    /// runtime [`SandboxIngressTarget`] is present (e.g. `InMemory` dev runtime).
    #[allow(clippy::too_many_arguments)]
    pub fn on_sandbox_running(
        &self,
        tenant: &str,
        network_id: &str,
        sandbox_id: &str,
        dns_label: &str,
        generation: u64,
        fence_token: u64,
        ingress_target: Option<SandboxIngressTarget>,
    ) {
        let (assigned_ipv4, assigned_ipv6) =
            self.resolve_sandbox_ips(tenant, network_id, sandbox_id);
        let existing = self.node.get_local_sandbox(sandbox_id);
        #[cfg(unix)]
        let vsock_socket_for_relay = match &ingress_target {
            Some(SandboxIngressTarget::FirecrackerVsock { vsock_uds_path, .. }) => {
                Some(vsock_uds_path.clone())
            }
            _ => None,
        };
        let backend = match ingress_target {
            Some(target) => LocalMeshBackend::IngressTarget {
                target,
                udp_ports: BTreeMap::new(),
            },
            None => existing.as_ref().map_or_else(
                || LocalMeshBackend::LocalPorts {
                    tcp_ports: BTreeMap::new(),
                    udp_ports: BTreeMap::new(),
                },
                |sb| sb.backend.clone(),
            ),
        };
        self.node.register_local_sandbox(LocalMeshSandbox {
            tenant: tenant.to_owned(),
            network_id: network_id.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            dns_label: dns_label.to_owned(),
            assigned_ipv4,
            assigned_ipv6,
            guest_constant_ip: NETNS_GUEST_IP,
            generation,
            fence_token,
            phase: PureMeshEndpointPhase::Running,
            backend,
        });

        #[cfg(unix)]
        if let Some(vsock_socket) = vsock_socket_for_relay {
            let relay_path = std::path::PathBuf::from(format!(
                "{}_{}",
                vsock_socket.display(),
                mabox_protocol::HOST_MESH_VSOCK_PORT
            ));
            let caller = MeshCallerContext {
                tenant: tenant.to_owned(),
                network_id: Some(network_id.to_owned()),
                sandbox_id: sandbox_id.to_owned(),
                dns_label: dns_label.to_owned(),
                expected_src_ip: std::net::IpAddr::V4(assigned_ipv4),
                packet_src_ip: std::net::IpAddr::V4(assigned_ipv4),
                phase: PureMeshEndpointPhase::Running,
            };
            let rt_handle = self
                .tokio_handle
                .clone()
                .or_else(|| tokio::runtime::Handle::try_current().ok());
            if let Some(handle) = rt_handle {
                // Shut down and unlink any previous relay for this sandbox BEFORE
                // binding the replacement socket at the same path so the old handle's
                // Drop/shutdown cannot unlink the newly bound listener socket.
                if let Ok(mut relays) = self.vsock_relays.lock()
                    && let Some(prev) = relays.remove(sandbox_id)
                {
                    prev.shutdown();
                }
                let _enter = handle.enter();
                if let Ok(relay) = self.node.spawn_vsock_relay_unix(&relay_path, caller)
                    && let Ok(mut relays) = self.vsock_relays.lock()
                {
                    relays.insert(sandbox_id.to_owned(), relay);
                }
            }
        }
    }

    /// Synchronously fences a paused sandbox (safe inside blocking lifecycle tasks).
    pub fn on_sandbox_paused_immediate(&self, sandbox_id: &str) {
        self.node
            .fence_sandbox_immediate(sandbox_id, PureMeshEndpointPhase::Paused);
    }

    /// Synchronously fences and tears down a destroyed/stopped sandbox.
    pub fn on_sandbox_stopped_immediate(&self, sandbox_id: &str) {
        #[cfg(unix)]
        if let Ok(mut relays) = self.vsock_relays.lock()
            && let Some(relay) = relays.remove(sandbox_id)
        {
            relay.shutdown();
        }
        self.node.teardown_sandbox_immediate(sandbox_id);
    }

    /// Asynchronously fences a paused sandbox and waits for active flows to drain
    /// (bounded by `FENCE_DRAIN_TIMEOUT`).
    pub async fn on_sandbox_paused(&self, sandbox_id: &str) {
        self.node
            .fence_sandbox(sandbox_id, PureMeshEndpointPhase::Paused)
            .await;
    }

    /// Asynchronously fences and tears down a destroyed/stopped sandbox.
    pub async fn on_sandbox_stopped(&self, sandbox_id: &str) {
        self.node.teardown_sandbox(sandbox_id).await;
    }

    /// Spawns a host-side split-horizon UDP DNS responder bound to `bind_addr`
    /// scoped strictly to `caller`.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] if binding the UDP socket fails.
    pub async fn spawn_split_horizon_dns(
        &self,
        bind_addr: SocketAddr,
        caller: MeshCallerContext,
        upstream_dns: Option<SocketAddr>,
    ) -> Result<SplitHorizonDnsHandle, MeshError> {
        self.node
            .spawn_split_horizon_dns(bind_addr, caller, upstream_dns)
            .await
    }

    /// Shuts down the underlying encrypted cross-host mesh listener and any
    /// active per-sandbox `vsock` mesh relays.
    pub fn shutdown(&self) {
        #[cfg(unix)]
        if let Ok(mut relays) = self.vsock_relays.lock() {
            for (_, relay) in relays.drain() {
                relay.shutdown();
            }
        }
        self.node.shutdown();
    }

    fn resolve_sandbox_ips(
        &self,
        tenant: &str,
        network_id: &str,
        sandbox_id: &str,
    ) -> (Ipv4Addr, Ipv6Addr) {
        if let Ok(guard) = self.synced_sandbox_ips.read()
            && let Some(&pair) = guard.get(sandbox_id)
        {
            return pair;
        }
        if let Ok(guard) = self.synced_networks.read()
            && let Some(net) = guard.get(&(tenant.to_owned(), network_id.to_owned()))
        {
            let mut used_v6 = BTreeSet::new();
            let mut used_v4 = BTreeSet::new();
            let (v6_str, v4_str) = mabox_control::networks::derive_endpoint_ips(
                net,
                sandbox_id,
                &mut used_v6,
                &mut used_v4,
            );
            if let (Ok(v4), Ok(v6)) = (v4_str.parse::<Ipv4Addr>(), v6_str.parse::<Ipv6Addr>()) {
                return (v4, v6);
            }
        }
        // Fallback deterministic RFC 6598 + ULA placeholder until first poll sync arrives.
        (
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv6Addr::new(0xfdaa, 0, 0, 0, 0, 0, 0, 1),
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn node_private_mesh_manager_spawns_replaces_and_cleans_up_vsock_relays() {
        let manager = NodePrivateMeshManager::start_local_single_node("mesh-node-test", None)
            .await
            .expect("start single-node mesh");
        assert!(manager.advertise_addr().starts_with("127.0.0.1:"));

        let tmp =
            std::env::temp_dir().join(format!("mabox-node-mesh-relay-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let vsock_1 = tmp.join("sb1.vsock");
        let relay_1 = std::path::PathBuf::from(format!(
            "{}_{}",
            vsock_1.display(),
            mabox_protocol::HOST_MESH_VSOCK_PORT
        ));
        let vsock_2 = tmp.join("sb2.vsock");
        let relay_2 = std::path::PathBuf::from(format!(
            "{}_{}",
            vsock_2.display(),
            mabox_protocol::HOST_MESH_VSOCK_PORT
        ));

        manager.on_sandbox_running(
            "acme",
            "stack",
            "sb-1",
            "web",
            1,
            1,
            Some(SandboxIngressTarget::FirecrackerVsock {
                vsock_uds_path: vsock_1.clone(),
                vsock_port: 1025,
            }),
        );
        assert!(
            relay_1.exists(),
            "expected vsock mesh relay socket {relay_1:?}"
        );
        assert!(manager.mesh_node().get_local_sandbox("sb-1").is_some());

        // Re-registering replaces the existing relay cleanly.
        manager.on_sandbox_running(
            "acme",
            "stack",
            "sb-1",
            "web",
            2,
            2,
            Some(SandboxIngressTarget::FirecrackerVsock {
                vsock_uds_path: vsock_1.clone(),
                vsock_port: 1025,
            }),
        );
        assert!(relay_1.exists());

        // Stopping sb-1 immediately unlinks its relay socket and tears down local state.
        manager.on_sandbox_stopped_immediate("sb-1");
        assert!(
            !relay_1.exists(),
            "on_sandbox_stopped_immediate must unlink relay socket"
        );
        assert!(manager.mesh_node().get_local_sandbox("sb-1").is_none());

        // Register a second sandbox and verify manager.shutdown() unlinks remaining relays.
        manager.on_sandbox_running(
            "acme",
            "stack",
            "sb-2",
            "api",
            1,
            1,
            Some(SandboxIngressTarget::FirecrackerVsock {
                vsock_uds_path: vsock_2,
                vsock_port: 1025,
            }),
        );
        assert!(relay_2.exists());
        manager.shutdown();
        assert!(
            !relay_2.exists(),
            "shutdown must unlink all active vsock relay sockets"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
