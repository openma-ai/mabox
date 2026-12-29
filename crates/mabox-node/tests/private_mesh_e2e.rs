//! Comprehensive multi-node & local `mabox dev` parity integration tests for
//! tenant-scoped East-West private mesh networking (GitHub issue #87).
//!
//! Covers all 6 required end-to-end scenarios:
//! 1. Same-host TCP & UDP communication + constant `NETNS_GUEST_IP` (`169.254.0.21`)
//!    and `NETNS_GUEST_MAC` (`06:00:a9:fe:00:15`) invariance across pause/resume/fork.
//! 2. Cross-host encrypted mTLS + HMAC-SHA256 TCP & UDP forwarding with scoped
//!    control-plane poll sync and red-team tampered-envelope rejection.
//! 3. Cross-tenant, cross-network, detached-caller, spoofed-source-IP, L4
//!    intra-network rule, and IMDS/RFC1918 fail-closed isolation (both split-horizon
//!    UDP DNS responder and host-side TAP nftables oracle).
//! 4. PR preview network clone & sandbox fork semantics: identical `db.internal`
//!    resolves cleanly to each environment's isolated target with zero guest IP rebinding.
//! 5. Single-flight coalesced auto-wake for `Paused` internal TCP targets +
//!    immediate teardown within `FENCE_DRAIN_TIMEOUT` on pause/destroy/fence.
//! 6. Local single-node `mabox dev` parity (`ControlServer`, `run_sharded_worker`,
//!    and `NodePrivateMeshManager`) including `ADR-014` `<service>.<network>.internal`
//!    internal DNS and live sharded-worker auto-wake + pause fencing.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    CheckpointRef, ClonePrivateNetworkRequest, CreatePrivateNetworkRequest, CreateRequest,
    DesiredState, IdempotencyKey, NetworkAction, NetworkDirection, NetworkMode, NetworkPolicy,
    NodeCommandKind, NodeEvent, NodeExecResult, NodeId, OperationKind, PrivateMeshProtocol,
    PrivateNetworkL4Rule, PrivateNetworkPolicyMode, PrivateNetworkRuleAction, ProfileCatalog,
    SandboxKey, SandboxPolicy, SandboxStateWire, SqliteStore,
};
use mabox_core::fsm::mesh::{MeshDenyReason, PureMeshEndpointPhase};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::private_mesh::{
    LocalMeshBackend, LocalMeshSandbox, MeshAutoWakeCallback, MeshAutoWakeRequest,
    MeshCallerContext, MeshDialTarget, MeshError, PrivateMeshNode, PrivateMeshNodeConfig,
    convert_endpoint_to_target, generate_mesh_cluster_mtls, generate_mesh_cluster_secret,
};
use mabox_node::tap_network::{PacketProbe, is_default_pool_policy};
use mabox_node::{
    ControlTransport, DEFAULT_DRAIN_CONCURRENCY, InMemoryRuntime, InMemoryRuntimeConfig,
    LoopbackNode, ManagedRuntime, NETNS_GUEST_IP, NETNS_GUEST_MAC, NodeAgent,
    NodePrivateMeshManager, NodeShard, OvercommitConfig, PrivateMeshTapSpec,
    SandboxTelemetrySnapshot, ShardedWorkerConfig, TapBackendKind, TapNetworkConfig, TapPoolConfig,
    TapSlotPool, WorkerPollRequest, WorkerPollResponse, evaluate_mesh_tap_egress_packet,
    render_host_table_slot_ruleset_with_mesh, run_sharded_worker,
};
use mabox_proxy::private_mesh::{
    MeshFlowEnvelope, MeshTransportProto, decode_dns_reply, encode_dns_query,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};

const MESH_FENCE_DRAIN_BUDGET: Duration = Duration::from_millis(250);

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_test_dir(prefix: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mabox-private-mesh-e2e-{prefix}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir test dir");
    dir
}

fn empty_poll(node_id: &str, mesh_advertise_addr: Option<&str>) -> TypedNodePoll {
    TypedNodePoll {
        node_id: node_id.to_owned(),
        capacity_cpu: 8,
        capacity_memory_mib: 16_384,
        now_unix_ms: 10_000,
        restarted: false,
        wait_ms: None,
        physical_cpu: 8,
        physical_memory_mib: 16_384,
        host_memory_used_pct: 15,
        host_cpu_used_pct: 10,
        preempting: false,
        pool: mabox_control::DEFAULT_POOL_ID.to_owned(),
        active_ingress_sandboxes: Vec::new(),
        recent_activity_sandboxes: Vec::new(),
        cached_artifacts: Vec::new(),
        peer_advertise_addr: None,
        mesh_advertise_addr: mesh_advertise_addr.map(ToOwned::to_owned),
        release_id: "test-rel".to_owned(),
        agent_version: "0.1.0".to_owned(),
        supported_compat_classes: Vec::new(),
        reattach_capable: false,
        reattach_mode: None,
        reattached_sandboxes: Vec::new(),
        preserved_sandboxes: Vec::new(),
        supports_direct_exec: true,
        isolation_classes: Vec::new(),
        capabilities: Vec::new(),
        capacity_cpu_millicores: 8_000,
        capacity_gpus: 0,
        gpu_model: None,
        gpu_vram_mib: 0,
        cuda_driver_version: None,
        gpu_arch: None,
        cuda_checkpoint_available: false,
        trusted_tenant_scope: None,
        availability_zone: None,
        role: mabox_protocol::NodeRole::Compute,
        host_zram: None,
        surplus_telemetry: None,
        rdma_topology_domain: None,
        attestation_public_key: None,
        in_flight_operation_ids: Vec::new(),
    }
}

fn make_sandbox_policy(network_id: Option<&str>, dns_name: Option<&str>) -> SandboxPolicy {
    SandboxPolicy {
        network: NetworkPolicy {
            private_network_id: network_id.map(ToOwned::to_owned),
            private_dns_name: dns_name.map(ToOwned::to_owned),
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    }
}

fn make_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "rootfs.ext4".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(3_600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(120),
    }
}

async fn spawn_tcp_tag_server(tag: &'static str) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp mock");
    let addr = listener.local_addr().expect("tcp local addr");
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0_u8; 1024];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let mut reply = Vec::with_capacity(tag.len() + 1 + n);
                                    reply.extend_from_slice(tag.as_bytes());
                                    reply.push(b':');
                                    reply.extend_from_slice(&buf[..n]);
                                    if stream.write_all(&reply).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    (addr, tx)
}

async fn spawn_udp_tag_server(tag: &'static str) -> (SocketAddr, watch::Sender<bool>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp mock");
    let addr = sock.local_addr().expect("udp local addr");
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        loop {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                recvd = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = recvd else {
                        break;
                    };
                    let mut reply = Vec::with_capacity(tag.len() + 1 + n);
                    reply.extend_from_slice(tag.as_bytes());
                    reply.push(b':');
                    reply.extend_from_slice(&buf[..n]);
                    let _ = sock.send_to(&reply, peer).await;
                }
            }
        }
    });
    (addr, tx)
}

async fn send_udp_dns_query(
    dns_addr: SocketAddr,
    tx_id: u16,
    qname: &str,
    qtype: u16,
) -> mabox_proxy::private_mesh::ParsedDnsReply {
    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind dns client");
    let query = encode_dns_query(tx_id, qname, qtype);
    client
        .send_to(&query, dns_addr)
        .await
        .expect("send dns query");
    let mut buf = [0_u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("dns timeout")
        .expect("dns recv");
    decode_dns_reply(&buf[..n]).expect("decode dns reply")
}

async fn create_and_start_sandbox(
    repo: &Arc<SqliteStore>,
    server: &ControlServer,
    tenant: &str,
    sandbox: &str,
    node_id: &str,
    network_id: Option<&str>,
    dns_name: Option<&str>,
) -> (u64, u64) {
    let key = SandboxKey {
        tenant: tenant.to_owned(),
        sandbox: SandboxId::new(sandbox).expect("sandbox"),
    };
    let req = CreateRequest {
        key: key.clone(),
        spec: make_spec(),
        idempotency_key: IdempotencyKey::new(format!("create-{tenant}-{sandbox}")).expect("idem"),
        now_unix_ms: 10_000,
    };
    let op = repo
        .create_with_policy(&req, &make_sandbox_policy(network_id, dns_name))
        .expect("create sandbox");
    let cmd = repo
        .assign_node(
            &key,
            &NodeId::new(node_id).expect("node_id"),
            op.sandbox.revision,
            &IdempotencyKey::new(format!("assign-{tenant}-{sandbox}")).expect("assign idem"),
        )
        .expect("assign node");
    let generation = cmd.generation;
    let fence = cmd.fence_token;
    server
        .apply_node_event_typed(
            tenant,
            sandbox,
            &NodeEvent {
                operation_id: cmd.operation_id,
                sandbox: sandbox.to_owned(),
                observed: SandboxStateWire::Running,
                generation,
                fence_token: fence,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            None,
            None,
        )
        .await
        .expect("mark running");
    (generation, fence)
}

async fn snapshot_running_sandbox(
    repo: &Arc<SqliteStore>,
    server: &ControlServer,
    tenant: &str,
    sandbox: &str,
) {
    let key = SandboxKey {
        tenant: tenant.to_owned(),
        sandbox: SandboxId::new(sandbox).expect("sandbox"),
    };
    let rec = server
        .get_sandbox_typed(tenant, sandbox)
        .await
        .expect("get sandbox for snapshot");
    let cp_id = format!("cp-{sandbox}-1");
    let op = repo
        .request_node_command(
            &key,
            rec.revision,
            &IdempotencyKey::new(format!("snap-{tenant}-{sandbox}")).expect("snap idem"),
            OperationKind::Snapshot,
            DesiredState::Running,
            &NodeCommandKind::Snapshot {
                checkpoint_id: cp_id.clone(),
            },
        )
        .expect("request snapshot");
    server
        .apply_node_event_typed(
            tenant,
            sandbox,
            &NodeEvent {
                operation_id: op.operation_id,
                sandbox: sandbox.to_owned(),
                observed: SandboxStateWire::Running,
                generation: op.sandbox.runtime_generation,
                fence_token: op.sandbox.fence_token,
                checkpoint: Some(CheckpointRef {
                    source_sandbox: sandbox.to_owned(),
                    checkpoint_id: cp_id,
                }),
                error: None,
                attestation: None,
            },
            None,
            None,
        )
        .await
        .expect("apply snapshot event");
}

#[derive(Clone)]
struct InProcessControlTransport {
    server: Arc<ControlServer>,
}

impl ControlTransport for InProcessControlTransport {
    async fn poll(&self, request: WorkerPollRequest) -> Result<WorkerPollResponse, String> {
        let out = self
            .server
            .poll_node_all_typed(TypedNodePoll {
                node_id: request.node_id,
                capacity_cpu: request.capacity_cpu,
                capacity_memory_mib: request.capacity_memory_mib,
                now_unix_ms: request.now_unix_ms,
                restarted: request.restarted,
                wait_ms: request.wait_ms,
                physical_cpu: request.physical_cpu,
                physical_memory_mib: request.physical_memory_mib,
                host_memory_used_pct: request.host_memory_used_pct,
                host_cpu_used_pct: request.host_cpu_used_pct,
                preempting: request.preempting,
                pool: request.pool,
                active_ingress_sandboxes: request.active_ingress_sandboxes,
                recent_activity_sandboxes: request.recent_activity_sandboxes,
                cached_artifacts: request.cached_artifacts,
                peer_advertise_addr: request.peer_advertise_addr,
                mesh_advertise_addr: request.mesh_advertise_addr,
                release_id: request.release_id,
                agent_version: request.agent_version,
                supported_compat_classes: request.supported_compat_classes,
                reattach_capable: request.reattach_capable,
                reattach_mode: request.reattach_mode,
                reattached_sandboxes: request.reattached_sandboxes,
                preserved_sandboxes: request.preserved_sandboxes,
                supports_direct_exec: request.supports_direct_exec,
                isolation_classes: request.isolation_classes,
                capabilities: request.capabilities,
                capacity_cpu_millicores: request.capacity_cpu_millicores,
                capacity_gpus: request.capacity_gpus,
                gpu_model: request.gpu_model,
                gpu_vram_mib: request.gpu_vram_mib,
                cuda_driver_version: request.cuda_driver_version,
                gpu_arch: request.gpu_arch,
                cuda_checkpoint_available: request.cuda_checkpoint_available,
                trusted_tenant_scope: request.trusted_tenant_scope,
                availability_zone: request.availability_zone,
                role: request.role,
                host_zram: request.host_zram,
                surplus_telemetry: request.surplus_telemetry,
                rdma_topology_domain: None,
                attestation_public_key: None,
                in_flight_operation_ids: request.in_flight_operation_ids,
            })
            .await
            .map_err(|e| e.to_string())?;
        Ok(WorkerPollResponse {
            commands: out.commands,
            execs: out.execs,
            edge_tunnel_addrs: Vec::new(),
            template_builds: out.template_builds,
            checkpoint_deletes: out.checkpoint_deletes,
            volume_deletes: out.volume_deletes,
            volume_forks: out.volume_forks,
            exec_signals: out.exec_signals,
            data_rpcs: out.data_rpcs,
            artifact_prewarms: out.artifact_prewarms,
            cache_nodes: out.cache_nodes,
            private_networks: out.private_networks,
            orphan_reaps: Vec::new(),
        })
    }

    async fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        _telemetry: SandboxTelemetrySnapshot,
    ) -> Result<(), String> {
        self.server
            .apply_node_event_typed(&tenant, &sandbox, &event, None, None)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> Result<(), String> {
        self.server
            .apply_exec_result_typed(&tenant, &sandbox, &result)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Scenario 1:
/// Same-host TCP & UDP communication + constant `NETNS_GUEST_IP` (`169.254.0.21`)
/// & `NETNS_GUEST_MAC` (`06:00:a9:fe:00:15`) invariance across pause/resume/fork.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn same_host_tcp_udp_and_constant_guest_ip_across_pause_resume_fork() {
    let dir = unique_test_dir("same-host");
    let repo = Arc::new(SqliteStore::open(dir.join("control.db")).expect("sqlite"));
    let server = ControlServer::from_repository(repo.clone()).expect("server");

    let mesh_mgr = NodePrivateMeshManager::start_local_single_node("node-1", None)
        .await
        .expect("start mesh");
    let _ = server
        .poll_node_all_typed(empty_poll("node-1", Some(mesh_mgr.advertise_addr())))
        .await
        .expect("register node-1");

    let net = server
        .create_private_network_typed(&CreatePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            network_id: "net-a".to_owned(),
            environment: Some("staging".to_owned()),
            ipv6_prefix: None,
            ipv4_cidr: None,
            default_intra_policy: PrivateNetworkPolicyMode::AllowAll,
            intra_rules: Vec::new(),
            auto_wake_paused: true,
            idempotency_key: Some("idem-net-a".to_owned()),
            now_unix_ms: 10_000,
        })
        .await
        .expect("create net-a");

    let (api_gen, api_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "sb-api",
        "node-1",
        Some("net-a"),
        Some("api"),
    )
    .await;
    let (db_gen, db_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "sb-db",
        "node-1",
        Some("net-a"),
        Some("db"),
    )
    .await;

    let poll = server
        .poll_node_all_typed(empty_poll("node-1", Some(mesh_mgr.advertise_addr())))
        .await
        .expect("poll node-1");
    assert_eq!(poll.private_networks.len(), 1);
    mesh_mgr.apply_control_sync(&poll.private_networks);

    let (tcp_addr, tcp_stop) = spawn_tcp_tag_server("PG-LOCAL").await;
    let (udp_addr, udp_stop) = spawn_udp_tag_server("UDP-LOCAL").await;

    let endpoints = server
        .list_private_network_endpoints_typed("acme", "net-a")
        .await
        .expect("endpoints");
    let api_ep = endpoints
        .iter()
        .find(|e| e.sandbox_id == "sb-api")
        .expect("api ep");
    let db_ep = endpoints
        .iter()
        .find(|e| e.sandbox_id == "sb-db")
        .expect("db ep");
    let api_v4: Ipv4Addr = api_ep.ipv4.parse().expect("api v4");
    let api_v6: Ipv6Addr = api_ep.ipv6.parse().expect("api v6");
    let db_v4: Ipv4Addr = db_ep.ipv4.parse().expect("db v4");
    let db_v6: Ipv6Addr = db_ep.ipv6.parse().expect("db v6");

    mesh_mgr
        .mesh_node()
        .register_local_sandbox(LocalMeshSandbox {
            tenant: "acme".to_owned(),
            network_id: "net-a".to_owned(),
            sandbox_id: "sb-api".to_owned(),
            dns_label: "api".to_owned(),
            assigned_ipv4: api_v4,
            assigned_ipv6: api_v6,
            guest_constant_ip: NETNS_GUEST_IP,
            generation: api_gen,
            fence_token: api_fence,
            phase: PureMeshEndpointPhase::Running,
            backend: LocalMeshBackend::LocalPorts {
                tcp_ports: BTreeMap::new(),
                udp_ports: BTreeMap::new(),
            },
        });
    mesh_mgr
        .mesh_node()
        .register_local_sandbox(LocalMeshSandbox {
            tenant: "acme".to_owned(),
            network_id: "net-a".to_owned(),
            sandbox_id: "sb-db".to_owned(),
            dns_label: "db".to_owned(),
            assigned_ipv4: db_v4,
            assigned_ipv6: db_v6,
            guest_constant_ip: NETNS_GUEST_IP,
            generation: db_gen,
            fence_token: db_fence,
            phase: PureMeshEndpointPhase::Running,
            backend: LocalMeshBackend::LocalPorts {
                tcp_ports: BTreeMap::from([(5432, tcp_addr)]),
                udp_ports: BTreeMap::from([(5353, udp_addr)]),
            },
        });

    let caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("net-a".to_owned()),
        sandbox_id: "sb-api".to_owned(),
        dns_label: "api".to_owned(),
        expected_src_ip: IpAddr::V4(api_v4),
        packet_src_ip: IpAddr::V4(api_v4),
        phase: PureMeshEndpointPhase::Running,
    };

    // Real RFC 1035 split-horizon UDP DNS responder check for both A and AAAA.
    let dns = mesh_mgr
        .spawn_split_horizon_dns(SocketAddr::from(([127, 0, 0, 1], 0)), caller.clone(), None)
        .await
        .expect("spawn dns");
    let a_reply = send_udp_dns_query(dns.local_addr(), 0x1001, "db.internal", 1).await;
    assert_eq!(a_reply.rcode, 0);
    assert_eq!(a_reply.ipv4s, vec![db_v4]);
    let aaaa_reply = send_udp_dns_query(dns.local_addr(), 0x1002, "db.net-a.internal", 28).await;
    assert_eq!(aaaa_reply.rcode, 0);
    assert_eq!(aaaa_reply.ipv6s, vec![db_v6]);

    // Same-host zero-hop TCP stream by internal DNS name.
    let mut tcp_stream = mesh_mgr
        .mesh_node()
        .open_tcp_stream(
            &caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5432,
        )
        .await
        .expect("open same-host tcp");
    tcp_stream.write_all(b"SELECT 1").await.expect("tcp write");
    let mut buf = [0_u8; 64];
    let n = tcp_stream.read(&mut buf).await.expect("tcp read");
    assert_eq!(&buf[..n], b"PG-LOCAL:SELECT 1");
    drop(tcp_stream);

    // Same-host zero-hop TCP stream by direct IPv6 ULA address.
    let mut tcp_v6 = mesh_mgr
        .mesh_node()
        .open_tcp_stream(&caller, &MeshDialTarget::Ip(IpAddr::V6(db_v6)), 5432)
        .await
        .expect("open same-host ipv6 tcp");
    tcp_v6.write_all(b"PING6").await.expect("tcp6 write");
    let n = tcp_v6.read(&mut buf).await.expect("tcp6 read");
    assert_eq!(&buf[..n], b"PG-LOCAL:PING6");
    drop(tcp_v6);

    // Same-host zero-hop UDP datagram.
    let udp_reply = mesh_mgr
        .mesh_node()
        .exchange_udp_datagram(
            &caller,
            &MeshDialTarget::InternalHost("db.net-a.internal".to_owned()),
            5353,
            b"hello-udp",
            Duration::from_secs(2),
        )
        .await
        .expect("same-host udp");
    assert_eq!(udp_reply, b"UDP-LOCAL:hello-udp");

    let m = mesh_mgr.mesh_node().metrics();
    assert_eq!(m.same_host_tcp_flows.load(Ordering::Relaxed), 2);
    assert_eq!(m.cross_host_tcp_flows.load(Ordering::Relaxed), 0);
    assert_eq!(m.same_host_udp_datagrams.load(Ordering::Relaxed), 1);

    // ADR-013 constant-IP invariance across pause -> resume -> fork using TapSlotPool (DryRun netns).
    let tap_cfg = TapNetworkConfig {
        enabled: true,
        backend: TapBackendKind::DryRun,
        pool: TapPoolConfig {
            enabled: true,
            use_netns: true,
            new_slots_target: 3,
            reused_slots_capacity: 4,
            return_delay_ms: 10,
            teardown_workers: 1,
        },
        ..TapNetworkConfig::default()
    };
    let tap_pool = TapSlotPool::new(tap_cfg.clone()).expect("tap pool");
    assert!(tap_pool.wait_until_new_pool_ready(3, Duration::from_secs(3)));

    let mesh_policy = NetworkPolicy {
        mode: NetworkMode::Tap,
        private_network_id: Some("net-a".to_owned()),
        private_dns_name: Some("db".to_owned()),
        ..NetworkPolicy::default()
    };
    assert!(
        !is_default_pool_policy(&mesh_policy),
        "private mesh sandboxes must install scoped mesh nftables rules instead of reusing generic pool rules"
    );

    let sb_db_dir = dir.join("sb-db-tap");
    let sb_fork_dir = dir.join("sb-db-fork-tap");
    std::fs::create_dir_all(&sb_db_dir).expect("mkdir sb-db-tap");
    std::fs::create_dir_all(&sb_fork_dir).expect("mkdir sb-db-fork-tap");

    let att_initial = tap_pool.acquire(&mesh_policy, &sb_db_dir).expect("acquire");
    assert_eq!(att_initial.effective_guest_ip(), NETNS_GUEST_IP);
    assert_eq!(att_initial.guest_mac, NETNS_GUEST_MAC);
    assert!(!att_initial.needs_guest_rebind());

    // Pause -> fence -> resume -> unfence: guest IP/MAC never change!
    tap_pool
        .fence_slot(&att_initial, &sb_db_dir)
        .expect("fence on pause");
    tap_pool
        .unfence_slot(&att_initial, &mesh_policy, &sb_db_dir)
        .expect("unfence on resume");
    assert_eq!(att_initial.effective_guest_ip(), NETNS_GUEST_IP);
    assert_eq!(att_initial.guest_mac, NETNS_GUEST_MAC);

    // Fork into a second slot: unique host_veth/guest_ip on host, IDENTICAL in-guest 169.254.0.21!
    let att_fork = tap_pool
        .acquire(&mesh_policy, &sb_fork_dir)
        .expect("acquire fork slot");
    assert_ne!(att_fork.slot, att_initial.slot);
    assert_ne!(att_fork.guest_ip, att_initial.guest_ip);
    assert_eq!(att_fork.effective_guest_ip(), NETNS_GUEST_IP);
    assert_eq!(att_fork.guest_mac, NETNS_GUEST_MAC);
    assert!(!att_fork.needs_guest_rebind());

    // Verify rendered host-side mesh nftables ruleset allows ONLY net.ipv4_cidr + host DNS and blocks IMDS.
    let tap_mesh_spec = PrivateMeshTapSpec {
        network_id: "net-a".to_owned(),
        mesh_ipv4_cidr: net.ipv4_cidr.clone(),
        host_dns_port: 53,
    };
    let ruleset = render_host_table_slot_ruleset_with_mesh(
        &att_fork,
        &mesh_policy,
        &tap_cfg,
        Some(&tap_mesh_spec),
        false,
    )
    .expect("render mesh nftables");
    assert!(ruleset.contains(&format!("ip saddr != {} drop", att_fork.guest_ip)));
    assert!(ruleset.contains(&format!("ip daddr {} accept", net.ipv4_cidr)));
    assert!(ruleset.contains(&format!(
        "ip daddr {} udp dport 53 accept",
        att_fork.host_ip
    )));
    assert!(ruleset.contains("169.254.0.0/16"));
    assert!(ruleset.contains("100.64.0.0/10"));
    assert!(ruleset.contains("fe80::/10"));

    // Verify local mesh record also reports constant guest IP.
    assert_eq!(
        mesh_mgr
            .mesh_node()
            .get_local_sandbox("sb-db")
            .expect("local db")
            .guest_constant_ip,
        NETNS_GUEST_IP
    );

    tap_pool.release(&att_initial, &sb_db_dir);
    tap_pool.release(&att_fork, &sb_fork_dir);
    tap_pool.shutdown();
    dns.shutdown();
    mesh_mgr.shutdown();
    let _ = tcp_stop.send(true);
    let _ = udp_stop.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Scenario 2:
/// Cross-host encrypted mTLS + HMAC-SHA256 TCP & UDP forwarding with scoped
/// control-plane poll sync and red-team tampered-envelope rejection.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cross_host_encrypted_mtls_tcp_udp_and_tampered_envelope_rejection() {
    let dir = unique_test_dir("cross-host");
    let repo = Arc::new(SqliteStore::open(dir.join("control.db")).expect("sqlite"));
    let server = ControlServer::from_repository(repo.clone()).expect("server");

    let mut ids =
        generate_mesh_cluster_mtls(&["node-1.mesh.local", "node-2.mesh.local"]).expect("mtls");
    let id2 = ids.pop().expect("id2");
    let id1 = ids.pop().expect("id1");
    let cluster_secret = generate_mesh_cluster_secret().expect("secret");

    let node1_mesh = PrivateMeshNode::start(PrivateMeshNodeConfig {
        node_id: "node-1".to_owned(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        cluster_secret: cluster_secret.clone(),
        tls_identity: id1,
        auto_wake: None,
        auto_wake_timeout: Duration::from_secs(5),
    })
    .await
    .expect("start node-1 mesh");
    let node2_mesh = PrivateMeshNode::start(PrivateMeshNodeConfig {
        node_id: "node-2".to_owned(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        cluster_secret: cluster_secret.clone(),
        tls_identity: id2,
        auto_wake: None,
        auto_wake_timeout: Duration::from_secs(5),
    })
    .await
    .expect("start node-2 mesh");

    let addr1 = format!("127.0.0.1:{}", node1_mesh.listen_addr().port());
    let addr2 = format!("127.0.0.1:{}", node2_mesh.listen_addr().port());
    let mgr1 = NodePrivateMeshManager::from_mesh_node(node1_mesh, addr1.clone());
    let mgr2 = NodePrivateMeshManager::from_mesh_node(node2_mesh, addr2.clone());

    let _ = server
        .poll_node_all_typed(empty_poll("node-1", Some(&addr1)))
        .await
        .expect("poll node-1 init");
    let _ = server
        .poll_node_all_typed(empty_poll("node-2", Some(&addr2)))
        .await
        .expect("poll node-2 init");
    let _ = server
        .poll_node_all_typed(empty_poll("node-3", Some("127.0.0.1:19999")))
        .await
        .expect("poll node-3 init");

    let _net = server
        .create_private_network_typed(&CreatePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            network_id: "prod".to_owned(),
            environment: Some("production".to_owned()),
            ipv6_prefix: None,
            ipv4_cidr: None,
            default_intra_policy: PrivateNetworkPolicyMode::AllowAll,
            intra_rules: Vec::new(),
            auto_wake_paused: true,
            idempotency_key: Some("idem-prod-xhost".to_owned()),
            now_unix_ms: 10_000,
        })
        .await
        .expect("create prod");

    let (api_gen, api_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "sb-api",
        "node-1",
        Some("prod"),
        Some("api"),
    )
    .await;
    let (db_gen, db_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "sb-db",
        "node-2",
        Some("prod"),
        Some("db"),
    )
    .await;

    // Scoped propagation check: node-1 and node-2 receive prod; unrelated node-3 receives nothing!
    let p1 = server
        .poll_node_all_typed(empty_poll("node-1", Some(&addr1)))
        .await
        .expect("poll node-1");
    let p2 = server
        .poll_node_all_typed(empty_poll("node-2", Some(&addr2)))
        .await
        .expect("poll node-2");
    let p3 = server
        .poll_node_all_typed(empty_poll("node-3", Some("127.0.0.1:19999")))
        .await
        .expect("poll node-3");
    assert_eq!(p1.private_networks.len(), 1);
    assert_eq!(p2.private_networks.len(), 1);
    assert_eq!(
        p3.private_networks.len(),
        0,
        "unrelated node must NEVER receive private network routing metadata"
    );

    mgr1.apply_control_sync(&p1.private_networks);
    mgr2.apply_control_sync(&p2.private_networks);

    let endpoints = &p1.private_networks[0].endpoints;
    let api_ep = endpoints
        .iter()
        .find(|e| e.sandbox_id == "sb-api")
        .expect("api ep");
    let db_ep = endpoints
        .iter()
        .find(|e| e.sandbox_id == "sb-db")
        .expect("db ep");
    assert_eq!(db_ep.target_node_addr.as_deref(), Some(addr2.as_str()));

    let api_v4: Ipv4Addr = api_ep.ipv4.parse().expect("api v4");
    let api_v6: Ipv6Addr = api_ep.ipv6.parse().expect("api v6");
    let db_v4: Ipv4Addr = db_ep.ipv4.parse().expect("db v4");
    let db_v6: Ipv6Addr = db_ep.ipv6.parse().expect("db v6");

    let (tcp_addr, tcp_stop) = spawn_tcp_tag_server("PG-NODE2").await;
    let (udp_addr, udp_stop) = spawn_udp_tag_server("UDP-NODE2").await;

    mgr1.mesh_node().register_local_sandbox(LocalMeshSandbox {
        tenant: "acme".to_owned(),
        network_id: "prod".to_owned(),
        sandbox_id: "sb-api".to_owned(),
        dns_label: "api".to_owned(),
        assigned_ipv4: api_v4,
        assigned_ipv6: api_v6,
        guest_constant_ip: NETNS_GUEST_IP,
        generation: api_gen,
        fence_token: api_fence,
        phase: PureMeshEndpointPhase::Running,
        backend: LocalMeshBackend::LocalPorts {
            tcp_ports: BTreeMap::new(),
            udp_ports: BTreeMap::new(),
        },
    });
    mgr2.mesh_node().register_local_sandbox(LocalMeshSandbox {
        tenant: "acme".to_owned(),
        network_id: "prod".to_owned(),
        sandbox_id: "sb-db".to_owned(),
        dns_label: "db".to_owned(),
        assigned_ipv4: db_v4,
        assigned_ipv6: db_v6,
        guest_constant_ip: NETNS_GUEST_IP,
        generation: db_gen,
        fence_token: db_fence,
        phase: PureMeshEndpointPhase::Running,
        backend: LocalMeshBackend::LocalPorts {
            tcp_ports: BTreeMap::from([(5432, tcp_addr)]),
            udp_ports: BTreeMap::from([(5353, udp_addr)]),
        },
    });

    let caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("prod".to_owned()),
        sandbox_id: "sb-api".to_owned(),
        dns_label: "api".to_owned(),
        expected_src_ip: IpAddr::V4(api_v4),
        packet_src_ip: IpAddr::V4(api_v4),
        phase: PureMeshEndpointPhase::Running,
    };

    // 1) Cross-host encrypted mTLS+HMAC TCP flow (Node 1 -> Node 2).
    let mut stream = mgr1
        .mesh_node()
        .open_tcp_stream(
            &caller,
            &MeshDialTarget::InternalHost("db.prod.internal".to_owned()),
            5432,
        )
        .await
        .expect("open cross-host mTLS tcp");
    stream.write_all(b"TXN-COMMIT").await.expect("write");
    let mut buf = [0_u8; 64];
    let n = stream.read(&mut buf).await.expect("read");
    assert_eq!(&buf[..n], b"PG-NODE2:TXN-COMMIT");
    drop(stream);

    // 2) Cross-host encrypted mTLS+HMAC UDP datagram (Node 1 -> Node 2).
    let udp_resp = mgr1
        .mesh_node()
        .exchange_udp_datagram(
            &caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5353,
            b"metric-ping",
            Duration::from_secs(2),
        )
        .await
        .expect("cross-host udp");
    assert_eq!(udp_resp, b"UDP-NODE2:metric-ping");

    assert_eq!(
        mgr1.mesh_node()
            .metrics()
            .cross_host_tcp_flows
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        mgr1.mesh_node()
            .metrics()
            .cross_host_udp_datagrams
            .load(Ordering::Relaxed),
        1
    );

    // 3) Red-team tampered envelope rejection on Node 2.
    let base_env = MeshFlowEnvelope {
        version: mabox_proxy::private_mesh::MESH_ENVELOPE_VERSION,
        proto: MeshTransportProto::Tcp,
        src_node_id: "node-1".to_owned(),
        tenant_id: "acme".to_owned(),
        network_id: "prod".to_owned(),
        src_sandbox_id: "sb-api".to_owned(),
        src_name: "api".to_owned(),
        src_ip: IpAddr::V4(api_v4),
        dst_sandbox_id: "sb-db".to_owned(),
        dst_name: "db".to_owned(),
        dst_ip: IpAddr::V4(db_v4),
        dst_port: 5432,
        target_generation: db_gen,
        target_fence_token: db_fence,
        timestamp_unix_ms: 10_000,
        mac_hex: String::new(),
    };

    // (a) Tampered HMAC tag.
    let mut bad_mac = base_env.clone();
    bad_mac.sign(&cluster_secret).expect("sign");
    bad_mac.mac_hex = "00".repeat(32);
    let ack = mgr1
        .mesh_node()
        .send_raw_envelope_for_verification(&addr2, &bad_mac)
        .await
        .expect("receive ack for bad mac");
    assert!(!ack.ok, "invalid HMAC must be rejected by receiver");

    // (b) Re-signed with spoofed tenant_id.
    let mut bad_tenant = base_env.clone();
    bad_tenant.tenant_id = "beta".to_owned();
    bad_tenant.sign(&cluster_secret).expect("sign");
    let ack = mgr1
        .mesh_node()
        .send_raw_envelope_for_verification(&addr2, &bad_tenant)
        .await
        .expect("receive ack for wrong tenant");
    assert!(
        !ack.ok,
        "cross-tenant envelope must be rejected by receiver"
    );

    // (c) Re-signed with spoofed network_id.
    let mut bad_net = base_env.clone();
    bad_net.network_id = "other-net".to_owned();
    bad_net.sign(&cluster_secret).expect("sign");
    let ack = mgr1
        .mesh_node()
        .send_raw_envelope_for_verification(&addr2, &bad_net)
        .await
        .expect("receive ack for wrong network");
    assert!(
        !ack.ok,
        "cross-network envelope must be rejected by receiver"
    );

    // (d) Re-signed with stale target_generation.
    let mut stale_gen = base_env.clone();
    stale_gen.target_generation = db_gen.saturating_sub(1);
    stale_gen.sign(&cluster_secret).expect("sign");
    let ack = mgr1
        .mesh_node()
        .send_raw_envelope_for_verification(&addr2, &stale_gen)
        .await
        .expect("receive ack for stale gen");
    assert!(
        !ack.ok,
        "stale target generation envelope must be rejected by receiver"
    );

    mgr1.shutdown();
    mgr2.shutdown();
    let _ = tcp_stop.send(true);
    let _ = udp_stop.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Scenario 3:
/// Cross-tenant, cross-network, detached-caller, spoofed-source-IP, L4
/// intra-network rules, and IMDS/RFC1918 fail-closed isolation.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cross_tenant_cross_network_spoofing_l4_and_imds_fail_closed() {
    let dir = unique_test_dir("isolation");
    let repo = Arc::new(SqliteStore::open(dir.join("control.db")).expect("sqlite"));
    let server = ControlServer::from_repository(repo.clone()).expect("server");

    let mgr = NodePrivateMeshManager::start_local_single_node("node-1", None)
        .await
        .expect("start mesh");
    let _ = server
        .poll_node_all_typed(empty_poll("node-1", Some(mgr.advertise_addr())))
        .await
        .expect("register node-1");

    // acme/net-a with strict DenyByDefault L4 policy allowing ONLY api -> db:5432 TCP.
    let net_a = server
        .create_private_network_typed(&CreatePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            network_id: "net-a".to_owned(),
            environment: None,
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
            idempotency_key: Some("iso-net-a".to_owned()),
            now_unix_ms: 10_000,
        })
        .await
        .expect("create acme/net-a");

    // acme/net-b (same tenant, different network).
    let _net_b = server
        .create_private_network_typed(&CreatePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            network_id: "net-b".to_owned(),
            environment: None,
            ipv6_prefix: None,
            ipv4_cidr: None,
            default_intra_policy: PrivateNetworkPolicyMode::AllowAll,
            intra_rules: Vec::new(),
            auto_wake_paused: true,
            idempotency_key: Some("iso-net-b".to_owned()),
            now_unix_ms: 10_000,
        })
        .await
        .expect("create acme/net-b");

    // beta/net-a (different tenant, SAME network_id string "net-a"!).
    let _beta_net_a = server
        .create_private_network_typed(&CreatePrivateNetworkRequest {
            tenant: "beta".to_owned(),
            network_id: "net-a".to_owned(),
            environment: None,
            ipv6_prefix: None,
            ipv4_cidr: None,
            default_intra_policy: PrivateNetworkPolicyMode::AllowAll,
            intra_rules: Vec::new(),
            auto_wake_paused: true,
            idempotency_key: Some("iso-beta-net-a".to_owned()),
            now_unix_ms: 10_000,
        })
        .await
        .expect("create beta/net-a");

    let (api_gen, api_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "acme-api",
        "node-1",
        Some("net-a"),
        Some("api"),
    )
    .await;
    let (worker_gen, worker_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "acme-worker",
        "node-1",
        Some("net-a"),
        Some("worker"),
    )
    .await;
    let (db_gen, db_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "acme-db",
        "node-1",
        Some("net-a"),
        Some("db"),
    )
    .await;
    let (secret_gen, secret_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "acme-secret",
        "node-1",
        Some("net-b"),
        Some("secret"),
    )
    .await;
    let (beta_gen, beta_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "beta",
        "beta-attacker",
        "node-1",
        Some("net-a"),
        Some("attacker"),
    )
    .await;

    let poll = server
        .poll_node_all_typed(empty_poll("node-1", Some(mgr.advertise_addr())))
        .await
        .expect("poll node-1");
    assert_eq!(poll.private_networks.len(), 3);
    mgr.apply_control_sync(&poll.private_networks);

    let (db_tcp, db_stop) = spawn_tcp_tag_server("ACME-DB").await;
    let (secret_tcp, secret_stop) = spawn_tcp_tag_server("NETB-SECRET").await;

    let find_ips = |tenant: &str, net_id: &str, sb: &str| -> (Ipv4Addr, Ipv6Addr) {
        let ep = poll
            .private_networks
            .iter()
            .find(|s| s.network.tenant == tenant && s.network.network_id == net_id)
            .expect("net sync")
            .endpoints
            .iter()
            .find(|e| e.sandbox_id == sb)
            .expect("ep");
        (ep.ipv4.parse().unwrap(), ep.ipv6.parse().unwrap())
    };
    let (api_v4, api_v6) = find_ips("acme", "net-a", "acme-api");
    let (worker_v4, worker_v6) = find_ips("acme", "net-a", "acme-worker");
    let (db_v4, db_v6) = find_ips("acme", "net-a", "acme-db");
    let (secret_v4, secret_v6) = find_ips("acme", "net-b", "acme-secret");
    let (beta_v4, beta_v6) = find_ips("beta", "net-a", "beta-attacker");

    for (tenant, net_id, sb_id, label, v4, v6, generation, fence, tcp_ports) in [
        (
            "acme",
            "net-a",
            "acme-api",
            "api",
            api_v4,
            api_v6,
            api_gen,
            api_fence,
            BTreeMap::new(),
        ),
        (
            "acme",
            "net-a",
            "acme-worker",
            "worker",
            worker_v4,
            worker_v6,
            worker_gen,
            worker_fence,
            BTreeMap::new(),
        ),
        (
            "acme",
            "net-a",
            "acme-db",
            "db",
            db_v4,
            db_v6,
            db_gen,
            db_fence,
            BTreeMap::from([(5432, db_tcp), (6379, db_tcp)]),
        ),
        (
            "acme",
            "net-b",
            "acme-secret",
            "secret",
            secret_v4,
            secret_v6,
            secret_gen,
            secret_fence,
            BTreeMap::from([(5432, secret_tcp)]),
        ),
        (
            "beta",
            "net-a",
            "beta-attacker",
            "attacker",
            beta_v4,
            beta_v6,
            beta_gen,
            beta_fence,
            BTreeMap::new(),
        ),
    ] {
        mgr.mesh_node().register_local_sandbox(LocalMeshSandbox {
            tenant: tenant.to_owned(),
            network_id: net_id.to_owned(),
            sandbox_id: sb_id.to_owned(),
            dns_label: label.to_owned(),
            assigned_ipv4: v4,
            assigned_ipv6: v6,
            guest_constant_ip: NETNS_GUEST_IP,
            generation,
            fence_token: fence,
            phase: PureMeshEndpointPhase::Running,
            backend: LocalMeshBackend::LocalPorts {
                tcp_ports,
                udp_ports: BTreeMap::new(),
            },
        });
    }

    let api_caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("net-a".to_owned()),
        sandbox_id: "acme-api".to_owned(),
        dns_label: "api".to_owned(),
        expected_src_ip: IpAddr::V4(api_v4),
        packet_src_ip: IpAddr::V4(api_v4),
        phase: PureMeshEndpointPhase::Running,
    };
    let worker_caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("net-a".to_owned()),
        sandbox_id: "acme-worker".to_owned(),
        dns_label: "worker".to_owned(),
        expected_src_ip: IpAddr::V4(worker_v4),
        packet_src_ip: IpAddr::V4(worker_v4),
        phase: PureMeshEndpointPhase::Running,
    };
    let beta_caller = MeshCallerContext {
        tenant: "beta".to_owned(),
        network_id: Some("net-a".to_owned()),
        sandbox_id: "beta-attacker".to_owned(),
        dns_label: "attacker".to_owned(),
        expected_src_ip: IpAddr::V4(beta_v4),
        packet_src_ip: IpAddr::V4(beta_v4),
        phase: PureMeshEndpointPhase::Running,
    };
    let detached_caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: None,
        sandbox_id: "acme-airgapped".to_owned(),
        dns_label: "airgapped".to_owned(),
        expected_src_ip: IpAddr::V4(NETNS_GUEST_IP),
        packet_src_ip: IpAddr::V4(NETNS_GUEST_IP),
        phase: PureMeshEndpointPhase::Running,
    };

    // Split-horizon UDP DNS isolation checks.
    let api_dns = mgr
        .spawn_split_horizon_dns(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            api_caller.clone(),
            None,
        )
        .await
        .expect("api dns");
    let beta_dns = mgr
        .spawn_split_horizon_dns(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            beta_caller.clone(),
            None,
        )
        .await
        .expect("beta dns");
    let detached_dns = mgr
        .spawn_split_horizon_dns(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            detached_caller.clone(),
            None,
        )
        .await
        .expect("detached dns");

    // Allowed same-network lookup.
    assert_eq!(
        send_udp_dns_query(api_dns.local_addr(), 1, "db.internal", 1)
            .await
            .rcode,
        0
    );
    // Cross-network lookup -> NXDOMAIN (3).
    assert_eq!(
        send_udp_dns_query(api_dns.local_addr(), 2, "secret.net-b.internal", 1)
            .await
            .rcode,
        3
    );
    // Cross-tenant lookup with IDENTICAL network_id "net-a" -> NXDOMAIN (3)!
    assert_eq!(
        send_udp_dns_query(beta_dns.local_addr(), 3, "db.net-a.internal", 1)
            .await
            .rcode,
        3
    );
    assert_eq!(
        send_udp_dns_query(beta_dns.local_addr(), 4, "db.internal", 1)
            .await
            .rcode,
        3
    );
    // Detached default sandbox -> NXDOMAIN (3).
    assert_eq!(
        send_udp_dns_query(detached_dns.local_addr(), 5, "db.internal", 1)
            .await
            .rcode,
        3
    );
    // External domain with no upstream egress DNS -> REFUSED (5).
    assert_eq!(
        send_udp_dns_query(api_dns.local_addr(), 6, "example.com", 1)
            .await
            .rcode,
        5
    );
    // External domain with permitted upstream egress DNS -> forwarded cleanly!
    let mock_upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream_addr = mock_upstream.local_addr().unwrap();
    let (up_tx, mut up_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut qbuf = [0_u8; 512];
        loop {
            tokio::select! {
                _ = up_rx.changed() => break,
                recvd = mock_upstream.recv_from(&mut qbuf) => {
                    let Ok((n, peer)) = recvd else { break };
                    // Minimal RFC 1035 A reply returning 93.184.216.34 for the query.
                    let mut resp = Vec::with_capacity(n + 16);
                    resp.extend_from_slice(&qbuf[..n]);
                    if resp.len() >= 12 {
                        resp[2] = 0x81;
                        resp[3] = 0x80;
                        resp[6] = 0;
                        resp[7] = 1;
                        resp.extend_from_slice(&[
                            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                            93, 184, 216, 34,
                        ]);
                        let _ = mock_upstream.send_to(&resp, peer).await;
                    }
                }
            }
        }
    });
    let api_dns_with_upstream = mgr
        .spawn_split_horizon_dns(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            api_caller.clone(),
            Some(upstream_addr),
        )
        .await
        .expect("api dns with upstream");
    let ext_reply =
        send_udp_dns_query(api_dns_with_upstream.local_addr(), 7, "example.com", 1).await;
    assert_eq!(ext_reply.rcode, 0);
    assert_eq!(ext_reply.ipv4s, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    // Even with upstream DNS configured, cross-network `*.internal` queries NEVER leak upstream!
    assert_eq!(
        send_udp_dns_query(
            api_dns_with_upstream.local_addr(),
            8,
            "secret.net-b.internal",
            1
        )
        .await
        .rcode,
        3
    );
    api_dns_with_upstream.shutdown();
    let _ = up_tx.send(true);

    // L4 policy checks: api -> db:5432 allowed; api -> db:6379 denied; worker -> db:5432 denied.
    let mut allowed = mgr
        .mesh_node()
        .open_tcp_stream(
            &api_caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5432,
        )
        .await
        .expect("api -> db:5432 must be allowed");
    allowed.write_all(b"OK").await.expect("write");
    let mut buf = [0_u8; 32];
    let n = allowed.read(&mut buf).await.expect("read");
    assert_eq!(&buf[..n], b"ACME-DB:OK");
    drop(allowed);

    assert!(matches!(
        mgr.mesh_node()
            .open_tcp_stream(
                &api_caller,
                &MeshDialTarget::InternalHost("db.internal".to_owned()),
                6379
            )
            .await,
        Err(MeshError::Denied(MeshDenyReason::L4PolicyDenied))
    ));
    assert!(matches!(
        mgr.mesh_node()
            .open_tcp_stream(
                &worker_caller,
                &MeshDialTarget::InternalHost("db.internal".to_owned()),
                5432
            )
            .await,
        Err(MeshError::Denied(MeshDenyReason::L4PolicyDenied))
    ));

    // Direct IP cross-network & cross-tenant dial attempts fail closed!
    for forbidden_ip in [IpAddr::V4(secret_v4), IpAddr::V6(secret_v6)] {
        assert!(matches!(
            mgr.mesh_node()
                .open_tcp_stream(&api_caller, &MeshDialTarget::Ip(forbidden_ip), 5432)
                .await,
            Err(MeshError::Denied(_))
        ));
    }
    for forbidden_ip in [IpAddr::V4(db_v4), IpAddr::V6(db_v6)] {
        assert!(matches!(
            mgr.mesh_node()
                .open_tcp_stream(&beta_caller, &MeshDialTarget::Ip(forbidden_ip), 5432)
                .await,
            Err(MeshError::Denied(_))
        ));
    }

    // Spoofed source IP packet fails closed!
    let mut spoofed = api_caller.clone();
    spoofed.packet_src_ip = IpAddr::V4(worker_v4);
    assert!(matches!(
        mgr.mesh_node()
            .open_tcp_stream(&spoofed, &MeshDialTarget::Ip(IpAddr::V4(db_v4)), 5432)
            .await,
        Err(MeshError::Denied(MeshDenyReason::SourceSpoofed))
    ));

    // IMDS, link-local, loopback, and host RFC1918 destinations ALL fail closed!
    let blocked_ips: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(NETNS_GUEST_IP),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    ];
    for &ip in blocked_ips {
        assert!(
            matches!(
                mgr.mesh_node()
                    .open_tcp_stream(&api_caller, &MeshDialTarget::Ip(ip), 80)
                    .await,
                Err(MeshError::Denied(MeshDenyReason::HostOrMetadataBlocked))
            ),
            "expected HostOrMetadataBlocked for {ip}"
        );
    }

    // Host-side TAP nftables oracle verification for mesh slot.
    let tap_cfg = TapNetworkConfig {
        enabled: true,
        backend: TapBackendKind::DryRun,
        ..TapNetworkConfig::default()
    };
    let mut alloc = mabox_node::TapSlotAllocator::default_subnet();
    let att = alloc.allocate_pooled(&tap_cfg).expect("slot");
    let mesh_tap_spec = PrivateMeshTapSpec {
        network_id: "net-a".to_owned(),
        mesh_ipv4_cidr: net_a.ipv4_cidr.clone(),
        host_dns_port: 53,
    };
    let tap_policy = NetworkPolicy {
        mode: NetworkMode::Tap,
        private_network_id: Some("net-a".to_owned()),
        allow_private_ips: true, // Even if true, IMDS & host RFC1918 & other mesh CIDRs stay blocked!
        ..NetworkPolicy::default()
    };

    // Allowed: host split-horizon DNS & own mesh CIDR.
    assert_eq!(
        evaluate_mesh_tap_egress_packet(
            &tap_policy,
            &att,
            &tap_cfg,
            Some(&mesh_tap_spec),
            &PacketProbe {
                direction: NetworkDirection::Egress,
                src_ip: IpAddr::V4(att.guest_ip),
                dst_ip: IpAddr::V4(att.host_ip),
                protocol: "udp".to_owned(),
                dst_port: 53,
            }
        )
        .unwrap(),
        NetworkAction::Allow
    );
    assert_eq!(
        evaluate_mesh_tap_egress_packet(
            &tap_policy,
            &att,
            &tap_cfg,
            Some(&mesh_tap_spec),
            &PacketProbe {
                direction: NetworkDirection::Egress,
                src_ip: IpAddr::V4(att.guest_ip),
                dst_ip: IpAddr::V4(db_v4),
                protocol: "tcp".to_owned(),
                dst_port: 5432,
            }
        )
        .unwrap(),
        NetworkAction::Allow
    );
    // Denied: other network's mesh IP, IMDS, RFC1918, and spoofed source IP.
    for (src, dst) in [
        (IpAddr::V4(att.guest_ip), IpAddr::V4(secret_v4)),
        (
            IpAddr::V4(att.guest_ip),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ),
        (
            IpAddr::V4(att.guest_ip),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ),
        (
            IpAddr::V4(att.guest_ip),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        ),
        (
            IpAddr::V4(Ipv4Addr::new(172, 16, 99, 99)),
            IpAddr::V4(db_v4),
        ),
    ] {
        assert_eq!(
            evaluate_mesh_tap_egress_packet(
                &tap_policy,
                &att,
                &tap_cfg,
                Some(&mesh_tap_spec),
                &PacketProbe {
                    direction: NetworkDirection::Egress,
                    src_ip: src,
                    dst_ip: dst,
                    protocol: "tcp".to_owned(),
                    dst_port: 5432,
                }
            )
            .unwrap(),
            NetworkAction::Deny,
            "expected Deny for src={src} dst={dst}"
        );
    }

    api_dns.shutdown();
    beta_dns.shutdown();
    detached_dns.shutdown();
    mgr.shutdown();
    let _ = db_stop.send(true);
    let _ = secret_stop.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Scenario 4:
/// PR preview network clone & fork semantics: cloning `prod` -> `pr-42` and
/// forking `app`/`db` into `pr-42` routes identical hostname `db.internal`
/// strictly to each network's own target with zero guest IP mutation.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pr_preview_network_clone_and_fork_resolves_identical_hostname_cleanly() {
    let dir = unique_test_dir("pr-clone");
    let repo = Arc::new(SqliteStore::open(dir.join("control.db")).expect("sqlite"));
    let server = ControlServer::from_repository(repo.clone()).expect("server");

    let mgr = NodePrivateMeshManager::start_local_single_node("node-1", None)
        .await
        .expect("start mesh");
    let _ = server
        .poll_node_all_typed(empty_poll("node-1", Some(mgr.advertise_addr())))
        .await
        .expect("register node-1");

    let prod = server
        .create_private_network_typed(&CreatePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            network_id: "prod".to_owned(),
            environment: Some("production".to_owned()),
            ipv6_prefix: None,
            ipv4_cidr: None,
            default_intra_policy: PrivateNetworkPolicyMode::DenyByDefault,
            intra_rules: vec![PrivateNetworkL4Rule {
                action: PrivateNetworkRuleAction::Allow,
                protocol: PrivateMeshProtocol::Tcp,
                port_start: 5432,
                port_end: 5432,
                from_name: Some("app".to_owned()),
                to_name: Some("db".to_owned()),
            }],
            auto_wake_paused: true,
            idempotency_key: Some("clone-src-prod".to_owned()),
            now_unix_ms: 10_000,
        })
        .await
        .expect("create prod");

    let (prod_app_gen, prod_app_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "prod-app",
        "node-1",
        Some("prod"),
        Some("app"),
    )
    .await;
    let (prod_db_gen, prod_db_fence) = create_and_start_sandbox(
        &repo,
        &server,
        "acme",
        "prod-db",
        "node-1",
        Some("prod"),
        Some("db"),
    )
    .await;

    // Clone prod -> pr-42 for PR preview environment.
    let pr42 = server
        .clone_private_network_typed(&ClonePrivateNetworkRequest {
            tenant: "acme".to_owned(),
            source_network_id: "prod".to_owned(),
            target_network_id: "pr-42".to_owned(),
            environment: Some("pr-42".to_owned()),
            idempotency_key: Some("clone-pr-42".to_owned()),
            now_unix_ms: 11_000,
        })
        .await
        .expect("clone pr-42");
    assert_eq!(pr42.cloned_from_network_id.as_deref(), Some("prod"));
    assert_ne!(pr42.ipv6_prefix, prod.ipv6_prefix);
    assert_ne!(pr42.ipv4_cidr, prod.ipv4_cidr);
    assert_eq!(pr42.default_intra_policy, prod.default_intra_policy);
    assert_eq!(pr42.intra_rules, prod.intra_rules);

    snapshot_running_sandbox(&repo, &server, "acme", "prod-app").await;
    snapshot_running_sandbox(&repo, &server, "acme", "prod-db").await;

    // Fork prod-app -> pr42-app and prod-db -> pr42-db into pr-42 keeping IDENTICAL DNS names!
    let fork_into_pr42 = |src: &str, dst: &str, dns_name: &str| {
        let repo = Arc::clone(&repo);
        let server = server.clone();
        let src = src.to_owned();
        let dst = dst.to_owned();
        let dns_name = dns_name.to_owned();
        async move {
            let src_key = SandboxKey {
                tenant: "acme".to_owned(),
                sandbox: SandboxId::new(&src).unwrap(),
            };
            let dst_key = SandboxKey {
                tenant: "acme".to_owned(),
                sandbox: SandboxId::new(&dst).unwrap(),
            };
            let policy = make_sandbox_policy(Some("pr-42"), Some(&dns_name));
            let op = repo
                .fork_with_policy(
                    &src_key,
                    &dst_key,
                    &IdempotencyKey::new(format!("fork-{dst}")).unwrap(),
                    12_000,
                    Some(&policy),
                )
                .expect("fork_with_policy");
            let cmd = repo
                .assign_node(
                    &dst_key,
                    &NodeId::new("node-1").unwrap(),
                    op.sandbox.revision,
                    &IdempotencyKey::new(format!("assign-{dst}")).unwrap(),
                )
                .expect("assign fork");
            server
                .apply_node_event_typed(
                    "acme",
                    &dst,
                    &NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: dst.clone(),
                        observed: SandboxStateWire::Running,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    None,
                    None,
                )
                .await
                .expect("mark fork running");
            (cmd.generation, cmd.fence_token)
        }
    };

    let (pr42_app_gen, pr42_app_fence) = fork_into_pr42("prod-app", "pr42-app", "app").await;
    let (pr42_db_gen, pr42_db_fence) = fork_into_pr42("prod-db", "pr42-db", "db").await;

    let poll = server
        .poll_node_all_typed(empty_poll("node-1", Some(mgr.advertise_addr())))
        .await
        .expect("poll node-1");
    assert_eq!(poll.private_networks.len(), 2);
    mgr.apply_control_sync(&poll.private_networks);

    let (prod_db_tcp, prod_stop) = spawn_tcp_tag_server("PROD-DB-OK").await;
    let (pr42_db_tcp, pr42_stop) = spawn_tcp_tag_server("PR42-DB-OK").await;

    let find_ips = |net_id: &str, sb: &str| -> (Ipv4Addr, Ipv6Addr) {
        let ep = poll
            .private_networks
            .iter()
            .find(|s| s.network.network_id == net_id)
            .expect("net")
            .endpoints
            .iter()
            .find(|e| e.sandbox_id == sb)
            .expect("ep");
        (ep.ipv4.parse().unwrap(), ep.ipv6.parse().unwrap())
    };
    let (prod_app_v4, prod_app_v6) = find_ips("prod", "prod-app");
    let (prod_db_v4, prod_db_v6) = find_ips("prod", "prod-db");
    let (pr42_app_v4, pr42_app_v6) = find_ips("pr-42", "pr42-app");
    let (pr42_db_v4, pr42_db_v6) = find_ips("pr-42", "pr42-db");

    for (net_id, sb_id, label, v4, v6, generation, fence, tcp_ports) in [
        (
            "prod",
            "prod-app",
            "app",
            prod_app_v4,
            prod_app_v6,
            prod_app_gen,
            prod_app_fence,
            BTreeMap::new(),
        ),
        (
            "prod",
            "prod-db",
            "db",
            prod_db_v4,
            prod_db_v6,
            prod_db_gen,
            prod_db_fence,
            BTreeMap::from([(5432, prod_db_tcp)]),
        ),
        (
            "pr-42",
            "pr42-app",
            "app",
            pr42_app_v4,
            pr42_app_v6,
            pr42_app_gen,
            pr42_app_fence,
            BTreeMap::new(),
        ),
        (
            "pr-42",
            "pr42-db",
            "db",
            pr42_db_v4,
            pr42_db_v6,
            pr42_db_gen,
            pr42_db_fence,
            BTreeMap::from([(5432, pr42_db_tcp)]),
        ),
    ] {
        mgr.mesh_node().register_local_sandbox(LocalMeshSandbox {
            tenant: "acme".to_owned(),
            network_id: net_id.to_owned(),
            sandbox_id: sb_id.to_owned(),
            dns_label: label.to_owned(),
            assigned_ipv4: v4,
            assigned_ipv6: v6,
            guest_constant_ip: NETNS_GUEST_IP,
            generation,
            fence_token: fence,
            phase: PureMeshEndpointPhase::Running,
            backend: LocalMeshBackend::LocalPorts {
                tcp_ports,
                udp_ports: BTreeMap::new(),
            },
        });
        assert_eq!(
            mgr.mesh_node()
                .get_local_sandbox(sb_id)
                .unwrap()
                .guest_constant_ip,
            NETNS_GUEST_IP
        );
    }

    let prod_caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("prod".to_owned()),
        sandbox_id: "prod-app".to_owned(),
        dns_label: "app".to_owned(),
        expected_src_ip: IpAddr::V4(prod_app_v4),
        packet_src_ip: IpAddr::V4(prod_app_v4),
        phase: PureMeshEndpointPhase::Running,
    };
    let pr42_caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("pr-42".to_owned()),
        sandbox_id: "pr42-app".to_owned(),
        dns_label: "app".to_owned(),
        expected_src_ip: IpAddr::V4(pr42_app_v4),
        packet_src_ip: IpAddr::V4(pr42_app_v4),
        phase: PureMeshEndpointPhase::Running,
    };

    // IDENTICAL hostname `db.internal` routes strictly to each network's own DB!
    let mut s_prod = mgr
        .mesh_node()
        .open_tcp_stream(
            &prod_caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5432,
        )
        .await
        .expect("prod app -> db.internal");
    s_prod.write_all(b"Q").await.unwrap();
    let mut buf = [0_u8; 64];
    let n = s_prod.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"PROD-DB-OK:Q");
    drop(s_prod);

    let mut s_pr42 = mgr
        .mesh_node()
        .open_tcp_stream(
            &pr42_caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5432,
        )
        .await
        .expect("pr-42 app -> db.internal");
    s_pr42.write_all(b"Q").await.unwrap();
    let n = s_pr42.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"PR42-DB-OK:Q");
    drop(s_pr42);

    // Cross-environment isolation holds in both directions!
    assert!(matches!(
        mgr.mesh_node()
            .open_tcp_stream(
                &pr42_caller,
                &MeshDialTarget::InternalHost("db.prod.internal".to_owned()),
                5432
            )
            .await,
        Err(MeshError::Denied(MeshDenyReason::CrossNetworkDenied))
    ));
    assert!(matches!(
        mgr.mesh_node()
            .open_tcp_stream(
                &pr42_caller,
                &MeshDialTarget::Ip(IpAddr::V4(prod_db_v4)),
                5432
            )
            .await,
        Err(MeshError::Denied(_))
    ));

    mgr.shutdown();
    let _ = prod_stop.send(true);
    let _ = pr42_stop.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Scenario 5:
/// Single-flight coalesced auto-wake for `Paused` internal TCP targets +
/// immediate teardown within `FENCE_DRAIN_TIMEOUT` on pause/fence/destroy.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn auto_wake_paused_target_coalesces_and_fence_tears_down_active_streams() {
    let mut ids =
        generate_mesh_cluster_mtls(&["node-1.mesh.local", "node-2.mesh.local"]).expect("mtls");
    let id2 = ids.pop().unwrap();
    let id1 = ids.pop().unwrap();
    let cluster_secret = generate_mesh_cluster_secret().expect("secret");

    let (tcp_addr, tcp_stop) = spawn_tcp_tag_server("WOKE-DB").await;
    let wake_calls = Arc::new(AtomicUsize::new(0));
    let mesh_slot: Arc<std::sync::Mutex<Option<PrivateMeshNode>>> =
        Arc::new(std::sync::Mutex::new(None));

    let wake_calls_cb = Arc::clone(&wake_calls);
    let mesh_slot_cb = Arc::clone(&mesh_slot);
    let auto_wake: MeshAutoWakeCallback = Arc::new(move |req: MeshAutoWakeRequest| {
        let calls = Arc::clone(&wake_calls_cb);
        let slot = Arc::clone(&mesh_slot_cb);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(80)).await;
            let node = slot.lock().unwrap().clone().expect("mesh node initialized");
            // Transition paused local target -> Running at bumped generation 2!
            node.register_local_sandbox(LocalMeshSandbox {
                tenant: req.tenant.clone(),
                network_id: req.network_id.clone(),
                sandbox_id: req.target_sandbox_id.clone(),
                dns_label: req.target_dns_label.clone(),
                assigned_ipv4: Ipv4Addr::new(100, 64, 16, 20),
                assigned_ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x20),
                guest_constant_ip: NETNS_GUEST_IP,
                generation: 2,
                fence_token: 2,
                phase: PureMeshEndpointPhase::Running,
                backend: LocalMeshBackend::LocalPorts {
                    tcp_ports: BTreeMap::from([(5432, tcp_addr)]),
                    udp_ports: BTreeMap::new(),
                },
            });
            Ok(mabox_node::private_mesh::MeshEndpointTarget {
                tenant: req.tenant,
                network_id: req.network_id,
                dns_label: req.target_dns_label,
                fqdn: "db.wake-net.internal".to_owned(),
                short_name: "db.internal".to_owned(),
                ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x20),
                ipv4: Ipv4Addr::new(100, 64, 16, 20),
                target_node_id: Some("node-1".to_owned()),
                target_node_addr: Some(format!("127.0.0.1:{}", node.listen_addr().port())),
                sandbox_id: req.target_sandbox_id,
                service_id: None,
                service_port: None,
                generation: 2,
                fence_token: 2,
                phase: PureMeshEndpointPhase::Running,
                auto_wake_enabled: true,
            })
        })
    });

    let node1 = PrivateMeshNode::start(PrivateMeshNodeConfig {
        node_id: "node-1".to_owned(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        cluster_secret: cluster_secret.clone(),
        tls_identity: id1,
        auto_wake: Some(auto_wake),
        auto_wake_timeout: Duration::from_secs(5),
    })
    .await
    .expect("node1");
    let node2 = PrivateMeshNode::start(PrivateMeshNodeConfig {
        node_id: "node-2".to_owned(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        cluster_secret,
        tls_identity: id2,
        auto_wake: None,
        auto_wake_timeout: Duration::from_secs(5),
    })
    .await
    .expect("node2");
    *mesh_slot.lock().unwrap() = Some(node1.clone());

    let addr1 = format!("127.0.0.1:{}", node1.listen_addr().port());
    let addr2 = format!("127.0.0.1:{}", node2.listen_addr().port());

    let policy = mabox_node::private_mesh::MeshNetworkPolicy {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        ipv6_prefix: "fdaa:1111:2222::/48".to_owned(),
        ipv4_cidr: "100.64.16.0/20".to_owned(),
        default_policy: mabox_core::fsm::mesh::PureMeshDefaultPolicy::AllowAll,
        intra_rules: Vec::new(),
        auto_wake_paused: true,
    };
    let api_target = mabox_node::private_mesh::MeshEndpointTarget {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        dns_label: "api".to_owned(),
        fqdn: "api.wake-net.internal".to_owned(),
        short_name: "api.internal".to_owned(),
        ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x10),
        ipv4: Ipv4Addr::new(100, 64, 16, 10),
        target_node_id: Some("node-1".to_owned()),
        target_node_addr: Some(addr1.clone()),
        sandbox_id: "sb-api".to_owned(),
        service_id: None,
        service_port: None,
        generation: 1,
        fence_token: 1,
        phase: PureMeshEndpointPhase::Running,
        auto_wake_enabled: true,
    };
    let db_paused_target = mabox_node::private_mesh::MeshEndpointTarget {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        dns_label: "db".to_owned(),
        fqdn: "db.wake-net.internal".to_owned(),
        short_name: "db.internal".to_owned(),
        ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x20),
        ipv4: Ipv4Addr::new(100, 64, 16, 20),
        target_node_id: Some("node-1".to_owned()),
        target_node_addr: Some(addr1.clone()),
        sandbox_id: "sb-db".to_owned(),
        service_id: None,
        service_port: None,
        generation: 1,
        fence_token: 1,
        phase: PureMeshEndpointPhase::Paused,
        auto_wake_enabled: true,
    };
    let remote_target = mabox_node::private_mesh::MeshEndpointTarget {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        dns_label: "remote-db".to_owned(),
        fqdn: "remote-db.wake-net.internal".to_owned(),
        short_name: "remote-db.internal".to_owned(),
        ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x30),
        ipv4: Ipv4Addr::new(100, 64, 16, 30),
        target_node_id: Some("node-2".to_owned()),
        target_node_addr: Some(addr2),
        sandbox_id: "sb-remote-db".to_owned(),
        service_id: None,
        service_port: None,
        generation: 1,
        fence_token: 1,
        phase: PureMeshEndpointPhase::Running,
        auto_wake_enabled: true,
    };

    let sync = mabox_node::private_mesh::MeshNetworkSync {
        network: policy,
        endpoints: vec![api_target, db_paused_target, remote_target],
    };
    node1.sync_networks(vec![sync.clone()]);
    node2.sync_networks(vec![sync]);

    node1.register_local_sandbox(LocalMeshSandbox {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        sandbox_id: "sb-api".to_owned(),
        dns_label: "api".to_owned(),
        assigned_ipv4: Ipv4Addr::new(100, 64, 16, 10),
        assigned_ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x10),
        guest_constant_ip: NETNS_GUEST_IP,
        generation: 1,
        fence_token: 1,
        phase: PureMeshEndpointPhase::Running,
        backend: LocalMeshBackend::LocalPorts {
            tcp_ports: BTreeMap::new(),
            udp_ports: BTreeMap::new(),
        },
    });
    node1.register_local_sandbox(LocalMeshSandbox {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        sandbox_id: "sb-db".to_owned(),
        dns_label: "db".to_owned(),
        assigned_ipv4: Ipv4Addr::new(100, 64, 16, 20),
        assigned_ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x20),
        guest_constant_ip: NETNS_GUEST_IP,
        generation: 1,
        fence_token: 1,
        phase: PureMeshEndpointPhase::Paused,
        backend: LocalMeshBackend::LocalPorts {
            tcp_ports: BTreeMap::from([(5432, tcp_addr)]),
            udp_ports: BTreeMap::new(),
        },
    });
    node2.register_local_sandbox(LocalMeshSandbox {
        tenant: "acme".to_owned(),
        network_id: "wake-net".to_owned(),
        sandbox_id: "sb-remote-db".to_owned(),
        dns_label: "remote-db".to_owned(),
        assigned_ipv4: Ipv4Addr::new(100, 64, 16, 30),
        assigned_ipv6: Ipv6Addr::new(0xfdaa, 0x1111, 0x2222, 0, 0, 0, 0, 0x30),
        guest_constant_ip: NETNS_GUEST_IP,
        generation: 1,
        fence_token: 1,
        phase: PureMeshEndpointPhase::Running,
        backend: LocalMeshBackend::LocalPorts {
            tcp_ports: BTreeMap::from([(5432, tcp_addr)]),
            udp_ports: BTreeMap::new(),
        },
    });

    let caller = MeshCallerContext {
        tenant: "acme".to_owned(),
        network_id: Some("wake-net".to_owned()),
        sandbox_id: "sb-api".to_owned(),
        dns_label: "api".to_owned(),
        expected_src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 16, 10)),
        packet_src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 16, 10)),
        phase: PureMeshEndpointPhase::Running,
    };

    // 4 concurrent TCP dials to the Paused `db.internal` must coalesce into 1 single-flight wake!
    let mut handles = Vec::new();
    for i in 0..4 {
        let n = node1.clone();
        let c = caller.clone();
        handles.push(tokio::spawn(async move {
            let mut s = n
                .open_tcp_stream(
                    &c,
                    &MeshDialTarget::InternalHost("db.internal".to_owned()),
                    5432,
                )
                .await
                .expect("coalesced wake tcp");
            let msg = format!("REQ-{i}");
            s.write_all(msg.as_bytes()).await.expect("write");
            let mut buf = [0_u8; 32];
            let read_n = s.read(&mut buf).await.expect("read");
            assert_eq!(&buf[..read_n], format!("WOKE-DB:REQ-{i}").as_bytes());
        }));
    }
    for h in handles {
        h.await.expect("join wake task");
    }
    assert_eq!(
        wake_calls.load(Ordering::SeqCst),
        1,
        "4 concurrent dials to Paused target must trigger exactly ONE single-flight wake"
    );
    assert!(
        node1.metrics().auto_wake_coalesced.load(Ordering::Relaxed) >= 3,
        "at least 3 concurrent waiters must coalesce on the leader"
    );

    // Immediate teardown on pause/fence (both same-host AND cross-host streams severed within FENCE_DRAIN_TIMEOUT!).
    let mut live_local = node1
        .open_tcp_stream(
            &caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5432,
        )
        .await
        .expect("live local stream");
    let mut live_remote = node1
        .open_tcp_stream(
            &caller,
            &MeshDialTarget::InternalHost("remote-db.internal".to_owned()),
            5432,
        )
        .await
        .expect("live remote stream");
    live_local.write_all(b"ALIVE").await.unwrap();
    let mut b = [0_u8; 32];
    let _ = live_local.read(&mut b).await.unwrap();
    live_remote.write_all(b"ALIVE").await.unwrap();
    let _ = live_remote.read(&mut b).await.unwrap();

    let fence_start = Instant::now();
    node1
        .fence_sandbox("sb-db", PureMeshEndpointPhase::Paused)
        .await;
    node2.teardown_sandbox("sb-remote-db").await;
    let fence_elapsed = fence_start.elapsed();
    assert!(
        fence_elapsed <= MESH_FENCE_DRAIN_BUDGET + Duration::from_millis(100),
        "fence/teardown took {fence_elapsed:?}, exceeding FENCE_DRAIN_TIMEOUT"
    );

    // Both previously-open streams must observe immediate EOF / error without hanging.
    let local_after = tokio::time::timeout(Duration::from_millis(300), live_local.read(&mut b))
        .await
        .expect("local stream must terminate promptly after fence");
    assert!(
        matches!(local_after, Ok(0) | Err(_)),
        "expected EOF/error on fenced local stream, got {local_after:?}"
    );
    let remote_after = tokio::time::timeout(Duration::from_millis(300), live_remote.read(&mut b))
        .await
        .expect("remote stream must terminate promptly after teardown");
    assert!(
        matches!(remote_after, Ok(0) | Err(_)),
        "expected EOF/error on torn-down remote stream, got {remote_after:?}"
    );

    node1.shutdown();
    node2.shutdown();
    let _ = tcp_stop.send(true);
}

/// Scenario 6:
/// Local single-node `mabox dev` parity (`ControlServer` + `run_sharded_worker`
/// + `NodePrivateMeshManager`) including `ADR-014` `<service>.<network>.internal`
/// internal DNS, live pause fencing, and live `ControlServer` auto-wake resume.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn local_mabox_dev_parity_and_adr014_service_internal_dns() {
    let dir = unique_test_dir("mabox-dev-parity");
    let server = Arc::new(
        ControlServer::open_local_sqlite(dir.join("control.db")).expect("open sqlite server"),
    );

    // Wire real ControlServer auto-wake callback exactly like `mabox dev`.
    let wake_server = Arc::clone(&server);
    let auto_wake: MeshAutoWakeCallback = Arc::new(move |req: MeshAutoWakeRequest| {
        let srv = Arc::clone(&wake_server);
        Box::pin(async move {
            let ep = srv
                .wake_private_network_sandbox_typed(
                    &req.tenant,
                    &req.target_sandbox_id,
                    &req.network_id,
                    5_000,
                )
                .await
                .map_err(|e| e.to_string())?;
            convert_endpoint_to_target(&ep)
                .ok_or_else(|| "invalid mesh endpoint after wake".to_owned())
        })
    });
    let private_mesh = Arc::new(
        NodePrivateMeshManager::start_local_single_node("dev-node-1", Some(auto_wake))
            .await
            .expect("start dev mesh"),
    );

    let rt = ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(InMemoryRuntimeConfig {
        capacity_vcpus: 8,
        capacity_memory_mib: 8_192,
        ..InMemoryRuntimeConfig::default()
    })));
    let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(LoopbackNode::new(
        NodeAgent::new(rt),
    )))]);

    let worker_cfg = ShardedWorkerConfig {
        node_id: "dev-node-1".to_owned(),
        pool: mabox_control::DEFAULT_POOL_ID.to_owned(),
        availability_zone: None,
        role: mabox_protocol::NodeRole::Compute,
        physical_cpu: 8,
        overcommit: OvercommitConfig::default(),
        explicit_cpu: Some(8),
        explicit_memory_mib: Some(8_192),
        fallback_memory_mib: None,
        scale_explicit_with_overcommit: false,
        lifecycle_concurrency: 4,
        exec_concurrency: 8,
        drain_concurrency: DEFAULT_DRAIN_CONCURRENCY,
        long_poll_ms: Some(100),
        active_long_poll_ms: None,
        active_long_poll_grace: Duration::ZERO,
        idle_poll_initial: Duration::from_millis(20),
        idle_poll_max: Duration::from_millis(50),
        local_gc_interval: None,
        remote_gc_interval: None,
        cloud_only: false,
        cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
        allowed_rootfs_dirs: Vec::new(),
        profiles: ProfileCatalog::default(),
        log_prefix: "mabox-dev-test",
        on_sandbox_started: None,
        preemption_checker: None,
        ingress_registry: None,
        on_edge_tunnel_addrs: None,
        release_id: "dev-test".to_owned(),
        agent_version: "0.1.0".to_owned(),
        supported_compat_classes: Vec::new(),
        reattach_capable: false,
        initial_reattached_sandboxes: Vec::new(),
        preserved_sandboxes: Vec::new(),
        handover_flag: None,
        preserve_on_shutdown: false,
        checkpoint_on_shutdown: false,
        drain_strategy: None,
        drain_handoff_timeout: None,
        peer_advertise_addr: None,
        peer_hints: None,
        metrics: None,
        isolation_classes: Vec::new(),
        capabilities: Vec::new(),
        capacity_cpu_millicores: 8_000,
        capacity_gpus: 0,
        gpu_model: None,
        gpu_vram_mib: 0,
        cuda_driver_version: None,
        gpu_arch: None,
        cuda_checkpoint_available: false,
        trusted_tenant_scope: None,
        dormant_handler: None,
        mesh_advertise_addr: Some(private_mesh.advertise_addr().to_owned()),
        private_mesh: Some(Arc::clone(&private_mesh)),
        vfs_manager: None,
        peer_client_config: None,
        attestation_signer: None,
        lifecycle_events: None,
        surplus_controller: None,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = oneshot::channel();
    let transport = InProcessControlTransport {
        server: Arc::clone(&server),
    };
    let worker_handle = tokio::spawn(run_sharded_worker(
        transport,
        Arc::clone(&shards),
        worker_cfg,
        shutdown_rx,
        Some(ready_tx),
    ));
    ready_rx.await.expect("dev worker ready");

    // 1) Create PrivateNetwork via real HTTP endpoint.
    let net_body = serde_json::to_vec(&serde_json::json!({
        "tenant": "local",
        "network_id": "dev-net",
        "environment": "dev",
        "auto_wake_paused": true
    }))
    .unwrap();
    let (status, _) = server
        .dispatch_json("POST", "/v1/networks", None, &net_body)
        .await;
    assert_eq!(status, 200);

    // 2) Create & assign `api` and `db` sandboxes attached to `dev-net` via real HTTP `/v1/command` & wait for Running!
    for (sb, dns_label) in [("dev-api", "api"), ("dev-db", "db")] {
        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "local",
            "sandbox": sb,
            "idempotency_key": format!("idem-create-{sb}"),
            "now_unix_ms": 10_000,
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 60_000,
                "policy": {
                    "network": {
                        "private_network_id": "dev-net",
                        "private_dns_name": dns_label
                    }
                }
            }
        }))
        .unwrap();
        let (st, body) = server
            .dispatch_json("POST", "/v1/command", None, &create_body)
            .await;
        assert_eq!(
            st,
            200,
            "create {sb} failed: {}",
            String::from_utf8_lossy(&body)
        );
        let created_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let rev = created_json["sandbox"]["revision"].as_u64().unwrap();
        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "local",
            "sandbox": sb,
            "node_id": "dev-node-1",
            "expected_revision": rev,
            "idempotency_key": format!("idem-assign-{sb}"),
            "wait_ms": 5000
        }))
        .unwrap();
        let (st, body) = server
            .dispatch_json("POST", "/v1/command?wait_ms=5000", None, &assign_body)
            .await;
        assert_eq!(
            st,
            200,
            "assign {sb} failed: {}",
            String::from_utf8_lossy(&body)
        );
    }

    // 3) Attach an ADR-014 Service `postgres-svc` to `dev-net` with active replica `dev-db`!
    let svc_body = serde_json::to_vec(&serde_json::json!({
        "tenant": "local",
        "service_id": "postgres-svc",
        "private_network_id": "dev-net",
        "revision": {
            "revision_id": "rev-1",
            "template_id": "pg-16",
            "port": 5432
        }
    }))
    .unwrap();
    let (st, body) = server
        .dispatch_json("POST", "/v1/services", None, &svc_body)
        .await;
    assert_eq!(
        st,
        200,
        "create service failed: {}",
        String::from_utf8_lossy(&body)
    );
    let rep_body = serde_json::to_vec(&serde_json::json!({
        "tenant": "local",
        "revision_id": "rev-1",
        "sandbox_id": "dev-db",
        "node_id": "dev-node-1",
        "health_state": "ready"
    }))
    .unwrap();
    let (st, body) = server
        .dispatch_json(
            "POST",
            "/v1/services/postgres-svc/replicas",
            None,
            &rep_body,
        )
        .await;
    assert_eq!(
        st,
        200,
        "register replica failed: {}",
        String::from_utf8_lossy(&body)
    );

    // Wait briefly for the worker's next poll tick to sync both sandboxes + ADR-014 service endpoint.
    let (db_tcp, db_stop) = spawn_tcp_tag_server("DEV-PG-SVC").await;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(sb_api) = private_mesh.mesh_node().get_local_sandbox("dev-api")
            && let Some(sb_db) = private_mesh.mesh_node().get_local_sandbox("dev-db")
        {
            let caller = MeshCallerContext {
                tenant: "local".to_owned(),
                network_id: Some("dev-net".to_owned()),
                sandbox_id: "dev-api".to_owned(),
                dns_label: "api".to_owned(),
                expected_src_ip: IpAddr::V4(sb_api.assigned_ipv4),
                packet_src_ip: IpAddr::V4(sb_api.assigned_ipv4),
                phase: PureMeshEndpointPhase::Running,
            };
            if private_mesh
                .mesh_node()
                .resolve_internal_dns(&caller, "postgres-svc.dev-net.internal")
                .is_ok()
                && sb_db.assigned_ipv4 != Ipv4Addr::new(100, 64, 0, 1)
            {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for dev sharded worker to sync private_networks + ADR-014 service"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Bind mock TCP port 5432 on `dev-db` (simulating InMemory guest app listener) while keeping
    // the worker's synced generation/IPs intact.
    let mut sb_db_live = (*private_mesh
        .mesh_node()
        .get_local_sandbox("dev-db")
        .expect("dev-db registered"))
    .clone();
    sb_db_live.backend = LocalMeshBackend::LocalPorts {
        tcp_ports: BTreeMap::from([(5432, db_tcp)]),
        udp_ports: BTreeMap::new(),
    };
    private_mesh.mesh_node().register_local_sandbox(sb_db_live);

    let sb_api = private_mesh
        .mesh_node()
        .get_local_sandbox("dev-api")
        .expect("dev-api");
    let caller = MeshCallerContext {
        tenant: "local".to_owned(),
        network_id: Some("dev-net".to_owned()),
        sandbox_id: "dev-api".to_owned(),
        dns_label: "api".to_owned(),
        expected_src_ip: IpAddr::V4(sb_api.assigned_ipv4),
        packet_src_ip: IpAddr::V4(sb_api.assigned_ipv4),
        phase: PureMeshEndpointPhase::Running,
    };

    // Connect via ADR-014 service DNS (`postgres-svc.internal` & `postgres-svc.dev-net.internal`)!
    let mut svc_stream = private_mesh
        .mesh_node()
        .open_tcp_stream(
            &caller,
            &MeshDialTarget::InternalHost("postgres-svc.dev-net.internal".to_owned()),
            5432,
        )
        .await
        .expect("connect to ADR-014 service internal DNS");
    svc_stream.write_all(b"HELLO-DEV").await.unwrap();
    let mut buf = [0_u8; 64];
    let n = svc_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"DEV-PG-SVC:HELLO-DEV");
    drop(svc_stream);

    // 4) Pause `dev-db` via ControlServer HTTP -> worker automatically fences it in PrivateMeshNode!
    let db_rec = server
        .get_sandbox_typed("local", "dev-db")
        .await
        .expect("get dev-db");
    let pause_body = serde_json::to_vec(&serde_json::json!({
        "op": "pause",
        "tenant": "local",
        "sandbox": "dev-db",
        "checkpoint_id": "cp-dev-db-pause-1",
        "expected_revision": db_rec.revision,
        "idempotency_key": "idem-pause-dev-db"
    }))
    .unwrap();
    let (st, body) = server
        .dispatch_json("POST", "/v1/command?wait_ms=5000", None, &pause_body)
        .await;
    assert_eq!(
        st,
        200,
        "pause dev-db failed: {}",
        String::from_utf8_lossy(&body)
    );

    // Wait for worker poll sync to observe Paused state in mesh directory.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(local_db) = private_mesh.mesh_node().get_local_sandbox("dev-db")
            && local_db.phase == PureMeshEndpointPhase::Paused
            && let Ok(res) = private_mesh
                .mesh_node()
                .resolve_internal_dns(&caller, "db.internal")
            && res.requires_auto_wake
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for dev-db Paused state in mesh directory"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 5) Dial `db.internal:5432` while `dev-db` is Paused -> triggers real ControlServer
    //    auto-wake callback -> sharded worker resumes `dev-db` (preserving LocalPorts backend!) -> succeeds!
    let mut woke_stream = private_mesh
        .mesh_node()
        .open_tcp_stream(
            &caller,
            &MeshDialTarget::InternalHost("db.internal".to_owned()),
            5432,
        )
        .await
        .expect("dev auto-wake resume + connect");
    woke_stream.write_all(b"AFTER-WAKE").await.unwrap();
    let n = woke_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"DEV-PG-SVC:AFTER-WAKE");
    drop(woke_stream);

    // Clean shutdown.
    private_mesh.shutdown();
    let _ = shutdown_tx.send(true);
    let _ = worker_handle.await;
    let _ = db_stop.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}
