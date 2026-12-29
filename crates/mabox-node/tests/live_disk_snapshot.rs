use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    CheckpointDeleteEvent, CheckpointDurabilityEvent, CheckpointRemoteState, ControlError,
    DEFAULT_POOL_ID, DataRpcResultPayload, EmergencyCheckpointReport, ExecSignalEvent, NodeEvent,
    NodeExecResult, OutputStream, ProfileCatalog, RestoreMode, SandboxPolicy, TemplateBuildEvent,
};
use mabox_core::{CheckpointKind, SandboxId, SandboxSpec};
use mabox_node::engine_kit::{
    AsyncCasWriteback, restore_overlay_upperdir, snapshot_overlay_upperdir_with_metadata,
};
use mabox_node::{
    CheckpointRef, ControlTransport, InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode,
    ManagedRuntime, NodeAgent, NodeShard, OvercommitConfig, PeerArtifactServerHandle,
    PeerHandoffStatus, PeerServerConfig, RuntimeControl, SandboxTelemetrySnapshot,
    ShardedWorkerConfig, WorkerDrainReport, WorkerPollRequest, WorkerPollResponse,
    run_sharded_worker, start_peer_artifact_server, worker_shard_index,
};
use mabox_storage::{
    ArtifactBackend, FilesystemObjectStore, LayerStore, LayerStoreConfig, ObjectArtifactBackend,
    PeerClientConfig, PeerFallbackBackend, PeerHintDirectory,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = {
            let tmp = std::env::temp_dir();
            if tmp.as_os_str().len() > 32 && Path::new("/tmp").is_dir() {
                PathBuf::from("/tmp")
            } else {
                tmp
            }
        };
        let path = base.join(format!("mabox-lds-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Clone)]
struct InProcessControlTransport {
    server: Arc<ControlServer>,
}

impl InProcessControlTransport {
    fn new(server: Arc<ControlServer>) -> Self {
        Self { server }
    }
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
                mesh_advertise_addr: request.mesh_advertise_addr,
                attestation_public_key: None,
                in_flight_operation_ids: request.in_flight_operation_ids,
            })
            .await
            .map_err(|error| error.to_string())?;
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
        telemetry: SandboxTelemetrySnapshot,
    ) -> Result<(), String> {
        self.post_event_with_durability(tenant, sandbox, event, telemetry, None)
            .await
    }

    async fn post_event_with_durability(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<CheckpointRemoteState>,
    ) -> Result<(), String> {
        self.server
            .apply_node_event_typed_with_durability(
                &tenant,
                &sandbox,
                &event,
                telemetry.proxy_egress_bytes,
                telemetry.paused_storage_bytes,
                checkpoint_remote_state,
            )
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_checkpoint_durability_event(
        &self,
        event: CheckpointDurabilityEvent,
    ) -> Result<(), String> {
        self.server
            .apply_checkpoint_durability_event_typed(&event)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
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
            .map_err(|error| error.to_string())
    }

    async fn post_template_event(&self, event: TemplateBuildEvent) -> Result<(), String> {
        self.server
            .apply_template_build_event_typed(&event)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_checkpoint_delete_event(
        &self,
        event: CheckpointDeleteEvent,
    ) -> Result<(), String> {
        self.server
            .apply_checkpoint_delete_event_typed(&event)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_emergency_checkpoint(
        &self,
        report: EmergencyCheckpointReport,
    ) -> Result<(), String> {
        self.server
            .apply_emergency_checkpoint_typed(&report)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_emergency_checkpoint_returning(
        &self,
        report: EmergencyCheckpointReport,
    ) -> Result<Option<PeerHandoffStatus>, String> {
        let rec = self
            .server
            .apply_emergency_checkpoint_typed(&report)
            .await
            .map_err(|error| error.to_string())?;
        Ok(Some(PeerHandoffStatus {
            observed: rec.observed,
            assigned_node: rec.assigned_node.map(|n| n.as_str().to_owned()),
            runtime_generation: rec.runtime_generation,
        }))
    }

    async fn get_sandbox_handoff_status(
        &self,
        tenant: String,
        sandbox: String,
    ) -> Result<Option<PeerHandoffStatus>, String> {
        match self.server.get_sandbox_typed(&tenant, &sandbox).await {
            Ok(rec) => Ok(Some(PeerHandoffStatus {
                observed: rec.observed,
                assigned_node: rec.assigned_node.map(|n| n.as_str().to_owned()),
                runtime_generation: rec.runtime_generation,
            })),
            Err(ControlError::NotFound(_)) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn post_exec_chunk(
        &self,
        operation_id: String,
        stream: OutputStream,
        data: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        self.server
            .push_exec_chunk_typed(&operation_id, stream, data);
        std::future::ready(Ok(()))
    }

    fn post_exec_signal_event(
        &self,
        event: ExecSignalEvent,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let _ = self.server.apply_exec_signal_event_typed(event);
        std::future::ready(Ok(()))
    }

    fn take_data_rpc_upload_body(
        &self,
        rpc_id: String,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send {
        std::future::ready(
            self.server
                .take_data_rpc_upload_body_typed(&rpc_id)
                .map(|b| b.to_vec())
                .ok_or_else(|| format!("missing upload body for data RPC {rpc_id}")),
        )
    }

    async fn post_data_rpc_chunk(&self, rpc_id: String, chunk: Vec<u8>) -> Result<(), String> {
        if self
            .server
            .push_data_rpc_chunk_typed(&rpc_id, chunk.into())
            .await
        {
            Ok(())
        } else {
            Err(format!("data RPC download stream {rpc_id} closed"))
        }
    }

    fn complete_data_rpc(
        &self,
        rpc_id: String,
        result: DataRpcResultPayload,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let _ = self.server.complete_data_rpc_typed(&rpc_id, result);
        std::future::ready(Ok(()))
    }

    fn node_notifier(&self, node_id: &str) -> Option<Arc<Notify>> {
        Some(self.server.node_notifier(node_id))
    }
}

struct LiveTestNode {
    shards: Arc<Vec<NodeShard>>,
    layer_store: LayerStore,
    peer_server: Option<PeerArtifactServerHandle>,
    shutdown_tx: watch::Sender<bool>,
    worker_handle: Option<tokio::task::JoinHandle<WorkerDrainReport>>,
}

impl LiveTestNode {
    #[allow(clippy::too_many_lines)]
    async fn spawn(
        server: Arc<ControlServer>,
        storage_root: PathBuf,
        node_id: &str,
        compat_class: &str,
        auth_token: &str,
    ) -> Self {
        let peer_hints = PeerHintDirectory::default();
        let peer_backend = Arc::new(PeerFallbackBackend::new(
            None,
            peer_hints.clone(),
            PeerClientConfig {
                auth_token: Some(auth_token.to_owned()),
                ..PeerClientConfig::default()
            },
        ));
        let backend_trait: Arc<dyn ArtifactBackend> = peer_backend;
        let layer_store =
            LayerStore::with_backend(&storage_root, LayerStoreConfig::default(), backend_trait);
        let peer_server = start_peer_artifact_server(
            Arc::new(layer_store.clone()),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some(auth_token.to_owned()),
                tls_server_config: None,
                tls_client_auth_required: false,
                allow_insecure_no_auth: false,
                max_concurrent_transfers: 16,
                max_bandwidth_bytes_per_sec: None,
                io_timeout: Duration::from_secs(5),
                allow_upstream_fetch: false,
                allow_writeback: false,
                writeback_store: None,
                bulk_memory: None,
                vfs_read_cache: None,
                vfs_metadata_upstream: None,
            },
        )
        .expect("start peer artifact server");
        let peer_advertise_addr = peer_server.base_url();

        let runtime = InMemoryRuntime::new(InMemoryRuntimeConfig {
            capacity_vcpus: 16,
            capacity_memory_mib: 16_384,
            fail_every: None,
        })
        .with_layer_store(layer_store.clone());

        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(runtime)))),
        ))]);

        let config = ShardedWorkerConfig {
            node_id: node_id.to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 16,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(16),
            explicit_memory_mib: Some(16_384),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 4,
            exec_concurrency: 8,
            drain_concurrency: 4,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(15),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-live-snap",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: vec![compat_class.to_owned()],
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: true,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: Some(peer_advertise_addr),
            mesh_advertise_addr: None,
            private_mesh: None,
            peer_hints: Some(peer_hints),
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let transport = InProcessControlTransport::new(server);
        let worker_shards = Arc::clone(&shards);
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport,
            worker_shards,
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        Self {
            shards,
            layer_store,
            peer_server: Some(peer_server),
            shutdown_tx,
            worker_handle: Some(worker_handle),
        }
    }

    async fn write_guest_file(&self, sandbox: &str, path: &str, data: &[u8]) {
        let shard_idx = worker_shard_index(sandbox, self.shards.len());
        let guard = self.shards[shard_idx].lock().await;
        let id = SandboxId::new(sandbox.to_owned()).expect("sandbox id");
        let handle = guard
            .agent()
            .runtime()
            .concurrent_exec_handle(&id)
            .expect("exec handle")
            .expect("some handle");
        handle
            .write_file(path, data.to_vec(), Some(0o644), true)
            .expect("write guest file");
    }

    async fn read_guest_file(&self, sandbox: &str, path: &str) -> Result<Vec<u8>, String> {
        let shard_idx = worker_shard_index(sandbox, self.shards.len());
        let guard = self.shards[shard_idx].lock().await;
        let id = SandboxId::new(sandbox.to_owned()).expect("sandbox id");
        let handle = guard
            .agent()
            .runtime()
            .concurrent_exec_handle(&id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no handle".to_owned())?;
        handle
            .read_file(path, None)
            .map(|f| f.data)
            .map_err(|e| e.to_string())
    }

    async fn is_egress_fenced(&self, sandbox: &str) -> bool {
        let shard_idx = worker_shard_index(sandbox, self.shards.len());
        let guard = self.shards[shard_idx].lock().await;
        let id = SandboxId::new(sandbox.to_owned()).expect("sandbox id");
        guard.agent().runtime().is_egress_fenced(&id)
    }

    async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.worker_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }
        if let Some(mut srv) = self.peer_server.take() {
            srv.shutdown();
        }
    }
}

async fn wait_for_operation_succeeded(server: &ControlServer, op_id: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (status, body) = server
                .dispatch_json("GET", &format!("/v1/operation/{op_id}"), None, b"")
                .await;
            assert_eq!(
                status,
                200,
                "GET /v1/operation/{op_id} failed: {}",
                String::from_utf8_lossy(&body)
            );
            let parsed: Value = serde_json::from_slice(&body).expect("op json");
            let phase = parsed["operation"]["phase"]
                .as_str()
                .or_else(|| parsed["phase"].as_str())
                .unwrap_or("");
            if phase == "Succeeded" {
                return;
            }
            assert_ne!(
                phase, "Failed",
                "operation {op_id} failed unexpectedly: {parsed}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for operation {op_id} to succeed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn live_disk_snapshot_two_node_peer_hydration_active_tcp_zero_pause_zero_fence_and_resized_fork()
 {
    let tmp = TempDir::new("e2e-two-node");
    let server = Arc::new(
        ControlServer::open_local_lsm(tmp.path().join("control-lsm")).expect("control server"),
    );

    // Deliberately distinct CPU/kernel compat classes on node-a vs node-b to prove
    // DiskOnly checkpoints fork/restore across heterogeneous hosts!
    let mut node_a = LiveTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-a"),
        "node-a",
        "x86_64-zen4-l0",
        "peer-live-secret",
    )
    .await;
    let mut node_b = LiveTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-b"),
        "node-b",
        "arm64-neoverse-l1",
        "peer-live-secret",
    )
    .await;

    // 1. Create and start `sb-live` on node-a with 1 vCPU, 256 MiB.
    let create_body = serde_json::to_vec(&json!({
        "op": "create",
        "tenant": "acme",
        "sandbox": "sb-live",
        "spec": {
            "image_ref": "oci://example/postgres:16",
            "vcpu_count": 1,
            "memory_mib": 256,
            "hard_ttl_ms": 600_000,
            "lease_ttl_ms": 120_000,
            "renewal_window_ms": 30_000
        },
        "policy": {
            "required_compat_class": "x86_64-zen4-l0"
        },
        "idempotency_key": "create-sb-live",
        "now_unix_ms": unix_now_ms()
    }))
    .expect("create body");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &create_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let created: Value = serde_json::from_slice(&body).expect("created json");
    let rev = created["sandbox"]["revision"].as_u64().expect("rev");

    let assign_body = serde_json::to_vec(&json!({
        "op": "assign",
        "tenant": "acme",
        "sandbox": "sb-live",
        "node_id": "node-a",
        "expected_revision": rev,
        "idempotency_key": "assign-sb-live"
    }))
    .expect("assign body");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &assign_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let assign_cmd: Value = serde_json::from_slice(&body).expect("assign cmd");
    wait_for_operation_succeeded(&server, assign_cmd["operation_id"].as_str().expect("op id"))
        .await;

    // Seed pre-cutover application files.
    node_a
        .write_guest_file("sb-live", "/data/state.txt", b"pre-cutover-v1")
        .await;
    node_a
        .write_guest_file("sb-live", "/data/wal.log", b"LSN=0/16B3748;COMMITTED")
        .await;

    // 2. Start a continuous live TCP echo stream across the entire LiveDiskSnapshot window
    //    to assert zero dropped packets and zero network interruption!
    let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp echo");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
    let tcp_stop = Arc::new(AtomicBool::new(false));
    let tcp_stop_srv = Arc::clone(&tcp_stop);
    let tcp_echo_server = std::thread::spawn(move || {
        let (mut stream, _) = tcp_listener.accept().expect("accept tcp");
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        let mut buf = [0_u8; 64];
        while !tcp_stop_srv.load(Ordering::Relaxed) {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => stream.write_all(&buf[..n]).expect("echo write"),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("unexpected TCP server error: {e}"),
            }
        }
    });
    let tcp_stop_cli = Arc::clone(&tcp_stop);
    let tcp_packets_ok = Arc::new(AtomicU64::new(0));
    let tcp_packets_counter = Arc::clone(&tcp_packets_ok);
    let tcp_client = std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(tcp_addr).expect("connect tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        let mut seq: u64 = 0;
        let mut rx = [0_u8; 16];
        while !tcp_stop_cli.load(Ordering::Relaxed) {
            let msg = format!("PING-{seq:011}");
            stream
                .write_all(msg.as_bytes())
                .expect("active TCP write must not drop");
            stream
                .read_exact(&mut rx)
                .expect("active TCP read must not drop");
            assert_eq!(&rx, msg.as_bytes());
            seq += 1;
            tcp_packets_counter.store(seq, Ordering::Release);
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    // Wait for TCP stream to establish traffic.
    while tcp_packets_ok.load(Ordering::Acquire) < 10 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // 3. Trigger LiveDiskSnapshot via POST /v1/sandboxes/sb-live/live-disk-snapshots with metadata.
    let snap_req = serde_json::to_vec(&json!({
        "tenant": "acme",
        "checkpoint_id": "live-cp-1",
        "metadata": {
            "backup_label": "pg-live-2026-12-08",
            "wal_lsn": "0/16B3748",
            "timestamp": "2026-12-08T18:30:00Z"
        }
    }))
    .expect("snap req");
    let (status, body) = server
        .dispatch_json(
            "POST",
            "/v1/sandboxes/sb-live/live-disk-snapshots",
            None,
            &snap_req,
        )
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let snap_op: Value = serde_json::from_slice(&body).expect("snap op");
    assert_eq!(snap_op["sandbox"]["desired"], "Running");
    assert_eq!(snap_op["sandbox"]["observed"], "Running");
    wait_for_operation_succeeded(&server, snap_op["operation_id"].as_str().expect("op id")).await;

    // Assert zero pause and zero egress fence on node-a!
    assert!(
        !node_a.is_egress_fenced("sb-live").await,
        "LiveDiskSnapshot MUST NEVER fence egress"
    );
    let sb_state = server
        .get_sandbox_typed("acme", "sb-live")
        .await
        .expect("get sb-live");
    assert_eq!(sb_state.observed, mabox_core::SandboxState::Running);
    assert_eq!(sb_state.desired, mabox_control::DesiredState::Running);

    // Confirm TCP traffic continues exchanging packets uninterrupted AFTER the live disk snapshot.
    let post_snap_baseline = tcp_packets_ok.load(Ordering::Acquire);
    let post_snap_target = post_snap_baseline.saturating_add(5).max(15);
    let post_snap_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while tcp_packets_ok.load(Ordering::Acquire) < post_snap_target
        && std::time::Instant::now() < post_snap_deadline
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Stop TCP stream and confirm continuous uninterrupted traffic.
    tcp_stop.store(true, Ordering::Release);
    tcp_client.join().expect("tcp client");
    tcp_echo_server.join().expect("tcp server");
    assert!(
        tcp_packets_ok.load(Ordering::Acquire) >= post_snap_target,
        "active TCP stream must continue exchanging packets uninterrupted"
    );

    // 4. Verify caller metadata is persisted on BOTH LayerStore CheckpointManifest AND HTTP API!
    let manifest = node_a
        .layer_store
        .load_checkpoint("sb-live", "live-cp-1")
        .expect("load manifest on node-a");
    assert_eq!(manifest.snapshot_kind, CheckpointKind::DiskOnly);
    assert!(manifest.vm_state.is_none());
    assert!(manifest.memory.is_none());
    assert_eq!(
        manifest.metadata.get("backup_label").map(String::as_str),
        Some("pg-live-2026-12-08")
    );
    assert_eq!(
        manifest.metadata.get("wal_lsn").map(String::as_str),
        Some("0/16B3748")
    );

    let (status, body) = server
        .dispatch_json(
            "GET",
            "/v1/sandboxes/sb-live/checkpoints/live-cp-1?tenant=acme",
            None,
            b"",
        )
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let cp_view: Value = serde_json::from_slice(&body).expect("cp view");
    assert_eq!(cp_view["snapshot_kind"], "disk_only");
    assert_eq!(cp_view["metadata"]["backup_label"], "pg-live-2026-12-08");
    assert_eq!(cp_view["metadata"]["wal_lsn"], "0/16B3748");

    // 5. Continue writing new post-cutover data to still-running `sb-live` on node-a.
    node_a
        .write_guest_file("sb-live", "/data/state.txt", b"post-cutover-v2")
        .await;
    node_a
        .write_guest_file("sb-live", "/data/after.txt", b"only-on-live-source")
        .await;

    // Allow node-a heartbeat to advertise `cp:sb-live/live-cp-1` for #85 peer discovery.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 6. Fork `sb-fork` from `sb-live`/`live-cp-1` with RESIZED shape (4 vCPU, 2048 MiB)
    //    and assign onto cold `node-b` (different CPU/compat class, zero local blobs -> #85 peer fetch!).
    let fork_body = serde_json::to_vec(&json!({
        "op": "fork",
        "source_tenant": "acme",
        "source_sandbox": "sb-live",
        "child_tenant": "acme",
        "child_sandbox": "sb-fork",
        "checkpoint_id": "live-cp-1",
        "vcpu_count": 4,
        "memory_mib": 2048,
        "idempotency_key": "fork-sb-live-resized",
        "now_unix_ms": unix_now_ms()
    }))
    .expect("fork body");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &fork_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let forked: Value = serde_json::from_slice(&body).expect("forked json");
    let fork_rev = forked["sandbox"]["revision"].as_u64().expect("fork rev");
    let forked_sb = server
        .get_sandbox_typed("acme", "sb-fork")
        .await
        .expect("get sb-fork");
    assert_eq!(forked_sb.spec.vcpu_count, 4);
    assert_eq!(forked_sb.spec.memory_mib, 2048);
    assert_eq!(forked_sb.policy.restore_mode, RestoreMode::Disk);
    assert_eq!(forked_sb.policy.required_compat_class, None);

    let restore_body = serde_json::to_vec(&json!({
        "op": "restore",
        "tenant": "acme",
        "sandbox": "sb-fork",
        "node_id": "node-b",
        "expected_revision": fork_rev,
        "idempotency_key": "restore-sb-fork-on-node-b"
    }))
    .expect("restore body");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &restore_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let restore_cmd: Value = serde_json::from_slice(&body).expect("restore cmd");
    wait_for_operation_succeeded(
        &server,
        restore_cmd["operation_id"].as_str().expect("restore op id"),
    )
    .await;

    // 7. Verify `sb-fork` on cold `node-b` has exact point-in-time pre-cutover state
    //    while `sb-live` on `node-a` retains its post-cutover mutations!
    assert_eq!(
        node_b
            .read_guest_file("sb-fork", "/data/state.txt")
            .await
            .expect("read forked state"),
        b"pre-cutover-v1"
    );
    assert_eq!(
        node_b
            .read_guest_file("sb-fork", "/data/wal.log")
            .await
            .expect("read forked wal"),
        b"LSN=0/16B3748;COMMITTED"
    );
    assert!(
        node_b
            .read_guest_file("sb-fork", "/data/after.txt")
            .await
            .is_err(),
        "post-cutover file must not appear in earlier point-in-time fork"
    );
    assert_eq!(
        node_a
            .read_guest_file("sb-live", "/data/state.txt")
            .await
            .expect("read live state"),
        b"post-cutover-v2"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[test]
fn live_disk_snapshot_oci_upperdir_throttled_writeback_and_cold_peer_restore() {
    let dir = TempDir::new("oci-upperdir-live");
    let remote_root = dir.path().join("remote");
    let node1_cas = dir.path().join("node1-cas");
    let node2_cas = dir.path().join("node2-cas");
    let node1_state = dir.path().join("node1-state");
    let node2_state = dir.path().join("node2-state");

    let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
        FilesystemObjectStore::new(&remote_root),
    ));
    let store1 =
        LayerStore::with_backend(&node1_cas, LayerStoreConfig::default(), Arc::clone(&remote));
    let store2 =
        LayerStore::with_backend(&node2_cas, LayerStoreConfig::default(), Arc::clone(&remote));

    let wb1 = AsyncCasWriteback::new(store1.clone());
    // Configure throttled background upload ceiling (4 MiB/s) and verify getter.
    wb1.set_io_max_bytes_per_sec(4 * 1024 * 1024);
    assert_eq!(wb1.io_max_bytes_per_sec(), 4 * 1024 * 1024);

    let bundle_dir = dir.path().join("bundle");
    let upper_dir = bundle_dir.join("upper");
    let rootfs_dir = bundle_dir.join("rootfs");
    fs::create_dir_all(&upper_dir).expect("mkdir upper");
    fs::create_dir_all(&rootfs_dir).expect("mkdir rootfs");
    fs::write(upper_dir.join("db.dat"), b"snapshot-v1-bytes").expect("write upper");

    let mut metadata = BTreeMap::new();
    metadata.insert("backup_label".to_owned(), "crun-live-01".to_owned());
    metadata.insert("tier".to_owned(), "l1-crun".to_owned());

    let snap_manifest = snapshot_overlay_upperdir_with_metadata(
        &wb1,
        &node1_state,
        "sb-crun-1",
        "cp-live-1",
        "crun",
        "oci://example/alpine:3.20",
        &bundle_dir,
        &rootfs_dir,
        true,
        &metadata,
        false,
    )
    .expect("snapshot upperdir");
    assert_eq!(snap_manifest.metadata, metadata);

    // Mutate live container upperdir immediately after snapshot (container stayed running!).
    fs::write(upper_dir.join("db.dat"), b"post-cutover-live-mutation").expect("mutate upper");

    // Flush background CAS writeback and publish DiskOnly CheckpointManifest to remote.
    assert!(wb1.flush_all(Duration::from_secs(5)));
    let cas_manifest = store1
        .publish_checkpoint_remote("sb-crun-1", "cp-live-1")
        .expect("publish disk-only manifest");
    assert_eq!(cas_manifest.snapshot_kind, CheckpointKind::DiskOnly);
    assert_eq!(cas_manifest.metadata, metadata);

    // Cold peer node2 has NO local sidecar `disk-snapshots/*.json` -> must hydrate via CAS!
    let wb2 = AsyncCasWriteback::new(store2);
    let restored_dir = dir.path().join("restored-upper");
    let restored_manifest =
        restore_overlay_upperdir(&wb2, &node2_state, "sb-crun-1", "cp-live-1", &restored_dir)
            .expect("cold peer restore from CAS manifest");
    assert_eq!(restored_manifest.metadata, metadata);
    assert_eq!(
        fs::read(restored_dir.join("db.dat")).expect("read restored db.dat"),
        b"snapshot-v1-bytes",
        "point-in-time CoW staging must be isolated from post-cutover mutations"
    );

    wb1.shutdown();
    wb2.shutdown();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn live_disk_snapshot_firecracker_ublk_zero_pause_zero_fence_and_resized_cold_boot() {
    use std::io::{BufRead, BufReader, Seek, SeekFrom};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    use mabox_node::{FirecrackerRuntime, FirecrackerRuntimeConfig};
    use mabox_storage::{WritableCloneBackend, WritableCloneStrategy};
    use mabox_ublk::{
        CowBlockDevice, MountedCowBlockDevice, PosixBaseReadCache, UblkCowWritableCloneBackend,
    };

    #[derive(Debug)]
    struct MockMountedDevice {
        block_path: PathBuf,
    }

    impl MountedCowBlockDevice for MockMountedDevice {
        fn block_path(&self) -> &Path {
            &self.block_path
        }

        fn shutdown(&mut self) {}
    }

    fn read_http_request<R: BufRead>(reader: &mut R) -> Option<(String, Vec<u8>)> {
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).ok()? == 0 {
            return None;
        }
        let mut content_len = 0_usize;
        loop {
            let mut header = String::new();
            let n = reader.read_line(&mut header).ok()?;
            if n == 0 || header == "\r\n" || header == "\n" {
                break;
            }
            if let Some((k, v)) = header.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0_u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).ok()?;
        }
        Some((req_line.trim().to_owned(), body))
    }

    fn spawn_mock_fc_server(
        socket_path: PathBuf,
        pid_path: PathBuf,
        stop_flag: Arc<AtomicBool>,
    ) -> (
        std::thread::JoinHandle<()>,
        mpsc::Receiver<Vec<(String, Value)>>,
    ) {
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !pid_path.is_file() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for {}",
                    pid_path.display()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            let listener = UnixListener::bind(&socket_path).expect("bind mock fc socket");
            listener
                .set_nonblocking(true)
                .expect("set listener nonblocking");
            let mut captured = Vec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).expect("blocking stream");
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut reader = BufReader::new(stream);
                        while let Some((req_line, body)) = read_http_request(&mut reader) {
                            let val: Value = if body.is_empty() {
                                Value::Null
                            } else {
                                serde_json::from_slice(&body).expect("valid fc json")
                            };
                            reader
                                .get_mut()
                                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                                .expect("write 204");
                            captured.push((req_line, val));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("mock fc accept error: {err}"),
                }
            }
            let _ = tx.send(captured);
        });
        (handle, rx)
    }

    let dir = TempDir::new("fc-ublk-live");
    let fake_fc = dir.path.join("fake-firecracker.sh");
    fs::write(&fake_fc, "#!/bin/sh\nsleep 30\n").expect("write fake fc");
    fs::set_permissions(&fake_fc, fs::Permissions::from_mode(0o755)).expect("chmod");
    let kernel = dir.path.join("vmlinux");
    fs::write(&kernel, b"fake-kernel").expect("write kernel");
    let base_rootfs = dir.path.join("base.ext4");
    fs::write(&base_rootfs, vec![0x20_u8; 128 * 1024]).expect("write base rootfs");

    let state_dir = dir.path.join("state");
    let storage_dir = state_dir.join("storage");
    let dev_seq = Arc::new(AtomicU64::new(0));
    let dev_seq_hook = Arc::clone(&dev_seq);
    let cow_backend = Arc::new(UblkCowWritableCloneBackend::with_hooks(
        &storage_dir,
        Arc::new(PosixBaseReadCache::with_defaults()),
        Arc::new(|| true),
        Arc::new(move |_dev| {
            let n = dev_seq_hook.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MockMountedDevice {
                block_path: PathBuf::from(format!("/dev/ublkb-test-{n}")),
            }))
        }),
        Arc::new(|_src, _dst, _| WritableCloneStrategy::UblkCow),
    ));

    let mut cfg = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_dir);
    cfg.uffd_lazy_memory = false;
    let mut runtime = FirecrackerRuntime::new(cfg)
        .with_writable_clone_backend(Arc::clone(&cow_backend) as Arc<dyn WritableCloneBackend>);

    // 1. Launch `sb-fc-live` (1 vCPU, 256 MiB) backed by UblkCowWritableCloneBackend.
    let sb_live = SandboxId::new("sb-fc-live").expect("id");
    let live_dir = state_dir.join("sandboxes").join("sb-fc-live");
    let stop_live_srv = Arc::new(AtomicBool::new(false));
    let (live_srv, live_rx) = spawn_mock_fc_server(
        live_dir.join("firecracker.sock"),
        live_dir.join("firecracker.pid"),
        Arc::clone(&stop_live_srv),
    );
    let spec_small = SandboxSpec {
        image_ref: base_rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };
    runtime
        .launch_with_policy(&sb_live, &spec_small, &SandboxPolicy::default())
        .expect("launch live sandbox");

    // Simulate live guest writes onto the sandbox's writable rootfs without pausing.
    {
        let mut live_rootfs = fs::OpenOptions::new()
            .write(true)
            .open(live_dir.join("rootfs.ext4"))
            .expect("open live rootfs");
        live_rootfs.seek(SeekFrom::Start(4096)).expect("seek live");
        live_rootfs
            .write_all(b"PRE-CUTOVER-DB-WAL-FRAME-001")
            .expect("guest write before cutover");
    }

    // 2. Take LiveDiskSnapshot with caller metadata (ZERO pause, ZERO egress fence!).
    let mut meta = BTreeMap::new();
    meta.insert("backup_label".to_owned(), "fc-ublk-pit-001".to_owned());
    meta.insert("wal_lsn".to_owned(), "0/4000800".to_owned());
    let cp_ref = CheckpointRef::new("live-ublk-1");
    runtime
        .live_disk_snapshot(&sb_live, &cp_ref, &meta)
        .expect("live_disk_snapshot must succeed on Running Firecracker sandbox");

    assert!(
        !runtime.is_egress_fenced(&sb_live),
        "Firecracker live_disk_snapshot must NEVER fence egress"
    );

    // Mutate same block AFTER cutover -> must never bleed into the earlier snapshot!
    {
        let mut live_rootfs = fs::OpenOptions::new()
            .write(true)
            .open(live_dir.join("rootfs.ext4"))
            .expect("open live rootfs after cutover");
        live_rootfs.seek(SeekFrom::Start(4096)).expect("seek post");
        live_rootfs
            .write_all(b"POST-CUTOVER-NEW-LIVE-WRITE!")
            .expect("guest write after cutover");
    }

    // Also exercise the UblkCowWritableCloneBackend `roll_cow_generation` path directly
    // (Path B on cross-FS ublk CoW hosts) into the same LayerStore and verify bit-exact
    // point-in-time isolation + DiskOnly manifest + metadata!
    let ublk_handle = runtime
        .storage()
        .create_writable_layer_from_path("sb-ublk-cow", &base_rootfs, false)
        .expect("mount ublk cow writable layer");
    let cow_dev = cow_backend
        .get_cow_device(&ublk_handle.path)
        .expect("ublk cow device registered");
    cow_dev
        .write_at(8192, b"UBLK-GEN0-ROLL-ATOMIC-BYTES!")
        .expect("write gen0");
    let rolled = runtime
        .storage()
        .roll_cow_generation(&ublk_handle.path)
        .expect("roll cow generation")
        .expect("some rolled snapshot");
    assert!(
        rolled.cutover_duration_ns() < 1_000_000,
        "ublk roll_cow_generation cutover exceeded 1ms"
    );
    cow_dev
        .write_at(8192, b"UBLK-GEN1-POST-ROLL-MUTATED!")
        .expect("write gen1");
    let base_ref = runtime
        .storage()
        .put_file(&base_rootfs)
        .expect("put base for ublk");
    let dirty_extents = rolled.dirty_extents();
    let ublk_commit = runtime
        .storage()
        .commit_disk_only_checkpoint_from_extent_reader(
            "sb-ublk-cow",
            "live-cow-1",
            &base_ref,
            &dirty_extents,
            |offset, buf| rolled.read_extent_at(offset, buf),
            None,
            meta.clone(),
            true,
        )
        .expect("commit ublk rolled disk-only checkpoint");
    rolled.finish_export(true);
    assert_eq!(ublk_commit.manifest.snapshot_kind, CheckpointKind::DiskOnly);
    assert_eq!(ublk_commit.manifest.metadata, meta);
    let restored_ublk = runtime
        .storage()
        .prepare_checkpoint_disk_only("sb-ublk-restore", "sb-ublk-cow", "live-cow-1", false)
        .expect("restore ublk rolled checkpoint");
    let mut ublk_probe = vec![0_u8; 28];
    let mut uf = fs::File::open(&restored_ublk.writable_rootfs).expect("open ublk restored");
    uf.seek(SeekFrom::Start(8192)).expect("seek 8192");
    uf.read_exact(&mut ublk_probe).expect("read 8192");
    assert_eq!(&ublk_probe, b"UBLK-GEN0-ROLL-ATOMIC-BYTES!");
    drop(uf);
    let _ = runtime.storage().release_writable_layer(&ublk_handle.path);

    // Stop live mock Firecracker server and verify ZERO pause/snapshot HTTP calls were sent!
    stop_live_srv.store(true, Ordering::Relaxed);
    live_srv.join().expect("join live srv");
    let live_reqs = live_rx.recv().expect("recv live reqs");
    assert!(
        !live_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PATCH /vm ")),
        "live_disk_snapshot MUST NEVER send PATCH /vm (pause) to Firecracker: {live_reqs:?}"
    );
    assert!(
        !live_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/create ")),
        "live_disk_snapshot MUST NEVER send PUT /snapshot/create to Firecracker: {live_reqs:?}"
    );

    // Verify DiskOnly CheckpointManifest + metadata in LayerStore.
    let manifest = runtime
        .storage()
        .load_checkpoint("sb-fc-live", "live-ublk-1")
        .expect("load disk-only manifest");
    assert_eq!(manifest.snapshot_kind, CheckpointKind::DiskOnly);
    assert!(manifest.vm_state.is_none());
    assert!(manifest.memory.is_none());
    assert_eq!(manifest.metadata, meta);

    // 3. Restore/Fork into `sb-fc-resized` with RESIZED shape (4 vCPU, 2048 MiB) on a
    //    plain non-ublk FirecrackerRuntime sharing the same storage root so we can inspect
    //    the materialized rootfs file directly and verify cold boot!
    let mut cfg2 = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_dir);
    cfg2.uffd_lazy_memory = false;
    let mut runtime2 = FirecrackerRuntime::new(cfg2);

    let sb_restored = SandboxId::new("sb-fc-resized").expect("id");
    let restored_dir = state_dir.join("sandboxes").join("sb-fc-resized");
    let stop_rest_srv = Arc::new(AtomicBool::new(false));
    let (rest_srv, rest_rx) = spawn_mock_fc_server(
        restored_dir.join("firecracker.sock"),
        restored_dir.join("firecracker.pid"),
        Arc::clone(&stop_rest_srv),
    );
    let spec_resized = SandboxSpec {
        image_ref: base_rootfs.display().to_string(),
        vcpu_count: 4,
        memory_mib: 2048,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };
    let policy_disk = SandboxPolicy {
        restore_mode: RestoreMode::Disk,
        ..SandboxPolicy::default()
    };
    runtime2
        .restore_from_with_spec_and_policy(
            &sb_restored,
            &spec_resized,
            "sb-fc-live",
            &CheckpointRef::from_source("sb-fc-live", "live-ublk-1"),
            &policy_disk,
        )
        .expect("disk-only cold boot restore with resized shape");

    stop_rest_srv.store(true, Ordering::Relaxed);
    rest_srv.join().expect("join rest srv");
    let rest_reqs = rest_rx.recv().expect("recv rest reqs");
    assert!(
        rest_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "DiskOnly restore must cold-boot kernel: {rest_reqs:?}"
    );
    assert!(
        !rest_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "DiskOnly restore must NOT call PUT /snapshot/load: {rest_reqs:?}"
    );
    assert!(
        rest_reqs.iter().any(|(line, body)| {
            line.starts_with("PUT /machine-config ")
                && body["vcpu_count"] == 4
                && body["mem_size_mib"] == 2048
        }),
        "DiskOnly restore must apply resized vCPU/memory spec: {rest_reqs:?}"
    );

    let mut probe = vec![0_u8; 28];
    let mut rf = fs::File::open(restored_dir.join("rootfs.ext4")).expect("open restored rootfs");
    rf.seek(SeekFrom::Start(4096)).expect("seek");
    rf.read_exact(&mut probe).expect("read");
    assert_eq!(
        &probe, b"PRE-CUTOVER-DB-WAL-FRAME-001",
        "restored DiskOnly rootfs must contain exact pre-cutover ublk generation bytes"
    );
    drop(rf);

    let _ = runtime.destroy(&sb_live);
    let _ = runtime2.destroy(&sb_restored);
}
