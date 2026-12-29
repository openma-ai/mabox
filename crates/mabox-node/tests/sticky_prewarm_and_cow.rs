use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    CheckpointDeleteEvent, CheckpointDurabilityEvent, CheckpointRemoteState, ControlError,
    DEFAULT_POOL_ID, DataRpcResultPayload, EmergencyCheckpointReport, ExecSignalEvent, NodeEvent,
    NodeExecResult, OutputStream, ProfileCatalog, TemplateBuildEvent,
    format_rootfs_path_affinity_key, format_task_affinity_key,
};
use mabox_core::SandboxState;
use mabox_node::{
    ControlTransport, InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, ManagedRuntime,
    NodeAgent, NodeShard, OvercommitConfig, PeerArtifactServerHandle, PeerHandoffStatus,
    PeerServerConfig, SandboxTelemetrySnapshot, ShardedWorkerConfig, WorkerDrainReport,
    WorkerPollRequest, WorkerPollResponse, run_sharded_worker, start_peer_artifact_server,
};
use mabox_storage::{
    ArtifactBackend, DiskCloneMode, LayerStore, LayerStoreConfig, PeerClientConfig,
    PeerFallbackBackend, PeerHintDirectory, WritableCloneBackend, WritableCloneStrategy,
};
use mabox_ublk::{
    CowBlockDevice, MountedCowBlockDevice, PosixBaseReadCache, UblkCowWritableCloneBackend,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "mabox-sticky-cow-{label}-{}-{seq}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Clone)]
struct InProcessTransport {
    server: Arc<ControlServer>,
}

impl ControlTransport for InProcessTransport {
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
                host_zram: request.host_zram,
                preempting: request.preempting,
                pool: request.pool,
                availability_zone: request.availability_zone,
                role: request.role,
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
                surplus_telemetry: request.surplus_telemetry,
                rdma_topology_domain: None,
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
            private_networks: out.private_networks,
            cache_nodes: out.cache_nodes,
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

struct TestWorker {
    layer_store: LayerStore,
    peer_server: Option<PeerArtifactServerHandle>,
    shutdown_tx: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<WorkerDrainReport>>,
}

impl TestWorker {
    #[allow(clippy::too_many_lines)]
    async fn spawn(
        server: Arc<ControlServer>,
        storage_root: PathBuf,
        node_id: &str,
        cpu: u32,
        mem_mib: u64,
        allowed_rootfs_dirs: Vec<PathBuf>,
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
        let layer_store = LayerStore::with_backend(
            &storage_root,
            LayerStoreConfig::default(),
            peer_backend as Arc<dyn ArtifactBackend>,
        );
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
                ..PeerServerConfig::default()
            },
        )
        .expect("start peer server");
        let peer_addr = peer_server.base_url();

        let runtime = InMemoryRuntime::new(InMemoryRuntimeConfig {
            capacity_vcpus: cpu,
            capacity_memory_mib: mem_mib,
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
            physical_cpu: cpu,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(cpu),
            explicit_memory_mib: Some(mem_mib),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 4,
            exec_concurrency: 8,
            drain_concurrency: 4,
            long_poll_ms: Some(80),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(15),
            idle_poll_max: Duration::from_millis(40),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs,
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-sticky-prewarm",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: Some(peer_addr),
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
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let transport = InProcessTransport { server };
        let handle = tokio::spawn(run_sharded_worker(
            transport,
            shards,
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");
        Self {
            layer_store,
            peer_server: Some(peer_server),
            shutdown_tx,
            handle: Some(handle),
        }
    }

    async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
        if let Some(mut p) = self.peer_server.take() {
            p.shutdown();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn chbl_task_affinity_and_rootfs_path_converge_grpo_rollouts_and_spill_within_capacity() {
    let tmp = TempDir::new("chbl-sticky");
    let shared_dir = tmp.path().join("shared-rootfs");
    fs::create_dir_all(&shared_dir).expect("mkdir shared");
    let swe_rootfs = shared_dir.join("swe-django-1234.ext4");
    fs::write(&swe_rootfs, vec![0x7A_u8; 64 * 1024]).expect("write rootfs");
    let canonical_shared = fs::canonicalize(&shared_dir).expect("canonical shared");
    let canonical_rootfs = fs::canonicalize(&swe_rootfs).expect("canonical rootfs");
    let rootfs_str = canonical_rootfs.to_string_lossy().to_string();

    let server = Arc::new(
        ControlServer::open_local_sqlite(tmp.path().join("control.db"))
            .expect("server")
            .with_allowed_rootfs_dirs(vec![canonical_shared.clone()]),
    );

    let mut workers = Vec::new();
    for idx in 1..=4 {
        workers.push(
            TestWorker::spawn(
                Arc::clone(&server),
                tmp.path().join(format!("node-{idx}")),
                &format!("node-{idx}"),
                4,
                4096,
                vec![canonical_shared.clone()],
                "sticky-tok",
            )
            .await,
        );
    }

    // 1. Query POST /v1/schedule with `affinity_key` -> deterministic CHBL Home #1.
    let sched_req = serde_json::to_vec(&json!({
        "vcpu_count": 1,
        "memory_mib": 512,
        "affinity_key": "grpo-task-42",
        "strategy": "least_loaded",
    }))
    .expect("sched");
    let (st, body) = server
        .dispatch_json("POST", "/v1/schedule", None, &sched_req)
        .await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let sched_val: Value = serde_json::from_slice(&body).expect("json");
    let expected_home_1 = sched_val["node"]["id"].as_str().expect("home 1").to_owned();

    // 2. Launch 4 GRPO rollouts with `policy.affinity_key = "grpo-task-42"` and `node_id: "auto"`
    //    -> ALL 4 must converge onto Home #1 until Home #1 fills its 4 vCPU capacity!
    let mut assigned_first_four = Vec::new();
    for i in 0..4 {
        let sb = format!("sb-grpo-{i}");
        let cr = serde_json::to_vec(&json!({
            "op": "create",
            "tenant": "rl",
            "sandbox": sb,
            "spec": {
                "image_ref": rootfs_str,
                "vcpu_count": 1,
                "memory_mib": 512,
                "renewal_window_ms": 30_000,
                "policy": {
                    "profile": "rl",
                    "affinity_key": "grpo-task-42",
                }
            },
            "idempotency_key": format!("cr-grpo-{i}"),
            "now_unix_ms": unix_now_ms(),
        }))
        .expect("create");
        let (st, resp) = server.dispatch_json("POST", "/v1/command", None, &cr).await;
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&resp));
        let rev = serde_json::from_slice::<Value>(&resp).expect("val")["sandbox"]["revision"]
            .as_u64()
            .expect("rev");

        let asg = serde_json::to_vec(&json!({
            "op": "assign",
            "tenant": "rl",
            "sandbox": sb,
            "node_id": "auto",
            "expected_revision": rev,
            "idempotency_key": format!("asg-grpo-{i}"),
        }))
        .expect("assign");
        let (st, resp) = server
            .dispatch_json("POST", "/v1/command", None, &asg)
            .await;
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&resp));
        let rec = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(r) = server.get_sandbox_typed("rl", &sb).await
                    && r.observed == SandboxState::Running
                {
                    return r;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("running");
        assigned_first_four.push(
            rec.assigned_node
                .as_ref()
                .map(|n| n.as_str().to_owned())
                .expect("assigned"),
        );
    }
    assert!(
        assigned_first_four.iter().all(|n| n == &expected_home_1),
        "all 4 GRPO rollouts within capacity must stick to CHBL Home #1 ({expected_home_1}), got {assigned_first_four:?}"
    );

    // 3. Home #1 is now full (4/4 vCPU) -> 5th & 6th rollouts MUST spill deterministically
    //    onto CHBL Home #2 (NOT scatter randomly across all remaining nodes)!
    let mut spilled_nodes = Vec::new();
    for i in 4..6 {
        let sb = format!("sb-grpo-{i}");
        let cr = serde_json::to_vec(&json!({
            "op": "create",
            "tenant": "rl",
            "sandbox": sb,
            "spec": {
                "image_ref": rootfs_str,
                "vcpu_count": 1,
                "memory_mib": 512,
                "renewal_window_ms": 30_000,
                "policy": {
                    "profile": "rl",
                    "affinity_key": "grpo-task-42",
                }
            },
            "idempotency_key": format!("cr-grpo-{i}"),
            "now_unix_ms": unix_now_ms(),
        }))
        .expect("create");
        let (st, resp) = server.dispatch_json("POST", "/v1/command", None, &cr).await;
        assert_eq!(st, 200);
        let rev = serde_json::from_slice::<Value>(&resp).expect("val")["sandbox"]["revision"]
            .as_u64()
            .expect("rev");
        let asg = serde_json::to_vec(&json!({
            "op": "assign",
            "tenant": "rl",
            "sandbox": sb,
            "node_id": "auto",
            "expected_revision": rev,
            "idempotency_key": format!("asg-grpo-{i}"),
        }))
        .expect("assign");
        let (st, _) = server
            .dispatch_json("POST", "/v1/command", None, &asg)
            .await;
        assert_eq!(st, 200);
        let rec = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(r) = server.get_sandbox_typed("rl", &sb).await
                    && r.observed == SandboxState::Running
                {
                    return r;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("spilled running");
        spilled_nodes.push(
            rec.assigned_node
                .as_ref()
                .map(|n| n.as_str().to_owned())
                .expect("assigned"),
        );
    }
    assert_ne!(
        spilled_nodes[0], expected_home_1,
        "full Home #1 must spill onto Home #2"
    );
    assert_eq!(
        spilled_nodes[0], spilled_nodes[1],
        "both spilled rollouts must converge onto the same Home #2: {spilled_nodes:?}"
    );

    // 4. Distinct task keys disperse across >= 3 distinct nodes; path-based affinity also sticks!
    let mut distinct_homes = BTreeSet::new();
    for task_idx in 0..20 {
        let req = serde_json::to_vec(&json!({
            "vcpu_count": 1,
            "memory_mib": 256,
            "affinity_key": format!("swe-task-unique-{task_idx}"),
        }))
        .expect("req");
        let (st, body) = server
            .dispatch_json("POST", "/v1/schedule", None, &req)
            .await;
        assert_eq!(st, 200);
        if let Some(id) = serde_json::from_slice::<Value>(&body).expect("v")["node"]["id"].as_str()
        {
            distinct_homes.insert(id.to_owned());
        }
    }
    assert!(
        distinct_homes.len() >= 3,
        "20 distinct RL tasks should disperse across >= 3 available nodes, got {distinct_homes:?}"
    );

    // Schedule purely by allowlisted POSIX rootfs path (no explicit affinity_key).
    let path_req = serde_json::to_vec(&json!({
        "vcpu_count": 1,
        "memory_mib": 256,
        "image_ref": rootfs_str,
    }))
    .expect("path req");
    let (_, b1) = server
        .dispatch_json("POST", "/v1/schedule", None, &path_req)
        .await;
    let (_, b2) = server
        .dispatch_json("POST", "/v1/schedule", None, &path_req)
        .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b1).expect("v1")["node"]["id"],
        serde_json::from_slice::<Value>(&b2).expect("v2")["node"]["id"],
        "repeated schedules for the same POSIX rootfs path must deterministically converge"
    );

    for mut w in workers {
        w.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn nodes_batch_prewarm_populates_target_node_caches_asynchronously_and_blocks_escapes() {
    let tmp = TempDir::new("batch-prewarm");
    let shared_dir = tmp.path().join("shared-ext4");
    fs::create_dir_all(&shared_dir).expect("mkdir shared");
    let task_img = shared_dir.join("task-alpha.ext4");
    let img_bytes = vec![0x4B_u8; 128 * 1024];
    fs::write(&task_img, &img_bytes).expect("write task img");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&task_img).expect("meta").permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&task_img, perms).expect("chmod 0444");
    }

    let canonical_shared = fs::canonicalize(&shared_dir).expect("canonical shared");
    let canonical_img = fs::canonicalize(&task_img).expect("canonical img");
    let img_str = canonical_img.to_string_lossy().to_string();

    let server = Arc::new(
        ControlServer::open_local_sqlite(tmp.path().join("control.db"))
            .expect("server")
            .with_allowed_rootfs_dirs(vec![canonical_shared.clone()]),
    );

    let mut workers = Vec::new();
    for idx in 1..=3 {
        workers.push(
            TestWorker::spawn(
                Arc::clone(&server),
                tmp.path().join(format!("node-p{idx}")),
                &format!("node-p{idx}"),
                8,
                8192,
                vec![canonical_shared.clone()],
                "prewarm-tok",
            )
            .await,
        );
    }

    // Seed a CAS blob ONLY on `node-p1` so OSS-free Peer CAS prewarm can pull it onto cold peers!
    let cas_source = tmp.path().join("cas-beta.ext4");
    let cas_bytes = vec![0x99_u8; 64 * 1024];
    fs::write(&cas_source, &cas_bytes).expect("write cas source");
    let cas_blob = workers[0]
        .layer_store
        .put_file_local_only(&cas_source)
        .expect("put local cas blob");
    // Wait briefly so node-p1 advertises the CAS blob in its heartbeat if needed.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Security boundaries on POST /v1/nodes/prewarm:
    for bad_payload in [
        json!({ "items": [] }),
        json!({ "items": [{ "image_ref": "relative.ext4" }] }),
        json!({ "items": [{ "image_ref": format!("{}/../etc/passwd", canonical_shared.display()) }] }),
        json!({ "items": [{ "image_ref": "/tmp/outside-allowlist.ext4" }] }),
    ] {
        let body = serde_json::to_vec(&bad_payload).expect("encode bad");
        let (st, _) = server
            .dispatch_json("POST", "/v1/nodes/prewarm", None, &body)
            .await;
        assert_eq!(
            st, 400,
            "invalid/escaping batch prewarm payload must return 400: {bad_payload}"
        );
    }

    // 2. Dispatch a real batch prewarm for both a read-only POSIX `.ext4` + task affinity_key
    //    AND a `cas://<digest>` artifact!
    let prewarm_req = serde_json::to_vec(&json!({
        "tenant": "rl",
        "items": [
            {
                "image_ref": img_str,
                "affinity_key": "rl-task-alpha",
                "target_nodes": 2
            },
            {
                "image_ref": format!("cas://{}", cas_blob.digest.as_str()),
                "affinity_key": "rl-cas-beta",
                "all_nodes": true
            }
        ]
    }))
    .expect("encode prewarm");
    let (st, resp) = server
        .dispatch_json("POST", "/v1/nodes/prewarm", None, &prewarm_req)
        .await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&resp));
    let val: Value = serde_json::from_slice(&resp).expect("parse prewarm resp");
    assert_eq!(val["total_pool_nodes"], 3);
    assert_eq!(val["items"][0]["target_nodes"], 2);
    assert_eq!(
        val["items"][0]["dispatched_nodes"]
            .as_array()
            .expect("d")
            .len(),
        2
    );
    assert!(val["total_dispatched"].as_u64().expect("td") >= 2);

    let target_alpha_nodes: Vec<String> = val["items"][0]["dispatched_nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    let expected_affinity_key = format_task_affinity_key("rl-task-alpha").expect("affinity");
    let expected_path_key = format_rootfs_path_affinity_key(&img_str).expect("path key");

    // 3. Wait for the targeted workers to asynchronously prewarm and advertise the keys
    //    in their real heartbeats!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, state_bytes) = server.dispatch_json("GET", "/v1/state", None, &[]).await;
            let state_val: Value = serde_json::from_slice(&state_bytes).expect("state");
            let nodes = state_val["nodes"].as_array().expect("nodes");
            let all_warm = target_alpha_nodes.iter().all(|nid| {
                nodes.iter().any(|n| {
                    n["id"].as_str() == Some(nid.as_str())
                        && n["cached_artifacts"].as_array().is_some_and(|arr| {
                            arr.iter().any(|k| k.as_str() == Some(expected_affinity_key.as_str()))
                                && arr.iter().any(|k| k.as_str() == Some(expected_path_key.as_str()))
                        })
                })
            });
            if all_warm {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("targeted workers must asynchronously populate cached_artifacts after POST /v1/nodes/prewarm");

    // 4. Re-calling POST /v1/nodes/prewarm for `rl-task-alpha` must now report all 2 target
    //    nodes as `already_warm_nodes` and `ready: true` with 0 new dispatches!
    let repeat_req = serde_json::to_vec(&json!({
        "tenant": "rl",
        "items": [
            {
                "image_ref": img_str,
                "affinity_key": "rl-task-alpha",
                "target_nodes": 2
            }
        ]
    }))
    .expect("repeat");
    let (st, resp) = server
        .dispatch_json("POST", "/v1/nodes/prewarm", None, &repeat_req)
        .await;
    assert_eq!(st, 200);
    let repeat_val: Value = serde_json::from_slice(&resp).expect("repeat val");
    assert_eq!(repeat_val["items"][0]["ready"], true);
    assert_eq!(
        repeat_val["items"][0]["already_warm_nodes"]
            .as_array()
            .expect("warm")
            .len(),
        2
    );
    assert_eq!(repeat_val["total_dispatched"], 0);

    // Read-only base `.ext4` must remain 100% untouched!
    assert_eq!(fs::read(&task_img).expect("read task img"), img_bytes);

    for mut w in workers {
        w.shutdown().await;
    }
}

struct MockMountedCow {
    path: PathBuf,
    released: Arc<AtomicBool>,
}

impl MountedCowBlockDevice for MockMountedCow {
    fn block_path(&self) -> &Path {
        &self.path
    }

    fn shutdown(&mut self) {
        self.released.store(true, Ordering::SeqCst);
    }
}

#[test]
fn cross_fs_cow_end_to_end_isolation_cached_fallback_and_clean_release() {
    let tmp = TempDir::new("cross-fs-e2e");
    let ro_base = tmp.path().join("posix-ro-mount.ext4");
    let base_bytes = vec![0x33_u8; 256 * 1024];
    fs::write(&ro_base, &base_bytes).expect("write ro base");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&ro_base).expect("meta").permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&ro_base, perms).expect("chmod 0444");
    }

    let ublk_on = Arc::new(AtomicBool::new(true));
    let released_a = Arc::new(AtomicBool::new(false));
    let seq = Arc::new(AtomicU64::new(0));
    let probe = Arc::clone(&ublk_on);
    let rel_flag = Arc::clone(&released_a);
    let seq_clone = Arc::clone(&seq);

    let backend = Arc::new(UblkCowWritableCloneBackend::with_hooks(
        tmp.path().join("nvme-store"),
        Arc::new(PosixBaseReadCache::new(128 * 1024, 64 * 1024)),
        Arc::new(move || probe.load(Ordering::SeqCst)),
        Arc::new(move |_dev| {
            let id = seq_clone.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MockMountedCow {
                path: PathBuf::from(format!("/dev/ublkb-e2e-{id}")),
                released: Arc::clone(&rel_flag),
            }))
        }),
        Arc::new(|_src, _dst, ok| {
            if ok {
                WritableCloneStrategy::UblkCow
            } else {
                WritableCloneStrategy::CachedCopyThenReflink
            }
        }),
    ));
    let store = LayerStore::with_config(tmp.path().join("nvme-store"), LayerStoreConfig::default())
        .with_writable_clone_backend(Arc::clone(&backend) as Arc<dyn WritableCloneBackend>);

    // Launch two concurrent cross-FS sandboxes -> ZERO copy, ZERO writes to `ro_base`!
    let h1 = store
        .create_writable_layer_from_path("sb-rl-1", &ro_base, false)
        .expect("sb-rl-1 cow");
    let h2 = store
        .create_writable_layer_from_path("sb-rl-2", &ro_base, false)
        .expect("sb-rl-2 cow");
    assert_eq!(h1.outcome.mode, DiskCloneMode::UblkCow);
    assert_eq!(h2.outcome.mode, DiskCloneMode::UblkCow);
    assert_eq!(store.active_cow_device_count(), 2);

    let d1 = backend.get_cow_device(&h1.path).expect("d1");
    let d2 = backend.get_cow_device(&h2.path).expect("d2");
    d1.write_at(8192, b"sandbox-1-only").expect("write d1");
    let mut probe_d2 = vec![0_u8; 14];
    d2.read_at(8192, &mut probe_d2).expect("read d2");
    assert_eq!(probe_d2, vec![0x33_u8; 14], "sb-rl-2 must stay isolated");

    // Cleanly release both CoW devices -> zero leaks!
    assert!(store.release_writable_layer(&h1.path));
    assert!(store.release_writable_layer(&h2.path));
    assert!(released_a.load(Ordering::SeqCst));
    assert_eq!(store.active_cow_device_count(), 0);

    // Disable `/dev/ublk-control` -> graceful automatic fallback to cached copy + local reflink!
    ublk_on.store(false, Ordering::SeqCst);
    let cached_path_1 = store
        .ensure_cross_fs_cached_copy(&ro_base)
        .expect("cache copy 1");
    let cached_path_2 = store
        .ensure_cross_fs_cached_copy(&ro_base)
        .expect("cache copy 2");
    assert_eq!(cached_path_1, cached_path_2);
    let h_fb = store
        .create_writable_layer_from_path("sb-rl-fb", &ro_base, false)
        .expect("fallback clone");
    assert_ne!(h_fb.outcome.mode, DiskCloneMode::UblkCow);
    assert_eq!(fs::read(&h_fb.path).expect("read fb"), base_bytes);

    // Read-only POSIX base file untouched across all launches and fallbacks!
    assert_eq!(fs::read(&ro_base).expect("read ro base"), base_bytes);
}
