use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    CheckpointDeleteEvent, CheckpointDurabilityEvent, CheckpointRemoteState, ControlError,
    DEFAULT_POOL_ID, DataRpcResultPayload, DrainStrategy, EmergencyCheckpointReport,
    ExecSignalEvent, NodeEvent, NodeExecResult, OutputStream, ProfileCatalog, SandboxStateWire,
    TemplateBuildEvent,
};
use mabox_core::{SandboxId, SandboxState};
use mabox_node::{
    ControlTransport, InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, ManagedRuntime,
    NodeAgent, NodeShard, OvercommitConfig, PeerArtifactServerHandle, PeerHandoffStatus,
    PeerServerConfig, SandboxTelemetrySnapshot, ShardedWorkerConfig, WorkerDrainReport,
    WorkerPollRequest, WorkerPollResponse, run_sharded_worker, start_peer_artifact_server,
    worker_shard_index,
};
use mabox_storage::{
    ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, Digest, FilesystemObjectStore,
    LayerStore, LayerStoreConfig, ObjectArtifactBackend, PeerClientConfig, PeerFallbackBackend,
    PeerHintDirectory, StorageError,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "mabox-peer-mig-{label}-{}-{seq}-{stamp}",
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

#[derive(Debug)]
struct CountingRemoteBackend {
    inner: ObjectArtifactBackend<FilesystemObjectStore>,
    blob_puts: AtomicU64,
    manifest_puts: AtomicU64,
    checkpoint_puts: AtomicU64,
}

impl CountingRemoteBackend {
    fn new(root: PathBuf) -> Self {
        Self {
            inner: ObjectArtifactBackend::new(FilesystemObjectStore::new(root)),
            blob_puts: AtomicU64::new(0),
            manifest_puts: AtomicU64::new(0),
            checkpoint_puts: AtomicU64::new(0),
        }
    }

    fn total_puts(&self) -> u64 {
        self.blob_puts.load(Ordering::SeqCst)
            + self.manifest_puts.load(Ordering::SeqCst)
            + self.checkpoint_puts.load(Ordering::SeqCst)
    }
}

impl ArtifactBackend for CountingRemoteBackend {
    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        self.blob_puts.fetch_add(1, Ordering::SeqCst);
        self.inner.publish_blob(digest, source)
    }

    fn publish_verified_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        self.blob_puts.fetch_add(1, Ordering::SeqCst);
        self.inner
            .publish_verified_blob(digest, source, expected_bytes)
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
        self.inner.fetch_blob(digest, destination)
    }

    fn supports_range_fetch(&self) -> bool {
        self.inner.supports_range_fetch()
    }

    fn fetch_blob_range(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StorageError> {
        self.inner.fetch_blob_range(digest, offset, length)
    }

    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
        self.manifest_puts.fetch_add(1, Ordering::SeqCst);
        self.inner.publish_manifest(manifest)
    }

    fn publish_checkpoint(
        &self,
        manifest: &CheckpointManifest,
        blobs: &[BlobUpload],
    ) -> Result<(), StorageError> {
        self.checkpoint_puts.fetch_add(1, Ordering::SeqCst);
        self.inner.publish_checkpoint(manifest, blobs)
    }

    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        self.inner.fetch_manifest(sandbox_id, checkpoint_id)
    }

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        self.inner.remove_manifest(sandbox_id, checkpoint_id)
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        self.inner.remove_blob(digest)
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        self.inner.list_blobs()
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        self.inner.list_manifests()
    }
}

struct PeerTestNode {
    shards: Arc<Vec<NodeShard>>,
    layer_store: LayerStore,
    peer_backend: Arc<PeerFallbackBackend>,
    peer_server: Option<PeerArtifactServerHandle>,
    shutdown_tx: watch::Sender<bool>,
    worker_handle: Option<tokio::task::JoinHandle<WorkerDrainReport>>,
}

impl PeerTestNode {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn spawn(
        server: Arc<ControlServer>,
        storage_root: PathBuf,
        node_id: &str,
        physical_cpu: u32,
        explicit_cpu: u32,
        explicit_memory_mib: u64,
        remote: Option<Arc<dyn ArtifactBackend>>,
        auth_token: &str,
        drain_strategy: Option<DrainStrategy>,
        drain_handoff_timeout: Option<Duration>,
    ) -> Self {
        let peer_hints = PeerHintDirectory::default();
        let peer_backend = Arc::new(PeerFallbackBackend::new(
            remote,
            peer_hints.clone(),
            PeerClientConfig {
                auth_token: Some(auth_token.to_owned()),
                ..PeerClientConfig::default()
            },
        ));
        let backend_trait: Arc<dyn ArtifactBackend> = peer_backend.clone();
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
                ..PeerServerConfig::default()
            },
        )
        .expect("start peer artifact server");
        let peer_advertise_addr = peer_server.base_url();

        let runtime = InMemoryRuntime::new(InMemoryRuntimeConfig {
            capacity_vcpus: explicit_cpu,
            capacity_memory_mib: explicit_memory_mib,
            fail_every: None,
        })
        .with_layer_store(layer_store.clone());

        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(runtime)))),
        ))]);

        let overcommit = if explicit_cpu > physical_cpu && physical_cpu > 0 {
            OvercommitConfig {
                cpu_ratio: f64::from(explicit_cpu) / f64::from(physical_cpu),
                ..OvercommitConfig::default()
            }
        } else {
            OvercommitConfig::default()
        };
        let config = ShardedWorkerConfig {
            node_id: node_id.to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu,
            overcommit,
            explicit_cpu: Some(physical_cpu),
            explicit_memory_mib: Some(explicit_memory_mib),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: true,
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
            log_prefix: "test-peer-mig",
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
            preserve_on_shutdown: true,
            checkpoint_on_shutdown: false,
            drain_strategy,
            drain_handoff_timeout,
            peer_advertise_addr: Some(peer_advertise_addr),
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
            peer_backend,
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
            .expect("exec handle on active sandbox")
            .expect("some exec handle");
        handle
            .write_file(path, data.to_vec(), Some(0o644), true)
            .expect("write guest file");
    }

    async fn read_guest_file(&self, sandbox: &str, path: &str) -> Vec<u8> {
        let shard_idx = worker_shard_index(sandbox, self.shards.len());
        let guard = self.shards[shard_idx].lock().await;
        let id = SandboxId::new(sandbox.to_owned()).expect("sandbox id");
        let handle = guard
            .agent()
            .runtime()
            .concurrent_exec_handle(&id)
            .expect("exec handle on active sandbox")
            .expect("some exec handle");
        handle.read_file(path, None).expect("read guest file").data
    }

    async fn set_fail_restores(&self, fail: bool) {
        for shard in self.shards.iter() {
            let mut guard = shard.lock().await;
            if let ManagedRuntime::InMemory(rt) = guard.agent_mut().runtime_mut() {
                rt.set_fail_restores(fail);
            }
        }
    }

    async fn shutdown_worker(&mut self) -> WorkerDrainReport {
        let _ = self.shutdown_tx.send(true);
        let report = if let Some(handle) = self.worker_handle.take() {
            handle.await.expect("worker drain completed")
        } else {
            WorkerDrainReport::default()
        };
        if let Some(mut peer) = self.peer_server.take() {
            peer.shutdown();
        }
        report
    }
}

async fn create_and_assign_sandbox(
    server: &ControlServer,
    tenant: &str,
    sandbox: &str,
    node_id: &str,
    vcpu_count: u32,
    memory_mib: u64,
    profile: Option<&str>,
) {
    let mut policy = json!({});
    if let Some(p) = profile {
        policy["profile"] = json!(p);
    }
    let create_body = serde_json::to_vec(&json!({
        "op": "create",
        "tenant": tenant,
        "sandbox": sandbox,
        "spec": {
            "image_ref": "/rootfs.ext4",
            "vcpu_count": vcpu_count,
            "memory_mib": memory_mib,
            "renewal_window_ms": 30_000,
            "policy": policy,
        },
        "idempotency_key": format!("create-{tenant}-{sandbox}"),
        "now_unix_ms": unix_now_ms(),
    }))
    .expect("encode create");
    let (status, resp) =
        Box::pin(server.dispatch_json("POST", "/v1/command", None, &create_body)).await;
    assert_eq!(
        status,
        200,
        "create failed: {}",
        String::from_utf8_lossy(&resp)
    );
    let val: Value = serde_json::from_slice(&resp).expect("parse create");
    let rev = val["sandbox"]["revision"].as_u64().expect("revision");

    let assign_body = serde_json::to_vec(&json!({
        "op": "assign",
        "tenant": tenant,
        "sandbox": sandbox,
        "node_id": node_id,
        "expected_revision": rev,
        "idempotency_key": format!("assign-{tenant}-{sandbox}-{node_id}"),
    }))
    .expect("encode assign");
    let (status, resp) =
        Box::pin(server.dispatch_json("POST", "/v1/command", None, &assign_body)).await;
    assert_eq!(
        status,
        200,
        "assign failed: {}",
        String::from_utf8_lossy(&resp)
    );

    Box::pin(wait_sandbox_running_on(
        server,
        tenant,
        sandbox,
        node_id,
        Duration::from_secs(5),
    ))
    .await;
}

async fn wait_sandbox_running_on(
    server: &ControlServer,
    tenant: &str,
    sandbox: &str,
    expected_node: &str,
    timeout: Duration,
) -> mabox_control::SandboxRecord {
    let res = tokio::time::timeout(timeout, async {
        loop {
            if let Ok(rec) = server.get_sandbox_typed(tenant, sandbox).await
                && rec.observed == SandboxState::Running
                && rec
                    .assigned_node
                    .as_ref()
                    .map(mabox_control::NodeId::as_str)
                    == Some(expected_node)
            {
                return rec;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if let Ok(rec) = res {
        rec
    } else {
        let last = server.get_sandbox_typed(tenant, sandbox).await;
        let (_, state_bytes) = Box::pin(server.dispatch_json("GET", "/v1/state", None, &[])).await;
        panic!(
            "timed out waiting for {tenant}/{sandbox} Running on {expected_node}; last={last:?}; state={}",
            String::from_utf8_lossy(&state_bytes)
        );
    }
}

async fn wait_zero_migration_pins(store: &LayerStore, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            if store.active_migration_pin_count(SystemTime::now()) == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for temporary migration pin release");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn oss_free_two_node_rebalance_and_defrag_end_to_end_via_peer() {
    let tmp = TempDir::new("oss-free-rebal-defrag");
    let server = Arc::new(
        ControlServer::open_local_sqlite(tmp.path().join("control.db")).expect("control server"),
    );

    // Node A has physical_cpu=2, overcommit explicit_cpu=4 -> launching 4 vCPU puts it over
    // physical capacity so `rebalance` moves a 2-vCPU sandbox onto Node B.
    let mut node_a = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-a"),
        "node-a",
        2,
        4,
        4096,
        None,
        "cluster-peer-secret",
        None,
        None,
    )
    .await;
    let mut node_b = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-b"),
        "node-b",
        8,
        8,
        8192,
        None,
        "cluster-peer-secret",
        None,
        None,
    )
    .await;

    // Place an anchor sandbox + migrant sandbox on Node A (total 4 vCPU > physical 2 vCPU).
    create_and_assign_sandbox(&server, "acme", "sb-anchor", "node-a", 2, 1024, None).await;
    create_and_assign_sandbox(&server, "acme", "sb-migrant", "node-a", 2, 1024, None).await;
    node_a
        .write_guest_file("sb-migrant", "/workspace/state.txt", b"rebalance-live-v1")
        .await;
    node_a
        .write_guest_file("sb-anchor", "/workspace/state.txt", b"rebalance-live-v1")
        .await;

    // 1. Trigger POST /v1/nodes/rebalance with explicit `migration_transport: "peer"`.
    let rebal_body = serde_json::to_vec(&json!({
        "migration_transport": "peer",
        "min_idle_ms": 0,
        "now_unix_ms": unix_now_ms().saturating_add(10_000),
        "max_migrations": 1,
        "dry_run": false,
    }))
    .expect("rebalance req");
    let (status, resp) = server
        .dispatch_json("POST", "/v1/nodes/rebalance", None, &rebal_body)
        .await;
    assert_eq!(
        status,
        200,
        "rebalance failed: {}",
        String::from_utf8_lossy(&resp)
    );
    let rebal_val: Value = serde_json::from_slice(&resp).expect("rebalance json");
    let planned = rebal_val["planned"].as_array().expect("planned array");
    assert_eq!(
        planned.len(),
        1,
        "expected 1 rebalance migration: {rebal_val}"
    );
    let moved_sandbox = planned[0]["sandbox"].as_str().expect("sandbox").to_owned();
    assert_eq!(planned[0]["source_node"], "node-a");
    assert_eq!(planned[0]["target_node"], "node-b");
    assert_eq!(planned[0]["transport"], "peer");

    // Ensure the moved sandbox reaches Running on Node B via Peer CAS transfer!
    wait_sandbox_running_on(
        &server,
        "acme",
        &moved_sandbox,
        "node-b",
        Duration::from_secs(5),
    )
    .await;
    let content = node_b
        .read_guest_file(&moved_sandbox, "/workspace/state.txt")
        .await;
    assert_eq!(content, b"rebalance-live-v1");
    let stats_b = node_b.peer_backend.stats();
    assert!(
        stats_b.peer_manifest_hits >= 1,
        "Node B must pull manifest from Node A peer: {stats_b:?}"
    );
    assert!(
        stats_b.peer_blob_hits >= 1,
        "Node B must pull blobs from Node A peer: {stats_b:?}"
    );
    assert_eq!(
        stats_b.remote_fallback_hits, 0,
        "OSS-free cluster must never touch remote fallback"
    );
    // Node A must receive targeted local-only cleanup and release its temporary migration pin.
    wait_zero_migration_pins(&node_a.layer_store, Duration::from_secs(5)).await;

    // 2. Now spawn a denser peer node `node-c` (physical_cpu=4, holding 2 vCPU = 50% utilized)
    //    and mutate guest state on `node-b` (holding 2 vCPU / 8 physical = 25% underutilized),
    //    then trigger `POST /v1/nodes/defrag` with `auto` (resolving to `peer`!).
    let mut node_c = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-c"),
        "node-c",
        4,
        4,
        4096,
        None,
        "cluster-peer-secret",
        None,
        None,
    )
    .await;
    create_and_assign_sandbox(&server, "acme", "sb-dense-anchor", "node-c", 2, 1024, None).await;
    node_b
        .write_guest_file(
            &moved_sandbox,
            "/workspace/defrag.txt",
            b"defrag-consolidated-v2",
        )
        .await;

    let defrag_body = serde_json::to_vec(&json!({
        "migration_transport": "auto",
        "underutilized_ratio": 0.4,
        "target_comfort_ratio": 1.0,
        "max_migrations": 1,
        "dry_run": false,
    }))
    .expect("defrag req");
    let (status, resp) = server
        .dispatch_json("POST", "/v1/nodes/defrag", None, &defrag_body)
        .await;
    assert_eq!(
        status,
        200,
        "defrag failed: {}",
        String::from_utf8_lossy(&resp)
    );
    let defrag_val: Value = serde_json::from_slice(&resp).expect("defrag json");
    let defrag_planned = defrag_val["planned"].as_array().expect("defrag planned");
    assert_eq!(
        defrag_planned.len(),
        1,
        "expected 1 defrag migration: {defrag_val}"
    );
    assert_eq!(defrag_planned[0]["source_node"], "node-b");
    assert_eq!(defrag_planned[0]["target_node"], "node-c");
    assert_eq!(defrag_planned[0]["transport"], "peer");

    wait_sandbox_running_on(
        &server,
        "acme",
        &moved_sandbox,
        "node-c",
        Duration::from_secs(5),
    )
    .await;
    let defrag_content = node_c
        .read_guest_file(&moved_sandbox, "/workspace/defrag.txt")
        .await;
    assert_eq!(defrag_content, b"defrag-consolidated-v2");
    let stats_c = node_c.peer_backend.stats();
    assert!(
        stats_c.peer_manifest_hits >= 1 && stats_c.peer_blob_hits >= 1,
        "Node C must pull defrag checkpoint from Node B peer: {stats_c:?}"
    );
    assert_eq!(stats_c.remote_fallback_hits, 0);
    wait_zero_migration_pins(&node_b.layer_store, Duration::from_secs(5)).await;

    let _ = node_a.shutdown_worker().await;
    let _ = node_b.shutdown_worker().await;
    let _ = node_c.shutdown_worker().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn graceful_drain_peer_handoff_materializes_blobs_before_source_exits_and_remote_fallback() {
    // Subcase A: 2-node OSS-free cluster graceful drain (`drain_strategy = Peer`).
    {
        let tmp = TempDir::new("peer-drain-oss-free");
        let server = Arc::new(
            ControlServer::open_local_sqlite(tmp.path().join("control.db"))
                .expect("control server"),
        );

        let storage_a = tmp.path().join("node-a");
        let mut node_a = PeerTestNode::spawn(
            Arc::clone(&server),
            storage_a.clone(),
            "node-drain-a",
            4,
            4,
            4096,
            None,
            "drain-secret",
            Some(DrainStrategy::Peer),
            Some(Duration::from_secs(10)),
        )
        .await;
        let mut node_b = PeerTestNode::spawn(
            Arc::clone(&server),
            tmp.path().join("node-b"),
            "node-drain-b",
            4,
            4,
            4096,
            None,
            "drain-secret",
            Some(DrainStrategy::Peer),
            Some(Duration::from_secs(10)),
        )
        .await;

        create_and_assign_sandbox(
            &server,
            "acme",
            "sb-drain-durable",
            "node-drain-a",
            1,
            512,
            None,
        )
        .await;
        create_and_assign_sandbox(
            &server,
            "acme",
            "sb-drain-rl",
            "node-drain-a",
            1,
            256,
            Some("rl"),
        )
        .await;
        node_a
            .write_guest_file(
                "sb-drain-durable",
                "/workspace/handoff.txt",
                b"survived-node-a-termination",
            )
            .await;

        // Trigger graceful shutdown on Node A: Node A must keep its Peer CAS server alive
        // until Node B materializes all blobs and reaches Running!
        let drain = node_a.shutdown_worker().await;
        assert_eq!(drain.checkpointed, 1, "only durable sandbox checkpoints");
        assert_eq!(
            drain.peer_handed_off, 1,
            "durable sandbox handed off via peer"
        );
        assert_eq!(drain.failed, 0, "drain had failures: {drain:?}");

        // Completely wipe Node A's storage directory to prove Node B materialized everything locally!
        let _ = fs::remove_dir_all(&storage_a);
        assert!(!storage_a.exists());

        let rec = server
            .get_sandbox_typed("acme", "sb-drain-durable")
            .await
            .expect("durable sandbox record");
        assert_eq!(rec.observed, SandboxState::Running);
        assert_eq!(
            rec.assigned_node
                .as_ref()
                .map(mabox_control::NodeId::as_str),
            Some("node-drain-b")
        );
        let data = node_b
            .read_guest_file("sb-drain-durable", "/workspace/handoff.txt")
            .await;
        assert_eq!(data, b"survived-node-a-termination");

        let stats_b = node_b.peer_backend.stats();
        assert!(stats_b.peer_manifest_hits >= 1 && stats_b.peer_blob_hits >= 1);
        assert_eq!(stats_b.remote_fallback_hits, 0);

        let _ = node_b.shutdown_worker().await;
    }

    // Subcase B: Single-node OSS-backed drain with `drain_strategy = Peer` falls back to
    // remote checkpoint promotion when no healthy peer exists.
    {
        let tmp = TempDir::new("peer-drain-remote-fallback");
        let server = Arc::new(
            ControlServer::open_local_sqlite(tmp.path().join("control.db"))
                .expect("control server"),
        );
        let remote = Arc::new(CountingRemoteBackend::new(tmp.path().join("remote-oss")));
        let remote_trait: Arc<dyn ArtifactBackend> = remote.clone();

        let mut solo = PeerTestNode::spawn(
            Arc::clone(&server),
            tmp.path().join("solo"),
            "node-solo",
            4,
            4,
            4096,
            Some(remote_trait),
            "solo-secret",
            Some(DrainStrategy::Peer),
            Some(Duration::from_millis(200)),
        )
        .await;

        create_and_assign_sandbox(&server, "acme", "sb-solo", "node-solo", 1, 512, None).await;
        solo.write_guest_file("sb-solo", "/workspace/solo.txt", b"remote-fallback-saved")
            .await;
        assert_eq!(
            remote.total_puts(),
            0,
            "launch must not issue any remote PUTs"
        );

        let drain = solo.shutdown_worker().await;
        assert_eq!(drain.checkpointed, 1);
        assert_eq!(drain.peer_handed_off, 0);
        assert_eq!(drain.failed, 0);
        assert!(
            remote.total_puts() > 0,
            "single-node drain_strategy=peer must fall back to remote checkpoint promotion"
        );
        let rec = server
            .get_sandbox_typed("acme", "sb-solo")
            .await
            .expect("solo record");
        assert_eq!(rec.observed, SandboxState::Paused);
        let cp = rec.checkpoint.expect("emergency checkpoint recorded");
        assert!(
            remote
                .fetch_manifest(&cp.source_sandbox, &cp.checkpoint_id)
                .is_ok(),
            "promoted checkpoint manifest must exist in remote store"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn oss_backed_rebalance_and_defrag_with_peer_transport_issues_zero_oss_puts() {
    let tmp = TempDir::new("oss-backed-zero-puts");
    let server = Arc::new(
        ControlServer::open_local_sqlite(tmp.path().join("control.db")).expect("control server"),
    );

    let remote = Arc::new(CountingRemoteBackend::new(tmp.path().join("remote-oss")));
    let remote_a: Arc<dyn ArtifactBackend> = remote.clone();
    let remote_b: Arc<dyn ArtifactBackend> = remote.clone();

    let mut node_a = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-a"),
        "node-oss-a",
        2,
        4,
        4096,
        Some(remote_a),
        "oss-peer-token",
        None,
        None,
    )
    .await;
    let mut node_b = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-b"),
        "node-oss-b",
        8,
        8,
        8192,
        Some(remote_b),
        "oss-peer-token",
        None,
        None,
    )
    .await;

    create_and_assign_sandbox(&server, "acme", "sb-anchor", "node-oss-a", 2, 1024, None).await;
    create_and_assign_sandbox(&server, "acme", "sb-zero-put", "node-oss-a", 2, 1024, None).await;
    node_a
        .write_guest_file("sb-zero-put", "/workspace/z.txt", b"zero-oss-put-verified")
        .await;
    node_a
        .write_guest_file("sb-anchor", "/workspace/z.txt", b"zero-oss-put-verified")
        .await;
    assert_eq!(remote.total_puts(), 0, "launch must produce 0 OSS PUTs");

    // Rebalance node-oss-a -> node-oss-b using `migration_transport: "peer"`.
    let rebal_body = serde_json::to_vec(&json!({
        "migration_transport": "peer",
        "min_idle_ms": 0,
        "now_unix_ms": unix_now_ms().saturating_add(10_000),
        "max_migrations": 1,
        "dry_run": false,
    }))
    .expect("rebal");
    let (status, resp) = server
        .dispatch_json("POST", "/v1/nodes/rebalance", None, &rebal_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&resp));
    let val: Value = serde_json::from_slice(&resp).expect("rebal json");
    let moved = val["planned"][0]["sandbox"]
        .as_str()
        .expect("moved")
        .to_owned();
    wait_sandbox_running_on(
        &server,
        "acme",
        &moved,
        "node-oss-b",
        Duration::from_secs(5),
    )
    .await;

    // Defrag node-oss-b (2/8 = 25% underutilized) -> node-oss-c (2/4 = 50% -> 4/4) using `migration_transport: "peer"`.
    let remote_c: Arc<dyn ArtifactBackend> = remote.clone();
    let mut node_c = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-c"),
        "node-oss-c",
        4,
        4,
        4096,
        Some(remote_c),
        "oss-peer-token",
        None,
        None,
    )
    .await;
    create_and_assign_sandbox(&server, "acme", "sb-dense-c", "node-oss-c", 2, 1024, None).await;

    let defrag_body = serde_json::to_vec(&json!({
        "migration_transport": "peer",
        "underutilized_ratio": 0.4,
        "target_comfort_ratio": 1.0,
        "max_migrations": 1,
        "dry_run": false,
    }))
    .expect("defrag");
    let (status, resp) = server
        .dispatch_json("POST", "/v1/nodes/defrag", None, &defrag_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&resp));
    wait_sandbox_running_on(
        &server,
        "acme",
        &moved,
        "node-oss-c",
        Duration::from_secs(5),
    )
    .await;

    // Assert ZERO remote object-store PUTs across both rebalance AND defrag!
    assert_eq!(
        remote.total_puts(),
        0,
        "migration_transport=peer must issue ZERO OSS PUTs during rebalance and defrag"
    );
    let data = node_c.read_guest_file(&moved, "/workspace/z.txt").await;
    assert_eq!(data, b"zero-oss-put-verified");

    let _ = node_a.shutdown_worker().await;
    let _ = node_b.shutdown_worker().await;
    let _ = node_c.shutdown_worker().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn failed_peer_migration_rolls_back_with_strict_fencing_and_no_orphaned_pins() {
    let tmp = TempDir::new("peer-mig-chaos-rollback");
    let server = Arc::new(
        ControlServer::open_local_sqlite(tmp.path().join("control.db")).expect("control server"),
    );

    let mut node_a = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-a"),
        "node-chaos-a",
        2,
        4,
        4096,
        None,
        "chaos-secret",
        None,
        None,
    )
    .await;
    let mut node_b = PeerTestNode::spawn(
        Arc::clone(&server),
        tmp.path().join("node-b"),
        "node-chaos-b",
        4,
        4,
        4096,
        None,
        "chaos-secret",
        None,
        None,
    )
    .await;

    create_and_assign_sandbox(&server, "acme", "sb-anchor", "node-chaos-a", 2, 1024, None).await;
    create_and_assign_sandbox(&server, "acme", "sb-chaos", "node-chaos-a", 2, 1024, None).await;
    node_a
        .write_guest_file("sb-chaos", "/workspace/chaos.txt", b"rollback-intact-state")
        .await;
    node_a
        .write_guest_file(
            "sb-anchor",
            "/workspace/chaos.txt",
            b"rollback-intact-state",
        )
        .await;

    // Inject restore failure on target Node B before triggering peer rebalance!
    node_b.set_fail_restores(true).await;

    let rebal_body = serde_json::to_vec(&json!({
        "migration_transport": "peer",
        "min_idle_ms": 0,
        "now_unix_ms": unix_now_ms().saturating_add(10_000),
        "max_migrations": 1,
        "dry_run": false,
    }))
    .expect("rebal");
    let (status, resp) = server
        .dispatch_json("POST", "/v1/nodes/rebalance", None, &rebal_body)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&resp));
    let val: Value = serde_json::from_slice(&resp).expect("rebal json");
    let target_sb = val["planned"][0]["sandbox"]
        .as_str()
        .expect("sandbox")
        .to_owned();
    let initial_gen = val["planned"][0]["current_generation"]
        .as_u64()
        .expect("gen");
    let initial_fence = val["planned"][0]["current_fence_token"]
        .as_u64()
        .expect("fence");

    // Target Node B fails restore -> control plane MUST roll back onto healthy Source Node A
    // with strictly higher (generation, fence_token)!
    let recovered = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Ok(rec) = server.get_sandbox_typed("acme", &target_sb).await
                && rec.observed == SandboxState::Running
                && rec
                    .assigned_node
                    .as_ref()
                    .map(mabox_control::NodeId::as_str)
                    == Some("node-chaos-a")
                && rec.runtime_generation > initial_gen
                && rec.fence_token > initial_fence
            {
                return rec;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("sandbox must automatically roll back to healthy source node-chaos-a");

    // Guest state survived rollback bit-for-bit on Source Node A!
    let data = node_a
        .read_guest_file(&target_sb, "/workspace/chaos.txt")
        .await;
    assert_eq!(data, b"rollback-intact-state");

    // Split-brain fencing test:
    // (1) Replaying a late Running event for the failed target's actual restore operation with
    //     the superseded (generation, fence_token) MUST be rejected with StaleFence.
    let (_, state_bytes) = server.dispatch_json("GET", "/v1/state", None, &[]).await;
    let state_val: Value = serde_json::from_slice(&state_bytes).expect("parse state");
    let failed_restore_op = state_val["operations"]
        .as_array()
        .expect("ops")
        .iter()
        .find(|op| op["sandbox"] == target_sb && op["kind"] == "Restore" && op["phase"] == "Failed")
        .expect("failed target restore operation recorded");
    let failed_op_id = failed_restore_op["id"].as_str().expect("op id").to_owned();
    let failed_gen = failed_restore_op["generation"].as_u64().expect("gen");
    let failed_fence = failed_restore_op["fence_token"].as_u64().expect("fence");
    assert!(
        recovered.runtime_generation > failed_gen && recovered.fence_token > failed_fence,
        "rollback generation/fence ({}, {}) must strictly exceed failed target ({failed_gen}, {failed_fence})",
        recovered.runtime_generation,
        recovered.fence_token
    );
    let stale_event = NodeEvent {
        operation_id: failed_op_id,
        sandbox: target_sb.clone(),
        generation: failed_gen,
        fence_token: failed_fence,
        observed: SandboxStateWire::Running,
        checkpoint: None,
        error: None,
        attestation: None,
    };
    let stale_res = server
        .apply_node_event_typed_with_durability("acme", &target_sb, &stale_event, None, None, None)
        .await;
    assert!(
        matches!(stale_res, Err(ControlError::StaleFence { .. })),
        "late event from failed target must be rejected with StaleFence, got: {stale_res:?}"
    );
    // (2) A stale EmergencyCheckpointReport from the superseded fence MUST also be rejected.
    let stale_emergency = server
        .apply_emergency_checkpoint_typed(&EmergencyCheckpointReport {
            tenant: "acme".to_owned(),
            sandbox: target_sb.clone(),
            node_id: "node-chaos-b".to_owned(),
            generation: failed_gen,
            fence_token: failed_fence,
            checkpoint: mabox_control::CheckpointRef {
                source_sandbox: target_sb.clone(),
                checkpoint_id: "stale-cp".to_owned(),
            },
            compat_class_id: None,
            local_only_peer_handoff: true,
            at_unix_ms: unix_now_ms(),
        })
        .await;
    assert!(
        matches!(stale_emergency, Err(ControlError::StaleFence { .. })),
        "stale emergency checkpoint must be rejected with StaleFence, got: {stale_emergency:?}"
    );

    // Zero orphaned migration pins on Source Node A after rollback!
    wait_zero_migration_pins(&node_a.layer_store, Duration::from_secs(3)).await;

    // Also verify GC sweeps expired/abandoned migration pins with zero leakage
    // using explicit deterministic timestamps (zero wall-clock flakiness under load).
    let fake_digest = Digest::parse("c".repeat(64)).expect("digest");
    node_a
        .layer_store
        .pin_migration_checkpoint(
            "sb-abandoned",
            "cp-abandoned",
            &[fake_digest],
            Duration::from_secs(60),
        )
        .expect("pin abandoned");
    let now = SystemTime::now();
    assert_eq!(node_a.layer_store.active_migration_pin_count(now), 1);
    let after_expiry = now + Duration::from_secs(120);
    let _ = node_a.layer_store.gc(after_expiry);
    assert_eq!(
        node_a.layer_store.active_migration_pin_count(after_expiry),
        0,
        "expired abandoned migration pin must be swept cleanly by GC"
    );

    let _ = node_a.shutdown_worker().await;
    let _ = node_b.shutdown_worker().await;
}

#[tokio::test]
async fn node_handoff_status_enforces_registration_token_auth() {
    let tmp = TempDir::new("handoff-status-auth");
    let server = ControlServer::open_local_sqlite(tmp.path().join("control.db"))
        .expect("server")
        .with_node_registration_token(Some("strict-node-token".to_owned()));

    let create_body = serde_json::to_vec(&json!({
        "op": "create",
        "tenant": "acme",
        "sandbox": "sb-auth-1",
        "spec": {
            "image_ref": "/rootfs.ext4",
            "vcpu_count": 1,
            "memory_mib": 256,
            "renewal_window_ms": 30_000,
        },
        "idempotency_key": "create-auth-1",
        "now_unix_ms": unix_now_ms(),
    }))
    .expect("create");
    let (st, _) = server
        .dispatch_json("POST", "/v1/command", None, &create_body)
        .await;
    assert_eq!(st, 200);

    // Unauthenticated / wrong token -> 401 Unauthorized.
    let bad_req = serde_json::to_vec(&json!({
        "tenant": "acme",
        "sandbox": "sb-auth-1",
        "registration_token": "wrong-token",
    }))
    .expect("bad req");
    let (st, _) = server
        .dispatch_json("POST", "/v1/node/handoff-status", None, &bad_req)
        .await;
    assert_eq!(
        st, 401,
        "missing/wrong node registration token must return 401"
    );

    // Valid node registration token -> 200 OK with sandbox state.
    let ok_req = serde_json::to_vec(&json!({
        "tenant": "acme",
        "sandbox": "sb-auth-1",
        "registration_token": "strict-node-token",
    }))
    .expect("ok req");
    let (st, body) = server
        .dispatch_json("POST", "/v1/node/handoff-status", None, &ok_req)
        .await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let val: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(val["sandbox"], "sb-auth-1");
    assert_eq!(val["observed"], "Creating");
}
