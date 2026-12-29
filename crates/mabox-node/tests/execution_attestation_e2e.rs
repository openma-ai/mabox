use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    AttestationKeySet, AttestationKind, AttestationSigner, NodeExecResult, NodeRole, OutputStream,
    ProfileCatalog, ResolvedHarnessSpec, SandboxPolicy, SignedExecutionAttestation,
    compute_command_digest, verify_execution_attestation,
};
use mabox_core::SandboxId;
use mabox_node::{
    ControlTransport, InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, ManagedRuntime,
    NodeAgent, NodeShard, OvercommitConfig, SandboxTelemetrySnapshot, ShardedWorkerConfig,
    WorkerPollRequest, WorkerPollResponse, run_sharded_worker,
};
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

#[derive(Clone)]
struct InProcessTransport {
    server: ControlServer,
}

impl ControlTransport for InProcessTransport {
    fn poll(
        &self,
        request: WorkerPollRequest,
    ) -> impl std::future::Future<Output = Result<WorkerPollResponse, String>> + Send {
        let server = self.server.clone();
        async move {
            let out = server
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
                    host_zram: request.host_zram,
                    surplus_telemetry: request.surplus_telemetry,
                    rdma_topology_domain: None,
                    attestation_public_key: request.attestation_public_key,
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
                private_networks: out.private_networks,
                cache_nodes: out.cache_nodes,
                orphan_reaps: Vec::new(),
            })
        }
    }

    fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: mabox_control::NodeEvent,
        _telemetry: SandboxTelemetrySnapshot,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let server = self.server.clone();
        async move {
            server
                .apply_node_event_typed(&tenant, &sandbox, &event, None, None)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let server = self.server.clone();
        async move {
            server
                .apply_exec_result_typed(&tenant, &sandbox, &result)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    fn post_exec_chunk(
        &self,
        operation_id: String,
        stream: OutputStream,
        data: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let server = self.server.clone();
        async move {
            server.push_exec_chunk_typed(&operation_id, stream, data);
            Ok(())
        }
    }

    fn complete_data_rpc(
        &self,
        rpc_id: String,
        result: mabox_control::DataRpcResultPayload,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let server = self.server.clone();
        async move {
            let _ = server.complete_data_rpc_typed(&rpc_id, result);
            Ok(())
        }
    }

    fn node_notifier(&self, node_id: &str) -> Option<Arc<Notify>> {
        Some(self.server.node_notifier(node_id))
    }
}

fn build_worker_config(node_id: &str, signer: Arc<AttestationSigner>) -> ShardedWorkerConfig {
    ShardedWorkerConfig {
        node_id: node_id.to_owned(),
        pool: "default".to_owned(),
        availability_zone: None,
        role: NodeRole::Compute,
        physical_cpu: 8,
        overcommit: OvercommitConfig::default(),
        explicit_cpu: Some(8),
        explicit_memory_mib: Some(8192),
        fallback_memory_mib: None,
        scale_explicit_with_overcommit: false,
        lifecycle_concurrency: 4,
        exec_concurrency: 8,
        drain_concurrency: 2,
        long_poll_ms: Some(100),
        active_long_poll_ms: Some(100),
        active_long_poll_grace: Duration::from_secs(1),
        idle_poll_initial: Duration::from_millis(10),
        idle_poll_max: Duration::from_millis(50),
        local_gc_interval: None,
        remote_gc_interval: None,
        cloud_only: false,
        cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
        allowed_rootfs_dirs: Vec::new(),
        profiles: ProfileCatalog::default(),
        log_prefix: "attest-test-worker",
        on_sandbox_started: None,
        preemption_checker: None,
        ingress_registry: None,
        on_edge_tunnel_addrs: None,
        release_id: "0.1.0-test".to_owned(),
        agent_version: "0.1.0-test".to_owned(),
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
        mesh_advertise_addr: None,
        private_mesh: None,
        vfs_manager: None,
        peer_client_config: None,
        attestation_signer: Some(signer),
        lifecycle_events: None,
        surplus_controller: None,
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn worker_signs_exec_and_checkpoint_attestations_verified_against_control_public_keys() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let db_path =
        std::env::temp_dir().join(format!("mabox-attest-e2e-{}-{ts}.db", std::process::id()));
    let server = ControlServer::open_local_sqlite(&db_path).expect("open sqlite server");

    // Load signer from an on-disk host PKCS#8 file to exercise deterministic file loading.
    let pkcs8 = AttestationSigner::generate_pkcs8_bytes().expect("generate pkcs8");
    let key_path = std::env::temp_dir().join(format!(
        "mabox-attest-e2e-key-{}-{ts}.pk8",
        std::process::id()
    ));
    std::fs::write(&key_path, &pkcs8).expect("write pkcs8 key file");
    let signer = Arc::new(
        AttestationSigner::from_pkcs8_file("node-e2e-1", &key_path, 1_700_000_000_000)
            .expect("load pkcs8 file"),
    );
    let _ = std::fs::remove_file(&key_path);

    let shard: NodeShard = Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
            InMemoryRuntimeConfig::default(),
        ))),
    ))));
    let shards = Arc::new(vec![Arc::clone(&shard)]);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = oneshot::channel();
    let transport = InProcessTransport {
        server: server.clone(),
    };
    let worker_handle = tokio::spawn(run_sharded_worker(
        transport,
        Arc::clone(&shards),
        build_worker_config("node-e2e-1", Arc::clone(&signer)),
        shutdown_rx,
        Some(ready_tx),
    ));
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("worker ready timeout")
        .expect("worker ready");

    // 1. Verify worker advertised ONLY its public key via heartbeat.
    let (pk_st, pk_body) = server
        .dispatch_json("GET", "/v1/attestations/public-keys", None, b"")
        .await;
    assert_eq!(pk_st, 200);
    let key_set: AttestationKeySet = serde_json::from_slice(&pk_body).expect("key set");
    assert_eq!(key_set.keys.len(), 1);
    assert_eq!(key_set.keys[0].key_id, signer.key_id());
    assert_eq!(key_set.keys[0].node_id, "node-e2e-1");

    // 2. Create and start a sandbox with template & harness digests.
    let harness_artifact =
        "cas://sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let policy = SandboxPolicy {
        resolved_harness: Some(ResolvedHarnessSpec {
            harness_ref: "codex@1.0".to_owned(),
            artifact_ref: harness_artifact.to_owned(),
            mount_path: "/.mabox/harness".to_owned(),
            bin_rel_path: "bin".to_owned(),
            override_paths: Vec::new(),
            env_defaults: BTreeMap::new(),
            acp_command: Vec::new(),
        }),
        ..SandboxPolicy::default()
    };
    let create_body = serde_json::to_vec(&serde_json::json!({
        "op": "create",
        "tenant": "acme",
        "sandbox": "sb-e2e",
        "spec": {
            "image_ref": "cas:templatedigest456",
            "vcpu_count": 1,
            "memory_mib": 256,
            "renewal_window_ms": 5000
        },
        "policy": policy,
        "idempotency_key": "e2e-create-1",
        "now_unix_ms": 1_700_000_000_100_u64
    }))
    .unwrap();
    assert_eq!(
        server
            .dispatch_json("POST", "/v1/command", None, &create_body)
            .await
            .0,
        200
    );
    let assign_body = serde_json::to_vec(&serde_json::json!({
        "op": "assign",
        "tenant": "acme",
        "sandbox": "sb-e2e",
        "node_id": "node-e2e-1",
        "expected_revision": 1,
        "idempotency_key": "e2e-assign-1"
    }))
    .unwrap();
    assert_eq!(
        server
            .dispatch_json("POST", "/v1/command", None, &assign_body)
            .await
            .0,
        200
    );

    // Wait for sandbox to become Running.
    for _ in 0..100 {
        let (st, body) = server.dispatch_json("GET", "/v1/state", None, b"").await;
        if st == 200 {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v["sandboxes"].as_array().is_some_and(|arr| {
                arr.iter().any(|s| {
                    s["sandbox"].as_str() == Some("sb-e2e")
                        && s["observed"].as_str() == Some("Running")
                })
            }) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Record host-side observed egress hosts on the runtime (simulating host mabox-proxy telemetry).
    {
        let mut guard = shard.lock().await;
        if let ManagedRuntime::InMemory(rt) = guard.agent_mut().runtime_mut() {
            let sb_id = SandboxId::new("sb-e2e").unwrap();
            rt.record_observed_egress_host(&sb_id, "PyPI.org:443");
            rt.record_observed_egress_host(&sb_id, "api.github.com");
        }
    }

    // 3. Execute a command with a secret env var (must NEVER leak into attestation!).
    let exec_body = serde_json::to_vec(&serde_json::json!({
        "tenant": "acme",
        "sandbox": "sb-e2e",
        "idempotency_key": "e2e-exec-1",
        "request_id": 7,
        "program": "echo",
        "args": ["hello-attestation"],
        "cwd": "/workspace",
        "env": { "SECRET_API_KEY": "sk_live_SUPER_SECRET_NEVER_LEAK" },
        "wait_ms": 5000
    }))
    .unwrap();
    let (exec_st, exec_body_out) = server
        .dispatch_json("POST", "/v1/exec", None, &exec_body)
        .await;
    assert_eq!(exec_st, 200);
    let exec_json: serde_json::Value = serde_json::from_slice(&exec_body_out).unwrap();
    let exec_att: SignedExecutionAttestation =
        serde_json::from_value(exec_json["result"]["attestation"].clone())
            .expect("exec attestation present");
    assert_eq!(exec_att.payload.kind, AttestationKind::Exec);
    assert_eq!(exec_att.payload.tenant, "acme");
    assert_eq!(exec_att.payload.sandbox_id, "sb-e2e");
    assert_eq!(exec_att.payload.node_id, "node-e2e-1");
    assert_eq!(
        exec_att.payload.template_digest.as_deref(),
        Some("cas:templatedigest456")
    );
    assert_eq!(
        exec_att.payload.harness_digest.as_deref(),
        Some(harness_artifact)
    );
    assert_eq!(
        exec_att.payload.command_digest.as_deref(),
        Some(
            compute_command_digest(
                "echo",
                &["hello-attestation".to_owned()],
                Some("/workspace")
            )
            .as_str()
        )
    );
    assert_eq!(exec_att.payload.exit_code, Some(0));
    assert_eq!(
        exec_att.payload.egress_hosts_observed,
        vec!["api.github.com".to_owned(), "pypi.org".to_owned()]
    );
    let att_json_str = serde_json::to_string(&exec_att).unwrap();
    assert!(!att_json_str.contains("SUPER_SECRET_NEVER_LEAK"));
    verify_execution_attestation(&exec_att, &key_set).expect("offline verify exec attestation");

    // 4. Pause sandbox to create a checkpoint and verify its signed checkpoint attestation!
    let (_, state_now) = server.dispatch_json("GET", "/v1/state", None, b"").await;
    let state_json: serde_json::Value = serde_json::from_slice(&state_now).unwrap();
    let rev = state_json["sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sandbox"].as_str() == Some("sb-e2e"))
        .unwrap()["revision"]
        .as_u64()
        .unwrap();
    let pause_body = serde_json::to_vec(&serde_json::json!({
        "op": "pause",
        "tenant": "acme",
        "sandbox": "sb-e2e",
        "expected_revision": rev,
        "idempotency_key": "e2e-pause-1",
        "checkpoint_id": "cp-e2e-1"
    }))
    .unwrap();
    assert_eq!(
        server
            .dispatch_json("POST", "/v1/command", None, &pause_body)
            .await
            .0,
        200
    );
    let mut cp_att_opt: Option<SignedExecutionAttestation> = None;
    for _ in 0..100 {
        let (st, body) = server
            .dispatch_json(
                "GET",
                "/v1/sandboxes/sb-e2e/checkpoints?tenant=acme",
                None,
                b"",
            )
            .await;
        if st == 200 {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if let Some(arr) = v["checkpoints"].as_array()
                && !arr.is_empty()
                && arr[0]["attestation"].is_object()
            {
                cp_att_opt = Some(serde_json::from_value(arr[0]["attestation"].clone()).unwrap());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cp_att = cp_att_opt.expect("checkpoint attestation recorded");
    assert_eq!(cp_att.payload.kind, AttestationKind::Checkpoint);
    assert_eq!(
        cp_att.payload.output_checkpoint_id.as_deref(),
        Some("cp-e2e-1")
    );
    assert_eq!(
        cp_att.payload.egress_hosts_observed,
        vec!["api.github.com".to_owned(), "pypi.org".to_owned()]
    );
    verify_execution_attestation(&cp_att, &key_set).expect("offline verify checkpoint attestation");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_handle).await;
    let _ = std::fs::remove_file(&db_path);
}
