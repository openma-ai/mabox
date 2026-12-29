//! Issue #192 CI capabilities contract & end-to-end tests:
//! 1. Validates minimal container runtime kernel modules across both
//!    `scripts/build-local-vm-artifacts.sh` and `scripts/build-dev-rootfs.sh`.
//! 2. Verifies end-to-end short `hard_ttl_ms` expiration with a long periodic
//!    reaper interval (`60_000 ms`) wakes promptly, dispatches `Destroy` to a
//!    live sharded worker, and leaves zero active sandboxes/leaks.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::{ControlServer, TypedNodePoll, serve_on_listener_with_shutdown};
use mabox_control::{
    CheckpointDurabilityEvent, DEFAULT_POOL_ID, NodeEvent, NodeExecResult, ProfileCatalog,
    RestoreOutcome,
};
use mabox_core::SandboxId;
use mabox_node::{
    ControlTransport, DEFAULT_DRAIN_CONCURRENCY, InMemoryRuntime, InMemoryRuntimeConfig,
    LoopbackNode, ManagedRuntime, NodeAgent, NodeShard, OvercommitConfig, SandboxTelemetrySnapshot,
    ShardedWorkerConfig, WorkerPollRequest, WorkerPollResponse, run_sharded_worker,
};
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn unix_now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn vm_artifact_and_dev_rootfs_scripts_expose_consistent_container_kernel_modules() {
    let root = repo_root();
    let vm_script = root.join("scripts/build-local-vm-artifacts.sh");
    let dev_script = root.join("scripts/build-dev-rootfs.sh");
    assert!(vm_script.is_file(), "missing {}", vm_script.display());
    assert!(dev_script.is_file(), "missing {}", dev_script.display());

    let vm_out = Command::new("bash")
        .arg(&vm_script)
        .arg("--print-modules")
        .output()
        .expect("run build-local-vm-artifacts.sh --print-modules");
    assert!(
        vm_out.status.success(),
        "build-local-vm-artifacts.sh --print-modules failed: {}",
        String::from_utf8_lossy(&vm_out.stderr)
    );
    let vm_json: Value =
        serde_json::from_slice(&vm_out.stdout).expect("parse build-local-vm-artifacts JSON");
    assert_eq!(vm_json["schema"], "mabox-vm-kernel-modules-v1");

    let dev_out = Command::new("bash")
        .arg(&dev_script)
        .arg("--print-manifest")
        .output()
        .expect("run build-dev-rootfs.sh --print-manifest");
    assert!(
        dev_out.status.success(),
        "build-dev-rootfs.sh --print-manifest failed: {}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    let dev_json: Value =
        serde_json::from_slice(&dev_out.stdout).expect("parse build-dev-rootfs JSON");
    assert_eq!(dev_json["schema"], "mabox-dev-rootfs-v1");
    assert_eq!(dev_json["anti_gaming"]["pre_cached_benchmark_repos"], false);
    assert_eq!(dev_json["anti_gaming"]["pre_populated_node_modules"], false);
    assert_eq!(dev_json["anti_gaming"]["pre_warmed_package_caches"], false);

    let vm_container_mods: Vec<String> = vm_json["container_modules"]
        .as_array()
        .expect("container_modules array")
        .iter()
        .map(|v| v.as_str().expect("module str").to_owned())
        .collect();
    let vm_all_mods: Vec<String> = vm_json["all_modules"]
        .as_array()
        .expect("all_modules array")
        .iter()
        .map(|v| v.as_str().expect("module str").to_owned())
        .collect();
    let dev_container_mods: Vec<String> = dev_json["container_kernel_modules"]
        .as_array()
        .expect("container_kernel_modules array")
        .iter()
        .map(|v| v.as_str().expect("module str").to_owned())
        .collect();
    let dev_pkgs: Vec<String> = dev_json["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .map(|v| v.as_str().expect("pkg str").to_owned())
        .collect();

    // Both scripts must stay strictly deduplicated and aligned on container runtime modules.
    let vm_container_set: BTreeSet<&str> = vm_container_mods.iter().map(String::as_str).collect();
    let vm_all_set: BTreeSet<&str> = vm_all_mods.iter().map(String::as_str).collect();
    assert_eq!(
        vm_container_set.len(),
        vm_container_mods.len(),
        "duplicate module in build-local-vm-artifacts.sh container_modules"
    );
    assert_eq!(
        vm_all_set.len(),
        vm_all_mods.len(),
        "duplicate module in build-local-vm-artifacts.sh all_modules"
    );
    assert_eq!(
        vm_container_mods, dev_container_mods,
        "container kernel module lists must stay aligned between VM artifacts and dev rootfs"
    );

    // Every Issue #192 required container runtime module + dockerd iptables/nftables companion must exist.
    for required in [
        "overlay",
        "veth",
        "bridge",
        "br_netfilter",
        "nf_tables",
        "nft_compat",
        "nft_ct",
        "nft_nat",
        "nft_masq",
        "nft_chain_nat",
        "xt_conntrack",
        "xt_MASQUERADE",
        "xt_addrtype",
        "xt_nat",
        "xt_tcpudp",
        "ip_tables",
        "iptable_filter",
        "iptable_nat",
        "nf_conntrack",
        "nf_nat",
        "vxlan",
    ] {
        assert!(
            vm_container_set.contains(required),
            "missing required container kernel module `{required}`"
        );
    }
    assert!(
        vm_all_set.contains("virtio_net"),
        "missing virtio_net for TAP/eth0 networking under Alpine linux-virt"
    );
    assert!(dev_pkgs.iter().any(|p| p == "iptables"));
    assert!(dev_pkgs.iter().any(|p| p == "kmod"));
    assert!(dev_pkgs.iter().any(|p| p == "docker.io"));
    assert!(dev_pkgs.iter().any(|p| p == "fuse3"));
    assert!(dev_pkgs.iter().any(|p| p == "fuse-overlayfs"));
    assert!(
        dev_json["size_mib"].as_u64().unwrap_or(0) >= 24_576,
        "dev-rootfs.ext4 default size_mib must leave >14 GiB free (GitHub Actions floor) after toolchain + docker.io install"
    );

    // Dry-run validation must succeed cleanly on any POSIX host without root/docker.
    let dry_run = Command::new("bash")
        .arg(&dev_script)
        .arg("--dry-run")
        .output()
        .expect("run build-dev-rootfs.sh --dry-run");
    assert!(
        dry_run.status.success(),
        "build-dev-rootfs.sh --dry-run failed: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
}

#[derive(Clone)]
struct EmbeddedControlTransport {
    server: Arc<ControlServer>,
}

impl ControlTransport for EmbeddedControlTransport {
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

    async fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
    ) -> Result<(), String> {
        Box::pin(self.post_event_with_metadata(tenant, sandbox, event, telemetry, None, None)).await
    }

    async fn post_event_with_metadata(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
        restore_outcome: Option<RestoreOutcome>,
    ) -> Result<(), String> {
        let body = serde_json::to_vec(&serde_json::json!({
            "tenant": tenant,
            "sandbox": sandbox,
            "event": event,
            "proxy_egress_bytes": telemetry.proxy_egress_bytes,
            "paused_storage_bytes": telemetry.paused_storage_bytes,
            "checkpoint_remote_state": checkpoint_remote_state,
            "restore_outcome": restore_outcome,
        }))
        .map_err(|e| e.to_string())?;
        let (status, resp) = self
            .server
            .dispatch_json("POST", "/v1/event", None, &body)
            .await;
        if status == 200 {
            Ok(())
        } else {
            Err(format!("HTTP {status}: {}", String::from_utf8_lossy(&resp)))
        }
    }

    fn post_checkpoint_durability_event(
        &self,
        _event: CheckpointDurabilityEvent,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    async fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> Result<(), String> {
        let body = serde_json::to_vec(&serde_json::json!({
            "tenant": tenant,
            "sandbox": sandbox,
            "result": result,
        }))
        .map_err(|e| e.to_string())?;
        let (status, resp) = self
            .server
            .dispatch_json("POST", "/v1/exec/event", None, &body)
            .await;
        if status == 200 {
            Ok(())
        } else {
            Err(format!("HTTP {status}: {}", String::from_utf8_lossy(&resp)))
        }
    }

    fn complete_data_rpc(
        &self,
        rpc_id: String,
        payload: mabox_control::DataRpcResultPayload,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let _ = self.server.complete_data_rpc_typed(&rpc_id, payload);
        std::future::ready(Ok(()))
    }

    fn node_notifier(&self, node_id: &str) -> Option<Arc<Notify>> {
        Some(self.server.node_notifier(node_id))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn short_hard_ttl_e2e_reaps_running_sandbox_on_worker_with_zero_leaks() {
    let dir = std::env::temp_dir().join(format!(
        "mabox-ci-short-ttl-e2e-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    // Long 60s periodic reaper proves event-driven wakeup fires at ~350ms!
    let server = Arc::new(
        ControlServer::open_local_sqlite(dir.join("control.db"))
            .expect("open sqlite control server")
            .with_reaper_interval_ms(60_000),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_on_listener_with_shutdown(
        Arc::clone(&server),
        listener,
        shutdown_rx.clone(),
    ));

    let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(LoopbackNode::new(
        NodeAgent::new(ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
            InMemoryRuntimeConfig {
                capacity_vcpus: 4,
                capacity_memory_mib: 4096,
                fail_every: None,
            },
        )))),
    )))]);
    let worker_cfg = ShardedWorkerConfig {
        node_id: "ci-ttl-worker".to_owned(),
        pool: DEFAULT_POOL_ID.to_owned(),
        availability_zone: None,
        role: mabox_control::NodeRole::Compute,
        physical_cpu: 4,
        overcommit: OvercommitConfig::default(),
        explicit_cpu: Some(4),
        explicit_memory_mib: Some(4096),
        fallback_memory_mib: None,
        scale_explicit_with_overcommit: false,
        lifecycle_concurrency: 4,
        exec_concurrency: 4,
        drain_concurrency: DEFAULT_DRAIN_CONCURRENCY,
        long_poll_ms: Some(1_000),
        active_long_poll_ms: Some(1_000),
        active_long_poll_grace: Duration::from_secs(5),
        idle_poll_initial: Duration::from_millis(10),
        idle_poll_max: Duration::from_millis(50),
        local_gc_interval: None,
        remote_gc_interval: None,
        cloud_only: false,
        cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
        allowed_rootfs_dirs: Vec::new(),
        profiles: ProfileCatalog::builtin(),
        log_prefix: "test-ci-ttl",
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
        peer_advertise_addr: None,
        peer_hints: None,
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
    let (ready_tx, ready_rx) = oneshot::channel();
    let worker_task = tokio::spawn(run_sharded_worker(
        EmbeddedControlTransport {
            server: Arc::clone(&server),
        },
        Arc::clone(&shards),
        worker_cfg,
        shutdown_rx,
        Some(ready_tx),
    ));
    ready_rx.await.expect("worker registered");

    // 1. Create a sandbox with a short 350ms hard_ttl_ms.
    let create_body = serde_json::to_vec(&serde_json::json!({
        "op": "create",
        "tenant": "ci-tenant",
        "sandbox": "sb-ci-ttl",
        "spec": {
            "image_ref": "alpine:latest",
            "vcpu_count": 1,
            "memory_mib": 256,
            "hard_ttl_ms": 350,
            "renewal_window_ms": 50
        },
        "idempotency_key": "create-ci-ttl-1",
        "now_unix_ms": unix_now_ms()
    }))
    .expect("json");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &create_body)
        .await;
    assert_eq!(
        status,
        200,
        "create failed: {}",
        String::from_utf8_lossy(&body)
    );
    let created: Value = serde_json::from_slice(&body).expect("json");
    let rev = created["sandbox"]["revision"].as_u64().expect("rev");

    // 2. Assign to live worker and wait for Running.
    let assign_body = serde_json::to_vec(&serde_json::json!({
        "op": "assign",
        "tenant": "ci-tenant",
        "sandbox": "sb-ci-ttl",
        "node_id": "ci-ttl-worker",
        "expected_revision": rev,
        "idempotency_key": "assign-ci-ttl-1"
    }))
    .expect("json");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &assign_body)
        .await;
    assert_eq!(
        status,
        200,
        "assign failed: {}",
        String::from_utf8_lossy(&body)
    );

    let get_body = serde_json::to_vec(&serde_json::json!({
        "op": "get",
        "tenant": "ci-tenant",
        "sandbox": "sb-ci-ttl"
    }))
    .expect("json");
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (st, raw) = server
                .dispatch_json("POST", "/v1/command", None, &get_body)
                .await;
            if st == 200 {
                let val: Value = serde_json::from_slice(&raw).expect("json");
                if val["observed"] == "Running" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sandbox must reach Running");

    // 3. Execute a command before expiration (warms route_cache & worker fast_handles).
    let exec_body = serde_json::to_vec(&serde_json::json!({
        "tenant": "ci-tenant",
        "sandbox": "sb-ci-ttl",
        "idempotency_key": "exec-before-ttl",
        "request_id": 1,
        "program": "/bin/echo",
        "args": ["alive"],
        "wait_ms": 2000
    }))
    .expect("json");
    let (status, body) = server
        .dispatch_json("POST", "/v1/exec", None, &exec_body)
        .await;
    assert_eq!(
        status,
        200,
        "exec failed: {}",
        String::from_utf8_lossy(&body)
    );

    // 4. Without issuing manual Destroy, wait for short hard_ttl_ms to expire
    //    and confirm both control plane and worker cleanly terminate the sandbox
    //    well before the 60s periodic reaper interval!
    let wait_started = Instant::now();
    let sb_id = SandboxId::new("sb-ci-ttl").expect("id");
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let (st, raw) = server
                .dispatch_json("POST", "/v1/command", None, &get_body)
                .await;
            let cp_stopped = if st == 200 {
                let val: Value = serde_json::from_slice(&raw).expect("json");
                val["observed"] == "Stopped" && val["desired"] == "Stopped"
            } else {
                false
            };
            let worker_clean = shards[0]
                .lock()
                .await
                .agent()
                .sandbox_state(&sb_id)
                .is_none();
            if cp_stopped && worker_clean {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("short hard_ttl_ms must reap sandbox on both control plane and worker without leaks");
    assert!(
        wait_started.elapsed() < Duration::from_secs(4),
        "short hard_ttl_ms reaping took too long: {:?}",
        wait_started.elapsed()
    );

    // 5. Post-expiration exec must fail cleanly (sandbox is Stopped).
    let post_exec_body = serde_json::to_vec(&serde_json::json!({
        "tenant": "ci-tenant",
        "sandbox": "sb-ci-ttl",
        "idempotency_key": "exec-after-ttl",
        "request_id": 2,
        "program": "/bin/echo",
        "args": ["should-fail"],
        "wait_ms": 1000
    }))
    .expect("json");
    let (post_status, _) = server
        .dispatch_json("POST", "/v1/exec", None, &post_exec_body)
        .await;
    assert_ne!(post_status, 200, "exec after hard_ttl_ms destroy must fail");

    let _ = shutdown_tx.send(true);
    let _ = worker_task.await;
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}
