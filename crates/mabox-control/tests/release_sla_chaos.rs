//! End-to-end release, live-upgrade, and SLA protection chaos suite (ADR-012 Phase 6).
//!
//! Exercises real HTTP/1.1 `ControlServer` instances backed by durable `SqliteStore`
//! and `LsmStore` repositories across:
//! 1. Control-plane two-phase graceful drain under concurrent worker long-polls.
//! 2. Track B Surge-and-Drain wave rollout with mixed `DisruptionPolicy` sandboxes,
//!    multi-compat Golden Snapshot re-bake gating, GCP Spot emergency checkpointing
//!    with fencing, and Serverless (`AutoscalerState`) + Kubernetes (`OnDelete`)
//!    empty-drained node termination parity.
//! 3. Track A zero-pause selective `mabox-vm-shim` reattach reconciliation alongside
//!    fail-closed handling of crashed sandboxes.
//! 4. Canary SLO breach automatic sub-10s rollback that cordons `v_new`, restores
//!    `v_old` scheduling immediately, and preserves workload availability.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::autoscaler::{AutoscalerPolicy, AutoscalerState, CloudWorkerInstance};
use mabox_control::http_server::{
    ControlServer, ControlVersionView, serve_on_listener_with_shutdown,
};
use mabox_control::k8s_rollout::{K8sWorkerPod, plan_k8s_rollout_sync};
use mabox_control::{
    CheckpointRef, ControlRepository, DesiredState, DisruptionPolicy, EmergencyCheckpointReport,
    LsmStore, NodeEvent, NodeLifecycleState, ReattachedSandbox, ReleaseArtifacts,
    ReleaseCompatSpec, ReleaseImages, ReleaseManifest, RolloutPhase, RolloutRecord, RolloutStatus,
    RolloutStrategy, RolloutWave, SandboxStateWire, SloGuardrails, SqliteStore,
    StartRolloutRequest, VerifiedArtifactRef,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = env::temp_dir().join(format!(
            "mabox-chaos-{prefix}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000_000, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
        })
}

struct HttpReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl HttpReply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "invalid JSON body (status={}): {err}: {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> HttpReply {
    let payload = body.map_or_default(|v| serde_json::to_vec(v).expect("serialize JSON body"));
    let mut stream = TcpStream::connect(addr).await.expect("connect server");
    let raw_req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(raw_req.as_bytes())
        .await
        .expect("write headers");
    if !payload.is_empty() {
        stream.write_all(&payload).await.expect("write body");
    }
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read response");
    parse_http_reply(&buf)
}

fn parse_http_reply(raw: &[u8]) -> HttpReply {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header/body separator");
    let head = std::str::from_utf8(&raw[..split]).expect("UTF-8 headers");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_raw = &raw[split + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    HttpReply {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&input[..pos]).expect("chunk size utf8");
        let len = usize::from_str_radix(len_str.trim(), 16).expect("hex chunk size");
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len + 2..];
    }
    out
}

fn sample_release(
    release_id: &str,
    compat_class: &str,
    agent_hash_ch: char,
    fc_hash_ch: char,
) -> ReleaseManifest {
    let hash = |ch: char| std::iter::repeat_n(ch, 64).collect::<String>();
    ReleaseManifest {
        release_id: release_id.to_owned(),
        created_unix_ms: now_ms(),
        git_sha: format!("git-{release_id}"),
        schema_version: mabox_control::migrations::CURRENT_SCHEMA_VERSION,
        min_protocol_version: 1,
        max_protocol_version: 2,
        runtime_compat: ReleaseCompatSpec {
            compat_class_id: compat_class.to_owned(),
            arch: "x86_64".to_owned(),
            hypervisor: "firecracker".to_owned(),
            hypervisor_version: if compat_class.contains("1.12") {
                "1.12.0".to_owned()
            } else {
                "1.10.0".to_owned()
            },
            snapshot_abi_version: "1".to_owned(),
            cpu_template: "T2S".to_owned(),
            kernel_digest: hash('d'),
            guest_protocol_version: 2,
        },
        images: ReleaseImages {
            control_server: Some(format!("ghcr.io/mabox/control:{release_id}")),
            edge_proxy: Some(format!("ghcr.io/mabox/edge:{release_id}")),
            node_agent: Some(format!("ghcr.io/mabox/node:{release_id}")),
            gce_worker_image: Some("projects/mabox/global/images/worker-v1".to_owned()),
        },
        artifacts: ReleaseArtifacts {
            node_agent: Some(VerifiedArtifactRef {
                url: format!("https://artifacts.mabox.invalid/{release_id}/mabox-node-agent"),
                sha256: hash(agent_hash_ch),
            }),
            vm_shim: Some(VerifiedArtifactRef {
                url: format!("https://artifacts.mabox.invalid/{release_id}/mabox-vm-shim"),
                sha256: hash('b'),
            }),
            firecracker: Some(VerifiedArtifactRef {
                url: format!("https://artifacts.mabox.invalid/{release_id}/firecracker"),
                sha256: hash(fc_hash_ch),
            }),
            vmlinux: Some(VerifiedArtifactRef {
                url: format!("https://artifacts.mabox.invalid/{release_id}/vmlinux"),
                sha256: hash('d'),
            }),
            guest_agent: Some(VerifiedArtifactRef {
                url: format!("https://artifacts.mabox.invalid/{release_id}/mabox-guest-agent"),
                sha256: hash('e'),
            }),
        },
        notes: None,
    }
}

async fn spawn_http_server(
    repo: Arc<dyn ControlRepository>,
) -> (
    SocketAddr,
    Arc<ControlServer>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let server = Arc::new(ControlServer::from_repository(repo).expect("control server"));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task_server = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        serve_on_listener_with_shutdown(task_server, listener, shutdown_rx).await
    });
    (addr, server, shutdown_tx, handle)
}

#[tokio::test]
async fn chaos_control_server_two_phase_drain_wakes_long_polls_and_preserves_healthz() {
    let tmp = TempDir::new("ctrl-drain");
    let repo: Arc<dyn ControlRepository> =
        Arc::new(SqliteStore::open(tmp.0.join("control.db")).expect("sqlite"));
    let (addr, _server, shutdown_tx, server_handle) = spawn_http_server(repo).await;

    // 1. Pre-drain health, readiness, and /v1/version headers.
    let version_resp = http_request(addr, "GET", "/v1/version", None).await;
    assert_eq!(version_resp.status, 200);
    assert!(version_resp.header("x-mabox-release").is_some());
    assert!(version_resp.header("x-mabox-protocol").is_some());
    assert!(version_resp.header("x-mabox-draining").is_none());
    let version: ControlVersionView =
        serde_json::from_slice(&version_resp.body).expect("version view");
    assert!(!version.draining);
    assert_eq!(
        version.schema_version,
        mabox_control::migrations::CURRENT_SCHEMA_VERSION
    );

    let ready_before = http_request(addr, "GET", "/readyz", None).await;
    assert_eq!(ready_before.status, 200);
    let health_before = http_request(addr, "GET", "/healthz", None).await;
    assert_eq!(health_before.status, 200);

    // 2. Open 3 concurrent long-polling worker connections with 15s wait_ms.
    let mut poll_handles = Vec::new();
    let ts = now_ms();
    for idx in 0..3 {
        let body = json!({
            "node_id": format!("drain-worker-{idx}"),
            "capacity_cpu": 8,
            "capacity_memory_mib": 16_384,
            "now_unix_ms": ts,
            "restarted": false,
            "wait_ms": 15_000
        });
        poll_handles.push(tokio::spawn(async move {
            let started = Instant::now();
            let reply = http_request(addr, "POST", "/v1/node/poll", Some(&body)).await;
            (reply, started.elapsed())
        }));
    }

    tokio::time::sleep(Duration::from_millis(120)).await;

    // 3. Trigger graceful shutdown (phase 1 drain starts immediately).
    let drain_triggered = Instant::now();
    let _ = shutdown_tx.send(true);

    // All 3 long-polls MUST wake immediately (far below the 15s wait_ms).
    for handle in poll_handles {
        let (reply, elapsed) = handle.await.expect("poll task");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.header("x-mabox-draining"), Some("1"));
        assert_eq!(reply.header("connection"), Some("close"));
        assert!(
            elapsed < Duration::from_secs(3),
            "long-poll should wake immediately on drain, took {elapsed:?}"
        );
    }

    // 4. During the pre-stop window, /readyz MUST return 503 while /healthz stays 200.
    let ready_draining = http_request(addr, "GET", "/readyz", None).await;
    assert_eq!(ready_draining.status, 503);
    assert_eq!(ready_draining.header("x-mabox-draining"), Some("1"));
    assert_eq!(ready_draining.json()["draining"], json!(true));

    let health_draining = http_request(addr, "GET", "/healthz", None).await;
    assert_eq!(health_draining.status, 200);

    let version_draining = http_request(addr, "GET", "/v1/version", None).await;
    assert_eq!(version_draining.status, 200);
    assert_eq!(version_draining.json()["draining"], json!(true));

    // 5. Server exits cleanly once pre-stop + drain completes.
    let exit = tokio::time::timeout(Duration::from_secs(10), server_handle)
        .await
        .expect("server should finish drain cleanly")
        .expect("server task join");
    assert!(exit.is_ok(), "clean server shutdown expected: {exit:?}");
    assert!(drain_triggered.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chaos_track_b_surge_and_drain_mixed_disruption_preemption_and_parity() {
    let tmp = TempDir::new("track-b");
    let repo: Arc<dyn ControlRepository> =
        Arc::new(LsmStore::open(tmp.0.join("lsm")).expect("lsm store"));
    let (addr, _server, shutdown_tx, server_handle) = spawn_http_server(Arc::clone(&repo)).await;

    let compat_v1 = "x86_64:T2S:fc-1.10:k-6.1";
    let compat_v2 = "x86_64:T2S:fc-1.12:k-6.6";
    let base_ts = now_ms();

    // 1. Register v1 and v2 releases via HTTP API.
    let rel_v1 = sample_release("rel-v1", compat_v1, 'a', 'c');
    let rel_v2 = sample_release("rel-v2", compat_v2, 'f', '9');
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/v1/releases",
            Some(&serde_json::to_value(&rel_v1).expect("v1 json"))
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/v1/releases",
            Some(&serde_json::to_value(&rel_v2).expect("v2 json"))
        )
        .await
        .status,
        200
    );

    // 2. Register warm-seed worker node-v1-a on rel-v1.
    let poll_v1 = json!({
        "node_id": "node-v1-a",
        "pool": "default",
        "capacity_cpu": 16,
        "capacity_memory_mib": 32_768,
        "physical_cpu": 16,
        "physical_memory_mib": 32_768,
        "release_id": "rel-v1",
        "agent_version": "0.1.0",
        "supported_compat_classes": [compat_v1],
        "reattach_capable": true,
        "now_unix_ms": base_ts,
        "restarted": false
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/node/poll", Some(&poll_v1))
            .await
            .status,
        200
    );

    // 3. Create a Ready template with a v1 Golden Snapshot.
    let create_tpl = json!({
        "tenant": "acme",
        "template_id": "tpl-web",
        "spec": {
            "base_image": "docker.io/library/alpine:3.20",
            "pool": "default",
            "steps": [{ "kind": "run", "cmd": "echo ready" }]
        }
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/templates", Some(&create_tpl))
            .await
            .status,
        202
    );
    let tpl_claim = http_request(addr, "POST", "/v1/node/poll", Some(&poll_v1)).await;
    assert_eq!(tpl_claim.status, 200);
    assert_eq!(
        tpl_claim.json()["template_builds"].as_array().map(Vec::len),
        Some(1)
    );

    let v1_tpl_event = json!({
        "tenant": "acme",
        "template_id": "tpl-web",
        "version": 1,
        "node_id": "node-v1-a",
        "status": "ready",
        "resolved_oci_digest": "sha256:1111",
        "rootfs_digest": "1".repeat(64),
        "golden_snapshot": {
            "source_sandbox": "build-v1",
            "checkpoint_id": "cp-tpl-v1"
        },
        "compat_class_id": compat_v1,
        "at_unix_ms": base_ts + 500
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/templates/event", Some(&v1_tpl_event))
            .await
            .status,
        200
    );

    // 4. Spawn 3 Running sandboxes with distinct DisruptionPolicy behaviors on node-v1-a.
    let mut active_meta: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for (idx, (sb_name, disruption)) in [
        ("sb-idle", DisruptionPolicy::MigrateWhenIdle),
        ("sb-live", DisruptionPolicy::MigrateWhenIdle),
        ("sb-pinned", DisruptionPolicy::WaitUntilExpiry),
    ]
    .into_iter()
    .enumerate()
    {
        let create_body = json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": sb_name,
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 512,
                "renewal_window_ms": 30_000
            },
            "policy": {
                "disruption": disruption
            },
            "idempotency_key": format!("chaos-create-{idx}"),
            "now_unix_ms": base_ts + 1_000 + idx as u64
        });
        let created = http_request(addr, "POST", "/v1/command", Some(&create_body)).await;
        assert_eq!(created.status, 200);
        let rev = created.json()["sandbox"]["revision"].as_u64().expect("rev");

        let assign_body = json!({
            "op": "assign",
            "tenant": "acme",
            "sandbox": sb_name,
            "node_id": "node-v1-a",
            "expected_revision": rev,
            "idempotency_key": format!("chaos-assign-{idx}")
        });
        let assigned = http_request(addr, "POST", "/v1/command", Some(&assign_body)).await;
        assert_eq!(assigned.status, 200);
        let assign_json = assigned.json();
        let op_id = assign_json["operation_id"]
            .as_str()
            .expect("op_id")
            .to_owned();
        let generation = assign_json["generation"].as_u64().expect("gen");
        let fence_token = assign_json["fence_token"].as_u64().expect("fence");

        let ev_body = json!({
            "tenant": "acme",
            "sandbox": sb_name,
            "event": NodeEvent {
                operation_id: op_id,
                sandbox: sb_name.to_owned(),
                observed: SandboxStateWire::Running,
                generation,
                fence_token,
                checkpoint: None,
                error: None,
                attestation: None,
            }
        });
        let ev_resp = http_request(addr, "POST", "/v1/event", Some(&ev_body)).await;
        assert_eq!(ev_resp.status, 200);
        let final_rev = ev_resp.json()["revision"].as_u64().expect("final rev");
        active_meta.insert(sb_name.to_owned(), (generation, fence_token, final_rev));
    }

    // Mark sb-live as carrying active ingress streams in node-v1-a's heartbeat.
    let mut poll_v1_busy = poll_v1.clone();
    poll_v1_busy["active_ingress_sandboxes"] = json!(["sb-live"]);
    poll_v1_busy["now_unix_ms"] = json!(base_ts + 2_000);
    assert_eq!(
        http_request(addr, "POST", "/v1/node/poll", Some(&poll_v1_busy))
            .await
            .status,
        200
    );

    // 5. Start a Track B SurgeAndDrain rollout via HTTP API.
    let start_req = StartRolloutRequest {
        rollout_id: Some("ro-v1-to-v2".to_owned()),
        pool: "default".to_owned(),
        from_release_id: Some("rel-v1".to_owned()),
        target_release_id: "rel-v2".to_owned(),
        strategy: RolloutStrategy::SurgeAndDrain,
        waves: vec![RolloutWave {
            name: "wave-100pct".to_owned(),
            target_percent: 100,
            min_nodes: 1,
            bake_window_secs: 0,
            started_unix_ms: None,
            completed_unix_ms: None,
        }],
        bake_window_secs: 0,
        slo_guardrails: SloGuardrails {
            max_start_restore_error_bps: 50,
            min_sample_ops: 0,
            max_unexpected_restarts: 0,
            require_golden_rebake: true,
        },
        auto_promote: true,
        auto_rollback: true,
        max_surge: 1,
        drain_deadline_ms: 300_000,
    };
    let start_resp = http_request(
        addr,
        "POST",
        "/v1/rollouts",
        Some(&serde_json::to_value(&start_req).expect("start req")),
    )
    .await;
    assert_eq!(start_resp.status, 200);
    assert_eq!(start_resp.json()["phase"], json!("schema_expand"));

    // Promote through SchemaExpand -> ControlPlane -> EdgePlane -> CanaryWorker.
    for expected_phase in ["control_plane", "edge_plane", "canary_worker"] {
        let p = http_request(
            addr,
            "POST",
            "/v1/rollouts/ro-v1-to-v2/promote",
            Some(&json!({ "now_unix_ms": base_ts + 3_000 })),
        )
        .await;
        assert_eq!(p.status, 200);
        assert_eq!(p.json()["rollout"]["phase"], json!(expected_phase));
    }

    // 6. Verify Serverless Autoscaler surges rel-v2 EVEN WHEN min_nodes == max_nodes == 1.
    let state = repo.load_state().await.expect("state");
    let mut autoscaler = AutoscalerState::default();
    let policy = AutoscalerPolicy {
        min_nodes: 1,
        max_nodes: 1,
        idle_cooldown_ms: 600_000,
        ..AutoscalerPolicy::default()
    };
    let surge_decision = autoscaler.reconcile(
        &policy,
        &state,
        &[CloudWorkerInstance {
            name: "node-v1-a".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: "n2-standard-8".to_owned(),
            spot: true,
            created_unix_ms: base_ts,
            trusted_tenant_scope: None,
        }],
        base_ts + 3_500,
    );
    assert_eq!(surge_decision.scale_up_count, 1);
    assert_eq!(
        surge_decision.target_release_id.as_deref(),
        Some("rel-v2"),
        "autoscaler must surge a rel-v2 worker before draining the warm seed"
    );

    // 7. Bring node-v2-a online on rel-v2 (supporting compat_v2 + compat_v1 multi-slot).
    let poll_v2 = json!({
        "node_id": "node-v2-a",
        "pool": "default",
        "capacity_cpu": 16,
        "capacity_memory_mib": 32_768,
        "physical_cpu": 16,
        "physical_memory_mib": 32_768,
        "release_id": "rel-v2",
        "agent_version": "0.2.0",
        "supported_compat_classes": [compat_v2, compat_v1],
        "reattach_capable": true,
        "now_unix_ms": base_ts + 4_000,
        "restarted": false
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/node/poll", Some(&poll_v2))
            .await
            .status,
        200
    );

    // 8. Attempting to promote CanaryWorker -> WorkerWaves MUST be blocked until
    //    tpl-web publishes its compat_v2 Golden Snapshot!
    let blocked = http_request(
        addr,
        "POST",
        "/v1/rollouts/ro-v1-to-v2/promote",
        Some(&json!({ "now_unix_ms": base_ts + 4_500 })),
    )
    .await;
    assert_eq!(
        blocked.status, 400,
        "Golden re-bake gate must block Canary exit"
    );
    assert!(
        blocked.json()["error"]
            .as_str()
            .is_some_and(|e| e.to_ascii_lowercase().contains("golden")),
        "expected Golden Snapshot gate message, got: {}",
        blocked.json()
    );

    // Verify GET /v1/rollouts/ro-v1-to-v2 reports pending_golden_rebakes == 1.
    let ro_check = http_request(addr, "GET", "/v1/rollouts/ro-v1-to-v2", None).await;
    assert_eq!(ro_check.status, 200);
    assert_eq!(
        ro_check.json()["last_slo_report"]["pending_golden_rebakes"],
        json!(1)
    );
    assert_eq!(ro_check.json()["phase"], json!("canary_worker"));

    // Publish compat_v2 Golden Snapshot for tpl-web without invalidating compat_v1.
    let v2_tpl_event = json!({
        "tenant": "acme",
        "template_id": "tpl-web",
        "version": 1,
        "node_id": "node-v2-a",
        "status": "ready",
        "resolved_oci_digest": "sha256:1111",
        "rootfs_digest": "1".repeat(64),
        "golden_snapshot": {
            "source_sandbox": "build-v2",
            "checkpoint_id": "cp-tpl-v2"
        },
        "compat_class_id": compat_v2,
        "at_unix_ms": base_ts + 5_000
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/templates/event", Some(&v2_tpl_event))
            .await
            .status,
        200
    );
    let tpl_state = repo.load_state().await.expect("state");
    let tpl = tpl_state
        .templates
        .iter()
        .find(|t| t.tenant == "acme" && t.template_id == "tpl-web")
        .expect("template exists");
    assert_eq!(
        tpl.golden_snapshot_for_compat(Some(compat_v1))
            .map(|g| g.checkpoint_id.as_str()),
        Some("cp-tpl-v1")
    );
    assert_eq!(
        tpl.golden_snapshot_for_compat(Some(compat_v2))
            .map(|g| g.checkpoint_id.as_str()),
        Some("cp-tpl-v2")
    );

    // 9. Promote CanaryWorker -> WorkerWaves: node-v1-a starts draining, sb-idle pauses
    //    for migration, while sb-live (active ingress) & sb-pinned (WaitUntilExpiry) stay protected!
    let promote_waves = http_request(
        addr,
        "POST",
        "/v1/rollouts/ro-v1-to-v2/promote",
        Some(&json!({ "now_unix_ms": base_ts + 6_000 })),
    )
    .await;
    assert_eq!(promote_waves.status, 200);
    let waves_json = promote_waves.json();
    assert_eq!(waves_json["rollout"]["phase"], json!("worker_waves"));
    let active_rollout: RolloutRecord =
        serde_json::from_value(waves_json["rollout"].clone()).expect("rollout record");

    let mid_state = repo.load_state().await.expect("mid state");
    assert_eq!(
        mid_state
            .nodes
            .iter()
            .find(|n| n.id == "node-v1-a")
            .expect("node-v1-a")
            .lifecycle_state,
        NodeLifecycleState::Draining
    );
    let sb_idle_rec = mid_state
        .sandboxes
        .iter()
        .find(|s| s.tenant == "acme" && s.sandbox == "sb-idle")
        .expect("sb-idle");
    let sb_live_rec = mid_state
        .sandboxes
        .iter()
        .find(|s| s.tenant == "acme" && s.sandbox == "sb-live")
        .expect("sb-live");
    let sb_pinned_rec = mid_state
        .sandboxes
        .iter()
        .find(|s| s.tenant == "acme" && s.sandbox == "sb-pinned")
        .expect("sb-pinned");
    assert_eq!(
        sb_idle_rec.desired,
        DesiredState::Paused,
        "idle MigrateWhenIdle sandbox should be checkpointed for wave migration"
    );
    assert_eq!(
        sb_live_rec.desired,
        DesiredState::Running,
        "live-ingress sandbox must remain protected before deadline"
    );
    assert_eq!(
        sb_pinned_rec.desired,
        DesiredState::Running,
        "WaitUntilExpiry sandbox must never be force-evicted"
    );

    // 10. Kubernetes OnDelete adapter MUST protect Draining node-v1-a while VMs remain.
    let pods = vec![
        K8sWorkerPod {
            pod_name: "mabox-node-v1-pod".to_owned(),
            namespace: "mabox-system".to_owned(),
            node_id: "node-v1-a".to_owned(),
            release_id: "rel-v1".to_owned(),
            ready: true,
        },
        K8sWorkerPod {
            pod_name: "mabox-node-v2-pod".to_owned(),
            namespace: "mabox-system".to_owned(),
            node_id: "node-v2-a".to_owned(),
            release_id: "rel-v2".to_owned(),
            ready: true,
        },
    ];
    let k8s_plan_busy = plan_k8s_rollout_sync(&mid_state, &active_rollout, &pods);
    assert!(
        k8s_plan_busy.pods_to_delete_drained.is_empty(),
        "K8s OnDelete must NEVER delete a Pod hosting live sandboxes"
    );
    assert_eq!(k8s_plan_busy.pods_blocking_drain.len(), 1);
    assert_eq!(
        k8s_plan_busy.pods_blocking_drain[0].pod_name,
        "mabox-node-v1-pod"
    );

    // 11. Simulate GCP Spot preemption emergency checkpoint on sb-live with fencing!
    let (live_gen, live_fence, _) = active_meta["sb-live"];
    // Stale fence token MUST be rejected (409 Conflict).
    let stale_ec = EmergencyCheckpointReport {
        tenant: "acme".to_owned(),
        sandbox: "sb-live".to_owned(),
        node_id: "node-v1-a".to_owned(),
        generation: live_gen,
        fence_token: live_fence.saturating_sub(1),
        checkpoint: CheckpointRef {
            source_sandbox: "sb-live".to_owned(),
            checkpoint_id: "preempt-stale".to_owned(),
        },
        compat_class_id: Some(compat_v1.to_owned()),
        local_only_peer_handoff: false,
        at_unix_ms: base_ts + 7_000,
    };
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/v1/node/emergency-checkpoint",
            Some(&serde_json::to_value(&stale_ec).expect("stale ec"))
        )
        .await
        .status,
        409
    );

    // Current fence token succeeds and durably commits the emergency checkpoint.
    let valid_ec = EmergencyCheckpointReport {
        tenant: "acme".to_owned(),
        sandbox: "sb-live".to_owned(),
        node_id: "node-v1-a".to_owned(),
        generation: live_gen,
        fence_token: live_fence,
        checkpoint: CheckpointRef {
            source_sandbox: "sb-live".to_owned(),
            checkpoint_id: "preempt-live-1".to_owned(),
        },
        compat_class_id: Some(compat_v1.to_owned()),
        local_only_peer_handoff: false,
        at_unix_ms: base_ts + 7_100,
    };
    let ec_resp = http_request(
        addr,
        "POST",
        "/v1/node/emergency-checkpoint",
        Some(&serde_json::to_value(&valid_ec).expect("valid ec")),
    )
    .await;
    assert_eq!(ec_resp.status, 200);
    assert_eq!(
        ec_resp.json()["checkpoint"]["checkpoint_id"],
        json!("preempt-live-1")
    );

    // Complete sb-idle pause event and stop sb-pinned so node-v1-a empties cleanly.
    let idle_poll = http_request(addr, "POST", "/v1/node/poll", Some(&poll_v1_busy)).await;
    let idle_cmds = idle_poll.json()["commands"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut paused_idle = false;
    for cmd in idle_cmds {
        let nc = &cmd["request"]["command"];
        if nc["sandbox"] == "sb-idle" {
            let ev_body = json!({
                "tenant": "acme",
                "sandbox": "sb-idle",
                "event": NodeEvent {
                    operation_id: nc["operation_id"].as_str().expect("op").to_owned(),
                    sandbox: "sb-idle".to_owned(),
                    observed: SandboxStateWire::Paused,
                    generation: nc["generation"].as_u64().expect("gen"),
                    fence_token: nc["fence_token"].as_u64().expect("fence"),
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-idle".to_owned(),
                        checkpoint_id: "cp-idle-mig".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                }
            });
            assert_eq!(
                http_request(addr, "POST", "/v1/event", Some(&ev_body))
                    .await
                    .status,
                200
            );
            paused_idle = true;
        }
    }
    assert!(
        paused_idle,
        "node-v1-a must receive Pause command for sb-idle"
    );

    // Stop sb-pinned cleanly when its lease/task completes.
    let (_, _, pinned_rev) = active_meta["sb-pinned"];
    let stop_pinned = json!({
        "op": "destroy",
        "tenant": "acme",
        "sandbox": "sb-pinned",
        "expected_revision": pinned_rev,
        "idempotency_key": "stop-pinned-1"
    });
    let stop_resp = http_request(addr, "POST", "/v1/command", Some(&stop_pinned)).await;
    assert_eq!(stop_resp.status, 200);
    let stop_json = stop_resp.json();
    let stop_ev = json!({
        "tenant": "acme",
        "sandbox": "sb-pinned",
        "event": NodeEvent {
            operation_id: stop_json["operation_id"].as_str().expect("op").to_owned(),
            sandbox: "sb-pinned".to_owned(),
            observed: SandboxStateWire::Stopped,
            generation: stop_json["sandbox"]["runtime_generation"].as_u64().expect("g"),
            fence_token: stop_json["sandbox"]["fence_token"].as_u64().expect("f"),
            checkpoint: None,
            error: None,
            attestation: None,
        }
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/event", Some(&stop_ev))
            .await
            .status,
        200
    );

    // Drain tick transitions empty node-v1-a from Draining -> Drained.
    let drain_finish = http_request(
        addr,
        "POST",
        "/v1/nodes/node-v1-a/drain",
        Some(&json!({ "now_unix_ms": base_ts + 8_000 })),
    )
    .await;
    assert_eq!(drain_finish.status, 200);
    assert_eq!(
        drain_finish.json()["node"]["lifecycle_state"],
        json!("drained")
    );

    // 12. BOTH Serverless Autoscaler AND Kubernetes OnDelete now IMMEDIATELY select
    //     node-v1-a for deletion (bypassing the 10-minute idle_cooldown_ms!).
    let empty_state = repo.load_state().await.expect("empty state");
    let scale_down = autoscaler.reconcile(
        &policy,
        &empty_state,
        &[
            CloudWorkerInstance {
                name: "node-v1-a".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n2-standard-8".to_owned(),
                spot: true,
                created_unix_ms: base_ts,
                trusted_tenant_scope: None,
            },
            CloudWorkerInstance {
                name: "node-v2-a".to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n2-standard-8".to_owned(),
                spot: true,
                created_unix_ms: base_ts + 4_000,
                trusted_tenant_scope: None,
            },
        ],
        base_ts + 8_500,
    );
    assert_eq!(scale_down.scale_down_nodes, vec!["node-v1-a".to_owned()]);

    let k8s_plan_drained = plan_k8s_rollout_sync(&empty_state, &active_rollout, &pods);
    assert_eq!(k8s_plan_drained.pods_to_delete_drained.len(), 1);
    assert_eq!(
        k8s_plan_drained.pods_to_delete_drained[0].pod_name,
        "mabox-node-v1-pod"
    );
    assert_eq!(k8s_plan_drained.pods_blocking_drain.len(), 0);

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chaos_track_a_selective_reattach_preserves_live_vms_and_fails_closed_on_crashed() {
    let tmp = TempDir::new("track-a");
    let repo: Arc<dyn ControlRepository> =
        Arc::new(SqliteStore::open(tmp.0.join("control.db")).expect("sqlite"));
    let (addr, _server, shutdown_tx, server_handle) = spawn_http_server(Arc::clone(&repo)).await;

    let compat = "x86_64:T2S:fc-1.10:k-6.1";
    let base_ts = now_ms();
    // Same firecracker/kernel/shim hashes, only agent hash changed -> Track A eligible!
    let rel_v1 = sample_release("rel-a1", compat, 'a', 'c');
    let rel_v2 = sample_release("rel-a2", compat, 'f', 'c');
    assert!(rel_v2.can_hot_reattach_from(&rel_v1));
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/v1/releases",
            Some(&serde_json::to_value(&rel_v1).expect("a1"))
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/v1/releases",
            Some(&serde_json::to_value(&rel_v2).expect("a2"))
        )
        .await
        .status,
        200
    );

    // Connect node-track-a on rel-a1 and start two sandboxes.
    let base_poll = json!({
        "node_id": "node-track-a",
        "pool": "default",
        "capacity_cpu": 8,
        "capacity_memory_mib": 16_384,
        "release_id": "rel-a1",
        "supported_compat_classes": [compat],
        "reattach_capable": true,
        "now_unix_ms": base_ts,
        "restarted": false
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/node/poll", Some(&base_poll))
            .await
            .status,
        200
    );

    let mut running = BTreeMap::new();
    for (idx, sb_name) in ["sb-survive", "sb-crashed"].into_iter().enumerate() {
        let created = http_request(
            addr,
            "POST",
            "/v1/command",
            Some(&json!({
                "op": "create",
                "tenant": "acme",
                "sandbox": sb_name,
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": format!("ta-c-{idx}"),
                "now_unix_ms": base_ts + 100 + idx as u64
            })),
        )
        .await;
        assert_eq!(created.status, 200);
        let rev = created.json()["sandbox"]["revision"].as_u64().expect("rev");
        let assigned = http_request(
            addr,
            "POST",
            "/v1/command",
            Some(&json!({
                "op": "assign",
                "tenant": "acme",
                "sandbox": sb_name,
                "node_id": "node-track-a",
                "expected_revision": rev,
                "idempotency_key": format!("ta-a-{idx}")
            })),
        )
        .await;
        assert_eq!(assigned.status, 200);
        let aj = assigned.json();
        let gen_val = aj["generation"].as_u64().expect("gen");
        let fence_val = aj["fence_token"].as_u64().expect("fence");
        assert_eq!(
            http_request(
                addr,
                "POST",
                "/v1/event",
                Some(&json!({
                    "tenant": "acme",
                    "sandbox": sb_name,
                    "event": NodeEvent {
                        operation_id: aj["operation_id"].as_str().expect("op").to_owned(),
                        sandbox: sb_name.to_owned(),
                        observed: SandboxStateWire::Running,
                        generation: gen_val,
                        fence_token: fence_val,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    }
                }))
            )
            .await
            .status,
            200
        );
        running.insert(sb_name.to_owned(), (gen_val, fence_val));
    }

    // Start an Auto rollout (resolves to InPlaceReattach) and verify K8s adapter plans
    // Track A handover (no Pod kill).
    let start_ro = StartRolloutRequest {
        rollout_id: Some("ro-track-a".to_owned()),
        pool: "default".to_owned(),
        from_release_id: Some("rel-a1".to_owned()),
        target_release_id: "rel-a2".to_owned(),
        strategy: RolloutStrategy::Auto,
        waves: vec![RolloutWave {
            name: "wave-100pct".to_owned(),
            target_percent: 100,
            min_nodes: 1,
            bake_window_secs: 0,
            started_unix_ms: None,
            completed_unix_ms: None,
        }],
        bake_window_secs: 0,
        slo_guardrails: SloGuardrails {
            max_start_restore_error_bps: 50,
            min_sample_ops: 0,
            max_unexpected_restarts: 0,
            require_golden_rebake: false,
        },
        auto_promote: true,
        auto_rollback: true,
        max_surge: 1,
        drain_deadline_ms: 300_000,
    };
    let ro_resp = http_request(
        addr,
        "POST",
        "/v1/rollouts",
        Some(&serde_json::to_value(&start_ro).expect("ro")),
    )
    .await;
    assert_eq!(ro_resp.status, 200);
    let ro_rec: RolloutRecord = serde_json::from_value(ro_resp.json()).expect("rollout rec");
    assert_eq!(ro_rec.effective_strategy, RolloutStrategy::InPlaceReattach);

    let st_before = repo.load_state().await.expect("state");
    let k8s_plan = plan_k8s_rollout_sync(
        &st_before,
        &ro_rec,
        &[K8sWorkerPod {
            pod_name: "mabox-node-track-a".to_owned(),
            namespace: "mabox-system".to_owned(),
            node_id: "node-track-a".to_owned(),
            release_id: "rel-a1".to_owned(),
            ready: true,
        }],
    );
    assert_eq!(k8s_plan.pods_to_delete_drained.len(), 0);
    assert_eq!(
        k8s_plan.track_a_handover_nodes,
        vec!["node-track-a".to_owned()]
    );

    // Simulate mabox-node-agent v_new booting via Track A verified_shims handshake:
    // sb-survive's shim responded with matching (generation, fence_token); sb-crashed died.
    let (survive_gen, survive_fence) = running["sb-survive"];
    let reattach_poll = json!({
        "node_id": "node-track-a",
        "pool": "default",
        "capacity_cpu": 8,
        "capacity_memory_mib": 16_384,
        "release_id": "rel-a2",
        "supported_compat_classes": [compat],
        "reattach_capable": true,
        "now_unix_ms": base_ts + 1_000,
        "restarted": true,
        "reattach_mode": "verified_shims",
        "reattached_sandboxes": [
            ReattachedSandbox {
                tenant: "acme".to_owned(),
                sandbox: "sb-survive".to_owned(),
                generation: survive_gen,
                fence_token: survive_fence,
                observed: SandboxStateWire::Running,
            }
        ]
    });
    assert_eq!(
        http_request(addr, "POST", "/v1/node/poll", Some(&reattach_poll))
            .await
            .status,
        200
    );

    let st_after = repo.load_state().await.expect("state after reattach");
    let survive = st_after
        .sandboxes
        .iter()
        .find(|s| s.tenant == "acme" && s.sandbox == "sb-survive")
        .expect("sb-survive");
    assert_eq!(survive.observed, SandboxStateWire::Running);
    assert_eq!(survive.runtime_generation, survive_gen);
    assert_eq!(survive.fence_token, survive_fence);
    assert_eq!(survive.assigned_node.as_deref(), Some("node-track-a"));

    let crashed = st_after
        .sandboxes
        .iter()
        .find(|s| s.tenant == "acme" && s.sandbox == "sb-crashed")
        .expect("sb-crashed");
    assert_eq!(
        crashed.observed,
        SandboxStateWire::Failed,
        "missing sandbox from verified_shims must fail closed cleanly"
    );

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chaos_canary_slo_breach_triggers_automatic_sub_10s_rollback_and_restores_v_old_scheduling()
{
    let tmp = TempDir::new("slo-rollback");
    let repo: Arc<dyn ControlRepository> =
        Arc::new(SqliteStore::open(tmp.0.join("control.db")).expect("sqlite"));
    let (addr, _server, shutdown_tx, server_handle) = spawn_http_server(Arc::clone(&repo)).await;

    let compat_v1 = "x86_64:T2S:fc-1.10:k-6.1";
    let compat_v2 = "x86_64:T2S:fc-1.12:k-6.6";
    let base_ts = now_ms();
    for rel in [
        sample_release("rel-good", compat_v1, '1', '2'),
        sample_release("rel-bad", compat_v2, '3', '4'),
    ] {
        assert_eq!(
            http_request(
                addr,
                "POST",
                "/v1/releases",
                Some(&serde_json::to_value(&rel).expect("rel"))
            )
            .await
            .status,
            200
        );
    }

    // Bring up node-good (rel-good) and canary node-bad (rel-bad).
    for (node_id, release_id, compat) in [
        ("node-good", "rel-good", compat_v1),
        ("node-bad", "rel-bad", compat_v2),
    ] {
        assert_eq!(
            http_request(
                addr,
                "POST",
                "/v1/node/poll",
                Some(&json!({
                    "node_id": node_id,
                    "pool": "default",
                    "capacity_cpu": 8,
                    "capacity_memory_mib": 16_384,
                    "release_id": release_id,
                    "supported_compat_classes": [compat],
                    "now_unix_ms": base_ts,
                    "restarted": false
                }))
            )
            .await
            .status,
            200
        );
    }

    // Start rollout and advance to CanaryWorker.
    let start_ro = StartRolloutRequest {
        rollout_id: Some("ro-faulty".to_owned()),
        pool: "default".to_owned(),
        from_release_id: Some("rel-good".to_owned()),
        target_release_id: "rel-bad".to_owned(),
        strategy: RolloutStrategy::SurgeAndDrain,
        waves: vec![RolloutWave {
            name: "wave-100pct".to_owned(),
            target_percent: 100,
            min_nodes: 1,
            bake_window_secs: 0,
            started_unix_ms: None,
            completed_unix_ms: None,
        }],
        bake_window_secs: 0,
        slo_guardrails: SloGuardrails {
            max_start_restore_error_bps: 50,
            min_sample_ops: 2,
            max_unexpected_restarts: 0,
            require_golden_rebake: false,
        },
        auto_promote: true,
        auto_rollback: true,
        max_surge: 1,
        drain_deadline_ms: 300_000,
    };
    assert_eq!(
        http_request(
            addr,
            "POST",
            "/v1/rollouts",
            Some(&serde_json::to_value(&start_ro).expect("start"))
        )
        .await
        .status,
        200
    );
    for _ in 0..3 {
        assert_eq!(
            http_request(
                addr,
                "POST",
                "/v1/rollouts/ro-faulty/promote",
                Some(&json!({ "now_unix_ms": now_ms() + 100 }))
            )
            .await
            .status,
            200
        );
    }

    // Fault-inject 2 failed Start operations on canary node-bad (100% failure rate).
    for idx in 0_u64..2_u64 {
        let sb_name = format!("sb-canary-fail-{idx}");
        let created = http_request(
            addr,
            "POST",
            "/v1/command",
            Some(&json!({
                "op": "create",
                "tenant": "acme",
                "sandbox": sb_name,
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": format!("fail-c-{idx}"),
                "now_unix_ms": now_ms() + 200 + idx
            })),
        )
        .await;
        let rev = created.json()["sandbox"]["revision"].as_u64().expect("rev");
        let assigned = http_request(
            addr,
            "POST",
            "/v1/command",
            Some(&json!({
                "op": "assign",
                "tenant": "acme",
                "sandbox": sb_name,
                "node_id": "node-bad",
                "expected_revision": rev,
                "idempotency_key": format!("fail-a-{idx}")
            })),
        )
        .await;
        let aj = assigned.json();
        assert_eq!(
            http_request(
                addr,
                "POST",
                "/v1/event",
                Some(&json!({
                    "tenant": "acme",
                    "sandbox": sb_name,
                    "event": NodeEvent {
                        operation_id: aj["operation_id"].as_str().expect("op").to_owned(),
                        sandbox: sb_name,
                        observed: SandboxStateWire::Failed,
                        generation: aj["generation"].as_u64().expect("g"),
                        fence_token: aj["fence_token"].as_u64().expect("f"),
                        checkpoint: None,
                        error: Some("firecracker boot panic on canary".to_owned()),
                        attestation: None,
                    }
                }))
            )
            .await
            .status,
            200
        );
    }

    // Attempt promotion: SLO guardrail MUST automatically trigger sub-10s rollback!
    let t0 = Instant::now();
    let promote = http_request(
        addr,
        "POST",
        "/v1/rollouts/ro-faulty/promote",
        Some(&json!({ "now_unix_ms": now_ms() + 500 })),
    )
    .await;
    let rollback_elapsed = t0.elapsed();
    assert_eq!(promote.status, 200);
    let pj = promote.json();
    assert_eq!(pj["auto_rolled_back"], json!(true));
    assert_eq!(
        pj["rollout"]["status"],
        serde_json::to_value(RolloutStatus::RolledBack).expect("status")
    );
    assert_eq!(
        pj["rollout"]["phase"],
        serde_json::to_value(RolloutPhase::CanaryWorker).expect("phase")
    );
    assert!(
        rollback_elapsed < Duration::from_secs(10),
        "rollback must complete in < 10s (actual: {rollback_elapsed:?})"
    );

    // node-bad MUST be Cordoned while node-good is Active, and /v1/schedule MUST
    // route new workloads exclusively to node-good!
    let final_state = repo.load_state().await.expect("final state");
    assert_eq!(
        final_state
            .nodes
            .iter()
            .find(|n| n.id == "node-bad")
            .expect("node-bad")
            .lifecycle_state,
        NodeLifecycleState::Cordoned
    );
    assert_eq!(
        final_state
            .nodes
            .iter()
            .find(|n| n.id == "node-good")
            .expect("node-good")
            .lifecycle_state,
        NodeLifecycleState::Active
    );

    let sched = http_request(
        addr,
        "POST",
        "/v1/schedule",
        Some(&json!({
            "vcpu_count": 2,
            "memory_mib": 512,
            "now_unix_ms": now_ms() + 600
        })),
    )
    .await;
    assert_eq!(sched.status, 200);
    assert_eq!(sched.json()["node"]["id"], json!("node-good"));

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}
