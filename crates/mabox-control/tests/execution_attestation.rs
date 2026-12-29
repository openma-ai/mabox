use std::collections::BTreeMap;
use std::time::Duration;

use mabox_control::http_server::{ControlServer, TypedNodePoll};
use mabox_control::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, AttestationKeySet, AttestationKind,
    AttestationSigner, CheckpointRecord, CreateRequest, DesiredState, ExecRequest,
    ExecutionAttestationPayload, IdempotencyKey, LsmStore, NodeCommandKind, NodeEvent,
    NodeExecResult, NodeHeartbeatMetrics, NodeId, NodeRole, OperationKind, PersistedExecResult,
    PersistedNode, SandboxKey, SandboxPolicy, SandboxStateWire, SignedExecutionAttestation,
    SqliteStore, compute_command_digest, verify_execution_attestation,
};
use mabox_core::{SandboxId, SandboxSpec};

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "mabox-attestation-test-{label}-{}-{ts}",
        std::process::id()
    ))
}

fn sample_exec_attestation(
    signer: &AttestationSigner,
    tenant: &str,
    sandbox_id: &str,
) -> SignedExecutionAttestation {
    signer
        .sign_payload(ExecutionAttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            kind: AttestationKind::Exec,
            tenant: tenant.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            node_id: signer.node_id().to_owned(),
            isolation_class: "micro_vm".to_owned(),
            template_digest: Some(
                "cas:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            ),
            harness_digest: Some(
                "cas:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
            ),
            input_checkpoint_id: None,
            output_checkpoint_id: None,
            command_digest: Some(compute_command_digest(
                "cargo",
                &["test".to_owned()],
                Some("/workspace"),
            )),
            exit_code: Some(0),
            oom_killed: false,
            egress_hosts_observed: vec!["crates.io".to_owned(), "api.github.com".to_owned()],
            started_at_unix_ms: 10_000,
            finished_at_unix_ms: 10_500,
        })
        .expect("sign exec attestation")
}

fn sample_checkpoint_attestation(
    signer: &AttestationSigner,
    tenant: &str,
    sandbox_id: &str,
    checkpoint_id: &str,
) -> SignedExecutionAttestation {
    signer
        .sign_payload(ExecutionAttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            kind: AttestationKind::Checkpoint,
            tenant: tenant.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            node_id: signer.node_id().to_owned(),
            isolation_class: "micro_vm".to_owned(),
            template_digest: Some(
                "cas:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            ),
            harness_digest: None,
            input_checkpoint_id: None,
            output_checkpoint_id: Some(checkpoint_id.to_owned()),
            command_digest: None,
            exit_code: None,
            oom_killed: false,
            egress_hosts_observed: vec!["api.github.com".to_owned()],
            started_at_unix_ms: 11_000,
            finished_at_unix_ms: 11_200,
        })
        .expect("sign checkpoint attestation")
}

#[tokio::test]
async fn public_keys_endpoint_supports_key_rotation_and_filtering() {
    let db_path = temp_db_path("pubkeys").with_extension("db");
    let server = ControlServer::open_local_sqlite(&db_path).expect("open sqlite server");

    let signer_v1 = AttestationSigner::generate_ephemeral("node-a", 1_000).expect("signer v1");
    let signer_v2 = AttestationSigner::generate_ephemeral("node-a", 2_000).expect("signer v2");
    let signer_b = AttestationSigner::generate_ephemeral("node-b", 1_500).expect("signer b");

    let poll_for =
        |node_id: &str, pk: mabox_control::AttestationPublicKey, now: u64| TypedNodePoll {
            node_id: node_id.to_owned(),
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            now_unix_ms: now,
            restarted: false,
            wait_ms: Some(0),
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            host_memory_used_pct: 10,
            host_cpu_used_pct: 5,
            preempting: false,
            pool: "default".to_owned(),
            availability_zone: None,
            role: NodeRole::Compute,
            active_ingress_sandboxes: Vec::new(),
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            peer_advertise_addr: None,
            mesh_advertise_addr: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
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
            host_zram: None,
            surplus_telemetry: None,
            rdma_topology_domain: None,
            attestation_public_key: Some(pk),
            reattach_mode: None,
            reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            supports_direct_exec: true,
            in_flight_operation_ids: Vec::new(),
        };

    // Heartbeat node-a with v1, then rotate to v2, plus node-b.
    server
        .poll_node_all_typed(poll_for("node-a", signer_v1.public_key(), 1_000))
        .await
        .expect("poll node-a v1");
    server
        .poll_node_all_typed(poll_for("node-a", signer_v2.public_key(), 2_000))
        .await
        .expect("poll node-a v2");
    server
        .poll_node_all_typed(poll_for("node-b", signer_b.public_key(), 2_100))
        .await
        .expect("poll node-b");

    // GET /v1/attestations/public-keys returns all active + rotated keys.
    let (status, body) = server
        .dispatch_json("GET", "/v1/attestations/public-keys", None, b"")
        .await;
    assert_eq!(status, 200);
    let key_set: AttestationKeySet =
        serde_json::from_slice(&body).expect("decode AttestationKeySet");
    assert_eq!(key_set.keys.len(), 3);
    assert!(key_set.find_key(signer_v1.key_id()).is_some());
    assert!(key_set.find_key(signer_v2.key_id()).is_some());
    assert!(key_set.find_key(signer_b.key_id()).is_some());
    assert!(
        key_set
            .keys
            .iter()
            .all(|k| k.algorithm == ATTESTATION_ALGORITHM_ED25519)
    );

    // Receipts signed by v1 (pre-rotation) and v2 (post-rotation) BOTH verify!
    let r1 = sample_exec_attestation(&signer_v1, "acme", "sb-1");
    let r2 = sample_exec_attestation(&signer_v2, "acme", "sb-1");
    verify_execution_attestation(&r1, &key_set).expect("verify pre-rotation receipt");
    verify_execution_attestation(&r2, &key_set).expect("verify post-rotation receipt");

    // Optional ?node_id= filtering returns only that node's keys.
    let (f_status, f_body) = server
        .dispatch_json(
            "GET",
            "/v1/attestations/public-keys?node_id=node-a",
            None,
            b"",
        )
        .await;
    assert_eq!(f_status, 200);
    let filtered: AttestationKeySet = serde_json::from_slice(&f_body).expect("decode filtered set");
    assert_eq!(filtered.keys.len(), 2);
    assert!(filtered.keys.iter().all(|k| k.node_id == "node-a"));

    let _ = std::fs::remove_file(&db_path);
}

#[test]
#[allow(clippy::too_many_lines)]
fn sqlite_and_lsm_persist_exec_and_checkpoint_attestations() {
    let signer = AttestationSigner::generate_ephemeral("node-persist", 5_000).expect("signer");
    let mut key_set = AttestationKeySet::default();
    key_set.upsert(signer.public_key());

    // 1. SQLite persistence + reload roundtrip.
    let sqlite_path = temp_db_path("sqlite").with_extension("db");
    {
        let store = SqliteStore::open(&sqlite_path).expect("open sqlite");
        let node = NodeId::new("node-persist").unwrap();
        store
            .heartbeat_with_metrics(
                &node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4096,
                    attestation_public_key: Some(signer.public_key()),
                    ..NodeHeartbeatMetrics::default()
                },
                5_000,
            )
            .expect("hb");

        let key = SandboxKey::new("acme", SandboxId::new("sb-sql").unwrap()).unwrap();
        let create = store
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec: SandboxSpec {
                        image_ref: "cas:1111".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 512,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(5),
                    },
                    idempotency_key: IdempotencyKey::new("create-sql").unwrap(),
                    now_unix_ms: 5_001,
                },
                &SandboxPolicy::default(),
            )
            .expect("create");
        let start_cmd = store
            .assign_node(
                &key,
                &node,
                create.sandbox.revision,
                &IdempotencyKey::new("assign-sql").unwrap(),
            )
            .expect("assign");
        let running = store
            .apply_node_event(
                &key,
                &NodeEvent {
                    operation_id: start_cmd.operation_id,
                    sandbox: "sb-sql".to_owned(),
                    generation: start_cmd.generation,
                    fence_token: start_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");

        let exec_op = store
            .exec(
                &key,
                running.revision,
                &IdempotencyKey::new("exec-sql").unwrap(),
                &ExecRequest {
                    request_id: 1,
                    program: "cargo".to_owned(),
                    args: vec!["test".to_owned()],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
            )
            .expect("request exec");
        let exec_att = sample_exec_attestation(&signer, "acme", "sb-sql");
        let exec_rec = store
            .apply_node_exec_result(
                &key,
                &NodeExecResult {
                    operation_id: exec_op.operation_id.clone(),
                    sandbox: "sb-sql".to_owned(),
                    generation: exec_op.request.generation,
                    fence_token: exec_op.request.fence_token,
                    request_id: 1,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: Some(exec_att),
                },
            )
            .expect("apply exec result");
        assert!(exec_rec.attestation.is_some());

        // Pause with checkpoint attestation.
        let pause_op = store
            .request_node_command(
                &key,
                exec_op.sandbox.revision,
                &IdempotencyKey::new("pause-sql").unwrap(),
                OperationKind::Pause,
                DesiredState::Paused,
                &NodeCommandKind::Pause,
            )
            .expect("request pause");
        let pause_cmd = pause_op.command.expect("pause cmd");
        let cp_att = sample_checkpoint_attestation(&signer, "acme", "sb-sql", "cp-sql-1");
        store
            .apply_node_event(
                &key,
                &NodeEvent {
                    operation_id: pause_cmd.operation_id,
                    sandbox: "sb-sql".to_owned(),
                    generation: pause_cmd.generation,
                    fence_token: pause_cmd.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(mabox_control::CheckpointRef {
                        source_sandbox: "sb-sql".to_owned(),
                        checkpoint_id: "cp-sql-1".to_owned(),
                    }),
                    error: None,
                    attestation: Some(cp_att),
                },
            )
            .expect("apply pause");
    }

    // Reopen SQLite from disk and verify exec attestation, checkpoint attestation, and node public key survived!
    {
        let reopened = SqliteStore::open(&sqlite_path).expect("reopen sqlite");
        let state = reopened.load_state().expect("load state");
        assert_eq!(state.exec_results.len(), 1);
        let persisted_exec_att = state.exec_results[0]
            .attestation
            .as_ref()
            .expect("persisted exec attestation");
        verify_execution_attestation(persisted_exec_att, &key_set)
            .expect("verify reloaded sqlite exec attestation");

        let cp = reopened
            .get_checkpoint("acme", "sb-sql", "cp-sql-1")
            .expect("checkpoint exists");
        let persisted_cp_att = cp.attestation.as_ref().expect("persisted cp attestation");
        verify_execution_attestation(persisted_cp_att, &key_set)
            .expect("verify reloaded sqlite checkpoint attestation");
        assert_eq!(
            persisted_cp_att.payload.output_checkpoint_id.as_deref(),
            Some("cp-sql-1")
        );
    }
    let _ = std::fs::remove_file(&sqlite_path);

    // 2. LSM persistence sanity check.
    let lsm_dir = temp_db_path("lsm");
    {
        let store = LsmStore::open(&lsm_dir).expect("open lsm");
        let node = NodeId::new("node-persist").unwrap();
        store
            .heartbeat_with_metrics(
                &node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4096,
                    attestation_public_key: Some(signer.public_key()),
                    ..NodeHeartbeatMetrics::default()
                },
                5_000,
            )
            .expect("lsm hb");
        let state = store.load_state().expect("lsm load state");
        assert_eq!(state.attestation_keys.len(), 1);
        assert_eq!(state.attestation_keys[0].key_id, signer.key_id());
    }
    let _ = std::fs::remove_dir_all(&lsm_dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tenant_scoping_blocks_cross_tenant_attestation_reads() {
    let db_path = temp_db_path("tenant-scope").with_extension("db");
    let server = ControlServer::open_local_sqlite(&db_path).expect("open sqlite server");

    // Create tenant-scoped API keys for acme and beta.
    let create_key = |tenant: &str, key_id: &str| {
        serde_json::to_vec(&serde_json::json!({
            "key_id": key_id,
            "tenant": tenant,
            "role": "tenant",
            "description": "test key"
        }))
        .unwrap()
    };
    let (st_a, body_a) = server
        .dispatch_json("POST", "/v1/keys", None, &create_key("acme", "k-acme"))
        .await;
    assert_eq!(st_a, 201);
    let acme_tok = format!(
        "Bearer {}",
        serde_json::from_slice::<serde_json::Value>(&body_a).unwrap()["plaintext_token"]
            .as_str()
            .unwrap()
    );
    let (st_b, body_b) = server
        .dispatch_json("POST", "/v1/keys", None, &create_key("beta", "k-beta"))
        .await;
    assert_eq!(st_b, 201);
    let beta_tok = format!(
        "Bearer {}",
        serde_json::from_slice::<serde_json::Value>(&body_b).unwrap()["plaintext_token"]
            .as_str()
            .unwrap()
    );

    // Seed node, sandbox, and attested exec owned by `acme`.
    let signer = AttestationSigner::generate_ephemeral("node-t", 1_000).expect("signer");
    let poll_body = serde_json::to_vec(&serde_json::json!({
        "node_id": "node-t",
        "capacity_cpu": 4,
        "capacity_memory_mib": 4096,
        "now_unix_ms": 1_000,
        "attestation_public_key": signer.public_key(),
    }))
    .unwrap();
    let (poll_st, _) = server
        .dispatch_json("POST", "/v1/node/poll", None, &poll_body)
        .await;
    assert_eq!(poll_st, 200);

    let create_body = serde_json::to_vec(&serde_json::json!({
        "op": "create",
        "tenant": "acme",
        "sandbox": "sb-acme",
        "spec": {
            "image_ref": "cas:1111",
            "vcpu_count": 1,
            "memory_mib": 512,
            "renewal_window_ms": 5000
        },
        "idempotency_key": "create-acme-1",
        "now_unix_ms": 1_010
    }))
    .unwrap();
    assert_eq!(
        server
            .dispatch_json("POST", "/v1/command", Some(&acme_tok), &create_body)
            .await
            .0,
        200
    );
    let assign_body = serde_json::to_vec(&serde_json::json!({
        "op": "assign",
        "tenant": "acme",
        "sandbox": "sb-acme",
        "node_id": "node-t",
        "expected_revision": 1,
        "idempotency_key": "assign-acme-1"
    }))
    .unwrap();
    let (assign_st, assign_resp) = server
        .dispatch_json("POST", "/v1/command", None, &assign_body)
        .await;
    assert_eq!(assign_st, 200);
    let assign_json: serde_json::Value = serde_json::from_slice(&assign_resp).unwrap();
    let running_ev = serde_json::to_vec(&serde_json::json!({
        "tenant": "acme",
        "sandbox": "sb-acme",
        "event": {
            "operation_id": assign_json["operation_id"],
            "sandbox": "sb-acme",
            "generation": assign_json["generation"],
            "fence_token": assign_json["fence_token"],
            "observed": "Running",
            "checkpoint": null,
            "error": null
        }
    }))
    .unwrap();
    assert_eq!(
        server
            .dispatch_json("POST", "/v1/event", None, &running_ev)
            .await
            .0,
        200
    );

    let exec_req = serde_json::to_vec(&serde_json::json!({
        "tenant": "acme",
        "sandbox": "sb-acme",
        "expected_revision": 3,
        "idempotency_key": "exec-acme-1",
        "request_id": 1,
        "program": "echo",
        "args": ["hi"],
        "wait_ms": 0
    }))
    .unwrap();
    let (exec_st, exec_resp) = server
        .dispatch_json("POST", "/v1/exec", Some(&acme_tok), &exec_req)
        .await;
    assert_eq!(exec_st, 200);
    let exec_json: serde_json::Value = serde_json::from_slice(&exec_resp).unwrap();
    let exec_op_id = exec_json["operation_id"].as_str().unwrap().to_owned();
    let exec_att = sample_exec_attestation(&signer, "acme", "sb-acme");
    let exec_ev = serde_json::to_vec(&serde_json::json!({
        "tenant": "acme",
        "sandbox": "sb-acme",
        "result": {
            "operation_id": exec_op_id,
            "sandbox": "sb-acme",
            "generation": exec_json["request"]["generation"],
            "fence_token": exec_json["request"]["fence_token"],
            "request_id": 1,
            "stdout": [104, 105, 10],
            "stderr": [],
            "exit_code": 0,
            "error": null,
            "attestation": exec_att
        }
    }))
    .unwrap();
    assert_eq!(
        server
            .dispatch_json("POST", "/v1/exec/event", None, &exec_ev)
            .await
            .0,
        200
    );

    // Tenant `acme` can read its own attested exec result.
    let (acme_st, acme_body) = server
        .dispatch_json(
            "GET",
            &format!("/v1/exec/{exec_op_id}"),
            Some(&acme_tok),
            b"",
        )
        .await;
    assert_eq!(acme_st, 200);
    let acme_read_json: serde_json::Value = serde_json::from_slice(&acme_body).unwrap();
    assert!(acme_read_json["result"]["attestation"].is_object());

    // Tenant `beta` is strictly forbidden from reading `acme`'s attested exec result!
    let (beta_st, _) = server
        .dispatch_json(
            "GET",
            &format!("/v1/exec/{exec_op_id}"),
            Some(&beta_tok),
            b"",
        )
        .await;
    assert_eq!(beta_st, 403);

    // Public key set endpoint remains readable without exposing private keys or tenant payloads.
    let (pk_status, pk_body) = server
        .dispatch_json("GET", "/v1/attestations/public-keys", Some(&beta_tok), b"")
        .await;
    assert_eq!(pk_status, 200);
    let pk_set: AttestationKeySet = serde_json::from_slice(&pk_body).unwrap();
    assert_eq!(pk_set.keys.len(), 1);
    assert_eq!(pk_set.keys[0].key_id, signer.key_id());

    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn legacy_json_without_attestation_fields_deserializes_cleanly() {
    let legacy_exec = serde_json::json!({
        "operation_id": "op-1",
        "request_id": 1,
        "stdout": [],
        "stderr": [],
        "exit_code": 0,
        "error": null
    });
    let parsed_exec: PersistedExecResult =
        serde_json::from_value(legacy_exec).expect("legacy PersistedExecResult");
    assert!(parsed_exec.attestation.is_none());

    let legacy_cp = serde_json::json!({
        "tenant": "default",
        "sandbox": "sb-1",
        "checkpoint_id": "cp-1",
        "created_unix_ms": 100
    });
    let parsed_cp: CheckpointRecord =
        serde_json::from_value(legacy_cp).expect("legacy CheckpointRecord");
    assert!(parsed_cp.attestation.is_none());

    let legacy_node = serde_json::json!({
        "id": "node-1",
        "last_heartbeat_unix_ms": 100,
        "capacity_cpu": 4,
        "capacity_memory_mib": 4096
    });
    let parsed_node: PersistedNode =
        serde_json::from_value(legacy_node).expect("legacy PersistedNode");
    assert!(parsed_node.attestation_public_key.is_none());
}
