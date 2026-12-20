//! Dual-architecture Technology Compatibility Kit (TCK) for [`ControlRepository`].
//!
//! Runs the exact same behavioral contract across every control-plane
//! persistence backend (`SqliteStore`, `LsmStore`, `ControlStoreRepository<MemoryStore>`,
//! `ControlStoreRepository<FileStore>`, and opt-in `NormalizedPostgresStore`
//! when `MABOX_TEST_PG_DSN` is configured) to guarantee identical state-machine,
//! fencing, idempotency, binary exec, checkpoint/fork, lease, autopause,
//! restart-reconciliation, audit, and pruning semantics between local and cloud.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    CheckpointDeleteEvent, CheckpointRef, CheckpointStatus, ClonePrivateNetworkRequest,
    CommitBarrierRequest, ControlError, ControlRepository, ControlStoreRepository,
    CreateExchangeRequest, CreatePrivateNetworkRequest, CreateRequest, DesiredState,
    DisruptionPolicy, EmergencyCheckpointReport, ExchangeDurabilityMode, ExchangePackItem,
    ExchangePackPartition, ExchangePartitionScheme, ExchangeRangeQuery, ExecRequest, FileStore,
    GoldenSnapshotRef, IdempotencyKey, LsmStore, MemoryStore, NetworkAction, NetworkPolicy,
    NodeCommandKind, NodeEvent, NodeExecResult, NodeHeartbeatMetrics, NodeId, NodeLifecycleState,
    OperationKind, OperationPhase, PrivateMeshProtocol, PrivateNetworkL4Rule,
    PrivateNetworkPolicyMode, PrivateNetworkRuleAction, ReattachedSandbox, RebalanceConfig,
    RebalanceReason, ReleaseArtifacts, ReleaseCompatSpec, ReleaseImages, ReleaseManifest, Role,
    RolloutPhase, RolloutStatus, RolloutStrategy, SandboxKey, SandboxPolicy, SandboxStateWire,
    SchedulerStrategy, SealPackRequest, SloGuardrails, SqliteStore, StartRolloutRequest,
    TemplateBuildEvent, TemplateOciMetadata, TemplateRecord, TemplateSpec, TemplateStatus,
    VerifiedArtifactRef, generate_api_key, pause_rollout, promote_rollout, resume_rollout,
    start_rollout,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use serde_json::json;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = env::temp_dir().join(format!(
            "mabox-repo-tck-{prefix}-{}-{seq}-{nanos}",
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

fn sample_spec(hard_ttl: Option<Duration>, lease_ttl: Option<Duration>) -> SandboxSpec {
    SandboxSpec {
        image_ref: "/rootfs.ext4".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl,
        lease_ttl,
        renewal_window: Duration::from_secs(30),
    }
}

fn key(tenant: &str, sandbox: &str) -> SandboxKey {
    SandboxKey::new(tenant, SandboxId::new(sandbox).expect("valid id")).expect("valid key")
}

fn idem(raw: &str) -> IdempotencyKey {
    IdempotencyKey::new(raw).expect("valid idempotency key")
}

/// Runs the complete `ControlRepository` conformance suite against `repo`.
#[allow(clippy::too_many_lines)]
async fn run_repository_tck<R: ControlRepository>(repo: &R) {
    let backend = repo.backend_name();
    repo.check_ready()
        .await
        .unwrap_or_else(|e| panic!("[{backend}] check_ready failed: {e}"));

    // 1. Node heartbeat + capacity registration.
    let node_a = NodeId::new("tck-node-a").expect("node_a");
    let node_b = NodeId::new("tck-node-b").expect("node_b");
    repo.heartbeat(&node_a, 8, 8192, 1_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] heartbeat node_a: {e}"));
    repo.heartbeat(&node_b, 8, 8192, 1_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] heartbeat node_b: {e}"));

    // 2. Create with policy + idempotent replay + conflicting payload rejection.
    let sb1 = key("tenant-tck", "sb-primary");
    let mut policy1 = SandboxPolicy::default();
    policy1.autopause.enabled = true;
    policy1.autopause.idle_ttl_ms = 5_000;
    policy1.autopause.grace_period_ms = 0;
    let create_req = CreateRequest {
        key: sb1.clone(),
        spec: sample_spec(
            Some(Duration::from_secs(600)),
            Some(Duration::from_secs(120)),
        ),
        idempotency_key: idem("tck-create-1"),
        now_unix_ms: 1_000,
    };
    let op1 = repo
        .create_with_policy(&create_req, &policy1)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_with_policy: {e}"));
    assert!(!op1.replayed, "[{backend}] first create must not replay");
    assert_eq!(op1.sandbox.observed, SandboxState::Creating);
    assert_eq!(
        repo.active_sandbox_count("tenant-tck")
            .await
            .expect("active count"),
        1
    );

    let replay_op1 = repo
        .create_with_policy(&create_req, &policy1)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] idempotent create replay: {e}"));
    assert!(replay_op1.replayed, "[{backend}] duplicate key must replay");
    assert_eq!(replay_op1.operation_id, op1.operation_id);

    let mut conflicting_req = create_req.clone();
    conflicting_req.spec.memory_mib = 512;
    let conflict_err = repo
        .create_with_policy(&conflicting_req, &policy1)
        .await
        .expect_err("reusing idempotency key with different payload must fail");
    assert!(
        matches!(conflict_err, ControlError::IdempotencyConflict),
        "[{backend}] expected IdempotencyConflict, got {conflict_err:?}"
    );

    // 3. Assign node + revision conflict rejection + pending dispatch + stale fence rejection.
    let stale_rev_err = repo
        .assign_node(
            &sb1,
            &node_a,
            op1.sandbox.revision + 99,
            &idem("tck-assign-bad-rev"),
        )
        .await
        .expect_err("stale revision must be rejected");
    assert!(
        matches!(stale_rev_err, ControlError::RevisionConflict { .. }),
        "[{backend}] expected RevisionConflict, got {stale_rev_err:?}"
    );

    let start_cmd = repo
        .assign_node(&sb1, &node_a, op1.sandbox.revision, &idem("tck-assign-1"))
        .await
        .unwrap_or_else(|e| panic!("[{backend}] assign_node: {e}"));
    assert_eq!(start_cmd.kind, NodeCommandKind::Start);
    assert_eq!(start_cmd.fence_token, 1);

    let (pending_cmds, pending_execs) = repo
        .pending_dispatches(&node_a)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] pending_dispatches: {e}"));
    assert_eq!(pending_cmds.len(), 1, "[{backend}] 1 pending start command");
    assert_eq!(pending_execs.len(), 0);

    // Stale fence token must fail closed.
    let stale_event = NodeEvent {
        operation_id: start_cmd.operation_id.clone(),
        sandbox: sb1.sandbox.as_str().to_owned(),
        observed: SandboxStateWire::Running,
        generation: 1,
        fence_token: 0,
        checkpoint: None,
        error: None,
        attestation: None,
    };
    let fence_err = repo
        .apply_node_event(&sb1, &stale_event)
        .await
        .expect_err("stale fence token must fail");
    assert!(
        matches!(fence_err, ControlError::StaleFence { .. }),
        "[{backend}] expected StaleFence, got {fence_err:?}"
    );

    let running_event = NodeEvent {
        operation_id: start_cmd.operation_id.clone(),
        sandbox: sb1.sandbox.as_str().to_owned(),
        observed: SandboxStateWire::Running,
        generation: 1,
        fence_token: start_cmd.fence_token,
        checkpoint: None,
        error: None,
        attestation: None,
    };
    let running = repo
        .apply_node_event(&sb1, &running_event)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply Running event: {e}"));
    assert_eq!(running.observed, SandboxState::Running);
    assert_eq!(running.runtime_generation, 1);

    // 4. Durable Exec + binary stdout/stderr round-trip + operation lookup.
    let mut exec_env = BTreeMap::new();
    exec_env.insert("MODE".to_owned(), "tck".to_owned());
    let exec_req = ExecRequest {
        request_id: 77,
        program: "/bin/sh".to_owned(),
        args: vec!["-c".to_owned(), "printf '\\x00\\xffok'".to_owned()],
        cwd: Some("/workspace".to_owned()),
        env: exec_env,
        timeout_ms: Some(5_000),
    };
    let exec_op = repo
        .exec(&sb1, running.revision, &idem("tck-exec-1"), &exec_req)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] enqueue exec: {e}"));
    assert!(!exec_op.replayed);

    let (_, pending_execs) = repo
        .pending_dispatches(&node_a)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] pending execs: {e}"));
    assert_eq!(pending_execs.len(), 1);
    assert_eq!(pending_execs[0].request.operation_id, exec_op.operation_id);

    let binary_stdout = vec![0x00, 0xff, b'o', b'k'];
    let binary_stderr = vec![0xfe, 0x01];
    let exec_result_msg = NodeExecResult {
        operation_id: exec_op.operation_id.clone(),
        sandbox: sb1.sandbox.as_str().to_owned(),
        generation: running.runtime_generation,
        fence_token: running.fence_token,
        request_id: 77,
        stdout: binary_stdout.clone(),
        stderr: binary_stderr.clone(),
        exit_code: 0,
        error: None,
        attestation: None,
    };
    let committed_exec = repo
        .apply_node_exec_result(&sb1, &exec_result_msg)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply exec result: {e}"));
    assert_eq!(committed_exec.stdout, binary_stdout);
    assert_eq!(committed_exec.stderr, binary_stderr);
    assert_eq!(committed_exec.exit_code, Some(0));

    let (persisted_op, persisted_res) = repo
        .get_operation(&exec_op.operation_id)
        .await
        .expect("get_operation")
        .expect("operation exists");
    assert_eq!(persisted_op.phase, OperationPhase::Succeeded);
    let persisted_res = persisted_res.expect("exec result persisted");
    assert_eq!(persisted_res.stdout, binary_stdout);
    assert_eq!(persisted_res.stderr, binary_stderr);

    // 5. Pause with checkpoint -> Fork child sandbox -> Resume parent.
    let current = repo.get_public_sandbox(&sb1).await.expect("get sb1");
    let cp_ref = CheckpointRef {
        source_sandbox: sb1.sandbox.as_str().to_owned(),
        checkpoint_id: "cp-tck-1".to_owned(),
    };
    let pause_op = repo
        .request_node_command(
            &sb1,
            current.revision,
            &idem("tck-pause-1"),
            OperationKind::Pause,
            DesiredState::Paused,
            &NodeCommandKind::Snapshot {
                checkpoint_id: cp_ref.checkpoint_id.clone(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] request pause: {e}"));
    let paused = repo
        .apply_node_event(
            &sb1,
            &NodeEvent {
                operation_id: pause_op.operation_id.clone(),
                sandbox: sb1.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Paused,
                generation: current.runtime_generation,
                fence_token: current.fence_token,
                checkpoint: Some(cp_ref.clone()),
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply Paused event: {e}"));
    assert_eq!(paused.observed, SandboxState::Paused);
    assert_eq!(
        paused.checkpoint.as_ref().map(|c| c.checkpoint_id.as_str()),
        Some("cp-tck-1")
    );

    let sb_child = key("tenant-tck", "sb-fork-child");
    let fork_op = repo
        .fork(&sb1, &sb_child, &idem("tck-fork-1"), 2_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] fork: {e}"));
    assert_eq!(fork_op.sandbox.observed, SandboxState::Creating);
    let fork_assign = repo
        .assign_node(
            &sb_child,
            &node_b,
            fork_op.sandbox.revision,
            &idem("tck-fork-assign-1"),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] assign forked child: {e}"));
    assert!(
        matches!(fork_assign.kind, NodeCommandKind::Restore { .. }),
        "[{backend}] assigning forked child must emit Restore command, got {:?}",
        fork_assign.kind
    );

    // Resume parent sandbox back to Running.
    let resume_op = repo
        .request_node_command(
            &sb1,
            paused.revision,
            &idem("tck-resume-1"),
            OperationKind::Resume,
            DesiredState::Running,
            &NodeCommandKind::Resume,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] request resume: {e}"));
    let resumed = repo
        .apply_node_event(
            &sb1,
            &NodeEvent {
                operation_id: resume_op.operation_id.clone(),
                sandbox: sb1.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Running,
                generation: paused.runtime_generation,
                fence_token: paused.fence_token,
                checkpoint: Some(cp_ref),
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply resumed Running event: {e}"));
    assert_eq!(resumed.observed, SandboxState::Running);

    // 6. Lease renewal + autopause due detection + node restart reconciliation.
    let renewed = repo
        .renew_lease(&sb1, resumed.revision, 60_000, 3_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] renew_lease: {e}"));
    assert!(renewed.revision > resumed.revision);

    let due = repo
        .autopause_due_records(renewed.last_activity_unix_ms + 10_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] autopause_due_records: {e}"));
    assert!(
        due.iter().any(|r| r.key == sb1),
        "[{backend}] sb1 must be eligible for autopause after idle ttl"
    );

    let autopaused_ops = repo
        .reconcile_autopause(renewed.last_activity_unix_ms + 10_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] reconcile_autopause: {e}"));
    assert!(
        !autopaused_ops.is_empty(),
        "[{backend}] reconcile_autopause must emit pause operation"
    );

    // Create a short-TTL sandbox and verify reconcile_expired_leases reaps it.
    let sb_exp = key("tenant-tck", "sb-expiring");
    let exp_op = repo
        .create_with_policy(
            &CreateRequest {
                key: sb_exp.clone(),
                spec: sample_spec(Some(Duration::from_secs(40)), Some(Duration::from_secs(40))),
                idempotency_key: idem("tck-create-exp"),
                now_unix_ms: 1_000,
            },
            &SandboxPolicy::default(),
        )
        .await
        .expect("create expiring sandbox");
    let exp_cmd = repo
        .assign_node(
            &sb_exp,
            &node_b,
            exp_op.sandbox.revision,
            &idem("tck-assign-exp"),
        )
        .await
        .expect("assign expiring sandbox");
    let _ = repo
        .apply_node_event(
            &sb_exp,
            &NodeEvent {
                operation_id: exp_cmd.operation_id,
                sandbox: sb_exp.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Running,
                generation: 1,
                fence_token: exp_cmd.fence_token,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .await
        .expect("mark expiring running");
    let expired_ops = repo
        .reconcile_expired_leases(100_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] reconcile_expired_leases: {e}"));
    assert!(
        expired_ops.iter().any(|op| op.sandbox.key == sb_exp),
        "[{backend}] expired sandbox must be scheduled for destroy"
    );

    // Node restart reconciliation fails closed in-flight sandboxes/ops on node_a.
    let failed_count = repo
        .reconcile_node_restart(&node_a)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] reconcile_node_restart: {e}"));
    assert!(
        failed_count >= 1,
        "[{backend}] node_a restart must fail closed sb1"
    );

    // 7. Audit append + history pruning.
    let audit = repo
        .record_audit(
            "tenant-tck",
            "sb-primary",
            "tck.probe",
            "tck-runner",
            5_000,
            None,
            &json!({"backend": backend}),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] record_audit: {e}"));
    assert_eq!(audit.action, "tck.probe");
    let events = repo.audit_events().await.expect("audit_events");
    assert!(events.iter().any(|e| e.action == "tck.probe"));

    let pruned = repo
        .prune_history(Some(10_000), Some(10_000), 100)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] prune_history: {e}"));
    assert!(pruned.audit_events_deleted >= 1);

    // 8. Dynamic OCI template CRUD, pool-scoped atomic claim, build events, and fork_with_policy.
    let tmpl = TemplateRecord {
        tenant: "tenant-tck".to_owned(),
        template_id: "py-tck".to_owned(),
        alias: Some("python-tck".to_owned()),
        version: 1,
        status: TemplateStatus::Pending,
        active_build_id: None,
        active_version: None,
        next_build_version: 2,
        builds: Vec::new(),
        base_template_id: None,
        spec: TemplateSpec {
            base_image: "python:3.12-slim".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "pool-build".to_owned(),
            build_network_allowed_hosts: vec!["pypi.org".to_owned()],
            registry_auth_ref: None,
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        },
        resolved_oci_digest: None,
        rootfs_digest: None,
        erofs_digest: None,
        erofs_chunk_index_digest: None,
        canonical_rootfs_digest: None,
        artifacts_by_format: BTreeMap::new(),
        golden_snapshot: None,
        golden_snapshots_by_compat: BTreeMap::new(),
        golden_vcpu_count: None,
        golden_memory_mib: None,
        golden_tap_enabled: None,
        golden_gpu_compat: None,
        init_path: None,
        oci_metadata: TemplateOciMetadata::default(),
        cache_key: None,
        assigned_builder_node: None,
        build_logs: Vec::new(),
        error: None,
        created_unix_ms: 6_000,
        updated_unix_ms: 6_000,
    };
    let saved_tmpl = repo
        .upsert_template(&tmpl)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] upsert_template: {e}"));
    assert_eq!(saved_tmpl.status, TemplateStatus::Pending);

    // Alias lookup works.
    let by_alias = repo
        .get_template("tenant-tck", "python-tck")
        .await
        .unwrap_or_else(|e| panic!("[{backend}] get_template by alias: {e}"))
        .expect("template by alias");
    assert_eq!(by_alias.template_id, "py-tck");

    // Wrong pool must not claim the build.
    let wrong_pool = repo
        .claim_pending_template_builds("builder-other", "default", 4, 6_100)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] claim wrong pool: {e}"));
    assert_eq!(wrong_pool.len(), 0);

    // Matching pool claims atomically; a second worker gets empty.
    let claimed = repo
        .claim_pending_template_builds("builder-1", "pool-build", 4, 6_200)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] claim matching pool: {e}"));
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].template_id, "py-tck");
    let second_claim = repo
        .claim_pending_template_builds("builder-2", "pool-build", 4, 6_201)
        .await
        .expect("second claim");
    assert_eq!(
        second_claim.len(),
        0,
        "[{backend}] pending template build must not be double-claimed"
    );

    // Worker reports Ready.
    let mut oci_env = BTreeMap::new();
    oci_env.insert("PYTHONUNBUFFERED".to_owned(), "1".to_owned());
    let ready = repo
        .apply_template_build_event(&TemplateBuildEvent {
            tenant: "tenant-tck".to_owned(),
            template_id: "py-tck".to_owned(),
            version: 1,
            build_id: None,
            build_epoch: None,
            phase: None,
            node_id: "builder-1".to_owned(),
            status: TemplateStatus::Ready,
            resolved_oci_digest: Some("sha256:1234".to_owned()),
            rootfs_digest: Some("b".repeat(64)),
            erofs_digest: Some("e".repeat(64)),
            erofs_chunk_index_digest: Some("f".repeat(64)),
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: Some(GoldenSnapshotRef {
                source_sandbox: "tmpl-build-py-tck".to_owned(),
                checkpoint_id: "tmpl-py-tck-v1".to_owned(),
                working_set: None,
            }),
            compat_class_id: Some("compat-fc110-c3-v1".to_owned()),
            golden_vcpu_count: Some(1),
            golden_memory_mib: Some(512),
            golden_tap_enabled: Some(false),
            golden_gpu_compat: None,
            init_path: Some("/sbin/mabox-init".to_owned()),
            oci_metadata: Some(TemplateOciMetadata {
                env: oci_env,
                working_dir: Some("/app".to_owned()),
                ..TemplateOciMetadata::default()
            }),
            cache_key: Some("cache-key-1".to_owned()),
            logs: vec!["build complete".to_owned()],
            error: None,
            at_unix_ms: 6_500,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply_template_build_event: {e}"));
    assert_eq!(ready.status, TemplateStatus::Ready);
    assert_eq!(
        ready.rootfs_digest.as_deref(),
        Some("b".repeat(64).as_str())
    );
    assert_eq!(
        ready.effective_erofs_digest(),
        Some("e".repeat(64).as_str())
    );
    assert_eq!(
        ready.erofs_chunk_index_digest.as_deref(),
        Some("f".repeat(64).as_str())
    );

    let listed = repo
        .list_templates(Some("tenant-tck"))
        .await
        .unwrap_or_else(|e| panic!("[{backend}] list_templates: {e}"));
    assert_eq!(listed.len(), 1);

    // 8b. Incremental template baking from parent Ready template (`base_template_id`):
    //     lineage persistence, fail-closed validation, GC pin while active, and parent resolution.
    let mut bad_self = ready.clone();
    bad_self.status = TemplateStatus::Pending;
    bad_self.base_template_id = Some("py-tck".to_owned());
    bad_self.spec.base_template_id = Some("py-tck".to_owned());
    assert!(
        repo.upsert_template(&bad_self).await.is_err(),
        "[{backend}] self-referencing base_template_id must fail closed"
    );

    let mut bad_cross_tenant = ready.clone();
    "tenant-other".clone_into(&mut bad_cross_tenant.tenant);
    "py-child-steal".clone_into(&mut bad_cross_tenant.template_id);
    bad_cross_tenant.alias = None;
    bad_cross_tenant.status = TemplateStatus::Pending;
    bad_cross_tenant.base_template_id = Some("py-tck".to_owned());
    bad_cross_tenant.spec.base_template_id = Some("py-tck".to_owned());
    assert!(
        repo.upsert_template(&bad_cross_tenant).await.is_err(),
        "[{backend}] cross-tenant base_template_id must fail closed"
    );

    let mut bad_arch = ready.clone();
    "py-child-arm64".clone_into(&mut bad_arch.template_id);
    bad_arch.alias = None;
    bad_arch.status = TemplateStatus::Pending;
    bad_arch.base_template_id = Some("py-tck".to_owned());
    bad_arch.spec.base_template_id = Some("py-tck".to_owned());
    "arm64".clone_into(&mut bad_arch.spec.arch);
    assert!(
        repo.upsert_template(&bad_arch).await.is_err(),
        "[{backend}] mismatched arch base_template_id must fail closed"
    );

    let mut bad_iso = ready.clone();
    "py-child-iso".clone_into(&mut bad_iso.template_id);
    bad_iso.alias = None;
    bad_iso.status = TemplateStatus::Pending;
    bad_iso.base_template_id = Some("py-tck".to_owned());
    bad_iso.spec.base_template_id = Some("py-tck".to_owned());
    bad_iso.spec.isolation_class = Some(mabox_core::IsolationClass::UserKernel);
    assert!(
        repo.upsert_template(&bad_iso).await.is_err(),
        "[{backend}] mismatched IsolationClass base_template_id must fail closed"
    );

    // Valid incremental child referencing parent via its alias `python-tck`.
    let child_tmpl = TemplateRecord {
        tenant: "tenant-tck".to_owned(),
        template_id: "py-tck-inc".to_owned(),
        alias: None,
        version: 1,
        status: TemplateStatus::Pending,
        active_build_id: None,
        active_version: None,
        next_build_version: 2,
        builds: Vec::new(),
        base_template_id: Some("python-tck".to_owned()),
        spec: TemplateSpec {
            base_image: String::new(),
            base_template_id: Some("python-tck".to_owned()),
            isolation_class: None,
            steps: vec![mabox_control::TemplateBuildStep::Run {
                cmd: "echo delta".to_owned(),
                cwd: None,
                env: BTreeMap::new(),
            }],
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "pool-build".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        },
        resolved_oci_digest: None,
        rootfs_digest: None,
        erofs_digest: None,
        erofs_chunk_index_digest: None,
        canonical_rootfs_digest: None,
        artifacts_by_format: BTreeMap::new(),
        golden_snapshot: None,
        golden_snapshots_by_compat: BTreeMap::new(),
        golden_vcpu_count: None,
        golden_memory_mib: None,
        golden_tap_enabled: None,
        golden_gpu_compat: None,
        init_path: None,
        oci_metadata: TemplateOciMetadata::default(),
        cache_key: None,
        assigned_builder_node: None,
        build_logs: Vec::new(),
        error: None,
        created_unix_ms: 6_400,
        updated_unix_ms: 6_400,
    };
    let saved_child = repo
        .upsert_template(&child_tmpl)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] upsert incremental child: {e}"));
    assert_eq!(
        saved_child.base_template_id.as_deref(),
        Some("py-tck"),
        "[{backend}] parent alias must resolve to canonical template_id"
    );
    assert!(
        saved_child.spec.base_image.starts_with("cas://"),
        "[{backend}] omitted base_image must default from parent CAS rootfs"
    );

    // Non-Ready parent (`py-tck-inc` is Pending) must fail closed as a parent.
    let mut grandchild_too_early = child_tmpl.clone();
    "py-tck-grandchild".clone_into(&mut grandchild_too_early.template_id);
    grandchild_too_early.base_template_id = Some("py-tck-inc".to_owned());
    grandchild_too_early.spec.base_template_id = Some("py-tck-inc".to_owned());
    assert!(
        repo.upsert_template(&grandchild_too_early).await.is_err(),
        "[{backend}] Pending parent must be rejected fail-closed"
    );

    // Parent template MUST be GC-pinned against deletion while incremental child is Pending.
    assert!(
        repo.delete_template("tenant-tck", "py-tck").await.is_err(),
        "[{backend}] parent template must remain pinned while incremental child is Pending"
    );

    // Claim incremental build -> dispatch must include resolved parent artifacts.
    let claimed_inc = repo
        .claim_pending_template_builds("builder-inc", "pool-build", 4, 6_500)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] claim incremental build: {e}"));
    assert_eq!(claimed_inc.len(), 1);
    assert_eq!(claimed_inc[0].template_id, "py-tck-inc");
    let resolved_parent = claimed_inc[0]
        .parent
        .as_ref()
        .expect("claimed incremental build must carry ResolvedParentTemplate");
    assert_eq!(resolved_parent.template_id, "py-tck");
    assert_eq!(resolved_parent.rootfs_digest, ready.rootfs_digest);
    assert_eq!(resolved_parent.golden_snapshot, ready.golden_snapshot);

    // Parent template MUST remain pinned while incremental child is Building.
    assert!(
        repo.delete_template("tenant-tck", "py-tck").await.is_err(),
        "[{backend}] parent template must remain pinned while incremental child is Building"
    );

    // Complete incremental child -> Ready; verify lineage persisted & cycle rejection.
    let ready_child = repo
        .apply_template_build_event(&TemplateBuildEvent {
            tenant: "tenant-tck".to_owned(),
            template_id: "py-tck-inc".to_owned(),
            version: 1,
            build_id: None,
            build_epoch: None,
            phase: None,
            node_id: "builder-inc".to_owned(),
            status: TemplateStatus::Ready,
            resolved_oci_digest: ready.resolved_oci_digest.clone(),
            rootfs_digest: ready.rootfs_digest.clone(),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: Some(GoldenSnapshotRef {
                source_sandbox: "tmpl-tck-inc-v1".to_owned(),
                checkpoint_id: "golden-v1".to_owned(),
                working_set: None,
            }),
            compat_class_id: None,
            golden_vcpu_count: Some(1),
            golden_memory_mib: Some(512),
            golden_tap_enabled: Some(false),
            golden_gpu_compat: None,
            init_path: Some("/sbin/mabox-init".to_owned()),
            oci_metadata: None,
            cache_key: Some("inc-cache-key".to_owned()),
            logs: vec!["incremental build ok".to_owned()],
            error: None,
            at_unix_ms: 6_600,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] complete incremental child: {e}"));
    assert_eq!(ready_child.status, TemplateStatus::Ready);
    assert_eq!(ready_child.base_template_id.as_deref(), Some("py-tck"));

    // Multi-hop cycle (`py-tck` -> `py-tck-inc` -> `py-tck`) must be rejected.
    let mut cycle_parent = ready.clone();
    cycle_parent.version = 2;
    cycle_parent.status = TemplateStatus::Pending;
    cycle_parent.base_template_id = Some("py-tck-inc".to_owned());
    cycle_parent.spec.base_template_id = Some("py-tck-inc".to_owned());
    assert!(
        repo.upsert_template(&cycle_parent).await.is_err(),
        "[{backend}] lineage cycle must fail closed"
    );

    let _ = repo
        .delete_template("tenant-tck", "py-tck-inc")
        .await
        .unwrap_or_else(|e| panic!("[{backend}] delete incremental child: {e}"));

    // 8b. ADR-024 two-phase template builds: zero-downtime rebuild, Publishing
    // non-cancellability, orphan TTL & worker lease reaping across all backends.
    let (tmpl_2p, build_v2) = repo
        .create_template_build(
            &mabox_control::CreateTemplateBuildInput {
                tenant: "tenant-tck".to_owned(),
                template_id: "py-tck".to_owned(),
                alias: None,
                spec: TemplateSpec {
                    base_image: "python:3.13-slim".to_owned(),
                    base_template_id: None,
                    isolation_class: None,
                    steps: Vec::new(),
                    vcpu_count: 1,
                    memory_mib: 512,
                    disk_size_mib: None,
                    arch: "amd64".to_owned(),
                    pool: "pool-build".to_owned(),
                    build_network_allowed_hosts: Vec::new(),
                    registry_auth_ref: None,
                    bake_snapshot: false,
                    profile: None,
                    harness: None,
                    auto_prewarm: false,
                    prewarm_replicas: None,
                    gpu_count: 0,
                    dockerfile: None,
                },
                engine: mabox_core::fsm::template_build::PureBuildEngine::NativeSteps,
                auto_start: false,
                orphan_ttl_ms: Some(500),
                build_id: Some("tck-bld-v2".to_owned()),
            },
            6_700,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_template_build v2: {e}"));
    assert_eq!(tmpl_2p.status, TemplateStatus::Ready);
    assert_eq!(tmpl_2p.version, 1);
    assert_eq!(
        build_v2.phase,
        mabox_core::fsm::template_build::PureTemplateBuildPhase::Waiting
    );
    // Orphan Waiting build reaped after TTL -> Cancelled without touching live v1!
    let reaped_v2 = repo
        .reap_expired_template_builds(7_300)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] reap_expired_template_builds: {e}"));
    assert_eq!(
        reaped_v2.len(),
        1,
        "[{backend}] expected 1 reaped orphan build"
    );
    assert_eq!(
        reaped_v2[0].phase,
        mabox_core::fsm::template_build::PureTemplateBuildPhase::Cancelled
    );

    // Allocate v3, start -> claim -> Publishing (cancel rejected!) -> Ready atomic cutover.
    let (_, build_v3) = repo
        .create_template_build(
            &mabox_control::CreateTemplateBuildInput {
                tenant: "tenant-tck".to_owned(),
                template_id: "py-tck".to_owned(),
                alias: None,
                spec: TemplateSpec {
                    base_image: "python:3.13-slim".to_owned(),
                    base_template_id: None,
                    isolation_class: None,
                    steps: Vec::new(),
                    vcpu_count: 1,
                    memory_mib: 512,
                    disk_size_mib: None,
                    arch: "amd64".to_owned(),
                    pool: "pool-build".to_owned(),
                    build_network_allowed_hosts: Vec::new(),
                    registry_auth_ref: None,
                    bake_snapshot: false,
                    profile: None,
                    harness: None,
                    auto_prewarm: false,
                    prewarm_replicas: None,
                    gpu_count: 0,
                    dockerfile: None,
                },
                engine: mabox_core::fsm::template_build::PureBuildEngine::NativeSteps,
                auto_start: false,
                orphan_ttl_ms: Some(5_000),
                build_id: Some("tck-bld-v3".to_owned()),
            },
            7_400,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_template_build v3: {e}"));
    assert_eq!(build_v3.version, 3);
    let (_, started_v3) = repo
        .start_template_build("tenant-tck", "py-tck", "tck-bld-v3", 7_450)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] start_template_build v3: {e}"));
    assert_eq!(
        started_v3.phase,
        mabox_core::fsm::template_build::PureTemplateBuildPhase::Queued
    );
    let claimed_v3 = repo
        .claim_pending_template_builds("builder-v3", "pool-build", 4, 7_500)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] claim v3: {e}"));
    assert_eq!(claimed_v3.len(), 1);
    assert_eq!(claimed_v3[0].build_id.as_deref(), Some("tck-bld-v3"));
    assert_eq!(claimed_v3[0].build_epoch, 1);

    let _ = repo
        .apply_template_build_event(&TemplateBuildEvent {
            tenant: "tenant-tck".to_owned(),
            template_id: "py-tck".to_owned(),
            version: 3,
            build_id: Some("tck-bld-v3".to_owned()),
            build_epoch: Some(1),
            phase: Some(mabox_core::fsm::template_build::PureTemplateBuildPhase::Publishing),
            node_id: "builder-v3".to_owned(),
            status: TemplateStatus::Building,
            resolved_oci_digest: None,
            rootfs_digest: Some("c".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: None,
            at_unix_ms: 7_550,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] publishing v3: {e}"));
    assert!(
        repo.cancel_template_build("tenant-tck", "py-tck", "tck-bld-v3", None, 7_560)
            .await
            .is_err(),
        "[{backend}] cancel during Publishing must fail closed"
    );
    let promoted = repo
        .apply_template_build_event(&TemplateBuildEvent {
            tenant: "tenant-tck".to_owned(),
            template_id: "py-tck".to_owned(),
            version: 3,
            build_id: Some("tck-bld-v3".to_owned()),
            build_epoch: Some(1),
            phase: Some(mabox_core::fsm::template_build::PureTemplateBuildPhase::Ready),
            node_id: "builder-v3".to_owned(),
            status: TemplateStatus::Ready,
            resolved_oci_digest: None,
            rootfs_digest: Some("c".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: None,
            at_unix_ms: 7_600,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] promote v3: {e}"));
    assert_eq!(promoted.status, TemplateStatus::Ready);
    assert_eq!(promoted.version, 3);
    assert_eq!(promoted.active_version, Some(3));
    assert_eq!(promoted.active_build_id.as_deref(), Some("tck-bld-v3"));
    assert_eq!(
        promoted.rootfs_digest.as_deref(),
        Some("c".repeat(64).as_str())
    );

    // fork_with_policy decouples child policy from parent sandbox.
    let override_policy = SandboxPolicy {
        network: NetworkPolicy {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec!["api.example.com".to_owned()],
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };
    let sb_child_override = key("tenant-tck", "sb-fork-override");
    let fork_override_op = repo
        .fork_with_policy(
            &sb1,
            &sb_child_override,
            &idem("tck-fork-override-1"),
            7_000,
            Some(&override_policy),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] fork_with_policy: {e}"));
    assert_eq!(
        fork_override_op.sandbox.policy.network.allowed_hosts,
        vec!["api.example.com".to_owned()]
    );

    let deleted_tmpl = repo
        .delete_template("tenant-tck", "py-tck")
        .await
        .unwrap_or_else(|e| panic!("[{backend}] delete_template: {e}"));
    assert!(deleted_tmpl.is_some());
    assert!(
        repo.get_template("tenant-tck", "py-tck")
            .await
            .expect("get after delete")
            .is_none()
    );

    // 9. Durable checkpoint history index, historical restore/fork by checkpoint_id,
    // fail-closed pin safety, and worker deletion completion + audit event.
    let sb_snap = key("tenant-tck", "sb-snap-history");
    let snap_created = repo
        .create_with_policy(
            &CreateRequest {
                key: sb_snap.clone(),
                spec: sample_spec(None, None),
                idempotency_key: idem("tck-snap-create"),
                now_unix_ms: 8_000,
            },
            &SandboxPolicy::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create sb-snap: {e}"));
    let snap_assign = repo
        .assign_node(
            &sb_snap,
            &node_b,
            snap_created.sandbox.revision,
            &idem("tck-snap-assign"),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] assign sb-snap: {e}"));
    let snap_run = repo
        .apply_node_event(
            &sb_snap,
            &NodeEvent {
                operation_id: snap_assign.operation_id,
                sandbox: sb_snap.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Running,
                generation: snap_assign.generation,
                fence_token: snap_assign.fence_token,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] sb-snap running: {e}"));

    // Commit cp-hist-1 -> resume -> commit cp-hist-2.
    let first_cp = CheckpointRef {
        source_sandbox: sb_snap.sandbox.as_str().to_owned(),
        checkpoint_id: "cp-hist-1".to_owned(),
    };
    let p1 = repo
        .request_node_command(
            &sb_snap,
            snap_run.revision,
            &idem("tck-snap-pause-1"),
            OperationKind::Pause,
            DesiredState::Paused,
            &NodeCommandKind::Snapshot {
                checkpoint_id: first_cp.checkpoint_id.clone(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] pause cp-hist-1: {e}"));
    let p1_done = repo
        .apply_node_event(
            &sb_snap,
            &NodeEvent {
                operation_id: p1.operation_id,
                sandbox: sb_snap.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Paused,
                generation: snap_run.runtime_generation,
                fence_token: snap_run.fence_token,
                checkpoint: Some(first_cp.clone()),
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] paused cp-hist-1: {e}"));
    let r1 = repo
        .request_node_command(
            &sb_snap,
            p1_done.revision,
            &idem("tck-snap-resume-1"),
            OperationKind::Resume,
            DesiredState::Running,
            &NodeCommandKind::Resume,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] resume after cp-hist-1: {e}"));
    let r1_done = repo
        .apply_node_event(
            &sb_snap,
            &NodeEvent {
                operation_id: r1.operation_id,
                sandbox: sb_snap.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Running,
                generation: p1_done.runtime_generation,
                fence_token: p1_done.fence_token,
                checkpoint: Some(first_cp.clone()),
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] resumed after cp-hist-1: {e}"));

    let second_cp = CheckpointRef {
        source_sandbox: sb_snap.sandbox.as_str().to_owned(),
        checkpoint_id: "cp-hist-2".to_owned(),
    };
    let p2 = repo
        .request_node_command(
            &sb_snap,
            r1_done.revision,
            &idem("tck-snap-pause-2"),
            OperationKind::Pause,
            DesiredState::Paused,
            &NodeCommandKind::Snapshot {
                checkpoint_id: second_cp.checkpoint_id.clone(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] pause cp-hist-2: {e}"));
    let p2_done = repo
        .apply_node_event(
            &sb_snap,
            &NodeEvent {
                operation_id: p2.operation_id,
                sandbox: sb_snap.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Paused,
                generation: r1_done.runtime_generation,
                fence_token: r1_done.fence_token,
                checkpoint: Some(second_cp.clone()),
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] paused cp-hist-2: {e}"));

    let history = repo
        .list_checkpoints(Some("tenant-tck"), Some("sb-snap-history"))
        .await
        .unwrap_or_else(|e| panic!("[{backend}] list_checkpoints: {e}"));
    assert_eq!(history.len(), 2, "[{backend}] must retain both checkpoints");
    assert!(history.iter().any(|c| c.checkpoint_id == "cp-hist-1"));
    assert!(history.iter().any(|c| c.checkpoint_id == "cp-hist-2"));

    // Historical fork targeting cp-hist-1 while sandbox latest is cp-hist-2.
    let sb_hist_fork = key("tenant-tck", "sb-snap-fork-hist1");
    let hist_fork_op = repo
        .fork_from_checkpoint(
            &sb_snap,
            &sb_hist_fork,
            &idem("tck-hist-fork-1"),
            8_500,
            None,
            Some("cp-hist-1"),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] fork_from_checkpoint: {e}"));
    assert_eq!(
        hist_fork_op
            .sandbox
            .checkpoint
            .as_ref()
            .map(|c| c.checkpoint_id.as_str()),
        Some("cp-hist-1"),
        "[{backend}] fork_from_checkpoint must pin child to historical cp-hist-1"
    );

    // Pin safety: cp-hist-1 is pinned by sb_hist_fork, cp-hist-2 is pinned by sb_snap -> both rejected!
    assert!(
        repo.request_delete_checkpoint("tenant-tck", "sb-snap-history", "cp-hist-1", 8_600)
            .await
            .is_err(),
        "[{backend}] deleting cp-hist-1 pinned by active fork child must fail closed"
    );
    assert!(
        repo.request_delete_checkpoint("tenant-tck", "sb-snap-history", "cp-hist-2", 8_600)
            .await
            .is_err(),
        "[{backend}] deleting cp-hist-2 pinned by active parent sandbox must fail closed"
    );

    // Historical restore: roll sb_snap back from cp-hist-2 to cp-hist-1!
    let rollback_cmd = repo
        .restore_checkpoint(
            &sb_snap,
            &node_b,
            p2_done.revision,
            &idem("tck-hist-restore-1"),
            Some("cp-hist-1"),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] restore_checkpoint: {e}"));
    assert!(
        matches!(
            &rollback_cmd.kind,
            NodeCommandKind::Restore { checkpoint }
                if checkpoint.source_sandbox == "sb-snap-history"
                    && checkpoint.checkpoint_id == "cp-hist-1"
        ),
        "[{backend}] restore_checkpoint must emit Restore targeting cp-hist-1, got {:?}",
        rollback_cmd.kind
    );
    let _rolled_back = repo
        .apply_node_event(
            &sb_snap,
            &NodeEvent {
                operation_id: rollback_cmd.operation_id,
                sandbox: sb_snap.sandbox.as_str().to_owned(),
                observed: SandboxStateWire::Running,
                generation: rollback_cmd.generation,
                fence_token: rollback_cmd.fence_token,
                checkpoint: Some(first_cp),
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] rolled back Running event: {e}"));

    // Now cp-hist-2 is unpinned -> mark Deleting, verify restore/fork reject Deleting, dispatch & finalize!
    let deleting = repo
        .request_delete_checkpoint("tenant-tck", "sb-snap-history", "cp-hist-2", 8_700)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] request_delete_checkpoint cp-hist-2: {e}"));
    assert_eq!(deleting.status, CheckpointStatus::Deleting);

    assert!(
        repo.fork_from_checkpoint(
            &sb_snap,
            &key("tenant-tck", "sb-snap-fork-deleting"),
            &idem("tck-fork-deleting"),
            8_750,
            None,
            Some("cp-hist-2"),
        )
        .await
        .is_err(),
        "[{backend}] forking a Deleting checkpoint must be rejected"
    );

    let pending_deletes = repo
        .pending_checkpoint_deletes("default", 16)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] pending_checkpoint_deletes: {e}"));
    assert!(
        pending_deletes
            .iter()
            .any(|d| d.source_sandbox == "sb-snap-history" && d.checkpoint_id == "cp-hist-2"),
        "[{backend}] pending_checkpoint_deletes must contain cp-hist-2"
    );

    // Stale/forged delete-failure events targeting an Active checkpoint MUST be rejected
    // by `mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_event`.
    assert!(
        matches!(
            repo.apply_checkpoint_delete_event(&CheckpointDeleteEvent {
                tenant: "tenant-tck".to_owned(),
                source_sandbox: "sb-snap-history".to_owned(),
                checkpoint_id: "cp-hist-1".to_owned(),
                node_id: node_b.as_str().to_owned(),
                deleted: false,
                gc_deleted_blobs: None,
                error: Some("stale delete failure".to_owned()),
                at_unix_ms: 8_750,
            })
            .await,
            Err(ControlError::InvalidNodeState(_))
        ),
        "[{backend}] deleted=false on Active checkpoint must be rejected"
    );

    // Transient delete failure on a Deleting checkpoint records the error while keeping
    // the monotonic Deleting tombstone so deletion can retry safely.
    let retryable = repo
        .apply_checkpoint_delete_event(&CheckpointDeleteEvent {
            tenant: "tenant-tck".to_owned(),
            source_sandbox: "sb-snap-history".to_owned(),
            checkpoint_id: "cp-hist-2".to_owned(),
            node_id: node_b.as_str().to_owned(),
            deleted: false,
            gc_deleted_blobs: None,
            error: Some("transient object store 503".to_owned()),
            at_unix_ms: 8_780,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] transient delete failure: {e}"))
        .expect("deleting record still present");
    assert_eq!(retryable.status, CheckpointStatus::Deleting);
    assert_eq!(
        retryable.error.as_deref(),
        Some("transient object store 503")
    );

    let finalized = repo
        .apply_checkpoint_delete_event(&CheckpointDeleteEvent {
            tenant: "tenant-tck".to_owned(),
            source_sandbox: "sb-snap-history".to_owned(),
            checkpoint_id: "cp-hist-2".to_owned(),
            node_id: node_b.as_str().to_owned(),
            deleted: true,
            gc_deleted_blobs: Some(3),
            error: None,
            at_unix_ms: 8_800,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply_checkpoint_delete_event: {e}"));
    assert_eq!(
        finalized.as_ref().and_then(|c| c.deleted_unix_ms),
        Some(8_800),
        "[{backend}] deleted=true must return the finalized record with deleted_unix_ms"
    );
    assert!(
        repo.get_checkpoint("tenant-tck", "sb-snap-history", "cp-hist-2")
            .await
            .expect("get deleted cp")
            .is_none(),
        "[{backend}] deleted checkpoint must be absent"
    );
    let post_events = repo.audit_events().await.expect("post audit events");
    assert!(
        post_events.iter().any(|e| e.action == "checkpoint.deleted"),
        "[{backend}] finalized checkpoint delete must append checkpoint.deleted audit event"
    );

    // 10. Per-sandbox writable rootfs disk sizing persists across repository backends.
    let sb_disk = key("tenant-tck", "sb-disk-1");
    let disk_policy = SandboxPolicy {
        disk_size_mib: Some(2048),
        ..SandboxPolicy::default()
    };
    let sb_disk_created = repo
        .create_with_policy(
            &CreateRequest {
                key: sb_disk,
                spec: sample_spec(None, None),
                idempotency_key: idem("tck-disk-sb-create"),
                now_unix_ms: 9_100,
            },
            &disk_policy,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create sb-disk-1: {e}"));
    assert_eq!(sb_disk_created.sandbox.policy.disk_size_mib, Some(2048));

    // 11. Multi-tenant scoped API keys CRUD, duplicate rejection, tenant filtering,
    // revocation, and audit trail parity across all repositories.
    let (key_acme, _tok_acme) = generate_api_key(
        "tck-key-acme",
        "tenant-tck",
        Role::Tenant,
        "TCK tenant key".to_owned(),
        10_000,
        Some(99_999_999),
    )
    .expect("generate acme key");
    let (key_beta, _tok_beta) = generate_api_key(
        "tck-key-beta",
        "tenant-beta",
        Role::Builder,
        "TCK builder key".to_owned(),
        10_050,
        None,
    )
    .expect("generate beta key");

    let saved_acme = repo
        .create_api_key(&key_acme)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_api_key acme: {e}"));
    assert_eq!(saved_acme.key_id, "tck-key-acme");
    assert_eq!(saved_acme.role, Role::Tenant);
    assert!(!saved_acme.revoked);

    // Duplicate key_id must fail closed.
    assert!(
        repo.create_api_key(&key_acme).await.is_err(),
        "[{backend}] duplicate API key_id must be rejected"
    );

    repo.create_api_key(&key_beta)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_api_key beta: {e}"));

    let fetched_acme = repo
        .get_api_key("tck-key-acme")
        .await
        .unwrap_or_else(|e| panic!("[{backend}] get_api_key: {e}"))
        .expect("acme key exists");
    assert_eq!(fetched_acme.key_hash, key_acme.key_hash);

    let acme_only = repo
        .list_api_keys(Some("tenant-tck"))
        .await
        .unwrap_or_else(|e| panic!("[{backend}] list_api_keys filtered: {e}"));
    assert_eq!(acme_only.len(), 1);
    assert_eq!(acme_only[0].key_id, "tck-key-acme");

    let all_keys = repo
        .list_api_keys(None)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] list_api_keys all: {e}"));
    assert_eq!(all_keys.len(), 2);

    let revoked = repo
        .revoke_api_key("tck-key-acme", 10_200)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] revoke_api_key: {e}"))
        .expect("revoked key");
    assert!(revoked.revoked);
    assert!(
        repo.get_api_key("tck-key-acme")
            .await
            .expect("get after revoke")
            .is_none(),
        "[{backend}] revoked key must be removed from active store"
    );

    let key_audits = repo.audit_events().await.expect("key audits");
    assert!(
        key_audits.iter().any(|e| e.action == "api_key.created"),
        "[{backend}] create_api_key must append api_key.created audit event"
    );
    assert!(
        key_audits.iter().any(|e| e.action == "api_key.revoked"),
        "[{backend}] revoke_api_key must append api_key.revoked audit event"
    );

    // 12. Native Node Lifecycle FSM, compatibility-class scheduling, coordinated
    // drain respecting DisruptionPolicy + deadline, and fenced emergency checkpoints (ADR-012).
    let drain_src = NodeId::new("node-drain-src").expect("drain src");
    let drain_dst = NodeId::new("node-drain-dst").expect("drain dst");
    let compat_v1 = "compat-fc110-c3-v1".to_owned();
    let compat_v2 = "compat-fc111-c3-v2".to_owned();

    repo.heartbeat_with_metrics(
        &drain_src,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            host_memory_used_pct: 20,
            host_cpu_used_pct: 0,
            preempting: false,
            pool: "release-pool".to_owned(),
            active_ingress_sandboxes: vec!["sb-drain-live".to_owned()],
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            peer_advertise_addr: None,
            release_id: "rel-v1".to_owned(),
            agent_version: "0.1.0-v1".to_owned(),
            supported_compat_classes: vec![compat_v1.clone()],
            reattach_capable: true,
            ..NodeHeartbeatMetrics::default()
        },
        10_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] hb drain_src: {e}"));

    repo.heartbeat_with_metrics(
        &drain_dst,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            host_memory_used_pct: 10,
            host_cpu_used_pct: 0,
            preempting: false,
            pool: "release-pool".to_owned(),
            active_ingress_sandboxes: Vec::new(),
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            peer_advertise_addr: None,
            release_id: "rel-v2".to_owned(),
            agent_version: "0.1.0-v2".to_owned(),
            supported_compat_classes: vec![compat_v1.clone(), compat_v2.clone()],
            reattach_capable: true,
            ..NodeHeartbeatMetrics::default()
        },
        10_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] hb drain_dst: {e}"));

    // Compatibility-class scheduler picks only nodes supporting compat_v2 (drain_dst),
    // and fails closed (None) for an unsupported compatibility class.
    let state_compat = repo.load_state().await.expect("load state compat");
    let picked_v2 = state_compat
        .select_node_for_spec_with_strategy_in_pool_and_compat(
            1,
            256,
            10_000,
            60_000,
            SchedulerStrategy::LeastLoaded,
            Some("release-pool"),
            Some(&compat_v2),
        )
        .expect("v2 compat node must be selected");
    assert_eq!(
        picked_v2.id.as_str(),
        drain_dst.as_str(),
        "[{backend}] must schedule compat_v2 onto drain_dst"
    );
    assert!(
        state_compat
            .select_node_for_spec_with_strategy_in_pool_and_compat(
                1,
                256,
                10_000,
                60_000,
                SchedulerStrategy::LeastLoaded,
                Some("release-pool"),
                Some("compat-nonexistent"),
            )
            .is_none(),
        "[{backend}] unsupported compat class must fail closed"
    );

    // Cordon drain_src -> unschedulable; Uncordon -> Active again.
    let cordoned = repo
        .set_node_lifecycle_state(
            &drain_src,
            NodeLifecycleState::Cordoned,
            Some("upgrade-prep".to_owned()),
            None,
            10_050,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] cordon drain_src: {e}"));
    assert_eq!(cordoned.lifecycle_state, NodeLifecycleState::Cordoned);
    assert!(!cordoned.schedulable);
    assert_eq!(cordoned.release_id, "rel-v1");
    assert!(cordoned.reattach_capable);

    let uncordoned = repo
        .set_node_lifecycle_state(&drain_src, NodeLifecycleState::Active, None, None, 10_060)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] uncordon drain_src: {e}"));
    assert_eq!(uncordoned.lifecycle_state, NodeLifecycleState::Active);
    assert!(uncordoned.schedulable);

    // Place 2 running sandboxes on drain_src:
    //  - sb-drain-idle (MigrateWhenIdle, no active ingress)
    //  - sb-drain-live (MigrateWhenIdle, HAS active ingress -> deferred until deadline!)
    let sb_drain_idle = key("tenant-tck", "sb-drain-idle");
    let sb_drain_live = key("tenant-tck", "sb-drain-live");
    for (sb_key, idem_prefix) in [
        (&sb_drain_idle, "tck-drain-idle"),
        (&sb_drain_live, "tck-drain-live"),
    ] {
        let mut policy = SandboxPolicy {
            pool: "release-pool".to_owned(),
            disruption: DisruptionPolicy::MigrateWhenIdle,
            required_compat_class: Some(compat_v1.clone()),
            ..SandboxPolicy::default()
        };
        policy.ensure_secret_placeholders();
        let created = repo
            .create_with_policy(
                &CreateRequest {
                    key: sb_key.clone(),
                    spec: sample_spec(None, None),
                    idempotency_key: idem(&format!("{idem_prefix}-create")),
                    now_unix_ms: 10_100,
                },
                &policy,
            )
            .await
            .unwrap_or_else(|e| panic!("[{backend}] create {idem_prefix}: {e}"));
        let assigned = repo
            .assign_node(
                sb_key,
                &drain_src,
                created.sandbox.revision,
                &idem(&format!("{idem_prefix}-assign")),
            )
            .await
            .unwrap_or_else(|e| panic!("[{backend}] assign {idem_prefix}: {e}"));
        let _ = repo
            .apply_node_event(
                sb_key,
                &NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: sb_key.sandbox.as_str().to_owned(),
                    observed: SandboxStateWire::Running,
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .await
            .unwrap_or_else(|e| panic!("[{backend}] running {idem_prefix}: {e}"));
    }

    // Mark drain_src Draining with deadline = 20_000.
    let draining = repo
        .set_node_lifecycle_state(
            &drain_src,
            NodeLifecycleState::Draining,
            Some("rollout-rel-v2".to_owned()),
            Some(20_000),
            10_200,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] drain drain_src: {e}"));
    assert_eq!(draining.lifecycle_state, NodeLifecycleState::Draining);
    assert_eq!(draining.drain_deadline_unix_ms, Some(20_000));

    // Before deadline (t = 11_000): ONLY idle sandbox is planned; live ingress sandbox is spared!
    let state_before_deadline = repo.load_state().await.expect("state before deadline");
    let plans_before = state_before_deadline.plan_rebalance(&RebalanceConfig {
        now_unix_ms: 11_000,
        max_migrations: 8,
        ..RebalanceConfig::default()
    });
    assert_eq!(
        plans_before.len(),
        1,
        "[{backend}] before drain deadline, only idle sandbox should be planned"
    );
    assert_eq!(plans_before[0].migration.sandbox, "sb-drain-idle");
    assert_eq!(plans_before[0].migration.target_node, drain_dst.as_str());
    assert_eq!(plans_before[0].reason, RebalanceReason::Draining);

    // Past deadline (t = 25_000): both idle AND active-ingress sandboxes are planned!
    let plans_after = state_before_deadline.plan_rebalance(&RebalanceConfig {
        now_unix_ms: 25_000,
        max_migrations: 8,
        ..RebalanceConfig::default()
    });
    assert_eq!(
        plans_after.len(),
        2,
        "[{backend}] past drain deadline, active-ingress MigrateWhenIdle sandbox must also migrate"
    );

    // Emergency preemption checkpoint: stale fence fails closed, valid fence commits!
    let live_before = repo
        .get_public_sandbox(&sb_drain_live)
        .await
        .expect("get live");
    let stale_err = repo
        .apply_emergency_checkpoint(&EmergencyCheckpointReport {
            tenant: "tenant-tck".to_owned(),
            sandbox: "sb-drain-live".to_owned(),
            node_id: drain_src.as_str().to_owned(),
            generation: live_before.runtime_generation,
            fence_token: live_before.fence_token.saturating_add(99),
            checkpoint: CheckpointRef {
                source_sandbox: "sb-drain-live".to_owned(),
                checkpoint_id: "emergency-stale".to_owned(),
            },
            compat_class_id: Some(compat_v1.clone()),
            local_only_peer_handoff: false,
            at_unix_ms: 11_500,
        })
        .await;
    assert!(
        matches!(stale_err, Err(ControlError::StaleFence { .. })),
        "[{backend}] emergency checkpoint with stale fence must fail closed, got {stale_err:?}"
    );

    let emergency_committed = repo
        .apply_emergency_checkpoint(&EmergencyCheckpointReport {
            tenant: "tenant-tck".to_owned(),
            sandbox: "sb-drain-live".to_owned(),
            node_id: drain_src.as_str().to_owned(),
            generation: live_before.runtime_generation,
            fence_token: live_before.fence_token,
            checkpoint: CheckpointRef {
                source_sandbox: "sb-drain-live".to_owned(),
                checkpoint_id: "emergency-11600".to_owned(),
            },
            compat_class_id: Some(compat_v1.clone()),
            local_only_peer_handoff: false,
            at_unix_ms: 11_600,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] apply_emergency_checkpoint: {e}"));
    assert_eq!(emergency_committed.desired, DesiredState::Paused);
    assert_eq!(emergency_committed.observed, SandboxState::Paused);
    assert_eq!(emergency_committed.assigned_node, None);
    assert_eq!(
        emergency_committed
            .checkpoint
            .as_ref()
            .map(|c| c.checkpoint_id.as_str()),
        Some("emergency-11600")
    );
    let saved_emergency_cp = repo
        .get_checkpoint("tenant-tck", "sb-drain-live", "emergency-11600")
        .await
        .expect("get emergency cp")
        .expect("emergency checkpoint must be cataloged");
    assert_eq!(
        saved_emergency_cp.compat_class_id.as_deref(),
        Some(compat_v1.as_str())
    );

    // Also evacuate sb_drain_idle via emergency checkpoint, then verify Draining -> Drained transition!
    let idle_before = repo
        .get_public_sandbox(&sb_drain_idle)
        .await
        .expect("get idle");
    let _ = repo
        .apply_emergency_checkpoint(&EmergencyCheckpointReport {
            tenant: "tenant-tck".to_owned(),
            sandbox: "sb-drain-idle".to_owned(),
            node_id: drain_src.as_str().to_owned(),
            generation: idle_before.runtime_generation,
            fence_token: idle_before.fence_token,
            checkpoint: CheckpointRef {
                source_sandbox: "sb-drain-idle".to_owned(),
                checkpoint_id: "emergency-11700".to_owned(),
            },
            compat_class_id: Some(compat_v1),
            local_only_peer_handoff: false,
            at_unix_ms: 11_700,
        })
        .await
        .expect("emergency checkpoint idle");

    let drained = repo
        .set_node_lifecycle_state(
            &drain_src,
            NodeLifecycleState::Draining,
            Some("rollout-rel-v2".to_owned()),
            Some(20_000),
            11_800,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] auto-drained drain_src: {e}"));
    assert_eq!(
        drained.lifecycle_state,
        NodeLifecycleState::Drained,
        "[{backend}] Draining node with 0 active sandboxes must transition to Drained"
    );

    // 12. Track A selective reattach reconciliation (ADR-012): preserves verified
    // surviving sandboxes with zero generation bump while failing closed unverified ones!
    let reattach_node = NodeId::new("node-track-a-reattach").expect("reattach node");
    repo.heartbeat_with_metrics(
        &reattach_node,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            host_memory_used_pct: 15,
            preempting: false,
            pool: "release-pool".to_owned(),
            release_id: "rel-v1".to_owned(),
            reattach_capable: true,
            ..NodeHeartbeatMetrics::default()
        },
        12_000,
    )
    .await
    .expect("hb reattach node");

    let sb_survive = key("tenant-tck", "sb-reattach-survive");
    let sb_crashed = key("tenant-tck", "sb-reattach-crashed");
    for (sb_key, prefix) in [
        (&sb_survive, "tck-ra-survive"),
        (&sb_crashed, "tck-ra-crashed"),
    ] {
        let created = repo
            .create_with_policy(
                &CreateRequest {
                    key: sb_key.clone(),
                    spec: sample_spec(None, None),
                    idempotency_key: idem(&format!("{prefix}-create")),
                    now_unix_ms: 12_100,
                },
                &SandboxPolicy {
                    pool: "release-pool".to_owned(),
                    ..SandboxPolicy::default()
                },
            )
            .await
            .expect("create reattach sb");
        let assigned = repo
            .assign_node(
                sb_key,
                &reattach_node,
                created.sandbox.revision,
                &idem(&format!("{prefix}-assign")),
            )
            .await
            .expect("assign reattach sb");
        let _ = repo
            .apply_node_event(
                sb_key,
                &NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: sb_key.sandbox.as_str().to_owned(),
                    observed: SandboxStateWire::Running,
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .await
            .expect("running reattach sb");
    }

    let survive_before = repo
        .get_public_sandbox(&sb_survive)
        .await
        .expect("get survive before");
    let reattach_report = repo
        .reconcile_node_reattach(
            &reattach_node,
            &[ReattachedSandbox {
                tenant: "tenant-tck".to_owned(),
                sandbox: "sb-reattach-survive".to_owned(),
                generation: survive_before.runtime_generation,
                fence_token: survive_before.fence_token,
                observed: SandboxStateWire::Running,
            }],
            12_200,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] reconcile_node_reattach: {e}"));
    assert_eq!(
        reattach_report.preserved_count, 1,
        "[{backend}] surviving verified shim must be preserved"
    );
    assert_eq!(
        reattach_report.failed_closed_count, 1,
        "[{backend}] unverified sandbox must fail closed"
    );

    let survive_after = repo
        .get_public_sandbox(&sb_survive)
        .await
        .expect("get survive after");
    assert_eq!(survive_after.observed, SandboxState::Running);
    assert_eq!(
        survive_after.runtime_generation, survive_before.runtime_generation,
        "[{backend}] preserved sandbox must keep exact generation with 0 disruption"
    );
    assert_eq!(survive_after.fence_token, survive_before.fence_token);
    assert_eq!(
        survive_after.assigned_node.as_ref().map(NodeId::as_str),
        Some(reattach_node.as_str())
    );

    let crashed_after = repo
        .get_public_sandbox(&sb_crashed)
        .await
        .expect("get crashed after");
    assert_eq!(
        crashed_after.observed,
        SandboxState::Failed,
        "[{backend}] unverified sandbox must be Failed"
    );
    assert_eq!(crashed_after.assigned_node, None);

    // 13. Native ReleaseManifest immutability, multi-compat Golden Snapshot re-bake
    // gate, progressive multi-plane rollout, and SLO auto-rollback (ADR-012).
    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);
    let rel_v1 = ReleaseManifest {
        release_id: "2026.12.03-v1".to_owned(),
        created_unix_ms: 13_000,
        git_sha: "abc1111".to_owned(),
        schema_version: 2,
        min_protocol_version: 1,
        max_protocol_version: 2,
        artifacts: ReleaseArtifacts {
            node_agent: Some(VerifiedArtifactRef {
                url: "https://artifacts.example/v1/mabox-node-agent".to_owned(),
                sha256: sha_a.clone(),
            }),
            firecracker: Some(VerifiedArtifactRef {
                url: "https://artifacts.example/v1/firecracker".to_owned(),
                sha256: sha_a.clone(),
            }),
            ..ReleaseArtifacts::default()
        },
        images: ReleaseImages::default(),
        runtime_compat: ReleaseCompatSpec {
            compat_class_id: "compat-fc110-v1".to_owned(),
            arch: "x86_64".to_owned(),
            hypervisor: "firecracker".to_owned(),
            hypervisor_version: "1.10.0".to_owned(),
            snapshot_abi_version: "1.10".to_owned(),
            cpu_template: "C3".to_owned(),
            kernel_digest: sha_a.clone(),
            guest_protocol_version: 1,
        },
        notes: Some("baseline release".to_owned()),
    };
    let rel_v2 = ReleaseManifest {
        release_id: "2026.12.03-v2".to_owned(),
        created_unix_ms: 13_100,
        git_sha: "def2222".to_owned(),
        schema_version: 2,
        min_protocol_version: 1,
        max_protocol_version: 2,
        artifacts: ReleaseArtifacts {
            node_agent: Some(VerifiedArtifactRef {
                url: "https://artifacts.example/v2/mabox-node-agent".to_owned(),
                sha256: sha_b.clone(),
            }),
            firecracker: Some(VerifiedArtifactRef {
                url: "https://artifacts.example/v2/firecracker".to_owned(),
                sha256: sha_b.clone(),
            }),
            ..ReleaseArtifacts::default()
        },
        images: ReleaseImages::default(),
        runtime_compat: ReleaseCompatSpec {
            compat_class_id: "compat-fc111-v2".to_owned(),
            arch: "x86_64".to_owned(),
            hypervisor: "firecracker".to_owned(),
            hypervisor_version: "1.11.0".to_owned(),
            snapshot_abi_version: "1.11".to_owned(),
            cpu_template: "C3".to_owned(),
            kernel_digest: sha_b.clone(),
            guest_protocol_version: 2,
        },
        notes: Some("firecracker 1.11 surge-and-drain release".to_owned()),
    };

    // Register idempotently and fail-closed on mutating an existing immutable release_id.
    let saved_v1 = repo
        .register_release(&rel_v1)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] register rel_v1: {e}"));
    assert_eq!(saved_v1.release_id, "2026.12.03-v1");
    assert_eq!(
        repo.register_release(&rel_v1).await.expect("idempotent"),
        rel_v1
    );
    let mut tampered_v1 = rel_v1.clone();
    "evil999".clone_into(&mut tampered_v1.git_sha);
    assert!(
        repo.register_release(&tampered_v1).await.is_err(),
        "[{backend}] mutating an existing immutable release_id must fail closed"
    );
    let _ = repo
        .register_release(&rel_v2)
        .await
        .expect("register rel_v2");
    assert_eq!(repo.list_releases().await.expect("list releases").len(), 2);

    // Prepare rollout pool with 1 v1 node + 1 surged v2 canary node + 1 Ready template
    // initially baked ONLY for v1 compat class.
    let ro_old = NodeId::new("ro-pool-v1-a").expect("ro old");
    let ro_new = NodeId::new("ro-pool-v2-canary").expect("ro new");
    repo.heartbeat_with_metrics(
        &ro_old,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            pool: "rollout-pool".to_owned(),
            release_id: "2026.12.03-v1".to_owned(),
            supported_compat_classes: vec!["compat-fc110-v1".to_owned()],
            reattach_capable: true,
            ..NodeHeartbeatMetrics::default()
        },
        13_200,
    )
    .await
    .expect("hb ro_old");
    repo.heartbeat_with_metrics(
        &ro_new,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 16_384,
            physical_cpu: 8,
            physical_memory_mib: 16_384,
            pool: "rollout-pool".to_owned(),
            release_id: "2026.12.03-v2".to_owned(),
            supported_compat_classes: vec![
                "compat-fc110-v1".to_owned(),
                "compat-fc111-v2".to_owned(),
            ],
            reattach_capable: true,
            ..NodeHeartbeatMetrics::default()
        },
        13_200,
    )
    .await
    .expect("hb ro_new");

    let mut ro_tpl_map = BTreeMap::new();
    ro_tpl_map.insert(
        "compat-fc110-v1".to_owned(),
        GoldenSnapshotRef {
            source_sandbox: "tpl-ro-build".to_owned(),
            checkpoint_id: "golden-v1".to_owned(),
            working_set: None,
        },
    );
    let ro_tpl = TemplateRecord {
        tenant: "tenant-tck".to_owned(),
        template_id: "ro-py".to_owned(),
        alias: None,
        version: 1,
        status: TemplateStatus::Ready,
        active_build_id: None,
        active_version: Some(1),
        next_build_version: 2,
        builds: Vec::new(),
        base_template_id: None,
        spec: TemplateSpec {
            base_image: "python:3.12-slim".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "rollout-pool".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        },
        resolved_oci_digest: Some("sha256:ro".to_owned()),
        rootfs_digest: Some(sha_a.clone()),
        erofs_digest: None,
        erofs_chunk_index_digest: None,
        canonical_rootfs_digest: None,
        artifacts_by_format: BTreeMap::new(),
        golden_snapshot: Some(GoldenSnapshotRef {
            source_sandbox: "tpl-ro-build".to_owned(),
            checkpoint_id: "golden-v1".to_owned(),
            working_set: None,
        }),
        golden_snapshots_by_compat: ro_tpl_map,
        golden_vcpu_count: Some(1),
        golden_memory_mib: Some(512),
        golden_tap_enabled: Some(false),
        golden_gpu_compat: None,
        init_path: Some("/sbin/mabox-init".to_owned()),
        oci_metadata: TemplateOciMetadata::default(),
        cache_key: Some("ro-cache-1".to_owned()),
        assigned_builder_node: Some(ro_old.as_str().to_owned()),
        build_logs: Vec::new(),
        error: None,
        created_unix_ms: 13_200,
        updated_unix_ms: 13_200,
    };
    let _ = repo.upsert_template(&ro_tpl).await.expect("upsert ro_tpl");

    // Start rollout with Auto strategy -> selects SurgeAndDrain because Firecracker ABI changed!
    let rollout = start_rollout(
        repo,
        StartRolloutRequest {
            rollout_id: Some("ro-happy-1".to_owned()),
            pool: "rollout-pool".to_owned(),
            from_release_id: Some("2026.12.03-v1".to_owned()),
            target_release_id: "2026.12.03-v2".to_owned(),
            strategy: RolloutStrategy::Auto,
            waves: Vec::new(),
            bake_window_secs: 30,
            slo_guardrails: SloGuardrails::default(),
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
        },
        13_300,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] start_rollout: {e}"));
    assert_eq!(rollout.effective_strategy, RolloutStrategy::SurgeAndDrain);
    assert_eq!(rollout.phase, RolloutPhase::SchemaExpand);

    // Pause / resume works cleanly.
    let paused_ro = pause_rollout(repo, "ro-happy-1", 13_310)
        .await
        .expect("pause rollout");
    assert_eq!(paused_ro.status, RolloutStatus::Paused);
    let resumed_ro = resume_rollout(repo, "ro-happy-1", 13_320)
        .await
        .expect("resume rollout");
    assert_eq!(resumed_ro.status, RolloutStatus::Running);

    // Promote SchemaExpand -> ControlPlane -> EdgePlane -> CanaryWorker.
    let p1 = promote_rollout(repo, "ro-happy-1", false, 13_330)
        .await
        .expect("p1");
    assert_eq!(p1.rollout.phase, RolloutPhase::ControlPlane);
    let p2 = promote_rollout(repo, "ro-happy-1", false, 13_340)
        .await
        .expect("p2");
    assert_eq!(p2.rollout.phase, RolloutPhase::EdgePlane);
    let p3 = promote_rollout(repo, "ro-happy-1", false, 13_350)
        .await
        .expect("p3");
    assert_eq!(p3.rollout.phase, RolloutPhase::CanaryWorker);

    // CanaryWorker -> WorkerWaves MUST be blocked until ro-py Golden Snapshot is re-baked for v2!
    assert!(
        promote_rollout(repo, "ro-happy-1", false, 13_360)
            .await
            .is_err(),
        "[{backend}] CanaryWorker promotion must block until v2 Golden Snapshot is re-baked"
    );

    // Canary worker finishes Golden Snapshot re-bake for compat-fc111-v2 without erasing v1!
    let rebaked = repo
        .apply_template_build_event(&TemplateBuildEvent {
            tenant: "tenant-tck".to_owned(),
            template_id: "ro-py".to_owned(),
            version: 1,
            build_id: None,
            build_epoch: None,
            phase: None,
            node_id: ro_new.as_str().to_owned(),
            status: TemplateStatus::Ready,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: Some(GoldenSnapshotRef {
                source_sandbox: "tpl-ro-build-v2".to_owned(),
                checkpoint_id: "golden-v2".to_owned(),
                working_set: None,
            }),
            compat_class_id: Some("compat-fc111-v2".to_owned()),
            golden_vcpu_count: Some(1),
            golden_memory_mib: Some(512),
            golden_tap_enabled: Some(false),
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: vec!["rebaked v2 golden snapshot".to_owned()],
            error: None,
            at_unix_ms: 13_370,
        })
        .await
        .expect("rebake golden v2");
    assert_eq!(rebaked.golden_snapshots_by_compat.len(), 2);
    assert!(
        rebaked
            .golden_snapshot_for_compat(Some("compat-fc110-v1"))
            .is_some()
    );
    assert!(
        rebaked
            .golden_snapshot_for_compat(Some("compat-fc111-v2"))
            .is_some()
    );

    // Now CanaryWorker -> WorkerWaves succeeds and marks v1 node Draining (or Drained when empty)!
    let p4 = promote_rollout(repo, "ro-happy-1", false, 13_380)
        .await
        .expect("p4");
    assert_eq!(p4.rollout.phase, RolloutPhase::WorkerWaves);
    assert_eq!(p4.drained_nodes, vec!["ro-pool-v1-a".to_owned()]);

    // Advance remaining waves -> Finalize -> Succeeded!
    let _ = promote_rollout(repo, "ro-happy-1", false, 13_390)
        .await
        .expect("wave2");
    let _ = promote_rollout(repo, "ro-happy-1", false, 13_400)
        .await
        .expect("wave3");
    let p_fin = promote_rollout(repo, "ro-happy-1", false, 13_410)
        .await
        .expect("finalize");
    assert_eq!(p_fin.rollout.phase, RolloutPhase::Finalize);
    let completed_rollout = promote_rollout(repo, "ro-happy-1", false, 13_420)
        .await
        .expect("succeed");
    assert_eq!(completed_rollout.rollout.status, RolloutStatus::Succeeded);

    // Fault-injected SLO breach triggers automatic <10s rollback:
    // Start rollout on a fresh pool, inject unexpected v_new restart breach, call promote ->
    // rollout automatically rolls back, cordoning v_new and uncordoning v_old!
    let rollback_prev_node = NodeId::new("rb-pool-v1").expect("rb old");
    let rollback_cand_node = NodeId::new("rb-pool-v2").expect("rb new");
    repo.heartbeat_with_metrics(
        &rollback_prev_node,
        NodeHeartbeatMetrics {
            capacity_cpu: 4,
            capacity_memory_mib: 8_192,
            pool: "rollback-pool".to_owned(),
            release_id: "2026.12.03-v1".to_owned(),
            ..NodeHeartbeatMetrics::default()
        },
        14_000,
    )
    .await
    .expect("hb rollback_prev_node");
    repo.heartbeat_with_metrics(
        &rollback_cand_node,
        NodeHeartbeatMetrics {
            capacity_cpu: 4,
            capacity_memory_mib: 8_192,
            pool: "rollback-pool".to_owned(),
            release_id: "2026.12.03-v2".to_owned(),
            ..NodeHeartbeatMetrics::default()
        },
        14_000,
    )
    .await
    .expect("hb rollback_cand_node");
    let _ = repo
        .set_node_lifecycle_state(
            &rollback_prev_node,
            NodeLifecycleState::Cordoned,
            Some("pre-rollback".to_owned()),
            None,
            14_010,
        )
        .await
        .expect("cordon rollback_prev_node");

    let _ro_bad = start_rollout(
        repo,
        StartRolloutRequest {
            rollout_id: Some("ro-auto-rb".to_owned()),
            pool: "rollback-pool".to_owned(),
            from_release_id: Some("2026.12.03-v1".to_owned()),
            target_release_id: "2026.12.03-v2".to_owned(),
            strategy: RolloutStrategy::SurgeAndDrain,
            waves: Vec::new(),
            bake_window_secs: 30,
            slo_guardrails: SloGuardrails {
                require_golden_rebake: false,
                ..SloGuardrails::default()
            },
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
        },
        14_020,
    )
    .await
    .expect("start ro-auto-rb");

    // Inject unexpected v_new restart audit event -> triggers guardrail breach!
    let _ = repo
        .record_audit(
            "_system",
            rollback_cand_node.as_str(),
            "node.restarted",
            rollback_cand_node.as_str(),
            14_030,
            None,
            &json!({"reason": "simulated canary crashloop"}),
        )
        .await
        .expect("inject crash audit");

    let auto_rb = promote_rollout(repo, "ro-auto-rb", false, 14_040)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] auto rollback promote: {e}"));
    assert!(
        auto_rb.auto_rolled_back,
        "[{backend}] SLO guardrail breach must trigger automatic rollback"
    );
    assert_eq!(auto_rb.rollout.status, RolloutStatus::RolledBack);

    let after_rb_state = repo.load_state().await.expect("state after rb");
    let caps = after_rb_state.node_capacities();
    let rb_old_cap = caps
        .iter()
        .find(|n| n.id == rollback_prev_node.as_str())
        .expect("rollback_prev_node");
    let rb_new_cap = caps
        .iter()
        .find(|n| n.id == rollback_cand_node.as_str())
        .expect("rollback_cand_node");
    assert_eq!(
        rb_old_cap.lifecycle_state,
        NodeLifecycleState::Active,
        "[{backend}] rollback must immediately uncordon v_old"
    );
    assert_eq!(
        rb_new_cap.lifecycle_state,
        NodeLifecycleState::Cordoned,
        "[{backend}] rollback must immediately cordon v_new"
    );

    // 14. Tenant-scoped Coalesced Artifact Exchange Directory lifecycle,
    // idempotency, monotonic writer fencing, live peer_hints, TTL expiry, and drop.
    let ex_pack_digest = "1".repeat(64);
    let ex_item0_sha = "2".repeat(64);
    let ex_item1_sha = "3".repeat(64);
    let ex_node = NodeId::new("tck-exchange-peer").expect("ex_node");
    repo.heartbeat_with_metrics(
        &ex_node,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 8192,
            cached_artifacts: vec![format!("cas:{ex_pack_digest}")],
            peer_advertise_addr: Some("http://10.42.0.9:9201".to_owned()),
            ..NodeHeartbeatMetrics::default()
        },
        20_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] exchange peer heartbeat: {e}"));

    let create_ex = CreateExchangeRequest {
        tenant: "tenant-tck".to_owned(),
        exchange_id: "ex-tck-1".to_owned(),
        pool: None,
        durability: ExchangeDurabilityMode::Durable,
        ttl_ms: Some(50_000),
        partition_scheme: Some(ExchangePartitionScheme {
            strategy: "hash".to_owned(),
            partition_count: Some(4),
            key_field: Some("bucket".to_owned()),
        }),
        initial_writer_fence: 1,
        idempotency_key: Some("tck-ex-create-1".to_owned()),
        now_unix_ms: 20_000,
    };
    let ex_created = repo
        .create_exchange(&create_ex)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_exchange: {e}"));
    assert_eq!(ex_created.writer_fence, 1);
    assert_eq!(ex_created.expires_at_unix_ms, Some(70_000));

    // Idempotent replay succeeds; conflicting payload fails with IdempotencyConflict.
    let ex_replay = repo
        .create_exchange(&create_ex)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_exchange replay: {e}"));
    assert_eq!(ex_replay, ex_created);
    let mut ex_conflict = create_ex.clone();
    ex_conflict.durability = ExchangeDurabilityMode::Ephemeral;
    assert!(
        matches!(
            repo.create_exchange(&ex_conflict).await,
            Err(ControlError::IdempotencyConflict)
        ),
        "[{backend}] conflicting create_exchange must return IdempotencyConflict"
    );

    // Seal pack with fence=2; replay idempotently; reject stale fence=1.
    let seal_req = SealPackRequest {
        tenant: "tenant-tck".to_owned(),
        exchange_id: "ex-tck-1".to_owned(),
        pack_id: "pack-0001".to_owned(),
        pack_digest: ex_pack_digest.clone(),
        total_bytes: 300,
        writer_fence: 2,
        barrier_id: None,
        idempotency_key: Some("tck-seal-1".to_owned()),
        host_node_id: Some(ex_node.as_str().to_owned()),
        partitions: vec![
            ExchangePackPartition {
                partition_key: "p0".to_owned(),
                offset: 0,
                len: 100,
                item_count: 1,
                partition_sha256: None,
            },
            ExchangePackPartition {
                partition_key: "p1".to_owned(),
                offset: 100,
                len: 200,
                item_count: 1,
                partition_sha256: None,
            },
        ],
        items: vec![
            ExchangePackItem {
                partition_key: "p0".to_owned(),
                item_key: "sb-0/out.json".to_owned(),
                offset: 0,
                len: 100,
                item_sha256: ex_item0_sha,
                producer_sandbox: Some("sb-0".to_owned()),
            },
            ExchangePackItem {
                partition_key: "p1".to_owned(),
                item_key: "sb-1/out.json".to_owned(),
                offset: 100,
                len: 200,
                item_sha256: ex_item1_sha,
                producer_sandbox: Some("sb-1".to_owned()),
            },
        ],
        now_unix_ms: 20_100,
    };
    let ex_sealed = repo
        .seal_exchange_pack(&seal_req)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] seal_exchange_pack: {e}"));
    assert_eq!(ex_sealed.packs.len(), 1);
    assert_eq!(ex_sealed.writer_fence, 2);

    // Idempotent seal replay.
    let ex_sealed_replay = repo
        .seal_exchange_pack(&seal_req)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] seal_exchange_pack replay: {e}"));
    assert_eq!(ex_sealed_replay.packs.len(), 1);

    // Stale fence fails closed with StaleFence.
    let mut stale_seal = seal_req.clone();
    "pack-stale".clone_into(&mut stale_seal.pack_id);
    stale_seal.idempotency_key = Some("tck-seal-stale".to_owned());
    stale_seal.writer_fence = 1;
    assert!(
        matches!(
            repo.seal_exchange_pack(&stale_seal).await,
            Err(ControlError::StaleFence {
                expected_generation: 1,
                expected_fence: 2
            })
        ),
        "[{backend}] stale writer_fence must fail with StaleFence"
    );

    // Commit barrier advances fence and records barrier idempotently.
    let barrier_req = CommitBarrierRequest {
        tenant: "tenant-tck".to_owned(),
        exchange_id: "ex-tck-1".to_owned(),
        barrier_id: "barrier-1".to_owned(),
        writer_fence: 3,
        idempotency_key: Some("tck-barrier-1".to_owned()),
        final_pack: None,
        now_unix_ms: 20_200,
    };
    let ex_barrier = repo
        .commit_exchange_barrier(&barrier_req)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] commit_exchange_barrier: {e}"));
    assert_eq!(ex_barrier.writer_fence, 3);
    assert_eq!(ex_barrier.committed_barriers, vec!["barrier-1".to_owned()]);

    // Query ranges filtered by partition_key -> returns live peer_hints.
    let p1_ranges = repo
        .list_exchange_ranges(&ExchangeRangeQuery {
            tenant: "tenant-tck".to_owned(),
            exchange_id: "ex-tck-1".to_owned(),
            partition_key: Some("p1".to_owned()),
            item_key: None,
            exclude_node_id: None,
            availability_zone: None,
            now_unix_ms: 20_500,
            max_heartbeat_age_ms: 30_000,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] list_exchange_ranges: {e}"));
    assert_eq!(p1_ranges.ranges.len(), 1);
    assert_eq!(p1_ranges.ranges[0].item_key, "sb-1/out.json");
    assert_eq!(p1_ranges.ranges[0].offset, 100);
    assert_eq!(p1_ranges.ranges[0].len, 200);
    assert_eq!(
        p1_ranges.ranges[0].peer_hints,
        vec!["http://10.42.0.9:9201".to_owned()]
    );
    assert_eq!(p1_ranges.partitions.len(), 1);
    assert_eq!(p1_ranges.partitions[0].partition_key, "p1");

    // Expired timestamp query fails closed with NotFound.
    assert!(
        matches!(
            repo.list_exchange_ranges(&ExchangeRangeQuery {
                tenant: "tenant-tck".to_owned(),
                exchange_id: "ex-tck-1".to_owned(),
                partition_key: None,
                item_key: None,
                exclude_node_id: None,
                availability_zone: None,
                now_unix_ms: 75_000,
                max_heartbeat_age_ms: 0,
            })
            .await,
            Err(ControlError::ExchangeNotFound { .. })
        ),
        "[{backend}] expired exchange must return ExchangeNotFound on range query"
    );

    // Cross-tenant isolation: another tenant cannot see tenant-tck's exchange.
    assert!(
        repo.get_exchange("other-tenant", "ex-tck-1")
            .await
            .expect("cross-tenant get")
            .is_none(),
        "[{backend}] exchange lookup must be strictly tenant-scoped"
    );

    // Drop removes exchange cleanly.
    let dropped = repo
        .drop_exchange("tenant-tck", "ex-tck-1", 21_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] drop_exchange: {e}"));
    assert!(dropped.is_some());
    assert!(
        repo.get_exchange("tenant-tck", "ex-tck-1")
            .await
            .expect("get dropped")
            .is_none()
    );

    // -------------------------------------------------------------------------
    // 14. Tenant-scoped East-West PrivateNetwork directory, cloning & node sync
    // -------------------------------------------------------------------------
    let net_req = CreatePrivateNetworkRequest {
        tenant: "tenant-tck".to_owned(),
        network_id: "prod-mesh".to_owned(),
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
        idempotency_key: Some("tck-net-create-1".to_owned()),
        now_unix_ms: 22_000,
    };
    let prod_net = repo
        .create_private_network(&net_req)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_private_network: {e}"));
    assert!(prod_net.ipv6_prefix.starts_with("fdaa:"));
    assert!(prod_net.ipv4_cidr.starts_with("100."));

    // Idempotent replay succeeds.
    let prod_net_replay = repo
        .create_private_network(&net_req)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create_private_network replay: {e}"));
    assert_eq!(prod_net_replay, prod_net);

    // Clone into isolated PR preview network with fresh non-overlapping CIDRs.
    let preview_net = repo
        .clone_private_network(&ClonePrivateNetworkRequest {
            tenant: "tenant-tck".to_owned(),
            source_network_id: "prod-mesh".to_owned(),
            target_network_id: "pr-42-mesh".to_owned(),
            environment: Some("pr-42".to_owned()),
            idempotency_key: Some("tck-net-clone-42".to_owned()),
            now_unix_ms: 22_100,
        })
        .await
        .unwrap_or_else(|e| panic!("[{backend}] clone_private_network: {e}"));
    assert_eq!(
        preview_net.cloned_from_network_id.as_deref(),
        Some("prod-mesh")
    );
    assert_ne!(preview_net.ipv6_prefix, prod_net.ipv6_prefix);
    assert_ne!(preview_net.ipv4_cidr, prod_net.ipv4_cidr);
    assert_eq!(preview_net.intra_rules, prod_net.intra_rules);

    // Cross-tenant lookup & clone fail closed.
    assert!(
        repo.get_private_network("other-tenant", "prod-mesh")
            .await
            .expect("cross-tenant get")
            .is_none()
    );
    assert!(matches!(
        repo.clone_private_network(&ClonePrivateNetworkRequest {
            tenant: "other-tenant".to_owned(),
            source_network_id: "prod-mesh".to_owned(),
            target_network_id: "stolen".to_owned(),
            environment: None,
            idempotency_key: None,
            now_unix_ms: 22_200,
        })
        .await,
        Err(ControlError::PrivateNetworkNotFound { .. })
    ));

    // Heartbeat a node advertising mesh_advertise_addr.
    let mesh_node = NodeId::new("node-mesh-tck").expect("mesh node");
    repo.heartbeat_with_metrics(
        &mesh_node,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 8192,
            mesh_advertise_addr: Some("10.50.0.10:9450".to_owned()),
            ..NodeHeartbeatMetrics::default()
        },
        22_300,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] mesh node heartbeat: {e}"));

    // Cross-tenant sandbox attachment to tenant-tck's private network fails closed.
    let mut bad_policy = SandboxPolicy::default();
    bad_policy.network.private_network_id = Some("prod-mesh".to_owned());
    assert!(matches!(
        repo.create_with_policy(
            &CreateRequest {
                key: SandboxKey::new(
                    "other-tenant".to_owned(),
                    SandboxId::new("tck-mesh-cross").expect("id"),
                )
                .expect("key"),
                spec: sample_spec(None, None),
                idempotency_key: IdempotencyKey::new("tck-mesh-cross-idem").expect("idem"),
                now_unix_ms: 22_400,
            },
            &bad_policy,
        )
        .await,
        Err(ControlError::PrivateNetworkNotFound { .. })
    ));

    // Attach sandbox in tenant-tck to prod-mesh and assign to mesh_node -> endpoints & scoped sync populate.
    let mut db_policy = SandboxPolicy::default();
    db_policy.network.private_network_id = Some("prod-mesh".to_owned());
    db_policy.network.private_dns_name = Some("db".to_owned());
    let db_key = SandboxKey::new(
        "tenant-tck".to_owned(),
        SandboxId::new("tck-mesh-db").expect("id"),
    )
    .expect("key");
    let created_db = repo
        .create_with_policy(
            &CreateRequest {
                key: db_key.clone(),
                spec: sample_spec(None, None),
                idempotency_key: IdempotencyKey::new("tck-mesh-db-create").expect("idem"),
                now_unix_ms: 22_400,
            },
            &db_policy,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] create mesh db: {e}"));
    let assign_cmd = repo
        .assign_node(
            &db_key,
            &mesh_node,
            created_db.sandbox.revision,
            &IdempotencyKey::new("tck-mesh-db-assign").expect("idem"),
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] assign mesh db: {e}"));
    let _ = repo
        .apply_node_event(
            &db_key,
            &NodeEvent {
                operation_id: assign_cmd.operation_id.clone(),
                sandbox: db_key.sandbox.as_str().to_owned(),
                generation: assign_cmd.generation,
                fence_token: assign_cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] running event: {e}"));

    let endpoints = repo
        .list_private_network_endpoints("tenant-tck", "prod-mesh")
        .await
        .unwrap_or_else(|e| panic!("[{backend}] list_private_network_endpoints: {e}"));
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].fqdn, "db.prod-mesh.internal");
    assert_eq!(endpoints[0].short_name, "db.internal");
    assert_eq!(
        endpoints[0].target_node_addr.as_deref(),
        Some("10.50.0.10:9450")
    );

    // Scoped node sync returns prod-mesh ONLY to node-mesh-tck, NOT to unrelated nodes.
    let node_syncs = repo
        .node_private_network_syncs("node-mesh-tck")
        .await
        .unwrap_or_else(|e| panic!("[{backend}] node_private_network_syncs: {e}"));
    assert_eq!(node_syncs.len(), 1);
    assert_eq!(node_syncs[0].network.network_id, "prod-mesh");
    assert_eq!(node_syncs[0].endpoints.len(), 1);
    let unrelated_syncs = repo
        .node_private_network_syncs("node-unrelated")
        .await
        .expect("unrelated syncs");
    assert_eq!(unrelated_syncs.len(), 0);

    // Delete fails closed while active sandbox is attached.
    assert!(matches!(
        repo.delete_private_network("tenant-tck", "prod-mesh").await,
        Err(ControlError::InvalidSpec(_))
    ));
    // Preview network has no attached sandboxes -> deletes cleanly.
    assert!(
        repo.delete_private_network("tenant-tck", "pr-42-mesh")
            .await
            .expect("delete preview")
            .is_some()
    );

    // -----------------------------------------------------------------------
    // 15. Issue #85: AZ-aware Peer CAS routing + Tier-2 CacheOnly role
    // -----------------------------------------------------------------------
    let az_compute_a = NodeId::new("node-az-a").expect("node id");
    let az_compute_b = NodeId::new("node-az-b").expect("node id");
    let az_cache_east_a = NodeId::new("cache-az-a1").expect("node id");
    let az_cache_east_b = NodeId::new("cache-az-b1").expect("node id");
    repo.heartbeat_with_metrics(
        &az_compute_a,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 8192,
            pool: "az-pool".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            peer_advertise_addr: Some("http://10.85.1.10:9201".to_owned()),
            ..NodeHeartbeatMetrics::default()
        },
        30_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] heartbeat az_compute_a: {e}"));
    repo.heartbeat_with_metrics(
        &az_compute_b,
        NodeHeartbeatMetrics {
            capacity_cpu: 8,
            capacity_memory_mib: 8192,
            pool: "az-pool".to_owned(),
            availability_zone: Some("us-east-1b".to_owned()),
            peer_advertise_addr: Some("http://10.85.2.10:9201".to_owned()),
            ..NodeHeartbeatMetrics::default()
        },
        30_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] heartbeat az_compute_b: {e}"));
    repo.heartbeat_with_metrics(
        &az_cache_east_a,
        NodeHeartbeatMetrics {
            capacity_cpu: 64,
            capacity_memory_mib: 65536,
            pool: "az-pool".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            role: mabox_control::NodeRole::CacheOnly,
            cached_artifacts: vec!["cas:should-be-stripped".to_owned()],
            peer_advertise_addr: Some("http://10.85.1.200:9201".to_owned()),
            ..NodeHeartbeatMetrics::default()
        },
        30_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] heartbeat az_cache_a1: {e}"));
    repo.heartbeat_with_metrics(
        &az_cache_east_b,
        NodeHeartbeatMetrics {
            capacity_cpu: 64,
            capacity_memory_mib: 65536,
            pool: "az-pool".to_owned(),
            availability_zone: Some("us-east-1b".to_owned()),
            role: mabox_control::NodeRole::CacheOnly,
            peer_advertise_addr: Some("http://10.85.2.200:9201".to_owned()),
            ..NodeHeartbeatMetrics::default()
        },
        30_000,
    )
    .await
    .unwrap_or_else(|e| panic!("[{backend}] heartbeat az_cache_b1: {e}"));

    let state = repo
        .load_state()
        .await
        .expect("load state after az heartbeats");
    let cache_a_node = state
        .nodes
        .iter()
        .find(|n| n.id == "cache-az-a1")
        .unwrap_or_else(|| panic!("[{backend}] cache-az-a1 persisted"));
    assert_eq!(cache_a_node.role, mabox_control::NodeRole::CacheOnly);
    assert_eq!(
        cache_a_node.availability_zone.as_deref(),
        Some("us-east-1a")
    );
    assert_eq!(cache_a_node.capacity_cpu, 0);
    assert!(
        cache_a_node.cached_artifacts.is_empty(),
        "[{backend}] CacheOnly node must not persist chunk/artifact keys in control plane"
    );
    let cache_a_cap = state
        .node_capacities()
        .into_iter()
        .find(|n| n.id == "cache-az-a1")
        .expect("cache cap");
    assert!(
        !cache_a_cap.schedulable,
        "[{backend}] CacheOnly node must never be schedulable"
    );

    // Explicit sandbox assignment onto a CacheOnly node must fail closed.
    let cache_assign_sb = SandboxKey {
        tenant: "tenant-tck".to_owned(),
        sandbox: SandboxId::new("sb-no-cache-place").expect("sb id"),
    };
    let created_for_cache_check = repo
        .create_with_policy(
            &CreateRequest {
                key: cache_assign_sb.clone(),
                spec: sample_spec(
                    Some(Duration::from_secs(600)),
                    Some(Duration::from_secs(120)),
                ),
                idempotency_key: IdempotencyKey::new("idem-create-cache-check").expect("idem"),
                now_unix_ms: 30_000,
            },
            &SandboxPolicy {
                pool: "az-pool".to_owned(),
                ..SandboxPolicy::default()
            },
        )
        .await
        .expect("create sb for cache check");
    let assign_cache_res = repo
        .assign_node(
            &cache_assign_sb,
            &az_cache_east_a,
            created_for_cache_check.sandbox.revision,
            &IdempotencyKey::new("idem-assign-cache-only").expect("idem"),
        )
        .await;
    assert!(
        matches!(assign_cache_res, Err(ControlError::InvalidNodeState(_))),
        "[{backend}] assigning sandbox to CacheOnly node must fail closed, got {assign_cache_res:?}"
    );

    // Same-AZ Tier-2 cache discovery returns only same-AZ healthy CacheOnly nodes.
    let az_a_caches = repo
        .list_healthy_cache_nodes("az-pool", Some("us-east-1a"), None, 30_500, 60_000)
        .await
        .expect("list az-a caches");
    assert_eq!(az_a_caches.len(), 1);
    assert_eq!(az_a_caches[0].node_id, "cache-az-a1");
    assert_eq!(
        az_a_caches[0].peer_advertise_addr,
        "http://10.85.1.200:9201"
    );
    let az_none_caches = repo
        .list_healthy_cache_nodes("az-pool", None, None, 30_500, 60_000)
        .await
        .expect("list az-none caches");
    assert!(
        az_none_caches.is_empty(),
        "[{backend}] requester with AZ=None must fail closed against AZ-tagged cache nodes"
    );

    // Exchange peer_hints strictly stay same-AZ for Durable, allow cross-AZ for Ephemeral.
    let durable_ex = repo
        .create_exchange(&CreateExchangeRequest {
            tenant: "tenant-tck".to_owned(),
            exchange_id: "ex-az-durable".to_owned(),
            pool: Some("az-pool".to_owned()),
            durability: ExchangeDurabilityMode::Durable,
            ttl_ms: Some(60_000),
            partition_scheme: None,
            initial_writer_fence: 1,
            idempotency_key: Some("idem-ex-az-dur".to_owned()),
            now_unix_ms: 30_100,
        })
        .await
        .expect("create durable az exchange");
    let _ = repo
        .seal_exchange_pack(&SealPackRequest {
            tenant: "tenant-tck".to_owned(),
            exchange_id: durable_ex.exchange_id.clone(),
            pack_id: "pack-az-1".to_owned(),
            pack_digest: "b".repeat(64),
            total_bytes: 128,
            writer_fence: 2,
            barrier_id: None,
            idempotency_key: Some("idem-seal-az-dur".to_owned()),
            host_node_id: Some("node-az-a".to_owned()),
            partitions: vec![ExchangePackPartition {
                partition_key: "p0".to_owned(),
                offset: 0,
                len: 128,
                item_count: 1,
                partition_sha256: None,
            }],
            items: vec![ExchangePackItem {
                partition_key: "p0".to_owned(),
                item_key: "out/1".to_owned(),
                offset: 0,
                len: 128,
                item_sha256: "c".repeat(64),
                producer_sandbox: Some("sb-prod".to_owned()),
            }],
            now_unix_ms: 30_200,
        })
        .await
        .expect("seal durable az pack");
    let same_az_dur = repo
        .list_exchange_ranges(&ExchangeRangeQuery {
            tenant: "tenant-tck".to_owned(),
            exchange_id: "ex-az-durable".to_owned(),
            partition_key: None,
            item_key: None,
            exclude_node_id: None,
            availability_zone: Some("us-east-1a".to_owned()),
            now_unix_ms: 30_500,
            max_heartbeat_age_ms: 60_000,
        })
        .await
        .expect("same-az durable ranges");
    assert_eq!(
        same_az_dur.ranges[0].peer_hints,
        vec!["http://10.85.1.10:9201".to_owned()]
    );
    let cross_az_dur = repo
        .list_exchange_ranges(&ExchangeRangeQuery {
            tenant: "tenant-tck".to_owned(),
            exchange_id: "ex-az-durable".to_owned(),
            partition_key: None,
            item_key: None,
            exclude_node_id: Some("node-az-b".to_owned()),
            availability_zone: None,
            now_unix_ms: 30_500,
            max_heartbeat_age_ms: 60_000,
        })
        .await
        .expect("cross-az durable ranges");
    assert!(
        cross_az_dur.ranges[0].peer_hints.is_empty(),
        "[{backend}] Durable exchange must never return cross-AZ peer_hints"
    );

    let ephem_ex = repo
        .create_exchange(&CreateExchangeRequest {
            tenant: "tenant-tck".to_owned(),
            exchange_id: "ex-az-ephemeral".to_owned(),
            pool: Some("az-pool".to_owned()),
            durability: ExchangeDurabilityMode::Ephemeral,
            ttl_ms: Some(60_000),
            partition_scheme: None,
            initial_writer_fence: 1,
            idempotency_key: Some("idem-ex-az-eph".to_owned()),
            now_unix_ms: 30_100,
        })
        .await
        .expect("create ephemeral az exchange");
    let _ = repo
        .seal_exchange_pack(&SealPackRequest {
            tenant: "tenant-tck".to_owned(),
            exchange_id: ephem_ex.exchange_id.clone(),
            pack_id: "pack-az-eph-1".to_owned(),
            pack_digest: "d".repeat(64),
            total_bytes: 128,
            writer_fence: 2,
            barrier_id: None,
            idempotency_key: Some("idem-seal-az-eph".to_owned()),
            host_node_id: Some("node-az-a".to_owned()),
            partitions: vec![ExchangePackPartition {
                partition_key: "p0".to_owned(),
                offset: 0,
                len: 128,
                item_count: 1,
                partition_sha256: None,
            }],
            items: vec![ExchangePackItem {
                partition_key: "p0".to_owned(),
                item_key: "out/1".to_owned(),
                offset: 0,
                len: 128,
                item_sha256: "e".repeat(64),
                producer_sandbox: Some("sb-prod".to_owned()),
            }],
            now_unix_ms: 30_200,
        })
        .await
        .expect("seal ephemeral az pack");
    let cross_az_eph = repo
        .list_exchange_ranges(&ExchangeRangeQuery {
            tenant: "tenant-tck".to_owned(),
            exchange_id: "ex-az-ephemeral".to_owned(),
            partition_key: None,
            item_key: None,
            exclude_node_id: Some("node-az-b".to_owned()),
            availability_zone: None,
            now_unix_ms: 30_500,
            max_heartbeat_age_ms: 60_000,
        })
        .await
        .expect("cross-az ephemeral ranges");
    assert_eq!(
        cross_az_eph.ranges[0].peer_hints,
        vec!["http://10.85.1.10:9201".to_owned()],
        "[{backend}] Ephemeral exchange must allow cross-AZ peer hint since remote OSS has no copy"
    );

    // -----------------------------------------------------------------------
    // 15. Issue #90: Cross-AZ & Cross-Node Anti-Affinity Scheduling
    // -----------------------------------------------------------------------
    let ha_pool = "pg-ha-tck-pool";
    let ha_nodes = [
        ("ha-node-a", "us-east-1a", mabox_control::NodeRole::Compute),
        ("ha-node-b", "us-east-1b", mabox_control::NodeRole::Compute),
        ("ha-node-c", "us-east-1c", mabox_control::NodeRole::Compute),
        (
            "ha-cache-c",
            "us-east-1c",
            mabox_control::NodeRole::CacheOnly,
        ),
    ];
    for (nid, az, role) in ha_nodes {
        repo.heartbeat_with_metrics(
            &NodeId::new(nid).expect("ha node id"),
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 8192,
                pool: ha_pool.to_owned(),
                availability_zone: Some(az.to_owned()),
                role,
                ..NodeHeartbeatMetrics::default()
            },
            31_000,
        )
        .await
        .unwrap_or_else(|e| panic!("[{backend}] heartbeat {nid}: {e}"));
    }

    let ha_policy = SandboxPolicy {
        pool: ha_pool.to_owned(),
        anti_affinity: Some(mabox_control::AntiAffinityPolicy::hard_az("pg-tck-ha")),
        ..SandboxPolicy::default()
    };
    let mut ha_keys = Vec::new();
    for idx in 1..=4 {
        let sb_key = key("tenant-tck", &format!("pg-tck-r{idx}"));
        let op = repo
            .create_with_policy(
                &CreateRequest {
                    key: sb_key.clone(),
                    spec: sample_spec(None, None),
                    idempotency_key: idem(&format!("idem-ha-create-{idx}")),
                    now_unix_ms: 31_100 + idx,
                },
                &ha_policy,
            )
            .await
            .unwrap_or_else(|e| panic!("[{backend}] create pg-tck-r{idx}: {e}"));
        repo.queue_pending_assignment(&sb_key, op.sandbox.revision)
            .await
            .unwrap_or_else(|e| panic!("[{backend}] queue pg-tck-r{idx}: {e}"));
        ha_keys.push(sb_key);
    }

    let claimed = repo
        .claim_pending_assignments(SchedulerStrategy::DensePack, 31_200, 60_000)
        .await
        .unwrap_or_else(|e| panic!("[{backend}] claim_pending_assignments HA: {e}"));
    assert_eq!(
        claimed.len(),
        3,
        "[{backend}] Hard cross-AZ anti-affinity must place exactly 3 replicas across 3 AZs and fail closed on the 4th"
    );
    let assigned_nodes: std::collections::BTreeSet<String> =
        claimed.iter().map(|(n, _)| n.as_str().to_owned()).collect();
    assert_eq!(
        assigned_nodes,
        ["ha-node-a", "ha-node-b", "ha-node-c"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        "[{backend}] 3 replicas must spread 1-per-AZ and never land on CacheOnly"
    );

    // 4th replica stays pending AND direct assign_node onto an occupied AZ fails closed!
    let fourth = repo.get_public_sandbox(&ha_keys[3]).await.expect("get 4th");
    assert!(
        fourth.assigned_node.is_none(),
        "[{backend}] 4th hard-AZ replica must remain unassigned"
    );
    let conflict = repo
        .assign_node(
            &ha_keys[3],
            &NodeId::new("ha-node-a").expect("n"),
            fourth.revision,
            &idem("idem-ha-direct-conflict"),
        )
        .await;
    assert!(
        matches!(conflict, Err(ControlError::InvalidNodeState(_))),
        "[{backend}] direct assign_node violating hard AZ anti-affinity must fail closed, got {conflict:?}"
    );

    // Distinct tenant with the exact same anti-affinity key must NOT be blocked (INV-SEC1).
    let other_tenant_key = key("tenant-other", "pg-other-tck-r1");
    let other_op = repo
        .create_with_policy(
            &CreateRequest {
                key: other_tenant_key.clone(),
                spec: sample_spec(None, None),
                idempotency_key: idem("idem-ha-other-tenant"),
                now_unix_ms: 31_300,
            },
            &ha_policy,
        )
        .await
        .expect("create other tenant HA replica");
    repo.assign_node(
        &other_tenant_key,
        &NodeId::new("ha-node-a").expect("n"),
        other_op.sandbox.revision,
        &idem("idem-ha-other-assign"),
    )
    .await
    .unwrap_or_else(|e| {
        panic!("[{backend}] distinct tenant with same anti-affinity key must not conflict: {e}")
    });
}

#[tokio::test]
async fn tck_sqlite_store() {
    let dir = TempDir::new("sqlite");
    let store = SqliteStore::open(dir.0.join("control.db")).expect("open sqlite store");
    Box::pin(run_repository_tck(&store)).await;
}

#[tokio::test]
async fn tck_lsm_store() {
    let dir = TempDir::new("lsm");
    let store = LsmStore::open(dir.0.join("control.lsm")).expect("open lsm store");
    Box::pin(run_repository_tck(&store)).await;
}

#[tokio::test]
async fn tck_memory_store_repository() {
    let repo = ControlStoreRepository::spawn("memory-tck", MemoryStore::default())
        .expect("spawn memory repo");
    Box::pin(run_repository_tck(&repo)).await;
}

#[tokio::test]
async fn tck_file_store_repository() {
    let dir = TempDir::new("file");
    let store = FileStore::new(dir.0.join("control-state.json"));
    let repo = ControlStoreRepository::spawn("file-tck", store).expect("spawn file repo");
    Box::pin(run_repository_tck(&repo)).await;
}

#[tokio::test]
async fn tck_normalized_postgres_store_when_configured() {
    let Ok(dsn) = env::var("MABOX_TEST_PG_DSN") else {
        return;
    };
    if dsn.trim().is_empty() {
        return;
    }
    let store = mabox_control::NormalizedPostgresStore::new(&dsn);
    Box::pin(run_repository_tck(&store)).await;
}

/// Canonical error class for cross-backend differential comparison.
fn classify_control_error(err: &ControlError) -> &'static str {
    match err {
        ControlError::InvalidIdentity(_) => "InvalidIdentity",
        ControlError::InvalidSpec(_) => "InvalidSpec",
        ControlError::NotFound(_) => "NotFound",
        ControlError::ExchangeNotFound { .. } => "ExchangeNotFound",
        ControlError::AlreadyExists(_) => "AlreadyExists",
        ControlError::IdempotencyConflict => "IdempotencyConflict",
        ControlError::RevisionConflict { .. } => "RevisionConflict",
        ControlError::StaleFence { .. } => "StaleFence",
        ControlError::InvalidNodeState(_) => "InvalidNodeState",
        ControlError::Store(_) => "Store",
        _ => "Other",
    }
}

/// Deterministic xorshift64 PRNG (zero external dependencies) for reproducible
/// multi-backend differential fuzzing.
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    }
}

type SandboxFingerprintRow = (
    String,
    String,
    DesiredState,
    SandboxStateWire,
    Option<String>,
    u64,
    u64,
    u64,
);
type CheckpointFingerprintRow = (
    String,
    String,
    String,
    CheckpointStatus,
    mabox_control::CheckpointRemoteState,
    Option<u64>,
);
/// Normalized state projection across all 4 control-plane persistence backends
/// for bit-for-bit differential equivalence verification.
#[derive(Debug, Eq, PartialEq)]
struct BackendStateFingerprint {
    sandboxes: Vec<SandboxFingerprintRow>,
    checkpoints: Vec<CheckpointFingerprintRow>,
}

async fn fingerprint_backend(repo: &dyn ControlRepository) -> BackendStateFingerprint {
    let state = repo.load_state().await.expect("load_state");
    let mut sandboxes: Vec<_> = state
        .sandboxes
        .iter()
        .map(|s| {
            // Assert FVDD safety invariants on every single backend snapshot.
            if matches!(
                s.observed,
                SandboxStateWire::Stopped | SandboxStateWire::Failed
            ) {
                mabox_core::invariant!(
                    s.assigned_node.is_none(),
                    "terminal sandbox {} must not retain assigned_node",
                    s.sandbox
                );
            }
            (
                s.tenant.clone(),
                s.sandbox.clone(),
                s.desired,
                s.observed,
                s.assigned_node.clone(),
                s.runtime_generation,
                s.fence_token,
                s.revision,
            )
        })
        .collect();
    sandboxes.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    let mut checkpoints: Vec<_> = state
        .checkpoints
        .iter()
        .map(|cp| {
            if cp.durable_unix_ms.is_some() {
                mabox_core::invariant!(
                    cp.remote_state.is_durable(),
                    "confirmed durable checkpoint {} must remain Durable",
                    cp.checkpoint_id
                );
            }
            (
                cp.tenant.clone(),
                cp.sandbox.clone(),
                cp.checkpoint_id.clone(),
                cp.status,
                cp.remote_state.clone(),
                cp.durable_unix_ms,
            )
        })
        .collect();
    checkpoints.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));

    BackendStateFingerprint {
        sandboxes,
        checkpoints,
    }
}

/// FVDD 4-Backend Differential Oracle (ADR-018):
/// Drives an identical deterministic pseudo-random sequence of interleaved
/// lifecycle, fencing, emergency-checkpoint, durability-regression,
/// node-restart, and lease-expiry commands simultaneously across:
/// 1. `ControlStoreRepository<MemoryStore>`
/// 2. `ControlStoreRepository<FileStore>`
/// 3. `SqliteStore`
/// 4. `LsmStore`
///
/// Proves bit-for-bit identical outcomes, error variants, and state snapshots
/// across all four storage architectures while continuously enforcing
/// `mabox_core::invariant!` safety checks.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn differential_oracle_proves_identical_semantics_across_all_local_backends() {
    let dir_file = TempDir::new("diff-file");
    let dir_sqlite = TempDir::new("diff-sqlite");
    let dir_lsm = TempDir::new("diff-lsm");

    let mem = ControlStoreRepository::spawn("diff-memory", MemoryStore::default()).expect("mem");
    let file =
        ControlStoreRepository::spawn("diff-file", FileStore::new(dir_file.0.join("state.json")))
            .expect("file");
    let sqlite = SqliteStore::open(dir_sqlite.0.join("control.db")).expect("sqlite");
    let lsm = LsmStore::open(dir_lsm.0.join("control.lsm")).expect("lsm");

    let backends: [&dyn ControlRepository; 4] = [&mem, &file, &sqlite, &lsm];
    let nodes = [
        NodeId::new("diff-node-a").expect("na"),
        NodeId::new("diff-node-b").expect("nb"),
    ];
    let sb_keys = [
        key("tenant-alpha", "sb-diff-1"),
        key("tenant-alpha", "sb-diff-2"),
        key("tenant-beta", "sb-diff-3"),
    ];

    // Seed identical nodes across all 4 backends.
    for repo in backends {
        for n in &nodes {
            repo.heartbeat(n, 8, 8192, 1_000).await.expect("hb");
        }
    }

    let mut rng = XorShift64(0x5EED_CAFE_F00D_1234);
    let mut now = 2_000_u64;

    for step in 0..80_u64 {
        now += 50;
        let op_kind = rng.next_usize(7);
        let sb_idx = rng.next_usize(sb_keys.len());
        let sb_key = &sb_keys[sb_idx];
        let node = &nodes[rng.next_usize(nodes.len())];

        // Read reference state from backend 0 to synthesize realistic revisions/fences.
        let ref_sb = mem.get_public_sandbox(sb_key).await.ok();
        let mut outcomes: Vec<Result<&'static str, &'static str>> = Vec::with_capacity(4);

        match op_kind {
            0 => {
                // Create (or idempotent replay)
                let req = CreateRequest {
                    key: sb_key.clone(),
                    spec: sample_spec(
                        Some(Duration::from_secs(300)),
                        Some(Duration::from_secs(60)),
                    ),
                    idempotency_key: idem(&format!("create-{sb_idx}")),
                    now_unix_ms: now,
                };
                for repo in backends {
                    outcomes.push(
                        repo.create_with_policy(&req, &SandboxPolicy::default())
                            .await
                            .map(|_| "ok")
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
            1 => {
                // Assign to random node (testing valid & invalid states + stale revisions)
                let rev = ref_sb.as_ref().map_or(1, |s| s.revision);
                let ik = idem(&format!("assign-{step}"));
                for repo in backends {
                    outcomes.push(
                        repo.assign_node(sb_key, node, rev, &ik)
                            .await
                            .map(|_| "ok")
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
            2 => {
                // Emergency checkpoint (valid or stale fence or wrong owner)
                let (generation, fence) = ref_sb
                    .as_ref()
                    .map_or((1, 1), |s| (s.runtime_generation, s.fence_token));
                let use_stale = rng.next_usize(3) == 0;
                let report = EmergencyCheckpointReport {
                    tenant: sb_key.tenant.clone(),
                    sandbox: sb_key.sandbox.as_str().to_owned(),
                    node_id: node.as_str().to_owned(),
                    generation,
                    fence_token: if use_stale {
                        fence.saturating_sub(1)
                    } else {
                        fence
                    },
                    checkpoint: CheckpointRef {
                        source_sandbox: sb_key.sandbox.as_str().to_owned(),
                        checkpoint_id: format!("cp-diff-{step}"),
                    },
                    compat_class_id: None,
                    local_only_peer_handoff: rng.next_usize(2) == 0,
                    at_unix_ms: now,
                };
                for repo in backends {
                    outcomes.push(
                        repo.apply_emergency_checkpoint(&report)
                            .await
                            .map(|_| "ok")
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
            3 => {
                // Checkpoint durability transition (including attempts to regress Durable -> Failed/Uploading)
                let cp_id = ref_sb
                    .as_ref()
                    .and_then(|s| s.checkpoint.as_ref())
                    .map_or_else(|| "cp-missing".to_owned(), |c| c.checkpoint_id.clone());
                let remote_state = match rng.next_usize(4) {
                    0 => mabox_control::CheckpointRemoteState::Durable,
                    1 => mabox_control::CheckpointRemoteState::Uploading {
                        owner_node_id: node.as_str().to_owned(),
                    },
                    2 => mabox_control::CheckpointRemoteState::LocalOnly {
                        owner_node_id: node.as_str().to_owned(),
                    },
                    _ => mabox_control::CheckpointRemoteState::Failed {
                        reason: "transient".to_owned(),
                    },
                };
                let ev = mabox_control::CheckpointDurabilityEvent {
                    tenant: sb_key.tenant.clone(),
                    source_sandbox: sb_key.sandbox.as_str().to_owned(),
                    checkpoint_id: cp_id,
                    node_id: node.as_str().to_owned(),
                    remote_state,
                    at_unix_ms: now,
                };
                for repo in backends {
                    outcomes.push(
                        repo.apply_checkpoint_durability_event(&ev)
                            .await
                            .map(|opt| if opt.is_some() { "some" } else { "none" })
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
            4 => {
                // Checkpoint delete completion (testing Active cannot be finalized deleted)
                let cp_id = ref_sb
                    .as_ref()
                    .and_then(|s| s.checkpoint.as_ref())
                    .map_or_else(|| "cp-missing".to_owned(), |c| c.checkpoint_id.clone());
                let ev = CheckpointDeleteEvent {
                    tenant: sb_key.tenant.clone(),
                    source_sandbox: sb_key.sandbox.as_str().to_owned(),
                    checkpoint_id: cp_id,
                    node_id: node.as_str().to_owned(),
                    deleted: true,
                    gc_deleted_blobs: Some(0),
                    error: None,
                    at_unix_ms: now,
                };
                for repo in backends {
                    outcomes.push(
                        repo.apply_checkpoint_delete_event(&ev)
                            .await
                            .map(|opt| if opt.is_some() { "some" } else { "none" })
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
            5 => {
                // Node restart reconciliation
                for repo in backends {
                    outcomes.push(
                        repo.reconcile_node_restart(node)
                            .await
                            .map(|_| "ok")
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
            _ => {
                // Pending command completion via NodeEvent (Running or Stopped).
                // Each backend mints opaque sequence-based `operation_id`s independently
                // (lock-free atomic sequences may skip IDs on aborted attempts), so look
                // up each backend's matching Running op and verify all 4 agree on its
                // presence and exact `(generation, fence_token)` before applying!
                let mut per_backend_ops = Vec::with_capacity(backends.len());
                for repo in backends {
                    let st = repo.load_state().await.expect("backend state");
                    let pending = st
                        .operations
                        .into_iter()
                        .find(|op| {
                            op.tenant == sb_key.tenant
                                && op.sandbox == sb_key.sandbox.as_str()
                                && op.phase == OperationPhase::Running
                        })
                        .map(|op| (op.id, op.generation, op.fence_token));
                    per_backend_ops.push(pending);
                }
                let ref_shape = per_backend_ops[0].as_ref().map(|(_, g, f)| (*g, *f));
                for (idx, item) in per_backend_ops.iter().enumerate().skip(1) {
                    assert_eq!(
                        ref_shape,
                        item.as_ref().map(|(_, g, f)| (*g, *f)),
                        "Running op presence/fence divergence at step {step} between {} and {}",
                        backends[0].backend_name(),
                        backends[idx].backend_name(),
                    );
                }
                if ref_shape.is_none() {
                    continue;
                }
                for (repo, item) in backends.into_iter().zip(per_backend_ops.into_iter()) {
                    let (operation_id, generation, fence_token) = item.expect("verified Some");
                    let ev = NodeEvent {
                        operation_id,
                        sandbox: sb_key.sandbox.as_str().to_owned(),
                        generation,
                        fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    };
                    outcomes.push(
                        repo.apply_node_event(sb_key, &ev)
                            .await
                            .map(|_| "ok")
                            .map_err(|e| classify_control_error(&e)),
                    );
                }
            }
        }

        // Every backend MUST agree on exact Ok/Err variant at every step!
        for idx in 1..backends.len() {
            assert_eq!(
                outcomes[0],
                outcomes[idx],
                "differential outcome divergence at step {step} (op_kind={op_kind}) between {} and {}",
                backends[0].backend_name(),
                backends[idx].backend_name(),
            );
        }

        // Periodically verify full canonical state equivalence across all 4 backends!
        if step % 5 == 0 || step == 79 {
            let fp0 = fingerprint_backend(backends[0]).await;
            for backend in &backends[1..] {
                let fp = fingerprint_backend(*backend).await;
                assert_eq!(
                    fp0,
                    fp,
                    "differential state divergence at step {step} between {} and {}",
                    backends[0].backend_name(),
                    backend.backend_name(),
                );
            }
        }
    }
}
