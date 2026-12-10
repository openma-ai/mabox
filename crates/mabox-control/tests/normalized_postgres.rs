//! Live PostgreSQL 17 integration, concurrency, delta-write, and migration
//! tests for [`NormalizedPostgresStore`].
//!
//! Opt-in so offline unit-test runs remain deterministic:
//! `MABOX_DATABASE_URL="postgres://..." cargo test -p mabox-control --test normalized_postgres -- --ignored --nocapture`

use std::env;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    AutopausePolicy, ControlError, ControlPlane, ControlState, ControlStore, CreateRequest,
    DesiredState, ExecRequest, IdempotencyKey, MemoryStore, MountSpec, NetworkAction,
    NetworkDirection, NetworkPolicy, NetworkRule, NodeEvent, NodeExecResult, NodeId,
    NormalizedPostgresStore, OperationKind, OperationPhase, PersistedEdge, PostgresStore,
    SandboxKey, SandboxPolicy, SandboxStateWire, StoreError, VaultRef,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use serde_json::json;

struct TestSchema {
    admin_dsn: String,
    schema: String,
    scoped_dsn: String,
}

impl TestSchema {
    fn new(suffix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let admin_dsn = database_url();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let schema = format!("mabox_test_{suffix}_{}_{seq}_{stamp}", std::process::id());
        let mut client = PostgresStore::connect_dsn(&admin_dsn).expect("connect for schema setup");
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .expect("create isolated test schema");
        let scoped_dsn = dsn_with_search_path(&admin_dsn, &schema);
        Self {
            admin_dsn,
            schema,
            scoped_dsn,
        }
    }

    fn dsn(&self) -> &str {
        &self.scoped_dsn
    }
}

impl Drop for TestSchema {
    fn drop(&mut self) {
        if let Ok(mut client) = PostgresStore::connect_dsn(&self.admin_dsn) {
            let _ = client.batch_execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema));
        }
    }
}

fn dsn_with_search_path(dsn: &str, schema: &str) -> String {
    if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        let (base, fragment) = match dsn.split_once('#') {
            Some((base, fragment)) => (base, Some(fragment)),
            None => (dsn, None),
        };
        let separator = if base.contains('?') { '&' } else { '?' };
        let mut out = format!("{base}{separator}options=-c%20search_path%3D{schema}");
        if let Some(fragment) = fragment {
            out.push('#');
            out.push_str(fragment);
        }
        out
    } else {
        format!("{dsn} options='-c search_path={schema}'")
    }
}

fn database_url() -> String {
    env::var("MABOX_DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .expect("MABOX_DATABASE_URL must be set to run ignored PostgreSQL integration tests")
}

fn reset_tables(dsn: &str) {
    let mut client = PostgresStore::connect_dsn(dsn).expect("connect for table reset");
    client
        .batch_execute(
            "DROP TABLE IF EXISTS \
             mabox_schema_migrations, \
             mabox_control_state, \
             mabox_control_meta, \
             mabox_sandboxes, \
             mabox_operations, \
             mabox_idempotency_keys, \
             mabox_nodes, \
             mabox_exec_requests, \
             mabox_exec_results, \
             mabox_audit_events, \
             mabox_autoscaler_state, \
             mabox_edges, \
             mabox_templates, \
             mabox_checkpoints, \
             mabox_volumes, \
             mabox_api_keys, \
             mabox_releases, \
             mabox_rollouts, \
             mabox_services, \
             mabox_service_revisions, \
             mabox_service_domains, \
             mabox_service_replicas CASCADE;\
             DROP SEQUENCE IF EXISTS \
             mabox_control_seq, \
             mabox_order_seq, \
             mabox_revision_seq CASCADE;",
        )
        .expect("drop mabox tables and sequences");
}

fn key(tenant: &str, sandbox: &str) -> SandboxKey {
    SandboxKey::new(tenant, SandboxId::new(sandbox).expect("sandbox id")).expect("sandbox key")
}

fn spec_with_leases(hard_ms: Option<u64>, lease_ms: Option<u64>) -> SandboxSpec {
    SandboxSpec {
        image_ref: "/rootfs.ext4".into(),
        vcpu_count: 2,
        memory_mib: 512,
        hard_ttl: hard_ms.map(Duration::from_millis),
        lease_ttl: lease_ms.map(Duration::from_millis),
        renewal_window: Duration::from_millis(5_000),
    }
}

fn rich_policy(autopause_enabled: bool, idle_ttl_ms: u64, grace_period_ms: u64) -> SandboxPolicy {
    SandboxPolicy {
        profile: None,
        pool: mabox_control::DEFAULT_POOL_ID.into(),
        autopause: AutopausePolicy {
            enabled: autopause_enabled,
            idle_ttl_ms,
            grace_period_ms,
        },
        network: NetworkPolicy {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Allow,
            rules: vec![NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Deny,
                cidr: "169.254.169.254/32".into(),
                port_start: 80,
                port_end: 80,
                protocol: "tcp".into(),
            }],
            ..NetworkPolicy::default()
        },
        vaults: vec![VaultRef {
            name: "api-key".into(),
            secret_ref: "gcp://secret/api-key".into(),
            mount_path: "/run/secrets/api-key".into(),
            read_only: true,
        }],
        mounts: vec![MountSpec {
            name: "workspace".into(),
            source: "gcs://bucket/workspace".into(),
            mount_path: "/workspace".into(),
            read_only: false,
            ..MountSpec::default()
        }],
        secrets: Vec::new(),
        ..SandboxPolicy::default()
    }
}

fn strip_dynamic_timestamps(mut state: ControlState) -> ControlState {
    for event in &mut state.audit_events {
        if event.actor == "control-plane" {
            event.at_unix_ms = 0;
        }
    }
    for sandbox in &mut state.sandboxes {
        if sandbox.last_activity_unix_ms > 1_000_000_000_000 {
            sandbox.last_activity_unix_ms = 0;
        }
    }
    for checkpoint in &mut state.checkpoints {
        if checkpoint.created_unix_ms > 1_000_000_000_000 {
            checkpoint.created_unix_ms = 0;
        }
    }
    state
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_store_full_lifecycle_matches_memory_store() {
    let schema = TestSchema::new("lifecycle");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let mut mem = ControlPlane::new(MemoryStore::default());
    let mut pg = ControlPlane::new(NormalizedPostgresStore::new(dsn.clone()));

    pg.check_ready().expect("normalized store ready");

    let node_a = NodeId::new("node-a").expect("node-a");
    let node_b = NodeId::new("node-b").expect("node-b");
    let sb1 = key("tenant-alpha", "sb-primary");
    let sb2 = key("tenant-alpha", "sb-hard-expiring");
    let sb3 = key("tenant-beta", "sb-no-autopause");
    let sb_fork = key("tenant-alpha", "sb-forked");

    // 1. Create with rich policies + idempotent replay + conflict.
    let policy1 = rich_policy(true, 10_000, 2_000);
    let create_req = CreateRequest {
        key: sb1.clone(),
        spec: spec_with_leases(Some(100_000), Some(30_000)),
        idempotency_key: IdempotencyKey::new("create-sb1").expect("idem"),
        now_unix_ms: 1_000,
    };
    let c_mem = mem
        .create_with_policy(create_req.clone(), policy1.clone())
        .expect("mem create");
    let c_pg = pg
        .create_with_policy(create_req.clone(), policy1.clone())
        .expect("pg create");
    assert_eq!(c_pg, c_mem);
    assert!(!c_pg.replayed);

    let replay_mem = mem
        .create_with_policy(create_req.clone(), policy1.clone())
        .expect("mem replay");
    let replay_pg = pg
        .create_with_policy(create_req, policy1)
        .expect("pg replay");
    assert_eq!(replay_pg, replay_mem);
    assert!(replay_pg.replayed);

    assert!(matches!(
        pg.create_with_policy(
            CreateRequest {
                key: sb1.clone(),
                spec: spec_with_leases(Some(200_000), Some(30_000)),
                idempotency_key: IdempotencyKey::new("create-sb1").expect("idem"),
                now_unix_ms: 1_000,
            },
            rich_policy(true, 10_000, 2_000),
        ),
        Err(ControlError::IdempotencyConflict)
    ));

    // Additional sandboxes for autopause filtering edge cases.
    let req2 = CreateRequest {
        key: sb2.clone(),
        spec: spec_with_leases(Some(12_000), Some(10_000)),
        idempotency_key: IdempotencyKey::new("create-sb2").expect("idem"),
        now_unix_ms: 1_000,
    };
    let pol2 = rich_policy(true, 5_000, 1_000);
    mem.create_with_policy(req2.clone(), pol2.clone())
        .expect("mem create sb2");
    pg.create_with_policy(req2, pol2).expect("pg create sb2");

    let req3 = CreateRequest {
        key: sb3.clone(),
        spec: spec_with_leases(None, None),
        idempotency_key: IdempotencyKey::new("create-sb3").expect("idem"),
        now_unix_ms: 1_000,
    };
    mem.create(req3.clone()).expect("mem create sb3");
    pg.create(req3).expect("pg create sb3");

    // 2. Heartbeat (create + update).
    for (node, cpu, mem_mib, now) in [
        (&node_a, 8, 16_384, 2_000),
        (&node_a, 16, 32_768, 2_500),
        (&node_b, 8, 16_384, 2_600),
    ] {
        mem.heartbeat(node.clone(), cpu, mem_mib, now)
            .expect("mem hb");
        pg.heartbeat(node.clone(), cpu, mem_mib, now)
            .expect("pg hb");
    }

    // 3. Assign nodes + verify indexed pending_node_commands JOIN.
    let cmd1_mem = mem
        .assign_node(
            &sb1,
            &node_a,
            1,
            IdempotencyKey::new("assign-1").expect("idem"),
        )
        .expect("mem assign 1");
    let cmd1_pg = pg
        .assign_node(
            &sb1,
            &node_a,
            1,
            IdempotencyKey::new("assign-1").expect("idem"),
        )
        .expect("pg assign 1");
    assert_eq!(cmd1_pg, cmd1_mem);

    let cmd2_mem = mem
        .assign_node(
            &sb2,
            &node_a,
            1,
            IdempotencyKey::new("assign-2").expect("idem"),
        )
        .expect("mem assign 2");
    let cmd2_pg = pg
        .assign_node(
            &sb2,
            &node_a,
            1,
            IdempotencyKey::new("assign-2").expect("idem"),
        )
        .expect("pg assign 2");
    assert_eq!(cmd2_pg, cmd2_mem);

    let cmd3_mem = mem
        .assign_node(
            &sb3,
            &node_b,
            1,
            IdempotencyKey::new("assign-3").expect("idem"),
        )
        .expect("mem assign 3");
    let cmd3_pg = pg
        .assign_node(
            &sb3,
            &node_b,
            1,
            IdempotencyKey::new("assign-3").expect("idem"),
        )
        .expect("pg assign 3");
    assert_eq!(cmd3_pg, cmd3_mem);

    assert_eq!(
        pg.pending_node_commands(&node_a).expect("pg pending a"),
        mem.pending_node_commands(&node_a).expect("mem pending a")
    );
    assert_eq!(
        pg.pending_node_commands(&node_b).expect("pg pending b"),
        mem.pending_node_commands(&node_b).expect("mem pending b")
    );

    // 4. Transition sandboxes to Running + stale fence rejection.
    for (sb, cmd) in [(&sb1, &cmd1_pg), (&sb2, &cmd2_pg), (&sb3, &cmd3_pg)] {
        let ev = NodeEvent {
            operation_id: cmd.operation_id.clone(),
            sandbox: sb.sandbox.as_str().to_owned(),
            generation: cmd.generation,
            fence_token: cmd.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        assert_eq!(
            pg.apply_node_event(sb, ev.clone()).expect("pg event"),
            mem.apply_node_event(sb, ev).expect("mem event")
        );
    }
    assert!(matches!(
        pg.apply_node_event(
            &sb1,
            NodeEvent {
                operation_id: cmd1_pg.operation_id.clone(),
                sandbox: sb1.sandbox.as_str().to_owned(),
                generation: cmd1_pg.generation,
                fence_token: cmd1_pg.fence_token + 99,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        ),
        Err(ControlError::StaleFence { .. })
    ));

    // 5. Exec + pending_node_execs + binary BYTEA stdout/stderr + get_operation.
    let exec_req = ExecRequest {
        request_id: 77,
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "echo hi".into()],
        cwd: Some("/workspace".into()),
        ..ExecRequest::default()
    };
    let exec_mem = mem
        .exec(
            &sb1,
            3,
            IdempotencyKey::new("exec-1").expect("idem"),
            exec_req.clone(),
        )
        .expect("mem exec");
    let exec_pg = pg
        .exec(
            &sb1,
            3,
            IdempotencyKey::new("exec-1").expect("idem"),
            exec_req,
        )
        .expect("pg exec");
    assert_eq!(exec_pg.operation_id, exec_mem.operation_id);
    assert_eq!(exec_pg.request, exec_mem.request);

    let pending_exec_pg = pg.pending_node_execs(&node_a).expect("pg pending exec");
    let pending_exec_mem = mem.pending_node_execs(&node_a).expect("mem pending exec");
    assert_eq!(pending_exec_pg, pending_exec_mem);
    assert_eq!(pending_exec_pg.len(), 1);

    let binary_stdout = vec![0_u8, 1, 2, 0xff, 0xfe, b'o', b'k', b'\n'];
    let binary_stderr = vec![0x80, 0x81, b'w', b'a', b'r', b'n'];
    let exec_result = NodeExecResult {
        operation_id: exec_pg.operation_id.clone(),
        sandbox: sb1.sandbox.as_str().to_owned(),
        generation: exec_pg.request.generation,
        fence_token: exec_pg.request.fence_token,
        request_id: 77,
        stdout: binary_stdout.clone(),
        stderr: binary_stderr.clone(),
        exit_code: 0,
        error: None,
        attestation: None,
    };
    assert_eq!(
        pg.apply_node_exec_result(&sb1, exec_result.clone())
            .expect("pg exec result"),
        mem.apply_node_exec_result(&sb1, exec_result)
            .expect("mem exec result")
    );
    let (fetched_op, fetched_res) = pg
        .get_operation(&exec_pg.operation_id)
        .expect("get_operation")
        .expect("operation exists");
    assert_eq!(fetched_op.kind, OperationKind::Exec);
    assert_eq!(fetched_op.phase, OperationPhase::Succeeded);
    let fetched_res = fetched_res.expect("exec result persisted");
    assert_eq!(fetched_res.stdout, binary_stdout);
    assert_eq!(fetched_res.stderr, binary_stderr);
    assert_eq!(
        pg.get_operation("op-does-not-exist").expect("missing op"),
        None
    );

    // 6. Lease renewal updates last_activity_unix_ms & autopause_due_at_unix_ms.
    let renew_mem = mem
        .renew_lease(&sb1, 4, 20_000, 3_000)
        .expect("mem renew sb1");
    let renew_pg = pg
        .renew_lease(&sb1, 4, 20_000, 3_000)
        .expect("pg renew sb1");
    assert_eq!(renew_pg, renew_mem);
    assert_eq!(pg.get(&sb1).expect("pg get sb1"), renew_pg);

    // 7. Autopause indexed query parity across timestamps:
    //    - sb1: last_activity=3_000, idle_ttl=10_000 -> due at 13_000, grace at 15_000, hard=101_000
    //    - sb2: last_activity=1_000, idle_ttl=5_000  -> due at 6_000, hard=13_000
    //    - sb3: autopause disabled
    for probe_ts in [5_999, 6_000, 12_999, 13_000, 15_000, 101_000] {
        assert_eq!(
            pg.autopause_due(probe_ts).expect("pg autopause"),
            mem.autopause_due(probe_ts).expect("mem autopause"),
            "autopause_due mismatch at timestamp {probe_ts}"
        );
    }
    // At 15_000: sb2 is hard-expired (13_000), sb1 is past grace (15_000).
    let rec_mem = mem.reconcile_autopause(15_000).expect("mem reconcile");
    let rec_pg = pg.reconcile_autopause(15_000).expect("pg reconcile");
    assert_eq!(rec_pg, rec_mem);
    assert_eq!(rec_pg.len(), 1);
    assert_eq!(rec_pg[0].sandbox.key, sb1);

    // Complete pause with checkpoint.
    let pause_cmd = rec_pg[0].command.clone().expect("pause command");
    let pause_ev = NodeEvent {
        operation_id: pause_cmd.operation_id,
        sandbox: sb1.sandbox.as_str().to_owned(),
        generation: pause_cmd.generation,
        fence_token: pause_cmd.fence_token,
        observed: SandboxStateWire::Paused,
        checkpoint: Some(mabox_control::CheckpointRef {
            source_sandbox: sb1.sandbox.as_str().to_owned(),
            checkpoint_id: "autopause-sb-primary-3000".into(),
        }),
        error: None,
        attestation: None,
    };
    assert_eq!(
        pg.apply_node_event(&sb1, pause_ev.clone())
            .expect("pg paused"),
        mem.apply_node_event(&sb1, pause_ev).expect("mem paused")
    );

    // 8. Fork + restore on node-b + resume sb1 + node restart + destroy + audit.
    let fork_mem = mem
        .fork(
            &sb1,
            sb_fork.clone(),
            IdempotencyKey::new("fork-1").expect("idem"),
            16_000,
        )
        .expect("mem fork");
    let fork_pg = pg
        .fork(
            &sb1,
            sb_fork.clone(),
            IdempotencyKey::new("fork-1").expect("idem"),
            16_000,
        )
        .expect("pg fork");
    assert_eq!(fork_pg, fork_mem);

    let restore_mem = mem
        .restore(
            &sb_fork,
            &node_b,
            1,
            IdempotencyKey::new("restore-1").expect("idem"),
        )
        .expect("mem restore");
    let restore_pg = pg
        .restore(
            &sb_fork,
            &node_b,
            1,
            IdempotencyKey::new("restore-1").expect("idem"),
        )
        .expect("pg restore");
    assert_eq!(restore_pg, restore_mem);

    let resume_mem = mem
        .resume(&sb1, 7, IdempotencyKey::new("resume-1").expect("idem"))
        .expect("mem resume");
    let resume_pg = pg
        .resume(&sb1, 7, IdempotencyKey::new("resume-1").expect("idem"))
        .expect("pg resume");
    assert_eq!(resume_pg, resume_mem);

    // Node B restarts: sb3 (Running) and sb_fork (Creating) on node-b fail closed.
    assert_eq!(
        pg.reconcile_node_restart(&node_b).expect("pg restart"),
        mem.reconcile_node_restart(&node_b).expect("mem restart")
    );

    // Destroy sb2 on node-a.
    let destroy_mem = mem
        .destroy(&sb2, 3, IdempotencyKey::new("destroy-sb2").expect("idem"))
        .expect("mem destroy");
    let destroy_pg = pg
        .destroy(&sb2, 3, IdempotencyKey::new("destroy-sb2").expect("idem"))
        .expect("pg destroy");
    assert_eq!(destroy_pg, destroy_mem);
    let destroy_cmd = destroy_pg.command.expect("destroy command");
    let stop_ev = NodeEvent {
        operation_id: destroy_cmd.operation_id,
        sandbox: sb2.sandbox.as_str().to_owned(),
        generation: destroy_cmd.generation,
        fence_token: destroy_cmd.fence_token,
        observed: SandboxStateWire::Stopped,
        checkpoint: None,
        error: None,
        attestation: None,
    };
    let stopped_pg = pg.apply_node_event(&sb2, stop_ev.clone()).expect("pg stop");
    let stopped_mem = mem.apply_node_event(&sb2, stop_ev).expect("mem stop");
    assert_eq!(stopped_pg, stopped_mem);
    assert_eq!(stopped_pg.observed, SandboxState::Stopped);
    assert_eq!(stopped_pg.desired, DesiredState::Stopped);
    assert_eq!(stopped_pg.assigned_node, None);

    // Explicit audit record.
    let audit_mem = mem
        .record_audit(
            "tenant-alpha",
            "sb-primary",
            "gateway.inspect",
            "tester",
            20_000,
            None,
            json!({"ok": true}),
        )
        .expect("mem audit");
    let audit_pg = pg
        .record_audit(
            "tenant-alpha",
            "sb-primary",
            "gateway.inspect",
            "tester",
            20_000,
            None,
            json!({"ok": true}),
        )
        .expect("pg audit");
    assert_eq!(audit_pg, audit_mem);

    // Compare complete state against MemoryStore AND against a fresh cold store instance.
    let mem_state = strip_dynamic_timestamps(mem.state().expect("mem state"));
    let pg_state = strip_dynamic_timestamps(pg.state().expect("pg state"));
    assert_eq!(pg_state, mem_state);

    let cold_pg = ControlPlane::new(NormalizedPostgresStore::new(dsn.clone()));
    let cold_state = strip_dynamic_timestamps(cold_pg.state().expect("cold pg state"));
    assert_eq!(cold_state, mem_state);
    assert_eq!(
        cold_pg.audit_events().expect("cold audit").len(),
        mem_state.audit_events.len()
    );

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_store_enforces_optimistic_concurrency_under_parallel_writers() {
    let schema = TestSchema::new("concurrency");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    // Part A: deterministic optimistic revision conflict between two handles.
    let mut store_a = NormalizedPostgresStore::new(dsn.clone());
    let mut store_b = NormalizedPostgresStore::new(dsn.clone());
    let before = store_a.load().expect("load empty");

    let mut plane_tmp = ControlPlane::new(MemoryStore::default());
    plane_tmp
        .create(CreateRequest {
            key: key("t1", "winner"),
            spec: spec_with_leases(None, None),
            idempotency_key: IdempotencyKey::new("win").expect("idem"),
            now_unix_ms: 100,
        })
        .expect("winner state");
    let state_a = plane_tmp.state().expect("state a");

    let mut plane_tmp_b = ControlPlane::new(MemoryStore::default());
    plane_tmp_b
        .create(CreateRequest {
            key: key("t1", "loser"),
            spec: spec_with_leases(None, None),
            idempotency_key: IdempotencyKey::new("lose").expect("idem"),
            now_unix_ms: 100,
        })
        .expect("loser state");
    let state_b = plane_tmp_b.state().expect("state b");

    store_a.commit(&before, &state_a).expect("winner commits");
    let conflict = store_b.commit(&before, &state_b);
    assert!(
        matches!(conflict, Err(StoreError::Conflict)),
        "expected Conflict, got {conflict:?}"
    );
    let persisted = store_b.load().expect("reload after conflict");
    assert_eq!(persisted.sandboxes.len(), 1);
    assert_eq!(persisted.sandboxes[0].sandbox, "winner");

    // Part B: 8 concurrent threads creating 80 distinct sandboxes in parallel
    // MUST incur ZERO optimistic conflicts thanks to lock-free PG sequences +
    // row-level MVCC inserts (no hot meta row or FOR UPDATE lock).
    reset_tables(&dsn);
    let shared_store = NormalizedPostgresStore::new(dsn.clone());
    let workers = 8_usize;
    let per_worker = 10_usize;
    let conflicts = AtomicUsize::new(0);

    thread::scope(|scope| {
        for worker in 0..workers {
            let store = shared_store.clone();
            let conflicts = &conflicts;
            scope.spawn(move || {
                let mut plane = ControlPlane::new(store);
                for idx in 0..per_worker {
                    let sb_name = format!("race-w{worker}-s{idx}");
                    let req = CreateRequest {
                        key: key("tenant-race", &sb_name),
                        spec: spec_with_leases(None, None),
                        idempotency_key: IdempotencyKey::new(format!("idem-{sb_name}"))
                            .expect("idem"),
                        now_unix_ms: 1_000 + (worker * 100 + idx) as u64,
                    };
                    match plane.create(req) {
                        Ok(_) => {}
                        Err(ControlError::Store(StoreError::Conflict)) => {
                            conflicts.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => panic!("unexpected error under concurrency: {other}"),
                    }
                }
            });
        }
    });

    assert_eq!(
        conflicts.load(Ordering::Relaxed),
        0,
        "distinct sandbox creates must incur zero conflicts"
    );
    let verifier = ControlPlane::new(shared_store.clone());
    let final_state = verifier.state().expect("final state");
    assert_eq!(final_state.sandboxes.len(), workers * per_worker);
    assert_eq!(final_state.operations.len(), workers * per_worker);
    assert_eq!(final_state.idempotency.len(), workers * per_worker);
    assert_eq!(final_state.audit_events.len(), workers * per_worker);

    // Part C: 8 threads racing renew_lease on the SAME sandbox with expected_revision = 1
    // -> EXACTLY 1 succeeds and 7 get RevisionConflict.
    let target = key("tenant-race", "race-w0-s0");
    let renew_wins = AtomicUsize::new(0);
    let renew_conflicts = AtomicUsize::new(0);
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = shared_store.clone();
            let target = target.clone();
            let renew_wins = &renew_wins;
            let renew_conflicts = &renew_conflicts;
            scope.spawn(move || {
                let mut plane = ControlPlane::new(store);
                match plane.renew_lease(&target, 1, 5_000, 10_000 + worker as u64) {
                    Ok(record) => {
                        assert_eq!(record.revision, 2);
                        renew_wins.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(ControlError::RevisionConflict { expected: 1, .. }) => {
                        renew_conflicts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected same-sandbox renew error: {other}"),
                }
            });
        }
    });
    assert_eq!(renew_wins.load(Ordering::Relaxed), 1);
    assert_eq!(renew_conflicts.load(Ordering::Relaxed), workers - 1);

    // Part D: 8 threads racing create with the SAME (tenant, idempotency_key)
    // -> EXACTLY 1 creates (replayed: false) and 7 replay (replayed: true), 0 errors.
    let created = AtomicUsize::new(0);
    let replayed = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..workers {
            let store = shared_store.clone();
            let created = &created;
            let replayed = &replayed;
            scope.spawn(move || {
                let mut plane = ControlPlane::new(store);
                let result = plane
                    .create(CreateRequest {
                        key: key("tenant-race", "idem-shared-sb"),
                        spec: spec_with_leases(None, None),
                        idempotency_key: IdempotencyKey::new("idem-shared-key").expect("idem"),
                        now_unix_ms: 20_000,
                    })
                    .expect("concurrent idempotent create must succeed or replay");
                if result.replayed {
                    replayed.fetch_add(1, Ordering::Relaxed);
                } else {
                    created.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(created.load(Ordering::Relaxed), 1);
    assert_eq!(replayed.load(Ordering::Relaxed), workers - 1);
    println!(
        "lock-free parallel PG17 concurrency test passed: {} distinct creates with 0 conflicts, 1/{workers} same-sandbox CAS winner, 1/{workers} idempotent creator + {} replays",
        final_state.sandboxes.len(),
        replayed.load(Ordering::Relaxed),
    );

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_store_writes_only_delta_rows_and_uses_autopause_index() {
    let schema = TestSchema::new("delta");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let mut plane = ControlPlane::new(NormalizedPostgresStore::new(dsn.clone()));
    let node = NodeId::new("node-delta").expect("node");
    plane
        .heartbeat(node.clone(), 32, 65_536, 1_000)
        .expect("hb");

    for idx in 0..50_u64 {
        let sb = key("t-delta", &format!("sb-{idx:03}"));
        plane
            .create_with_policy(
                CreateRequest {
                    key: sb.clone(),
                    spec: spec_with_leases(None, Some(60_000)),
                    idempotency_key: IdempotencyKey::new(format!("c-{idx}")).expect("idem"),
                    now_unix_ms: 1_000 + idx * 100,
                },
                rich_policy(true, 10_000, 1_000),
            )
            .expect("create");
        let cmd = plane
            .assign_node(
                &sb,
                &node,
                1,
                IdempotencyKey::new(format!("a-{idx}")).expect("idem"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &sb,
                NodeEvent {
                    operation_id: cmd.operation_id,
                    sandbox: sb.sandbox.as_str().to_owned(),
                    generation: cmd.generation,
                    fence_token: cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");
    }

    let mut stats_client = PostgresStore::connect_dsn(&dsn).expect("stats client");
    let snapshot_xmins = |client: &mut postgres::Client,
                          table: &str,
                          key_col: &str|
     -> std::collections::HashMap<String, String> {
        client
            .query(&format!("SELECT {key_col}, xmin::text FROM {table}"), &[])
            .expect("xmin query")
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
            .collect()
    };

    let sb_before_renew = snapshot_xmins(&mut stats_client, "mabox_sandboxes", "sandbox_id");
    let op_before_renew = snapshot_xmins(&mut stats_client, "mabox_operations", "operation_id");
    let idem_before_renew = snapshot_xmins(
        &mut stats_client,
        "mabox_idempotency_keys",
        "idempotency_key",
    );
    let audit_before_renew = snapshot_xmins(&mut stats_client, "mabox_audit_events", "event_id");

    // One lease renewal must update ONLY 1 sandbox row (`sb-025`), leaving all
    // other 49 sandboxes, operations, idempotency keys, and audit events untouched.
    plane
        .renew_lease(&key("t-delta", "sb-025"), 3, 30_000, 9_000)
        .expect("renew sb-025");

    let sb_after_renew = snapshot_xmins(&mut stats_client, "mabox_sandboxes", "sandbox_id");
    let op_after_renew = snapshot_xmins(&mut stats_client, "mabox_operations", "operation_id");
    let idem_after_renew = snapshot_xmins(
        &mut stats_client,
        "mabox_idempotency_keys",
        "idempotency_key",
    );
    let audit_after_renew = snapshot_xmins(&mut stats_client, "mabox_audit_events", "event_id");

    let changed_sandboxes = sb_after_renew
        .iter()
        .filter(|(id, xmin)| sb_before_renew.get(*id) != Some(*xmin))
        .map(|(id, _)| id.clone())
        .collect::<Vec<_>>();
    assert_eq!(changed_sandboxes, vec!["sb-025".to_owned()]);
    assert_eq!(op_after_renew, op_before_renew);
    assert_eq!(idem_after_renew, idem_before_renew);
    assert_eq!(audit_after_renew, audit_before_renew);

    // One new create must insert ONLY 1 row per table without touching any
    // previously committed rows' MVCC xmins.
    plane
        .create(CreateRequest {
            key: key("t-delta", "sb-050"),
            spec: spec_with_leases(None, None),
            idempotency_key: IdempotencyKey::new("c-50").expect("idem"),
            now_unix_ms: 9_500,
        })
        .expect("create 50");

    let sb_after_create = snapshot_xmins(&mut stats_client, "mabox_sandboxes", "sandbox_id");
    let op_after_create = snapshot_xmins(&mut stats_client, "mabox_operations", "operation_id");
    let idem_after_create = snapshot_xmins(
        &mut stats_client,
        "mabox_idempotency_keys",
        "idempotency_key",
    );
    let audit_after_create = snapshot_xmins(&mut stats_client, "mabox_audit_events", "event_id");

    assert_eq!(sb_after_create.len(), sb_after_renew.len() + 1);
    for (id, prev_xmin) in &sb_after_renew {
        assert_eq!(
            sb_after_create.get(id),
            Some(prev_xmin),
            "untouched sandbox {id} rewritten"
        );
    }
    assert_eq!(op_after_create.len(), op_after_renew.len() + 1);
    for (id, prev_xmin) in &op_after_renew {
        assert_eq!(
            op_after_create.get(id),
            Some(prev_xmin),
            "untouched op {id} rewritten"
        );
    }
    assert_eq!(idem_after_create.len(), idem_after_renew.len() + 1);
    assert_eq!(audit_after_create.len(), audit_after_renew.len() + 1);
    for (id, prev_xmin) in &audit_after_renew {
        assert_eq!(
            audit_after_create.get(id),
            Some(prev_xmin),
            "untouched audit event {id} rewritten"
        );
    }

    // Verify PostgreSQL planner can use idx_mabox_sandboxes_autopause_due for autopause_due.
    stats_client
        .batch_execute("ANALYZE mabox_sandboxes; SET enable_seqscan = off;")
        .expect("analyze");
    let explain: serde_json::Value = stats_client
        .query_one(
            "EXPLAIN (FORMAT JSON) \
             SELECT tenant_id, sandbox_id \
             FROM mabox_sandboxes \
             WHERE autopause_enabled = TRUE \
               AND observed = 'Running' \
               AND autopause_due_at_unix_ms IS NOT NULL \
               AND autopause_due_at_unix_ms <= 12000 \
               AND (lease_hard_deadline_unix_ms IS NULL OR lease_hard_deadline_unix_ms > 12000)",
            &[],
        )
        .expect("explain")
        .get(0);
    let plan_text = explain.to_string();
    assert!(
        plan_text.contains("idx_mabox_sandboxes_autopause_due"),
        "expected partial autopause index in query plan, got {plan_text}"
    );

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
fn normalized_store_direct_save_migrates_from_jsonb_and_supports_deletes() {
    let schema = TestSchema::new("migrate");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    // Build state in legacy JSONB PostgresStore.
    let mut jsonb_plane = ControlPlane::new(PostgresStore::new(dsn.clone()));
    for idx in 0..5_u64 {
        jsonb_plane
            .create(CreateRequest {
                key: key("t-mig", &format!("mig-{idx}")),
                spec: spec_with_leases(None, None),
                idempotency_key: IdempotencyKey::new(format!("mig-{idx}")).expect("idem"),
                now_unix_ms: 1_000 + idx,
            })
            .expect("jsonb create");
    }
    let exported = jsonb_plane.state().expect("export jsonb state");

    // Migrate directly via NormalizedPostgresStore::save().
    let mut normalized = NormalizedPostgresStore::new(dsn.clone());
    normalized.save(&exported).expect("migrate save");
    assert_eq!(normalized.load().expect("load migrated"), exported);

    // Mutate via direct save (deleting 2 sandboxes) and verify stale save conflicts.
    let mut trimmed = exported.clone();
    trimmed.sandboxes.truncate(3);
    // Simulate a stale save with the same store_revision -> must fail with Conflict.
    assert!(matches!(
        normalized.save(&trimmed),
        Err(StoreError::Conflict)
    ));

    // Bump store_revision via JSONB save or a real ControlPlane step, then verify delete via save.
    let mut normalized_plane = ControlPlane::new(normalized);
    normalized_plane
        .create(CreateRequest {
            key: key("t-mig", "mig-after"),
            spec: spec_with_leases(None, None),
            idempotency_key: IdempotencyKey::new("mig-after").expect("idem"),
            now_unix_ms: 2_000,
        })
        .expect("create after migration");
    let final_state = normalized_plane.state().expect("post-migration state");
    assert_eq!(final_state.sandboxes.len(), 6);

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
fn normalized_store_reclaims_expired_leases_and_prunes_aged_history() {
    let schema = TestSchema::new("reap_prune");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let store = NormalizedPostgresStore::new(dsn.clone());
    let mut plane = ControlPlane::new(store.clone());
    let node_a = NodeId::new("node-a").expect("node-a");
    plane
        .heartbeat(node_a.clone(), 8, 16_384, 1_000)
        .expect("hb");

    // Verify PG17 schema durability (permanent/logged mabox_nodes so Cordoned/Draining/Retired
    // lifecycle states survive crash/failover; fillfactor=70 on mabox_sandboxes).
    let mut raw = PostgresStore::connect_dsn(&dsn).expect("raw pg");
    let node_persistence: String = raw
        .query_one(
            "SELECT relpersistence::text FROM pg_class WHERE relname = 'mabox_nodes' \
             AND relnamespace = current_schema()::regnamespace",
            &[],
        )
        .expect("nodes catalog")
        .get(0);
    assert_eq!(node_persistence, "p");

    let sb_assigned = key("t-reap", "sb-pg-assigned");
    plane
        .create(CreateRequest {
            key: sb_assigned.clone(),
            spec: spec_with_leases(Some(5_000), Some(5_000)),
            idempotency_key: IdempotencyKey::new("pg-reap-1").expect("idem"),
            now_unix_ms: 1_000,
        })
        .expect("create assigned");
    let cmd = plane
        .assign_node(
            &sb_assigned,
            &node_a,
            1,
            IdempotencyKey::new("pg-reap-assign-1").expect("idem"),
        )
        .expect("assign");
    plane
        .apply_node_event(
            &sb_assigned,
            NodeEvent {
                operation_id: cmd.operation_id,
                sandbox: "sb-pg-assigned".into(),
                generation: cmd.generation,
                fence_token: cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .expect("running");

    let sb_unassigned = key("t-reap", "sb-pg-unassigned");
    plane
        .create(CreateRequest {
            key: sb_unassigned.clone(),
            spec: spec_with_leases(Some(5_000), Some(5_000)),
            idempotency_key: IdempotencyKey::new("pg-reap-2").expect("idem"),
            now_unix_ms: 1_000,
        })
        .expect("create unassigned");

    assert_eq!(plane.expired_leases_due(5_999).expect("not due").len(), 0);
    assert_eq!(plane.expired_leases_due(6_000).expect("due").len(), 2);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let reaped = rt
        .block_on(store.reconcile_expired_leases_async(6_000))
        .expect("pg reconcile expired");
    assert_eq!(reaped.len(), 2);
    assert_eq!(
        plane.get(&sb_assigned).expect("assigned").desired,
        DesiredState::Stopped
    );
    assert_eq!(
        plane.get(&sb_unassigned).expect("unassigned").observed,
        SandboxState::Stopped
    );
    assert_eq!(
        rt.block_on(store.active_sandbox_count_async("t-reap"))
            .expect("count"),
        1
    );

    // Record aged audit event and verify bounded CTE prune.
    plane
        .record_audit(
            "t-reap",
            "sb-pg-unassigned",
            "custom.aged",
            "tester",
            500,
            None,
            json!({"aged": true}),
        )
        .expect("old audit");
    let pruned = rt
        .block_on(store.prune_history_async(Some(1_000), Some(i64::MAX as u64), 100))
        .expect("pg prune");
    assert_eq!(pruned.audit_events_deleted, 1);
    assert!(pruned.operations_deleted >= 2);

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_store_wave7_metrics_rebalance_claim_and_ha_autoscaler_lease() {
    let schema = TestSchema::new("wave7");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let store = NormalizedPostgresStore::new(dsn.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    // 1) Create unassigned sandbox, heartbeat with mild overcommit metrics, and auto-claim!
    let sb_key = key("t-w7", "sb-pg-w7");
    rt.block_on(store.create_with_policy_async(
        &CreateRequest {
            key: sb_key.clone(),
            spec: spec_with_leases(Some(60_000), Some(60_000)),
            idempotency_key: IdempotencyKey::new("pg-w7-cr").expect("idem"),
            now_unix_ms: 1_000,
        },
        &mabox_control::SandboxPolicy::default(),
    ))
    .expect("create");
    assert_eq!(
        rt.block_on(store.queue_pending_assignment_async(&sb_key, 1))
            .expect("queue pending"),
        1
    );

    let seed = NodeId::new("pg-seed-1").expect("seed");
    rt.block_on(store.heartbeat_with_metrics_async(
        &seed,
        mabox_control::NodeHeartbeatMetrics {
            capacity_cpu: 6,
            capacity_memory_mib: 12_288,
            physical_cpu: 4,
            physical_memory_mib: 8_192,
            host_memory_used_pct: 42,
            host_cpu_used_pct: 37,
            preempting: false,
            ..mabox_control::NodeHeartbeatMetrics::default()
        },
        2_000,
    ))
    .expect("hb metrics");

    let claimed = rt
        .block_on(store.claim_pending_assignments_async(
            mabox_control::SchedulerStrategy::MostLoaded,
            2_000,
            60_000,
        ))
        .expect("claim pending");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].0, seed);

    let loaded = rt.block_on(store.load_async()).expect("load");
    let cap = loaded
        .node_capacities()
        .into_iter()
        .find(|n| n.id == "pg-seed-1")
        .expect("seed cap");
    assert_eq!(cap.physical_cpu, 4);
    assert_eq!(cap.physical_memory_mib, 8_192);
    assert_eq!(cap.host_memory_used_pct, 42);
    assert_eq!(cap.host_cpu_used_pct, 37);
    assert!(!cap.preempting);

    // 2) Lock-free 1-RTT SQL CAS autoscaler lease across concurrent Cloud Run replicas!
    let l1 = rt
        .block_on(store.try_acquire_autoscaler_lease_async("cr-rev-1", 10_000, 30_000))
        .expect("acquire 1");
    assert!(l1.is_some());
    let l2 = rt
        .block_on(store.try_acquire_autoscaler_lease_async("cr-rev-2", 15_000, 30_000))
        .expect("contend 2");
    assert!(l2.is_none(), "live lease must block second replica");
    let mut idle = std::collections::BTreeMap::new();
    idle.insert("pg-burst-1".to_owned(), 10_000);
    rt.block_on(store.commit_autoscaler_state_async("cr-rev-1", &idle, true))
        .expect("commit 1");
    let l2_after = rt
        .block_on(store.try_acquire_autoscaler_lease_async("cr-rev-2", 16_000, 30_000))
        .expect("acquire 2 after release")
        .expect("released lease acquired");
    assert_eq!(l2_after.get("pg-burst-1"), Some(&10_000));

    // 3) Rebalance endpoint dry_run succeeds cleanly on normalized PG17!
    let rebal = rt
        .block_on(
            store.execute_rebalance_step_async(&mabox_control::RebalanceConfig::default(), true),
        )
        .expect("rebalance");
    assert_eq!(rebal.planned.len(), 0);

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_postgres_wave8_multi_pool_isolation_active_ingress_and_route_lookup() {
    let schema = TestSchema::new("wave8");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let store = NormalizedPostgresStore::new(dsn.clone());

    let us_node = NodeId::new("pg-us-1").expect("us");
    let eu_node = NodeId::new("pg-eu-1").expect("eu");
    rt.block_on(store.heartbeat_with_metrics_async(
        &us_node,
        mabox_control::NodeHeartbeatMetrics {
            capacity_cpu: 4,
            capacity_memory_mib: 8_192,
            physical_cpu: 4,
            physical_memory_mib: 8_192,
            host_memory_used_pct: 20,
            host_cpu_used_pct: 0,
            preempting: false,
            pool: "gcp-us".to_owned(),
            active_ingress_sandboxes: vec!["pg-sb-vnc".to_owned()],
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: vec!["cp:tmpl-py-v1/golden-v1".to_owned()],
            ..mabox_control::NodeHeartbeatMetrics::default()
        },
        1_000,
    ))
    .expect("hb us");
    rt.block_on(store.heartbeat_with_metrics_async(
        &eu_node,
        mabox_control::NodeHeartbeatMetrics {
            capacity_cpu: 4,
            capacity_memory_mib: 8_192,
            physical_cpu: 4,
            physical_memory_mib: 8_192,
            host_memory_used_pct: 10,
            host_cpu_used_pct: 0,
            preempting: false,
            pool: "hetzner-eu".to_owned(),
            active_ingress_sandboxes: Vec::new(),
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            ..mabox_control::NodeHeartbeatMetrics::default()
        },
        1_000,
    ))
    .expect("hb eu");

    let mut us_policy = rich_policy(true, 5_000, 1_000);
    us_policy.pool = "gcp-us".to_owned();

    let vnc_key = SandboxKey::new("t-w8", SandboxId::new("pg-sb-vnc").unwrap()).unwrap();
    let idle_key = SandboxKey::new("t-w8", SandboxId::new("pg-sb-idle").unwrap()).unwrap();
    for (idx, key) in [&vnc_key, &idle_key].into_iter().enumerate() {
        rt.block_on(store.create_with_policy_async(
            &CreateRequest {
                key: key.clone(),
                spec: spec_with_leases(None, None),
                idempotency_key: IdempotencyKey::new(format!("pg-w8-cr-{idx}")).unwrap(),
                now_unix_ms: 1_000,
            },
            &us_policy,
        ))
        .expect("create");
    }

    // 1) 1-RTT SQL cross-pool assignment onto hetzner-eu must fail closed!
    let cross_err = rt
        .block_on(store.assign_node_async(
            &vnc_key,
            &eu_node,
            1,
            &IdempotencyKey::new("pg-bad-cross").unwrap(),
        ))
        .expect_err("cross-pool assign must fail closed");
    assert!(matches!(cross_err, ControlError::InvalidNodeState(_)));

    // 2) Assign both sandboxes onto same-pool pg-us-1 and bring them Running.
    for (idx, (key, name)) in [(&vnc_key, "pg-sb-vnc"), (&idle_key, "pg-sb-idle")]
        .into_iter()
        .enumerate()
    {
        let cmd = rt
            .block_on(store.assign_node_async(
                key,
                &us_node,
                1,
                &IdempotencyKey::new(format!("pg-good-{idx}")).unwrap(),
            ))
            .expect("assign us");
        rt.block_on(store.apply_node_event_at_async(
            key,
            &mabox_control::NodeEvent {
                operation_id: cmd.operation_id,
                sandbox: name.to_owned(),
                generation: cmd.generation,
                fence_token: cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            1_500,
        ))
        .expect("running");
    }

    // 3) find_sandbox_by_id_async returns exact pool + node metadata for mabox-edge-proxy.
    let route = rt
        .block_on(store.find_sandbox_by_id_async("pg-sb-vnc"))
        .expect("find route")
        .expect("some route");
    assert_eq!(route.pool_id(), "gcp-us");
    assert_eq!(route.assigned_node.as_deref(), Some("pg-us-1"));

    // 4) Active ingress stream protects `pg-sb-vnc` from autopause while `pg-sb-idle` pauses!
    let autopaused = rt
        .block_on(store.reconcile_autopause_async(20_000))
        .expect("reconcile autopause");
    assert_eq!(autopaused.len(), 1);
    assert_eq!(autopaused[0].sandbox.key.sandbox.as_str(), "pg-sb-idle");

    // Verify `pool` and `active_ingress_sandboxes` survive full state reload!
    let loaded = rt.block_on(store.load_async()).expect("load");
    let us_cap = loaded
        .node_capacities()
        .into_iter()
        .find(|n| n.id == "pg-us-1")
        .expect("us cap");
    assert_eq!(us_cap.pool, "gcp-us");
    assert_eq!(us_cap.active_ingress_count, 1);

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
fn normalized_postgres_wave9_edge_registry_ttl_pool_isolation_and_deregister() {
    let schema = TestSchema::new("wave9_edges");
    let dsn = schema.dsn().to_owned();
    let store = NormalizedPostgresStore::new(dsn.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    // Upsert edges across two distinct pools + one stale edge.
    let edges = [
        PersistedEdge {
            edge_id: "edge-us-1".to_owned(),
            pool: "gcp-us".to_owned(),
            tunnel_addr: "10.0.1.10:9443".to_owned(),
            public_addr: "https://edge-us-1.mabox.dev".to_owned(),
            connected_workers: 4,
            last_heartbeat_unix_ms: 100_000,
        },
        PersistedEdge {
            edge_id: "edge-us-2".to_owned(),
            pool: "gcp-us".to_owned(),
            tunnel_addr: "10.0.1.11:9443".to_owned(),
            public_addr: "https://edge-us-2.mabox.dev".to_owned(),
            connected_workers: 5,
            last_heartbeat_unix_ms: 102_000,
        },
        PersistedEdge {
            edge_id: "edge-us-stale".to_owned(),
            pool: "gcp-us".to_owned(),
            tunnel_addr: "10.0.1.99:9443".to_owned(),
            public_addr: String::new(),
            connected_workers: 0,
            last_heartbeat_unix_ms: 10_000,
        },
        PersistedEdge {
            edge_id: "edge-eu-1".to_owned(),
            pool: "hetzner-eu".to_owned(),
            tunnel_addr: "10.9.1.10:9443".to_owned(),
            public_addr: "https://edge-eu-1.mabox.dev".to_owned(),
            connected_workers: 2,
            last_heartbeat_unix_ms: 101_000,
        },
    ];
    for edge in &edges {
        rt.block_on(store.upsert_edge_async(edge))
            .expect("upsert edge");
    }

    // Pool-scoped healthy listing excludes stale edges and other pools.
    let us_healthy = rt
        .block_on(store.list_healthy_edges_async(Some("gcp-us"), 60_000))
        .expect("list us edges");
    assert_eq!(us_healthy.len(), 2);
    assert_eq!(us_healthy[0].edge_id, "edge-us-1");
    assert_eq!(us_healthy[1].edge_id, "edge-us-2");

    // Global healthy listing returns all pools above cutoff.
    let all_healthy = rt
        .block_on(store.list_healthy_edges_async(None, 60_000))
        .expect("list all edges");
    assert_eq!(all_healthy.len(), 3);

    // Upsert refreshes connected_workers and heartbeat timestamp cleanly in place.
    rt.block_on(store.upsert_edge_async(&PersistedEdge {
        edge_id: "edge-us-1".to_owned(),
        pool: "gcp-us".to_owned(),
        tunnel_addr: "10.0.1.10:9443".to_owned(),
        public_addr: "https://edge-us-1.mabox.dev".to_owned(),
        connected_workers: 9,
        last_heartbeat_unix_ms: 110_000,
    }))
    .expect("refresh edge-us-1");
    let refreshed = rt
        .block_on(store.list_healthy_edges_async(Some("gcp-us"), 105_000))
        .expect("list refreshed");
    assert_eq!(refreshed.len(), 1);
    assert_eq!(refreshed[0].edge_id, "edge-us-1");
    assert_eq!(refreshed[0].connected_workers, 9);

    // Graceful deregister removes edge cleanly.
    assert!(
        rt.block_on(store.delete_edge_async("edge-us-1"))
            .expect("delete edge-us-1")
    );
    assert!(
        !rt.block_on(store.delete_edge_async("edge-us-1"))
            .expect("second delete is false")
    );
    let after_del = rt
        .block_on(store.list_healthy_edges_async(Some("gcp-us"), 60_000))
        .expect("list after delete");
    assert_eq!(after_del.len(), 1);
    assert_eq!(after_del[0].edge_id, "edge-us-2");

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_store_persistent_volumes_v12_rwo_and_terminal_detach() {
    use mabox_control::{
        AttachVolumeRequest, CreateVolumeRequest, DetachVolumeRequest, VolumeDriverKind,
    };

    let schema = TestSchema::new("volumes_v12");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let store = NormalizedPostgresStore::new(dsn.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    // 1) Create volume (triggers V12 Expand migration `mabox_volumes`).
    let created = rt
        .block_on(store.create_volume_async(&CreateVolumeRequest {
            tenant: "t-pg-vol".to_owned(),
            volume_id: "pg-vol-1".to_owned(),
            driver: VolumeDriverKind::BlockUblk,
            access_mode: None,
            size_mib: Some(2048),
            shared_posix: None,
            labels: std::collections::BTreeMap::new(),
            now_unix_ms: 1_000,
        }))
        .expect("create pg volume");
    assert_eq!(created.epoch, 0);
    assert_eq!(created.size_mib, 2048);

    // 2) Attach Sandbox A -> epoch 1, owner_node recorded.
    let attached = rt
        .block_on(store.attach_volume_async(&AttachVolumeRequest {
            tenant: "t-pg-vol".to_owned(),
            volume_id: "pg-vol-1".to_owned(),
            sandbox_id: "sb-pg-a".to_owned(),
            mount_path: "/mnt/bench-volume".to_owned(),
            read_only: false,
            node_id: Some("node-pg-1".to_owned()),
            now_unix_ms: 2_000,
        }))
        .expect("attach sb-pg-a");
    assert_eq!(attached.epoch, 1);
    assert_eq!(attached.owner_node.as_deref(), Some("node-pg-1"));

    // 3) Concurrent RWO attach by Sandbox B MUST fail closed with VolumeConflict.
    let rwo_err = rt
        .block_on(store.attach_volume_async(&AttachVolumeRequest {
            tenant: "t-pg-vol".to_owned(),
            volume_id: "pg-vol-1".to_owned(),
            sandbox_id: "sb-pg-b".to_owned(),
            mount_path: "/mnt/bench-volume".to_owned(),
            read_only: false,
            node_id: Some("node-pg-1".to_owned()),
            now_unix_ms: 2_500,
        }))
        .expect_err("RWO conflict must reject second writer");
    assert!(rwo_err.to_string().contains("already attached"));

    // 4) Delete while attached MUST fail closed.
    let del_busy = rt
        .block_on(store.delete_volume_async("t-pg-vol", "pg-vol-1"))
        .expect_err("delete while attached must reject");
    assert!(del_busy.to_string().contains("while attached"));

    // 5) Terminal sandbox detach clears attachment & bumps epoch to 2.
    let detached_count = rt
        .block_on(store.detach_sandbox_volumes_async(
            "t-pg-vol",
            "sb-pg-a",
            Some("node-pg-1"),
            3_000,
        ))
        .expect("terminal detach");
    assert_eq!(detached_count, 1);
    let after_detach = rt
        .block_on(store.get_volume_async("t-pg-vol", "pg-vol-1"))
        .expect("get after detach")
        .expect("volume exists");
    assert_eq!(after_detach.epoch, 2);
    assert_eq!(after_detach.attachments.len(), 0);

    // 6) Reattach on Sandbox B succeeds (epoch 3), explicit detach (epoch 4), delete succeeds.
    let reattached = rt
        .block_on(store.attach_volume_async(&AttachVolumeRequest {
            tenant: "t-pg-vol".to_owned(),
            volume_id: "pg-vol-1".to_owned(),
            sandbox_id: "sb-pg-b".to_owned(),
            mount_path: "/mnt/bench-volume".to_owned(),
            read_only: false,
            node_id: Some("node-pg-1".to_owned()),
            now_unix_ms: 4_000,
        }))
        .expect("reattach sb-pg-b");
    assert_eq!(reattached.epoch, 3);
    let _ = rt
        .block_on(store.detach_volume_async(&DetachVolumeRequest {
            tenant: "t-pg-vol".to_owned(),
            volume_id: "pg-vol-1".to_owned(),
            sandbox_id: "sb-pg-b".to_owned(),
            node_id: Some("node-pg-1".to_owned()),
            durable_lsn: None,
            now_unix_ms: 5_000,
        }))
        .expect("explicit detach");
    let deleted = rt
        .block_on(store.delete_volume_async("t-pg-vol", "pg-vol-1"))
        .expect("delete pg volume");
    assert!(deleted.is_some());
    assert!(
        rt.block_on(store.get_volume_async("t-pg-vol", "pg-vol-1"))
            .expect("get after delete")
            .is_none()
    );

    reset_tables(&dsn);
}

#[test]
#[ignore = "requires MABOX_DATABASE_URL pointing to a live PostgreSQL instance"]
#[allow(clippy::too_many_lines)]
fn normalized_postgres_active_active_two_replica_wakeup_reconnect_and_stateless_services() {
    use std::sync::Arc;
    use std::time::Instant;

    use mabox_control::http_server::ControlServer;
    use mabox_control::{
        AttachVolumeRequest, CreateVolumeRequest, DetachVolumeRequest, VolumeDriverKind,
    };

    let schema = TestSchema::new("ha_notify_2rep");
    let dsn = schema.dsn().to_owned();
    reset_tables(&dsn);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("multi-thread tokio rt");

    rt.block_on(async {
        let store_a = Arc::new(NormalizedPostgresStore::new(dsn.clone()));
        let store_b = Arc::new(NormalizedPostgresStore::new(dsn.clone()));
        assert_ne!(
            store_a.replica_origin(),
            store_b.replica_origin(),
            "distinct replicas must carry distinct pg_notify origins"
        );
        store_a.check_ready_async().await.expect("schema ready");

        let replica_a =
            Arc::new(ControlServer::from_repository(Arc::clone(&store_a) as _).expect("replica A"));
        let replica_b =
            Arc::new(ControlServer::from_repository(Arc::clone(&store_b) as _).expect("replica B"));

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task_a = replica_a
            .spawn_postgres_wakeup_listener(shutdown_rx.clone())
            .expect("replica A spawns PG LISTEN task");
        let task_b = replica_b
            .spawn_postgres_wakeup_listener(shutdown_rx.clone())
            .expect("replica B spawns PG LISTEN task");

        let handle_a = replica_a.wakeup_bus_handle().expect("handle A");
        let handle_b = replica_b.wakeup_bus_handle().expect("handle B");
        let mut conn_a = handle_a.subscribe_connected();
        let mut conn_b = handle_b.subscribe_connected();
        tokio::time::timeout(Duration::from_secs(5), async {
            conn_a.wait_for(|&c| c).await.expect("A connected");
            conn_b.wait_for(|&c| c).await.expect("B connected");
        })
        .await
        .expect("both replicas subscribe to PG LISTEN channels");

        // 1) Register worker `node-ha-1` on Replica A (populates mabox_nodes).
        let node_id = NodeId::new("node-ha-1").expect("node id");
        let poll_register_body = serde_json::to_vec(&json!({
            "node_id": "node-ha-1",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16_384,
            "now_unix_ms": 1_000,
            "wait_ms": 0
        }))
        .unwrap();
        let (st, _) = replica_a
            .dispatch_json("POST", "/v1/node/poll", None, &poll_register_body)
            .await;
        assert_eq!(st, 200);

        // Create sandbox on Replica B.
        let sb_key = key("tenant-ha", "sb-ha-1");
        let create_op = store_b
            .create_with_policy_async(
                &CreateRequest {
                    key: sb_key.clone(),
                    spec: spec_with_leases(None, None),
                    idempotency_key: IdempotencyKey::new("ha-create-1").unwrap(),
                    now_unix_ms: 1_500,
                },
                &SandboxPolicy::default(),
            )
            .await
            .expect("create sb-ha-1 on replica B");
        assert_eq!(create_op.sandbox.revision, 1);

        // 2) Park worker `node-ha-1` on Replica A (`wait_ms = 5000`), then
        //    assign `sb-ha-1` on Replica B -> Replica A MUST wake in < 50 ms!
        let poll_park_body = serde_json::to_vec(&json!({
            "node_id": "node-ha-1",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16_384,
            "now_unix_ms": 2_000,
            "wait_ms": 5_000
        }))
        .unwrap();
        let rep_a_for_poll = Arc::clone(&replica_a);
        let poll_body_clone = poll_park_body.clone();
        let parked_poll = tokio::spawn(async move {
            rep_a_for_poll
                .dispatch_json("POST", "/v1/node/poll", None, &poll_body_clone)
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        let t0 = Instant::now();
        let assign_cmd = store_b
            .assign_node_async(
                &sb_key,
                &node_id,
                1,
                &IdempotencyKey::new("ha-assign-1").unwrap(),
            )
            .await
            .expect("assign on replica B");
        let (poll_status, poll_bytes) = tokio::time::timeout(Duration::from_secs(2), parked_poll)
            .await
            .expect("parked poll completes promptly")
            .expect("poll task join");
        let assign_wake_elapsed = t0.elapsed();
        assert_eq!(poll_status, 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&poll_bytes).unwrap();
        assert_eq!(poll_json["commands"].as_array().unwrap().len(), 1);
        assert!(
            assign_wake_elapsed < Duration::from_millis(50),
            "cross-replica assign -> poll wakeup must be < 50 ms, got {assign_wake_elapsed:?}"
        );

        // 3) Park `GET /v1/operation/{id}?wait_ms=5000` on Replica B, then commit
        //    `apply_node_event` (`Running`) on Replica A -> Replica B wakes < 50 ms!
        let op_wait_path = format!("/v1/operation/{}?wait_ms=5000", assign_cmd.operation_id);
        let rep_b_for_wait = Arc::clone(&replica_b);
        let op_wait_task = tokio::spawn(async move {
            rep_b_for_wait
                .dispatch_json("GET", &op_wait_path, None, &[])
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        let t1 = Instant::now();
        let running_sb = store_a
            .apply_node_event_at_async(
                &sb_key,
                &NodeEvent {
                    operation_id: assign_cmd.operation_id.clone(),
                    sandbox: "sb-ha-1".to_owned(),
                    generation: assign_cmd.generation,
                    fence_token: assign_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_500,
            )
            .await
            .expect("apply Running event on replica A");
        let (op_st, op_bytes) = tokio::time::timeout(Duration::from_secs(2), op_wait_task)
            .await
            .expect("op waiter completes promptly")
            .expect("op wait task join");
        let op_wake_elapsed = t1.elapsed();
        assert_eq!(op_st, 200);
        let op_json: serde_json::Value = serde_json::from_slice(&op_bytes).unwrap();
        assert_eq!(op_json["operation"]["phase"], "Succeeded");
        assert!(
            op_wake_elapsed < Duration::from_millis(50),
            "cross-replica apply_node_event -> op wait must be < 50 ms, got {op_wake_elapsed:?}"
        );

        // 4) Cross-replica `submit_exec` on Replica B wakes worker parked on Replica A < 50 ms!
        let rep_a_for_exec_poll = Arc::clone(&replica_a);
        let exec_poll_body = poll_park_body.clone();
        let parked_exec_poll = tokio::spawn(async move {
            rep_a_for_exec_poll
                .dispatch_json("POST", "/v1/node/poll", None, &exec_poll_body)
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        let t2 = Instant::now();
        let exec_ref = store_b
            .exec_async(
                &sb_key,
                running_sb.revision,
                &IdempotencyKey::new("ha-exec-1").unwrap(),
                &ExecRequest {
                    request_id: 1,
                    program: "echo".to_owned(),
                    args: vec!["ha-ok".to_owned()],
                    cwd: None,
                    env: std::collections::BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("exec on replica B");
        let (exec_poll_st, exec_poll_bytes) =
            tokio::time::timeout(Duration::from_secs(2), parked_exec_poll)
                .await
                .expect("exec poll wakes")
                .expect("join");
        let exec_wake_elapsed = t2.elapsed();
        assert_eq!(exec_poll_st, 200);
        let exec_poll_json: serde_json::Value = serde_json::from_slice(&exec_poll_bytes).unwrap();
        assert_eq!(exec_poll_json["execs"].as_array().unwrap().len(), 1);
        assert!(
            exec_wake_elapsed < Duration::from_millis(50),
            "cross-replica exec -> poll wakeup must be < 50 ms, got {exec_wake_elapsed:?}"
        );

        // Complete exec on Replica A so sandbox has no pending execs before reconnect test.
        let _ = store_a
            .apply_node_exec_result_async(
                &sb_key,
                &NodeExecResult {
                    operation_id: exec_ref.operation_id,
                    request_id: 1,
                    sandbox: "sb-ha-1".to_owned(),
                    generation: exec_ref.request.generation,
                    fence_token: exec_ref.request.fence_token,
                    stdout: b"ha-ok\n".to_vec(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: None,
                },
            )
            .await
            .expect("exec result");

        // 5) Cross-replica `DELETE /v1/volumes/{id}` on Replica B delivers
        //    `volume_deletes` to worker `node-ha-1` parked on Replica A < 50 ms!
        let _ = store_b
            .create_volume_async(&CreateVolumeRequest {
                tenant: "tenant-ha".to_owned(),
                volume_id: "vol-ha-1".to_owned(),
                driver: VolumeDriverKind::BlockUblk,
                access_mode: None,
                size_mib: Some(512),
                shared_posix: None,
                labels: std::collections::BTreeMap::new(),
                now_unix_ms: 3_000,
            })
            .await
            .expect("create volume");
        let _ = store_b
            .attach_volume_async(&AttachVolumeRequest {
                tenant: "tenant-ha".to_owned(),
                volume_id: "vol-ha-1".to_owned(),
                sandbox_id: "sb-ha-1".to_owned(),
                mount_path: "/data".to_owned(),
                read_only: false,
                node_id: Some("node-ha-1".to_owned()),
                now_unix_ms: 3_100,
            })
            .await
            .expect("attach volume");
        let _ = store_b
            .detach_volume_async(&DetachVolumeRequest {
                tenant: "tenant-ha".to_owned(),
                volume_id: "vol-ha-1".to_owned(),
                sandbox_id: "sb-ha-1".to_owned(),
                node_id: Some("node-ha-1".to_owned()),
                durable_lsn: None,
                now_unix_ms: 3_200,
            })
            .await
            .expect("detach volume");

        let rep_a_for_vol = Arc::clone(&replica_a);
        let vol_poll_body = poll_park_body.clone();
        let parked_vol_poll = tokio::spawn(async move {
            rep_a_for_vol
                .dispatch_json("POST", "/v1/node/poll", None, &vol_poll_body)
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        let t3 = Instant::now();
        let (del_st, _) = replica_b
            .dispatch_json("DELETE", "/v1/volumes/vol-ha-1?tenant=tenant-ha", None, &[])
            .await;
        assert_eq!(del_st, 200);
        let (vol_poll_st, vol_poll_bytes) =
            tokio::time::timeout(Duration::from_secs(2), parked_vol_poll)
                .await
                .expect("volume_deletes poll wakes")
                .expect("join");
        let vol_wake_elapsed = t3.elapsed();
        assert_eq!(vol_poll_st, 200);
        let vol_poll_json: serde_json::Value = serde_json::from_slice(&vol_poll_bytes).unwrap();
        let vol_deletes = vol_poll_json["volume_deletes"].as_array().unwrap();
        assert_eq!(vol_deletes.len(), 1);
        assert_eq!(vol_deletes[0]["volume_id"], "vol-ha-1");
        assert!(
            vol_wake_elapsed < Duration::from_millis(50),
            "cross-replica volume_deletes wakeup must be < 50 ms, got {vol_wake_elapsed:?}"
        );

        // 6) Simulate PG restart / listener connection drop on Replica A while a
        //    worker is parked and Replica B mutates PG -> Replica A MUST reconnect
        //    and fire fail-safe full local wakeup (zero wedged poll!).
        let epoch_before = handle_a.conn_epoch();
        let full_wakes_before = handle_a.full_wakeup_count();
        let rep_a_for_reconnect = Arc::clone(&replica_a);
        let reconnect_poll_body = poll_park_body.clone();
        let parked_reconnect_poll = tokio::spawn(async move {
            rep_a_for_reconnect
                .dispatch_json("POST", "/v1/node/poll", None, &reconnect_poll_body)
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Kill ONLY Replica A's dedicated LISTEN connection on PostgreSQL.
        let app_name_a = format!("mabox-listen-{}", store_a.replica_origin());
        let dsn_for_admin = dsn.clone();
        let app_name_for_admin = app_name_a.clone();
        let terminated: i64 = tokio::task::spawn_blocking(move || {
            let mut admin = PostgresStore::connect_dsn(&dsn_for_admin).expect("admin pg conn");
            admin
                .query_one(
                    "SELECT COUNT(*) FROM (\
                         SELECT pg_terminate_backend(pid) \
                         FROM pg_stat_activity \
                         WHERE pid <> pg_backend_pid() AND application_name = $1\
                     ) AS t",
                    &[&app_name_for_admin],
                )
                .expect("terminate replica A LISTEN backend")
                .get(0)
        })
        .await
        .expect("spawn_blocking admin terminate");
        assert!(
            terminated >= 1,
            "expected to terminate replica A LISTEN backend ({app_name_a})"
        );

        // Immediately queue a Pause command on Replica B while Replica A is disconnected!
        let latest_sb = store_b
            .get_public_sandbox_async(&sb_key)
            .await
            .expect("latest sb");
        let _ = store_b
            .request_node_command_async(
                &sb_key,
                latest_sb.revision,
                &IdempotencyKey::new("ha-pause-after-blip").unwrap(),
                OperationKind::Pause,
                DesiredState::Paused,
                &mabox_control::NodeCommandKind::Pause,
            )
            .await
            .expect("pause on replica B");

        // Replica A reconnects (~50ms jittered backoff) and wakes the parked worker
        // via fail-safe full local wakeup far before the 5,000 ms long-poll timeout!
        let (rec_st, rec_bytes) =
            tokio::time::timeout(Duration::from_secs(2), parked_reconnect_poll)
                .await
                .expect("reconnect fail-safe wakeup must unpark worker without waiting 5s")
                .expect("join");
        assert_eq!(rec_st, 200);
        let rec_json: serde_json::Value = serde_json::from_slice(&rec_bytes).unwrap();
        assert_eq!(rec_json["commands"].as_array().unwrap().len(), 1);
        assert!(handle_a.conn_epoch() > epoch_before);
        assert!(handle_a.reconnect_count() >= 1);
        assert!(handle_a.full_wakeup_count() > full_wakes_before);

        // 7) Stateless active-active Serverless Service CRUD & routing across replicas:
        //    Create on Replica B -> immediately visible & routable on Replica A!
        let create_svc_body = serde_json::to_vec(&json!({
            "tenant": "tenant-ha",
            "service_id": "ha-api",
            "domains": ["ha-api.tenant-ha.mabox.dev"],
            "revision": {
                "revision_id": "rev-1",
                "template_id": "tpl-api",
                "port": 8080,
                "image_ref": "/rootfs.ext4"
            }
        }))
        .unwrap();
        let (st_svc_create, _) = replica_b
            .dispatch_json("POST", "/v1/services", None, &create_svc_body)
            .await;
        assert_eq!(st_svc_create, 200);

        // Replica A has an empty local `runtime.services` and MUST read directly from PG!
        let (st_svc_get, svc_get_bytes) = replica_a
            .dispatch_json("GET", "/v1/services/ha-api?tenant=tenant-ha", None, &[])
            .await;
        assert_eq!(st_svc_get, 200);
        let svc_get_json: serde_json::Value = serde_json::from_slice(&svc_get_bytes).unwrap();
        assert_eq!(svc_get_json["service"]["service_id"], "ha-api");
        assert_eq!(svc_get_json["revisions"].as_array().unwrap().len(), 1);

        let (st_route, route_bytes) = replica_a
            .dispatch_json(
                "GET",
                "/v1/ingress/service-route?host=ha-api.tenant-ha.mabox.dev",
                None,
                &[],
            )
            .await;
        assert_eq!(st_route, 200);
        let route_json: serde_json::Value = serde_json::from_slice(&route_bytes).unwrap();
        assert_eq!(route_json["service_id"], "ha-api");
        assert_eq!(route_json["route_version"], 1);

        // Cross-tenant domain hijack from Replica A MUST fail closed against PG!
        let hijack_body = serde_json::to_vec(&json!({
            "tenant": "evil-tenant",
            "service_id": "hijack-api",
            "domains": ["ha-api.tenant-ha.mabox.dev"]
        }))
        .unwrap();
        let (st_hijack, _) = replica_a
            .dispatch_json("POST", "/v1/services", None, &hijack_body)
            .await;
        assert_eq!(st_hijack, 400);

        // Publish rev-2 and split traffic on Replica A; observe bumped version on Replica B.
        let rev2_body = serde_json::to_vec(&json!({
            "tenant": "tenant-ha",
            "revision_id": "rev-2",
            "template_id": "tpl-api-v2",
            "port": 8080,
            "image_ref": "/rootfs.ext4",
            "scaling": { "min_replicas": 1, "max_replicas": 4 }
        }))
        .unwrap();
        let (st_rev2, _) = replica_a
            .dispatch_json("POST", "/v1/services/ha-api/revisions", None, &rev2_body)
            .await;
        assert_eq!(st_rev2, 201);

        let traffic_body = serde_json::to_vec(&json!({
            "tenant": "tenant-ha",
            "traffic": [
                { "revision_id": "rev-1", "weight": 50 },
                { "revision_id": "rev-2", "weight": 50 }
            ]
        }))
        .unwrap();
        let (st_traffic, _) = replica_a
            .dispatch_json("POST", "/v1/services/ha-api/traffic", None, &traffic_body)
            .await;
        assert_eq!(st_traffic, 200);

        // Run stateless service reconciler on Replica A -> provisions min_replicas=1
        // for rev-2 directly into PG so Replica B immediately lists the replica!
        let reconcile_report = replica_a.reconcile_services_tick(5_000).await;
        assert_eq!(reconcile_report.replicas_provisioned, 1);

        let (st_reps_b, reps_b_bytes) = replica_b
            .dispatch_json(
                "GET",
                "/v1/services/ha-api/replicas?tenant=tenant-ha",
                None,
                &[],
            )
            .await;
        assert_eq!(st_reps_b, 200);
        let reps_b_json: serde_json::Value = serde_json::from_slice(&reps_b_bytes).unwrap();
        assert_eq!(reps_b_json["replicas"].as_array().unwrap().len(), 1);

        let (st_route_b, route_b_bytes) = replica_b
            .dispatch_json(
                "GET",
                "/v1/ingress/service-route?host=ha-api.tenant-ha.mabox.dev",
                None,
                &[],
            )
            .await;
        assert_eq!(st_route_b, 200);
        let route_b_json: serde_json::Value = serde_json::from_slice(&route_b_bytes).unwrap();
        assert_eq!(route_b_json["route_version"], 4);
        assert_eq!(route_b_json["revisions"].as_array().unwrap().len(), 2);

        // Delete service on Replica A -> Replica B sees 404 immediately.
        let (st_del_svc, _) = replica_a
            .dispatch_json("DELETE", "/v1/services/ha-api?tenant=tenant-ha", None, &[])
            .await;
        assert_eq!(st_del_svc, 200);
        let (st_gone, _) = replica_b
            .dispatch_json("GET", "/v1/services/ha-api?tenant=tenant-ha", None, &[])
            .await;
        assert_eq!(st_gone, 404);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_b).await;
    });

    reset_tables(&dsn);
}
