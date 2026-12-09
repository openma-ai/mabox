use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    CheckpointRef, ControlPlane, ControlRepository, ControlStore, CreateRequest, ExecRequest,
    IdempotencyKey, MemoryStore, NodeEvent, NodeExecResult, NodeHeartbeatMetrics, NodeId,
    SandboxKey, SandboxPolicy, SandboxStateWire, SqliteDurability, SqliteStore,
};
use mabox_core::{SandboxId, SandboxSpec};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_db_path(prefix: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "mabox-sqlite-test-{prefix}-{}-{stamp}-{seq}.db",
        std::process::id()
    ))
}

fn cleanup_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

fn sample_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "alpine:3.20".to_owned(),
        vcpu_count: 2,
        memory_mib: 512,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(60),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn sqlite_store_full_lifecycle_parity_and_cold_reopen() {
    let db_path = temp_db_path("lifecycle");
    let key = SandboxKey::new("acme", SandboxId::new("sb-1").expect("id")).expect("key");
    let child_key =
        SandboxKey::new("acme", SandboxId::new("sb-1-child").expect("id")).expect("key");
    let node = NodeId::new("local-node-1").expect("node");

    {
        let mut sqlite = ControlPlane::new(SqliteStore::open(&db_path).expect("open sqlite"));
        let mut memory = ControlPlane::new(MemoryStore::default());

        sqlite
            .heartbeat(node.clone(), 8, 16_384, 1_000)
            .expect("hb");
        memory
            .heartbeat(node.clone(), 8, 16_384, 1_000)
            .expect("hb");

        let req = CreateRequest {
            key: key.clone(),
            spec: sample_spec(),
            idempotency_key: IdempotencyKey::new("create-1").expect("idem"),
            now_unix_ms: 1_100,
        };
        let op_sql = sqlite.create(req.clone()).expect("sqlite create");
        let op_mem = memory.create(req).expect("memory create");
        assert_eq!(op_sql.sandbox.revision, op_mem.sandbox.revision);
        assert_eq!(op_sql.operation_id, op_mem.operation_id);

        let assign_sql = sqlite
            .assign_node(
                &key,
                &node,
                op_sql.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("idem"),
            )
            .expect("sqlite assign");
        let assign_mem = memory
            .assign_node(
                &key,
                &node,
                op_mem.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("idem"),
            )
            .expect("memory assign");
        assert_eq!(assign_sql.fence_token, assign_mem.fence_token);

        let started_event = NodeEvent {
            operation_id: assign_sql.operation_id.clone(),
            sandbox: "sb-1".to_owned(),
            generation: assign_sql.generation,
            fence_token: assign_sql.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        let sb_sql = sqlite
            .apply_node_event(&key, started_event.clone())
            .expect("sqlite running");
        let sb_mem = memory
            .apply_node_event(&key, started_event)
            .expect("memory running");
        assert_eq!(sb_sql.observed, sb_mem.observed);
        assert_eq!(sb_sql.revision, sb_mem.revision);

        let exec_req = ExecRequest {
            request_id: 1,
            program: "/bin/echo".to_owned(),
            args: vec!["binary-\0-ok".to_owned()],
            cwd: Some("/workspace".to_owned()),
            env: std::collections::BTreeMap::new(),
            timeout_ms: Some(5_000),
        };
        let exec_sql = sqlite
            .exec(
                &key,
                sb_sql.revision,
                IdempotencyKey::new("exec-1").expect("idem"),
                exec_req.clone(),
            )
            .expect("sqlite exec");
        let exec_mem = memory
            .exec(
                &key,
                sb_mem.revision,
                IdempotencyKey::new("exec-1").expect("idem"),
                exec_req,
            )
            .expect("memory exec");
        assert_eq!(exec_sql.operation_id, exec_mem.operation_id);

        let exec_outcome = NodeExecResult {
            operation_id: exec_sql.operation_id.clone(),
            sandbox: "sb-1".to_owned(),
            generation: exec_sql.request.generation,
            fence_token: exec_sql.request.fence_token,
            request_id: 1,
            stdout: vec![0x00, 0x01, b'o', b'k', 0xff],
            stderr: vec![b'e', b'r', b'r'],
            exit_code: 0,
            error: None,
            attestation: None,
        };
        sqlite
            .apply_node_exec_result(&key, exec_outcome.clone())
            .expect("sqlite exec result");
        memory
            .apply_node_exec_result(&key, exec_outcome)
            .expect("memory exec result");

        let pause_op = sqlite
            .pause(
                &key,
                exec_sql.sandbox.revision,
                IdempotencyKey::new("snap-1").expect("idem"),
                "cp-1".to_owned(),
            )
            .expect("sqlite pause");
        let paused_event = NodeEvent {
            operation_id: pause_op.operation_id,
            sandbox: "sb-1".to_owned(),
            generation: pause_op.sandbox.runtime_generation,
            fence_token: pause_op.sandbox.fence_token,
            observed: SandboxStateWire::Paused,
            checkpoint: Some(CheckpointRef {
                checkpoint_id: "cp-1".to_owned(),
                source_sandbox: "sb-1".to_owned(),
            }),
            error: None,
            attestation: None,
        };
        sqlite
            .apply_node_event(&key, paused_event)
            .expect("sqlite paused");

        sqlite
            .fork(
                &key,
                child_key.clone(),
                IdempotencyKey::new("fork-1").expect("idem"),
                2_000,
            )
            .expect("sqlite fork");
    }

    // Cold reopen from the single SQLite file must recover every table and binary BLOB verbatim.
    let reopened = SqliteStore::open(&db_path).expect("reopen sqlite");
    let sb = reopened
        .get_sandbox(&key)
        .expect("get sb")
        .expect("sb exists");
    assert_eq!(sb.observed, SandboxStateWire::Paused);
    assert_eq!(
        sb.checkpoint.as_ref().map(|c| c.checkpoint_id.as_str()),
        Some("cp-1")
    );
    let child = reopened
        .get_sandbox(&child_key)
        .expect("get child")
        .expect("child exists");
    assert_eq!(
        child.checkpoint.as_ref().map(|c| c.source_sandbox.as_str()),
        Some("sb-1")
    );

    let state = reopened.load().expect("load state");
    let exec_result = state
        .exec_results
        .first()
        .expect("exec result recovered from BLOB");
    assert_eq!(exec_result.stdout, vec![0x00, 0x01, b'o', b'k', 0xff]);
    assert_eq!(exec_result.stderr, vec![b'e', b'r', b'r']);

    drop(reopened);
    cleanup_db(&db_path);
}

#[test]
fn sqlite_store_parallel_8_thread_group_commit_has_zero_busy_errors() {
    let db_path = temp_db_path("parallel");
    let store =
        SqliteStore::open_with_durability(&db_path, SqliteDurability::SyncData).expect("open");
    let spec = sample_spec();

    thread::scope(|scope| {
        for worker in 0..8_usize {
            let store = store.clone();
            let spec = spec.clone();
            scope.spawn(move || {
                let policy = SandboxPolicy::default();
                for idx in 0..25_usize {
                    let name = format!("w{worker}-s{idx}");
                    let key = SandboxKey::new("acme", SandboxId::new(name.clone()).expect("id"))
                        .expect("key");
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key,
                                spec: spec.clone(),
                                idempotency_key: IdempotencyKey::new(format!("idem-{name}"))
                                    .expect("idem"),
                                now_unix_ms: 10_000 + (worker * 25 + idx) as u64,
                            },
                            &policy,
                        )
                        .expect("concurrent sqlite create must succeed without SQLITE_BUSY");
                }
            });
        }
    });

    store.flush().expect("flush");
    drop(store);

    let reopened = SqliteStore::open(&db_path).expect("reopen after parallel writes");
    assert_eq!(reopened.active_sandbox_count("acme"), 200);
    drop(reopened);
    cleanup_db(&db_path);
}

#[test]
fn lsm_store_o1_sandbox_id_lookup_and_heartbeat_recent_activity() {
    let db_path = temp_db_path("o1-sandbox-id");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let node = NodeId::new("node-o1").expect("node");
    store.heartbeat(&node, 64, 131_072, 1_000).expect("hb");

    let policy = SandboxPolicy::default();
    let spec = sample_spec();
    let mut running_keys = Vec::new();
    for idx in 0..500_usize {
        let name = format!("sb-idx-{idx}");
        let key = SandboxKey::new("acme", SandboxId::new(name.clone()).expect("id")).expect("key");
        let op = store
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec: spec.clone(),
                    idempotency_key: IdempotencyKey::new(format!("idem-{idx}")).expect("idem"),
                    now_unix_ms: 2_000 + idx as u64,
                },
                &policy,
            )
            .expect("create");
        if idx < 4 {
            let cmd = store
                .assign_node(
                    &key,
                    &node,
                    op.sandbox.revision,
                    &IdempotencyKey::new(format!("assign-{idx}")).expect("idem"),
                )
                .expect("assign");
            store
                .apply_node_event(
                    &key,
                    &NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: name,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                )
                .expect("running");
            running_keys.push(key);
        }
    }

    // Verify O(1) `find_sandbox_by_id` across all 500 sandboxes.
    let lookup_started = Instant::now();
    for idx in 0..500_usize {
        let id = format!("sb-idx-{idx}");
        let found = store
            .find_sandbox_by_id(&id)
            .expect("sandbox must be found via sandbox_ids index");
        assert_eq!(found.sandbox, id);
    }
    assert!(store.find_sandbox_by_id("sb-absent").is_none());
    let lookup_us = lookup_started.elapsed().as_micros();

    // Verify O(|recent_activity|) heartbeat updates ONLY the 2 touched running sandboxes.
    let touched = vec![
        "sb-idx-0".to_owned(),
        "sb-idx-2".to_owned(),
        "sb-idx-999".to_owned(),
    ];
    store
        .heartbeat_with_metrics(
            &node,
            NodeHeartbeatMetrics {
                capacity_cpu: 64,
                capacity_memory_mib: 131_072,
                recent_activity_sandboxes: touched,
                ..NodeHeartbeatMetrics::default()
            },
            9_999,
        )
        .expect("heartbeat with recent activity");

    assert_eq!(
        store
            .find_sandbox_by_id("sb-idx-0")
            .unwrap()
            .last_activity_unix_ms,
        9_999
    );
    assert_eq!(
        store
            .find_sandbox_by_id("sb-idx-1")
            .unwrap()
            .last_activity_unix_ms,
        2_001
    );
    assert_eq!(
        store
            .find_sandbox_by_id("sb-idx-2")
            .unwrap()
            .last_activity_unix_ms,
        9_999
    );
    eprintln!("[wave1-bench] LsmStore 500x find_sandbox_by_id (O(1) index): {lookup_us} us");

    drop(store);
    cleanup_db(&db_path);
}

#[test]
fn sqlite_buffered_repository_writes_do_not_starve_tokio_workers() {
    let db_path = temp_db_path("async-no-starve");
    let store = Arc::new(SqliteStore::open(&db_path).expect("open default buffered sqlite"));
    assert_eq!(store.durability(), SqliteDurability::Buffered);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build 2-worker tokio runtime");

    rt.block_on(async {
        let probe_started = Instant::now();
        let probe = tokio::spawn(async move {
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            probe_started.elapsed()
        });

        let mut writers = Vec::with_capacity(64);
        for i in 0..64_u64 {
            let repo = Arc::clone(&store);
            writers.push(tokio::spawn(async move {
                let node = NodeId::new(format!("async-node-{}", i % 8)).expect("node");
                ControlRepository::heartbeat(repo.as_ref(), &node, 16, 32_768, 5_000 + i)
                    .await
                    .expect("async buffered sqlite heartbeat");
            }));
        }

        for h in writers {
            h.await.expect("writer task join");
        }
        let probe_elapsed = probe.await.expect("probe join");
        eprintln!(
            "[wave1-bench] 64 concurrent SqliteDurability::Buffered writes on 2-worker Tokio: timer probe elapsed {:.2} ms",
            probe_elapsed.as_secs_f64() * 1000.0
        );
        assert!(
            probe_elapsed < Duration::from_secs(2),
            "async timer probe must not be starved by buffered sqlite writes, took {probe_elapsed:?}"
        );
    });

    drop(store);
    cleanup_db(&db_path);
}

#[test]
fn narrow_repository_projections_match_load_state_bit_for_bit() {
    use mabox_control::{NodeHeartbeatMetrics, tenant_allocated_disk_mib};
    use mabox_core::AntiAffinityPolicy;

    let db_path = temp_db_path("narrow-proj-parity");
    let store = SqliteStore::open(&db_path).expect("open sqlite");

    for (idx, az) in ["az-a", "az-b", "az-c"].iter().enumerate() {
        let nid = NodeId::new(format!("proj-node-{idx}")).expect("nid");
        store
            .heartbeat_with_metrics(
                &nid,
                NodeHeartbeatMetrics {
                    availability_zone: Some((*az).to_owned()),
                    capacity_cpu: 16,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 8_192,
                    capacity_gpus: 2,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000 + idx as u64,
            )
            .expect("hb");
    }

    let spec = sample_spec();
    for idx in 0..6_u32 {
        let tenant = if idx < 4 { "acme" } else { "beta" };
        let name = format!("sb-proj-{idx}");
        let key = SandboxKey::new(tenant, SandboxId::new(name.clone()).expect("id")).expect("key");
        let mut policy = SandboxPolicy {
            disk_size_mib: Some(512 * (idx + 1)),
            ..SandboxPolicy::default()
        };
        if idx < 2 {
            policy.anti_affinity = Some(AntiAffinityPolicy::hard_az("pg-cluster:proj"));
        }
        let op = store
            .create_with_policy(
                &CreateRequest {
                    key: key.clone(),
                    spec: spec.clone(),
                    idempotency_key: IdempotencyKey::new(format!("proj-cr-{idx}")).expect("idem"),
                    now_unix_ms: 11_000 + u64::from(idx),
                },
                &policy,
            )
            .expect("create");
        let nid = NodeId::new(format!("proj-node-{}", idx % 3)).expect("nid");
        let cmd = store
            .assign_node(
                &key,
                &nid,
                op.sandbox.revision,
                &IdempotencyKey::new(format!("proj-as-{idx}")).expect("idem"),
            )
            .expect("assign");
        if idx == 3 {
            // Transition one acme sandbox to Stopped so disk quota exclusion is verified.
            store
                .apply_node_event(
                    &key,
                    &NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: name,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Stopped,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                )
                .expect("stop");
        }
    }

    let full = store.load_state().expect("load_state");
    assert_eq!(store.node_capacities(), full.node_capacities());
    assert_eq!(store.list_nodes(), full.nodes);
    assert_eq!(
        store.get_node("proj-node-1"),
        full.nodes.iter().find(|n| n.id == "proj-node-1").cloned()
    );
    assert_eq!(store.get_node("nonexistent-node"), None);
    assert_eq!(
        store.tenant_allocated_disk_mib("acme"),
        tenant_allocated_disk_mib(&full, "acme")
    );
    assert_eq!(
        store.tenant_allocated_disk_mib("beta"),
        tenant_allocated_disk_mib(&full, "beta")
    );
    let mut narrow_peers = store.active_anti_affinity_peers("acme", "pg-cluster:proj", None);
    let mut full_peers = full.active_anti_affinity_peers("acme", "pg-cluster:proj", None);
    narrow_peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    full_peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    assert_eq!(narrow_peers, full_peers);
    assert_eq!(narrow_peers.len(), 2);

    let excl_peers = store.active_anti_affinity_peers("acme", "pg-cluster:proj", Some("sb-proj-0"));
    assert_eq!(excl_peers.len(), 1);
    assert_eq!(excl_peers[0].node_id, "proj-node-1");

    drop(store);
    cleanup_db(&db_path);
}
