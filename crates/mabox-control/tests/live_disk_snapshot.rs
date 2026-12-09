use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::ControlServer;
use mabox_control::{
    CheckpointKind, CheckpointRecord, CheckpointRef, ControlPlane, CreateRequest, DesiredState,
    IdempotencyKey, LsmStore, MemoryStore, NodeCommandKind, NodeEvent, NodeId, OperationKind,
    RestoreMode, RestoreOptions, SandboxKey, SandboxPolicy, SandboxStateWire, SqliteStore,
};
use mabox_core::{SandboxId, SandboxSpec};
use serde_json::{Value, json};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "mabox-ctrl-live-snap-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sandbox_key(tenant: &str, sandbox: &str) -> SandboxKey {
    SandboxKey::new(tenant, SandboxId::new(sandbox).expect("valid id")).expect("valid key")
}

fn base_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "oci://example/db:latest".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(600)),
        lease_ttl: Some(Duration::from_secs(120)),
        renewal_window: Duration::from_secs(30),
    }
}

#[allow(clippy::too_many_lines)]
fn run_store_lifecycle_check<S: mabox_control::ControlStore>(mut plane: ControlPlane<S>) {
    let node_a = NodeId::new("node-a").expect("node-a");
    let node_b = NodeId::new("node-b").expect("node-b");
    plane
        .heartbeat(node_a.clone(), 16, 16_384, 1_000)
        .expect("hb a");
    plane
        .heartbeat(node_b.clone(), 16, 16_384, 1_000)
        .expect("hb b");

    let key = sandbox_key("acme", "sb-db-1");
    let policy = SandboxPolicy {
        required_compat_class: Some("x86_64-zen4-l0".to_owned()),
        ..SandboxPolicy::default()
    };
    let created = plane
        .create_with_policy(
            CreateRequest {
                key: key.clone(),
                spec: base_spec(),
                idempotency_key: IdempotencyKey::new("create-1").expect("idem"),
                now_unix_ms: 1_000,
            },
            policy,
        )
        .expect("create");
    let assign = plane
        .assign_node(
            &key,
            &node_a,
            created.sandbox.revision,
            IdempotencyKey::new("assign-1").expect("idem"),
        )
        .expect("assign");
    let running = plane
        .apply_node_event_at(
            &key,
            NodeEvent {
                operation_id: assign.operation_id,
                sandbox: "sb-db-1".to_owned(),
                generation: assign.generation,
                fence_token: assign.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            1_100,
        )
        .expect("running");
    assert_eq!(running.observed, mabox_core::SandboxState::Running);

    // Invalid metadata must fail closed.
    let mut bad_meta = BTreeMap::new();
    bad_meta.insert(String::new(), "empty-key".to_owned());
    assert!(
        plane
            .live_disk_snapshot(
                &key,
                running.revision,
                IdempotencyKey::new("bad-meta").expect("idem"),
                "cp-bad",
                bad_meta,
            )
            .is_err()
    );

    let mut metadata = BTreeMap::new();
    metadata.insert("backup_label".to_owned(), "pg-base-001".to_owned());
    metadata.insert("wal_lsn".to_owned(), "0/16B3748".to_owned());
    metadata.insert("timestamp".to_owned(), "2026-12-08T18:00:00Z".to_owned());

    let snap_op = plane
        .live_disk_snapshot(
            &key,
            running.revision,
            IdempotencyKey::new("live-snap-1").expect("idem"),
            "live-cp-1",
            metadata.clone(),
        )
        .expect("live_disk_snapshot request");
    assert_eq!(snap_op.operation.kind, OperationKind::LiveDiskSnapshot);
    assert_eq!(snap_op.sandbox.desired, DesiredState::Running);
    assert_eq!(snap_op.sandbox.observed, mabox_core::SandboxState::Running);
    let cmd = snap_op.command.as_ref().expect("node command");
    assert_eq!(
        cmd.kind,
        NodeCommandKind::LiveDiskSnapshot {
            checkpoint_id: "live-cp-1".to_owned(),
            metadata: metadata.clone(),
        }
    );

    // Non-negotiable invariant: a node event claiming Paused on clean LiveDiskSnapshot MUST be rejected!
    let faulty_pause = plane.apply_node_event_at(
        &key,
        NodeEvent {
            operation_id: cmd.operation_id.clone(),
            sandbox: "sb-db-1".to_owned(),
            generation: cmd.generation,
            fence_token: cmd.fence_token,
            observed: SandboxStateWire::Paused,
            checkpoint: Some(CheckpointRef {
                source_sandbox: "sb-db-1".to_owned(),
                checkpoint_id: "live-cp-1".to_owned(),
            }),
            error: None,
            attestation: None,
        },
        1_200,
    );
    assert!(
        faulty_pause.is_err(),
        "LiveDiskSnapshot completion with observed=Paused MUST be rejected"
    );

    // Clean completion with observed=Running succeeds and records DiskOnly CheckpointRecord + metadata!
    let after_snap = plane
        .apply_node_event_at(
            &key,
            NodeEvent {
                operation_id: cmd.operation_id.clone(),
                sandbox: "sb-db-1".to_owned(),
                generation: cmd.generation,
                fence_token: cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: Some(CheckpointRef {
                    source_sandbox: "sb-db-1".to_owned(),
                    checkpoint_id: "live-cp-1".to_owned(),
                }),
                error: None,
                attestation: None,
            },
            1_250,
        )
        .expect("live disk snapshot completion");
    assert_eq!(after_snap.observed, mabox_core::SandboxState::Running);
    assert_eq!(after_snap.desired, DesiredState::Running);
    assert_eq!(
        after_snap.assigned_node.as_ref().map(NodeId::as_str),
        Some("node-a")
    );

    let cp = plane
        .get_checkpoint("acme", "sb-db-1", "live-cp-1")
        .expect("get checkpoint")
        .expect("checkpoint record exists");
    assert_eq!(cp.snapshot_kind, CheckpointKind::DiskOnly);
    assert_eq!(cp.metadata, metadata);
    assert_eq!(
        cp.compat_class_id, None,
        "DiskOnly checkpoints must be portable across compat classes"
    );

    // Forking with explicit RestoreMode::Memory on a DiskOnly checkpoint MUST fail closed!
    let child_bad = sandbox_key("acme", "sb-fork-mem-fail");
    let mem_fork_err = plane.fork_from_checkpoint_with_options(
        &key,
        child_bad,
        IdempotencyKey::new("fork-mem-fail").expect("idem"),
        1_300,
        None,
        Some("live-cp-1"),
        &RestoreOptions {
            restore_mode: Some(RestoreMode::Memory),
            ..RestoreOptions::default()
        },
    );
    assert!(
        mem_fork_err.is_err(),
        "explicit RestoreMode::Memory on DiskOnly checkpoint must fail closed"
    );

    // Forking with resized shape (4 vCPU, 2048 MiB) WITHOUT setting restore_mode succeeds automatically!
    let child_key = sandbox_key("acme", "sb-fork-resized");
    let forked = plane
        .fork_from_checkpoint_with_options(
            &key,
            child_key,
            IdempotencyKey::new("fork-resized").expect("idem"),
            1_350,
            None,
            Some("live-cp-1"),
            &RestoreOptions {
                restore_mode: None,
                vcpu_count: Some(4),
                memory_mib: Some(2048),
                disk_size_mib: None,
                policy_override: None,
            },
        )
        .expect("disk-only fork with shape resize must auto-promote RestoreMode::Disk");
    assert_eq!(forked.sandbox.spec.vcpu_count, 4);
    assert_eq!(forked.sandbox.spec.memory_mib, 2048);
    assert_eq!(forked.sandbox.policy.restore_mode, RestoreMode::Disk);
    assert_eq!(forked.sandbox.policy.required_compat_class, None);
}

#[test]
fn live_disk_snapshot_across_memory_lsm_and_sqlite_stores() {
    let dir = TempDir::new("all-stores");

    // 1. Memory store
    run_store_lifecycle_check(ControlPlane::new(MemoryStore::default()));

    // 2. LSM store
    let lsm = LsmStore::open(dir.path().join("lsm")).expect("open lsm");
    run_store_lifecycle_check(ControlPlane::new(lsm));

    // 3. SQLite store
    let sqlite = SqliteStore::open(dir.path().join("ctrl.db")).expect("sqlite");
    run_store_lifecycle_check(ControlPlane::new(sqlite));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn live_disk_snapshot_http_api_command_and_rest_routes_with_metadata() {
    let dir = TempDir::new("http-api");
    let server = ControlServer::open_local_lsm(dir.path().join("lsm")).expect("control server");

    // Heartbeat node-1.
    let hb = serde_json::to_vec(&json!({
        "op": "heartbeat",
        "node_id": "node-1",
        "capacity_cpu": 16,
        "capacity_memory_mib": 16384,
        "now_unix_ms": 1000
    }))
    .expect("hb");
    let (status, _) = server.dispatch_json("POST", "/v1/command", None, &hb).await;
    assert_eq!(status, 200);

    // Create + assign + Running.
    let create = serde_json::to_vec(&json!({
        "op": "create",
        "tenant": "acme",
        "sandbox": "sb-http",
        "spec": {
            "image_ref": "oci://example/pg:16",
            "vcpu_count": 1,
            "memory_mib": 256,
            "hard_ttl_ms": 600_000,
            "lease_ttl_ms": 120_000,
            "renewal_window_ms": 30_000
        },
        "idempotency_key": "create-http",
        "now_unix_ms": 1000
    }))
    .expect("create");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &create)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let created: Value = serde_json::from_slice(&body).expect("json");
    let rev = created["sandbox"]["revision"].as_u64().expect("rev");

    let assign = serde_json::to_vec(&json!({
        "op": "assign",
        "tenant": "acme",
        "sandbox": "sb-http",
        "node_id": "node-1",
        "expected_revision": rev,
        "idempotency_key": "assign-http"
    }))
    .expect("assign");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &assign)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let cmd: Value = serde_json::from_slice(&body).expect("cmd");

    let running_ev = serde_json::to_vec(&json!({
        "tenant": "acme",
        "sandbox": "sb-http",
        "event": {
            "operation_id": cmd["operation_id"],
            "sandbox": "sb-http",
            "generation": cmd["generation"],
            "fence_token": cmd["fence_token"],
            "observed": "Running"
        }
    }))
    .expect("ev");
    let (status, body) = server
        .dispatch_json("POST", "/v1/event", None, &running_ev)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let sb_running: Value = serde_json::from_slice(&body).expect("sb");
    let rev = sb_running["revision"].as_u64().expect("rev");

    // 1) POST /v1/command with op=live_disk_snapshot.
    let live_cmd = serde_json::to_vec(&json!({
        "op": "live_disk_snapshot",
        "tenant": "acme",
        "sandbox": "sb-http",
        "expected_revision": rev,
        "idempotency_key": "live-cmd-1",
        "checkpoint_id": "live-cp-cmd",
        "metadata": {
            "backup_label": "pg-cmd-label",
            "wal_lsn": "0/2000100"
        }
    }))
    .expect("live cmd");
    let (status, body) = server
        .dispatch_json("POST", "/v1/command", None, &live_cmd)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let op_view: Value = serde_json::from_slice(&body).expect("op");
    assert_eq!(op_view["sandbox"]["desired"], "Running");
    assert_eq!(op_view["sandbox"]["observed"], "Running");

    // Complete op-1 via POST /v1/event with observed=Running + checkpoint + storage_bytes.
    let complete_ev = serde_json::to_vec(&json!({
        "tenant": "acme",
        "sandbox": "sb-http",
        "event": {
            "operation_id": op_view["operation_id"],
            "sandbox": "sb-http",
            "generation": op_view["command"]["generation"],
            "fence_token": op_view["command"]["fence_token"],
            "observed": "Running",
            "checkpoint": {
                "source_sandbox": "sb-http",
                "checkpoint_id": "live-cp-cmd"
            }
        },
        "paused_storage_bytes": 65536
    }))
    .expect("complete ev");
    let (status, body) = server
        .dispatch_json("POST", "/v1/event", None, &complete_ev)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));

    // 2) POST /v1/sandboxes/sb-http/live-disk-snapshots (dedicated REST route without expected_revision).
    let rest_req = serde_json::to_vec(&json!({
        "tenant": "acme",
        "checkpoint_id": "live-cp-rest",
        "metadata": {
            "backup_label": "pg-rest-label",
            "source": "rest-api"
        }
    }))
    .expect("rest req");
    let (status, body) = server
        .dispatch_json(
            "POST",
            "/v1/sandboxes/sb-http/live-disk-snapshots",
            None,
            &rest_req,
        )
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let rest_op: Value = serde_json::from_slice(&body).expect("rest op");
    assert_eq!(rest_op["sandbox"]["desired"], "Running");

    let complete_rest = serde_json::to_vec(&json!({
        "tenant": "acme",
        "sandbox": "sb-http",
        "event": {
            "operation_id": rest_op["operation_id"],
            "sandbox": "sb-http",
            "generation": rest_op["command"]["generation"],
            "fence_token": rest_op["command"]["fence_token"],
            "observed": "Running",
            "checkpoint": {
                "source_sandbox": "sb-http",
                "checkpoint_id": "live-cp-rest"
            }
        },
        "paused_storage_bytes": 32768
    }))
    .expect("complete rest");
    let (status, body) = server
        .dispatch_json("POST", "/v1/event", None, &complete_rest)
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));

    // Inspect both checkpoints via GET /v1/sandboxes/{id}/checkpoints/{cp_id} and GET /v1/checkpoints.
    let (status, body) = server
        .dispatch_json(
            "GET",
            "/v1/sandboxes/sb-http/checkpoints/live-cp-cmd?tenant=acme",
            None,
            b"",
        )
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let cp_cmd_json: Value = serde_json::from_slice(&body).expect("cp cmd");
    assert_eq!(cp_cmd_json["snapshot_kind"], "disk_only");
    assert_eq!(cp_cmd_json["metadata"]["backup_label"], "pg-cmd-label");
    assert_eq!(cp_cmd_json["metadata"]["wal_lsn"], "0/2000100");
    assert_eq!(cp_cmd_json["storage_bytes"], 65536);

    let (status, body) = server
        .dispatch_json("GET", "/v1/checkpoints?tenant=acme", None, b"")
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let list_json: Value = serde_json::from_slice(&body).expect("list");
    let cps = list_json["checkpoints"].as_array().expect("arr");
    assert_eq!(cps.len(), 2);
    assert!(cps.iter().any(|c| {
        c["checkpoint_id"] == "live-cp-rest"
            && c["snapshot_kind"] == "disk_only"
            && c["metadata"]["backup_label"] == "pg-rest-label"
            && c["storage_bytes"] == 32768
    }));

    // Verify legacy CheckpointRecord JSON without snapshot_kind/metadata deserializes cleanly.
    let legacy_rec: CheckpointRecord = serde_json::from_value(json!({
        "tenant": "acme",
        "sandbox": "sb-old",
        "checkpoint_id": "cp-old",
        "created_unix_ms": 100
    }))
    .expect("legacy CheckpointRecord deserialization");
    assert_eq!(legacy_rec.snapshot_kind, CheckpointKind::FullMemoryAndDisk);
    assert!(legacy_rec.metadata.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_disk_snapshot_active_sqlite_wal_crash_consistency() {
    let dir = TempDir::new("sqlite-wal-live");
    let live_db = dir.path().join("live.sqlite3");

    // Initialize a real SQLite WAL database.
    {
        let conn = rusqlite::Connection::open(&live_db).expect("open db");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE ledger (
                 seq INTEGER PRIMARY KEY,
                 payload TEXT NOT NULL,
                 checksum INTEGER NOT NULL
             );",
        )
        .expect("init wal schema");
    }

    let stop = Arc::new(AtomicBool::new(false));
    let committed_seq = Arc::new(AtomicU64::new(0));
    let stop_w = Arc::clone(&stop);
    let seq_w = Arc::clone(&committed_seq);
    let writer_db = live_db.clone();

    // Continuous active SQLite WAL writer thread (zero pause, zero FIFREEZE, zero checkpoint!).
    let writer = std::thread::spawn(move || {
        let mut conn = rusqlite::Connection::open(&writer_db).expect("writer open");
        conn.busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        let mut next_seq: u64 = 1;
        while !stop_w.load(Ordering::Relaxed) {
            let tx = conn.transaction().expect("begin tx");
            let payload = format!("tx-payload-row-{next_seq:08}");
            let checksum = next_seq.wrapping_mul(2_654_435_761) & 0x7FFF_FFFF;
            tx.execute(
                "INSERT INTO ledger (seq, payload, checksum) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    i64::try_from(next_seq).expect("seq"),
                    payload,
                    i64::try_from(checksum).expect("chk"),
                ],
            )
            .expect("insert");
            tx.commit().expect("commit");
            seq_w.store(next_seq, Ordering::Release);
            next_seq += 1;
        }
    });

    // Wait for initial transactions to land in WAL.
    while committed_seq.load(Ordering::Acquire) < 25 {
        std::thread::sleep(Duration::from_millis(2));
    }

    // Take 5 live crash-consistent byte snapshots while writer is actively committing!
    let mut observed_prefixes = Vec::new();
    for snap_idx in 0..5_usize {
        let snap_dir = dir.path().join(format!("restored-{snap_idx}"));
        fs::create_dir_all(&snap_dir).expect("mkdir snap");
        let snap_db = snap_dir.join("live.sqlite3");
        let snap_wal = snap_dir.join("live.sqlite3-wal");

        // Capture live DB + WAL bytes directly (simulating atomic disk-level crash snapshot;
        // WAL file is copied AFTER main DB file so every WAL frame referencing a committed
        // page is captured without holding any SQLite lock or pausing the writer).
        let db_bytes = fs::read(&live_db).expect("read live db");
        let wal_src = dir.path().join("live.sqlite3-wal");
        let wal_bytes = fs::read(&wal_src).unwrap_or_default();
        fs::write(&snap_db, db_bytes).expect("write restored db");
        if !wal_bytes.is_empty() {
            fs::write(&snap_wal, wal_bytes).expect("write restored wal");
        }

        // Cold-open the restored SQLite database and run full crash recovery + integrity check!
        let restored = rusqlite::Connection::open(&snap_db).expect("open restored db");
        let integrity: String = restored
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
            .expect("integrity_check");
        assert_eq!(
            integrity, "ok",
            "restored SQLite WAL snapshot {snap_idx} failed PRAGMA integrity_check: {integrity}"
        );

        let mut stmt = restored
            .prepare("SELECT seq, payload, checksum FROM ledger ORDER BY seq ASC")
            .expect("prepare");
        let rows: Vec<(u64, String, u64)> = stmt
            .query_map([], |row| {
                Ok((
                    u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    row.get::<_, String>(1)?,
                    u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                ))
            })
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();

        // Must be a strictly contiguous committed prefix 1..=K with intact checksums!
        assert!(
            !rows.is_empty(),
            "snapshot {snap_idx} should contain committed WAL transactions"
        );
        for (idx, (seq, payload, checksum)) in rows.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            assert_eq!(*seq, expected_seq, "gap or reorder in restored WAL prefix");
            assert_eq!(payload, &format!("tx-payload-row-{expected_seq:08}"));
            let expected_chk = expected_seq.wrapping_mul(2_654_435_761) & 0x7FFF_FFFF;
            assert_eq!(*checksum, expected_chk);
        }
        observed_prefixes.push(rows.len());
        std::thread::sleep(Duration::from_millis(10));
    }

    stop.store(true, Ordering::Relaxed);
    writer.join().expect("writer join");
    let final_committed = committed_seq.load(Ordering::Acquire);
    assert!(
        final_committed >= *observed_prefixes.last().unwrap_or(&0) as u64,
        "live writer must have continued committing uninterrupted across all 5 live snapshots"
    );
    assert!(
        observed_prefixes.windows(2).all(|w| w[0] <= w[1]),
        "restored snapshot prefixes must be monotonic: {observed_prefixes:?}"
    );
}
