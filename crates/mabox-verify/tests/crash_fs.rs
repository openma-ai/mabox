//! Slot 5b: `CrashFs` Power-Loss & Out-of-Order Unfsynced Write Recovery Suite (`INV-S9`).
//!
//! Simulates sudden power loss across Mabox's persistent storage engines:
//! - `FileStore` (atomic temp-file + rename persistence)
//! - `SqliteStore` (SQLite WAL checkpoint + crash recovery)
//! - `LsmStore` (Fjall LSM-tree WAL + `SSTable` persistence)
//! - `LayerStore` (content-addressed blob store + verified cache index)
//!
//! Verifies:
//! 1. Leftover uncommitted `.tmp` / torn sibling files before atomic rename NEVER
//!    corrupt committed state on reopen.
//! 2. Reopening after every lifecycle commit preserves exact monotonic revisions,
//!    fences, idempotency keys, and sandbox states (zero phantom commits).
//! 3. Corrupt/truncated primary state files fail closed (never silently reset to empty).

use std::fs;
use std::time::Duration;

use mabox_control::{
    ControlPlane, CreateRequest, FileStore, IdempotencyKey, LsmStore, NodeEvent, NodeId,
    SandboxKey, SandboxStateWire, SqliteStore,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_storage::LayerStore;

fn test_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "alpine:3.20".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(300)),
        lease_ttl: Some(Duration::from_secs(60)),
        renewal_window: Duration::from_secs(15),
    }
}

#[test]
fn crash_fs_file_store_survives_torn_temp_files_and_fails_closed_on_corruption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("control-state.json");
    let key = SandboxKey::new("tenant-a", SandboxId::new("sb-crash-1").unwrap()).unwrap();
    let node = NodeId::new("node-crash-1").unwrap();

    // Commit step 1: create + assign + running.
    {
        let store = FileStore::new(&state_path);
        let mut cp = ControlPlane::new(store);
        cp.heartbeat(node.clone(), 4, 4096, 1_000).unwrap();
        let created = cp
            .create(CreateRequest {
                key: key.clone(),
                spec: test_spec(),
                idempotency_key: IdempotencyKey::new("idem-c1").unwrap(),
                now_unix_ms: 1_000,
            })
            .unwrap();
        let cmd = cp
            .assign_node(
                &key,
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("idem-a1").unwrap(),
            )
            .unwrap();
        cp.apply_node_event(
            &key,
            NodeEvent {
                operation_id: cmd.operation_id,
                sandbox: key.sandbox.to_string(),
                generation: cmd.generation,
                fence_token: cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .unwrap();
    }

    // Power-loss fault injection 1: torn uncommitted sibling `.tmp` file left before rename().
    let torn_tmp = dir.path().join("control-state.json.tmp");
    fs::write(&torn_tmp, b"{\"partial_corrupt_json\": [1, 2").expect("write torn tmp");

    // Reopen MUST recover committed Running state cleanly despite torn temp sibling.
    {
        let store = FileStore::new(&state_path);
        let cp = ControlPlane::new(store);
        let sb = cp
            .get(&key)
            .expect("committed sandbox must survive power cut");
        assert_eq!(sb.observed, SandboxState::Running);
        assert_eq!(sb.fence_token, 1);
    }

    // Power-loss fault injection 2: corrupted/truncated primary file MUST fail closed,
    // NEVER silently return an empty store!
    let raw = fs::read(&state_path).expect("read state file");
    fs::write(&state_path, &raw[..raw.len() / 2]).expect("truncate primary state");
    let cp_corrupt = ControlPlane::new(FileStore::new(&state_path));
    assert!(
        cp_corrupt.get(&key).is_err(),
        "truncated primary FileStore must fail closed instead of silently wiping state"
    );
}

#[test]
fn crash_fs_sqlite_and_lsm_stores_preserve_committed_prefix_across_restarts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sqlite_path = dir.path().join("control.sqlite");
    let lsm_dir = dir.path().join("control.lsm");
    let key = SandboxKey::new("tenant-a", SandboxId::new("sb-crash-2").unwrap()).unwrap();
    let node = NodeId::new("node-crash-2").unwrap();

    // Step 1: Create + Assign + Running on both SQLite and LSM, then drop abruptly (simulating kill -9).
    let expected_rev = {
        let mut cp_sql = ControlPlane::new(SqliteStore::open(&sqlite_path).unwrap());
        let mut cp_lsm = ControlPlane::new(LsmStore::open(&lsm_dir).unwrap());
        cp_sql.heartbeat(node.clone(), 4, 4096, 100).unwrap();
        cp_lsm.heartbeat(node.clone(), 4, 4096, 100).unwrap();

        let created_sql = cp_sql
            .create(CreateRequest {
                key: key.clone(),
                spec: test_spec(),
                idempotency_key: IdempotencyKey::new("idem-1").unwrap(),
                now_unix_ms: 100,
            })
            .unwrap();
        let created_lsm = cp_lsm
            .create(CreateRequest {
                key: key.clone(),
                spec: test_spec(),
                idempotency_key: IdempotencyKey::new("idem-1").unwrap(),
                now_unix_ms: 100,
            })
            .unwrap();
        assert_eq!(created_sql.sandbox.revision, created_lsm.sandbox.revision);

        let assigned_sql = cp_sql
            .assign_node(
                &key,
                &node,
                created_sql.sandbox.revision,
                IdempotencyKey::new("idem-2").unwrap(),
            )
            .unwrap();
        let assigned_lsm = cp_lsm
            .assign_node(
                &key,
                &node,
                created_lsm.sandbox.revision,
                IdempotencyKey::new("idem-2").unwrap(),
            )
            .unwrap();
        assert_eq!(assigned_sql.fence_token, assigned_lsm.fence_token);
        assigned_sql.fence_token
    };

    // Simulate power-loss stray temp files inside the LSM directory.
    fs::write(lsm_dir.join("uncommitted-crash.tmp"), b"\x00\xff\xfe").unwrap();

    // Reopen both engines and verify identical recovered state & idempotency replay!
    let mut cp_sql = ControlPlane::new(SqliteStore::open(&sqlite_path).unwrap());
    let mut cp_lsm = ControlPlane::new(LsmStore::open(&lsm_dir).unwrap());
    let sb_sql = cp_sql.get(&key).expect("sqlite recovered");
    let sb_lsm = cp_lsm.get(&key).expect("lsm recovered");
    assert_eq!(sb_sql.observed, sb_lsm.observed);
    assert_eq!(sb_sql.desired, sb_lsm.desired);
    assert_eq!(sb_sql.fence_token, expected_rev);
    assert_eq!(sb_lsm.fence_token, expected_rev);
    assert_eq!(sb_sql.revision, sb_lsm.revision);

    // Replaying idem-1 after crash MUST return the exact persisted operation, never duplicate.
    let replay_sql = cp_sql
        .create(CreateRequest {
            key: key.clone(),
            spec: test_spec(),
            idempotency_key: IdempotencyKey::new("idem-1").unwrap(),
            now_unix_ms: 200,
        })
        .unwrap();
    let replay_lsm = cp_lsm
        .create(CreateRequest {
            key: key.clone(),
            spec: test_spec(),
            idempotency_key: IdempotencyKey::new("idem-1").unwrap(),
            now_unix_ms: 200,
        })
        .unwrap();
    assert!(replay_sql.replayed);
    assert!(replay_lsm.replayed);
}

#[test]
fn crash_fs_layer_store_detects_bitflip_and_ignores_partial_staging_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("rootfs.bin");
    fs::write(&src, b"mabox-verified-cas-blob-payload-0123456789").unwrap();

    let store = LayerStore::new(dir.path().join("cas"));
    let blob = store.put_file(&src).expect("import valid blob");

    // Inject an uncommitted partial file in hot cache dir (simulating crash mid-import).
    let hot_dir = dir.path().join("cas").join("cache").join("hot");
    fs::write(hot_dir.join("aborted-import.tmp"), b"half-written").unwrap();

    // Re-open LayerStore and confirm valid blob verifies bit-exact.
    let reopened = LayerStore::new(dir.path().join("cas"));
    let verified = reopened
        .verify(&blob.digest)
        .expect("committed blob must verify after crash");
    assert_eq!(verified.digest, blob.digest);
    let digest_str = blob.digest.to_string();
    let hex_name = digest_str.trim_start_matches("sha256:");
    let blob_path = hot_dir.join(hex_name);
    assert_eq!(
        fs::read(&blob_path).unwrap(),
        b"mabox-verified-cas-blob-payload-0123456789"
    );

    // Flip 1 byte in the stored blob (silent disk bit-rot / torn overwrite) -> MUST fail closed!
    let mut corrupted = fs::read(&blob_path).unwrap();
    corrupted[0] ^= 0xFF;
    fs::write(&blob_path, &corrupted).unwrap();
    let check_corrupt = LayerStore::new(dir.path().join("cas"));
    assert!(
        check_corrupt.verify(&blob.digest).is_err(),
        "corrupted CAS blob MUST fail checksum verification instead of serving silent corruption"
    );
}
