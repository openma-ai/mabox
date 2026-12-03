use std::fs;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    ControlPlane, CreateRequest, FileStore, IdempotencyKey, LsmDurability, LsmStore, MemoryStore,
    SandboxKey, SandboxPolicy, SqliteDurability, SqliteStore,
};
use mabox_core::{SandboxId, SandboxSpec};

fn default_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "oci://example/base".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

#[allow(clippy::cast_precision_loss)]
fn emit_line(workload: &str, iterations: usize, elapsed: Duration) {
    println!(
        "{{\"workload\":\"{workload}\",\"iterations\":{iterations},\"seconds\":{:.6},\"operations_per_second\":{:.2},\"timestamp_unix_ms\":{}}}",
        elapsed.as_secs_f64(),
        iterations as f64 / elapsed.as_secs_f64().max(f64::MIN_POSITIVE),
        now_ms(),
    );
}

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn main() {
    let iterations = std::env::var("MABOX_BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(2_000);
    let spec = default_spec();

    // 1. In-memory ControlPlane (O(1) indexed MemoryStore).
    let started_at = Instant::now();
    let mut plane = ControlPlane::new(MemoryStore::default());
    for index in 0..iterations {
        let sandbox =
            SandboxId::new(format!("bench-{index}")).expect("benchmark sandbox id should be valid");
        plane
            .create(CreateRequest {
                key: SandboxKey::new("bench", sandbox).expect("benchmark key should be valid"),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new(format!("create-{index}"))
                    .expect("benchmark idempotency key should be valid"),
                now_unix_ms: 1_000 + u64::try_from(index).expect("benchmark index should fit u64"),
            })
            .expect("control create should succeed");
    }
    emit_line("memory-control-create", iterations, started_at.elapsed());

    // 2. Legacy local FileStore (capped at 200 to keep benchmark fast).
    let stamp = now_ms();
    let file_path = std::env::temp_dir().join(format!(
        "mabox-bench-file-{}-{stamp}.json",
        std::process::id()
    ));
    let file_iters = iterations.min(200);
    let file_started = Instant::now();
    let mut file_plane = ControlPlane::new(FileStore::new(&file_path));
    for index in 0..file_iters {
        let sandbox = SandboxId::new(format!("file-{index}")).expect("valid sandbox id");
        file_plane
            .create(CreateRequest {
                key: SandboxKey::new("bench", sandbox).expect("valid key"),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new(format!("f-{index}")).expect("idem"),
                now_unix_ms: 1_000 + index as u64,
            })
            .expect("file create");
    }
    emit_line("file-control-create", file_iters, file_started.elapsed());
    let _ = fs::remove_file(&file_path);

    // 3. Lock-free embedded LSM-tree store (fjall v3 + papaya, buffered WAL).
    let lsm_dir =
        std::env::temp_dir().join(format!("mabox-bench-lsm-{}-{stamp}", std::process::id()));
    let lsm_store =
        LsmStore::open_with_durability(&lsm_dir, LsmDurability::Buffered).expect("open lsm");
    let lsm_started = Instant::now();
    let mut lsm_plane = ControlPlane::new(lsm_store.clone());
    for index in 0..iterations {
        let sandbox = SandboxId::new(format!("lsm-{index}")).expect("valid sandbox id");
        lsm_plane
            .create(CreateRequest {
                key: SandboxKey::new("bench", sandbox).expect("valid key"),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new(format!("lsm-{index}")).expect("idem"),
                now_unix_ms: 1_000 + index as u64,
            })
            .expect("lsm create");
    }
    emit_line("lsm-control-create", iterations, lsm_started.elapsed());

    // 3b. Lock-free wait-free papaya point reads on LsmStore.
    let read_started = Instant::now();
    for index in 0..iterations {
        let key = SandboxKey::new("bench", SandboxId::new(format!("lsm-{index}")).expect("id"))
            .expect("key");
        let _ = lsm_store.get_public_sandbox(&key).expect("lsm get");
    }
    emit_line("lsm-control-get", iterations, read_started.elapsed());
    drop(lsm_plane);
    drop(lsm_store);
    let _ = fs::remove_dir_all(&lsm_dir);

    // 4. Lock-free 8-thread parallel LsmStore creates (zero locks, zero conflicts).
    let par_dir = std::env::temp_dir().join(format!(
        "mabox-bench-lsm-par-{}-{stamp}",
        std::process::id()
    ));
    let par_store =
        LsmStore::open_with_durability(&par_dir, LsmDurability::Buffered).expect("open par lsm");
    let workers = 8_usize;
    let per_worker = (iterations / workers).max(1);
    let total = workers * per_worker;
    let par_started = Instant::now();
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = par_store.clone();
            let spec = spec.clone();
            scope.spawn(move || {
                let policy = SandboxPolicy::default();
                for idx in 0..per_worker {
                    let sb = format!("par-w{worker}-s{idx}");
                    let key = SandboxKey::new("bench", SandboxId::new(sb.clone()).expect("id"))
                        .expect("key");
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key,
                                spec: spec.clone(),
                                idempotency_key: IdempotencyKey::new(format!("par-{sb}"))
                                    .expect("idem"),
                                now_unix_ms: 1_000 + (worker * per_worker + idx) as u64,
                            },
                            &policy,
                        )
                        .expect("parallel lsm create");
                }
            });
        }
    });
    emit_line(
        "lsm-control-create-parallel-8t",
        total,
        par_started.elapsed(),
    );
    drop(par_store);
    let _ = fs::remove_dir_all(&par_dir);

    // 5. Lock-free 8-thread parallel LsmStore creates with SyncData group commit.
    let sync_dir = std::env::temp_dir().join(format!(
        "mabox-bench-lsm-sync-{}-{stamp}",
        std::process::id()
    ));
    let sync_store =
        LsmStore::open_with_durability(&sync_dir, LsmDurability::SyncData).expect("open sync lsm");
    let sync_per_worker = (iterations / (workers * 4)).clamp(10, 64);
    let sync_total = workers * sync_per_worker;
    let sync_started = Instant::now();
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = sync_store.clone();
            let spec = spec.clone();
            scope.spawn(move || {
                let policy = SandboxPolicy::default();
                for idx in 0..sync_per_worker {
                    let sb = format!("sync-w{worker}-s{idx}");
                    let key = SandboxKey::new("bench", SandboxId::new(sb.clone()).expect("id"))
                        .expect("key");
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key,
                                spec: spec.clone(),
                                idempotency_key: IdempotencyKey::new(format!("sync-{sb}"))
                                    .expect("idem"),
                                now_unix_ms: 1_000 + (worker * sync_per_worker + idx) as u64,
                            },
                            &policy,
                        )
                        .expect("sync parallel lsm create");
                }
            });
        }
    });
    emit_line(
        "lsm-control-create-sync-data-8t",
        sync_total,
        sync_started.elapsed(),
    );
    drop(sync_store);
    let _ = fs::remove_dir_all(&sync_dir);

    // 6. Lock-free embedded SQLite store (WAL + pre-prepared group commit + papaya).
    let sqlite_path = std::env::temp_dir().join(format!(
        "mabox-bench-sqlite-{}-{stamp}.db",
        std::process::id()
    ));
    let sqlite_store = SqliteStore::open_with_durability(&sqlite_path, SqliteDurability::Buffered)
        .expect("open sqlite");
    let sqlite_started = Instant::now();
    let mut sqlite_plane = ControlPlane::new(sqlite_store.clone());
    for index in 0..iterations {
        let sandbox = SandboxId::new(format!("sql-{index}")).expect("valid sandbox id");
        sqlite_plane
            .create(CreateRequest {
                key: SandboxKey::new("bench", sandbox).expect("valid key"),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new(format!("sql-{index}")).expect("idem"),
                now_unix_ms: 1_000 + index as u64,
            })
            .expect("sqlite create");
    }
    emit_line(
        "sqlite-control-create",
        iterations,
        sqlite_started.elapsed(),
    );

    let sqlite_read_started = Instant::now();
    for index in 0..iterations {
        let key = SandboxKey::new("bench", SandboxId::new(format!("sql-{index}")).expect("id"))
            .expect("key");
        let _ = sqlite_store.get_sandbox_ref(&key).expect("sqlite get");
    }
    emit_line(
        "sqlite-control-get",
        iterations,
        sqlite_read_started.elapsed(),
    );
    drop(sqlite_plane);
    drop(sqlite_store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", sqlite_path.display()));
    }

    // 7. Lock-free 8-thread parallel SQLite group-commit creates (WAL NORMAL).
    let sqlite_par_path = std::env::temp_dir().join(format!(
        "mabox-bench-sqlite-par-{}-{stamp}.db",
        std::process::id()
    ));
    let sqlite_par_store =
        SqliteStore::open_with_durability(&sqlite_par_path, SqliteDurability::Buffered)
            .expect("open par sqlite");
    let sqlite_par_started = Instant::now();
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = sqlite_par_store.clone();
            let spec = spec.clone();
            scope.spawn(move || {
                let policy = SandboxPolicy::default();
                for idx in 0..per_worker {
                    let sb = format!("sqlpar-w{worker}-s{idx}");
                    let key = SandboxKey::new("bench", SandboxId::new(sb.clone()).expect("id"))
                        .expect("key");
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key,
                                spec: spec.clone(),
                                idempotency_key: IdempotencyKey::new(format!("sqlpar-{sb}"))
                                    .expect("idem"),
                                now_unix_ms: 1_000 + (worker * per_worker + idx) as u64,
                            },
                            &policy,
                        )
                        .expect("parallel sqlite create");
                }
            });
        }
    });
    emit_line(
        "sqlite-control-create-parallel-8t",
        total,
        sqlite_par_started.elapsed(),
    );
    drop(sqlite_par_store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", sqlite_par_path.display()));
    }

    // 8. Lock-free 8-thread parallel SQLite group-commit creates (WAL FULL / SyncData).
    let sqlite_sync_path = std::env::temp_dir().join(format!(
        "mabox-bench-sqlite-sync-{}-{stamp}.db",
        std::process::id()
    ));
    let sqlite_sync_store =
        SqliteStore::open_with_durability(&sqlite_sync_path, SqliteDurability::SyncData)
            .expect("open sync sqlite");
    let sqlite_sync_started = Instant::now();
    thread::scope(|scope| {
        for worker in 0..workers {
            let store = sqlite_sync_store.clone();
            let spec = spec.clone();
            scope.spawn(move || {
                let policy = SandboxPolicy::default();
                for idx in 0..sync_per_worker {
                    let sb = format!("sqlsync-w{worker}-s{idx}");
                    let key = SandboxKey::new("bench", SandboxId::new(sb.clone()).expect("id"))
                        .expect("key");
                    store
                        .create_with_policy(
                            &CreateRequest {
                                key,
                                spec: spec.clone(),
                                idempotency_key: IdempotencyKey::new(format!("sqlsync-{sb}"))
                                    .expect("idem"),
                                now_unix_ms: 1_000 + (worker * sync_per_worker + idx) as u64,
                            },
                            &policy,
                        )
                        .expect("sync parallel sqlite create");
                }
            });
        }
    });
    emit_line(
        "sqlite-control-create-sync-data-8t",
        sync_total,
        sqlite_sync_started.elapsed(),
    );
    drop(sqlite_sync_store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", sqlite_sync_path.display()));
    }
}
