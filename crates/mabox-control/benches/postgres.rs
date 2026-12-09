//! Compares the current single-row JSONB store with a normalized transaction.
//!
//! The benchmark is opt-in because it needs a PostgreSQL endpoint. Without
//! `MABOX_DATABASE_URL` it emits a machine-readable skipped result and exits
//! successfully, which keeps the local CI lane deterministic.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    AutopausePolicy, ControlPlane, ControlStore, CreateRequest, IdempotencyKey, NodeEvent, NodeId,
    NormalizedPostgresStore, PostgresStore, SandboxKey, SandboxPolicy, SandboxStateWire,
};
use mabox_core::{SandboxId, SandboxSpec};
use postgres::Client;
use postgres::types::Json;
use serde_json::{Value, json};

const DEFAULT_ITERATIONS: usize = 200;
const DEFAULT_AUDIT_BYTES: usize = 256;

type BenchmarkResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct TimingSummary {
    p50_ms: f64,
    p95_ms: f64,
    serialized_bytes: u64,
    final_state_bytes: u64,
}

fn env_usize(name: &str, default: usize) -> usize {
    env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(default)
}

fn connect(dsn: &str) -> BenchmarkResult<Client> {
    // Reuse the store's TLS configuration so the benchmark exercises the same
    // sslmode and CA verification behavior as the cloud control server.
    Ok(PostgresStore::connect_dsn(dsn)?)
}

fn create_tables(client: &mut Client) -> BenchmarkResult<()> {
    client.batch_execute(
        "CREATE TEMP TABLE mabox_bench_json_state (\
             id SMALLINT PRIMARY KEY CHECK (id = 1),\
             revision BIGINT NOT NULL,\
             state JSONB NOT NULL\
         );\
         CREATE TEMP TABLE mabox_bench_sandboxes (\
             tenant TEXT NOT NULL,\
             sandbox_id TEXT NOT NULL,\
             desired TEXT NOT NULL,\
             revision BIGINT NOT NULL,\
             spec JSONB NOT NULL,\
             PRIMARY KEY (tenant, sandbox_id)\
         );\
         CREATE TEMP TABLE mabox_bench_operations (\
             operation_id TEXT PRIMARY KEY,\
             tenant TEXT NOT NULL,\
             sandbox_id TEXT NOT NULL,\
             phase TEXT NOT NULL\
         );\
         CREATE TEMP TABLE mabox_bench_idempotency (\
             tenant TEXT NOT NULL,\
             idempotency_key TEXT NOT NULL,\
             operation_id TEXT NOT NULL,\
             PRIMARY KEY (tenant, idempotency_key)\
         );\
         CREATE TEMP TABLE mabox_bench_audit_events (\
             event_id BIGINT PRIMARY KEY,\
             tenant TEXT NOT NULL,\
             sandbox_id TEXT NOT NULL,\
             action TEXT NOT NULL,\
             details JSONB NOT NULL\
         );",
    )?;
    Ok(())
}

fn initial_state() -> Value {
    json!({
        "version": 1,
        "store_revision": 0,
        "sandboxes": [],
        "operations": [],
        "idempotency": [],
        "audit_events": []
    })
}

fn append_state(state: &mut Value, index: usize, audit: &Value) -> BenchmarkResult<()> {
    let root = state
        .as_object_mut()
        .ok_or("control state must be a JSON object")?;
    let sandbox_id = format!("bench-{index}");
    let operation_id = format!("operation-{index}");
    let idempotency_key = format!("create-{index}");
    root.get_mut("sandboxes")
        .and_then(Value::as_array_mut)
        .ok_or("sandboxes must be an array")?
        .push(json!({
            "tenant": "bench",
            "sandbox": sandbox_id,
            "desired": "Running",
            "revision": 1,
            "spec": {
                "image_ref": "oci://example/base",
                "vcpu_count": 1,
                "memory_mib": 256
            }
        }));
    root.get_mut("operations")
        .and_then(Value::as_array_mut)
        .ok_or("operations must be an array")?
        .push(json!({
            "id": operation_id,
            "kind": "Create",
            "tenant": "bench",
            "sandbox": format!("bench-{index}"),
            "phase": "Pending"
        }));
    root.get_mut("idempotency")
        .and_then(Value::as_array_mut)
        .ok_or("idempotency must be an array")?
        .push(json!({
            "tenant": "bench",
            "key": idempotency_key,
            "operation_id": format!("operation-{index}")
        }));
    root.get_mut("audit_events")
        .and_then(Value::as_array_mut)
        .ok_or("audit_events must be an array")?
        .push(json!({
            "event_id": format!("audit-{index}"),
            "tenant": "bench",
            "sandbox": format!("bench-{index}"),
            "action": "create",
            "details": audit
        }));
    let revision = root
        .get("store_revision")
        .and_then(Value::as_u64)
        .ok_or("store_revision must be an integer")?
        .saturating_add(1);
    root.insert("store_revision".to_owned(), Value::from(revision));
    Ok(())
}

fn percentile_ms(samples: &[Duration], percentile: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut values = samples
        .iter()
        .map(Duration::as_secs_f64)
        .collect::<Vec<_>>();
    values.sort_by(f64::total_cmp);
    let rank = (values.len() * percentile).div_ceil(100).saturating_sub(1);
    values[rank.min(values.len() - 1)] * 1_000.0
}

fn run_jsonb(
    client: &mut Client,
    iterations: usize,
    audit: &Value,
) -> BenchmarkResult<TimingSummary> {
    client.execute("TRUNCATE mabox_bench_json_state", &[])?;
    let initial = initial_state();
    client.execute(
        "INSERT INTO mabox_bench_json_state (id, revision, state) VALUES (1, 0, $1)",
        &[&Json(&initial)],
    )?;

    let mut timings = Vec::with_capacity(iterations);
    let mut serialized_bytes = 0_u64;
    let mut final_state_bytes = 0_u64;
    for index in 0..iterations {
        let started = Instant::now();
        let mut transaction = client.transaction()?;
        let row = transaction.query_one(
            "SELECT revision, state FROM mabox_bench_json_state WHERE id = 1 FOR UPDATE",
            &[],
        )?;
        let revision: i64 = row.get(0);
        let mut state: Value = row.get::<_, Json<Value>>(1).0;
        append_state(&mut state, index, audit)?;
        let bytes = serde_json::to_vec(&state)?;
        serialized_bytes = serialized_bytes.saturating_add(bytes.len() as u64);
        final_state_bytes = bytes.len() as u64;
        transaction.execute(
            "UPDATE mabox_bench_json_state SET revision = $1, state = $2 WHERE id = 1",
            &[&(revision + 1), &Json(&state)],
        )?;
        transaction.commit()?;
        timings.push(started.elapsed());
    }
    Ok(TimingSummary {
        p50_ms: percentile_ms(&timings, 50),
        p95_ms: percentile_ms(&timings, 95),
        serialized_bytes,
        final_state_bytes,
    })
}

fn normalized_rows(
    client: &mut Client,
    iterations: usize,
    audit: &Value,
) -> BenchmarkResult<TimingSummary> {
    client.batch_execute(
        "TRUNCATE mabox_bench_sandboxes, mabox_bench_operations, \
         mabox_bench_idempotency, mabox_bench_audit_events",
    )?;
    let mut timings = Vec::with_capacity(iterations);
    let mut serialized_bytes = 0_u64;
    let mut final_state_bytes = 0_u64;
    for index in 0..iterations {
        let started = Instant::now();
        let tenant = "bench";
        let sandbox_id = format!("bench-{index}");
        let operation_id = format!("operation-{index}");
        let idempotency_key = format!("create-{index}");
        let spec = json!({
            "image_ref": "oci://example/base",
            "vcpu_count": 1,
            "memory_mib": 256
        });
        serialized_bytes = serialized_bytes
            .saturating_add(serde_json::to_vec(&spec)?.len() as u64)
            .saturating_add(serde_json::to_vec(audit)?.len() as u64);
        let mut transaction = client.transaction()?;
        transaction.execute(
            "INSERT INTO mabox_bench_sandboxes \
             (tenant, sandbox_id, desired, revision, spec) VALUES ($1, $2, $3, $4, $5)",
            &[&tenant, &sandbox_id, &"Running", &1_i64, &Json(&spec)],
        )?;
        transaction.execute(
            "INSERT INTO mabox_bench_operations \
             (operation_id, tenant, sandbox_id, phase) VALUES ($1, $2, $3, $4)",
            &[&operation_id, &tenant, &sandbox_id, &"Pending"],
        )?;
        transaction.execute(
            "INSERT INTO mabox_bench_idempotency \
             (tenant, idempotency_key, operation_id) VALUES ($1, $2, $3)",
            &[&tenant, &idempotency_key, &operation_id],
        )?;
        transaction.execute(
            "INSERT INTO mabox_bench_audit_events \
             (event_id, tenant, sandbox_id, action, details) VALUES ($1, $2, $3, $4, $5)",
            &[
                &(i64::try_from(index)? + 1),
                &tenant,
                &sandbox_id,
                &"create",
                &Json(audit),
            ],
        )?;
        transaction.commit()?;
        final_state_bytes = serialized_bytes;
        timings.push(started.elapsed());
    }
    Ok(TimingSummary {
        p50_ms: percentile_ms(&timings, 50),
        p95_ms: percentile_ms(&timings, 95),
        serialized_bytes,
        final_state_bytes,
    })
}

fn print_result(
    iterations: usize,
    audit_bytes: usize,
    jsonb: &TimingSummary,
    normalized: &TimingSummary,
) {
    let mut result = String::new();
    let _ = write!(
        result,
        "{{\"workload\":\"postgres-control-schema\",\"status\":\"ok\",\
         \"iterations\":{iterations},\"audit_bytes\":{audit_bytes},\
         \"jsonb\":{{\"p50_ms\":{:.3},\"p95_ms\":{:.3},\
         \"serialized_bytes\":{},\"final_state_bytes\":{}}},\
         \"normalized\":{{\"p50_ms\":{:.3},\"p95_ms\":{:.3},\
         \"serialized_bytes\":{},\"final_state_bytes\":{}}},\
         \"timestamp_unix_ms\":{}}}",
        jsonb.p50_ms,
        jsonb.p95_ms,
        jsonb.serialized_bytes,
        jsonb.final_state_bytes,
        normalized.p50_ms,
        normalized.p95_ms,
        normalized.serialized_bytes,
        normalized.final_state_bytes,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis()),
    );
    println!("{result}");
}

#[derive(Debug)]
struct StoreBenchSummary {
    create_p50_ms: f64,
    create_p95_ms: f64,
    renew_p50_ms: f64,
    renew_p95_ms: f64,
    get_p50_ms: f64,
    get_p95_ms: f64,
    autopause_p50_ms: f64,
    autopause_p95_ms: f64,
    wal_bytes: Option<i64>,
    relation_bytes: i64,
}

struct SchemaGuard {
    dsn: String,
    schema: String,
}

impl SchemaGuard {
    fn create(dsn: &str, suffix: &str) -> BenchmarkResult<Self> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let schema = format!("mabox_bench_{suffix}_{}_{stamp}", std::process::id());
        let mut admin = connect(dsn)?;
        admin.batch_execute(&format!("CREATE SCHEMA {schema}"))?;
        Ok(Self {
            dsn: dsn.to_owned(),
            schema,
        })
    }

    fn scoped_dsn(&self) -> String {
        dsn_with_search_path(&self.dsn, &self.schema)
    }
}

impl Drop for SchemaGuard {
    fn drop(&mut self) {
        if let Ok(mut admin) = connect(&self.dsn) {
            let _ = admin.batch_execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema));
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

fn current_wal_lsn(client: &mut Client) -> Option<String> {
    client
        .query_one("SELECT pg_current_wal_lsn()::text", &[])
        .ok()
        .and_then(|row| row.try_get::<_, String>(0).ok())
}

fn wal_diff_bytes(client: &mut Client, start_lsn: Option<&str>) -> Option<i64> {
    let start = start_lsn?;
    client
        .query_one(
            "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), ($1::text)::pg_lsn)::bigint",
            &[&start],
        )
        .ok()
        .and_then(|row| row.try_get::<_, i64>(0).ok())
}

fn schema_relation_bytes(client: &mut Client, schema: &str) -> BenchmarkResult<i64> {
    let row = client.query_one(
        "SELECT COALESCE(SUM(pg_total_relation_size(c.oid)), 0)::bigint \
         FROM pg_class c \
         INNER JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind = 'r'",
        &[&schema],
    )?;
    Ok(row.get(0))
}

fn activate_sample_sandboxes<S: ControlStore>(
    plane: &mut ControlPlane<S>,
    node: &NodeId,
    keys: &[SandboxKey],
    active_count: usize,
) -> BenchmarkResult<()> {
    for (index, key) in keys.iter().take(active_count).enumerate() {
        let command = plane.assign_node(
            key,
            node,
            1,
            IdempotencyKey::new(format!("assign-{index}"))?,
        )?;
        plane.apply_node_event(
            key,
            NodeEvent {
                operation_id: command.operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation: command.generation,
                fence_token: command.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )?;
    }
    Ok(())
}

fn benchmark_control_plane<S: ControlStore>(
    store: S,
    admin: &mut Client,
    schema: &str,
    iterations: usize,
) -> BenchmarkResult<StoreBenchSummary> {
    let mut plane = ControlPlane::new(store);
    let node = NodeId::new("bench-node")?;
    plane.heartbeat(node.clone(), 64, 131_072, 1_000)?;
    let spec = SandboxSpec {
        image_ref: "/rootfs.ext4".into(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_millis(600_000)),
        lease_ttl: Some(Duration::from_millis(60_000)),
        renewal_window: Duration::from_millis(5_000),
    };
    let policy = SandboxPolicy {
        autopause: AutopausePolicy {
            enabled: true,
            idle_ttl_ms: 10_000,
            grace_period_ms: 5_000,
        },
        ..SandboxPolicy::default()
    };

    let start_lsn = current_wal_lsn(admin);
    let mut create_timings = Vec::with_capacity(iterations);
    let mut keys = Vec::with_capacity(iterations);
    for index in 0..iterations {
        let key = SandboxKey::new("bench", SandboxId::new(format!("sb-{index:04}"))?)?;
        let started = Instant::now();
        plane.create_with_policy(
            CreateRequest {
                key: key.clone(),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new(format!("create-{index}"))?,
                now_unix_ms: 1_000 + index as u64,
            },
            policy.clone(),
        )?;
        create_timings.push(started.elapsed());
        keys.push(key);
    }

    let active_count = iterations.min(5);
    activate_sample_sandboxes(&mut plane, &node, &keys, active_count)?;

    let sample_ops = iterations.clamp(1, 100);
    let mut renew_timings = Vec::with_capacity(sample_ops);
    let mut revisions = vec![1_u64; iterations];
    for rev in revisions.iter_mut().take(active_count) {
        *rev = 3;
    }
    for step in 0..sample_ops {
        let target = step % iterations;
        let started = Instant::now();
        let record = plane.renew_lease(
            &keys[target],
            revisions[target],
            30_000,
            5_000 + step as u64,
        )?;
        renew_timings.push(started.elapsed());
        revisions[target] = record.revision;
    }
    let wal_bytes = wal_diff_bytes(admin, start_lsn.as_deref());

    let mut get_timings = Vec::with_capacity(sample_ops);
    for step in 0..sample_ops {
        let target = step % iterations;
        let started = Instant::now();
        let _ = plane.get(&keys[target])?;
        get_timings.push(started.elapsed());
    }

    let mut autopause_timings = Vec::with_capacity(sample_ops);
    for step in 0..sample_ops {
        let started = Instant::now();
        let _ = plane.autopause_due(20_000 + step as u64)?;
        autopause_timings.push(started.elapsed());
    }

    let relation_bytes = schema_relation_bytes(admin, schema)?;
    Ok(StoreBenchSummary {
        create_p50_ms: percentile_ms(&create_timings, 50),
        create_p95_ms: percentile_ms(&create_timings, 95),
        renew_p50_ms: percentile_ms(&renew_timings, 50),
        renew_p95_ms: percentile_ms(&renew_timings, 95),
        get_p50_ms: percentile_ms(&get_timings, 50),
        get_p95_ms: percentile_ms(&get_timings, 95),
        autopause_p50_ms: percentile_ms(&autopause_timings, 50),
        autopause_p95_ms: percentile_ms(&autopause_timings, 95),
        wal_bytes,
        relation_bytes,
    })
}

fn print_store_result(
    iterations: usize,
    jsonb: &StoreBenchSummary,
    normalized: &StoreBenchSummary,
) {
    let payload = json!({
        "workload": "control-plane-postgres-store",
        "status": "ok",
        "iterations": iterations,
        "jsonb": {
            "create_p50_ms": (jsonb.create_p50_ms * 1000.0).round() / 1000.0,
            "create_p95_ms": (jsonb.create_p95_ms * 1000.0).round() / 1000.0,
            "renew_p50_ms": (jsonb.renew_p50_ms * 1000.0).round() / 1000.0,
            "renew_p95_ms": (jsonb.renew_p95_ms * 1000.0).round() / 1000.0,
            "get_p50_ms": (jsonb.get_p50_ms * 1000.0).round() / 1000.0,
            "get_p95_ms": (jsonb.get_p95_ms * 1000.0).round() / 1000.0,
            "autopause_p50_ms": (jsonb.autopause_p50_ms * 1000.0).round() / 1000.0,
            "autopause_p95_ms": (jsonb.autopause_p95_ms * 1000.0).round() / 1000.0,
            "wal_bytes": jsonb.wal_bytes,
            "relation_bytes": jsonb.relation_bytes,
        },
        "normalized": {
            "create_p50_ms": (normalized.create_p50_ms * 1000.0).round() / 1000.0,
            "create_p95_ms": (normalized.create_p95_ms * 1000.0).round() / 1000.0,
            "renew_p50_ms": (normalized.renew_p50_ms * 1000.0).round() / 1000.0,
            "renew_p95_ms": (normalized.renew_p95_ms * 1000.0).round() / 1000.0,
            "get_p50_ms": (normalized.get_p50_ms * 1000.0).round() / 1000.0,
            "get_p95_ms": (normalized.get_p95_ms * 1000.0).round() / 1000.0,
            "autopause_p50_ms": (normalized.autopause_p50_ms * 1000.0).round() / 1000.0,
            "autopause_p95_ms": (normalized.autopause_p95_ms * 1000.0).round() / 1000.0,
            "wal_bytes": normalized.wal_bytes,
            "relation_bytes": normalized.relation_bytes,
        },
        "timestamp_unix_ms": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis()),
    });
    println!("{payload}");
}

fn run() -> BenchmarkResult<()> {
    let Some(dsn) = env::var("MABOX_DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        println!(
            "{{\"workload\":\"postgres-control-schema\",\"status\":\"skipped\",\"reason\":\"MABOX_DATABASE_URL not set\"}}"
        );
        return Ok(());
    };
    let iterations = env_usize("MABOX_DB_BENCH_ITERATIONS", DEFAULT_ITERATIONS);
    let audit_bytes = env_usize("MABOX_DB_BENCH_AUDIT_BYTES", DEFAULT_AUDIT_BYTES);
    let audit = Value::String("x".repeat(audit_bytes));
    let mut client = connect(&dsn)?;
    create_tables(&mut client)?;
    let jsonb = run_jsonb(&mut client, iterations, &audit)?;
    let normalized = normalized_rows(&mut client, iterations, &audit)?;
    print_result(iterations, audit_bytes, &jsonb, &normalized);

    let jsonb_guard = SchemaGuard::create(&dsn, "jsonb")?;
    let jsonb_store = benchmark_control_plane(
        PostgresStore::new(jsonb_guard.scoped_dsn()),
        &mut client,
        &jsonb_guard.schema,
        iterations,
    )?;
    drop(jsonb_guard);

    let normalized_guard = SchemaGuard::create(&dsn, "norm")?;
    let normalized_store = benchmark_control_plane(
        NormalizedPostgresStore::new(normalized_guard.scoped_dsn()),
        &mut client,
        &normalized_guard.schema,
        iterations,
    )?;
    drop(normalized_guard);

    print_store_result(iterations, &jsonb_store, &normalized_store);

    let par_guard = SchemaGuard::create(&dsn, "par8")?;
    benchmark_normalized_parallel_8t(&par_guard.scoped_dsn(), iterations)?;
    drop(par_guard);
    Ok(())
}

#[allow(clippy::cast_precision_loss)]
fn benchmark_normalized_parallel_8t(dsn: &str, iterations: usize) -> BenchmarkResult<()> {
    let workers = 8_usize;
    let per_worker = (iterations / workers).max(1);
    let total = workers * per_worker;
    let store = NormalizedPostgresStore::with_max_connections(dsn, 32);
    // Warm schema and pool before timing.
    store.check_ready()?;

    let spec = SandboxSpec {
        image_ref: "/rootfs.ext4".into(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_millis(600_000)),
        lease_ttl: Some(Duration::from_millis(60_000)),
        renewal_window: Duration::from_millis(5_000),
    };
    let conflicts = AtomicUsize::new(0);
    let started = Instant::now();
    let per_worker_timings: Vec<Vec<Duration>> = thread::scope(|scope| {
        let handles = (0..workers)
            .map(|worker| {
                let store = store.clone();
                let spec = spec.clone();
                let conflicts = &conflicts;
                scope.spawn(move || -> Vec<Duration> {
                    let mut plane = ControlPlane::new(store);
                    let mut timings = Vec::with_capacity(per_worker);
                    for idx in 0..per_worker {
                        let sb = format!("par-w{worker}-s{idx:04}");
                        let key = SandboxKey::new(
                            "bench",
                            SandboxId::new(sb.clone()).expect("valid sandbox id"),
                        )
                        .expect("valid key");
                        let op_started = Instant::now();
                        match plane.create(CreateRequest {
                            key,
                            spec: spec.clone(),
                            idempotency_key: IdempotencyKey::new(format!("par-{sb}"))
                                .expect("valid idem"),
                            now_unix_ms: 1_000 + (worker * per_worker + idx) as u64,
                        }) {
                            Ok(_) => {}
                            Err(mabox_control::ControlError::Store(
                                mabox_control::StoreError::Conflict,
                            )) => {
                                conflicts.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(other) => panic!("unexpected parallel PG bench error: {other}"),
                        }
                        timings.push(op_started.elapsed());
                    }
                    timings
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("worker join"))
            .collect()
    });
    let elapsed = started.elapsed();
    let all_timings: Vec<Duration> = per_worker_timings.into_iter().flatten().collect();
    let payload = json!({
        "workload": "control-plane-postgres-parallel-8t",
        "status": "ok",
        "workers": workers,
        "iterations": total,
        "conflicts": conflicts.load(Ordering::Relaxed),
        "seconds": (elapsed.as_secs_f64() * 1000.0).round() / 1000.0,
        "operations_per_second": ((total as f64 / elapsed.as_secs_f64().max(f64::MIN_POSITIVE)) * 100.0).round() / 100.0,
        "create_p50_ms": (percentile_ms(&all_timings, 50) * 1000.0).round() / 1000.0,
        "create_p95_ms": (percentile_ms(&all_timings, 95) * 1000.0).round() / 1000.0,
        "timestamp_unix_ms": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis()),
    });
    println!("{payload}");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("postgres control benchmark failed: {error}");
        std::process::exit(1);
    }
}
