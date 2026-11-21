//! Compares the current single-row JSONB store with a normalized transaction.
//!
//! The benchmark is opt-in because it needs a PostgreSQL endpoint. Without
//! `MABOX_DATABASE_URL` it emits a machine-readable skipped result and exits
//! successfully, which keeps the local CI lane deterministic.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openssl::ssl::{SslConnector, SslMethod};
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
    // The benchmark follows the store's TLS configuration so it can be used
    // with the same externally managed PostgreSQL service as the cloud lane.
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    if let Some(ca_file) = env::var_os("MABOX_DATABASE_CA_FILE") {
        builder.set_ca_file(ca_file)?;
    }
    let connector = postgres_openssl::MakeTlsConnector::new(builder.build());
    Ok(Client::connect(dsn, connector)?)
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
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("postgres control benchmark failed: {error}");
        std::process::exit(1);
    }
}
