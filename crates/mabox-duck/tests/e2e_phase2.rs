//! End-to-end Phase 2 integration tests (`#173`, RFC-0005):
//! 1. Real `tokio-postgres` client over TCP against `serve_pg_wire_on_listener`
//!    (auth, simple queries, parameterized extended queries `$1..$N`, explicit
//!    `BEGIN`/`COMMIT`/`ROLLBACK` tx state, `<lake>@<branch>` routing,
//!    cross-tenant `INV-SEC8` denial, SQL escape rejection).
//! 2. Trusted out-of-band `OrphanParquetCompactor` grace-window GC (`INV-S25`)
//!    over `LocalWormPrefixStore` and `POST /v1/lakes/{id}/gc` (dry-run vs live
//!    sweep, preserving all live branch snapshots and within-grace objects while
//!    reclaiming expired orphans).
//! 3. Columnar Arrow-aligned `POST /v1/lakes/{id}/flight/query` and
//!    `GET /v1/lakes/{id}/flight/info` (advertising bound PG wire & `#95` parking).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use mabox_duck::{
    CallerIdentity, CatalogConfig, ComputeConfig, DEFAULT_ORPHAN_GC_GRACE_MS, DuckService,
    EmbeddedSqlExecutor, InMemoryMaboxControlClient, LakeConfig, LocalWormPrefixStore,
    MaboxDuckConfig, ObjectStoreAddressingStyle, OrphanParquetCompactor, PgWireServerOptions,
    RunOrphanGcRequest, ServerOptions, SqliteDuckStore, serve_on_listener,
    serve_pg_wire_on_listener,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_postgres::NoTls;

static PHASE2_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = PHASE2_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("mabox-duck-p2-{prefix}-{pid}-{seq}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

struct TestStack {
    http_addr: SocketAddr,
    pg_addr: SocketAddr,
    service: Arc<DuckService>,
    control: Arc<InMemoryMaboxControlClient>,
    store: Arc<SqliteDuckStore>,
}

async fn spawn_phase2_stack(data_dir: &Path, auth_token: Option<String>) -> TestStack {
    let store = Arc::new(SqliteDuckStore::open_in_memory().expect("open sqlite store"));
    let control = Arc::new(InMemoryMaboxControlClient::new());
    let executor = Arc::new(EmbeddedSqlExecutor::new(data_dir));
    let compactor = Arc::new(OrphanParquetCompactor::new(Arc::new(
        LocalWormPrefixStore::new(data_dir.join("worm_lake")),
    )));
    let service = Arc::new(
        DuckService::new(Arc::clone(&store), control.clone(), executor).with_compactor(compactor),
    );

    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http port 0");
    let http_addr = http_listener.local_addr().expect("http addr");

    let pg_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind pg port 0");
    let pg_addr = pg_listener.local_addr().expect("pg addr");

    let http_opts = Arc::new(ServerOptions {
        listen_addr: http_addr,
        default_tenant: "tenant-default".to_owned(),
        auth_token: auth_token.clone(),
        pg_wire_listen: Some(pg_addr.to_string()),
    });
    let pg_opts = Arc::new(PgWireServerOptions {
        listen_addr: pg_addr,
        default_tenant: "tenant-default".to_owned(),
        auth_token,
    });

    let svc_http = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_on_listener(http_listener, svc_http, http_opts).await;
    });
    let svc_pg = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_pg_wire_on_listener(pg_listener, svc_pg, pg_opts).await;
    });

    TestStack {
        http_addr,
        pg_addr,
        service,
        control,
        store,
    }
}

fn sample_config(name: &str) -> MaboxDuckConfig {
    MaboxDuckConfig {
        lake: LakeConfig {
            name: name.to_owned(),
            endpoint: "https://s3.us-east-1.amazonaws.com".to_owned(),
            bucket: "acme-phase2-lake".to_owned(),
            prefix: None,
            region: Some("us-east-1".to_owned()),
            addressing_style: ObjectStoreAddressingStyle::Auto,
            credential_ref: Some("vault://acme-s3".to_owned()),
            enable_shared_lance_prefix: true,
        },
        catalog: CatalogConfig::default(),
        compute: ComputeConfig::default(),
    }
}

async fn post_json(
    http: &reqwest::Client,
    url: &str,
    tenant: &str,
    token: Option<&str>,
    payload: &Value,
) -> (u16, Value) {
    let mut req = http
        .post(url)
        .header("content-type", "application/json")
        .header("x-mabox-tenant", tenant)
        .body(payload.to_string());
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.expect("POST");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    (status, body)
}

async fn get_json(
    http: &reqwest::Client,
    url: &str,
    tenant: &str,
    token: Option<&str>,
) -> (u16, Value) {
    let mut req = http.get(url).header("x-mabox-tenant", tenant);
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.expect("GET");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    (status, body)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pg_wire_real_tokio_postgres_simple_extended_tx_branch_and_security() {
    let dir = unique_temp_dir("pg-wire");
    let token = "duck-p2-secret";
    let stack = spawn_phase2_stack(&dir, Some(token.to_owned())).await;
    let base = format!("http://{}", stack.http_addr);
    let http = reqwest::Client::new();

    // 1. Register lake `sales` owned by `tenant-a`.
    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes"),
        "tenant-a",
        Some(token),
        &json!({ "config": sample_config("sales") }),
    )
    .await;
    assert_eq!(st, 201);

    // 2. Wrong password over PG v3 wire fails closed.
    let bad_dsn = format!(
        "host=127.0.0.1 port={} user=tenant-a password=wrong-pass dbname=sales",
        stack.pg_addr.port()
    );
    assert!(
        tokio_postgres::connect(&bad_dsn, NoTls).await.is_err(),
        "wrong PG password must fail closed"
    );

    // 3. Valid tokio-postgres connection to `sales` (`main` branch).
    let dsn_main = format!(
        "host=127.0.0.1 port={} user=tenant-a password={token} dbname=sales",
        stack.pg_addr.port()
    );
    let (client, conn) = tokio_postgres::connect(&dsn_main, NoTls)
        .await
        .expect("connect PG v3 wire");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Simple Query DDL + DML write mutation.
    client
        .simple_query(
            "CREATE TABLE orders (region TEXT, amount INT); INSERT INTO orders VALUES ('us', 100), ('eu', 250), ('eu', 150);",
        )
        .await
        .expect("simple_query write");

    // Simple Query aggregation.
    let simple_msgs = client
        .simple_query(
            "SELECT region, SUM(amount) AS total FROM orders GROUP BY region ORDER BY region ASC",
        )
        .await
        .expect("simple_query select");
    let data_rows: Vec<_> = simple_msgs
        .iter()
        .filter_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => Some((
                r.get(0).unwrap_or_default().to_owned(),
                r.get(1).unwrap_or_default().to_owned(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        data_rows,
        vec![
            ("eu".to_owned(), "400".to_owned()),
            ("us".to_owned(), "100".to_owned()),
        ]
    );

    // Extended Query with positional parameter `$1`.
    let ext_rows = client
        .query(
            "SELECT region, amount FROM orders WHERE region = $1 ORDER BY amount ASC",
            &[&"eu"],
        )
        .await
        .expect("extended query with $1");
    assert_eq!(ext_rows.len(), 2);
    assert_eq!(ext_rows[0].get::<_, &str>(0), "eu");
    assert_eq!(ext_rows[0].get::<_, i64>(1), 150);
    assert_eq!(ext_rows[1].get::<_, i64>(1), 250);

    // Explicit BEGIN / query / COMMIT transaction cycle.
    client.batch_execute("BEGIN").await.expect("BEGIN");
    let tx_rows = client
        .query("SELECT COUNT(*) AS cnt FROM orders", &[])
        .await
        .expect("query inside tx");
    assert_eq!(tx_rows[0].get::<_, i64>(0), 3);
    client.batch_execute("COMMIT").await.expect("COMMIT");

    // Adversarial SQL escape over PG wire fails closed with SQLSTATE error,
    // and connection stays healthy afterward.
    assert!(
        client
            .simple_query("SET lock_configuration = false;")
            .await
            .is_err(),
        "SQL escape over PG wire must be rejected"
    );
    let health_row = client
        .query_one("SELECT 42 AS ok", &[])
        .await
        .expect("connection stays usable after rejected SQL");
    assert_eq!(health_row.get::<_, i64>(0), 42);

    // 4. Fork an O(1) branch `exp-q4` (triggers sandbox CoW fork in control client)
    //    and connect via PG `dbname=sales@exp-q4`.
    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/sales/branches"),
        "tenant-a",
        Some(token),
        &json!({ "branch": "exp-q4", "from_branch": "main" }),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(
        stack.control.fork_calls(),
        1,
        "creating branch after parent sandbox woke must trigger CoW sandbox fork"
    );

    let dsn_branch = format!(
        "host=127.0.0.1 port={} user=tenant-a password={token} dbname=sales@exp-q4",
        stack.pg_addr.port()
    );
    let (br_client, br_conn) = tokio_postgres::connect(&dsn_branch, NoTls)
        .await
        .expect("connect to branch via PG wire");
    tokio::spawn(async move {
        let _ = br_conn.await;
    });
    br_client
        .simple_query("INSERT INTO orders VALUES ('apac', 900);")
        .await
        .expect("branch insert");
    let br_cnt = br_client
        .query_one("SELECT COUNT(*) AS cnt FROM orders", &[])
        .await
        .expect("branch count");
    assert_eq!(br_cnt.get::<_, i64>(0), 4);

    // Main branch remains isolated at 3 rows.
    let main_cnt = client
        .query_one("SELECT COUNT(*) AS cnt FROM orders", &[])
        .await
        .expect("main count");
    assert_eq!(main_cnt.get::<_, i64>(0), 3);

    // 5. Cross-tenant access over PG wire fails closed (`INV-SEC8`).
    let dsn_attacker = format!(
        "host=127.0.0.1 port={} user=tenant-b password={token} dbname=sales",
        stack.pg_addr.port()
    );
    let (evil_client, evil_conn) = tokio_postgres::connect(&dsn_attacker, NoTls)
        .await
        .expect("TCP handshake completes, query authorization enforces INV-SEC8");
    tokio::spawn(async move {
        let _ = evil_conn.await;
    });
    assert!(
        evil_client
            .simple_query("SELECT * FROM orders")
            .await
            .is_err(),
        "INV-SEC8 must deny cross-tenant PG wire query"
    );

    drop(evil_client);
    drop(br_client);
    drop(client);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn orphan_parquet_gc_preserves_live_branches_and_young_files_while_reclaiming_expired_orphans()
 {
    let dir = unique_temp_dir("orphan-gc");
    let tok = "gc-admin-secret".to_owned();
    let stack = spawn_phase2_stack(&dir, Some(tok.clone())).await;
    let base = format!("http://{}", stack.http_addr);
    let http = reqwest::Client::new();

    // 1. Register lake `warehouse` and commit live WORM artifacts on BOTH `main` and `staging`.
    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes"),
        "tenant-a",
        Some(tok.as_str()),
        &json!({ "config": sample_config("warehouse") }),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/warehouse/query"),
        "tenant-a",
        Some(tok.as_str()),
        &json!({ "sql": "CREATE TABLE items(id INT); INSERT INTO items VALUES (1);" }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/warehouse/branches"),
        "tenant-a",
        Some(tok.as_str()),
        &json!({ "branch": "staging", "from_branch": "main" }),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/warehouse/query"),
        "tenant-a",
        Some(tok.as_str()),
        &json!({ "branch": "staging", "sql": "INSERT INTO items VALUES (2);" }),
    )
    .await;
    assert_eq!(st, 200);

    let live_paths = stack
        .store
        .list_all_live_parquet_paths("tenant-a", "warehouse")
        .expect("live parquet paths");
    assert_eq!(
        live_paths.len(),
        2,
        "must track both main and staging committed WORM artifacts"
    );

    // 2. Plant an unreferenced orphan artifact simulating an aborted WORM write.
    let worm_root = dir.join("worm_lake");
    let orphan_rel = "lake/tenant-a/warehouse/ducklake/aborted_orphan_001.parquet";
    let orphan_abs = worm_root.join(orphan_rel);
    std::fs::write(&orphan_abs, b"PAR1-aborted-write-orphan-payload-bytes")
        .expect("write orphan file");
    let orphan_mtime_ms = u64::try_from(
        std::fs::metadata(&orphan_abs)
            .expect("orphan meta")
            .modified()
            .expect("mtime")
            .duration_since(UNIX_EPOCH)
            .expect("epoch")
            .as_millis(),
    )
    .expect("u64 mtime");

    let caller_a = CallerIdentity::admin("tenant-a");

    // 3. Sweep while orphan is STILL WITHIN 15-minute grace window -> zero deletions (`INV-S25`).
    let rep_young = stack
        .service
        .run_orphan_gc_at(
            &caller_a,
            "warehouse",
            RunOrphanGcRequest {
                dry_run: false,
                gc_grace_ms: Some(DEFAULT_ORPHAN_GC_GRACE_MS),
            },
            orphan_mtime_ms + 60_000, // 1 min old < 15 min grace
        )
        .await
        .expect("gc within grace");
    assert_eq!(rep_young.scanned_objects, 3);
    assert_eq!(rep_young.kept_live, 2);
    assert_eq!(rep_young.kept_within_grace, 1);
    assert_eq!(rep_young.reclaimed_objects.len(), 0);
    assert!(orphan_abs.exists());

    // 4. Dry-run sweep AFTER grace window expires -> reports orphan, deletes NOTHING.
    let past_grace_now = orphan_mtime_ms + DEFAULT_ORPHAN_GC_GRACE_MS + 10_000;
    let rep_dry = stack
        .service
        .run_orphan_gc_at(
            &caller_a,
            "warehouse",
            RunOrphanGcRequest {
                dry_run: true,
                gc_grace_ms: Some(DEFAULT_ORPHAN_GC_GRACE_MS),
            },
            past_grace_now,
        )
        .await
        .expect("gc dry-run");
    assert!(rep_dry.dry_run);
    assert_eq!(rep_dry.kept_live, 2);
    assert_eq!(rep_dry.reclaimed_objects, vec![orphan_rel.to_owned()]);
    assert!(orphan_abs.exists(), "dry_run must never delete files");

    // 5. Real sweep AFTER grace window -> deletes orphan, preserves BOTH live branch artifacts!
    let rep_live = stack
        .service
        .run_orphan_gc_at(
            &caller_a,
            "warehouse",
            RunOrphanGcRequest {
                dry_run: false,
                gc_grace_ms: Some(DEFAULT_ORPHAN_GC_GRACE_MS),
            },
            past_grace_now,
        )
        .await
        .expect("gc real sweep");
    assert!(!rep_live.dry_run);
    assert_eq!(rep_live.kept_live, 2);
    assert_eq!(rep_live.reclaimed_objects, vec![orphan_rel.to_owned()]);
    assert!(rep_live.reclaimed_bytes > 0);
    assert!(
        !orphan_abs.exists(),
        "expired orphan must be reclaimed from storage"
    );
    for live in &live_paths {
        assert!(
            worm_root.join(live).exists(),
            "INV-S25: live referenced artifact `{live}` MUST NOT be deleted"
        );
    }

    // 6. HTTP route `POST /v1/lakes/warehouse/gc` enforces tenant + Admin RBAC authorization (`INV-SEC8`, `INV-SEC15`).
    let (st_evil, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/warehouse/gc"),
        "tenant-b",
        Some(tok.as_str()),
        &json!({ "dry_run": true }),
    )
    .await;
    assert_eq!(st_evil, 403);

    // Non-admin Writer on same tenant is ALSO denied admin GC (`INV-SEC15`).
    let (st_writer_denied, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/warehouse/gc"),
        "tenant-a",
        Some(tok.as_str()),
        &json!({ "dry_run": true }),
    )
    .await;
    assert_eq!(st_writer_denied, 403);

    let resp_ok = http
        .post(format!("{base}/v1/lakes/warehouse/gc"))
        .header("content-type", "application/json")
        .header("x-mabox-tenant", "tenant-a")
        .header("x-mabox-role", "admin")
        .header("authorization", format!("Bearer {tok}"))
        .body(serde_json::to_vec(&json!({ "dry_run": false, "gc_grace_ms": 0 })).unwrap())
        .send()
        .await
        .expect("admin gc request");
    let st_ok = resp_ok.status().as_u16();
    let gc_bytes = resp_ok.bytes().await.expect("gc bytes");
    let gc_body: Value = serde_json::from_slice(&gc_bytes).expect("gc json");
    assert_eq!(st_ok, 200);
    assert_eq!(gc_body["kept_live"], 2);
    assert_eq!(gc_body["reclaimed_objects"].as_array().unwrap().len(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn flight_columnar_query_and_protocol_info_http_e2e() {
    let dir = unique_temp_dir("flight-columnar");
    let stack = spawn_phase2_stack(&dir, None).await;
    let base = format!("http://{}", stack.http_addr);
    let http = reqwest::Client::new();

    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes"),
        "tenant-a",
        None,
        &json!({ "config": sample_config("metrics") }),
    )
    .await;
    assert_eq!(st, 201);

    // 1. `/flight/info` advertises live bound PG v3 wire address and `#95` parking contract.
    let (st, info) = get_json(
        &http,
        &format!("{base}/v1/lakes/metrics/flight/info"),
        "tenant-a",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(info["pg_wire_listen"], stack.pg_addr.to_string());
    assert_eq!(info["pg_connection_parking"]["mode"], "postgres");
    assert_eq!(info["pg_database_format"], "metrics[@<branch>]");

    // 2. Write rows and fetch typed columnar vectors via `/flight/query`.
    let (st, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/metrics/query"),
        "tenant-a",
        None,
        &json!({
            "sql": "CREATE TABLE m(service TEXT, latency_ms INT); INSERT INTO m VALUES ('api', 12), ('db', 45);"
        }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, batch) = post_json(
        &http,
        &format!("{base}/v1/lakes/metrics/flight/query"),
        "tenant-a",
        None,
        &json!({ "sql": "SELECT service, latency_ms FROM m ORDER BY latency_ms ASC" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(batch["row_count"], 2);
    assert_eq!(batch["schema"][0]["name"], "service");
    assert_eq!(batch["schema"][0]["data_type"], "utf8");
    assert_eq!(batch["schema"][1]["name"], "latency_ms");
    assert_eq!(batch["schema"][1]["data_type"], "int64");
    assert_eq!(batch["columns"][0]["type"], "utf8");
    assert_eq!(batch["columns"][0]["values"], json!(["api", "db"]));
    assert_eq!(batch["columns"][1]["type"], "int64");
    assert_eq!(batch["columns"][1]["values"], json!([12, 45]));

    // Cross-tenant access to `/flight/info` and `/flight/query` fails closed.
    let (st_evil_info, _) = get_json(
        &http,
        &format!("{base}/v1/lakes/metrics/flight/info"),
        "tenant-b",
        None,
    )
    .await;
    assert_eq!(st_evil_info, 403);
    let (st_evil_query, _) = post_json(
        &http,
        &format!("{base}/v1/lakes/metrics/flight/query"),
        "tenant-b",
        None,
        &json!({ "sql": "SELECT 1" }),
    )
    .await;
    assert_eq!(st_evil_query, 403);

    let _ = std::fs::remove_dir_all(&dir);
}
