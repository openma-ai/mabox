//! End-to-end integration tests for RFC-0005 Phase 3 (`#174`, `INV-S49`, `INV-L37`, `INV-SEC15`):
//! 1. Enterprise RBAC (`ReadOnly` vs `Writer` vs `Admin`) & unrecognized-role fail-closed enforcement.
//! 2. Per-tenant concurrency, scan-byte, and memory quotas (`429`) + cancel-safe RAII release (`INV-L37`).
//! 3. Host-signed `#125` Execution Attestation Receipts verified in constant time.
//! 4. Workload-gated MotherDuck-style Hybrid / Dual Execution (`mabox://` URI, `LocalOnly` vs `CloudPushdownArrowStream`).
//! 5. Shared-lakehouse `GET /v1/lakes/{id}/dual-engine-plan` uniting `DuckDB` + `#116` `LanceDB` over `#85` Peer CAS.
//! 6. Stateless multi-replica HA (`replica-a` + `replica-b` sharing one store without metadata drift).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_duck::{
    CatalogConfig, ComputeConfig, DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES, DuckQueryExecutor,
    DuckService, EmbeddedSqlExecutor, ExecutorError, InMemoryMaboxControlClient, LakeConfig,
    LocalWormPrefixStore, MaboxDuckConfig, ObjectStoreAddressingStyle, OrphanParquetCompactor,
    QueryAttestationSigner, QueryExecutionResult, SandboxMountPlan, ServerOptions,
    SignedQueryAttestation, SqlIntent, SqliteDuckStore, TenantQuotaPolicy, serve_on_listener,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Notify;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mabox-duck-p3-{prefix}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sample_config(name: &str) -> MaboxDuckConfig {
    MaboxDuckConfig {
        lake: LakeConfig {
            name: name.to_owned(),
            endpoint: "https://storage.googleapis.com".to_owned(),
            bucket: "corp-lakehouse-prod".to_owned(),
            prefix: None,
            region: Some("us-central1".to_owned()),
            addressing_style: ObjectStoreAddressingStyle::Auto,
            credential_ref: Some("vault://gcs-lakehouse".to_owned()),
            enable_shared_lance_prefix: true,
        },
        catalog: CatalogConfig::default(),
        compute: ComputeConfig::default(),
    }
}

async fn send_json(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    tenant: &str,
    role: Option<&str>,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut req = http.request(method, url).header("x-mabox-tenant", tenant);
    if let Some(r) = role {
        req = req.header("x-mabox-role", r);
    }
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    if let Some(payload) = body {
        req = req
            .header("content-type", "application/json")
            .body(serde_json::to_vec(payload).expect("encode json"));
    }
    let resp = req.send().await.expect("http send");
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.expect("read body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, parsed)
}

async fn spawn_replica(
    store: Arc<SqliteDuckStore>,
    data_dir: &Path,
    replica_id: &str,
    auth_token: Option<String>,
    quota_policy: TenantQuotaPolicy,
    signer: QueryAttestationSigner,
) -> (
    SocketAddr,
    Arc<DuckService>,
    Arc<InMemoryMaboxControlClient>,
) {
    let control = Arc::new(InMemoryMaboxControlClient::new());
    let executor = Arc::new(EmbeddedSqlExecutor::new(data_dir));
    let compactor = Arc::new(OrphanParquetCompactor::new(Arc::new(
        LocalWormPrefixStore::new(data_dir.join("worm_lake")),
    )));
    let service = Arc::new(
        DuckService::new(store, control.clone(), executor)
            .with_compactor(compactor)
            .with_quota_policy(quota_policy)
            .with_attestation_signer(signer)
            .with_replica_id(replica_id),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let opts = Arc::new(ServerOptions {
        listen_addr: addr,
        default_tenant: "default".to_owned(),
        auth_token,
        pg_wire_listen: None,
    });
    let svc_bg = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, svc_bg, opts).await;
    });
    (addr, service, control)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase3_rbac_quotas_attestation_hybrid_dual_engine_and_multi_replica_ha() {
    let dir = unique_temp_dir("full");
    let shared_store =
        Arc::new(SqliteDuckStore::open(&dir.join("shared_ha.sqlite3")).expect("open shared store"));
    let tok = "enterprise-token-174".to_owned();
    let signer =
        QueryAttestationSigner::new("mabox-duck-k1", b"super-secret-host-key-174".to_vec())
            .expect("signer");
    let quota_policy = TenantQuotaPolicy {
        max_concurrent_queries: 2,
        max_scan_bytes: 512 * 1024 * 1024, // 512 MiB
        max_memory_mib: 1024,
        hybrid_pushdown_threshold_bytes: DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES, // 4 MiB
    };

    // Boot TWO stateless HA replicas (`replica-a`, `replica-b`) sharing one authoritative store!
    let (addr_a, svc_a, ctrl_a) = spawn_replica(
        Arc::clone(&shared_store),
        &dir,
        "replica-a",
        Some(tok.clone()),
        quota_policy,
        signer.clone(),
    )
    .await;
    let (addr_b, svc_b, _ctrl_b) = spawn_replica(
        Arc::clone(&shared_store),
        &dir,
        "replica-b",
        Some(tok.clone()),
        quota_policy,
        signer.clone(),
    )
    .await;
    let base_a = format!("http://{addr_a}");
    let base_b = format!("http://{addr_b}");
    let http = reqwest::Client::new();

    // 1. Health reports replica_id & store_backend cleanly
    let (st_ha, health_a) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_a}/healthz"),
        "acme",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st_ha, 200);
    assert_eq!(health_a["replica_id"], "replica-a");
    assert_eq!(health_a["store_backend"], "sqlite");

    // 2. Enterprise RBAC fail-closed checks (`INV-SEC15`)
    // Unrecognized role fails closed (403)
    let (st_bad_role, _) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_a}/v1/lakes"),
        "acme",
        Some("superroot"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_bad_role, 403);

    // ReadOnly CANNOT create lake (403)
    let (st_ro_create, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({ "config": sample_config("sales") })),
    )
    .await;
    assert_eq!(st_ro_create, 403);

    // Writer creates lake on replica-a
    let (st_create, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes"),
        "acme",
        Some("writer"),
        Some(&tok),
        Some(&json!({ "config": sample_config("sales") })),
    )
    .await;
    assert_eq!(st_create, 201);

    // Writer writes rows on replica-a -> returns verified #125 signed attestation receipt!
    let (st_w, w_body) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/query"),
        "acme",
        Some("writer"),
        Some(&tok),
        Some(&json!({
            "sql": "CREATE TABLE orders(region TEXT, amount INT); INSERT INTO orders VALUES ('us', 400), ('eu', 250);"
        })),
    )
    .await;
    assert_eq!(st_w, 200);
    let w_att: SignedQueryAttestation =
        serde_json::from_value(w_body["attestation"].clone()).expect("signed attestation");
    assert!(signer.verify(&w_att), "write attestation MUST verify");
    assert_eq!(w_att.payload.replica_id, "replica-a");
    assert!(w_att.payload.is_write);
    assert!(w_att.payload.parquet_sha256.is_some());

    // Stateless HA: Replica B immediately sees the lake created on Replica A and serves ReadOnly queries!
    let (st_ro_read, r_body) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_b}/v1/lakes/sales/query"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({ "sql": "SELECT region, SUM(amount) AS total FROM orders GROUP BY region ORDER BY region;" })),
    )
    .await;
    assert_eq!(st_ro_read, 200);
    assert_eq!(r_body["result"]["rows"].as_array().unwrap().len(), 2);
    let r_att: SignedQueryAttestation =
        serde_json::from_value(r_body["attestation"].clone()).expect("read attestation");
    assert!(signer.verify(&r_att));
    assert_eq!(r_att.payload.replica_id, "replica-b");

    // ReadOnly CANNOT mutate, branch, pause, or GC (403)
    for (path, payload) in [
        (
            "/v1/lakes/sales/query",
            json!({ "sql": "INSERT INTO orders VALUES ('apac', 100);" }),
        ),
        (
            "/v1/lakes/sales/branches",
            json!({ "branch": "ro-forbidden", "from_branch": "main" }),
        ),
        ("/v1/lakes/sales/sessions/pause", json!({})),
        ("/v1/lakes/sales/gc", json!({ "dry_run": true })),
    ] {
        let (st, _) = send_json(
            &http,
            reqwest::Method::POST,
            &format!("{base_b}{path}"),
            "acme",
            Some("readonly"),
            Some(&tok),
            Some(&payload),
        )
        .await;
        assert_eq!(st, 403, "ReadOnly MUST be denied on {path}");
    }

    // Writer CANNOT run admin orphan GC (403), Admin CAN (200)
    let (st_wr_gc, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_b}/v1/lakes/sales/gc"),
        "acme",
        Some("writer"),
        Some(&tok),
        Some(&json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(st_wr_gc, 403);
    let (st_adm_gc, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_b}/v1/lakes/sales/gc"),
        "ops-admin",
        Some("admin"),
        Some(&tok),
        Some(&json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(st_adm_gc, 200);

    // 3. Per-tenant scan-byte & memory quota enforcement (`INV-S49`, exact boundary OK + excess 429)
    let (st_exact_ok, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/query"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT 1;",
            "estimated_scan_bytes": 512_u64 * 1024 * 1024, // exact ceiling MUST pass
            "requested_memory_mib": 1024 // exact ceiling MUST pass
        })),
    )
    .await;
    assert_eq!(st_exact_ok, 200);

    let (st_scan_429, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/query"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT 1;",
            "estimated_scan_bytes": 1024_u64 * 1024 * 1024 // 1 GiB > 512 MiB cap
        })),
    )
    .await;
    assert_eq!(st_scan_429, 429);

    let (st_mem_429, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/query"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT 1;",
            "requested_memory_mib": 2048 // > 1024 MiB cap
        })),
    )
    .await;
    assert_eq!(st_mem_429, 429);

    // List lakes & list branches over HTTP (`GET /v1/lakes` & `GET /v1/lakes/sales/branches`)
    let (st_list_lakes, list_lakes_body) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_b}/v1/lakes"),
        "acme",
        Some("readonly"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_list_lakes, 200);
    assert_eq!(list_lakes_body["lakes"].as_array().unwrap().len(), 1);
    assert_eq!(list_lakes_body["lakes"][0]["lake_id"], "sales");

    // 4. Workload-gated MotherDuck-style Hybrid / Dual Execution (`mabox://`)
    let wakes_before = ctrl_a.wake_calls();
    // Small remote scan (<= 4 MiB) -> LocalOnly with ZERO cloud execution!
    let (st_local, local_resp) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/hybrid/query"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT region, SUM(amount) AS total FROM orders GROUP BY region;",
            "remote_uri": "mabox://acme/sales",
            "estimated_remote_scan_bytes": 1024 * 1024,
            "estimated_local_input_bytes": 4096,
            "pushdown_supported": true
        })),
    )
    .await;
    assert_eq!(st_local, 200);
    assert_eq!(local_resp["plan"]["route"], "local_only");
    assert!(local_resp["columnar_result"].is_null());
    assert_eq!(ctrl_a.wake_calls(), wakes_before);

    // Large remote scan (> 4 MiB) -> CloudPushdownArrowStream returning compact typed columnar batch + #125 receipt!
    let (st_cloud, cloud_resp) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/hybrid/query"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT region, SUM(amount) AS total FROM orders GROUP BY region ORDER BY region;",
            "remote_uri": "mabox://acme/sales",
            "estimated_remote_scan_bytes": 256 * 1024 * 1024,
            "estimated_local_input_bytes": 8192,
            "pushdown_supported": true
        })),
    )
    .await;
    assert_eq!(st_cloud, 200);
    assert_eq!(cloud_resp["plan"]["route"], "cloud_pushdown_arrow_stream");
    assert_eq!(cloud_resp["columnar_result"]["row_count"], 2);
    let hyb_att: SignedQueryAttestation =
        serde_json::from_value(cloud_resp["attestation"].clone()).expect("hybrid attestation");
    assert!(signer.verify(&hyb_att));
    assert_eq!(
        hyb_att.payload.execution_route,
        mabox_duck::HybridExecutionRoute::CloudPushdownArrowStream
    );

    // Cross-tenant remote_uri spoofing rejected fail-closed (403)
    let (st_spoof, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/hybrid/plan"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT 1;",
            "remote_uri": "mabox://evil-tenant/sales",
            "estimated_remote_scan_bytes": 64 * 1024 * 1024
        })),
    )
    .await;
    assert_eq!(st_spoof, 403);

    // 5. Shared-Lakehouse Dual-Engine Plan (`GET /v1/lakes/sales/dual-engine-plan`) uniting DuckDB + #116 LanceDB
    let (st_dual, dual_plan) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_b}/v1/lakes/sales/dual-engine-plan?read_only=true"),
        "acme",
        Some("readonly"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_dual, 200);
    assert_eq!(dual_plan["duck_plan"]["read_only"], true);
    let (st_dual_1, dual_plan_1) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_b}/v1/lakes/sales/dual-engine-plan?read_only=1"),
        "acme",
        Some("readonly"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_dual_1, 200);
    assert_eq!(dual_plan_1["duck_plan"]["read_only"], true);
    let (st_dual_rw, dual_plan_rw) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_b}/v1/lakes/sales/dual-engine-plan?read_only=false"),
        "acme",
        Some("writer"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_dual_rw, 200);
    assert_eq!(dual_plan_rw["duck_plan"]["read_only"], false);
    assert_eq!(
        dual_plan["duck_plan"]["data_prefix"],
        "lake/acme/sales/ducklake/"
    );
    assert_eq!(
        dual_plan["duck_plan"]["shared_lance_prefix"],
        "lake/acme/sales/lance/"
    );
    assert_eq!(
        dual_plan["lance_plan"]["main_lance_prefix"],
        "lake/acme/sales/lance/"
    );
    assert_eq!(dual_plan["shared_nvme_cache_pool"], "az_peer_cas");
    assert_eq!(dual_plan["arrow_zero_copy_in_process"], true);

    // Verify zero quota leak on both replicas (`INV-L37`)
    assert_eq!(svc_a.tenant_quota_usage("acme"), (0, 0));
    assert_eq!(svc_b.tenant_quota_usage("acme"), (0, 0));
    assert_eq!(svc_a.attestation_signer().key_id(), "mabox-duck-k1");

    // 6. Additional boundary/error routes (missing branch 404, invalid JSON 400, non-default branch hybrid,
    //    read-only hybrid write rejection, unsupported pushdown LocalOnly, no-auth admin non-escalation)
    let (st_br_ok, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/branches"),
        "acme",
        Some("writer"),
        Some(&tok),
        Some(&json!({ "branch": "staging", "from_branch": "main" })),
    )
    .await;
    assert_eq!(st_br_ok, 201);

    let (st_list_br, list_br_body) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_b}/v1/lakes/sales/branches"),
        "acme",
        Some("readonly"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_list_br, 200);
    assert_eq!(list_br_body["branches"].as_array().unwrap().len(), 2);

    let (st_plan_br, plan_br) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/hybrid/plan"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({
            "sql": "SELECT 1;",
            "remote_uri": "mabox://acme/sales@staging",
            "estimated_remote_scan_bytes": 64 * 1024 * 1024,
            "pushdown_supported": false,
            "read_only": true
        })),
    )
    .await;
    assert_eq!(st_plan_br, 200);
    assert_eq!(plan_br["remote_uri"], "mabox://acme/sales@staging");
    assert_eq!(plan_br["branch"], "staging");
    assert_eq!(plan_br["route"], "local_only");

    let (st_plan_404, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/hybrid/plan"),
        "acme",
        Some("readonly"),
        Some(&tok),
        Some(&json!({ "sql": "SELECT 1;", "branch": "does-not-exist" })),
    )
    .await;
    assert_eq!(st_plan_404, 404);

    let (st_ro_hyb_write, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("{base_a}/v1/lakes/sales/hybrid/plan"),
        "acme",
        Some("writer"),
        Some(&tok),
        Some(&json!({ "sql": "INSERT INTO orders VALUES ('x', 1);", "read_only": true })),
    )
    .await;
    assert_eq!(st_ro_hyb_write, 403);

    let (st_dual_404, _) = send_json(
        &http,
        reqwest::Method::GET,
        &format!("{base_b}/v1/lakes/sales/dual-engine-plan?branch=missing&read_only=1"),
        "acme",
        Some("readonly"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st_dual_404, 404);

    for bad_route in [
        "/v1/lakes/sales/hybrid/plan",
        "/v1/lakes/sales/hybrid/query",
    ] {
        let resp = http
            .post(format!("{base_a}{bad_route}"))
            .header("x-mabox-tenant", "acme")
            .header("authorization", format!("Bearer {tok}"))
            .body("{not-json")
            .send()
            .await
            .expect("bad json");
        assert_eq!(resp.status().as_u16(), 400);
    }

    // No-auth-token server MUST NOT escalate `X-Mabox-Role: admin` to Admin (`INV-SEC15`)
    let (addr_noauth, _, _) = spawn_replica(
        Arc::clone(&shared_store),
        &dir,
        "",
        None,
        quota_policy,
        signer.clone(),
    )
    .await;
    let (st_noauth_gc, _) = send_json(
        &http,
        reqwest::Method::POST,
        &format!("http://{addr_noauth}/v1/lakes/sales/gc"),
        "acme",
        Some("admin"),
        None,
        Some(&json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(st_noauth_gc, 403);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Slow blocking executor proving concurrency ceiling (`429`) AND cancel-safety (`INV-L37`).
struct BlockingExecutor {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl DuckQueryExecutor for BlockingExecutor {
    fn backend_name(&self) -> &'static str {
        "blocking_test_executor"
    }

    fn execute_sql<'a>(
        &'a self,
        _sandbox_id: &'a str,
        _plan: &'a SandboxMountPlan,
        _sql: &'a str,
        _intent: SqlIntent,
        _snapshot: u64,
    ) -> mabox_duck::BoxFuture<'a, Result<QueryExecutionResult, ExecutorError>> {
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            entered.notify_one();
            release.notified().await;
            Ok(QueryExecutionResult {
                engine_backend: "blocking_test_executor".to_owned(),
                columns: vec!["ok".to_owned()],
                rows: vec![json!({"ok": 1})],
                rows_affected: 0,
                written_parquet_path: None,
                written_parquet_sha256: None,
            })
        })
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tenant_concurrency_quota_rejects_excess_and_releases_cleanly_on_cancellation() {
    let store = Arc::new(SqliteDuckStore::open_in_memory().expect("mem store"));
    let control = Arc::new(InMemoryMaboxControlClient::new());
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let executor = Arc::new(BlockingExecutor {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let service = Arc::new(
        DuckService::new(store, control, executor).with_quota_policy(TenantQuotaPolicy {
            max_concurrent_queries: 1,
            max_scan_bytes: 1024 * 1024,
            max_memory_mib: 512,
            hybrid_pushdown_threshold_bytes: 4096,
        }),
    );

    let caller = mabox_duck::CallerIdentity::writer("acme");
    service
        .create_lake(
            &caller,
            mabox_duck::CreateLakeRequest {
                config: sample_config("quota-lake"),
            },
        )
        .await
        .expect("create lake");

    // Start 1st query occupying the tenant's sole concurrency slot
    let svc1 = Arc::clone(&service);
    let c1 = caller.clone();
    let h1 = tokio::spawn(async move {
        svc1.query_lake(
            &c1,
            "quota-lake",
            mabox_duck::QueryLakeRequest {
                sql: "SELECT 1;".to_owned(),
                branch: None,
                read_only: true,
                estimated_scan_bytes: 1024,
                requested_memory_mib: Some(256),
            },
        )
        .await
    });
    entered.notified().await;
    assert_eq!(service.tenant_quota_usage("acme"), (1, 256));

    // 2nd concurrent query MUST fail closed with 429 TooManyRequests!
    let err = service
        .query_lake(
            &caller,
            "quota-lake",
            mabox_duck::QueryLakeRequest {
                sql: "SELECT 2;".to_owned(),
                branch: None,
                read_only: true,
                estimated_scan_bytes: 1024,
                requested_memory_mib: Some(128),
            },
        )
        .await
        .expect_err("must reject 2nd concurrent query");
    assert_eq!(err.status_code(), 429);

    // Cancel 1st query mid-flight -> RAII QuotaLeaseGuard MUST release BOTH slot and memory (`INV-L37`)!
    h1.abort();
    let _ = h1.await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        service.tenant_quota_usage("acme"),
        (0, 0),
        "INV-L37: cancelled query MUST release concurrency & memory quota"
    );

    // Subsequent query succeeds cleanly after cancellation!
    release.notify_one();
    let ok = service
        .query_lake(
            &mabox_duck::CallerIdentity::read_only("acme"),
            "quota-lake",
            mabox_duck::QueryLakeRequest {
                sql: "SELECT 3;".to_owned(),
                branch: None,
                read_only: true,
                estimated_scan_bytes: 1024,
                requested_memory_mib: Some(0), // clamped to 1 MiB
            },
        )
        .await
        .expect("query after cancellation must succeed");
    assert!(ok.attestation.is_some());
    assert_eq!(service.tenant_quota_usage("acme"), (0, 0));

    // Also test cumulative memory sum rejection across 2 concurrent queries when concurrency cap allows 2!
    let store2 = Arc::new(SqliteDuckStore::open_in_memory().expect("mem2"));
    let entered2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let svc2 = Arc::new(
        DuckService::new(
            store2,
            Arc::new(InMemoryMaboxControlClient::new()),
            Arc::new(BlockingExecutor {
                entered: Arc::clone(&entered2),
                release: Arc::clone(&release2),
            }),
        )
        .with_quota_policy(TenantQuotaPolicy {
            max_concurrent_queries: 2,
            max_scan_bytes: 1024 * 1024,
            max_memory_mib: 512,
            hybrid_pushdown_threshold_bytes: 4096,
        }),
    );
    svc2.create_lake(
        &caller,
        mabox_duck::CreateLakeRequest {
            config: sample_config("mem-lake"),
        },
    )
    .await
    .expect("create mem-lake");
    let svc2_bg = Arc::clone(&svc2);
    let c2 = caller.clone();
    let h2 = tokio::spawn(async move {
        svc2_bg
            .query_lake(
                &c2,
                "mem-lake",
                mabox_duck::QueryLakeRequest {
                    sql: "SELECT 1;".to_owned(),
                    branch: None,
                    read_only: true,
                    estimated_scan_bytes: 512,
                    requested_memory_mib: Some(300),
                },
            )
            .await
    });
    entered2.notified().await;
    // 300 + 300 = 600 > 512 MiB cap even though active_queries (1) < max_concurrent_queries (2)!
    // Wrapped in short timeout so a mutated comparison never wedges waiting on `release2`.
    let mem_sum_err = tokio::time::timeout(
        Duration::from_secs(2),
        svc2.query_lake(
            &caller,
            "mem-lake",
            mabox_duck::QueryLakeRequest {
                sql: "SELECT 2;".to_owned(),
                branch: None,
                read_only: true,
                estimated_scan_bytes: 512,
                requested_memory_mib: Some(300),
            },
        ),
    )
    .await
    .expect("quota rejection must return immediately without entering executor")
    .expect_err("cumulative memory cap must reject");
    assert_eq!(mem_sum_err.status_code(), 429);
    h2.abort();
    let _ = h2.await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(svc2.tenant_quota_usage("acme"), (0, 0));
}

/// Capturing executor verifying `plan.mount.read_only` AND audit `is_write` flags on both Ok & Err paths.
struct CapturingExecutor {
    observed_read_only: std::sync::Mutex<Vec<bool>>,
}

impl DuckQueryExecutor for CapturingExecutor {
    fn backend_name(&self) -> &'static str {
        "capturing_executor"
    }

    fn execute_sql<'a>(
        &'a self,
        _sandbox_id: &'a str,
        plan: &'a SandboxMountPlan,
        sql: &'a str,
        intent: SqlIntent,
        snapshot: u64,
    ) -> mabox_duck::BoxFuture<'a, Result<QueryExecutionResult, ExecutorError>> {
        self.observed_read_only.lock().unwrap().push(plan.read_only);
        let fail = sql.contains("FAIL_EXEC");
        Box::pin(async move {
            if fail {
                return Err(ExecutorError::ExecutionFailed("forced failure".to_owned()));
            }
            Ok(QueryExecutionResult {
                engine_backend: "capturing_executor".to_owned(),
                columns: vec!["v".to_owned()],
                rows: vec![json!({"v": 1})],
                rows_affected: u64::from(intent == SqlIntent::WriteMutation),
                written_parquet_path: (intent == SqlIntent::WriteMutation)
                    .then(|| format!("lake/acme/cap/ducklake/snap_{snapshot}.parquet")),
                written_parquet_sha256: (intent == SqlIntent::WriteMutation)
                    .then(|| "a".repeat(64)),
            })
        })
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mount_read_only_audit_is_write_and_server_binary_cli_exit_codes() {
    let dir = unique_temp_dir("cap");
    let db_path = dir.join("cap.sqlite3");
    let store = Arc::new(SqliteDuckStore::open(&db_path).expect("open sqlite"));
    let exec = Arc::new(CapturingExecutor {
        observed_read_only: std::sync::Mutex::new(Vec::new()),
    });
    let svc = Arc::new(DuckService::new(
        Arc::clone(&store),
        Arc::new(InMemoryMaboxControlClient::new()),
        Arc::clone(&exec) as Arc<dyn DuckQueryExecutor>,
    ));
    let writer = mabox_duck::CallerIdentity::writer("acme");
    let reader = mabox_duck::CallerIdentity::read_only("acme");
    svc.create_lake(
        &writer,
        mabox_duck::CreateLakeRequest {
            config: sample_config("cap"),
        },
    )
    .await
    .expect("create cap");

    // 1. Writer + read_only=false (Ok Read) -> plan.read_only == false, audit is_write == 0
    svc.query_lake(
        &writer,
        "cap",
        mabox_duck::QueryLakeRequest {
            sql: "SELECT 1;".to_owned(),
            branch: None,
            read_only: false,
            estimated_scan_bytes: 0,
            requested_memory_mib: None,
        },
    )
    .await
    .expect("writer read ok");
    // 2. Writer + read_only=true (Ok Read) -> plan.read_only == true
    svc.query_lake(
        &writer,
        "cap",
        mabox_duck::QueryLakeRequest {
            sql: "SELECT 2;".to_owned(),
            branch: None,
            read_only: true,
            estimated_scan_bytes: 0,
            requested_memory_mib: None,
        },
    )
    .await
    .expect("writer ro ok");
    // 3. ReadOnly + read_only=false (Ok Read) -> plan.read_only == true!
    svc.query_lake(
        &reader,
        "cap",
        mabox_duck::QueryLakeRequest {
            sql: "SELECT 3;".to_owned(),
            branch: None,
            read_only: false,
            estimated_scan_bytes: 0,
            requested_memory_mib: None,
        },
    )
    .await
    .expect("reader ok");
    // 4. Writer Write Ok -> audit is_write == 1
    svc.query_lake(
        &writer,
        "cap",
        mabox_duck::QueryLakeRequest {
            sql: "INSERT INTO t VALUES (1);".to_owned(),
            branch: None,
            read_only: false,
            estimated_scan_bytes: 0,
            requested_memory_mib: None,
        },
    )
    .await
    .expect("writer write ok");
    // 5. Failing Read -> audit is_write == 0, status starts with "error:"
    assert!(
        svc.query_lake(
            &writer,
            "cap",
            mabox_duck::QueryLakeRequest {
                sql: "SELECT FAIL_EXEC;".to_owned(),
                branch: None,
                read_only: false,
                estimated_scan_bytes: 0,
                requested_memory_mib: None,
            },
        )
        .await
        .is_err()
    );
    // 6. Failing Write -> audit is_write == 1, status starts with "error:"
    assert!(
        svc.query_lake(
            &writer,
            "cap",
            mabox_duck::QueryLakeRequest {
                sql: "INSERT INTO t VALUES ('FAIL_EXEC');".to_owned(),
                branch: None,
                read_only: false,
                estimated_scan_bytes: 0,
                requested_memory_mib: None,
            },
        )
        .await
        .is_err()
    );

    assert_eq!(
        *exec.observed_read_only.lock().unwrap(),
        vec![false, true, true, false, false, false]
    );

    // Inspect SQLite `duck_query_audit` directly to verify exact `is_write` flags on both Ok & Err paths!
    let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
    let mut stmt = conn
        .prepare("SELECT is_write, status FROM duck_query_audit ORDER BY id ASC")
        .expect("prepare");
    let rows: Vec<(i32, bool)> = stmt
        .query_map([], |r| {
            let w: i32 = r.get(0)?;
            let st: String = r.get(1)?;
            Ok((w, st == "ok"))
        })
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        rows,
        vec![
            (0, true),
            (0, true),
            (0, true),
            (1, true),
            (0, false),
            (1, false),
        ]
    );

    // Exercise compiled `mabox-duck-server` binary directly (--help -> 0, unknown -> non-zero)
    let bin = env!("CARGO_BIN_EXE_mabox-duck-server");
    let ok_out = std::process::Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(ok_out.status.success());
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("mabox-duck-server"));

    let err_out = std::process::Command::new(bin)
        .arg("--nonexistent-flag-174")
        .output()
        .expect("run unknown flag");
    assert!(!err_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}
