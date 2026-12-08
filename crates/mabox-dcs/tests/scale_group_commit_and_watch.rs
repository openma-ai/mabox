//! Multi-cluster group-commit OSS PUT batching, sub-ms in-memory cached reads,
//! and real-time post-durable `watch` wakeup integration tests (Issue #89).

use std::sync::Arc;
use std::time::Instant;

use mabox_dcs::{
    AcquireLeaderRequest, CountingObjectStore, DcsCoordinator, DcsCoordinatorConfig, DcsEngine,
    DcsError, DcsNodePhase, PutKvRequest, ReleaseLeaderRequest, RenewLeaderRequest, SystemDcsClock,
};
use object_store::ObjectStore;
use object_store::memory::InMemory;

#[tokio::test]
async fn multi_cluster_group_commit_batches_oss_puts_and_serves_fast_cached_reads() {
    let raw_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let counting = Arc::new(CountingObjectStore::new(raw_store));
    let clock = Arc::new(SystemDcsClock::new());
    let engine = Arc::new(DcsEngine::new("scale-node", clock));

    let mut cfg = DcsCoordinatorConfig::new("scale-node", "http://127.0.0.1:2379");
    cfg.flush_interval_ms = 20; // Production 20 ms group-commit interval (~50 OSS PUTs/s)
    let coord = DcsCoordinator::new(
        cfg,
        Arc::clone(&counting) as Arc<dyn ObjectStore>,
        Arc::clone(&engine),
    )
    .expect("coord");

    assert_eq!(coord.tick().await.expect("active"), DcsNodePhase::Active);

    // 1. Seed 120 independent 3-node Patroni clusters concurrently (each acquires leader).
    let cluster_count = 120_usize;
    let mut seed_tasks = Vec::with_capacity(cluster_count);
    for idx in 0..cluster_count {
        let eng = Arc::clone(&engine);
        seed_tasks.push(tokio::spawn(async move {
            let cid = format!("pg-cluster-{idx:04}");
            eng.acquire_leader(
                &cid,
                AcquireLeaderRequest {
                    owner: format!("pg-{idx}-a"),
                    value: None,
                    ttl_ms: 30_000,
                },
            )
            .await
            .expect("seed leader")
        }));
    }
    for task in seed_tasks {
        let out = task.await.expect("join");
        assert_eq!(out.record.version, 1);
    }

    // Reset OSS PUT counter after initial setup and run 3 waves of 120 concurrent renewals (360 durable writes).
    counting.reset();
    let total_waves = 3_usize;
    let total_writes = cluster_count * total_waves;
    let start = Instant::now();

    for wave in 0..total_waves {
        let mut wave_tasks = Vec::with_capacity(cluster_count);
        for idx in 0..cluster_count {
            let eng = Arc::clone(&engine);
            wave_tasks.push(tokio::spawn(async move {
                let cid = format!("pg-cluster-{idx:04}");
                let expected_ver = u64::try_from(wave + 1).expect("u64");
                eng.renew_leader(
                    &cid,
                    RenewLeaderRequest {
                        owner: format!("pg-{idx}-a"),
                        ttl_ms: 30_000,
                        value: None,
                        expected_version: Some(expected_ver),
                    },
                )
                .await
                .expect("durable renewal")
            }));
        }
        for task in wave_tasks {
            let out = task.await.expect("join");
            assert_eq!(out.record.version, u64::try_from(wave + 2).expect("u64"));
        }
    }
    let write_elapsed = start.elapsed();
    let oss_puts = counting.put_calls();

    // Group commit MUST coalesce 360 durable awaits into far fewer OSS PUTs!
    assert!(
        oss_puts > 0 && oss_puts * 5 <= u64::try_from(total_writes).expect("u64"),
        "expected >=5x group-commit batching across {total_writes} durable writes, got {oss_puts} OSS PUTs in {write_elapsed:?}"
    );

    // 2. Verify in-memory reads come directly from SlateDB's MemTable / Moka cache with zero OSS GETs!
    counting.reset();
    let read_iters = 240_usize;
    let read_start = Instant::now();
    for i in 0..read_iters {
        let cid = format!("pg-cluster-{:04}", i % cluster_count);
        let snap = engine
            .get_cluster_snapshot(&cid)
            .await
            .expect("cached read");
        assert_eq!(
            snap.leader.as_ref().map(|l| l.version),
            Some(u64::try_from(total_waves + 1).expect("u64"))
        );
    }
    let read_elapsed = read_start.elapsed();
    let avg_read_us = read_elapsed.as_micros() / u128::try_from(read_iters).expect("u128");
    assert_eq!(
        counting.get_calls(),
        0,
        "warm reads must hit SlateDB MemTable/Moka cache with 0 OSS GET calls"
    );
    assert!(
        avg_read_us < 5_000,
        "expected fast in-memory cached reads, got avg {avg_read_us} us"
    );

    coord.shutdown_step_down().await;
}

#[tokio::test]
async fn watch_wakes_immediately_after_durable_commit_and_aborts_on_step_down() {
    let shared_oss: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let clock = Arc::new(SystemDcsClock::new());
    let engine = Arc::new(DcsEngine::new("watch-node", clock));

    let mut cfg = DcsCoordinatorConfig::new("watch-node", "http://127.0.0.1:2379");
    cfg.flush_interval_ms = 10;
    let coord = DcsCoordinator::new(cfg, shared_oss, Arc::clone(&engine)).expect("coord");
    assert_eq!(coord.tick().await.expect("active"), DcsNodePhase::Active);

    let acq = engine
        .acquire_leader(
            "pg-watch",
            AcquireLeaderRequest {
                owner: "pg-1".to_string(),
                value: None,
                ttl_ms: 15_000,
            },
        )
        .await
        .expect("acquire");
    let baseline_idx = acq.cluster_index;

    // Start a long-polling watcher waiting up to 5 seconds.
    let eng_watch = Arc::clone(&engine);
    let watch_task = tokio::spawn(async move {
        let t0 = Instant::now();
        let outcome = eng_watch
            .watch_cluster("pg-watch", baseline_idx, 5_000)
            .await
            .expect("watch ok");
        (outcome, t0.elapsed())
    });

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    // Durable release wakes watcher immediately after OSS WAL commit.
    let rel = engine
        .release_leader(
            "pg-watch",
            ReleaseLeaderRequest {
                owner: "pg-1".to_string(),
                expected_version: Some(1),
            },
        )
        .await
        .expect("release");

    let (watch_outcome, elapsed) = watch_task.await.expect("join watch");
    assert!(watch_outcome.changed);
    assert_eq!(watch_outcome.cluster_index, rel.cluster_index);
    assert!(watch_outcome.snapshot.leader.is_none());
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "watcher should wake immediately after durable commit, took {elapsed:?}"
    );

    // Verify a watcher parked on a cluster aborts immediately with NotActive (503) if Active steps down!
    let next_idx = rel.cluster_index;
    let eng_watch2 = Arc::clone(&engine);
    let watch_task2 =
        tokio::spawn(async move { eng_watch2.watch_cluster("pg-watch", next_idx, 10_000).await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    coord.shutdown_step_down().await;

    let aborted = watch_task2.await.expect("join aborted watch");
    assert!(
        matches!(aborted, Err(DcsError::NotActive { .. })),
        "watcher MUST abort with NotActive (503) on step-down, got {aborted:?}"
    );

    // Post-step-down writes MUST fail closed with NotActive.
    let post = engine
        .put_kv(
            "pg-watch",
            "config",
            PutKvRequest {
                value: "nope".to_string(),
                ..PutKvRequest::default()
            },
        )
        .await;
    assert!(matches!(post, Err(DcsError::NotActive { .. })));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http_api_full_patroni_crud_watch_and_error_codes() {
    use bytes::Bytes;
    use http::{Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1 as client_http1;
    use hyper_util::rt::TokioIo;
    use mabox_dcs::DcsHttpServer;
    use tokio::net::TcpStream;

    async fn call(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        body: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream))
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", addr.to_string());
        let bytes = if let Some(b) = body {
            req = req.header("content-type", "application/json");
            Bytes::from(b.to_string())
        } else {
            Bytes::new()
        };
        let resp = sender
            .send_request(req.body(Full::new(bytes)).expect("req"))
            .await
            .expect("send");
        let status = resp.status();
        let raw = resp.into_body().collect().await.expect("body").to_bytes();
        let json = serde_json::from_slice(&raw).unwrap_or_else(|_| serde_json::json!({}));
        (status, json)
    }

    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let clock = Arc::new(SystemDcsClock::new());
    let engine = Arc::new(DcsEngine::new("http-node", clock));
    let srv = DcsHttpServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine))
        .await
        .expect("bind");
    let mut cfg = DcsCoordinatorConfig::new("http-node", srv.base_url());
    cfg.flush_interval_ms = 10;
    let coord = DcsCoordinator::new(cfg, store, Arc::clone(&engine)).expect("coord");

    // Passive: /healthz -> 200, /readyz -> 503.
    let (h_st, h_json) = call(srv.local_addr(), Method::GET, "/healthz", None).await;
    assert_eq!(h_st, StatusCode::OK);
    assert_eq!(h_json["phase"], "passive");
    let (r_st, _) = call(srv.local_addr(), Method::GET, "/readyz", None).await;
    assert_eq!(r_st, StatusCode::SERVICE_UNAVAILABLE);

    assert_eq!(coord.tick().await.expect("active"), DcsNodePhase::Active);
    let (r_st2, r_json2) = call(srv.local_addr(), Method::GET, "/readyz", None).await;
    assert_eq!(r_st2, StatusCode::OK);
    assert_eq!(r_json2["ready"], true);

    // Initialize & conflict on duplicate create_only.
    let (st, _) = call(
        srv.local_addr(),
        Method::PUT,
        "/v1/clusters/pg-http/kv/initialize",
        Some(r#"{"value":"sys-1","create_only":true}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st_dup, _) = call(
        srv.local_addr(),
        Method::PUT,
        "/v1/clusters/pg-http/kv/initialize",
        Some(r#"{"value":"sys-2","create_only":true}"#),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);

    // Leader acquire, renew, conflict, and release.
    let (st_acq, acq_json) = call(
        srv.local_addr(),
        Method::POST,
        "/v1/clusters/pg-http/leader/acquire",
        Some(r#"{"owner":"pg-1","ttl_ms":15000}"#),
    )
    .await;
    assert_eq!(st_acq, StatusCode::OK);
    assert_eq!(acq_json["acquired"], true);

    let (st_ren, ren_json) = call(
        srv.local_addr(),
        Method::POST,
        "/v1/clusters/pg-http/leader/renew",
        Some(r#"{"owner":"pg-1","ttl_ms":15000,"expected_version":1}"#),
    )
    .await;
    assert_eq!(st_ren, StatusCode::OK);
    assert_eq!(ren_json["renewed"], true);

    let (st_bad_rel, _) = call(
        srv.local_addr(),
        Method::POST,
        "/v1/clusters/pg-http/leader/release",
        Some(r#"{"owner":"pg-other"}"#),
    )
    .await;
    assert_eq!(st_bad_rel, StatusCode::CONFLICT);

    // Member registration + snapshot + watch immediate return.
    let (st_mem, _) = call(
        srv.local_addr(),
        Method::PUT,
        "/v1/clusters/pg-http/kv/members/pg-1",
        Some(r#"{"value":"{\"role\":\"master\"}","owner":"pg-1","ttl_ms":15000}"#),
    )
    .await;
    assert_eq!(st_mem, StatusCode::OK);

    let (st_snap, snap_json) =
        call(srv.local_addr(), Method::GET, "/v1/clusters/pg-http", None).await;
    assert_eq!(st_snap, StatusCode::OK);
    assert_eq!(snap_json["initialize"]["value"], "sys-1");
    assert_eq!(snap_json["leader"]["owner"], "pg-1");
    assert!(snap_json["members"]["pg-1"].is_object());

    let (st_watch, watch_json) = call(
        srv.local_addr(),
        Method::GET,
        "/v1/clusters/pg-http/watch?wait_index=0&wait_ms=100",
        None,
    )
    .await;
    assert_eq!(st_watch, StatusCode::OK);
    assert_eq!(watch_json["changed"], true);

    // Release leader, delete member, verify 404 on missing key, delete cluster.
    let (st_release, _) = call(
        srv.local_addr(),
        Method::POST,
        "/v1/clusters/pg-http/leader/release",
        Some(r#"{"owner":"pg-1","expected_version":2}"#),
    )
    .await;
    assert_eq!(st_release, StatusCode::OK);

    let (st_del_mem, _) = call(
        srv.local_addr(),
        Method::DELETE,
        "/v1/clusters/pg-http/kv/members/pg-1?expected_owner=pg-1",
        None,
    )
    .await;
    assert_eq!(st_del_mem, StatusCode::OK);

    let (st_404, _) = call(
        srv.local_addr(),
        Method::GET,
        "/v1/clusters/pg-http/kv/members/pg-1",
        None,
    )
    .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    let (st_400, _) = call(
        srv.local_addr(),
        Method::PUT,
        "/v1/clusters/pg-http/kv/bad",
        Some("not-json"),
    )
    .await;
    assert_eq!(st_400, StatusCode::BAD_REQUEST);

    let (st_wipe, _) = call(
        srv.local_addr(),
        Method::DELETE,
        "/v1/clusters/pg-http",
        None,
    )
    .await;
    assert_eq!(st_wipe, StatusCode::OK);

    coord.shutdown_step_down().await;
    srv.shutdown().await;
}
