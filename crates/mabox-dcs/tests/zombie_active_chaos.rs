//! Zombie Active split-brain chaos test, fencing storm prevention, and
//! cross-failover monotonic TTL tests (`INV-S13`, `INV-L5`).

use std::fmt;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::stream::BoxStream;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use mabox_dcs::{
    AcquireLeaderRequest, DcsClock, DcsCoordinator, DcsCoordinatorConfig, DcsEngine, DcsError,
    DcsHttpServer, DcsNodePhase, DcsTimingPolicy, LEADER_HINT_HEADER, ManualDcsClock, PutKvRequest,
    RenewLeaderRequest,
};
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMultipartOptions, PutOptions, PutPayload, PutResult, RenameOptions,
    Result as ObjectStoreResult,
};
use slatedb::config::WriteOptions;
use slatedb::{CloseReason, ErrorKind, WriteBatch};
use tokio::net::TcpStream;

async fn http_call(
    base_addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    body: Option<String>,
) -> (StatusCode, Option<String>, serde_json::Value) {
    let stream = TcpStream::connect(base_addr).await.expect("connect");
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", base_addr.to_string());
    let payload = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        Bytes::from(b)
    } else {
        Bytes::new()
    };
    let req = builder.body(Full::new(payload)).expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let leader_hint = resp
        .headers()
        .get(LEADER_HINT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let raw = resp.into_body().collect().await.expect("body").to_bytes();
    let json = serde_json::from_slice(&raw).unwrap_or_else(|_| serde_json::json!({}));
    (status, leader_hint, json)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn zombie_active_split_brain_chaos_zero_stale_reads_and_rpo_zero() {
    let shared_oss: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let timing = DcsTimingPolicy {
        lease_ttl_ms: 15_000,
        renew_interval_ms: 5_000,
        local_lease_safety_margin_ms: 5_000, // Active local serve window = 10_000 ms
        clock_skew_margin_ms: 3_000,         // Standby takeover eligible at 18_000 ms
    };

    // Two independent clocks starting at the same epoch (simulating AZ1 & AZ2 hosts).
    let clock_a = Arc::new(ManualDcsClock::new(1_000, 1_700_000_000_000));
    let clock_b = Arc::new(ManualDcsClock::new(50_000, 1_700_000_000_000));

    let engine_a = Arc::new(DcsEngine::new("dcs-az1", Arc::clone(&clock_a) as _));
    let engine_b = Arc::new(DcsEngine::new("dcs-az2", Arc::clone(&clock_b) as _));

    let srv_a = DcsHttpServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine_a))
        .await
        .expect("bind A");
    let srv_b = DcsHttpServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine_b))
        .await
        .expect("bind B");

    let mut cfg_a = DcsCoordinatorConfig::new("dcs-az1", srv_a.base_url());
    cfg_a.timing = timing;
    cfg_a.flush_interval_ms = 10;
    let coord_a =
        DcsCoordinator::new(cfg_a, Arc::clone(&shared_oss), Arc::clone(&engine_a)).expect("A");

    let mut cfg_b = DcsCoordinatorConfig::new("dcs-az2", srv_b.base_url());
    cfg_b.timing = timing;
    cfg_b.flush_interval_ms = 10;
    let coord_b =
        DcsCoordinator::new(cfg_b, Arc::clone(&shared_oss), Arc::clone(&engine_b)).expect("B");

    // 1. Node A bootstraps epoch-1 and becomes Active.
    assert_eq!(coord_a.tick().await.expect("A claim"), DcsNodePhase::Active);
    assert_eq!(engine_a.active_epoch(), 1);
    assert!(engine_a.is_ready());

    // 2. Node B polls while A is healthy -> MUST remain Passive, NEVER open SlateDB, return 503 + leader hint!
    assert_eq!(coord_b.tick().await.expect("B poll"), DcsNodePhase::Passive);
    assert!(
        engine_b.active_db_handle().is_none(),
        "Passive standby MUST NOT open SlateDB while Active is healthy (no fencing storms)"
    );
    let (status_b, hint_b, _) = http_call(srv_b.local_addr(), Method::GET, "/readyz", None).await;
    assert_eq!(status_b, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hint_b.as_deref(), Some(srv_a.base_url().as_str()));

    // 3. Commit initial durable Patroni state on Active A (`RPO = 0`).
    let init_res = engine_a
        .put_kv(
            "pg-main",
            "config",
            PutKvRequest {
                value: "{\"max_connections\":200}".to_string(),
                create_only: true,
                ..PutKvRequest::default()
            },
        )
        .await
        .expect("A durable config write");
    assert_eq!(init_res.record.version, 1);

    let leader_res = engine_a
        .acquire_leader(
            "pg-main",
            AcquireLeaderRequest {
                owner: "pg-1".to_string(),
                value: Some("pg-1".to_string()),
                ttl_ms: 10_000,
            },
        )
        .await
        .expect("pg-1 acquire leader");
    assert_eq!(leader_res.record.version, 1);

    // Hold a clone of Node A's raw SlateDB writer BEFORE freeze to also test defense-in-depth
    // SlateDB OSS epoch fencing on an in-flight zombie write!
    let zombie_raw_db = engine_a.active_db_handle().expect("A has open SlateDB");

    // 4. Simulate SIGSTOP freeze on Node A for 30 s (Node A stops ticking; wall & mono clocks advance 30 s).
    // Verify B still refuses to take over at +17_999 ms (inside 15s + 3s clock-skew guard band!).
    clock_a.advance_ms(17_999);
    clock_b.advance_ms(17_999);
    assert_eq!(
        coord_b.tick().await.expect("B too early"),
        DcsNodePhase::Passive
    );
    assert!(engine_b.active_db_handle().is_none());

    // Advance remaining 12_001 ms -> total 30_000 ms freeze past lease_until + clock_skew_margin!
    clock_a.advance_ms(12_001);
    clock_b.advance_ms(12_001);

    // 5. Standby B atomically claims epoch-2, opens SlateDB (fencing A at OSS layer), warms cache, serves!
    assert_eq!(
        coord_b.tick().await.expect("B takeover"),
        DcsNodePhase::Active
    );
    assert_eq!(engine_b.active_epoch(), 2);
    assert!(engine_b.is_ready());

    // Verify RPO = 0: B observes A's durable config write immediately after takeover.
    let cfg_on_b = engine_b
        .get_kv("pg-main", "config")
        .await
        .expect("RPO=0 config present on B");
    assert_eq!(cfg_on_b.value, "{\"max_connections\":200}");
    assert_eq!(cfg_on_b.version, 1);

    // B serves new CAS config write (version 2) and new leader acquisition (old 10s lease expired over 30s freeze).
    let cfg_v2 = engine_b
        .put_kv(
            "pg-main",
            "config",
            PutKvRequest {
                value: "{\"max_connections\":500}".to_string(),
                expected_version: Some(1),
                ..PutKvRequest::default()
            },
        )
        .await
        .expect("B durable CAS write v2");
    assert_eq!(cfg_v2.record.version, 2);

    let pg2_leader = engine_b
        .acquire_leader(
            "pg-main",
            AcquireLeaderRequest {
                owner: "pg-2".to_string(),
                value: Some("pg-2".to_string()),
                ttl_ms: 15_000,
            },
        )
        .await
        .expect("pg-2 acquires expired leader on B");
    assert_eq!(
        pg2_leader.record.version, 2,
        "no ABA version reset after expiry"
    );

    // 6. Simulate SIGCONT on Zombie Node A!
    // (a) HTTP read on Zombie Node A MUST fail closed with 503 (zero stale reads via local_lease_deadline!).
    let (read_status, _, read_json) = http_call(
        srv_a.local_addr(),
        Method::GET,
        "/v1/clusters/pg-main/kv/config",
        None,
    )
    .await;
    assert_eq!(read_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(read_json["error"], "lease_expired");

    // (b) HTTP write on Zombie Node A MUST also fail closed with 503!
    let (write_status, _, _) = http_call(
        srv_a.local_addr(),
        Method::PUT,
        "/v1/clusters/pg-main/kv/config",
        Some("{\"value\":\"zombie-corrupt\"}".to_string()),
    )
    .await;
    assert_eq!(write_status, StatusCode::SERVICE_UNAVAILABLE);

    // (c) Defense-in-depth: even an in-flight write on Zombie A's raw SlateDB handle MUST be
    // hard-blocked by SlateDB's built-in OSS Epoch Fencing (`CloseReason::Fenced`)!
    let mut zombie_batch = WriteBatch::new();
    zombie_batch.put(b"c/pg-main\0k/config", b"{\"corrupted\":true}");
    let zombie_write_res = match zombie_raw_db
        .write_with_options(zombie_batch, &WriteOptions::default())
        .await
    {
        Ok(handle) => handle.await_durable().await,
        Err(err) => Err(err),
    };
    let zombie_err =
        zombie_write_res.expect_err("SlateDB OSS epoch fencing MUST block zombie write");
    assert_eq!(
        zombie_err.kind(),
        ErrorKind::Closed(CloseReason::Fenced),
        "expected CloseReason::Fenced, got {zombie_err:?}"
    );

    // (d) Verify Node B's state is completely intact (`RPO = 0`, zero corruption).
    let snap_b = engine_b
        .get_cluster_snapshot("pg-main")
        .await
        .expect("B snapshot");
    assert_eq!(
        snap_b.config.as_ref().map(|c| c.value.as_str()),
        Some("{\"max_connections\":500}")
    );
    assert_eq!(snap_b.config.as_ref().map(|c| c.version), Some(2));
    assert_eq!(
        snap_b.leader.as_ref().and_then(|l| l.owner.as_deref()),
        Some("pg-2")
    );

    // (e) Zombie A's coordinator tick reconciles step-down cleanly to Passive and learns B's URL!
    assert_eq!(
        coord_a.tick().await.expect("A stepdown"),
        DcsNodePhase::Passive
    );
    assert!(engine_a.active_db_handle().is_none());
    let (a_ready, a_hint, _) = http_call(srv_a.local_addr(), Method::GET, "/readyz", None).await;
    assert_eq!(a_ready, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(a_hint.as_deref(), Some(srv_b.base_url().as_str()));

    coord_a.shutdown_step_down().await;
    coord_b.shutdown_step_down().await;
    srv_a.shutdown().await;
    srv_b.shutdown().await;
}

#[tokio::test]
async fn concurrent_standby_race_elects_single_active_without_fencing_storm() {
    let shared_oss: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let clock = Arc::new(ManualDcsClock::new(1_000, 1_700_000_000_000));

    let eng1 = Arc::new(DcsEngine::new("node-1", Arc::clone(&clock) as _));
    let eng2 = Arc::new(DcsEngine::new("node-2", Arc::clone(&clock) as _));

    let mut cfg1 = DcsCoordinatorConfig::new("node-1", "http://node-1:2379");
    cfg1.flush_interval_ms = 10;
    let mut cfg2 = DcsCoordinatorConfig::new("node-2", "http://node-2:2379");
    cfg2.flush_interval_ms = 10;

    let c1 = DcsCoordinator::new(cfg1, Arc::clone(&shared_oss), Arc::clone(&eng1)).expect("c1");
    let c2 = DcsCoordinator::new(cfg2, Arc::clone(&shared_oss), Arc::clone(&eng2)).expect("c2");

    // Race both standbys simultaneously to claim epoch-1!
    let (p1, p2) = tokio::join!(c1.tick(), c2.tick());
    let p1 = p1.expect("c1 tick");
    let p2 = p2.expect("c2 tick");

    let active_count =
        usize::from(p1 == DcsNodePhase::Active) + usize::from(p2 == DcsNodePhase::Active);
    let passive_count =
        usize::from(p1 == DcsNodePhase::Passive) + usize::from(p2 == DcsNodePhase::Passive);
    assert_eq!(active_count, 1, "exactly one node must win epoch-1");
    assert_eq!(passive_count, 1, "loser must return Passive cleanly");

    // Steady-state renewal keeps Active healthy and Standby passive with zero SlateDB opens.
    for _ in 0..4 {
        clock.advance_ms(5_000);
        if p1 == DcsNodePhase::Active {
            assert_eq!(c1.tick().await.expect("renew"), DcsNodePhase::Active);
            assert_eq!(c2.tick().await.expect("poll"), DcsNodePhase::Passive);
            assert!(eng2.active_db_handle().is_none());
            assert_eq!(
                eng2.known_leader_url().as_deref(),
                Some("http://node-1:2379")
            );
        } else {
            assert_eq!(c2.tick().await.expect("renew"), DcsNodePhase::Active);
            assert_eq!(c1.tick().await.expect("poll"), DcsNodePhase::Passive);
            assert!(eng1.active_db_handle().is_none());
            assert_eq!(
                eng1.known_leader_url().as_deref(),
                Some("http://node-2:2379")
            );
        }
    }

    c1.shutdown_step_down().await;
    c2.shutdown_step_down().await;
}

#[tokio::test]
async fn steady_state_monotonic_ttl_ignores_ntp_wall_clock_jumps() {
    let shared_oss: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let clock = Arc::new(ManualDcsClock::new(10_000, 1_700_000_000_000));
    let engine = Arc::new(DcsEngine::new("node-ntp", Arc::clone(&clock) as _));
    let mut cfg = DcsCoordinatorConfig::new("node-ntp", "http://127.0.0.1:2379");
    cfg.flush_interval_ms = 10;
    let coord = DcsCoordinator::new(cfg, shared_oss, Arc::clone(&engine)).expect("coord");

    assert_eq!(coord.tick().await.expect("active"), DcsNodePhase::Active);
    let acq = engine
        .acquire_leader(
            "pg-ntp",
            AcquireLeaderRequest {
                owner: "pg-1".to_string(),
                value: None,
                ttl_ms: 5_000,
            },
        )
        .await
        .expect("acquire");
    assert_eq!(acq.record.version, 1);

    // Jump wall clock forward by +2 hours (NTP step) while monotonic clock moves only +2_000 ms!
    clock.set_unix_ms(1_700_007_200_000);
    clock.advance_mono_ms(2_000);

    // Leader lease MUST still be live because monotonic elapsed is only 2_000 ms < 5_000 ms!
    let live = engine
        .get_kv("pg-ntp", "leader")
        .await
        .expect("still live despite +2h NTP wall jump");
    assert_eq!(live.owner.as_deref(), Some("pg-1"));
    assert_eq!(live.remaining_ttl_ms, Some(3_000));

    // Competing node cannot steal while live.
    let steal = engine
        .acquire_leader(
            "pg-ntp",
            AcquireLeaderRequest {
                owner: "pg-2".to_string(),
                value: None,
                ttl_ms: 5_000,
            },
        )
        .await;
    assert_eq!(steal, Err(DcsError::Conflict { current_version: 1 }));

    // Jump wall clock backwards by -10 years, advance monotonic clock past 5_000 ms -> MUST expire!
    clock.set_unix_ms(1_380_000_000_000);
    clock.advance_mono_ms(3_000);
    assert!(matches!(
        engine.get_kv("pg-ntp", "leader").await,
        Err(DcsError::NotFound(_))
    ));
    // Old owner renewal MUST fail with Conflict after monotonic expiry.
    assert!(matches!(
        engine
            .renew_leader(
                "pg-ntp",
                RenewLeaderRequest {
                    owner: "pg-1".to_string(),
                    ttl_ms: 5_000,
                    value: None,
                    expected_version: Some(1),
                },
            )
            .await,
        Err(DcsError::Conflict { current_version: 1 })
    ));

    // New owner acquires with monotonic version 2 (no ABA).
    let next = engine
        .acquire_leader(
            "pg-ntp",
            AcquireLeaderRequest {
                owner: "pg-2".to_string(),
                value: None,
                ttl_ms: 5_000,
            },
        )
        .await
        .expect("pg-2 acquires after monotonic expiry");
    assert_eq!(next.record.version, 2);

    coord.shutdown_step_down().await;
}

/// `ObjectStore` wrapper that advances `clock` once when `SlateDB` writes inside
/// its data prefix (`slatedb/`), simulating a slow multi-second cloud R2/OSS
/// `SlateDB::open` that consumes most of the initial epoch lease window (Bug #1).
struct SlowOpenObjectStore {
    inner: Arc<dyn ObjectStore>,
    clock: Arc<ManualDcsClock>,
    advance_ms: u64,
    triggered: AtomicBool,
}

impl fmt::Display for SlowOpenObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SlowOpenObjectStore")
    }
}

impl fmt::Debug for SlowOpenObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlowOpenObjectStore")
            .field("advance_ms", &self.advance_ms)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ObjectStore for SlowOpenObjectStore {
    async fn put_opts(
        &self,
        location: &ObjectPath,
        payload: PutPayload,
        opts: PutOptions,
    ) -> ObjectStoreResult<PutResult> {
        if location.as_ref().contains("slatedb")
            && self
                .triggered
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.clock.advance_ms(self.advance_ms);
        }
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &ObjectPath,
        opts: PutMultipartOptions,
    ) -> ObjectStoreResult<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &ObjectPath,
        options: GetOptions,
    ) -> ObjectStoreResult<GetResult> {
        self.inner.get_opts(location, options).await
    }

    async fn get_ranges(
        &self,
        location: &ObjectPath,
        ranges: &[Range<u64>],
    ) -> ObjectStoreResult<Vec<Bytes>> {
        self.inner.get_ranges(location, ranges).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, ObjectStoreResult<ObjectPath>>,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectPath>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        self.inner.list(prefix)
    }

    fn list_with_offset(
        &self,
        prefix: Option<&ObjectPath>,
        offset: &ObjectPath,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        self.inner.list_with_offset(prefix, offset)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> ObjectStoreResult<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &ObjectPath,
        to: &ObjectPath,
        options: CopyOptions,
    ) -> ObjectStoreResult<()> {
        self.inner.copy_opts(from, to, options).await
    }

    async fn rename_opts(
        &self,
        from: &ObjectPath,
        to: &ObjectPath,
        options: RenameOptions,
    ) -> ObjectStoreResult<()> {
        self.inner.rename_opts(from, to, options).await
    }
}

#[tokio::test]
async fn slow_slatedb_open_refreshes_lease_before_promoting_to_active() {
    let timing = DcsTimingPolicy {
        lease_ttl_ms: 15_000,
        renew_interval_ms: 5_000,
        clock_skew_margin_ms: 2_000,
        local_lease_safety_margin_ms: 2_000,
    };
    let clock = Arc::new(ManualDcsClock::new(10_000, 1_700_000_000_000));
    let slow_oss: Arc<dyn ObjectStore> = Arc::new(SlowOpenObjectStore {
        inner: Arc::new(InMemory::new()),
        clock: Arc::clone(&clock),
        // Consume 12_500 ms during SlateDB::open (only 500 ms left of the
        // initial 13_000 ms effective lease window if we did not refresh!).
        advance_ms: 12_500,
        triggered: AtomicBool::new(false),
    });

    let engine = Arc::new(DcsEngine::new("node-slow-open", Arc::clone(&clock) as _));
    let mut cfg = DcsCoordinatorConfig::new("node-slow-open", "http://127.0.0.1:2379");
    cfg.timing = timing;
    cfg.flush_interval_ms = 10;
    let coord = DcsCoordinator::new(cfg, slow_oss, Arc::clone(&engine)).expect("coord");

    // Promote to Active across the simulated 12.5 s cloud OSS SlateDB::open.
    assert_eq!(coord.tick().await.expect("promote"), DcsNodePhase::Active);

    // Post-open lease refresh MUST give Active a full monotonic window from
    // `now_mono = 22_500` (`deadline = 22_500 + 13_000 = 35_500`), NOT the stale
    // pre-open deadline (`23_000`) that would immediately expire and flap!
    let now_after_open = clock.now_mono_ms();
    assert_eq!(now_after_open, 22_500);
    let remaining = engine
        .local_lease_deadline_ms()
        .saturating_sub(now_after_open);
    assert!(
        remaining >= timing.lease_ttl_ms - timing.clock_skew_margin_ms,
        "post-open refresh must restore full lease margin, got remaining={remaining}ms"
    );

    // Advancing by one full renew interval (+5_000 ms) must still keep Active
    // healthy and serving linearizable writes without stepping down!
    clock.advance_ms(timing.renew_interval_ms);
    assert_eq!(coord.tick().await.expect("renew"), DcsNodePhase::Active);

    engine
        .put_kv(
            "pg-slow-open",
            "config",
            PutKvRequest {
                value: r#"{"ttl":20}"#.to_string(),
                owner: None,
                ttl_ms: None,
                expected_version: None,
                expected_owner: None,
                create_only: true,
            },
        )
        .await
        .expect("linearizable write after slow open must succeed");

    coord.shutdown_step_down().await;
}
