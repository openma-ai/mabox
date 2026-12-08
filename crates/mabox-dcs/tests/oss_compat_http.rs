//! Mock-HTTP integration tests verifying `OssCompatObjectStore` conditional-put
//! compatibility for BOTH Alibaba Cloud OSS (`x-oss-forbid-overwrite: true`) and
//! AWS S3 / `MinIO` (`If-None-Match: *`), including AWS `SigV4` header signing and
//! end-to-end `SlateDB` + `DcsCoordinator` operation over HTTP.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mabox_dcs::{
    ConditionalPutMode, DcsCoordinator, DcsCoordinatorConfig, DcsEngine, DcsNodePhase,
    ManualDcsClock, OSS_FORBID_OVERWRITE_HEADER, OssCompatObjectStore, PutKvRequest,
    ResolvedConditionalPutMode, S3BackendConfig,
};
use object_store::path::Path;
use object_store::{
    CopyMode, CopyOptions, Error as ObjectStoreError, ObjectStore, PutMode, PutOptions,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Clone, Debug)]
struct RecordedPut {
    path: String,
    if_none_match: Option<String>,
    oss_forbid_overwrite: Option<String>,
    authorization: Option<String>,
    copy_source: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MockServerKind {
    AlibabaOss,
    AwsS3,
}

#[derive(Default)]
struct MockBucketState {
    objects: BTreeMap<String, Bytes>,
    recorded_puts: Vec<RecordedPut>,
}

struct MockObjectHttpServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockBucketState>>,
    shutdown_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockObjectHttpServer {
    async fn start(kind: MockServerKind) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(Mutex::new(MockBucketState::default()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state_bg = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let st = Arc::clone(&state_bg);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                let st = Arc::clone(&st);
                                async move { Ok::<_, Infallible>(handle_s3_http(kind, st, req).await) }
                            });
                            let _ = http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            shutdown_tx,
            handle,
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded_puts(&self) -> Vec<RecordedPut> {
        self.state.lock().expect("lock").recorded_puts.clone()
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.handle.await;
    }
}

fn extract_bucket_key(uri_path: &str) -> String {
    // Path-style requests look like `/<bucket>/<key...>`.
    let trimmed = uri_path.trim_start_matches('/');
    match trimmed.split_once('/') {
        Some((_, key)) => key.to_string(),
        None => String::new(),
    }
}

fn parse_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[allow(clippy::too_many_lines)]
async fn handle_s3_http(
    kind: MockServerKind,
    state: Arc<Mutex<MockBucketState>>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let uri_path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let headers = req.headers().clone();
    let body = req
        .into_body()
        .collect()
        .await
        .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);

    let key = extract_bucket_key(&uri_path);

    match method {
        Method::PUT => {
            let if_none_match = headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let oss_forbid = headers
                .get(OSS_FORBID_OVERWRITE_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let authorization = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let copy_source = headers
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);

            let mut guard = state.lock().expect("lock");
            guard.recorded_puts.push(RecordedPut {
                path: key.clone(),
                if_none_match: if_none_match.clone(),
                oss_forbid_overwrite: oss_forbid.clone(),
                authorization,
                copy_source: copy_source.clone(),
            });

            match kind {
                MockServerKind::AlibabaOss => {
                    // Real Alibaba Cloud OSS rejects S3 `If-None-Match` mismatch / honors `x-oss-forbid-overwrite: true` with 409 FileAlreadyExists.
                    if oss_forbid.as_deref() == Some("true") && guard.objects.contains_key(&key) {
                        return Response::builder()
                            .status(StatusCode::CONFLICT)
                            .header("content-type", "application/xml")
                            .body(Full::new(Bytes::from_static(
                                b"<Error><Code>FileAlreadyExists</Code><Message>The object already exists and x-oss-forbid-overwrite is true.</Message></Error>",
                            )))
                            .expect("resp");
                    }
                }
                MockServerKind::AwsS3 => {
                    if if_none_match.as_deref() == Some("*") && guard.objects.contains_key(&key) {
                        return Response::builder()
                            .status(StatusCode::PRECONDITION_FAILED)
                            .header("content-type", "application/xml")
                            .body(Full::new(Bytes::from_static(
                                b"<Error><Code>PreconditionFailed</Code></Error>",
                            )))
                            .expect("resp");
                    }
                }
            }

            if let Some(src) = copy_source {
                let src_key = extract_bucket_key(&src);
                let Some(src_bytes) = guard.objects.get(&src_key).cloned() else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::new()))
                        .expect("resp");
                };
                guard.objects.insert(key, src_bytes);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/xml")
                    .body(Full::new(Bytes::from_static(
                        b"<CopyObjectResult><ETag>\"copied\"</ETag></CopyObjectResult>",
                    )))
                    .expect("resp");
            }

            let etag = format!("\"{}\"", body.len());
            guard.objects.insert(key, body);
            Response::builder()
                .status(StatusCode::OK)
                .header("etag", etag)
                .body(Full::new(Bytes::new()))
                .expect("resp")
        }
        Method::GET => {
            if query.contains("list-type=2") || key.is_empty() {
                let prefix = parse_query_param(&query, "prefix").unwrap_or_default();
                let start_after = parse_query_param(&query, "start-after");
                let guard = state.lock().expect("lock");
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>test-bucket</Name><IsTruncated>false</IsTruncated>",
                );
                for (obj_key, data) in &guard.objects {
                    if !obj_key.starts_with(&prefix) {
                        continue;
                    }
                    if let Some(ref after) = start_after
                        && obj_key <= after
                    {
                        continue;
                    }
                    xml.push_str("<Contents><Key>");
                    xml.push_str(obj_key);
                    xml.push_str("</Key><LastModified>2026-12-08T00:00:00.000Z</LastModified><ETag>\"e\"</ETag><Size>");
                    xml.push_str(&data.len().to_string());
                    xml.push_str("</Size></Contents>");
                }
                xml.push_str("</ListBucketResult>");
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/xml")
                    .body(Full::new(Bytes::from(xml)))
                    .expect("resp");
            }

            let guard = state.lock().expect("lock");
            if let Some(data) = guard.objects.get(&key) {
                let mut slice = data.clone();
                let mut status = StatusCode::OK;
                if let Some(range_hdr) = headers.get("range").and_then(|v| v.to_str().ok())
                    && let Some(spec) = range_hdr.strip_prefix("bytes=")
                    && let Some((start_s, end_s)) = spec.split_once('-')
                    && let Ok(start) = start_s.parse::<usize>()
                {
                    let end = if end_s.is_empty() {
                        data.len().saturating_sub(1)
                    } else {
                        end_s
                            .parse::<usize>()
                            .unwrap_or(data.len().saturating_sub(1))
                            .min(data.len().saturating_sub(1))
                    };
                    if start <= end && start < data.len() {
                        slice = data.slice(start..=end);
                        status = StatusCode::PARTIAL_CONTENT;
                    }
                }
                let etag = format!("\"{}\"", data.len());
                Response::builder()
                    .status(status)
                    .header("etag", etag)
                    .header("content-length", slice.len().to_string())
                    .header("last-modified", "Tue, 08 Dec 2026 00:00:00 GMT")
                    .body(Full::new(slice))
                    .expect("resp")
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from_static(
                        b"<Error><Code>NoSuchKey</Code></Error>",
                    )))
                    .expect("resp")
            }
        }
        Method::HEAD => {
            let guard = state.lock().expect("lock");
            if let Some(data) = guard.objects.get(&key) {
                let etag = format!("\"{}\"", data.len());
                Response::builder()
                    .status(StatusCode::OK)
                    .header("etag", etag)
                    .header("content-length", data.len().to_string())
                    .header("last-modified", "Tue, 08 Dec 2026 00:00:00 GMT")
                    .body(Full::new(Bytes::new()))
                    .expect("resp")
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .expect("resp")
            }
        }
        Method::DELETE => {
            let mut guard = state.lock().expect("lock");
            guard.objects.remove(&key);
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .expect("resp")
        }
        Method::POST if query.contains("delete") => {
            let body_str = String::from_utf8_lossy(&body);
            let mut guard = state.lock().expect("lock");
            let mut deleted_xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            );
            let mut rest = body_str.as_ref();
            while let Some(start) = rest.find("<Key>") {
                rest = &rest[start + 5..];
                if let Some(end) = rest.find("</Key>") {
                    let obj_key = &rest[..end];
                    guard.objects.remove(obj_key);
                    deleted_xml.push_str("<Deleted><Key>");
                    deleted_xml.push_str(obj_key);
                    deleted_xml.push_str("</Key></Deleted>");
                    rest = &rest[end + 6..];
                } else {
                    break;
                }
            }
            deleted_xml.push_str("</DeleteResult>");
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/xml")
                .body(Full::new(Bytes::from(deleted_xml)))
                .expect("resp")
        }
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .expect("resp"),
    }
}

fn s3_test_config(endpoint: String, mode: ConditionalPutMode) -> S3BackendConfig {
    S3BackendConfig {
        endpoint,
        bucket: "test-bucket".to_string(),
        region: Some("oss-cn-hangzhou".to_string()),
        access_key_id: Some("AKIA_TEST_KEY".to_string()),
        secret_access_key: Some("SECRET_TEST_KEY".to_string()),
        session_token: None,
        virtual_hosted_style: Some(false),
        allow_http: Some(true),
        conditional_put_mode: mode,
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn alibaba_oss_mode_signs_forbid_overwrite_and_handles_409_conflict_end_to_end() {
    let server = MockObjectHttpServer::start(MockServerKind::AlibabaOss).await;
    let cfg = s3_test_config(
        server.endpoint(),
        ConditionalPutMode::AlibabaOssForbidOverwrite,
    );
    let store = Arc::new(OssCompatObjectStore::from_s3_config(&cfg).expect("build oss store"));
    assert_eq!(
        store.mode(),
        ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
    );

    let path = Path::from("dcs-leader/epoch-000000000001.json");
    // 1. First PutMode::Create succeeds with x-oss-forbid-overwrite: true (and NO If-None-Match).
    store
        .put_opts(
            &path,
            Bytes::from_static(b"{\"epoch\":1}").into(),
            PutOptions::from(PutMode::Create),
        )
        .await
        .expect("first conditional create must succeed");

    // 2. Second PutMode::Create conflicts (409 FileAlreadyExists -> ObjectStoreError::AlreadyExists).
    let conflict = store
        .put_opts(
            &path,
            Bytes::from_static(b"{\"epoch\":1,\"racer\":2}").into(),
            PutOptions::from(PutMode::Create),
        )
        .await;
    assert!(
        matches!(conflict, Err(ObjectStoreError::AlreadyExists { .. })),
        "expected AlreadyExists on 409 conflict, got {conflict:?}"
    );

    // 3. PutMode::Overwrite omits x-oss-forbid-overwrite and succeeds.
    store
        .put_opts(
            &path,
            Bytes::from_static(b"{\"epoch\":1,\"renewed\":true}").into(),
            PutOptions::from(PutMode::Overwrite),
        )
        .await
        .expect("overwrite renewal must succeed");

    // 4. CopyMode::Create translates to x-oss-forbid-overwrite: true and fails on existing target.
    let copy_target = Path::from("dcs-leader/epoch-000000000002.json");
    store
        .copy_opts(
            &path,
            &copy_target,
            CopyOptions::new().with_mode(CopyMode::Create),
        )
        .await
        .expect("first copy_if_not_exists succeeds");
    let copy_conflict = store
        .copy_opts(
            &path,
            &copy_target,
            CopyOptions::new().with_mode(CopyMode::Create),
        )
        .await;
    assert!(
        matches!(copy_conflict, Err(ObjectStoreError::AlreadyExists { .. })),
        "expected AlreadyExists on copy conflict, got {copy_conflict:?}"
    );

    let puts = server.recorded_puts();
    assert_eq!(puts.len(), 5);
    assert_eq!(puts[0].path, "dcs-leader/epoch-000000000001.json");
    assert_eq!(
        puts[3].copy_source.as_deref(),
        Some("test-bucket/dcs-leader/epoch-000000000001.json")
    );
    // Verify conditional creates sent x-oss-forbid-overwrite: true, signed in SigV4, and NO If-None-Match!
    for idx in [0, 1] {
        assert_eq!(puts[idx].oss_forbid_overwrite.as_deref(), Some("true"));
        assert_eq!(puts[idx].if_none_match, None);
        let auth = puts[idx].authorization.as_deref().unwrap_or("");
        assert!(
            auth.contains("x-oss-forbid-overwrite"),
            "SigV4 Authorization must sign x-oss-forbid-overwrite: {auth}"
        );
    }
    // Verify overwrite omitted x-oss-forbid-overwrite!
    assert_eq!(puts[2].oss_forbid_overwrite, None);
    assert_eq!(puts[2].if_none_match, None);
    // Verify copy_opts(Create) sent x-oss-forbid-overwrite: true.
    assert_eq!(puts[3].oss_forbid_overwrite.as_deref(), Some("true"));
    assert_eq!(puts[4].oss_forbid_overwrite.as_deref(), Some("true"));

    // 5. Prove full SlateDB + DcsCoordinator works end-to-end over mock Alibaba Cloud OSS HTTP!
    let clock = Arc::new(ManualDcsClock::new(1_000, 1_700_000_000_000));
    let engine = Arc::new(DcsEngine::new("oss-node-1", clock));
    let mut coord_cfg = DcsCoordinatorConfig::new("oss-node-1", "http://127.0.0.1:2379");
    coord_cfg.leader_prefix = "e2e-leader".to_string();
    coord_cfg.slatedb_prefix = "e2e-slatedb".to_string();
    coord_cfg.flush_interval_ms = 10;
    let coordinator = DcsCoordinator::new(coord_cfg, store, Arc::clone(&engine)).expect("coord");

    assert_eq!(
        coordinator.tick().await.expect("bootstrap takeover"),
        DcsNodePhase::Active
    );
    let write = engine
        .put_kv(
            "pg-oss",
            "initialize",
            PutKvRequest {
                value: "sysid-oss-001".to_string(),
                create_only: true,
                ..PutKvRequest::default()
            },
        )
        .await
        .expect("durable write over mock Alibaba OSS");
    assert_eq!(write.record.version, 1);
    let read = engine
        .get_kv("pg-oss", "initialize")
        .await
        .expect("read back");
    assert_eq!(read.value, "sysid-oss-001");

    coordinator.shutdown_step_down().await;
    server.shutdown().await;
}

#[tokio::test]
async fn aws_s3_mode_uses_native_if_none_match_star_and_handles_412_conflict() {
    let server = MockObjectHttpServer::start(MockServerKind::AwsS3).await;
    let cfg = s3_test_config(server.endpoint(), ConditionalPutMode::StandardIfNoneMatch);
    let store = OssCompatObjectStore::from_s3_config(&cfg).expect("build s3 store");
    assert_eq!(
        store.mode(),
        ResolvedConditionalPutMode::StandardIfNoneMatch
    );

    let path = Path::from("dcs-leader/epoch-000000000001.json");
    store
        .put_opts(
            &path,
            Bytes::from_static(b"{\"epoch\":1}").into(),
            PutOptions::from(PutMode::Create),
        )
        .await
        .expect("first S3 conditional create must succeed");

    let conflict = store
        .put_opts(
            &path,
            Bytes::from_static(b"{\"epoch\":1,\"racer\":2}").into(),
            PutOptions::from(PutMode::Create),
        )
        .await;
    assert!(
        matches!(conflict, Err(ObjectStoreError::AlreadyExists { .. })),
        "expected AlreadyExists on 412 conflict, got {conflict:?}"
    );

    let puts = server.recorded_puts();
    assert_eq!(puts.len(), 2);
    for rec in &puts {
        assert_eq!(rec.if_none_match.as_deref(), Some("*"));
        assert_eq!(rec.oss_forbid_overwrite, None);
        let auth = rec.authorization.as_deref().unwrap_or("");
        assert!(
            auth.contains("if-none-match"),
            "SigV4 Authorization must sign if-none-match: {auth}"
        );
    }

    server.shutdown().await;
}
