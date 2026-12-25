//! End-to-end integration tests for Protocol-Aware Connection Parking (Issue #95):
//! - RFC 6455 WebSocket Hibernation (clean boundary parking, proxy Ping->Pong while
//!   backend is `Paused`, signed `X-Mabox-Resume-Session` header on wake reconnect,
//!   mid-fragmented frame parking block)
//! - PostgreSQL v3 Wire-Protocol Idle-Session Parking (`SSLRequest` + `StartupMessage`,
//!   `ReadyForQuery('I')` parking, `ReadyForQuery('T')` open transaction block,
//!   transparent startup replay & query delivery across sandbox `Pause`)
//! - Zero wake on parked disconnect (WS `Close`/FIN, PG `Terminate`/FIN, edge drain)
//! - Bounded wake buffer enforcement (oversized wake payload fails closed without waking)

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use mabox_core::{ConnectionParkingConfig, ConnectionParkingMode};
use mabox_proxy::edge_agent::compute_ws_accept;
use mabox_proxy::edge_proxy::{
    EdgeProxyConfig, EdgeProxyHandle, EdgeRouteResolver, SandboxRouteInfo,
};
use mabox_proxy::ingress_tunnel::{
    SandboxIngressTarget, WorkerIngressRegistry, serve_worker_tunnel_connection,
};
use mabox_proxy::parking::{
    encode_pg_startup, parse_pg_startup, try_decode_pg_message, try_decode_ws_frame,
};
use mabox_proxy::preview_token::{DEFAULT_POOL_ID, verify_ws_resume_token};
use mabox_proxy::service_router::{
    ServiceReplicaTarget, ServiceRevisionTarget, ServiceRouteInfo, ServiceTrafficTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

fn make_client_ws_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37_u8, 0xFA, 0x21, 0x3D];
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
    if payload.len() <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(0x80 | (payload.len() as u8));
    } else {
        out.push(0x80 | 0x7E);
        out.extend_from_slice(
            &u16::try_from(payload.len())
                .expect("test frame len")
                .to_be_bytes(),
        );
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

async fn read_one_ws_frame(
    sock: &mut TcpStream,
    buf: &mut BytesMut,
) -> mabox_proxy::parking::ParsedWsFrame {
    let mut tmp = [0_u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(frame) = try_decode_ws_frame(buf, 1024 * 1024).expect("valid ws frame") {
            return frame;
        }
        let rem = deadline
            .checked_duration_since(Instant::now())
            .expect("ws frame read timeout");
        let n = timeout(rem, sock.read(&mut tmp))
            .await
            .expect("ws read timeout")
            .expect("ws read io");
        assert!(n > 0, "unexpected EOF waiting for WS frame");
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn encode_pg_msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(4 + body.len()).expect("pg msg len");
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn encode_pg_query(sql: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(sql.len() + 1);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    encode_pg_msg(b'Q', &body)
}

fn encode_pg_data_row(val: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1_u16.to_be_bytes()); // 1 column
    body.extend_from_slice(&i32::try_from(val.len()).expect("col len").to_be_bytes());
    body.extend_from_slice(val.as_bytes());
    encode_pg_msg(b'D', &body)
}

async fn read_pg_until_ready(sock: &mut TcpStream, buf: &mut BytesMut) -> (Vec<String>, u8) {
    let mut rows = Vec::new();
    let mut tmp = [0_u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        while let Some(msg) = try_decode_pg_message(buf, 1024 * 1024).expect("decode pg msg") {
            match msg.tag {
                b'D' => {
                    // Single-column DataRow: [col_count: u16][len: i32][bytes...]
                    let col_len = usize::try_from(i32::from_be_bytes([
                        msg.body()[2],
                        msg.body()[3],
                        msg.body()[4],
                        msg.body()[5],
                    ]))
                    .expect("non-negative col len");
                    let text = std::str::from_utf8(&msg.body()[6..6 + col_len])
                        .expect("utf8 row")
                        .to_owned();
                    rows.push(text);
                }
                b'Z' => {
                    return (rows, msg.body()[0]);
                }
                b'E' => {
                    panic!(
                        "unexpected PG ErrorResponse: {}",
                        String::from_utf8_lossy(msg.body())
                    );
                }
                _ => {}
            }
        }
        let rem = deadline
            .checked_duration_since(Instant::now())
            .expect("pg read timeout");
        let n = timeout(rem, sock.read(&mut tmp))
            .await
            .expect("pg read timeout")
            .expect("pg read io");
        assert!(n > 0, "unexpected EOF waiting for PG ReadyForQuery");
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Spawns a real RFC 6455 WebSocket echo backend that records every received
/// `X-Mabox-Resume-Session` header, handles fragmented messages, and replies
/// `"echo:<msg>"` to each completed Text frame.
async fn spawn_ws_echo_backend() -> (SocketAddr, Arc<Mutex<Vec<Option<String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let addr = listener.local_addr().expect("ws addr");
    let seen_resume_headers: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let headers_log = Arc::clone(&seen_resume_headers);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = Arc::clone(&headers_log);
            tokio::spawn(async move {
                let mut raw = BytesMut::with_capacity(2048);
                let mut tmp = [0_u8; 2048];
                let head_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = raw.split_to(head_end + 4);
                let head_str = String::from_utf8_lossy(&head[..head_end]);
                let mut ws_key = String::new();
                let mut resume_hdr = None;
                for line in head_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                            ws_key = v.trim().to_owned();
                        } else if k.trim().eq_ignore_ascii_case("x-mabox-resume-session") {
                            resume_hdr = Some(v.trim().to_owned());
                        }
                    }
                }
                log.lock().expect("lock headers").push(resume_hdr);
                let accept = compute_ws_accept(&ws_key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                if sock.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }

                let mut assembled = Vec::new();
                loop {
                    while let Ok(Some(frame)) = try_decode_ws_frame(&mut raw, 1024 * 1024) {
                        match frame.opcode {
                            0x1 | 0x2 => {
                                assembled.clear();
                                assembled.extend_from_slice(&frame.payload);
                                if frame.fin {
                                    let mut reply = b"echo:".to_vec();
                                    reply.extend_from_slice(&assembled);
                                    let encoded =
                                        mabox_proxy::parking::encode_server_ws_frame(0x1, &reply);
                                    if sock.write_all(&encoded).await.is_err() {
                                        return;
                                    }
                                    assembled.clear();
                                }
                            }
                            0x0 => {
                                assembled.extend_from_slice(&frame.payload);
                                if frame.fin {
                                    let mut reply = b"echo:".to_vec();
                                    reply.extend_from_slice(&assembled);
                                    let encoded =
                                        mabox_proxy::parking::encode_server_ws_frame(0x1, &reply);
                                    if sock.write_all(&encoded).await.is_err() {
                                        return;
                                    }
                                    assembled.clear();
                                }
                            }
                            0x8 => return,
                            0x9 => {
                                let pong = mabox_proxy::parking::encode_server_pong(&frame.payload);
                                if sock.write_all(&pong).await.is_err() {
                                    return;
                                }
                            }
                            _ => {}
                        }
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    }
                }
            });
        }
    });

    (addr, seen_resume_headers)
}

/// Spawns a lightweight mock PostgreSQL v3 wire-protocol backend handling
/// `StartupMessage` -> `AuthenticationOk` + `ParameterStatus` + `BackendKeyData` + `ReadyForQuery('I')`,
/// and Simple Query ('Q') for `SELECT <n>`, `BEGIN` -> `'T'`, `COMMIT` -> `'I'`, `ROLLBACK` -> `'I'`.
#[allow(clippy::too_many_lines)]
async fn spawn_mock_pg_v3_backend() -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pg");
    let addr = listener.local_addr().expect("pg addr");
    let startup_count = Arc::new(AtomicU64::new(0));
    let count_clone = Arc::clone(&startup_count);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let startups = Arc::clone(&count_clone);
            tokio::spawn(async move {
                let mut buf = BytesMut::with_capacity(2048);
                let mut tmp = [0_u8; 2048];
                while buf.len() < 8 {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                while buf.len() < len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let raw_startup = buf.split_to(len);
                let parsed = parse_pg_startup(&raw_startup).expect("valid startup");
                assert!(
                    parsed.param("user").is_some(),
                    "startup must include user param"
                );
                startups.fetch_add(1, Ordering::AcqRel);

                // Emit AuthenticationOk + ParameterStatus + BackendKeyData + ReadyForQuery('I')
                let mut handshake = Vec::new();
                handshake.extend_from_slice(&encode_pg_msg(b'R', &0_u32.to_be_bytes()));
                handshake.extend_from_slice(&encode_pg_msg(b'S', b"server_version\x0016.4\0"));
                handshake.extend_from_slice(&encode_pg_msg(b'K', &[0, 0, 0, 42, 1, 2, 3, 4]));
                handshake.extend_from_slice(&encode_pg_msg(b'Z', b"I"));
                if sock.write_all(&handshake).await.is_err() {
                    return;
                }

                let mut in_tx = false;
                loop {
                    while let Ok(Some(msg)) = try_decode_pg_message(&mut buf, 1024 * 1024) {
                        match msg.tag {
                            b'Q' => {
                                let sql = std::str::from_utf8(msg.body())
                                    .unwrap_or("")
                                    .trim_end_matches('\0')
                                    .trim();
                                let mut resp = Vec::new();
                                if sql.eq_ignore_ascii_case("BEGIN") {
                                    in_tx = true;
                                    resp.extend_from_slice(&encode_pg_msg(b'C', b"BEGIN\0"));
                                    resp.extend_from_slice(&encode_pg_msg(b'Z', b"T"));
                                } else if sql.eq_ignore_ascii_case("COMMIT") {
                                    in_tx = false;
                                    resp.extend_from_slice(&encode_pg_msg(b'C', b"COMMIT\0"));
                                    resp.extend_from_slice(&encode_pg_msg(b'Z', b"I"));
                                } else if let Some(val) = sql.strip_prefix("SELECT ") {
                                    resp.extend_from_slice(&encode_pg_data_row(val.trim()));
                                    resp.extend_from_slice(&encode_pg_msg(b'C', b"SELECT 1\0"));
                                    let status = if in_tx { b"T" } else { b"I" };
                                    resp.extend_from_slice(&encode_pg_msg(b'Z', status));
                                } else {
                                    resp.extend_from_slice(&encode_pg_msg(b'C', b"OK\0"));
                                    let status = if in_tx { b"T" } else { b"I" };
                                    resp.extend_from_slice(&encode_pg_msg(b'Z', status));
                                }
                                if sock.write_all(&resp).await.is_err() {
                                    return;
                                }
                            }
                            b'P' => {
                                // Extended query Parse -> ParseComplete ('1')
                                if sock.write_all(&encode_pg_msg(b'1', &[])).await.is_err() {
                                    return;
                                }
                            }
                            b'S' => {
                                // Extended query Sync -> ReadyForQuery ('Z')
                                let status = if in_tx { b"T" } else { b"I" };
                                if sock.write_all(&encode_pg_msg(b'Z', status)).await.is_err() {
                                    return;
                                }
                            }
                            b'X' => return,
                            _ => {}
                        }
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
            });
        }
    });

    (addr, startup_count)
}

/// Pausable resolver shared across E2E tests simulating a real sandbox transitioning
/// `Running -> Paused -> Running` with `WorkerIngressRegistry` registration synced.
struct PausableParkingResolver {
    sandbox_id: String,
    service_host: String,
    service_id: String,
    port: u16,
    backend_addr: SocketAddr,
    worker_reg: Arc<WorkerIngressRegistry>,
    parking_cfg: ConnectionParkingConfig,
    paused: AtomicBool,
    resume_calls: AtomicU64,
    wake_activity_calls: AtomicU64,
}

impl PausableParkingResolver {
    fn pause_sandbox(&self) {
        self.paused.store(true, Ordering::Release);
        self.worker_reg.unregister(&self.sandbox_id);
    }
}

impl EdgeRouteResolver for PausableParkingResolver {
    fn lookup_route<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>> {
        let matched = sandbox_id == self.sandbox_id;
        let paused = self.paused.load(Ordering::Acquire);
        let sb = self.sandbox_id.clone();
        let cfg = self.parking_cfg.clone();
        Box::pin(async move {
            if !matched {
                return Ok(None);
            }
            Ok(Some(SandboxRouteInfo {
                tenant: "acme".to_owned(),
                sandbox: sb,
                pool: DEFAULT_POOL_ID.to_owned(),
                desired: Some(if paused { "paused" } else { "running" }.to_owned()),
                observed: if paused { "paused" } else { "running" }.to_owned(),
                assigned_node: Some("worker-park-1".to_owned()),
                revision: 1,
                runtime_generation: 1,
                fence_token: 1,
                connection_parking: cfg,
            }))
        })
    }

    fn trigger_resume<'a>(
        &'a self,
        _route: &'a SandboxRouteInfo,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.resume_calls.fetch_add(1, Ordering::AcqRel);
        self.worker_reg.register(
            self.sandbox_id.clone(),
            SandboxIngressTarget::FixedTcp {
                addr: self.backend_addr,
            },
        );
        self.paused.store(false, Ordering::Release);
        Box::pin(async { Ok(()) })
    }

    fn lookup_service_route<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ServiceRouteInfo>, String>> + Send + 'a>> {
        let matched = host.eq_ignore_ascii_case(&self.service_host);
        let paused = self.paused.load(Ordering::Acquire);
        let sb = self.sandbox_id.clone();
        let svc_id = self.service_id.clone();
        let svc_host = self.service_host.clone();
        let port = self.port;
        let cfg = self.parking_cfg.clone();
        Box::pin(async move {
            if !matched {
                return Ok(None);
            }
            Ok(Some(ServiceRouteInfo {
                tenant: "acme".to_owned(),
                service_id: svc_id,
                pool: DEFAULT_POOL_ID.to_owned(),
                host: svc_host,
                route_version: 1,
                auth_mode: "public".to_owned(),
                tenancy_mode: mabox_proxy::service_router::ServiceTenancyMode::Dedicated,
                tenant_cache_salt: None,
                active_edge_count: 1,
                traffic: vec![ServiceTrafficTarget {
                    revision_id: "rev-1".to_owned(),
                    weight: 100,
                }],
                revisions: vec![ServiceRevisionTarget {
                    revision_id: "rev-1".to_owned(),
                    port,
                    target_concurrency: 10,
                    hard_concurrency: 20,
                    min_replicas: 0,
                    max_replicas: 2,
                    cold_start_timeout_ms: 3_000,
                    request_timeout_ms: 5_000,
                    connection_parking: cfg,
                    replicas: vec![ServiceReplicaTarget {
                        sandbox_id: sb,
                        node_id: Some("worker-park-1".to_owned()),
                        isolation_class: "micro_vm".to_owned(),
                        health_state: if paused { "paused" } else { "ready" }.to_owned(),
                        last_active_unix_ms: 1_000,
                    }],
                }],
            }))
        })
    }

    fn signal_wake_activity<'a>(
        &'a self,
        _sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.wake_activity_calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }
}

async fn boot_edge_and_worker(
    resolver: Arc<PausableParkingResolver>,
    signing_secret: Option<&str>,
) -> (
    EdgeProxyHandle,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    resolver.worker_reg.register(
        resolver.sandbox_id.clone(),
        SandboxIngressTarget::FixedTcp {
            addr: resolver.backend_addr,
        },
    );
    let config = EdgeProxyConfig {
        preview_domain: "preview.mabox.dev".to_owned(),
        preview_signing_secret: signing_secret.map(str::to_owned),
        route_cache_ttl: Duration::from_millis(50),
        ..EdgeProxyConfig::default()
    };
    let handle = EdgeProxyHandle::bind(
        "127.0.0.1:0".parse().expect("pub"),
        "127.0.0.1:0".parse().expect("tun"),
        config,
        Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
    )
    .await
    .expect("bind edge");

    let tunnel_sock = TcpStream::connect(handle.tunnel_addr())
        .await
        .expect("connect tunnel");
    let (stop_tx, stop_rx) = watch::channel(false);
    let worker_reg = Arc::clone(&resolver.worker_reg);
    let worker_task = tokio::spawn(async move {
        let _ = serve_worker_tunnel_connection(
            tunnel_sock,
            "worker-park-1",
            DEFAULT_POOL_ID,
            "",
            worker_reg,
            stop_rx,
        )
        .await;
    });
    for _ in 0..50 {
        if handle.tunnel_registry().get("worker-park-1").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(handle.tunnel_registry().get("worker-park-1").is_some());
    (handle, stop_tx, worker_task)
}

async fn wait_for_condition<F: Fn() -> bool>(deadline_ms: u64, pred: F, label: &str) {
    let deadline = Instant::now() + Duration::from_millis(deadline_ms);
    while !pred() {
        assert!(Instant::now() < deadline, "timed out waiting for: {label}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn connect_ws_service(public_addr: SocketAddr, host: &str) -> (TcpStream, BytesMut) {
    let mut client = TcpStream::connect(public_addr).await.expect("connect ws");
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    client
        .write_all(req.as_bytes())
        .await
        .expect("write upgrade");
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0_u8; 1024];
    let head_end = loop {
        let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
            .await
            .expect("101 timeout")
            .expect("101 io");
        assert!(n > 0, "unexpected EOF on 101");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = buf.split_to(head_end + 4);
    let head_str = String::from_utf8_lossy(&head);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {head_str}"
    );
    (client, buf)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ws_hibernation_e2e_parks_pauses_answers_ping_and_wakes_with_signed_resume_header() {
    let signing_secret = "e2e-ws-resume-hmac-secret";
    let (ws_addr, seen_resume_headers) = spawn_ws_echo_backend().await;
    let worker_reg = Arc::new(WorkerIngressRegistry::new());
    let resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-ws-hib-1".to_owned(),
        service_host: "ws.acme.apps.mabox.dev".to_owned(),
        service_id: "ws-svc".to_owned(),
        port: 8080,
        backend_addr: ws_addr,
        worker_reg: Arc::clone(&worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 120,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });

    let (edge, stop_tx, worker_task) =
        boot_edge_and_worker(Arc::clone(&resolver), Some(signing_secret)).await;
    let (mut client, mut cbuf) =
        connect_ws_service(edge.public_addr(), "ws.acme.apps.mabox.dev").await;

    // 1. Exchange initial active frame.
    client
        .write_all(&make_client_ws_frame(true, 0x1, b"hello-1"))
        .await
        .expect("write text 1");
    let reply1 = read_one_ws_frame(&mut client, &mut cbuf).await;
    assert_eq!(reply1.opcode, 0x1);
    assert_eq!(reply1.payload, b"echo:hello-1");

    // 2. Wait for idle_park_timeout_ms -> connection parks & detaches upstream so backend can Pause!
    wait_for_condition(
        2_000,
        || edge.parked_connections() == 1 && worker_reg.active_sandbox_ids().is_empty(),
        "ws connection parks and detaches upstream stream",
    )
    .await;
    assert_eq!(edge.service_router().replica_inflight("sb-ws-hib-1"), 0);

    // Transition backend sandbox fully to Paused!
    resolver.pause_sandbox();

    // 3. Send WS Ping while Parked -> proxy answers Pong natively with 0 wakes!
    client
        .write_all(&make_client_ws_frame(true, 0x9, b"keepalive-42"))
        .await
        .expect("write ping");
    let pong = read_one_ws_frame(&mut client, &mut cbuf).await;
    assert_eq!(pong.opcode, 0xA);
    assert!(!pong.masked, "server Pong must be unmasked per RFC 6455");
    assert_eq!(pong.payload, b"keepalive-42");
    assert_eq!(
        resolver.resume_calls.load(Ordering::Acquire),
        0,
        "Ping->Pong while parked must NEVER wake paused sandbox"
    );
    assert_eq!(edge.parked_connections(), 1);
    assert!(edge.stats().parked_ping_pongs_total >= 1);

    // 4. Send new application Text frame -> wakes sandbox, reconnects upstream with signed
    //    X-Mabox-Resume-Session header (wake_seq == 1), and delivers reply with zero disconnect!
    client
        .write_all(&make_client_ws_frame(true, 0x1, b"after-wake-2"))
        .await
        .expect("write wake text");
    let reply2 = read_one_ws_frame(&mut client, &mut cbuf).await;
    assert_eq!(reply2.opcode, 0x1);
    assert_eq!(reply2.payload, b"echo:after-wake-2");
    assert_eq!(resolver.resume_calls.load(Ordering::Acquire), 1);
    assert!(resolver.wake_activity_calls.load(Ordering::Acquire) >= 1);
    assert_eq!(edge.parked_connections(), 0);
    assert_eq!(edge.stats().parked_wakes_total, 1);

    // Verify HMAC-signed resume headers on BOTH initial connect (wake_seq=0) and reconnect (wake_seq=1).
    let headers = seen_resume_headers.lock().expect("lock headers").clone();
    assert_eq!(headers.len(), 2);
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let tok0 = headers[0].as_deref().expect("initial signed resume header");
    let tok1 = headers[1].as_deref().expect("wake signed resume header");
    let claims0 = verify_ws_resume_token(signing_secret, tok0, "sb-ws-hib-1", now_s)
        .expect("verify initial token");
    let claims1 = verify_ws_resume_token(signing_secret, tok1, "sb-ws-hib-1", now_s)
        .expect("verify resumed token");
    assert_eq!(claims0.wake_seq, 0);
    assert_eq!(claims1.wake_seq, 1);
    assert_eq!(
        claims0.session_id, claims1.session_id,
        "session_id must persist across hibernate/wake"
    );

    drop(client);
    let _ = stop_tx.send(true);
    worker_task.abort();
    edge.shutdown();
}

#[tokio::test]
async fn ws_mid_fragmented_frame_strictly_blocks_parking() {
    let (ws_addr, _) = spawn_ws_echo_backend().await;
    let worker_reg = Arc::new(WorkerIngressRegistry::new());
    let resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-ws-frag-1".to_owned(),
        service_host: "ws-frag.acme.apps.mabox.dev".to_owned(),
        service_id: "ws-frag".to_owned(),
        port: 8080,
        backend_addr: ws_addr,
        worker_reg: Arc::clone(&worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });

    let (edge, stop_tx, worker_task) = boot_edge_and_worker(Arc::clone(&resolver), None).await;
    let (mut client, mut cbuf) =
        connect_ws_service(edge.public_addr(), "ws-frag.acme.apps.mabox.dev").await;

    // Send first fragment (FIN=0) and wait > 3x idle_park_timeout_ms: MUST NOT park!
    client
        .write_all(&make_client_ws_frame(false, 0x1, b"part1-"))
        .await
        .expect("write frag 1");
    tokio::time::sleep(Duration::from_millis(280)).await;
    assert_eq!(
        edge.parked_connections(),
        0,
        "mid-fragmented WS message must strictly block parking"
    );
    assert_eq!(edge.stats().connections_parked_total, 0);

    // Send final continuation (FIN=1) -> delivers full message, then parks cleanly!
    client
        .write_all(&make_client_ws_frame(true, 0x0, b"part2"))
        .await
        .expect("write frag 2");
    let reply = read_one_ws_frame(&mut client, &mut cbuf).await;
    assert_eq!(reply.payload, b"echo:part1-part2");

    wait_for_condition(
        2_000,
        || edge.parked_connections() == 1,
        "clean boundary after continuation allows parking",
    )
    .await;

    drop(client);
    let _ = stop_tx.send(true);
    worker_task.abort();
    edge.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn postgres_idle_session_parking_e2e_wakes_transparently_and_blocks_open_tx() {
    let (pg_addr, startup_count) = spawn_mock_pg_v3_backend().await;
    let worker_reg = Arc::new(WorkerIngressRegistry::new());
    let resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-pg-1".to_owned(),
        service_host: "db.acme.apps.mabox.dev".to_owned(),
        service_id: "pg-preview".to_owned(),
        port: 5432,
        backend_addr: pg_addr,
        worker_reg: Arc::clone(&worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::Postgres,
            idle_park_timeout_ms: 100,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });

    let (edge, stop_tx, worker_task) = boot_edge_and_worker(Arc::clone(&resolver), None).await;

    // 1. Direct PG v3 client sends SSLRequest -> receives 'N' -> sends StartupMessage!
    let mut client = TcpStream::connect(edge.public_addr())
        .await
        .expect("connect pg");
    let ssl_req = [0_u8, 0, 0, 8, 4, 210, 22, 47];
    client.write_all(&ssl_req).await.expect("write ssl req");
    let mut ssl_reply = [0_u8; 1];
    timeout(Duration::from_secs(3), client.read_exact(&mut ssl_reply))
        .await
        .expect("ssl reply timeout")
        .expect("ssl reply io");
    assert_eq!(ssl_reply, *b"N");

    let startup = encode_pg_startup(&[
        ("user".to_owned(), "alice@db.acme.apps.mabox.dev".to_owned()),
        ("database".to_owned(), "preview_db".to_owned()),
        ("application_name".to_owned(), "psql".to_owned()),
    ]);
    client.write_all(&startup).await.expect("write startup");
    let mut pg_buf = BytesMut::with_capacity(2048);
    let (_, init_status) = read_pg_until_ready(&mut client, &mut pg_buf).await;
    assert_eq!(init_status, b'I');

    // 2. Run SELECT 1 -> ReadyForQuery('I').
    client
        .write_all(&encode_pg_query("SELECT 1"))
        .await
        .expect("write select 1");
    let (rows1, status1) = read_pg_until_ready(&mut client, &mut pg_buf).await;
    assert_eq!(rows1, vec!["1".to_owned()]);
    assert_eq!(status1, b'I');

    // 3. Open transaction (`BEGIN` -> ReadyForQuery('T')) MUST strictly block parking!
    client
        .write_all(&encode_pg_query("BEGIN"))
        .await
        .expect("write begin");
    let (_, tx_status) = read_pg_until_ready(&mut client, &mut pg_buf).await;
    assert_eq!(tx_status, b'T');
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(
        edge.parked_connections(),
        0,
        "ReadyForQuery('T') open transaction MUST block parking"
    );
    assert_eq!(edge.stats().connections_parked_total, 0);
    assert_eq!(worker_reg.active_sandbox_ids(), vec!["sb-pg-1".to_owned()]);

    // 4. COMMIT -> ReadyForQuery('I') -> after idle_park_timeout_ms, parks & detaches upstream!
    client
        .write_all(&encode_pg_query("COMMIT"))
        .await
        .expect("write commit");
    let (_, commit_status) = read_pg_until_ready(&mut client, &mut pg_buf).await;
    assert_eq!(commit_status, b'I');

    wait_for_condition(
        2_000,
        || edge.parked_connections() == 1 && worker_reg.active_sandbox_ids().is_empty(),
        "idle PG connection parks after ReadyForQuery('I')",
    )
    .await;
    assert_eq!(edge.service_router().replica_inflight("sb-pg-1"), 0);

    // Pause DB sandbox to zero RAM/CPU!
    resolver.pause_sandbox();

    // 5. Execute SELECT 2 on the SAME open TCP socket -> wakes DB sandbox, replays startup,
    //    and returns result transparently with ZERO disconnect error!
    client
        .write_all(&encode_pg_query("SELECT 2"))
        .await
        .expect("write select 2");
    let (rows2, status2) = read_pg_until_ready(&mut client, &mut pg_buf).await;
    assert_eq!(rows2, vec!["2".to_owned()]);
    assert_eq!(status2, b'I');
    assert_eq!(resolver.resume_calls.load(Ordering::Acquire), 1);
    assert!(resolver.wake_activity_calls.load(Ordering::Acquire) >= 1);
    assert_eq!(
        startup_count.load(Ordering::Acquire),
        2,
        "proxy must replay PG startup handshake transparently on wake"
    );
    assert_eq!(edge.parked_connections(), 0);

    // 6. Re-park cleanly and verify Extended Query `Parse ('P') + Sync ('S')` also wakes!
    wait_for_condition(
        2_000,
        || edge.parked_connections() == 1 && worker_reg.active_sandbox_ids().is_empty(),
        "PG re-parks cleanly after SELECT 2",
    )
    .await;
    resolver.pause_sandbox();

    let mut ext_wake = encode_pg_msg(b'P', b"\0SELECT 3\0\x00\x00");
    ext_wake.extend_from_slice(&encode_pg_msg(b'S', &[]));
    client
        .write_all(&ext_wake)
        .await
        .expect("write parse+sync wake");
    let (_, parse_status) = read_pg_until_ready(&mut client, &mut pg_buf).await;
    assert_eq!(parse_status, b'I');
    assert_eq!(resolver.resume_calls.load(Ordering::Acquire), 2);
    assert_eq!(startup_count.load(Ordering::Acquire), 3);
    assert_eq!(edge.parked_connections(), 0);

    drop(client);
    let _ = stop_tx.send(true);
    worker_task.abort();
    edge.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn no_wake_on_parked_disconnect_and_drain_for_ws_and_pg() {
    // --- Part A: WebSocket Close, WS TCP FIN, and Edge Drain while Parked ---
    let (ws_addr, _) = spawn_ws_echo_backend().await;
    let ws_worker_reg = Arc::new(WorkerIngressRegistry::new());
    let ws_resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-ws-nowake".to_owned(),
        service_host: "ws-nowake.acme.apps.mabox.dev".to_owned(),
        service_id: "ws-nowake".to_owned(),
        port: 8080,
        backend_addr: ws_addr,
        worker_reg: Arc::clone(&ws_worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });
    let (ws_edge, ws_stop, ws_worker) = boot_edge_and_worker(Arc::clone(&ws_resolver), None).await;

    let (mut c_close, _) =
        connect_ws_service(ws_edge.public_addr(), "ws-nowake.acme.apps.mabox.dev").await;
    let (c_fin, _) =
        connect_ws_service(ws_edge.public_addr(), "ws-nowake.acme.apps.mabox.dev").await;
    let (_c_drain, _) =
        connect_ws_service(ws_edge.public_addr(), "ws-nowake.acme.apps.mabox.dev").await;

    wait_for_condition(
        2_000,
        || ws_edge.parked_connections() == 3 && ws_worker_reg.active_sandbox_ids().is_empty(),
        "all 3 WS sockets park",
    )
    .await;
    ws_resolver.pause_sandbox();

    // 1. WS Close (0x8) while parked -> 0 wakes!
    c_close
        .write_all(&make_client_ws_frame(true, 0x8, &[0x03, 0xE8]))
        .await
        .expect("write close");
    wait_for_condition(
        2_000,
        || ws_edge.parked_connections() == 2,
        "WS Close cleans up parked slot",
    )
    .await;
    assert_eq!(ws_resolver.resume_calls.load(Ordering::Acquire), 0);

    // 2. WS TCP FIN while parked -> 0 wakes!
    drop(c_fin);
    wait_for_condition(
        2_000,
        || ws_edge.parked_connections() == 1,
        "WS TCP FIN cleans up parked slot",
    )
    .await;
    assert_eq!(ws_resolver.resume_calls.load(Ordering::Acquire), 0);

    // 3. Edge graceful_shutdown closes remaining parked socket cleanly with 0 wakes!
    let report = ws_edge
        .graceful_shutdown(Duration::ZERO, Duration::from_secs(2))
        .await;
    assert_eq!(report.remaining_streams, 0);
    assert_eq!(ws_edge.parked_connections(), 0);
    assert_eq!(ws_resolver.resume_calls.load(Ordering::Acquire), 0);
    assert_eq!(ws_edge.stats().parked_wakes_total, 0);

    let _ = ws_stop.send(true);
    ws_worker.abort();

    // --- Part B: PostgreSQL Terminate ('X') and PG TCP FIN while Parked ---
    let (pg_addr, _) = spawn_mock_pg_v3_backend().await;
    let pg_worker_reg = Arc::new(WorkerIngressRegistry::new());
    let pg_resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-pg-nowake".to_owned(),
        service_host: "pg-nowake.acme.apps.mabox.dev".to_owned(),
        service_id: "pg-nowake".to_owned(),
        port: 5432,
        backend_addr: pg_addr,
        worker_reg: Arc::clone(&pg_worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::Postgres,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });
    let (pg_edge, pg_stop, pg_worker) = boot_edge_and_worker(Arc::clone(&pg_resolver), None).await;

    let open_pg = |addr: SocketAddr| async move {
        let mut s = TcpStream::connect(addr).await.expect("connect pg");
        let startup = encode_pg_startup(&[
            (
                "user".to_owned(),
                "alice@pg-nowake.acme.apps.mabox.dev".to_owned(),
            ),
            ("database".to_owned(), "app".to_owned()),
        ]);
        s.write_all(&startup).await.expect("startup");
        let mut b = BytesMut::new();
        let (_, st) = read_pg_until_ready(&mut s, &mut b).await;
        assert_eq!(st, b'I');
        s
    };

    let mut pg_term = open_pg(pg_edge.public_addr()).await;
    let pg_fin = open_pg(pg_edge.public_addr()).await;

    wait_for_condition(
        2_000,
        || pg_edge.parked_connections() == 2 && pg_worker_reg.active_sandbox_ids().is_empty(),
        "both PG sockets park",
    )
    .await;
    pg_resolver.pause_sandbox();

    // PG Terminate ('X') -> 0 wakes!
    pg_term
        .write_all(&encode_pg_msg(b'X', &[]))
        .await
        .expect("write terminate");
    wait_for_condition(
        2_000,
        || pg_edge.parked_connections() == 1,
        "PG Terminate cleans up parked slot",
    )
    .await;
    assert_eq!(pg_resolver.resume_calls.load(Ordering::Acquire), 0);

    // PG TCP FIN -> 0 wakes!
    drop(pg_fin);
    wait_for_condition(
        2_000,
        || pg_edge.parked_connections() == 0,
        "PG TCP FIN cleans up parked slot",
    )
    .await;
    assert_eq!(pg_resolver.resume_calls.load(Ordering::Acquire), 0);
    assert_eq!(pg_edge.stats().parked_wakes_total, 0);

    let _ = pg_stop.send(true);
    pg_worker.abort();
    pg_edge.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oversized_wake_payload_fails_closed_without_waking_backend_for_ws_and_pg() {
    // --- WebSocket oversized wake payload (> 96 bytes) ---
    let (ws_addr, _) = spawn_ws_echo_backend().await;
    let ws_worker_reg = Arc::new(WorkerIngressRegistry::new());
    let ws_resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-ws-over".to_owned(),
        service_host: "ws-over.acme.apps.mabox.dev".to_owned(),
        service_id: "ws-over".to_owned(),
        port: 8080,
        backend_addr: ws_addr,
        worker_reg: Arc::clone(&ws_worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 96,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });
    let (ws_edge, ws_stop, ws_worker) = boot_edge_and_worker(Arc::clone(&ws_resolver), None).await;
    let (mut ws_client, mut ws_buf) =
        connect_ws_service(ws_edge.public_addr(), "ws-over.acme.apps.mabox.dev").await;

    wait_for_condition(
        2_000,
        || ws_edge.parked_connections() == 1,
        "WS parks before oversized test",
    )
    .await;
    ws_resolver.pause_sandbox();

    // Pipelined control Pings totaling > max_wake_buffer_bytes (2 * 60 > 96) MUST still
    // receive native Pong replies with 0 wakes (not false oversized rejection).
    let mut two_pings = make_client_ws_frame(true, 0x9, &[b'p'; 54]);
    two_pings.extend_from_slice(&make_client_ws_frame(true, 0x9, &[b'q'; 54]));
    ws_client
        .write_all(&two_pings)
        .await
        .expect("write pipelined pings");
    let pong_a = read_one_ws_frame(&mut ws_client, &mut ws_buf).await;
    let pong_b = read_one_ws_frame(&mut ws_client, &mut ws_buf).await;
    assert_eq!(pong_a.opcode, 0xA);
    assert_eq!(pong_a.payload, vec![b'p'; 54]);
    assert_eq!(pong_b.opcode, 0xA);
    assert_eq!(pong_b.payload, vec![b'q'; 54]);
    assert_eq!(ws_resolver.resume_calls.load(Ordering::Acquire), 0);
    assert_eq!(ws_edge.parked_connections(), 1);

    // Send 512-byte Text frame (> 96 byte cap): proxy must reject with Close(1009) and 0 wakes!
    let huge_ws = make_client_ws_frame(true, 0x1, &[b'A'; 512]);
    ws_client.write_all(&huge_ws).await.expect("write huge ws");
    let close_frame = read_one_ws_frame(&mut ws_client, &mut ws_buf).await;
    assert_eq!(close_frame.opcode, 0x8);
    assert_eq!(
        u16::from_be_bytes([close_frame.payload[0], close_frame.payload[1]]),
        1009,
        "oversized WS wake payload must return Close 1009 (Message Too Big)"
    );
    wait_for_condition(
        2_000,
        || ws_edge.parked_connections() == 0,
        "oversized WS rejection frees parked slot",
    )
    .await;
    assert_eq!(ws_resolver.resume_calls.load(Ordering::Acquire), 0);
    assert_eq!(ws_edge.stats().parked_oversized_rejections_total, 1);

    let _ = ws_stop.send(true);
    ws_worker.abort();
    ws_edge.shutdown();

    // --- PostgreSQL oversized wake query (> 96 bytes) ---
    let (pg_addr, _) = spawn_mock_pg_v3_backend().await;
    let pg_worker_reg = Arc::new(WorkerIngressRegistry::new());
    let pg_resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-pg-over".to_owned(),
        service_host: "pg-over.acme.apps.mabox.dev".to_owned(),
        service_id: "pg-over".to_owned(),
        port: 5432,
        backend_addr: pg_addr,
        worker_reg: Arc::clone(&pg_worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::Postgres,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 96,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });
    let (pg_edge, pg_stop, pg_worker) = boot_edge_and_worker(Arc::clone(&pg_resolver), None).await;
    let mut pg_client = TcpStream::connect(pg_edge.public_addr())
        .await
        .expect("connect pg over");
    let startup = encode_pg_startup(&[
        (
            "user".to_owned(),
            "alice@pg-over.acme.apps.mabox.dev".to_owned(),
        ),
        ("database".to_owned(), "app".to_owned()),
    ]);
    pg_client.write_all(&startup).await.expect("write startup");
    let mut pg_buf = BytesMut::new();
    let (_, init_st) = read_pg_until_ready(&mut pg_client, &mut pg_buf).await;
    assert_eq!(init_st, b'I');

    wait_for_condition(
        2_000,
        || pg_edge.parked_connections() == 1,
        "PG parks before oversized test",
    )
    .await;
    pg_resolver.pause_sandbox();

    // Send 512-byte SQL query (> 96 byte cap): proxy must return PG ErrorResponse ('E', 54000) and 0 wakes!
    let huge_sql = format!("SELECT '{}'", "x".repeat(512));
    pg_client
        .write_all(&encode_pg_query(&huge_sql))
        .await
        .expect("write huge pg");
    let mut resp = Vec::new();
    timeout(Duration::from_secs(3), pg_client.read_to_end(&mut resp))
        .await
        .expect("pg error read timeout")
        .expect("pg error read io");
    assert_eq!(resp.first(), Some(&b'E'), "expected PG ErrorResponse ('E')");
    assert!(
        String::from_utf8_lossy(&resp).contains("54000"),
        "expected SQLSTATE 54000 in PG ErrorResponse"
    );
    wait_for_condition(
        2_000,
        || pg_edge.parked_connections() == 0,
        "oversized PG rejection frees parked slot",
    )
    .await;
    assert_eq!(pg_resolver.resume_calls.load(Ordering::Acquire), 0);
    assert_eq!(pg_edge.stats().parked_oversized_rejections_total, 1);

    let _ = pg_stop.send(true);
    pg_worker.abort();
    pg_edge.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn direct_sandbox_ws_multi_cycle_and_connect_postgres_parking_e2e() {
    // 1. Direct sandbox WebSocket (<port>-<sandbox>.<domain>) across TWO hibernate/wake cycles!
    let signing_secret = "direct-sb-ws-hmac-secret";
    let (ws_addr, seen_headers) = spawn_ws_echo_backend().await;
    let ws_worker_reg = Arc::new(WorkerIngressRegistry::new());
    let ws_resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-direct-ws".to_owned(),
        service_host: "unused.acme.apps.mabox.dev".to_owned(),
        service_id: "unused".to_owned(),
        port: 8080,
        backend_addr: ws_addr,
        worker_reg: Arc::clone(&ws_worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: Some("X-Mabox-Resume-Session".to_owned()),
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });
    let (ws_edge, ws_stop, ws_worker) =
        boot_edge_and_worker(Arc::clone(&ws_resolver), Some(signing_secret)).await;

    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let preview_tok = mabox_proxy::preview_token::sign_preview_token(
        signing_secret,
        &mabox_proxy::preview_token::PreviewTokenClaims::preview(
            "acme",
            "sb-direct-ws",
            8080,
            DEFAULT_POOL_ID,
            now_s + 300,
        ),
    )
    .expect("sign preview");

    let mut ws_client = TcpStream::connect(ws_edge.public_addr())
        .await
        .expect("connect direct ws");
    let upgrade = format!(
        "GET /term HTTP/1.1\r\nHost: 8080-sb-direct-ws.preview.mabox.dev\r\nX-Mabox-Preview-Token: {preview_tok}\r\nX-Mabox-Resume-Session: spoofed-by-client\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_client
        .write_all(upgrade.as_bytes())
        .await
        .expect("write upgrade");
    let mut ws_buf = BytesMut::with_capacity(1024);
    let mut tmp = [0_u8; 1024];
    let head_end = loop {
        let n = timeout(Duration::from_secs(3), ws_client.read(&mut tmp))
            .await
            .expect("101 timeout")
            .expect("101 io");
        ws_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = ws_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = ws_buf.split_to(head_end + 4);
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));

    for cycle in 1..=2_u64 {
        wait_for_condition(
            2_000,
            || ws_edge.parked_connections() == 1 && ws_worker_reg.active_sandbox_ids().is_empty(),
            "direct WS parks before wake cycle",
        )
        .await;
        ws_resolver.pause_sandbox();

        let msg = format!("cycle-{cycle}");
        ws_client
            .write_all(&make_client_ws_frame(true, 0x1, msg.as_bytes()))
            .await
            .expect("write cycle msg");
        let reply = read_one_ws_frame(&mut ws_client, &mut ws_buf).await;
        assert_eq!(reply.payload, format!("echo:cycle-{cycle}").as_bytes());
        assert_eq!(ws_resolver.resume_calls.load(Ordering::Acquire), cycle);
    }

    // Verify spoofed client header was stripped and all 3 handshakes carry valid signed wake_seq 0, 1, 2.
    let headers = seen_headers.lock().expect("headers").clone();
    assert_eq!(headers.len(), 3);
    for (idx, hdr) in headers.iter().enumerate() {
        let tok = hdr.as_deref().expect("signed resume token");
        assert_ne!(tok, "spoofed-by-client");
        let claims = verify_ws_resume_token(signing_secret, tok, "sb-direct-ws", now_s)
            .expect("verify signed resume token");
        assert_eq!(claims.wake_seq, idx as u64);
    }

    drop(ws_client);
    let _ = ws_stop.send(true);
    ws_worker.abort();
    ws_edge.shutdown();

    // 2. HTTP CONNECT <sandbox>:5432 PostgreSQL idle-session parking!
    let (pg_addr, startup_count) = spawn_mock_pg_v3_backend().await;
    let pg_worker_reg = Arc::new(WorkerIngressRegistry::new());
    let pg_resolver = Arc::new(PausableParkingResolver {
        sandbox_id: "sb-connect-pg".to_owned(),
        service_host: "unused-pg.acme.apps.mabox.dev".to_owned(),
        service_id: "unused-pg".to_owned(),
        port: 5432,
        backend_addr: pg_addr,
        worker_reg: Arc::clone(&pg_worker_reg),
        parking_cfg: ConnectionParkingConfig {
            mode: ConnectionParkingMode::Postgres,
            idle_park_timeout_ms: 80,
            max_wake_buffer_bytes: 65_536,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        },
        paused: AtomicBool::new(false),
        resume_calls: AtomicU64::new(0),
        wake_activity_calls: AtomicU64::new(0),
    });
    let (pg_edge, pg_stop, pg_worker) = boot_edge_and_worker(Arc::clone(&pg_resolver), None).await;

    let mut pg_client = TcpStream::connect(pg_edge.public_addr())
        .await
        .expect("connect http connect pg");
    pg_client
        .write_all(b"CONNECT sb-connect-pg:5432 HTTP/1.1\r\nHost: sb-connect-pg:5432\r\n\r\n")
        .await
        .expect("write connect");
    let mut buf = BytesMut::new();
    let connect_end = loop {
        let n = timeout(Duration::from_secs(3), pg_client.read(&mut tmp))
            .await
            .expect("connect 200 timeout")
            .expect("connect 200 io");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let connect_head = buf.split_to(connect_end + 4);
    assert!(String::from_utf8_lossy(&connect_head).starts_with("HTTP/1.1 200"));

    let startup = encode_pg_startup(&[
        ("user".to_owned(), "postgres".to_owned()),
        ("database".to_owned(), "branch_preview".to_owned()),
    ]);
    pg_client.write_all(&startup).await.expect("write startup");
    let (_, st0) = read_pg_until_ready(&mut pg_client, &mut buf).await;
    assert_eq!(st0, b'I');

    wait_for_condition(
        2_000,
        || pg_edge.parked_connections() == 1 && pg_worker_reg.active_sandbox_ids().is_empty(),
        "CONNECT PG parks after ReadyForQuery('I')",
    )
    .await;
    pg_resolver.pause_sandbox();

    pg_client
        .write_all(&encode_pg_query("SELECT 42"))
        .await
        .expect("write select 42");
    let (rows, st1) = read_pg_until_ready(&mut pg_client, &mut buf).await;
    assert_eq!(rows, vec!["42".to_owned()]);
    assert_eq!(st1, b'I');
    assert_eq!(pg_resolver.resume_calls.load(Ordering::Acquire), 1);
    assert_eq!(startup_count.load(Ordering::Acquire), 2);

    drop(pg_client);
    let _ = pg_stop.send(true);
    pg_worker.abort();
    pg_edge.shutdown();
}
