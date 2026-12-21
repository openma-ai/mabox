//! Real local minimally-deployed E2E reproductions for `mabox-proxy` bugs:
//! - Bug #2 (`edge_agent.rs`): corrupt chunk terminator over real `EdgeProxyHandle` TCP + worker tunnel.
//! - Bug #3 (`edge_proxy.rs`): bad `Transfer-Encoding` smuggling & control-plane chunked overflow panic
//!   over real `EdgeProxyHandle` + real TCP `HttpControlRouteResolver`.
//! - Bug #15 (`lib.rs`): excessive chunked trailers & secret-rewrite body amplification over real
//!   `EgressProxyServer::spawn_tcp` + real target HTTP `TcpListener`.
//! - Bug #32 (`ingress_tunnel.rs`): unbounded `FRAME_WINDOW_UPDATE(u32::MAX)` bypassing 1 MiB
//!   `MAX_STREAM_WINDOW` over a real TCP reverse tunnel.
//! - Bug #33 (`ingress_tunnel.rs`): `FRAME_DATA` recv-credit violation failing to remove closed
//!   stream from `streams`, amplifying `FRAME_RST` and leaking `total_active_streams` over real TCP.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mabox_proxy::edge_proxy::{
    EdgeProxyConfig, EdgeProxyHandle, EdgeRouteResolver, HttpControlRouteResolver, SandboxRouteInfo,
};
use mabox_proxy::ingress_tunnel::{
    DormantAgentConnector, INITIAL_STREAM_WINDOW, SandboxIngressTarget, WorkerIngressRegistry,
    serve_worker_tunnel_connection,
};
use mabox_proxy::preview_token::DEFAULT_POOL_ID;
use mabox_proxy::{EgressProxyPolicy, EgressProxyServer, ProxySecretBinding};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

struct StaticAgentResolver {
    sandbox_id: String,
    node_id: String,
}

impl EdgeRouteResolver for StaticAgentResolver {
    fn lookup_route<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>> {
        let matched = sandbox_id == self.sandbox_id;
        let sb = self.sandbox_id.clone();
        let node = self.node_id.clone();
        Box::pin(async move {
            if !matched {
                return Ok(None);
            }
            Ok(Some(SandboxRouteInfo {
                tenant: "tenant-e2e".to_owned(),
                sandbox: sb,
                pool: DEFAULT_POOL_ID.to_owned(),
                desired: Some("dormant".to_owned()),
                observed: "dormant".to_owned(),
                assigned_node: Some(node),
                revision: 1,
                runtime_generation: 1,
                fence_token: 7,
                connection_parking: mabox_proxy::ConnectionParkingConfig::default(),
            }))
        })
    }

    fn trigger_resume<'a>(
        &'a self,
        _route: &'a SandboxRouteInfo,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Real local deployed E2E for Bug #2:
/// Boots a real `EdgeProxyHandle` + real TCP worker reverse tunnel (`serve_worker_tunnel_connection`)
/// + mock guest agent, and sends an authenticated `POST /_mabox/agent/<sb>/exec` over TCP with a
/// `Transfer-Encoding: chunked` body carrying a corrupt chunk delimiter (`ZZ` instead of `\r\n`).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_bug02_edge_proxy_agent_rejects_corrupt_chunked_crlf_over_tcp() {
    let cfg = EdgeProxyConfig {
        control_api_token: Some("e2e-agent-token".to_owned()),
        ..EdgeProxyConfig::default()
    };

    let edge = EdgeProxyHandle::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        cfg,
        Arc::new(StaticAgentResolver {
            sandbox_id: "sb-e2e-bug02".to_owned(),
            node_id: "node-e2e-bug02".to_owned(),
        }),
    )
    .await
    .expect("bind real EdgeProxyHandle");

    let agent_reached = Arc::new(AtomicUsize::new(0));
    let reached_clone = Arc::clone(&agent_reached);
    let connector: DormantAgentConnector = Arc::new(move |_sb, _ft| {
        reached_clone.fetch_add(1, Ordering::SeqCst);
        let (worker_side, mut guest_side) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let mut len_buf = [0_u8; 4];
            if guest_side.read_exact(&mut len_buf).await.is_ok() {
                let n = u32::from_be_bytes(len_buf) as usize;
                let mut req_buf = vec![0_u8; n];
                let _ = guest_side.read_exact(&mut req_buf).await;
                let req_json: serde_json::Value =
                    serde_json::from_slice(&req_buf).unwrap_or_default();
                let req_id = req_json
                    .get("request_id")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let reply = serde_json::json!({
                    "version": 1,
                    "request_id": req_id,
                    "payload": {
                        "kind": "exec_finished",
                        "exit_code": 0,
                        "timed_out": false
                    }
                });
                let bytes = serde_json::to_vec(&reply).expect("encode guest reply");
                let len = u32::try_from(bytes.len()).expect("len u32");
                let _ = guest_side.write_all(&len.to_be_bytes()).await;
                let _ = guest_side.write_all(&bytes).await;
                let _ = guest_side.flush().await;
            }
        });
        Ok(worker_side)
    });

    let worker_reg = Arc::new(WorkerIngressRegistry::new());
    worker_reg.set_dormant_agent_connector(connector);
    worker_reg.register(
        "sb-e2e-bug02".to_owned(),
        SandboxIngressTarget::DormantLocal { fence_token: 7 },
    );

    let worker_tcp = TcpStream::connect(edge.tunnel_addr())
        .await
        .expect("worker connect to real edge tunnel TCP port");
    let (stop_tx, stop_rx) = watch::channel(false);
    let worker_task = tokio::spawn(serve_worker_tunnel_connection(
        worker_tcp,
        "node-e2e-bug02",
        DEFAULT_POOL_ID,
        "",
        Arc::clone(&worker_reg),
        stop_rx,
    ));

    // Wait for real worker TCP tunnel handshake to register on Edge.
    for _ in 0..50 {
        if edge.tunnel_registry().get("node-e2e-bug02").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        edge.tunnel_registry().get("node-e2e-bug02").is_some(),
        "worker tunnel must connect over TCP"
    );

    // Send a chunked Exec request whose chunk payload terminator is corrupt (`ZZ` instead of `\r\n`).
    let json_body = r#"{"program":"echo","args":[]}"#;
    let raw_http = format!(
        "POST /_mabox/agent/sb-e2e-bug02/exec HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer e2e-agent-token\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json_body}ZZ0\r\n\r\n",
        json_body.len()
    );
    let mut client = TcpStream::connect(edge.public_addr())
        .await
        .expect("connect to real edge public TCP port");
    client.write_all(raw_http.as_bytes()).await.expect("write");
    let mut resp = Vec::new();
    timeout(Duration::from_secs(5), client.read_to_end(&mut resp))
        .await
        .expect("read timeout")
        .expect("read resp");
    let resp_text = String::from_utf8_lossy(&resp);

    let _ = stop_tx.send(true);
    let _ = worker_task.await;
    edge.shutdown();

    assert!(
        resp_text.starts_with("HTTP/1.1 400 Bad Request"),
        "Bug #2: real EdgeProxyHandle must reject corrupt chunk terminator with 400, got: {resp_text}"
    );
    assert_eq!(
        agent_reached.load(Ordering::SeqCst),
        0,
        "Bug #2: corrupt chunked Exec request must NEVER reach sandbox guest agent!"
    );
}

/// Real local deployed E2E for Bug #3:
/// 1. Public TCP request with `Transfer-Encoding: notchunked` must be rejected with `400 Bad Request`.
/// 2. Real `EdgeProxyHandle` wired to `HttpControlRouteResolver` talking over TCP to a local HTTP
///    control-plane listener returning a chunked body with `ffffffffffffffff\r\n` must NOT panic
///    (`size + 2` overflow) and must return a valid HTTP 5xx error response.
#[tokio::test]
async fn e2e_bug03_edge_proxy_rejects_bad_te_and_survives_control_chunk_overflow_over_tcp() {
    let ctrl_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock control TCP listener");
    let ctrl_addr = ctrl_listener.local_addr().expect("ctrl addr");
    let ctrl_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = ctrl_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0_u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let malicious_chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffff\r\n";
                let _ = sock.write_all(malicious_chunked.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let resolver = Arc::new(
        HttpControlRouteResolver::parse(&format!("http://{ctrl_addr}"), None)
            .expect("parse control resolver"),
    );
    let edge = EdgeProxyHandle::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        EdgeProxyConfig::default(),
        resolver,
    )
    .await
    .expect("bind real EdgeProxyHandle");

    // Part A: `Transfer-Encoding: notchunked` sent to real public TCP listener must return 400.
    let mut client_a = TcpStream::connect(edge.public_addr())
        .await
        .expect("connect A");
    client_a
        .write_all(
            b"POST / HTTP/1.1\r\nHost: 3000-sb-te.preview.mabox.local\r\nTransfer-Encoding: notchunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        .await
        .expect("write A");
    let mut resp_a = Vec::new();
    timeout(Duration::from_secs(5), client_a.read_to_end(&mut resp_a))
        .await
        .expect("timeout A")
        .expect("read A");
    let text_a = String::from_utf8_lossy(&resp_a);
    assert!(
        text_a.starts_with("HTTP/1.1 400 Bad Request"),
        "Bug #3a: real EdgeProxyHandle must reject `Transfer-Encoding: notchunked` with 400, got: {text_a}"
    );

    // Part B: Route lookup hits local control TCP listener returning `ffffffffffffffff\r\n`.
    // Pre-fix `decode_http_chunked_body` panics on `size + 2`, killing the handler task with 0 bytes.
    let mut client_b = TcpStream::connect(edge.public_addr())
        .await
        .expect("connect B");
    client_b
        .write_all(
            b"GET / HTTP/1.1\r\nHost: 3000-sb-overflow.preview.mabox.local\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write B");
    let mut resp_b = Vec::new();
    timeout(Duration::from_secs(5), client_b.read_to_end(&mut resp_b))
        .await
        .expect("timeout B")
        .expect("read B");
    let text_b = String::from_utf8_lossy(&resp_b);

    edge.shutdown();
    ctrl_task.abort();

    assert!(
        text_b.starts_with("HTTP/1.1 5"),
        "Bug #3b: control-plane chunked overflow must return clean HTTP 5xx (NOT panic/EOF), got: {text_b:?}"
    );
}

/// Real local deployed E2E for Bug #15:
/// Boots a real `EgressProxyServer::spawn_tcp` + real local upstream HTTP `TcpListener` and sends:
/// 1. Chunked `POST` with `144` trailer headers (> `MAX_HEADERS = 128`) over real TCP.
/// 2. `POST` with 4096 × 1-byte secret placeholder `"P"` expanding to 16 MiB (> `MAX_BODY_BYTES = 8 MiB`).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_bug15_egress_proxy_tcp_rejects_excessive_trailers_and_secret_amplification() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream HTTP listener");
    let upstream_port = upstream_listener
        .local_addr()
        .expect("upstream addr")
        .port();
    let upstream_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0_u8; 64 * 1024];
                let mut total = 0_usize;
                let mut expected_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                let mut acc = Vec::new();
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if header_end.is_none() {
                        acc.extend_from_slice(&buf[..n]);
                        if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&acc[..pos]);
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    expected_len = v.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                    if let (Some(h), Some(cl)) = (header_end, expected_len) {
                        if total >= h + cl {
                            break;
                        }
                    } else if header_end.is_some() && expected_len.is_none() {
                        break;
                    }
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let mut dns_overrides = BTreeMap::new();
    dns_overrides.insert(
        "api.target.test".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    let mut policy = EgressProxyPolicy {
        allowed_hosts: vec!["api.target.test".to_owned()],
        allow_private_ips: true,
        allow_plaintext_secret_injection: true,
        dns_overrides,
        ..EgressProxyPolicy::default()
    };
    policy.secrets.push(ProxySecretBinding {
        env_name: "BIG_SECRET".to_owned(),
        placeholder: "P".to_owned(),
        allowed_hosts: vec!["api.target.test".to_owned()],
        secret_value: "S".repeat(4096),
    });

    let mut proxy =
        EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, None)
            .expect("spawn real EgressProxyServer");
    let proxy_addr = proxy.local_addr().expect("proxy addr");

    // Case 15a: Chunked request with 144 trailer headers (> MAX_HEADERS=128) over real TCP.
    let mut trailer_req = format!(
        "POST http://api.target.test:{upstream_port}/trailers HTTP/1.1\r\nHost: api.target.test:{upstream_port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n"
    );
    for i in 0..144 {
        let _ = write!(trailer_req, "X-T-{i}: 1\r\n");
    }
    trailer_req.push_str("\r\n");

    let mut client_a = TcpStream::connect(proxy_addr)
        .await
        .expect("connect proxy A");
    client_a
        .write_all(trailer_req.as_bytes())
        .await
        .expect("write A");
    let mut resp_a = Vec::new();
    timeout(Duration::from_secs(5), client_a.read_to_end(&mut resp_a))
        .await
        .expect("timeout A")
        .expect("read A");
    let text_a = String::from_utf8_lossy(&resp_a);
    assert!(
        !text_a.starts_with("HTTP/1.1 200"),
        "Bug #15a: real EgressProxyServer must reject >128 chunked trailers over TCP, got: {text_a}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "Bug #15a: excessive chunked trailers must never be forwarded to upstream!"
    );

    // Case 15b: 4096 repetitions of placeholder `"P"` expanding to 16 MiB (> 8 MiB MAX_BODY_BYTES).
    let amp_body = "P".repeat(4096);
    let amp_req = format!(
        "POST http://api.target.test:{upstream_port}/amp HTTP/1.1\r\nHost: api.target.test:{upstream_port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{amp_body}",
        amp_body.len()
    );
    let mut client_b = TcpStream::connect(proxy_addr)
        .await
        .expect("connect proxy B");
    client_b
        .write_all(amp_req.as_bytes())
        .await
        .expect("write B");
    let mut resp_b = Vec::new();
    timeout(Duration::from_secs(10), client_b.read_to_end(&mut resp_b))
        .await
        .expect("timeout B")
        .expect("read B");
    let text_b = String::from_utf8_lossy(&resp_b);

    proxy.shutdown();
    upstream_task.abort();

    assert!(
        !text_b.starts_with("HTTP/1.1 200"),
        "Bug #15b: real EgressProxyServer must reject 16 MiB secret-rewrite amplification over TCP, got: {text_b}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "Bug #15b: amplified 16 MiB body must never reach upstream!"
    );
}

async fn write_mux_frame(stream: &mut TcpStream, frame_type: u8, stream_id: u32, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("payload u32");
    let mut header = [0_u8; 9];
    header[0] = frame_type;
    header[1..5].copy_from_slice(&stream_id.to_be_bytes());
    header[5..9].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header).await.expect("write mux header");
    if !payload.is_empty() {
        stream.write_all(payload).await.expect("write mux payload");
    }
    stream.flush().await.expect("flush mux");
}

async fn read_mux_frame(stream: &mut TcpStream) -> Option<(u8, u32, Vec<u8>)> {
    let mut header = [0_u8; 9];
    stream.read_exact(&mut header).await.ok()?;
    let frame_type = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    let mut payload = vec![0_u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await.ok()?;
    }
    Some((frame_type, stream_id, payload))
}

/// Real local deployed E2E for Bug #32:
/// Boots a real TCP worker reverse tunnel (`serve_worker_tunnel_connection`) backed by a real
/// `WorkerIngressRegistry` and a real local TCP sandbox backend streaming 1.5 MiB.
/// Edge grants `FRAME_WINDOW_UPDATE(delta = u32::MAX)` over TCP.
/// The worker MUST clamp `send_window` to `MAX_STREAM_WINDOW` (1 MiB) instead of blasting 1.5 MiB.
#[tokio::test]
async fn e2e_bug32_worker_tcp_tunnel_clamps_window_update_to_max_stream_window() {
    const FRAME_AUTH: u8 = 1;
    const FRAME_AUTH_OK: u8 = 2;
    const FRAME_OPEN: u8 = 4;
    const FRAME_OPEN_OK: u8 = 5;
    const FRAME_DATA: u8 = 7;
    const FRAME_WINDOW_UPDATE: u8 = 8;
    const INITIAL_WIN: usize = INITIAL_STREAM_WINDOW as usize;
    const MAX_STREAM_WINDOW: usize = INITIAL_WIN * 4;
    // Upper bound across one WINDOW_UPDATE(u32::MAX) regardless of whether the initial
    // 256 KiB window drained before the WINDOW_UPDATE frame arrived (1.25 MiB).
    const MAX_TOTAL_BOUND: usize = INITIAL_WIN + MAX_STREAM_WINDOW;

    let backend_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sandbox backend");
    let backend_port = backend_listener.local_addr().expect("backend addr").port();
    let backend_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = backend_listener.accept().await {
            let chunk = vec![b'A'; 64 * 1024];
            for _ in 0..32 {
                // 32 * 64 KiB = 2.0 MiB (> INITIAL_STREAM_WINDOW + MAX_STREAM_WINDOW = 1.25 MiB)
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = sock.flush().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let edge_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind edge tunnel listener");
    let edge_addr = edge_listener.local_addr().expect("edge addr");

    let registry = Arc::new(WorkerIngressRegistry::new());
    registry.register(
        "sb-bug32".to_owned(),
        SandboxIngressTarget::DirectTcp {
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let worker_reg = Arc::clone(&registry);
    let worker_task = tokio::spawn(async move {
        let tcp = TcpStream::connect(edge_addr).await.expect("connect edge");
        let _ = serve_worker_tunnel_connection(
            tcp,
            "node-bug32",
            DEFAULT_POOL_ID,
            "",
            worker_reg,
            stop_rx,
        )
        .await;
    });

    let (mut edge_sock, _) = edge_listener.accept().await.expect("accept worker");
    let (ft, _, _) = read_mux_frame(&mut edge_sock).await.expect("read AUTH");
    assert_eq!(ft, FRAME_AUTH);
    write_mux_frame(&mut edge_sock, FRAME_AUTH_OK, 0, &[]).await;

    let open_payload = serde_json::to_vec(&serde_json::json!({
        "sandbox_id": "sb-bug32",
        "guest_port": backend_port,
    }))
    .expect("encode open");
    write_mux_frame(&mut edge_sock, FRAME_OPEN, 1, &open_payload).await;
    let (ft, sid, _) = read_mux_frame(&mut edge_sock).await.expect("read OPEN_OK");
    assert_eq!(ft, FRAME_OPEN_OK);
    assert_eq!(sid, 1);

    // Send a huge WINDOW_UPDATE(u32::MAX) immediately over TCP, then never send another update.
    write_mux_frame(
        &mut edge_sock,
        FRAME_WINDOW_UPDATE,
        1,
        &u32::MAX.to_be_bytes(),
    )
    .await;

    let mut total_data = 0_usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(
            rem.min(Duration::from_millis(120)),
            read_mux_frame(&mut edge_sock),
        )
        .await
        {
            Ok(Some((FRAME_DATA, 1, payload))) => {
                total_data += payload.len();
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }

    let _ = stop_tx.send(true);
    drop(edge_sock);
    let _ = worker_task.await;
    backend_task.abort();

    assert!(
        total_data <= MAX_TOTAL_BOUND,
        "Bug #32: worker TCP tunnel ignored MAX_STREAM_WINDOW ({MAX_STREAM_WINDOW}, max total {MAX_TOTAL_BOUND}) after WINDOW_UPDATE(u32::MAX) and blasted {total_data} bytes!"
    );
}

/// Real local deployed E2E for Bug #33 & Bug #38:
/// Over a real TCP worker reverse tunnel (`serve_worker_tunnel_connection`) backed by an unread
/// silent backend (`tokio::io::duplex(1024)` held open for 5s so OS loopback TCP buffers cannot
/// mask backpressure under Linux/llvm-cov), edge strictly exceeds the maximum possible receive
/// credit (`256 KiB initial + 256 KiB max replenishment = 512 KiB`) with 10 × 64 KiB + 6 follow-up
/// `FRAME_DATA` frames on the same stream.
/// Worker MUST immediately detach and close the stream (exactly 1 `FRAME_RST` and
/// `total_active_streams == 0` even while the silent backend stays open).
#[tokio::test]
async fn e2e_bug33_worker_tcp_tunnel_detaches_stream_on_recv_credit_violation() {
    const FRAME_AUTH: u8 = 1;
    const FRAME_AUTH_OK: u8 = 2;
    const FRAME_OPEN: u8 = 4;
    const FRAME_OPEN_OK: u8 = 5;
    const FRAME_DATA: u8 = 7;
    const FRAME_RST: u8 = 10;

    let edge_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind edge listener");
    let edge_addr = edge_listener.local_addr().expect("edge addr");

    let registry = Arc::new(WorkerIngressRegistry::new());
    // Hold the silent backend peer open for 5s without reading so max drainable buffer across
    // `mux_side (256 KiB) + backend (1 KiB)` is bounded at 257 KiB on every OS regardless of
    // kernel TCP socket buffer auto-tuning.
    let connector: DormantAgentConnector = Arc::new(move |_sb, _ft| {
        let (worker_side, silent_peer) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let _keep_open = silent_peer;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        Ok(worker_side)
    });
    registry.set_dormant_agent_connector(connector);
    registry.register(
        "sb-bug33".to_owned(),
        SandboxIngressTarget::DormantLocal { fence_token: 9 },
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let worker_reg = Arc::clone(&registry);
    let worker_task = tokio::spawn(async move {
        let tcp = TcpStream::connect(edge_addr).await.expect("connect edge");
        let _ = serve_worker_tunnel_connection(
            tcp,
            "node-bug33",
            DEFAULT_POOL_ID,
            "",
            worker_reg,
            stop_rx,
        )
        .await;
    });

    let (mut edge_sock, _) = edge_listener.accept().await.expect("accept worker");
    let (ft, _, _) = read_mux_frame(&mut edge_sock).await.expect("read AUTH");
    assert_eq!(ft, FRAME_AUTH);
    write_mux_frame(&mut edge_sock, FRAME_AUTH_OK, 0, &[]).await;

    let open_payload = serde_json::to_vec(&serde_json::json!({
        "sandbox_id": "sb-bug33",
        "guest_port": 0,
        "fence_token": 9,
    }))
    .expect("encode open");
    write_mux_frame(&mut edge_sock, FRAME_OPEN, 7, &open_payload).await;
    let (ft, sid, _) = read_mux_frame(&mut edge_sock).await.expect("read OPEN_OK");
    assert_eq!(ft, FRAME_OPEN_OK);
    assert_eq!(sid, 7);

    // Exceed INITIAL_STREAM_WINDOW plus any buffered OS socket replenishments before the
    // stalled backend blocks, then send follow-up frames to assert single-RST enforcement.
    let block = vec![b'X'; 64 * 1024];
    let overflow_blocks =
        (mabox_proxy::ingress_tunnel::INITIAL_STREAM_WINDOW as usize / block.len()) * 2 + 4;
    for _ in 0..overflow_blocks {
        write_mux_frame(&mut edge_sock, FRAME_DATA, 7, &block).await;
    }
    for _ in 0..6 {
        write_mux_frame(&mut edge_sock, FRAME_DATA, 7, b"overflow").await;
    }

    let mut rst_count = 0_usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(
            rem.min(Duration::from_millis(150)),
            read_mux_frame(&mut edge_sock),
        )
        .await
        {
            Ok(Some((FRAME_RST, 7, _))) => rst_count += 1,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }

    // Give the aborted worker splice task a short window under slow CI/llvm-cov to drop its guard.
    for _ in 0..30 {
        if registry.total_active_streams() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let active_after = registry.total_active_streams();
    let _ = stop_tx.send(true);
    drop(edge_sock);
    let _ = worker_task.await;

    assert_eq!(
        rst_count, 1,
        "Bug #33: worker TCP tunnel amplified recv-credit violation into {rst_count} FRAME_RSTs (expected exactly 1)!"
    );
    assert_eq!(
        active_after, 0,
        "Bug #33/#38: worker TCP tunnel leaked {active_after} active stream(s) after recv-credit violation!"
    );
}
