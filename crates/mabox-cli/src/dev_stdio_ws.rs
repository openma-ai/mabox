//! Local `mabox dev` WebSocket bridge for `GET /_mabox/agent/{sandbox}/stdio`.
//!
//! Brings ADR-010 local-dev parity to `mabox acp`, `mabox stdio`, and
//! `mabox git attach <mr>` by serving the exact same RFC 6455 binary 3-pipe
//! framing (`mabox_core::stdio::StdioFrame`) over `mabox-guest-agent`
//! `Payload::InteractiveStart` as cloud `mabox-edge-proxy`, on fresh,
//! keep-alive, and TLS connections alike via `hyper` HTTP/1.1 upgrades.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::io;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use mabox_control::http_server::BoxedAsyncStream;
use mabox_control::http_server::{ControlServer, InterceptDecision, InterceptedRequest};
use mabox_core::SandboxId;
use mabox_node::NodeShard;
#[cfg(unix)]
use mabox_node::worker_shard_index;
#[cfg(unix)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(unix)]
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
#[cfg(unix)]
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
#[cfg(unix)]
const WS_AGENT_SUBPROTOCOL_PREFIX: &str = "mabox.auth.";

#[cfg(unix)]
static LOCAL_STDIO_REQ_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct ParsedStdioQuery {
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
}

fn json_error_decision(status: u16, message: &str) -> InterceptDecision {
    InterceptDecision::Respond {
        status,
        content_type: "application/json",
        body: serde_json::json!({ "error": message })
            .to_string()
            .into_bytes(),
    }
}

/// Intercepts `/_mabox/agent/{sandbox}/stdio` requests on `mabox dev` (both
/// fresh and keep-alive HTTP/1.1 connections) and upgrades them cleanly to the
/// 3-pipe binary WebSocket bridge. All non-agent requests pass straight through
/// to `ControlServer`.
#[allow(clippy::too_many_lines)]
fn parse_tail_bytes_query(query: &str) -> u32 {
    query
        .split('&')
        .find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == "tail").then(|| v.parse::<u32>().ok()).flatten()
        })
        .unwrap_or(65_536)
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn intercept_local_agent_stdio(
    req: InterceptedRequest,
    server: Arc<ControlServer>,
    shards: Arc<Vec<NodeShard>>,
) -> InterceptDecision {
    if !req.path.starts_with("/_mabox/agent/") {
        return InterceptDecision::PassThrough;
    }
    if req.method != "GET" {
        return json_error_decision(405, "expected GET for /_mabox/agent/<sandbox>/stdio");
    }
    let Some((sandbox_id, action)) = parse_local_agent_route(&req.path) else {
        return json_error_decision(400, "invalid /_mabox/agent/<sandbox>/<action> route");
    };
    if action == "logs" {
        let Ok(sb_id) = SandboxId::new(sandbox_id.clone()) else {
            return json_error_decision(400, "invalid sandbox id");
        };
        let tail_bytes = parse_tail_bytes_query(&req.query);
        let shard = &shards[mabox_node::worker_shard_index(&sandbox_id, shards.len())];
        let guard = shard.lock().await;
        return match guard
            .agent()
            .runtime()
            .get_service_process_status(&sb_id, tail_bytes)
        {
            Ok(status) => {
                let logs_utf8 = String::from_utf8_lossy(&status.recent_logs).into_owned();
                let payload = serde_json::json!({
                    "sandbox": sandbox_id,
                    "state": format!("{:?}", status.state),
                    "pid": status.pid,
                    "exit_code": status.exit_code,
                    "oom_killed": status.oom_killed,
                    "logs": logs_utf8,
                });
                InterceptDecision::Respond {
                    status: 200,
                    content_type: "application/json",
                    body: payload.to_string().into_bytes(),
                }
            }
            Err(err) => json_error_decision(404, &err.to_string()),
        };
    }
    if action != "stdio" {
        return json_error_decision(
            404,
            "local mabox dev embeds /_mabox/agent/<sandbox>/{stdio,logs}",
        );
    }

    let mut is_ws_upgrade = false;
    let mut has_conn_upgrade = false;
    let mut ws_key: Option<&str> = None;
    let mut ws_protocols: Option<&str> = None;
    let mut tenant_header: Option<&str> = None;
    for (name, val) in &req.headers {
        match name.as_str() {
            "upgrade" => {
                if val.eq_ignore_ascii_case("websocket") {
                    is_ws_upgrade = true;
                }
            }
            "connection" => {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_conn_upgrade = true;
                }
            }
            "sec-websocket-key" if !val.trim().is_empty() => {
                ws_key = Some(val.trim());
            }
            "sec-websocket-protocol" if !val.trim().is_empty() => {
                ws_protocols = Some(val.trim());
            }
            "x-mabox-tenant" if !val.trim().is_empty() => {
                tenant_header = Some(val.trim());
            }
            _ => {}
        }
    }

    if !is_ws_upgrade || !has_conn_upgrade {
        return json_error_decision(
            426,
            "/_mabox/agent/<sandbox>/stdio requires Upgrade: websocket",
        );
    }
    let Some(ws_key) = ws_key else {
        return json_error_decision(400, "missing Sec-WebSocket-Key header");
    };

    let params = match parse_stdio_query(&req.query) {
        Ok(p) => p,
        Err(msg) => return json_error_decision(400, &msg),
    };

    let sb_id = match SandboxId::new(sandbox_id.clone()) {
        Ok(id) => id,
        Err(err) => return json_error_decision(400, &err.to_string()),
    };

    let tenant = tenant_header.unwrap_or("default");
    match server.get_sandbox_typed(tenant, &sandbox_id).await {
        Ok(record) => {
            if record.observed != mabox_core::SandboxState::Running {
                return json_error_decision(
                    409,
                    &format!(
                        "sandbox {sandbox_id} must be Running for /_mabox/agent/stdio (observed={:?})",
                        record.observed
                    ),
                );
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let status = if msg.to_ascii_lowercase().contains("not found") {
                404
            } else {
                500
            };
            return json_error_decision(status, &msg);
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (shards, sb_id, params, ws_key, ws_protocols);
        json_error_decision(
            501,
            "local /_mabox/agent/<sandbox>/stdio requires a Unix Virtio-VSOCK runtime",
        )
    }

    #[cfg(unix)]
    {
        let (vsock_path, pipe_spec) = {
            let shard = &shards[worker_shard_index(&sandbox_id, shards.len())];
            let mut guard = shard.lock().await;
            let _ = guard.agent_mut().runtime_mut().ensure_slot_resident(&sb_id);
            let vsock = guard.agent().runtime().sandbox_vsock_path(&sb_id);
            let pipe = if vsock.is_none() {
                guard.agent().runtime().local_pipe_exec_spec(
                    &sb_id,
                    &params.program,
                    &params.args,
                    params.cwd.as_deref(),
                    &params.env,
                )
            } else {
                None
            };
            (vsock, pipe)
        };

        let accept = compute_ws_accept(ws_key);
        let mut response_headers = vec![
            ("upgrade".to_owned(), "websocket".to_owned()),
            ("connection".to_owned(), "Upgrade".to_owned()),
            ("sec-websocket-accept".to_owned(), accept),
            ("x-mabox-data-plane".to_owned(), "local-dev".to_owned()),
        ];
        if let Some(proto) = select_safe_ws_subprotocol(ws_protocols) {
            response_headers.push(("sec-websocket-protocol".to_owned(), proto));
        }

        if let Some(vsock_path) = vsock_path {
            let (guest, request_id) =
                match start_guest_interactive_over_vsock(&vsock_path, params).await {
                    Ok(v) => v,
                    Err(msg) => return json_error_decision(502, &msg),
                };

            return InterceptDecision::Upgrade {
                response_headers,
                on_upgraded: Box::new(move |ws_stream: BoxedAsyncStream| {
                    Box::pin(bridge_upgraded_ws_and_guest(ws_stream, guest, request_id))
                }),
            };
        }

        let Some(pipe_spec) = pipe_spec else {
            return json_error_decision(
                501,
                &format!(
                    "sandbox {sandbox_id} runtime backend does not support interactive 3-pipe stdio"
                ),
            );
        };

        let mut cmd = tokio::process::Command::new(&pipe_spec.program);
        cmd.args(&pipe_spec.args)
            .envs(&pipe_spec.env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                return json_error_decision(
                    502,
                    &format!(
                        "failed to spawn local stdio pipe command {}: {err}",
                        pipe_spec.program
                    ),
                );
            }
        };

        InterceptDecision::Upgrade {
            response_headers,
            on_upgraded: Box::new(move |ws_stream: BoxedAsyncStream| {
                Box::pin(bridge_upgraded_ws_and_child_process(ws_stream, child))
            }),
        }
    }
}

#[cfg(unix)]
async fn start_guest_interactive_over_vsock(
    vsock_path: &std::path::Path,
    params: ParsedStdioQuery,
) -> Result<(tokio::net::UnixStream, u64), String> {
    use mabox_protocol::{CURRENT_VERSION, Frame, GUEST_AGENT_VSOCK_PORT, Payload};

    let mut guest = tokio::net::UnixStream::connect(vsock_path)
        .await
        .map_err(|err| format!("failed connecting to vsock {}: {err}", vsock_path.display()))?;

    let connect_cmd = format!("CONNECT {GUEST_AGENT_VSOCK_PORT}\n");
    guest
        .write_all(connect_cmd.as_bytes())
        .await
        .map_err(|err| format!("vsock CONNECT write failed: {err}"))?;
    guest
        .flush()
        .await
        .map_err(|err| format!("vsock CONNECT flush failed: {err}"))?;

    let hs_line = read_line_capped(&mut guest, 256)
        .await
        .map_err(|err| format!("vsock CONNECT handshake read failed: {err}"))?;
    if !hs_line.starts_with("OK ") {
        return Err(format!("vsock CONNECT rejected: {}", hs_line.trim()));
    }

    let request_id = LOCAL_STDIO_REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let start_frame = Frame {
        version: CURRENT_VERSION,
        request_id,
        payload: Payload::InteractiveStart {
            program: params.program,
            args: params.args,
            cwd: params.cwd,
            env: params.env,
        },
    };
    write_guest_frame(&mut guest, &start_frame)
        .await
        .map_err(|err| format!("failed to start guest stdio session: {err}"))?;

    match read_guest_frame(&mut guest).await {
        Ok(Frame {
            payload: Payload::Accepted,
            ..
        }) => Ok((guest, request_id)),
        Ok(Frame {
            payload: Payload::Error { code, message },
            ..
        }) => Err(format!(
            "guest InteractiveStart rejected ({code}): {message}"
        )),
        Ok(_) => Err("unexpected guest-agent reply to InteractiveStart".to_owned()),
        Err(err) => Err(format!("guest InteractiveStart read error: {err}")),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn bridge_upgraded_ws_and_guest<C, G>(client: C, guest: G, request_id: u64)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use mabox_core::stdio::{StdioFrame, decode_stdio_frame, encode_stdio_frame};
    use mabox_protocol::{CURRENT_VERSION, Frame, OutputStream, Payload};
    use tokio::sync::mpsc;

    enum WsOutbound {
        Data { opcode: u8, payload: Vec<u8> },
        Pong(Vec<u8>),
        Close { code: u16, reason: String },
    }

    let (mut ws_read, mut ws_write) = tokio::io::split(client);
    let (mut guest_read, mut guest_write) = tokio::io::split(guest);
    let (ws_tx, mut ws_rx) = mpsc::channel::<WsOutbound>(64);

    let ws_writer_task = tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            let res = match msg {
                WsOutbound::Data { opcode, payload } => {
                    write_ws_server_frame(&mut ws_write, opcode, &payload).await
                }
                WsOutbound::Pong(payload) => {
                    write_ws_server_frame(&mut ws_write, 0xA, &payload).await
                }
                WsOutbound::Close { code, reason } => {
                    let trimmed = &reason.as_bytes()[..reason.len().min(123)];
                    let mut close_payload = Vec::with_capacity(2 + trimmed.len());
                    close_payload.extend_from_slice(&code.to_be_bytes());
                    close_payload.extend_from_slice(trimmed);
                    let _ = write_ws_server_frame(&mut ws_write, 0x8, &close_payload).await;
                    break;
                }
            };
            if res.is_err() {
                break;
            }
        }
        let _ = ws_write.shutdown().await;
    });

    let ws_tx_ctrl = ws_tx.clone();
    let client_to_guest = tokio::spawn(async move {
        while let Ok(Some((opcode, payload))) = read_ws_client_message(&mut ws_read).await {
            match opcode {
                0x2 => {
                    let Ok(frame) = decode_stdio_frame(&payload) else {
                        continue;
                    };
                    let guest_payload = match frame {
                        StdioFrame::Stdin(data) => Payload::InteractiveInput { data },
                        StdioFrame::StdinEof => Payload::InteractiveEof,
                        _ => continue,
                    };
                    let msg = Frame {
                        version: CURRENT_VERSION,
                        request_id,
                        payload: guest_payload,
                    };
                    if write_guest_frame(&mut guest_write, &msg).await.is_err() {
                        break;
                    }
                }
                0x9 => {
                    let _ = ws_tx_ctrl.send(WsOutbound::Pong(payload)).await;
                }
                0x8 => {
                    let _ = write_guest_frame(
                        &mut guest_write,
                        &Frame {
                            version: CURRENT_VERSION,
                            request_id,
                            payload: Payload::InteractiveEof,
                        },
                    )
                    .await;
                    break;
                }
                _ => {}
            }
        }
        let _ = write_guest_frame(
            &mut guest_write,
            &Frame {
                version: CURRENT_VERSION,
                request_id,
                payload: Payload::InteractiveEof,
            },
        )
        .await;
        let _ = guest_write.shutdown().await;
    });

    while let Ok(frame) = read_guest_frame(&mut guest_read).await {
        match frame.payload {
            Payload::ExecOutput { stream, data } => {
                let stdio = match stream {
                    OutputStream::Stdout => StdioFrame::Stdout(data),
                    OutputStream::Stderr => StdioFrame::Stderr(data),
                };
                if ws_tx
                    .send(WsOutbound::Data {
                        opcode: 0x2,
                        payload: encode_stdio_frame(&stdio),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Payload::ExecFinished { exit_code, .. } => {
                let _ = ws_tx
                    .send(WsOutbound::Data {
                        opcode: 0x2,
                        payload: encode_stdio_frame(&StdioFrame::Exit(exit_code)),
                    })
                    .await;
                let _ = ws_tx
                    .send(WsOutbound::Close {
                        code: 1000,
                        reason: String::new(),
                    })
                    .await;
                break;
            }
            Payload::Error { code, message } => {
                let _ = ws_tx
                    .send(WsOutbound::Close {
                        code: 1011,
                        reason: format!("{code}: {message}"),
                    })
                    .await;
                break;
            }
            _ => {}
        }
    }

    drop(ws_tx);
    client_to_guest.abort();
    let _ = ws_writer_task.await;
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn bridge_upgraded_ws_and_child_process<C>(client: C, mut child: tokio::process::Child)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use mabox_core::stdio::{StdioFrame, decode_stdio_frame, encode_stdio_frame};
    use tokio::sync::mpsc;

    enum WsOutbound {
        Data { opcode: u8, payload: Vec<u8> },
        Pong(Vec<u8>),
        Close { code: u16, reason: String },
    }

    let (mut ws_read, mut ws_write) = tokio::io::split(client);
    let (ws_tx, mut ws_rx) = mpsc::channel::<WsOutbound>(64);

    let ws_writer_task = tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            let res = match msg {
                WsOutbound::Data { opcode, payload } => {
                    write_ws_server_frame(&mut ws_write, opcode, &payload).await
                }
                WsOutbound::Pong(payload) => {
                    write_ws_server_frame(&mut ws_write, 0xA, &payload).await
                }
                WsOutbound::Close { code, reason } => {
                    let trimmed = &reason.as_bytes()[..reason.len().min(123)];
                    let mut close_payload = Vec::with_capacity(2 + trimmed.len());
                    close_payload.extend_from_slice(&code.to_be_bytes());
                    close_payload.extend_from_slice(trimmed);
                    let _ = write_ws_server_frame(&mut ws_write, 0x8, &close_payload).await;
                    break;
                }
            };
            if res.is_err() {
                break;
            }
        }
        let _ = ws_write.shutdown().await;
    });

    let mut child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let ws_tx_ctrl = ws_tx.clone();
    let client_to_child = tokio::spawn(async move {
        while let Ok(Some((opcode, payload))) = read_ws_client_message(&mut ws_read).await {
            match opcode {
                0x2 => {
                    let Ok(frame) = decode_stdio_frame(&payload) else {
                        continue;
                    };
                    match frame {
                        StdioFrame::Stdin(data) => {
                            if let Some(stdin) = child_stdin.as_mut()
                                && stdin.write_all(&data).await.is_err()
                            {
                                child_stdin = None;
                            }
                        }
                        StdioFrame::StdinEof => {
                            child_stdin = None;
                        }
                        _ => {}
                    }
                }
                0x9 => {
                    let _ = ws_tx_ctrl.send(WsOutbound::Pong(payload)).await;
                }
                0x8 => {
                    child_stdin = None;
                    break;
                }
                _ => {}
            }
        }
        drop(child_stdin);
    });

    let ws_tx_out = ws_tx.clone();
    let stdout_task = tokio::spawn(async move {
        if let Some(mut out) = child_stdout {
            let mut buf = vec![0_u8; 32 * 1024];
            loop {
                match out.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let encoded = encode_stdio_frame(&StdioFrame::Stdout(buf[..n].to_vec()));
                        if ws_tx_out
                            .send(WsOutbound::Data {
                                opcode: 0x2,
                                payload: encoded,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    let ws_tx_err = ws_tx.clone();
    let stderr_task = tokio::spawn(async move {
        if let Some(mut err_pipe) = child_stderr {
            let mut buf = vec![0_u8; 32 * 1024];
            loop {
                match err_pipe.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let encoded = encode_stdio_frame(&StdioFrame::Stderr(buf[..n].to_vec()));
                        if ws_tx_err
                            .send(WsOutbound::Data {
                                opcode: 0x2,
                                payload: encoded,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    let exit_code = match child.wait().await {
        Ok(status) => status.code().unwrap_or(1),
        Err(_) => 1,
    };
    let _ = stdout_task.await;
    let _ = stderr_task.await;

    let _ = ws_tx
        .send(WsOutbound::Data {
            opcode: 0x2,
            payload: encode_stdio_frame(&StdioFrame::Exit(exit_code)),
        })
        .await;
    let _ = ws_tx
        .send(WsOutbound::Close {
            code: 1000,
            reason: String::new(),
        })
        .await;

    drop(ws_tx);
    client_to_child.abort();
    let _ = ws_writer_task.await;
}

fn parse_local_agent_route(path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix("/_mabox/agent/")?;
    let (sandbox, action) = rest.split_once('/')?;
    if sandbox.is_empty()
        || action.is_empty()
        || action.contains('/')
        || sandbox == "."
        || sandbox == ".."
        || sandbox.contains('\\')
        || sandbox.contains('%')
        || sandbox.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
    {
        return None;
    }
    Some((sandbox.to_owned(), action.to_owned()))
}

fn parse_stdio_query(query: &str) -> Result<ParsedStdioQuery, String> {
    let mut program: Option<String> = None;
    let mut args = Vec::new();
    let mut cwd = None;
    let mut env = BTreeMap::new();

    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k {
            "program" => {
                if !val.is_empty() {
                    program = Some(val);
                }
            }
            "arg" => args.push(val),
            "cwd" => {
                if !val.is_empty() {
                    cwd = Some(val);
                }
            }
            "env" => {
                if let Some((ek, ev)) = val.split_once('=')
                    && !ek.is_empty()
                {
                    env.insert(ek.to_owned(), ev.to_owned());
                }
            }
            _ => {}
        }
    }

    let Some(program) = program else {
        return Err("missing required query parameter `program`".to_owned());
    };
    Ok(ParsedStdioQuery {
        program,
        args,
        cwd,
        env,
    })
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(unix)]
fn select_safe_ws_subprotocol(header: Option<&str>) -> Option<String> {
    let raw = header?;
    for proto in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !proto.starts_with(WS_AGENT_SUBPROTOCOL_PREFIX)
            && !proto
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
        {
            return Some(proto.to_owned());
        }
    }
    None
}

#[cfg(unix)]
async fn read_line_capped<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<String> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0_u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before newline",
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake line too long",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

#[cfg(unix)]
async fn write_guest_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &mabox_protocol::Frame,
) -> io::Result<()> {
    let body = serde_json::to_vec(frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "guest frame too large"))?;
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&body);
    writer.write_all(&buf).await?;
    writer.flush().await
}

#[cfg(unix)]
async fn read_guest_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<mabox_protocol::Frame> {
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > mabox_protocol::MAX_FRAME_BYTES as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("guest frame length {len} exceeds maximum"),
        ));
    }
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).await?;
    serde_json::from_slice(&body)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

#[cfg(unix)]
async fn read_ws_client_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut combined_opcode = None;
    let mut combined_payload = Vec::new();
    loop {
        let mut hdr = [0_u8; 2];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && combined_opcode.is_none() => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;
        let len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0_u8; 2];
                reader.read_exact(&mut ext).await?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0_u8; 8];
                reader.read_exact(&mut ext).await?;
                let raw = u64::from_be_bytes(ext);
                usize::try_from(raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ws frame too big"))?
            }
            _ => unreachable!(),
        };
        if combined_payload.len().saturating_add(len) > MAX_WS_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ws frame exceeds limit",
            ));
        }
        let mask = if masked {
            let mut m = [0_u8; 4];
            reader.read_exact(&mut m).await?;
            Some(m)
        } else {
            None
        };
        let mut chunk = vec![0_u8; len];
        if len > 0 {
            reader.read_exact(&mut chunk).await?;
        }
        if let Some(m) = mask {
            for (idx, b) in chunk.iter_mut().enumerate() {
                *b ^= m[idx & 3];
            }
        }
        if opcode >= 0x8 {
            return Ok(Some((opcode, chunk)));
        }
        if combined_opcode.is_none() {
            combined_opcode = Some(opcode);
        }
        combined_payload.extend_from_slice(&chunk);
        if fin {
            return Ok(Some((combined_opcode.unwrap_or(opcode), combined_payload)));
        }
    }
}

#[cfg(unix)]
async fn write_ws_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(payload.len() as u8);
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        out.push(0x7E);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(0x7F);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    writer.write_all(&out).await?;
    writer.flush().await
}

/// Computes RFC 6455 `Sec-WebSocket-Accept = base64(SHA-1(key + GUID))`.
#[cfg(unix)]
fn compute_ws_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    crate::base64_encode(&digest)
}

/// Minimal FIPS 180-4 SHA-1 used solely for the RFC 6455 WebSocket handshake.
#[cfg(unix)]
#[allow(clippy::many_single_char_names)]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use mabox_core::stdio::{StdioFrame, decode_stdio_frame, encode_stdio_frame};
    use mabox_protocol::{CURRENT_VERSION, Frame, OutputStream, Payload};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream, UnixListener};

    use super::{
        ParsedStdioQuery, bridge_upgraded_ws_and_guest, compute_ws_accept, parse_local_agent_route,
        parse_stdio_query, read_guest_frame, read_line_capped, read_ws_client_message,
        start_guest_interactive_over_vsock, write_guest_frame,
    };

    #[test]
    fn rfc6455_websocket_accept_matches_spec_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn parses_agent_stdio_route_and_rejects_traversal() {
        assert_eq!(
            parse_local_agent_route("/_mabox/agent/sb-123/stdio"),
            Some(("sb-123".to_owned(), "stdio".to_owned()))
        );
        assert_eq!(parse_local_agent_route("/_mabox/agent/../stdio"), None);
        assert_eq!(parse_local_agent_route("/_mabox/agent/sb%2F1/stdio"), None);
    }

    #[test]
    fn parses_stdio_query_params() {
        let q = parse_stdio_query("program=sh&arg=-lc&arg=echo+hi&cwd=%2Fworkspace&env=FOO%3Dbar")
            .expect("valid query");
        assert_eq!(q.program, "sh");
        assert_eq!(q.args, vec!["-lc", "echo hi"]);
        assert_eq!(q.cwd.as_deref(), Some("/workspace"));
        assert_eq!(q.env.get("FOO").map(String::as_str), Some("bar"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn local_ws_stdio_bridges_three_pipes_over_unix_vsock() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let sock_path = std::env::temp_dir().join(format!(
            "mabox-stdio-ws-test-{}-{nanos}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let unix_listener = UnixListener::bind(&sock_path).expect("bind unix vsock");

        let guest_task = tokio::spawn(async move {
            let (mut stream, _) = unix_listener.accept().await.expect("accept vsock");
            let line = read_line_capped(&mut stream, 128)
                .await
                .expect("read CONNECT");
            assert_eq!(line, "CONNECT 1024");
            stream.write_all(b"OK 1024\n").await.expect("write OK");
            stream.flush().await.expect("flush OK");

            let start = read_guest_frame(&mut stream)
                .await
                .expect("read InteractiveStart");
            let req_id = start.request_id;
            match start.payload {
                Payload::InteractiveStart { program, args, .. } => {
                    assert_eq!(program, "sh");
                    assert_eq!(args, vec!["-lc", "cat"]);
                }
                other => panic!("expected InteractiveStart, got {other:?}"),
            }
            write_guest_frame(
                &mut stream,
                &Frame {
                    version: CURRENT_VERSION,
                    request_id: req_id,
                    payload: Payload::Accepted,
                },
            )
            .await
            .expect("write Accepted");

            let mut received = Vec::new();
            loop {
                let frame = read_guest_frame(&mut stream).await.expect("read input");
                match frame.payload {
                    Payload::InteractiveInput { data } => {
                        received.extend_from_slice(&data);
                    }
                    Payload::InteractiveEof => break,
                    other => panic!("unexpected guest frame {other:?}"),
                }
            }
            write_guest_frame(
                &mut stream,
                &Frame {
                    version: CURRENT_VERSION,
                    request_id: req_id,
                    payload: Payload::ExecOutput {
                        stream: OutputStream::Stdout,
                        data: [b"pong:".as_slice(), &received].concat(),
                    },
                },
            )
            .await
            .expect("write stdout");
            write_guest_frame(
                &mut stream,
                &Frame {
                    version: CURRENT_VERSION,
                    request_id: req_id,
                    payload: Payload::ExecOutput {
                        stream: OutputStream::Stderr,
                        data: b"err-line\n".to_vec(),
                    },
                },
            )
            .await
            .expect("write stderr");
            write_guest_frame(
                &mut stream,
                &Frame {
                    version: CURRENT_VERSION,
                    request_id: req_id,
                    payload: Payload::ExecFinished {
                        exit_code: 0,
                        oom_killed: false,
                    },
                },
            )
            .await
            .expect("write ExecFinished");
        });

        let (guest, req_id) = start_guest_interactive_over_vsock(
            &sock_path,
            ParsedStdioQuery {
                program: "sh".to_owned(),
                args: vec!["-lc".to_owned(), "cat".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env: BTreeMap::new(),
            },
        )
        .await
        .expect("start guest over vsock");

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let addr = tcp_listener.local_addr().expect("local addr");
        let bridge_task = tokio::spawn(async move {
            let (server_stream, _) = tcp_listener.accept().await.expect("accept tcp");
            bridge_upgraded_ws_and_guest(server_stream, guest, req_id).await;
        });

        let mut client = TcpStream::connect(addr).await.expect("connect tcp");
        let send_masked = |payload: &[u8]| {
            let mask = [0x11_u8, 0x22, 0x33, 0x44];
            let mut frame = vec![0x82_u8, 0x80 | u8::try_from(payload.len()).expect("short")];
            frame.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                frame.push(b ^ mask[i & 3]);
            }
            frame
        };
        client
            .write_all(&send_masked(&encode_stdio_frame(&StdioFrame::Stdin(
                b"hello-acp\n".to_vec(),
            ))))
            .await
            .expect("send stdin");
        client
            .write_all(&send_masked(&encode_stdio_frame(&StdioFrame::StdinEof)))
            .await
            .expect("send eof");
        client.flush().await.expect("flush client");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        while let Ok(Some((opcode, payload))) = read_ws_client_message(&mut client).await {
            if opcode == 0x8 {
                break;
            }
            if opcode == 0x2 {
                match decode_stdio_frame(&payload).expect("decode stdio") {
                    StdioFrame::Stdout(b) => stdout.extend_from_slice(&b),
                    StdioFrame::Stderr(b) => stderr.extend_from_slice(&b),
                    StdioFrame::Exit(code) => exit_code = Some(code),
                    _ => {}
                }
            }
        }
        assert_eq!(stdout, b"pong:hello-acp\n");
        assert_eq!(stderr, b"err-line\n");
        assert_eq!(exit_code, Some(0));

        guest_task.await.expect("guest task");
        bridge_task.await.expect("bridge task");
        let _ = std::fs::remove_file(&sock_path);
    }

    fn make_masked_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x55_u8, 0x66, 0x77, 0x88];
        let mut frame = vec![
            0x80 | (opcode & 0x0F),
            0x80 | u8::try_from(payload.len()).expect("short"),
        ];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        frame
    }

    #[tokio::test]
    async fn local_ws_stdio_bridges_three_pipes_over_child_process() {
        use std::time::Duration;

        // `cat` blocks until stdin reaches EOF, verifying both Stdin forwarding and StdinEof.
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args([
            "-c",
            "body=$(cat); printf 'out:%s\\n' \"$body\"; printf 'err:%s\\n' \"$body\" >&2; exit 7",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
        let child = cmd.spawn().expect("spawn sh");

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let addr = tcp_listener.local_addr().expect("local addr");
        let bridge_task = tokio::spawn(async move {
            let (server_stream, _) = tcp_listener.accept().await.expect("accept tcp");
            super::bridge_upgraded_ws_and_child_process(server_stream, child).await;
        });

        let mut client = TcpStream::connect(addr).await.expect("connect tcp");

        // 1. Ping (0x9) must produce a matching Pong (0xA) while child waits on stdin.
        client
            .write_all(&make_masked_ws_frame(0x9, b"hb-42"))
            .await
            .expect("send ping");
        client.flush().await.expect("flush ping");
        let pong =
            tokio::time::timeout(Duration::from_secs(2), read_ws_client_message(&mut client)).await;
        let Ok(Ok(Some((pong_op, pong_payload)))) = pong else {
            bridge_task.abort();
            panic!("expected Pong response to Ping frame within timeout: {pong:?}");
        };
        assert_eq!(pong_op, 0xA, "expected Pong opcode 0xA");
        assert_eq!(pong_payload, b"hb-42");

        // 2. Binary Stdin + StdinEof (without closing TCP) must feed child and close its stdin.
        client
            .write_all(&make_masked_ws_frame(
                0x2,
                &encode_stdio_frame(&StdioFrame::Stdin(b"container-pipe".to_vec())),
            ))
            .await
            .expect("send stdin");
        client
            .write_all(&make_masked_ws_frame(
                0x2,
                &encode_stdio_frame(&StdioFrame::StdinEof),
            ))
            .await
            .expect("send eof");
        client.flush().await.expect("flush client");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        let read_res = tokio::time::timeout(Duration::from_secs(3), async {
            while let Ok(Some((opcode, payload))) = read_ws_client_message(&mut client).await {
                if opcode == 0x8 {
                    break;
                }
                if opcode == 0x2 {
                    match decode_stdio_frame(&payload).expect("decode stdio") {
                        StdioFrame::Stdout(b) => stdout.extend_from_slice(&b),
                        StdioFrame::Stderr(b) => stderr.extend_from_slice(&b),
                        StdioFrame::Exit(code) => exit_code = Some(code),
                        _ => {}
                    }
                }
            }
        })
        .await;
        if read_res.is_err() {
            bridge_task.abort();
            panic!("timed out waiting for bridged child stdio output and exit");
        }
        assert_eq!(stdout, b"out:container-pipe\n");
        assert_eq!(stderr, b"err:container-pipe\n");
        assert_eq!(exit_code, Some(7));

        tokio::time::timeout(Duration::from_secs(3), bridge_task)
            .await
            .expect("bridge task must finish promptly")
            .expect("bridge task");
    }

    #[tokio::test]
    async fn local_ws_stdio_child_process_closes_stdin_on_ws_close_frame() {
        use std::time::Duration;

        // `cat` stays alive until WS Close (0x8) closes child stdin without closing TCP.
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", "cat >/dev/null; exit 0"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn().expect("spawn sh");

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let addr = tcp_listener.local_addr().expect("local addr");
        let bridge_task = tokio::spawn(async move {
            let (server_stream, _) = tcp_listener.accept().await.expect("accept tcp");
            super::bridge_upgraded_ws_and_child_process(server_stream, child).await;
        });

        let mut client = TcpStream::connect(addr).await.expect("connect tcp");
        client
            .write_all(&make_masked_ws_frame(0x8, &1000_u16.to_be_bytes()))
            .await
            .expect("send ws close");
        client.flush().await.expect("flush ws close");

        let mut exit_code = None;
        let read_res = tokio::time::timeout(Duration::from_secs(3), async {
            while let Ok(Some((opcode, payload))) = read_ws_client_message(&mut client).await {
                if opcode == 0x8 {
                    break;
                }
                if opcode == 0x2
                    && let Ok(StdioFrame::Exit(code)) = decode_stdio_frame(&payload)
                {
                    exit_code = Some(code);
                }
            }
        })
        .await;
        if read_res.is_err() {
            bridge_task.abort();
            panic!("WS Close frame (0x8) must close child stdin and finish bridge");
        }
        assert_eq!(exit_code, Some(0));

        tokio::time::timeout(Duration::from_secs(3), bridge_task)
            .await
            .expect("bridge task must finish promptly after WS Close")
            .expect("bridge task");
    }

    #[tokio::test]
    async fn intercept_local_agent_logs_route_and_tail_query() {
        use std::sync::Arc;

        use mabox_control::http_server::{ControlServer, InterceptDecision, InterceptedRequest};
        use mabox_node::NodeShard;

        assert_eq!(super::parse_tail_bytes_query(""), 65_536);
        assert_eq!(super::parse_tail_bytes_query("foo=1&tail=4096"), 4096);
        assert_eq!(super::parse_tail_bytes_query("other=128"), 65_536);

        let repo: Arc<dyn mabox_control::ControlRepository> = Arc::new(
            mabox_control::ControlStoreRepository::spawn(
                "memory",
                mabox_control::MemoryStore::default(),
            )
            .expect("memory repo"),
        );
        let server =
            Arc::new(ControlServer::from_repository(repo).expect("in-memory control server"));
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(tokio::sync::Mutex::new(
            mabox_node::LoopbackNode::new(mabox_node::NodeAgent::new(
                mabox_node::ManagedRuntime::InMemory(Box::default()),
            )),
        ))]);

        let pass = super::intercept_local_agent_stdio(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/v1/healthz".to_owned(),
                query: String::new(),
                headers: Vec::new(),
            },
            Arc::clone(&server),
            Arc::clone(&shards),
        )
        .await;
        assert!(matches!(pass, InterceptDecision::PassThrough));

        let logs = super::intercept_local_agent_stdio(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/_mabox/agent/sb-test/logs".to_owned(),
                query: "tail=256".to_owned(),
                headers: Vec::new(),
            },
            Arc::clone(&server),
            Arc::clone(&shards),
        )
        .await;
        match logs {
            InterceptDecision::Respond { status, body, .. } => {
                assert_eq!(status, 404);
                let text = String::from_utf8_lossy(&body);
                assert!(
                    text.contains("Firecracker or Apple VZ"),
                    "expected service-status unsupported error, got: {text}"
                );
            }
            _ => panic!("expected Respond 404 for logs on InMemory"),
        }

        let unknown = super::intercept_local_agent_stdio(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/_mabox/agent/sb-test/unknown".to_owned(),
                query: String::new(),
                headers: Vec::new(),
            },
            server,
            shards,
        )
        .await;
        match unknown {
            InterceptDecision::Respond { status, body, .. } => {
                assert_eq!(status, 404);
                let text = String::from_utf8_lossy(&body);
                assert!(text.contains("{stdio,logs}"), "unexpected body: {text}");
            }
            _ => panic!("expected Respond 404 for unknown action"),
        }
    }
}
