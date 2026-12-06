//! Zero-DB, lock-free Edge Data-Plane Guest-Agent RPC and Interactive PTY WebSocket bridge.
//!
//! Routes authenticated `/_mabox/agent/{sandbox}/*` requests directly from
//! `mabox-edge-proxy` over `MaboxMux` (`GUEST_AGENT_MUX_PORT = 0`) into the
//! sandbox's `mabox-guest-agent` (`virtio-vsock` port 1024) with **zero
//! control-plane database writes**:
//!
//! - `POST /_mabox/agent/{sandbox}/exec` — blocking JSON command execution
//! - `POST /_mabox/agent/{sandbox}/exec/stream` — real-time chunked `application/x-ndjson`
//!   streaming matching `@mabox/sdk`'s `ExecStreamEvent` wire format
//! - `POST /_mabox/agent/{sandbox}/fs/read` — native guest `ReadFile` RPC
//! - `POST /_mabox/agent/{sandbox}/fs/write` — native guest `WriteFile` RPC
//! - `POST /_mabox/agent/{sandbox}/fs/stat` — native guest `StatPath` RPC
//! - `POST /_mabox/agent/{sandbox}/fs/list` — native guest `ListDir` RPC
//! - `GET  /_mabox/agent/{sandbox}/pty` — RFC 6455 WebSocket full-duplex
//!   interactive terminal bridged to `InteractiveStart` / `InteractiveInput` /
//!   `InteractiveEof` / `ExecOutput` / `ExecFinished`
//! - `GET  /_mabox/agent/{sandbox}/stdio` — RFC 6455 WebSocket 8-bit clean
//!   3-pipe bridge (`0x00` stdin, `0x01` stdout, `0x02` stderr, `0x03` stdin EOF,
//!   `0x04` exit i32 BE, `0x05` error) for ACP/MCP/LSP servers (ADR-020)
//!
//! # Security Isolation
//!
//! Untrusted browser preview cookies (`mabox_preview`) and `?mabox_token=` query
//! parameters are **never** accepted on `/_mabox/agent/*`. Callers must present
//! either the control API bearer token (`EdgeProxyConfig::control_api_token`) or
//! an HMAC-signed token with `scope == "agent"` (strictly rejecting `scope == "preview"`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use mabox_core::stdio::{StdioFrame, decode_stdio_frame, encode_stdio_frame};
use openssl::memcmp;
use openssl::sha::sha1;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::edge_proxy::{
    EdgeProxyState, is_valid_sandbox_id, open_agent_stream_with_reroute, send_json_response,
    send_simple_response, unix_now_s,
};
use crate::preview_token::{PreviewTokenError, verify_agent_token};

const GUEST_PROTOCOL_MIN_VERSION: u16 = 1;
const GUEST_PROTOCOL_VERSION: u16 = 1;
const GUEST_PROTOCOL_MAX_VERSION: u16 = 2;
const MAX_GUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_AGENT_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_AGENT_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(300);
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_AGENT_SUBPROTOCOL_PREFIX: &str = "mabox-agent-token.";

static NEXT_AGENT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn next_request_id() -> u64 {
    NEXT_AGENT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AgentAction {
    Exec,
    ExecStream,
    ExecSignal,
    ExecProcesses,
    FsRead,
    FsWrite,
    FsStat,
    FsList,
    ArchiveDownload { query: String },
    ArchiveUpload { query: String },
    Pty { query: String },
    Stdio { query: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedAgentRoute {
    sandbox_id: String,
    action: AgentAction,
}

fn parse_agent_route(method: &str, raw_path: &str) -> Option<ParsedAgentRoute> {
    let rest = raw_path.strip_prefix("/_mabox/agent/")?;
    let (path_only, query) = match rest.split_once('?') {
        Some((p, q)) => (p, q),
        None => (rest, ""),
    };
    let (sandbox, tail) = path_only.split_once('/')?;
    if !is_valid_sandbox_id(sandbox) {
        return None;
    }
    let action = match (method, tail) {
        ("POST", "exec") => AgentAction::Exec,
        ("POST", "exec/stream") => AgentAction::ExecStream,
        ("POST", "exec/signal") => AgentAction::ExecSignal,
        ("GET", "exec/processes") => AgentAction::ExecProcesses,
        ("POST", "fs/read") => AgentAction::FsRead,
        ("POST", "fs/write") => AgentAction::FsWrite,
        ("POST", "fs/stat") => AgentAction::FsStat,
        ("POST", "fs/list") => AgentAction::FsList,
        ("GET", "archive") => AgentAction::ArchiveDownload {
            query: query.to_owned(),
        },
        ("PUT", "archive") => AgentAction::ArchiveUpload {
            query: query.to_owned(),
        },
        ("GET", "pty") => AgentAction::Pty {
            query: query.to_owned(),
        },
        ("GET", "stdio") => AgentAction::Stdio {
            query: query.to_owned(),
        },
        _ => return None,
    };
    Some(ParsedAgentRoute {
        sandbox_id: sandbox.to_owned(),
        action,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GuestFrame {
    version: u16,
    request_id: u64,
    payload: GuestPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GuestDirEntry {
    name: String,
    is_dir: bool,
    is_file: bool,
    size_bytes: u64,
    mode: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GuestOutputStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum GuestPayload {
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
    },
    SignalExec {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_request_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
        signal: String,
    },
    ExecSignaled {
        delivered: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    ListProcesses,
    ProcessList {
        processes: Vec<serde_json::Value>,
    },
    ArchiveDownload {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    ArchiveUploadStart {
        dest_dir: String,
        #[serde(default)]
        create_parents: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    ArchiveChunk {
        data: Vec<u8>,
    },
    ArchiveUploadEnd,
    ArchiveFinished {
        total_bytes: u64,
        entries: u64,
    },
    InteractiveStart {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    InteractiveInput {
        data: Vec<u8>,
    },
    InteractiveEof,
    Accepted,
    ExecOutput {
        stream: GuestOutputStream,
        data: Vec<u8>,
    },
    ExecFinished {
        exit_code: i32,
    },
    Error {
        code: String,
        message: String,
    },
    ReadFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    FileData {
        data: Vec<u8>,
        truncated: bool,
    },
    WriteFile {
        path: String,
        data: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
    },
    FileWritten {
        bytes: u64,
    },
    StatPath {
        path: String,
    },
    PathStat {
        exists: bool,
        is_dir: bool,
        is_file: bool,
        size_bytes: u64,
        mode: u32,
    },
    ListDir {
        path: String,
    },
    DirEntries {
        entries: Vec<GuestDirEntry>,
    },
}

#[derive(Deserialize)]
struct ExecHttpRequest {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    request_id: Option<u64>,
    #[serde(default)]
    exec_id: Option<String>,
}

#[derive(Deserialize)]
struct ExecSignalHttpRequest {
    #[serde(default)]
    request_id: Option<u64>,
    #[serde(default)]
    exec_id: Option<String>,
    #[serde(default)]
    signal: Option<String>,
}

#[derive(Deserialize)]
struct FsReadHttpRequest {
    path: String,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct FsWriteHttpRequest {
    path: String,
    #[serde(default)]
    data: Option<Vec<u8>>,
    #[serde(default)]
    data_base64: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    mode: Option<u32>,
    #[serde(default)]
    create_parents: bool,
}

#[derive(Deserialize)]
struct FsPathHttpRequest {
    path: String,
}

/// Request headers relevant to `/_mabox/agent/*` auth, framing, and WebSocket upgrade.
pub(crate) struct AgentRequestHeaders {
    pub auth_bearer: Option<String>,
    pub agent_token_header: Option<String>,
    pub content_length: Option<usize>,
    pub is_chunked: bool,
    pub is_websocket_upgrade: bool,
    pub ws_key: Option<String>,
    pub ws_protocols: Option<String>,
}

/// Dispatches an HTTP/WebSocket request targeting `/_mabox/agent/{sandbox}/*`.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_agent_request(
    mut client: TcpStream,
    method: &str,
    path: &str,
    headers: AgentRequestHeaders,
    leftover: Vec<u8>,
    state: Arc<EdgeProxyState>,
) {
    let Some(route) = parse_agent_route(method, path) else {
        let _ = send_simple_response(
            &mut client,
            404,
            "Not Found",
            "unknown edge agent route (expected /_mabox/agent/<sandbox>/{exec,exec/stream,fs/read,fs/write,fs/stat,fs/list,pty,stdio})",
        )
        .await;
        return;
    };

    let is_ws = matches!(
        route.action,
        AgentAction::Pty { .. } | AgentAction::Stdio { .. }
    );
    let ws_subprotocol_token = if is_ws {
        extract_ws_agent_subprotocol(headers.ws_protocols.as_deref())
    } else {
        None
    };

    // Strict auth isolation: NEVER consult Cookie (`mabox_preview`) or `?mabox_token=`.
    let candidate_token = headers
        .auth_bearer
        .as_deref()
        .or(headers.agent_token_header.as_deref())
        .or_else(|| ws_subprotocol_token.as_ref().map(|(_, tok)| tok.as_str()));

    let expected_tenant =
        match verify_agent_request_auth(&state, &route.sandbox_id, candidate_token) {
            Ok(tenant) => tenant,
            Err((status, reason, msg)) => {
                state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
                let _ = send_simple_response(&mut client, status, reason, msg).await;
                return;
            }
        };

    match route.action {
        AgentAction::Pty { query } => {
            if !headers.is_websocket_upgrade {
                let _ = send_simple_response(
                    &mut client,
                    426,
                    "Upgrade Required",
                    "/_mabox/agent/<sandbox>/pty requires Upgrade: websocket",
                )
                .await;
                return;
            }
            let Some(ws_key) = headers.ws_key.as_deref().filter(|k| !k.is_empty()) else {
                let _ = send_simple_response(
                    &mut client,
                    400,
                    "Bad Request",
                    "missing Sec-WebSocket-Key header",
                )
                .await;
                return;
            };
            // Never reflect `mabox-agent-token.<secret>` back in `Sec-WebSocket-Protocol`.
            let selected_subprotocol = select_safe_ws_subprotocol(headers.ws_protocols.as_deref());
            handle_pty_websocket(
                client,
                &state,
                &route.sandbox_id,
                expected_tenant.as_deref(),
                &query,
                ws_key,
                selected_subprotocol.as_deref(),
                leftover,
            )
            .await;
        }
        AgentAction::Stdio { query } => {
            if !headers.is_websocket_upgrade {
                let _ = send_simple_response(
                    &mut client,
                    426,
                    "Upgrade Required",
                    "/_mabox/agent/<sandbox>/stdio requires Upgrade: websocket",
                )
                .await;
                return;
            }
            let Some(ws_key) = headers.ws_key.as_deref().filter(|k| !k.is_empty()) else {
                let _ = send_simple_response(
                    &mut client,
                    400,
                    "Bad Request",
                    "missing Sec-WebSocket-Key header",
                )
                .await;
                return;
            };
            let selected_subprotocol = select_safe_ws_subprotocol(headers.ws_protocols.as_deref());
            handle_stdio_websocket(
                client,
                &state,
                &route.sandbox_id,
                expected_tenant.as_deref(),
                &query,
                ws_key,
                selected_subprotocol.as_deref(),
                leftover,
            )
            .await;
        }
        action => {
            let body = match read_http_body(
                &mut client,
                leftover,
                headers.content_length,
                headers.is_chunked,
            )
            .await
            {
                Ok(b) => b,
                Err((status, reason, msg)) => {
                    let _ = send_simple_response(&mut client, status, reason, &msg).await;
                    return;
                }
            };
            match action {
                AgentAction::Exec => {
                    handle_agent_exec(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                        false,
                    )
                    .await;
                }
                AgentAction::ExecStream => {
                    handle_agent_exec(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                        true,
                    )
                    .await;
                }
                AgentAction::ExecSignal => {
                    handle_agent_exec_signal(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::ExecProcesses => {
                    handle_agent_exec_processes(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                    )
                    .await;
                }
                AgentAction::FsRead => {
                    handle_agent_fs_read(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::FsWrite => {
                    handle_agent_fs_write(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::FsStat => {
                    handle_agent_fs_stat(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::FsList => {
                    handle_agent_fs_list(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::ArchiveDownload { query } => {
                    handle_agent_archive_download(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &query,
                    )
                    .await;
                }
                AgentAction::ArchiveUpload { query } => {
                    handle_agent_archive_upload(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &query,
                        &body,
                    )
                    .await;
                }
                AgentAction::Pty { .. } | AgentAction::Stdio { .. } => {}
            }
        }
    }
}

fn verify_agent_request_auth(
    state: &EdgeProxyState,
    sandbox_id: &str,
    candidate: Option<&str>,
) -> Result<Option<String>, (u16, &'static str, &'static str)> {
    let has_api_token = state
        .config
        .control_api_token
        .as_deref()
        .is_some_and(|v| !v.is_empty());
    let has_signing_secret = state
        .config
        .preview_signing_secret
        .as_deref()
        .is_some_and(|v| !v.is_empty());

    // Fail-closed: refuse agent RPCs when neither auth mechanism is configured.
    if !has_api_token && !has_signing_secret {
        return Err((
            401,
            "Unauthorized",
            "edge agent data-plane requires control_api_token or preview_signing_secret",
        ));
    }

    let Some(token) = candidate.map(str::trim).filter(|t| !t.is_empty()) else {
        return Err((
            401,
            "Unauthorized",
            "missing Authorization: Bearer or X-Mabox-Agent-Token",
        ));
    };

    if let Some(expected_api) = state
        .config
        .control_api_token
        .as_deref()
        .filter(|v| !v.is_empty())
        && constant_time_str_eq(token, expected_api)
    {
        return Ok(None);
    }

    if let Some(secret) = state
        .config
        .preview_signing_secret
        .as_deref()
        .filter(|v| !v.is_empty())
    {
        match verify_agent_token(
            secret,
            token,
            sandbox_id,
            Some(state.config.pool.as_str()),
            unix_now_s(),
        ) {
            Ok(claims) => return Ok(Some(claims.tenant)),
            Err(PreviewTokenError::Expired) => {
                return Err((403, "Forbidden", "agent token expired"));
            }
            Err(PreviewTokenError::ScopeMismatch) => {
                return Err((
                    403,
                    "Forbidden",
                    "preview token is not authorized for agent data-plane endpoints",
                ));
            }
            Err(_) => {}
        }
    }

    Err((403, "Forbidden", "invalid or unauthorized agent token"))
}

fn extract_ws_agent_subprotocol(header: Option<&str>) -> Option<(String, String)> {
    let raw = header?;
    for item in raw.split(',') {
        let trimmed = item.trim();
        if let Some(tok) = trimmed.strip_prefix(WS_AGENT_SUBPROTOCOL_PREFIX)
            && !tok.is_empty()
            && !tok
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
        {
            return Some((trimmed.to_owned(), tok.to_owned()));
        }
    }
    None
}

fn select_safe_ws_subprotocol(header: Option<&str>) -> Option<String> {
    let raw = header?;
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed.starts_with(WS_AGENT_SUBPROTOCOL_PREFIX) {
            continue;
        }
        if trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn append_capped(dst: &mut Vec<u8>, chunk: &[u8], cap: usize) -> bool {
    let remaining = cap.saturating_sub(dst.len());
    if remaining == 0 {
        return !chunk.is_empty();
    }
    if chunk.len() <= remaining {
        dst.extend_from_slice(chunk);
        false
    } else {
        dst.extend_from_slice(&chunk[..remaining]);
        true
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_agent_exec(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
    stream_ndjson: bool,
) {
    let req: ExecHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid exec JSON body: {err}"),
            )
            .await;
            return;
        }
    };
    if req.program.trim().is_empty() {
        let _ = send_simple_response(client, 400, "Bad Request", "program must not be empty").await;
        return;
    }

    let mut mux = match open_agent_stream_with_reroute(state, sandbox_id, expected_tenant).await {
        Ok(s) => s,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };

    state.stats.agent_exec_total.fetch_add(1, Ordering::Relaxed);
    let request_id = req.request_id.unwrap_or_else(next_request_id);
    let frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id,
        payload: GuestPayload::Exec {
            program: req.program,
            args: req.args,
            cwd: req.cwd,
            env: req.env,
            timeout_ms: req.timeout_ms,
            exec_id: req.exec_id,
        },
    };
    if let Err(err) = write_guest_frame(&mut mux, &frame).await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write guest exec frame failed: {err}"),
        )
        .await;
        return;
    }

    if stream_ndjson {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n";
        if client.write_all(head).await.is_err() || client.flush().await.is_err() {
            return;
        }
        loop {
            let incoming = match read_guest_frame(&mut mux).await {
                Ok(f) => f,
                Err(err) => {
                    let line = serde_json::json!({
                        "kind": "error",
                        "error": format!("guest stream read failed: {err}"),
                    })
                    .to_string();
                    let _ = write_http_chunk(client, &format!("{line}\n")).await;
                    break;
                }
            };
            match incoming.payload {
                GuestPayload::Accepted => {
                    let line = serde_json::json!({
                        "kind": "accepted",
                        "request_id": request_id,
                    })
                    .to_string();
                    if write_http_chunk(client, &format!("{line}\n"))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                GuestPayload::ExecOutput { stream, data } => {
                    let kind = match stream {
                        GuestOutputStream::Stdout => "stdout",
                        GuestOutputStream::Stderr => "stderr",
                    };
                    let line = serde_json::json!({
                        "kind": kind,
                        "data": data,
                    })
                    .to_string();
                    if write_http_chunk(client, &format!("{line}\n"))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                GuestPayload::ExecFinished { exit_code } => {
                    let line = serde_json::json!({
                        "kind": "finished",
                        "exit_code": exit_code,
                    })
                    .to_string();
                    let _ = write_http_chunk(client, &format!("{line}\n")).await;
                    break;
                }
                GuestPayload::Error { code, message } => {
                    let line = serde_json::json!({
                        "kind": "error",
                        "code": code,
                        "error": message,
                    })
                    .to_string();
                    let _ = write_http_chunk(client, &format!("{line}\n")).await;
                    break;
                }
                _ => {}
            }
        }
        let _ = client.write_all(b"0\r\n\r\n").await;
        let _ = client.flush().await;
        return;
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut error_msg: Option<String> = None;

    let exit_code = loop {
        let incoming = match read_guest_frame(&mut mux).await {
            Ok(f) => f,
            Err(err) => {
                let _ = send_simple_response(
                    client,
                    502,
                    "Bad Gateway",
                    &format!("read guest exec response failed: {err}"),
                )
                .await;
                return;
            }
        };
        match incoming.payload {
            GuestPayload::ExecOutput { stream, data } => match stream {
                GuestOutputStream::Stdout => {
                    if append_capped(&mut stdout, &data, MAX_AGENT_EXEC_OUTPUT_BYTES) {
                        stdout_truncated = true;
                    }
                }
                GuestOutputStream::Stderr => {
                    if append_capped(&mut stderr, &data, MAX_AGENT_EXEC_OUTPUT_BYTES) {
                        stderr_truncated = true;
                    }
                }
            },
            GuestPayload::ExecFinished { exit_code: code } => break code,
            GuestPayload::Error { code, message } => {
                error_msg = Some(format!("{code}: {message}"));
                break -1;
            }
            _ => {}
        }
    };

    let resp_json = serde_json::json!({
        "sandbox": sandbox_id,
        "request_id": request_id,
        "data_plane": "edge_direct",
        "stdout": stdout,
        "stderr": stderr,
        "stdout_text": String::from_utf8_lossy(&stdout),
        "stderr_text": String::from_utf8_lossy(&stderr),
        "truncated": stdout_truncated || stderr_truncated,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "exit_code": exit_code,
        "error": error_msg,
    })
    .to_string();
    let _ = send_edge_agent_json(client, 200, "OK", &resp_json).await;
}

async fn handle_agent_fs_read(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsReadHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/read JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc(
        state,
        sandbox_id,
        expected_tenant,
        GuestPayload::ReadFile {
            path: req.path,
            max_bytes: req.max_bytes,
        },
    )
    .await
    {
        Ok(p) => p,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
    match reply {
        GuestPayload::FileData { data, truncated } => {
            let json = serde_json::json!({
                "data": data,
                "data_base64": base64_std_encode(&data),
                "text": String::from_utf8_lossy(&data),
                "truncated": truncated,
            })
            .to_string();
            let _ = send_edge_agent_json(client, 200, "OK", &json).await;
        }
        GuestPayload::Error { code, message } => {
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, 400, "Bad Request", &json).await;
        }
        _ => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for ReadFile",
            )
            .await;
        }
    }
}

async fn handle_agent_fs_write(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsWriteHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/write JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let data = if let Some(raw) = req.data {
        raw
    } else if let Some(b64) = req.data_base64 {
        let Some(decoded) = base64_std_decode(&b64) else {
            let _ =
                send_simple_response(client, 400, "Bad Request", "invalid base64 in data_base64")
                    .await;
            return;
        };
        decoded
    } else if let Some(text) = req.content {
        text.into_bytes()
    } else {
        Vec::new()
    };

    let reply = match execute_single_guest_rpc(
        state,
        sandbox_id,
        expected_tenant,
        GuestPayload::WriteFile {
            path: req.path,
            data,
            mode: req.mode,
            create_parents: req.create_parents,
        },
    )
    .await
    {
        Ok(p) => p,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
    match reply {
        GuestPayload::FileWritten { bytes } => {
            let json = serde_json::json!({ "bytes": bytes }).to_string();
            let _ = send_edge_agent_json(client, 200, "OK", &json).await;
        }
        GuestPayload::Error { code, message } => {
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, 400, "Bad Request", &json).await;
        }
        _ => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for WriteFile",
            )
            .await;
        }
    }
}

async fn handle_agent_fs_stat(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsPathHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/stat JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc(
        state,
        sandbox_id,
        expected_tenant,
        GuestPayload::StatPath { path: req.path },
    )
    .await
    {
        Ok(p) => p,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
    match reply {
        GuestPayload::PathStat {
            exists,
            is_dir,
            is_file,
            size_bytes,
            mode,
        } => {
            let json = serde_json::json!({
                "exists": exists,
                "is_dir": is_dir,
                "is_file": is_file,
                "size_bytes": size_bytes,
                "mode": mode,
            })
            .to_string();
            let _ = send_edge_agent_json(client, 200, "OK", &json).await;
        }
        GuestPayload::Error { code, message } => {
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, 400, "Bad Request", &json).await;
        }
        _ => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for StatPath",
            )
            .await;
        }
    }
}

async fn handle_agent_fs_list(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsPathHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/list JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc(
        state,
        sandbox_id,
        expected_tenant,
        GuestPayload::ListDir { path: req.path },
    )
    .await
    {
        Ok(p) => p,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
    match reply {
        GuestPayload::DirEntries { entries } => {
            let json = serde_json::json!({ "entries": entries }).to_string();
            let _ = send_edge_agent_json(client, 200, "OK", &json).await;
        }
        GuestPayload::Error { code, message } => {
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, 400, "Bad Request", &json).await;
        }
        _ => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for ListDir",
            )
            .await;
        }
    }
}

async fn execute_single_guest_rpc(
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    payload: GuestPayload,
) -> Result<GuestPayload, (u16, &'static str, String)> {
    let mut mux = open_agent_stream_with_reroute(state, sandbox_id, expected_tenant).await?;
    let frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id: next_request_id(),
        payload,
    };
    write_guest_frame(&mut mux, &frame)
        .await
        .map_err(|err| (502, "Bad Gateway", format!("write guest RPC failed: {err}")))?;
    let response = read_guest_frame(&mut mux)
        .await
        .map_err(|err| (502, "Bad Gateway", format!("read guest RPC failed: {err}")))?;
    Ok(response.payload)
}

fn normalize_edge_signal_name(raw: Option<&str>) -> Result<(&'static str, &'static str), String> {
    let val = raw.unwrap_or("SIGTERM").trim().to_ascii_uppercase();
    let trimmed = val.strip_prefix("SIG").unwrap_or(&val);
    match trimmed {
        "INT" | "INTERRUPT" | "2" => Ok(("INTERRUPT", "SIGINT")),
        "TERM" | "TERMINATE" | "15" | "" => Ok(("TERMINATE", "SIGTERM")),
        "KILL" | "9" => Ok(("KILL", "SIGKILL")),
        "HUP" | "HANGUP" | "1" => Ok(("HANGUP", "SIGHUP")),
        "QUIT" | "3" => Ok(("QUIT", "SIGQUIT")),
        "USR1" | "10" => Ok(("USR1", "SIGUSR1")),
        "USR2" | "12" => Ok(("USR2", "SIGUSR2")),
        other => Err(format!("unsupported signal {other:?}")),
    }
}

async fn handle_agent_exec_signal(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: ExecSignalHttpRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ExecSignalHttpRequest {
            request_id: None,
            exec_id: None,
            signal: None,
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                let _ = send_simple_response(
                    client,
                    400,
                    "Bad Request",
                    &format!("invalid exec/signal JSON: {err}"),
                )
                .await;
                return;
            }
        }
    };
    let (wire_sig, posix_name) = match normalize_edge_signal_name(req.signal.as_deref()) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = send_simple_response(client, 400, "Bad Request", &err).await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc(
        state,
        sandbox_id,
        expected_tenant,
        GuestPayload::SignalExec {
            target_request_id: req.request_id,
            exec_id: req.exec_id,
            signal: wire_sig.to_owned(),
        },
    )
    .await
    {
        Ok(p) => p,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    match reply {
        GuestPayload::ExecSignaled { delivered, pid } => {
            let json = serde_json::json!({
                "delivered": delivered,
                "pid": pid,
                "signal": posix_name,
            })
            .to_string();
            let _ = send_edge_agent_json(client, 200, "OK", &json).await;
        }
        GuestPayload::Error { code, message } => {
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, 400, "Bad Request", &json).await;
        }
        _ => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for SignalExec",
            )
            .await;
        }
    }
}

async fn handle_agent_exec_processes(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
) {
    let reply = match execute_single_guest_rpc(
        state,
        sandbox_id,
        expected_tenant,
        GuestPayload::ListProcesses,
    )
    .await
    {
        Ok(p) => p,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    match reply {
        GuestPayload::ProcessList { processes } => {
            let json = serde_json::json!({ "processes": processes }).to_string();
            let _ = send_edge_agent_json(client, 200, "OK", &json).await;
        }
        GuestPayload::Error { code, message } => {
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, 400, "Bad Request", &json).await;
        }
        _ => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for ListProcesses",
            )
            .await;
        }
    }
}

fn query_param_decoded(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

async fn handle_agent_archive_download(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
) {
    let Some(path) = query_param_decoded(query, "path").filter(|p| p.starts_with('/')) else {
        let _ = send_simple_response(
            client,
            400,
            "Bad Request",
            "missing or invalid absolute query parameter `path`",
        )
        .await;
        return;
    };
    let max_bytes = query_param_decoded(query, "max_bytes").and_then(|v| v.parse::<u64>().ok());
    let mut mux = match open_agent_stream_with_reroute(state, sandbox_id, expected_tenant).await {
        Ok(s) => s,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    let request_id = next_request_id();
    let frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id,
        payload: GuestPayload::ArchiveDownload { path, max_bytes },
    };
    if let Err(err) = write_guest_frame(&mut mux, &frame).await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write archive download frame failed: {err}"),
        )
        .await;
        return;
    }

    let mut headers_sent = false;
    loop {
        let incoming = match read_guest_frame(&mut mux).await {
            Ok(f) => f,
            Err(err) => {
                if !headers_sent {
                    let _ = send_simple_response(
                        client,
                        502,
                        "Bad Gateway",
                        &format!("read archive download frame failed: {err}"),
                    )
                    .await;
                }
                break;
            }
        };
        match incoming.payload {
            GuestPayload::ArchiveChunk { data } => {
                if !headers_sent {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n";
                    if client.write_all(head).await.is_err() || client.flush().await.is_err() {
                        return;
                    }
                    headers_sent = true;
                }
                if !data.is_empty() && write_http_chunk_bytes(client, &data).await.is_err() {
                    return;
                }
            }
            GuestPayload::ArchiveFinished { .. } => {
                if !headers_sent {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n";
                    let _ = client.write_all(head).await;
                    headers_sent = true;
                }
                break;
            }
            GuestPayload::Error { code, message } => {
                if !headers_sent {
                    let json = serde_json::json!({ "code": code, "error": message }).to_string();
                    let _ = send_json_response(client, 400, "Bad Request", &json).await;
                }
                return;
            }
            _ => {}
        }
    }
    if headers_sent {
        let _ = client.write_all(b"0\r\n\r\n").await;
        let _ = client.flush().await;
    }
}

async fn write_http_chunk_bytes(client: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    let header = format!("{:x}\r\n", bytes.len());
    client.write_all(header.as_bytes()).await?;
    client.write_all(bytes).await?;
    client.write_all(b"\r\n").await?;
    client.flush().await
}

#[allow(clippy::too_many_lines)]
async fn handle_agent_archive_upload(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
    body: &[u8],
) {
    let Some(dest_dir) = query_param_decoded(query, "path").filter(|p| p.starts_with('/')) else {
        let _ = send_simple_response(
            client,
            400,
            "Bad Request",
            "missing or invalid absolute query parameter `path`",
        )
        .await;
        return;
    };
    let create_parents = query_param_decoded(query, "create_parents")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let max_bytes = query_param_decoded(query, "max_bytes").and_then(|v| v.parse::<u64>().ok());

    let mut mux = match open_agent_stream_with_reroute(state, sandbox_id, expected_tenant).await {
        Ok(s) => s,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(client, status, reason, &msg).await;
            return;
        }
    };
    let request_id = next_request_id();
    let start_frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id,
        payload: GuestPayload::ArchiveUploadStart {
            dest_dir,
            create_parents,
            max_bytes,
        },
    };
    if let Err(err) = write_guest_frame(&mut mux, &start_frame).await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write archive upload start failed: {err}"),
        )
        .await;
        return;
    }
    for chunk in body.chunks(64 * 1024) {
        let chunk_frame = GuestFrame {
            version: GUEST_PROTOCOL_VERSION,
            request_id,
            payload: GuestPayload::ArchiveChunk {
                data: chunk.to_vec(),
            },
        };
        if let Err(err) = write_guest_frame(&mut mux, &chunk_frame).await {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                &format!("write archive upload chunk failed: {err}"),
            )
            .await;
            return;
        }
    }
    if let Err(err) = write_guest_frame(
        &mut mux,
        &GuestFrame {
            version: GUEST_PROTOCOL_VERSION,
            request_id,
            payload: GuestPayload::ArchiveUploadEnd,
        },
    )
    .await
    {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write archive upload end failed: {err}"),
        )
        .await;
        return;
    }
    match read_guest_frame(&mut mux).await {
        Ok(resp) => match resp.payload {
            GuestPayload::ArchiveFinished {
                total_bytes,
                entries,
            } => {
                let json = serde_json::json!({
                    "total_bytes": total_bytes,
                    "entries": entries,
                })
                .to_string();
                let _ = send_edge_agent_json(client, 200, "OK", &json).await;
            }
            GuestPayload::Error { code, message } => {
                let json = serde_json::json!({ "code": code, "error": message }).to_string();
                let _ = send_json_response(client, 400, "Bad Request", &json).await;
            }
            _ => {
                let _ = send_simple_response(
                    client,
                    502,
                    "Bad Gateway",
                    "unexpected guest-agent reply for ArchiveUpload",
                )
                .await;
            }
        },
        Err(err) => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                &format!("read archive upload reply failed: {err}"),
            )
            .await;
        }
    }
}

struct PtyQueryParams {
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    text_mode: bool,
}

fn parse_pty_query(query: &str) -> PtyQueryParams {
    let mut program = "/bin/sh".to_owned();
    let mut args = Vec::new();
    let mut cwd = None;
    let mut text_mode = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k {
            "program" if !val.is_empty() => program = val,
            "arg" => args.push(val),
            "cwd" if !val.is_empty() => cwd = Some(val),
            "mode" if val.eq_ignore_ascii_case("text") => text_mode = true,
            _ => {}
        }
    }
    PtyQueryParams {
        program,
        args,
        cwd,
        text_mode,
    }
}

struct StdioQueryParams {
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
}

fn parse_stdio_query(query: &str) -> Result<StdioQueryParams, String> {
    let mut program = String::new();
    let mut args = Vec::new();
    let mut cwd = None;
    let mut env = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k {
            "program" if !val.is_empty() => program = val,
            "arg" => args.push(val),
            "cwd" if !val.is_empty() => cwd = Some(val),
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
    if program.trim().is_empty() {
        return Err("missing required query parameter `program` for /stdio".to_owned());
    }
    Ok(StdioQueryParams {
        program,
        args,
        cwd,
        env,
    })
}

enum WsOutbound {
    Data { opcode: u8, payload: Vec<u8> },
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_pty_websocket(
    mut client: TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
    ws_key: &str,
    selected_subprotocol: Option<&str>,
    leftover: Vec<u8>,
) {
    let params = parse_pty_query(query);
    let mut mux = match open_agent_stream_with_reroute(state, sandbox_id, expected_tenant).await {
        Ok(s) => s,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(&mut client, status, reason, &msg).await;
            return;
        }
    };

    let request_id = next_request_id();
    let start_frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id,
        payload: GuestPayload::InteractiveStart {
            program: params.program,
            args: params.args,
            cwd: params.cwd,
            env: BTreeMap::new(),
        },
    };
    if let Err(err) = write_guest_frame(&mut mux, &start_frame).await {
        let _ = send_simple_response(
            &mut client,
            502,
            "Bad Gateway",
            &format!("failed to start interactive session: {err}"),
        )
        .await;
        return;
    }

    match read_guest_frame(&mut mux).await {
        Ok(GuestFrame {
            payload: GuestPayload::Accepted,
            ..
        }) => {}
        Ok(GuestFrame {
            payload: GuestPayload::Error { code, message },
            ..
        }) => {
            let _ = send_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("interactive start rejected ({code}): {message}"),
            )
            .await;
            return;
        }
        Ok(_) => {
            let _ = send_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for InteractiveStart",
            )
            .await;
            return;
        }
        Err(err) => {
            let _ = send_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("interactive start read error: {err}"),
            )
            .await;
            return;
        }
    }

    let accept = compute_ws_accept(ws_key);
    let mut upgrade_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nX-Mabox-Data-Plane: edge-direct\r\n"
    );
    if let Some(proto) = selected_subprotocol
        && !proto.starts_with(WS_AGENT_SUBPROTOCOL_PREFIX)
        && !proto
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
    {
        let _ = write!(upgrade_resp, "Sec-WebSocket-Protocol: {proto}\r\n");
    }
    upgrade_resp.push_str("\r\n");
    if client.write_all(upgrade_resp.as_bytes()).await.is_err() || client.flush().await.is_err() {
        return;
    }

    state.stats.agent_pty_total.fetch_add(1, Ordering::Relaxed);
    state
        .stats
        .websocket_upgrades
        .fetch_add(1, Ordering::Relaxed);

    let (ws_read_raw, mut ws_write) = tokio::io::split(client);
    let (mut guest_read, mut guest_write) = tokio::io::split(mux);
    let (ws_tx, mut ws_rx) = mpsc::channel::<WsOutbound>(64);

    // Single writer task owns ws_write (zero locks!).
    let ws_writer_task = tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            let res = match msg {
                WsOutbound::Data { opcode, payload } => {
                    write_ws_frame(&mut ws_write, opcode, &payload).await
                }
                WsOutbound::Pong(payload) => write_ws_frame(&mut ws_write, 0xA, &payload).await,
                WsOutbound::Close { code, reason } => {
                    let mut close_payload = Vec::with_capacity(2 + reason.len().min(123));
                    close_payload.extend_from_slice(&code.to_be_bytes());
                    close_payload.extend_from_slice(&reason.as_bytes()[..reason.len().min(123)]);
                    let _ = write_ws_frame(&mut ws_write, 0x8, &close_payload).await;
                    break;
                }
            };
            if res.is_err() {
                break;
            }
        }
        let _ = ws_write.shutdown().await;
    });

    // WS client -> Guest InteractiveInput / InteractiveEof.
    let ws_tx_pong = ws_tx.clone();
    let mut ws_reader = PrefixedReader::new(leftover, ws_read_raw);
    let client_to_guest = tokio::spawn(async move {
        loop {
            let Ok(Some((opcode, payload))) = read_ws_frame(&mut ws_reader).await else {
                break;
            };
            match opcode {
                0x0..=0x2 => {
                    if !payload.is_empty() {
                        let frame = GuestFrame {
                            version: GUEST_PROTOCOL_VERSION,
                            request_id,
                            payload: GuestPayload::InteractiveInput { data: payload },
                        };
                        if write_guest_frame(&mut guest_write, &frame).await.is_err() {
                            break;
                        }
                    }
                }
                0x8 => {
                    // On clean WebSocket Close, send InteractiveEof and close the
                    // guest stream immediately so the session tears down cleanly.
                    let eof = GuestFrame {
                        version: GUEST_PROTOCOL_VERSION,
                        request_id,
                        payload: GuestPayload::InteractiveEof,
                    };
                    let _ = write_guest_frame(&mut guest_write, &eof).await;
                    let _ = ws_tx_pong
                        .send(WsOutbound::Close {
                            code: 1000,
                            reason: "client closed".to_owned(),
                        })
                        .await;
                    break;
                }
                0x9 => {
                    let _ = ws_tx_pong.send(WsOutbound::Pong(payload)).await;
                }
                _ => {}
            }
        }
        let _ = guest_write.shutdown().await;
    });

    // Guest ExecOutput / ExecFinished -> WS client. Interactive PTY sessions must
    // NOT be killed after 300s of guest silence (use untimed frame reads), and must
    // exit cleanly once the client closes the WebSocket.
    let data_opcode = if params.text_mode { 0x1 } else { 0x2 };
    let mut client_to_guest = client_to_guest;
    loop {
        let next_frame = tokio::select! {
            _ = &mut client_to_guest => break,
            frame = read_guest_frame_untimed(&mut guest_read) => frame,
        };
        let Ok(frame) = next_frame else {
            let _ = ws_tx
                .send(WsOutbound::Close {
                    code: 1001,
                    reason: "guest closed".to_owned(),
                })
                .await;
            break;
        };
        match frame.payload {
            GuestPayload::ExecOutput { data, .. } => {
                if !data.is_empty()
                    && ws_tx
                        .send(WsOutbound::Data {
                            opcode: data_opcode,
                            payload: data,
                        })
                        .await
                        .is_err()
                {
                    break;
                }
            }
            GuestPayload::ExecFinished { exit_code } => {
                let _ = ws_tx
                    .send(WsOutbound::Close {
                        code: 1000,
                        reason: format!("exit:{exit_code}"),
                    })
                    .await;
                break;
            }
            GuestPayload::Error { code, message } => {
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

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_stdio_websocket(
    mut client: TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
    ws_key: &str,
    selected_subprotocol: Option<&str>,
    leftover: Vec<u8>,
) {
    let params = match parse_stdio_query(query) {
        Ok(p) => p,
        Err(msg) => {
            let _ = send_simple_response(&mut client, 400, "Bad Request", &msg).await;
            return;
        }
    };
    let mut mux = match open_agent_stream_with_reroute(state, sandbox_id, expected_tenant).await {
        Ok(s) => s,
        Err((status, reason, msg)) => {
            let _ = send_simple_response(&mut client, status, reason, &msg).await;
            return;
        }
    };

    let request_id = next_request_id();
    let start_frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id,
        payload: GuestPayload::InteractiveStart {
            program: params.program,
            args: params.args,
            cwd: params.cwd,
            env: params.env,
        },
    };
    if let Err(err) = write_guest_frame(&mut mux, &start_frame).await {
        let _ = send_simple_response(
            &mut client,
            502,
            "Bad Gateway",
            &format!("failed to start stdio session: {err}"),
        )
        .await;
        return;
    }

    match read_guest_frame(&mut mux).await {
        Ok(GuestFrame {
            payload: GuestPayload::Accepted,
            ..
        }) => {}
        Ok(GuestFrame {
            payload: GuestPayload::Error { code, message },
            ..
        }) => {
            let _ = send_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("stdio start rejected ({code}): {message}"),
            )
            .await;
            return;
        }
        Ok(_) => {
            let _ = send_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                "unexpected guest-agent reply for InteractiveStart",
            )
            .await;
            return;
        }
        Err(err) => {
            let _ = send_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("stdio start read error: {err}"),
            )
            .await;
            return;
        }
    }

    let accept = compute_ws_accept(ws_key);
    let mut upgrade_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nX-Mabox-Data-Plane: edge-direct\r\n"
    );
    if let Some(proto) = selected_subprotocol
        && !proto.starts_with(WS_AGENT_SUBPROTOCOL_PREFIX)
        && !proto
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
    {
        let _ = write!(upgrade_resp, "Sec-WebSocket-Protocol: {proto}\r\n");
    }
    upgrade_resp.push_str("\r\n");
    if client.write_all(upgrade_resp.as_bytes()).await.is_err() || client.flush().await.is_err() {
        return;
    }

    state
        .stats
        .agent_stdio_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .stats
        .websocket_upgrades
        .fetch_add(1, Ordering::Relaxed);

    bridge_stdio_websocket_streams(client, mux, request_id, leftover).await;
}

/// Bridges an already-upgraded RFC 6455 WebSocket stream with an accepted
/// guest-agent `InteractiveStart` stream using 1-byte channel-prefixed binary
/// frames (`mabox_core::stdio`), strictly isolating `stdout` (`0x01`) from
/// `stderr` (`0x02`) and supporting half-close `stdin` EOF (`0x03`).
#[allow(clippy::too_many_lines)]
async fn bridge_stdio_websocket_streams<C, G>(
    client: C,
    guest: G,
    request_id: u64,
    leftover: Vec<u8>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (ws_read_raw, mut ws_write) = tokio::io::split(client);
    let (mut guest_read, mut guest_write) = tokio::io::split(guest);
    let (ws_tx, mut ws_rx) = mpsc::channel::<WsOutbound>(64);

    let ws_writer_task = tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            let res = match msg {
                WsOutbound::Data { opcode, payload } => {
                    write_ws_frame(&mut ws_write, opcode, &payload).await
                }
                WsOutbound::Pong(payload) => write_ws_frame(&mut ws_write, 0xA, &payload).await,
                WsOutbound::Close { code, reason } => {
                    let mut close_payload = Vec::with_capacity(2 + reason.len().min(123));
                    close_payload.extend_from_slice(&code.to_be_bytes());
                    close_payload.extend_from_slice(&reason.as_bytes()[..reason.len().min(123)]);
                    let _ = write_ws_frame(&mut ws_write, 0x8, &close_payload).await;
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
    let mut ws_reader = PrefixedReader::new(leftover, ws_read_raw);
    let mut client_to_guest = tokio::spawn(async move {
        let mut stdin_closed = false;
        loop {
            let Ok(Some((opcode, payload))) = read_ws_frame(&mut ws_reader).await else {
                break;
            };
            match opcode {
                0x2 => {
                    match decode_stdio_frame(&payload) {
                        Ok(StdioFrame::Stdin(data)) => {
                            if !stdin_closed && !data.is_empty() {
                                let frame = GuestFrame {
                                    version: GUEST_PROTOCOL_VERSION,
                                    request_id,
                                    payload: GuestPayload::InteractiveInput { data },
                                };
                                if write_guest_frame(&mut guest_write, &frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(StdioFrame::StdinEof) => {
                            if !stdin_closed {
                                stdin_closed = true;
                                let eof = GuestFrame {
                                    version: GUEST_PROTOCOL_VERSION,
                                    request_id,
                                    payload: GuestPayload::InteractiveEof,
                                };
                                if write_guest_frame(&mut guest_write, &eof).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(_) | Err(_) => {
                            // Ignore unknown/invalid client frames rather than corrupting guest stdin.
                        }
                    }
                }
                0x8 => {
                    if !stdin_closed {
                        let eof = GuestFrame {
                            version: GUEST_PROTOCOL_VERSION,
                            request_id,
                            payload: GuestPayload::InteractiveEof,
                        };
                        let _ = write_guest_frame(&mut guest_write, &eof).await;
                    }
                    let _ = ws_tx_ctrl
                        .send(WsOutbound::Close {
                            code: 1000,
                            reason: "client closed".to_owned(),
                        })
                        .await;
                    break;
                }
                0x9 => {
                    let _ = ws_tx_ctrl.send(WsOutbound::Pong(payload)).await;
                }
                _ => {}
            }
        }
        let _ = guest_write.shutdown().await;
    });

    loop {
        let next_frame = tokio::select! {
            _ = &mut client_to_guest => break,
            frame = read_guest_frame_untimed(&mut guest_read) => frame,
        };
        let Ok(frame) = next_frame else {
            let _ = ws_tx
                .send(WsOutbound::Close {
                    code: 1001,
                    reason: "guest closed".to_owned(),
                })
                .await;
            break;
        };
        match frame.payload {
            GuestPayload::ExecOutput { stream, data } => {
                if !data.is_empty() {
                    let wire = match stream {
                        GuestOutputStream::Stdout => encode_stdio_frame(&StdioFrame::Stdout(data)),
                        GuestOutputStream::Stderr => encode_stdio_frame(&StdioFrame::Stderr(data)),
                    };
                    if ws_tx
                        .send(WsOutbound::Data {
                            opcode: 0x2,
                            payload: wire,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            GuestPayload::ExecFinished { exit_code } => {
                let _ = ws_tx
                    .send(WsOutbound::Data {
                        opcode: 0x2,
                        payload: encode_stdio_frame(&StdioFrame::Exit(exit_code)),
                    })
                    .await;
                let _ = ws_tx
                    .send(WsOutbound::Close {
                        code: 1000,
                        reason: format!("exit:{exit_code}"),
                    })
                    .await;
                break;
            }
            GuestPayload::Error { code, message } => {
                let detail = format!("{code}: {message}");
                let _ = ws_tx
                    .send(WsOutbound::Data {
                        opcode: 0x2,
                        payload: encode_stdio_frame(&StdioFrame::Error(detail.clone())),
                    })
                    .await;
                let _ = ws_tx
                    .send(WsOutbound::Close {
                        code: 1011,
                        reason: detail,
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

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    async fn read_exact(&mut self, dst: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        if self.offset < self.prefix.len() {
            let avail = (self.prefix.len() - self.offset).min(dst.len());
            dst[..avail].copy_from_slice(&self.prefix[self.offset..self.offset + avail]);
            self.offset += avail;
            filled += avail;
        }
        if filled < dst.len() {
            self.inner.read_exact(&mut dst[filled..]).await?;
        }
        Ok(())
    }
}

async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut PrefixedReader<R>,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0_u8; 2];
    match reader.read_exact(&mut head).await {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len_code = head[1] & 0x7F;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0_u8; 2];
            reader.read_exact(&mut ext).await?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            let mut ext = [0_u8; 8];
            reader.read_exact(&mut ext).await?;
            let raw_len = u64::from_be_bytes(ext);
            // RFC 6455 §5.2: the most significant bit of a 64-bit payload length MUST be 0.
            if (raw_len & (1_u64 << 63)) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket 64-bit length has reserved MSB set",
                ));
            }
            usize::try_from(raw_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "websocket length overflow")
            })?
        }
    };
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "websocket frame exceeds maximum size",
        ));
    }
    let mut mask = [0_u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    // Grow payload incrementally (64 KiB initial cap) with a heap scratch buffer so
    // the async future stays tiny and truncated frames cannot amplify OOM upfront.
    let mut payload = Vec::with_capacity(payload_len.min(64 * 1024));
    let mut tmp = vec![0_u8; payload_len.min(16 * 1024)];
    while payload.len() < payload_len {
        let to_read = (payload_len - payload.len()).min(tmp.len());
        reader.read_exact(&mut tmp[..to_read]).await?;
        payload.extend_from_slice(&tmp[..to_read]);
    }
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut out = BytesMut::with_capacity(10 + payload.len());
    out.extend_from_slice(&[0x80 | (opcode & 0x0F)]);
    if payload.len() <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        out.extend_from_slice(&[payload.len() as u8]);
    } else if let Ok(len) = u16::try_from(payload.len()) {
        out.extend_from_slice(&[126]);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        let len = u64::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ws frame too large"))?;
        out.extend_from_slice(&[127]);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(payload);
    writer.write_all(&out).await?;
    writer.flush().await
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` response header value from a client key.
#[must_use]
pub fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64_std_encode(&digest)
}

async fn write_guest_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &GuestFrame,
) -> io::Result<()> {
    let encoded = serde_json::to_vec(frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if encoded.len() > MAX_GUEST_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest frame exceeds maximum size",
        ));
    }
    let len = u32::try_from(encoded.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    let mut buf = Vec::with_capacity(4 + encoded.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&encoded);
    writer.write_all(&buf).await?;
    writer.flush().await
}

async fn read_guest_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<GuestFrame> {
    timeout(RPC_IO_TIMEOUT, read_guest_frame_untimed(reader))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out reading guest frame"))?
}

async fn read_guest_frame_untimed<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<GuestFrame> {
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_GUEST_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest frame exceeds limit",
        ));
    }
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    let mut tmp = vec![0_u8; len.min(16 * 1024)];
    while buf.len() < len {
        let to_read = (len - buf.len()).min(tmp.len());
        reader.read_exact(&mut tmp[..to_read]).await?;
        buf.extend_from_slice(&tmp[..to_read]);
    }
    let frame: GuestFrame = serde_json::from_slice(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if !(GUEST_PROTOCOL_MIN_VERSION..=GUEST_PROTOCOL_MAX_VERSION).contains(&frame.version) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported guest protocol version {} (supported: {}..={})",
                frame.version, GUEST_PROTOCOL_MIN_VERSION, GUEST_PROTOCOL_MAX_VERSION
            ),
        ));
    }
    Ok(frame)
}

async fn read_http_body(
    stream: &mut TcpStream,
    leftover: Vec<u8>,
    content_length: Option<usize>,
    is_chunked: bool,
) -> Result<Vec<u8>, (u16, &'static str, String)> {
    // Fail closed against CL.TE / TE.CL HTTP request smuggling (RFC 9112 §6.3).
    if content_length.is_some() && is_chunked {
        return Err((
            400,
            "Bad Request",
            "conflicting Content-Length and Transfer-Encoding headers".to_owned(),
        ));
    }
    if let Some(expected) = content_length {
        if expected > MAX_AGENT_BODY_BYTES {
            return Err((
                413,
                "Payload Too Large",
                format!("request body exceeds {MAX_AGENT_BODY_BYTES} bytes"),
            ));
        }
        let mut body = Vec::with_capacity(expected.min(64 * 1024));
        let take = leftover.len().min(expected);
        body.extend_from_slice(&leftover[..take]);
        while body.len() < expected {
            let mut tmp = vec![0_u8; (expected - body.len()).min(16 * 1024)];
            let n = timeout(BODY_READ_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| {
                    (
                        408,
                        "Request Timeout",
                        "timed out reading HTTP body".to_owned(),
                    )
                })?
                .map_err(|err| (400, "Bad Request", format!("read body error: {err}")))?;
            if n == 0 {
                return Err((400, "Bad Request", "truncated HTTP body".to_owned()));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        return Ok(body);
    }

    if is_chunked {
        return read_chunked_body(stream, leftover).await;
    }

    Ok(leftover)
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>, (u16, &'static str, String)> {
    let mut out = Vec::new();
    let mut cursor = 0;
    loop {
        while buf[cursor..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .is_none()
        {
            let mut tmp = [0_u8; 4096];
            let n = timeout(BODY_READ_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| (408, "Request Timeout", "chunked read timeout".to_owned()))?
                .map_err(|err| (400, "Bad Request", format!("chunked read error: {err}")))?;
            if n == 0 {
                return Err((400, "Bad Request", "truncated chunked body".to_owned()));
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() - cursor > MAX_AGENT_BODY_BYTES {
                return Err((
                    413,
                    "Payload Too Large",
                    "chunked body too large".to_owned(),
                ));
            }
        }
        let line_end = cursor
            + buf[cursor..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(0);
        let size_line = std::str::from_utf8(&buf[cursor..line_end])
            .map_err(|_| (400, "Bad Request", "invalid chunk size UTF-8".to_owned()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_line, 16)
            .map_err(|_| (400, "Bad Request", "invalid hex chunk size".to_owned()))?;
        cursor = line_end + 2;
        if chunk_size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_size) > MAX_AGENT_BODY_BYTES {
            return Err((
                413,
                "Payload Too Large",
                "chunked body too large".to_owned(),
            ));
        }
        let needed = chunk_size
            .checked_add(2)
            .ok_or_else(|| (400, "Bad Request", "chunk size overflow".to_owned()))?;
        while buf.len() - cursor < needed {
            let mut tmp = [0_u8; 8192];
            let n = timeout(BODY_READ_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| (408, "Request Timeout", "chunked read timeout".to_owned()))?
                .map_err(|err| (400, "Bad Request", format!("chunked read error: {err}")))?;
            if n == 0 {
                return Err((400, "Bad Request", "truncated chunk payload".to_owned()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let end_data = cursor + chunk_size;
        if &buf[end_data..end_data + 2] != b"\r\n" {
            return Err((
                400,
                "Bad Request",
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        out.extend_from_slice(&buf[cursor..end_data]);
        cursor = end_data + 2;
        // Compact consumed bytes so large chunk extensions cannot cause unbounded `buf` growth.
        if cursor >= 64 * 1024 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
}

async fn write_http_chunk(stream: &mut TcpStream, data: &str) -> io::Result<()> {
    let header = format!("{:x}\r\n", data.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(data.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn send_edge_agent_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && memcmp::eq(a.as_bytes(), b.as_bytes())
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = input.get(i + 1).copied().unwrap_or(0);
        let b2 = input.get(i + 2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(B64_STD[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_STD[((triple >> 12) & 0x3F) as usize]));
        if i + 1 < input.len() {
            out.push(char::from(B64_STD[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(char::from(B64_STD[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn base64_std_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn base64_std_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    let trimmed = cleaned
        .strip_suffix(b"==")
        .or_else(|| cleaned.strip_suffix(b"="))
        .unwrap_or(&cleaned);
    if trimmed.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i < trimmed.len() {
        let rem = trimmed.len() - i;
        let v0 = u32::from(base64_std_val(trimmed[i])?);
        let v1 = u32::from(base64_std_val(trimmed[i + 1])?);
        let v2 = if rem >= 3 {
            u32::from(base64_std_val(trimmed[i + 2])?)
        } else {
            0
        };
        let v3 = if rem >= 4 {
            u32::from(base64_std_val(trimmed[i + 3])?)
        } else {
            0
        };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(u8::try_from((triple >> 16) & 0xFF).ok()?);
        if rem >= 3 {
            out.push(u8::try_from((triple >> 8) & 0xFF).ok()?);
        }
        if rem >= 4 {
            out.push(u8::try_from(triple & 0xFF).ok()?);
        }
        i += 4;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_websocket_accept_matches_spec_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn agent_route_parser_handles_all_dataplane_endpoints() {
        assert_eq!(
            parse_agent_route("POST", "/_mabox/agent/sb-1/exec"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::Exec,
            })
        );
        assert_eq!(
            parse_agent_route("POST", "/_mabox/agent/sb-1/exec/stream"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::ExecStream,
            })
        );
        assert_eq!(
            parse_agent_route("POST", "/_mabox/agent/sb-1/exec/signal"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::ExecSignal,
            })
        );
        assert_eq!(
            parse_agent_route("GET", "/_mabox/agent/sb-1/exec/processes"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::ExecProcesses,
            })
        );
        assert_eq!(
            parse_agent_route("GET", "/_mabox/agent/sb-1/archive?path=%2Fworkspace"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::ArchiveDownload {
                    query: "path=%2Fworkspace".to_owned(),
                },
            })
        );
        assert_eq!(
            parse_agent_route("PUT", "/_mabox/agent/sb-1/archive?path=%2Fworkspace"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::ArchiveUpload {
                    query: "path=%2Fworkspace".to_owned(),
                },
            })
        );
        assert_eq!(
            parse_agent_route("POST", "/_mabox/agent/sb-1/fs/read"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::FsRead,
            })
        );
        assert_eq!(
            parse_agent_route("GET", "/_mabox/agent/sb-1/pty?program=%2Fbin%2Fsh&arg=-i"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::Pty {
                    query: "program=%2Fbin%2Fsh&arg=-i".to_owned(),
                },
            })
        );
        assert_eq!(
            parse_agent_route("GET", "/_mabox/agent/sb-1/stdio?program=codex-acp"),
            Some(ParsedAgentRoute {
                sandbox_id: "sb-1".to_owned(),
                action: AgentAction::Stdio {
                    query: "program=codex-acp".to_owned(),
                },
            })
        );
        assert_eq!(parse_agent_route("GET", "/_mabox/agent/sb-1/exec"), None);
        assert_eq!(parse_agent_route("POST", "/_mabox/proxy/sb-1/8080"), None);
        // Reject path traversal / control-plane query injection in sandbox IDs.
        assert_eq!(
            parse_agent_route("POST", "/_mabox/agent/../admin/exec"),
            None
        );
        assert_eq!(parse_agent_route("POST", "/_mabox/agent/sb%2F1/exec"), None);
        assert_eq!(parse_agent_route("POST", "/_mabox/agent/sb 1/exec"), None);
    }

    #[test]
    fn ws_subprotocol_never_reflects_secret_token_and_exec_buffer_caps_output() {
        assert_eq!(
            select_safe_ws_subprotocol(Some("mabox-agent-token.v1.secret.sig")),
            None
        );
        assert_eq!(
            select_safe_ws_subprotocol(Some("mabox-pty, mabox-agent-token.v1.secret.sig")),
            Some("mabox-pty".to_owned())
        );
        assert_eq!(select_safe_ws_subprotocol(Some("bad\r\nInjected: 1")), None);

        let mut buf = Vec::new();
        assert!(!append_capped(&mut buf, b"hello", 8));
        assert!(append_capped(&mut buf, b"world!", 8));
        assert_eq!(buf, b"hellowor");
    }

    #[test]
    fn base64_and_pty_query_round_trip() {
        let sample = b"\x00hello world\xff\xfe\x42";
        let enc = base64_std_encode(sample);
        assert_eq!(base64_std_decode(&enc).as_deref(), Some(sample.as_slice()));

        let parsed =
            parse_pty_query("program=%2Fbin%2Fbash&arg=-c&arg=echo+hi&cwd=%2Fworkspace&mode=text");
        assert_eq!(parsed.program, "/bin/bash");
        assert_eq!(parsed.args, vec!["-c", "echo hi"]);
        assert_eq!(parsed.cwd.as_deref(), Some("/workspace"));
        assert!(parsed.text_mode);
    }

    #[tokio::test]
    async fn websocket_frame_codec_round_trips_masked_and_unmasked_frames() {
        let (mut tx_side, rx_side) = tokio::io::duplex(64 * 1024);
        let payload = vec![0x5A_u8; 512];
        // Write a masked client binary frame manually.
        let mask = [0x12_u8, 0x34, 0x56, 0x78];
        let mut raw = vec![0x82_u8, 0x80 | 0x7E];
        raw.extend_from_slice(&512_u16.to_be_bytes());
        raw.extend_from_slice(&mask);
        for (idx, b) in payload.iter().enumerate() {
            raw.push(*b ^ mask[idx & 3]);
        }
        tx_side.write_all(&raw).await.expect("write masked");
        write_ws_frame(&mut tx_side, 0x1, b"hello")
            .await
            .expect("write text");
        drop(tx_side);

        let mut reader = PrefixedReader::new(Vec::new(), rx_side);
        let (op1, p1) = read_ws_frame(&mut reader)
            .await
            .expect("read masked")
            .expect("some");
        assert_eq!(op1, 0x2);
        assert_eq!(p1, payload);

        let (op2, p2) = read_ws_frame(&mut reader)
            .await
            .expect("read text")
            .expect("some");
        assert_eq!(op2, 0x1);
        assert_eq!(p2, b"hello");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stdio_bridge_strictly_isolates_stdout_from_stderr_and_supports_stdin_eof() {
        assert!(parse_stdio_query("arg=--stdio").is_err());
        let parsed = parse_stdio_query(
            "program=opencode&arg=acp&cwd=%2Fworkspace&env=RUST_LOG%3Ddebug&env=FOO%3Dbar",
        )
        .expect("parse stdio query");
        assert_eq!(parsed.program, "opencode");
        assert_eq!(parsed.args, vec!["acp"]);
        assert_eq!(parsed.cwd.as_deref(), Some("/workspace"));
        assert_eq!(
            parsed.env.get("RUST_LOG").map(String::as_str),
            Some("debug")
        );
        assert_eq!(parsed.env.get("FOO").map(String::as_str), Some("bar"));

        let (client_end, bridge_client) = tokio::io::duplex(64 * 1024);
        let (bridge_guest, mut mock_guest) = tokio::io::duplex(64 * 1024);

        let bridge_task = tokio::spawn(bridge_stdio_websocket_streams(
            bridge_client,
            bridge_guest,
            42,
            Vec::new(),
        ));

        let (client_read, mut client_write) = tokio::io::split(client_end);

        // Client sends Stdin + StdinEof as RFC 6455 masked binary frames.
        let write_masked_bin = |payload: &[u8]| -> Vec<u8> {
            let mask = [0xAA_u8, 0xBB, 0xCC, 0xDD];
            let mut raw = vec![0x82_u8, 0x80 | u8::try_from(payload.len()).expect("short")];
            raw.extend_from_slice(&mask);
            for (idx, b) in payload.iter().enumerate() {
                raw.push(*b ^ mask[idx & 3]);
            }
            raw
        };
        let req_wire = encode_stdio_frame(&StdioFrame::Stdin(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n".to_vec(),
        ));
        client_write
            .write_all(&write_masked_bin(&req_wire))
            .await
            .expect("send stdin");
        let eof_wire = encode_stdio_frame(&StdioFrame::StdinEof);
        client_write
            .write_all(&write_masked_bin(&eof_wire))
            .await
            .expect("send stdin eof");
        client_write.flush().await.expect("flush client");

        // Mock guest receives InteractiveInput then InteractiveEof.
        let in_frame = read_guest_frame(&mut mock_guest)
            .await
            .expect("guest read stdin");
        assert_eq!(in_frame.request_id, 42);
        match in_frame.payload {
            GuestPayload::InteractiveInput { data } => {
                assert_eq!(
                    data,
                    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"
                );
            }
            other => panic!("expected InteractiveInput, got {other:?}"),
        }
        let eof_frame = read_guest_frame(&mut mock_guest)
            .await
            .expect("guest read eof");
        assert!(matches!(eof_frame.payload, GuestPayload::InteractiveEof));

        // Mock guest writes diagnostic stderr, clean JSON-RPC stdout, and exit code 0.
        write_guest_frame(
            &mut mock_guest,
            &GuestFrame {
                version: GUEST_PROTOCOL_VERSION,
                request_id: 42,
                payload: GuestPayload::ExecOutput {
                    stream: GuestOutputStream::Stderr,
                    data: b"[harness] stderr diagnostic log\n".to_vec(),
                },
            },
        )
        .await
        .expect("guest write stderr");
        write_guest_frame(
            &mut mock_guest,
            &GuestFrame {
                version: GUEST_PROTOCOL_VERSION,
                request_id: 42,
                payload: GuestPayload::ExecOutput {
                    stream: GuestOutputStream::Stdout,
                    data: b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n".to_vec(),
                },
            },
        )
        .await
        .expect("guest write stdout");
        write_guest_frame(
            &mut mock_guest,
            &GuestFrame {
                version: GUEST_PROTOCOL_VERSION,
                request_id: 42,
                payload: GuestPayload::ExecFinished { exit_code: 0 },
            },
        )
        .await
        .expect("guest write finished");

        // Client reads binary frames strictly separated by channel tag + Exit(0) + WS Close.
        let mut ws_reader = PrefixedReader::new(Vec::new(), client_read);
        let (op_err, p_err) = read_ws_frame(&mut ws_reader)
            .await
            .expect("read stderr")
            .expect("frame");
        assert_eq!(op_err, 0x2);
        assert_eq!(
            decode_stdio_frame(&p_err).expect("decode stderr"),
            StdioFrame::Stderr(b"[harness] stderr diagnostic log\n".to_vec())
        );

        let (op_out, p_out) = read_ws_frame(&mut ws_reader)
            .await
            .expect("read stdout")
            .expect("frame");
        assert_eq!(op_out, 0x2);
        assert_eq!(
            decode_stdio_frame(&p_out).expect("decode stdout"),
            StdioFrame::Stdout(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n".to_vec())
        );

        let (op_exit, p_exit) = read_ws_frame(&mut ws_reader)
            .await
            .expect("read exit")
            .expect("frame");
        assert_eq!(op_exit, 0x2);
        assert_eq!(
            decode_stdio_frame(&p_exit).expect("decode exit"),
            StdioFrame::Exit(0)
        );

        let (op_close, _) = read_ws_frame(&mut ws_reader)
            .await
            .expect("read close")
            .expect("frame");
        assert_eq!(op_close, 0x8);

        bridge_task.await.expect("bridge join");
    }

    #[tokio::test]
    async fn read_http_body_and_ws_frame_reject_smuggling_corrupt_crlf_and_invalid_msb() {
        // Bug #2a: conflicting Content-Length + Transfer-Encoding: chunked must fail closed (400).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client_fut = tokio::net::TcpStream::connect(addr);
        let (server_res, client_res) = tokio::join!(listener.accept(), client_fut);
        let (mut server, _) = server_res.expect("accept");
        let client = client_res.expect("connect");
        let err = read_http_body(
            &mut server,
            b"4\r\nabcd\r\n0\r\n\r\n".to_vec(),
            Some(4),
            true,
        )
        .await
        .expect_err("CL+TE must be rejected");
        assert_eq!(err.0, 400);

        // Bug #2b: corrupt chunk terminator `ZZ` instead of `\r\n` must be rejected (400).
        let err = read_chunked_body(&mut server, b"4\r\nabcdZZ0\r\n\r\n".to_vec())
            .await
            .expect_err("corrupt chunk terminator must be rejected");
        assert_eq!(err.0, 400);
        drop(client);
        drop(server);

        // Bug #2d: RFC 6455 §5.2 forbids MSB bit 63 set on 64-bit extended payload length.
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut bad_ws = vec![0x82_u8, 0x7F];
        bad_ws.extend_from_slice(&(1_u64 << 63).to_be_bytes());
        tx.write_all(&bad_ws).await.expect("write");
        drop(tx);
        let mut reader = PrefixedReader::new(Vec::new(), rx);
        assert!(read_ws_frame(&mut reader).await.is_err());
    }
}
