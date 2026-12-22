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
//! - `POST /_mabox/agent/{sandbox}/fs/read` — native guest/dormant `ReadFile` RPC (supports `offset` + `max_bytes`)
//! - `POST /_mabox/agent/{sandbox}/fs/write` — native guest/dormant `WriteFile` RPC (supports CAS `expected_sha256` -> `409 Conflict`)
//! - `POST /_mabox/agent/{sandbox}/fs/stat` — native guest/dormant `StatPath` RPC
//! - `POST /_mabox/agent/{sandbox}/fs/list` — native guest/dormant `ListDir` RPC
//! - `POST /_mabox/agent/{sandbox}/fs/walk` — bounded recursive `WalkGlob` RPC (0 compute on `Dormant`)
//! - `POST /_mabox/agent/{sandbox}/fs/grep` — bounded `Grep` RPC (0 compute on `Dormant`)
//! - `GET  /_mabox/agent/{sandbox}/pty` — RFC 6455 WebSocket full-duplex
//!   interactive terminal bridged to `InteractiveStart` / `InteractiveInput` /
//!   `InteractiveEof` / `ExecOutput` / `ExecFinished`
//! - `GET  /_mabox/agent/{sandbox}/stdio` — RFC 6455 WebSocket 8-bit clean
//!   3-pipe bridge (`0x00` stdin, `0x01` stdout, `0x02` stderr, `0x03` stdin EOF,
//!   `0x04` exit i32 BE, `0x05` error) for ACP/MCP/LSP servers (ADR-020)
//! - `GET  /_mabox/agent/{sandbox}/codex-exec-server` — RFC 6455 WebSocket
//!   `codex-exec-server-protocol` JSON-RPC 2.0 endpoint routing `fs/*` to
//!   zero-compute `Dormant` pushdown and `process/*` to coalesced auto-wake +
//!   streaming execution (ADR-020 Stage C)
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
use mabox_core::fsm::tunnel::{DormantRequestIntent, classify_edge_agent_intent};
use mabox_core::stdio::{StdioFrame, decode_stdio_frame, encode_stdio_frame};
use openssl::memcmp;
use openssl::sha::sha1;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::edge_proxy::{
    EdgeProxyState, is_valid_sandbox_id, open_agent_stream_with_intent, send_json_response,
    send_simple_response, unix_now_s,
};
use crate::preview_token::{PreviewTokenError, verify_agent_token};

const GUEST_PROTOCOL_MIN_VERSION: u16 = 1;
const GUEST_PROTOCOL_VERSION: u16 = 1;
const GUEST_PROTOCOL_MAX_VERSION: u16 = 2;
const MAX_GUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_AGENT_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_AGENT_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
const ARCHIVE_STREAM_CHUNK_BYTES: usize = 1_048_576;
const BINARY_ARCHIVE_CHUNK_TAG: u8 = 0x01;
const BINARY_ARCHIVE_CHUNK_HEADER_LEN: usize = 1 + 2 + 8;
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
    FsRemove,
    FsRawDownload { query: String },
    FsRawUpload { query: String },
    FsStat,
    FsList,
    FsWalk,
    FsGrep,
    ArchiveDownload { query: String },
    ArchiveUpload { query: String },
    Pty { query: String },
    Stdio { query: String },
    CodexExecServer,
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
        ("POST", "fs/remove") => AgentAction::FsRemove,
        ("GET", "fs/raw") => AgentAction::FsRawDownload {
            query: query.to_owned(),
        },
        ("PUT", "fs/raw") => AgentAction::FsRawUpload {
            query: query.to_owned(),
        },
        ("POST", "fs/stat") => AgentAction::FsStat,
        ("POST", "fs/list") => AgentAction::FsList,
        ("POST", "fs/walk") => AgentAction::FsWalk,
        ("POST", "fs/grep") => AgentAction::FsGrep,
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
        ("GET", "codex-exec-server") => AgentAction::CodexExecServer,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GuestWalkEntry {
    path: String,
    is_dir: bool,
    is_file: bool,
    size_bytes: u64,
    mode: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GuestGrepMatch {
    path: String,
    line_number: u64,
    line: String,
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
    RawFileDownload {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<u64>,
    },
    RawFileReady {
        bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_bytes: Option<u64>,
    },
    RawFileUpload {
        path: String,
        bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
    },
    RemovePath {
        path: String,
        #[serde(default)]
        recursive: bool,
    },
    PathRemoved {
        removed: bool,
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
        #[serde(default)]
        oom_killed: bool,
    },
    Error {
        code: String,
        message: String,
    },
    ReadFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
    },
    FileData {
        data: Vec<u8>,
        truncated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_size_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    WriteFile {
        path: String,
        data: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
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
    WalkGlob {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        glob: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_entries: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_duration_ms: Option<u64>,
    },
    WalkEntries {
        entries: Vec<GuestWalkEntry>,
        truncated: bool,
    },
    Grep {
        path: String,
        pattern: String,
        #[serde(default)]
        case_insensitive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        glob: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_matches: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_output_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_file_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_duration_ms: Option<u64>,
    },
    GrepMatches {
        matches: Vec<GuestGrepMatch>,
        files_searched: u64,
        truncated: bool,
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
    #[serde(default)]
    offset: Option<u64>,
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
    #[serde(default)]
    expected_sha256: Option<String>,
}

#[derive(Deserialize)]
struct FsPathHttpRequest {
    path: String,
}

#[derive(Deserialize)]
struct FsRemoveHttpRequest {
    path: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Deserialize)]
struct FsWalkHttpRequest {
    path: String,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    max_entries: Option<usize>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    max_duration_ms: Option<u64>,
}

#[derive(Deserialize)]
struct FsGrepHttpRequest {
    path: String,
    pattern: String,
    #[serde(default)]
    case_insensitive: bool,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    max_matches: Option<usize>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
    #[serde(default)]
    max_file_bytes: Option<u64>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    max_duration_ms: Option<u64>,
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
    pub range: Option<String>,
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
            "unknown edge agent route (expected /_mabox/agent/<sandbox>/{exec,exec/stream,fs/read,fs/write,fs/stat,fs/list,fs/walk,fs/grep,pty,stdio,codex-exec-server})",
        )
        .await;
        return;
    };

    let is_ws = matches!(
        route.action,
        AgentAction::Pty { .. } | AgentAction::Stdio { .. } | AgentAction::CodexExecServer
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
        AgentAction::CodexExecServer => {
            if !headers.is_websocket_upgrade {
                let _ = send_simple_response(
                    &mut client,
                    426,
                    "Upgrade Required",
                    "/_mabox/agent/<sandbox>/codex-exec-server requires Upgrade: websocket",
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
            handle_codex_exec_server_websocket(
                client,
                Arc::clone(&state),
                route.sandbox_id,
                expected_tenant,
                ws_key,
                selected_subprotocol.as_deref(),
                leftover,
            )
            .await;
        }
        AgentAction::ArchiveUpload { query } => {
            handle_agent_archive_upload_streaming(
                &mut client,
                &state,
                &route.sandbox_id,
                expected_tenant.as_deref(),
                &query,
                leftover,
                headers.content_length,
                headers.is_chunked,
            )
            .await;
        }
        AgentAction::FsRawUpload { query } => {
            handle_agent_fs_raw_upload(
                &mut client,
                &state,
                &route.sandbox_id,
                expected_tenant.as_deref(),
                &query,
                leftover,
                headers.content_length,
                headers.is_chunked,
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
                AgentAction::FsRemove => {
                    handle_agent_fs_remove(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::FsRawDownload { query } => {
                    handle_agent_fs_raw_download(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &query,
                        headers.range.as_deref(),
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
                AgentAction::FsWalk => {
                    handle_agent_fs_walk(
                        &mut client,
                        &state,
                        &route.sandbox_id,
                        expected_tenant.as_deref(),
                        &body,
                    )
                    .await;
                }
                AgentAction::FsGrep => {
                    handle_agent_fs_grep(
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
                AgentAction::ArchiveUpload { .. }
                | AgentAction::FsRawUpload { .. }
                | AgentAction::Pty { .. }
                | AgentAction::Stdio { .. }
                | AgentAction::CodexExecServer => {}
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

    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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
                GuestPayload::ExecFinished {
                    exit_code,
                    oom_killed,
                } => {
                    let line = serde_json::json!({
                        "kind": "finished",
                        "exit_code": exit_code,
                        "oom_killed": oom_killed,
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

    let mut oom_killed = false;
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
            GuestPayload::ExecFinished {
                exit_code: code,
                oom_killed: oom,
            } => {
                oom_killed = oom;
                break code;
            }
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
        "oom_killed": oom_killed,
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
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::PureFsPushdown,
        GuestPayload::ReadFile {
            path: req.path,
            max_bytes: req.max_bytes,
            offset: req.offset,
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
        GuestPayload::FileData {
            data,
            truncated,
            total_size_bytes,
            sha256,
        } => {
            let json = serde_json::json!({
                "data": data,
                "data_base64": base64_std_encode(&data),
                "text": String::from_utf8_lossy(&data),
                "truncated": truncated,
                "total_size_bytes": total_size_bytes,
                "sha256": sha256,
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

    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::PureFsPushdown,
        GuestPayload::WriteFile {
            path: req.path,
            data,
            mode: req.mode,
            create_parents: req.create_parents,
            expected_sha256: req.expected_sha256,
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
            let (status, reason) = if code == "cas_conflict" {
                (409, "Conflict")
            } else {
                (400, "Bad Request")
            };
            let json = serde_json::json!({ "code": code, "error": message }).to_string();
            let _ = send_json_response(client, status, reason, &json).await;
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

async fn handle_agent_fs_remove(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsRemoveHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/remove JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
        GuestPayload::RemovePath {
            path: req.path,
            recursive: req.recursive,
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
        GuestPayload::PathRemoved { removed } => {
            let json = serde_json::json!({ "removed": removed }).to_string();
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
                "unexpected guest-agent reply for RemovePath",
            )
            .await;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HttpByteRange {
    start: u64,
    length: Option<u64>,
}

/// Parses a single RFC 9110 HTTP byte range header (`bytes=START-END` or `bytes=START-`).
///
/// Multi-range specifications (`bytes=0-1,2-3`), suffix ranges (`bytes=-500`), or
/// syntactically invalid values return `None` so the server falls back to `200 OK`
/// full-file delivery per RFC 9110 §14.2.
fn parse_http_byte_range(raw: &str) -> Option<HttpByteRange> {
    let trimmed = raw.trim();
    let (unit, spec) = trimmed.split_once('=')?;
    if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let end_trimmed = end_str.trim();
    if end_trimmed.is_empty() {
        return Some(HttpByteRange {
            start,
            length: None,
        });
    }
    let end = end_trimmed.parse::<u64>().ok()?;
    let length = end.checked_sub(start)?.checked_add(1)?;
    Some(HttpByteRange {
        start,
        length: Some(length),
    })
}

fn sanitize_unsatisfiable_content_range(message: &str) -> &str {
    if let Some(rest) = message.strip_prefix("bytes */")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        message
    } else {
        "bytes */*"
    }
}

async fn send_range_not_satisfiable_response(
    client: &mut TcpStream,
    content_range: &str,
    message: &str,
) -> io::Result<()> {
    let json = serde_json::json!({
        "code": "range_not_satisfiable",
        "error": message,
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Type: application/json\r\nAccept-Ranges: bytes\r\nContent-Range: {content_range}\r\nContent-Length: {}\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    client.write_all(resp.as_bytes()).await?;
    client.flush().await
}

fn format_raw_download_headers(
    parsed_range: Option<HttpByteRange>,
    bytes: u64,
    total_bytes: Option<u64>,
) -> Result<String, String> {
    if let Some(range) = parsed_range {
        let total = total_bytes.unwrap_or_else(|| range.start.saturating_add(bytes));
        if bytes == 0 {
            return Err(format!("bytes */{total}"));
        }
        let end_inclusive = range.start.saturating_add(bytes - 1);
        Ok(format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {}-{end_inclusive}/{total}\r\nContent-Length: {bytes}\r\nCache-Control: no-cache\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n",
            range.start
        ))
    } else {
        Ok(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {bytes}\r\nCache-Control: no-cache\r\nX-Mabox-Data-Plane: edge-direct\r\nConnection: close\r\n\r\n"
        ))
    }
}

async fn handle_agent_fs_raw_download(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
    range_header: Option<&str>,
) {
    const RAW_COPY_BUF_BYTES: usize = 262_144;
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
    let parsed_range = range_header.and_then(parse_http_byte_range);
    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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
        payload: GuestPayload::RawFileDownload {
            path,
            max_bytes,
            offset: parsed_range.map(|r| r.start),
            length: parsed_range.and_then(|r| r.length),
        },
    };
    if let Err(err) = write_guest_frame(&mut mux, &frame).await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write raw file download frame failed: {err}"),
        )
        .await;
        return;
    }
    let reply = match read_guest_frame(&mut mux).await {
        Ok(f) => f,
        Err(err) => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                &format!("read raw file download reply failed: {err}"),
            )
            .await;
            return;
        }
    };
    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
    match reply.payload {
        GuestPayload::RawFileReady { bytes, total_bytes } => {
            let head = match format_raw_download_headers(parsed_range, bytes, total_bytes) {
                Ok(h) => h,
                Err(cr) => {
                    let _ = send_range_not_satisfiable_response(client, &cr, &cr).await;
                    return;
                }
            };
            if client.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let mut src =
                tokio::io::BufReader::with_capacity(RAW_COPY_BUF_BYTES, (&mut mux).take(bytes));
            let _ = timeout(RPC_IO_TIMEOUT, tokio::io::copy_buf(&mut src, client)).await;
            let _ = client.flush().await;
        }
        GuestPayload::Error { code, message } if code == "range_not_satisfiable" => {
            let content_range = sanitize_unsatisfiable_content_range(&message);
            let _ = send_range_not_satisfiable_response(client, content_range, &message).await;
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
                "unexpected guest-agent reply for RawFileDownload",
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_agent_fs_raw_upload(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
    leftover: Vec<u8>,
    content_length: Option<usize>,
    is_chunked: bool,
) {
    const RAW_COPY_BUF_BYTES: usize = 262_144;
    if content_length.is_some() && is_chunked {
        let _ = send_simple_response(
            client,
            400,
            "Bad Request",
            "conflicting Content-Length and Transfer-Encoding headers",
        )
        .await;
        return;
    }
    if is_chunked {
        let _ = send_simple_response(
            client,
            411,
            "Length Required",
            "PUT /fs/raw requires Content-Length",
        )
        .await;
        return;
    }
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
    let create_parents = query_param_decoded(query, "create_parents")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let mode = query_param_decoded(query, "mode").and_then(|v| v.parse::<u32>().ok());
    let max_bytes = query_param_decoded(query, "max_bytes").and_then(|v| v.parse::<u64>().ok());
    let effective_limit = max_bytes
        .and_then(|v| usize::try_from(v).ok())
        .map_or(MAX_AGENT_ARCHIVE_BYTES, |v| v.min(MAX_AGENT_ARCHIVE_BYTES));

    let total_bytes = content_length.unwrap_or(leftover.len());
    if total_bytes > effective_limit {
        let _ = send_simple_response(
            client,
            413,
            "Payload Too Large",
            &format!("raw upload exceeds {effective_limit} bytes"),
        )
        .await;
        return;
    }

    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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
        payload: GuestPayload::RawFileUpload {
            path,
            bytes: total_bytes as u64,
            mode,
            create_parents,
        },
    };
    if let Err(err) = write_guest_frame(&mut mux, &start_frame).await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write raw file upload header failed: {err}"),
        )
        .await;
        return;
    }

    let take = leftover.len().min(total_bytes);
    if let Err(err) = mux.write_all(&leftover[..take]).await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("write raw file upload leftover failed: {err}"),
        )
        .await;
        return;
    }
    let remaining = total_bytes.saturating_sub(take);
    let mut src = tokio::io::BufReader::with_capacity(
        RAW_COPY_BUF_BYTES,
        (&mut *client).take(remaining as u64),
    );
    match timeout(RPC_IO_TIMEOUT, tokio::io::copy_buf(&mut src, &mut mux)).await {
        Ok(Ok(copied)) if copied == remaining as u64 => {}
        Ok(Ok(_)) => {
            let _ = send_simple_response(client, 400, "Bad Request", "truncated HTTP body").await;
            return;
        }
        Ok(Err(err)) => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                &format!("raw file upload stream failed: {err}"),
            )
            .await;
            return;
        }
        Err(_) => {
            let _ = send_simple_response(
                client,
                408,
                "Request Timeout",
                "timed out streaming raw file upload body",
            )
            .await;
            return;
        }
    }
    if let Err(err) = mux.flush().await {
        let _ = send_simple_response(
            client,
            502,
            "Bad Gateway",
            &format!("flush raw file upload failed: {err}"),
        )
        .await;
        return;
    }

    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
    match read_guest_frame(&mut mux).await {
        Ok(resp) => match resp.payload {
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
                    "unexpected guest-agent reply for RawFileUpload",
                )
                .await;
            }
        },
        Err(err) => {
            let _ = send_simple_response(
                client,
                502,
                "Bad Gateway",
                &format!("read raw file upload reply failed: {err}"),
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
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::PureFsPushdown,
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
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::PureFsPushdown,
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

async fn handle_agent_fs_walk(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsWalkHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/walk JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::PureFsPushdown,
        GuestPayload::WalkGlob {
            path: req.path,
            glob: req.glob,
            max_entries: req.max_entries,
            max_depth: req.max_depth,
            max_duration_ms: req.max_duration_ms,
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
        GuestPayload::WalkEntries { entries, truncated } => {
            let json = serde_json::json!({
                "entries": entries,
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
                "unexpected guest-agent reply for WalkGlob",
            )
            .await;
        }
    }
}

async fn handle_agent_fs_grep(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    body: &[u8],
) {
    let req: FsGrepHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_simple_response(
                client,
                400,
                "Bad Request",
                &format!("invalid fs/grep JSON: {err}"),
            )
            .await;
            return;
        }
    };
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::PureFsPushdown,
        GuestPayload::Grep {
            path: req.path,
            pattern: req.pattern,
            case_insensitive: req.case_insensitive,
            glob: req.glob,
            max_matches: req.max_matches,
            max_output_bytes: req.max_output_bytes,
            max_file_bytes: req.max_file_bytes,
            max_depth: req.max_depth,
            max_duration_ms: req.max_duration_ms,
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
        GuestPayload::GrepMatches {
            matches,
            files_searched,
            truncated,
        } => {
            let json = serde_json::json!({
                "matches": matches,
                "files_searched": files_searched,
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
                "unexpected guest-agent reply for Grep",
            )
            .await;
        }
    }
}

async fn execute_single_guest_rpc_with_intent(
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    intent: DormantRequestIntent,
    payload: GuestPayload,
) -> Result<GuestPayload, (u16, &'static str, String)> {
    let (mut mux, served_dormant) =
        open_agent_stream_with_intent(state, sandbox_id, expected_tenant, intent).await?;
    let frame = GuestFrame {
        version: GUEST_PROTOCOL_VERSION,
        request_id: next_request_id(),
        payload: payload.clone(),
    };
    write_guest_frame(&mut mux, &frame)
        .await
        .map_err(|err| (502, "Bad Gateway", format!("write guest RPC failed: {err}")))?;
    let response = read_guest_frame(&mut mux)
        .await
        .map_err(|err| (502, "Bad Gateway", format!("read guest RPC failed: {err}")))?;

    // If a PureFsPushdown call hit a kernel pseudo-path (`/proc`, `/sys`, `/dev`, `/run`)
    // or exceeded `dormant_upper/` quota while `Dormant`, transparently coalesce an
    // auto-wake to `Running` and retry the exact RPC once against the live guest agent.
    if served_dormant
        && state.config.auto_resume
        && matches!(&response.payload, GuestPayload::Error { code, .. } if code == "wake_required")
    {
        state.route_cache.remove(sandbox_id);
        let (mut live_mux, _) = open_agent_stream_with_intent(
            state,
            sandbox_id,
            expected_tenant,
            DormantRequestIntent::LiveComputeRequired,
        )
        .await?;
        let retry_frame = GuestFrame {
            version: GUEST_PROTOCOL_VERSION,
            request_id: next_request_id(),
            payload,
        };
        write_guest_frame(&mut live_mux, &retry_frame)
            .await
            .map_err(|err| {
                (
                    502,
                    "Bad Gateway",
                    format!("write guest RPC retry failed: {err}"),
                )
            })?;
        let retry_resp = read_guest_frame(&mut live_mux).await.map_err(|err| {
            (
                502,
                "Bad Gateway",
                format!("read guest RPC retry failed: {err}"),
            )
        })?;
        return Ok(retry_resp.payload);
    }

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
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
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
    let reply = match execute_single_guest_rpc_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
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
    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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
                    if client.write_all(head).await.is_err() {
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
    let framed = [header.as_bytes(), bytes, b"\r\n"].concat();
    client.write_all(&framed).await
}

async fn write_binary_archive_chunk<S>(mux: &mut S, request_id: u64, chunk: &[u8]) -> io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let payload_len = BINARY_ARCHIVE_CHUNK_HEADER_LEN
        .checked_add(chunk.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    if payload_len > MAX_GUEST_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest frame exceeds maximum size",
        ));
    }
    let len = u32::try_from(payload_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    let mut header = [0_u8; 4 + BINARY_ARCHIVE_CHUNK_HEADER_LEN];
    header[..4].copy_from_slice(&len.to_be_bytes());
    header[4] = BINARY_ARCHIVE_CHUNK_TAG;
    header[5..7].copy_from_slice(&GUEST_PROTOCOL_VERSION.to_be_bytes());
    header[7..15].copy_from_slice(&request_id.to_be_bytes());
    mux.write_all(&header).await?;
    mux.write_all(chunk).await
}

async fn send_archive_chunks<S>(
    mux: &mut S,
    request_id: u64,
    data: &[u8],
) -> Result<(), (u16, &'static str, String)>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    for chunk in data.chunks(ARCHIVE_STREAM_CHUNK_BYTES) {
        if chunk.is_empty() {
            continue;
        }
        write_binary_archive_chunk(mux, request_id, chunk)
            .await
            .map_err(|err| {
                (
                    502,
                    "Bad Gateway",
                    format!("write archive upload chunk failed: {err}"),
                )
            })?;
    }
    Ok(())
}

async fn stream_chunked_archive_to_guest<S>(
    client: &mut TcpStream,
    mux: &mut S,
    request_id: u64,
    mut buf: Vec<u8>,
    max_total_bytes: usize,
) -> Result<(), (u16, &'static str, String)>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let mut cursor = 0_usize;
    let mut total_sent = 0_usize;
    let mut tmp = vec![0_u8; ARCHIVE_STREAM_CHUNK_BYTES];

    loop {
        while buf[cursor..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .is_none()
        {
            if buf.len() - cursor > 1024 {
                return Err((400, "Bad Request", "chunk header line too long".to_owned()));
            }
            let n = timeout(BODY_READ_TIMEOUT, client.read(&mut tmp[..4096]))
                .await
                .map_err(|_| (408, "Request Timeout", "chunked read timeout".to_owned()))?
                .map_err(|err| (400, "Bad Request", format!("chunked read error: {err}")))?;
            if n == 0 {
                return Err((400, "Bad Request", "truncated chunked body".to_owned()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let rel_end = buf[cursor..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(0);
        let size_line = std::str::from_utf8(&buf[cursor..cursor + rel_end])
            .map_err(|_| (400, "Bad Request", "invalid chunk size UTF-8".to_owned()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_line, 16)
            .map_err(|_| (400, "Bad Request", "invalid hex chunk size".to_owned()))?;
        cursor += rel_end + 2;
        if chunk_size == 0 {
            return Ok(());
        }
        total_sent = total_sent.checked_add(chunk_size).ok_or_else(|| {
            (
                413,
                "Payload Too Large",
                "archive upload size overflow".to_owned(),
            )
        })?;
        if total_sent > max_total_bytes {
            return Err((
                413,
                "Payload Too Large",
                format!("archive upload exceeds {max_total_bytes} bytes"),
            ));
        }

        let mut remaining = chunk_size;
        while remaining > 0 {
            if cursor < buf.len() {
                let avail = (buf.len() - cursor).min(remaining);
                send_archive_chunks(mux, request_id, &buf[cursor..cursor + avail]).await?;
                cursor += avail;
                remaining -= avail;
                if cursor == buf.len() {
                    buf.clear();
                    cursor = 0;
                }
            } else {
                let want = remaining.min(tmp.len());
                let n = timeout(BODY_READ_TIMEOUT, client.read(&mut tmp[..want]))
                    .await
                    .map_err(|_| (408, "Request Timeout", "chunked read timeout".to_owned()))?
                    .map_err(|err| (400, "Bad Request", format!("chunked read error: {err}")))?;
                if n == 0 {
                    return Err((400, "Bad Request", "truncated chunked body".to_owned()));
                }
                send_archive_chunks(mux, request_id, &tmp[..n]).await?;
                remaining -= n;
            }
        }

        // Consume trailing CRLF terminating this HTTP chunk.
        while buf.len() - cursor < 2 {
            let n = timeout(BODY_READ_TIMEOUT, client.read(&mut tmp[..4096]))
                .await
                .map_err(|_| (408, "Request Timeout", "chunked read timeout".to_owned()))?
                .map_err(|err| (400, "Bad Request", format!("chunked read error: {err}")))?;
            if n == 0 {
                return Err((400, "Bad Request", "truncated chunked body".to_owned()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[cursor..cursor + 2] != b"\r\n" {
            return Err((400, "Bad Request", "missing CRLF after chunk".to_owned()));
        }
        cursor += 2;
        if cursor > 0 && cursor >= buf.len() / 2 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_agent_archive_upload_streaming(
    client: &mut TcpStream,
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    query: &str,
    leftover: Vec<u8>,
    content_length: Option<usize>,
    is_chunked: bool,
) {
    // Fail closed against CL.TE / TE.CL HTTP request smuggling (RFC 9112 §6.3).
    if content_length.is_some() && is_chunked {
        let _ = send_simple_response(
            client,
            400,
            "Bad Request",
            "conflicting Content-Length and Transfer-Encoding headers",
        )
        .await;
        return;
    }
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
    let effective_limit = max_bytes
        .and_then(|v| usize::try_from(v).ok())
        .map_or(MAX_AGENT_ARCHIVE_BYTES, |v| v.min(MAX_AGENT_ARCHIVE_BYTES));

    if let Some(expected) = content_length
        && expected > effective_limit
    {
        let _ = send_simple_response(
            client,
            413,
            "Payload Too Large",
            &format!("archive upload exceeds {effective_limit} bytes"),
        )
        .await;
        return;
    }
    if content_length.is_none() && !is_chunked && leftover.len() > effective_limit {
        let _ = send_simple_response(
            client,
            413,
            "Payload Too Large",
            &format!("archive upload exceeds {effective_limit} bytes"),
        )
        .await;
        return;
    }

    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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

    let stream_res: Result<(), (u16, &'static str, String)> = if let Some(expected) = content_length
    {
        async {
            let mut sent = 0_usize;
            if !leftover.is_empty() {
                let take = leftover.len().min(expected);
                send_archive_chunks(&mut mux, request_id, &leftover[..take]).await?;
                sent += take;
            }
            let mut tmp = vec![0_u8; ARCHIVE_STREAM_CHUNK_BYTES];
            while sent < expected {
                let want = (expected - sent).min(tmp.len());
                let n = timeout(BODY_READ_TIMEOUT, client.read(&mut tmp[..want]))
                    .await
                    .map_err(|_| {
                        (
                            408,
                            "Request Timeout",
                            "timed out reading archive upload body".to_owned(),
                        )
                    })?
                    .map_err(|err| (400, "Bad Request", format!("read body error: {err}")))?;
                if n == 0 {
                    return Err((400, "Bad Request", "truncated HTTP body".to_owned()));
                }
                send_archive_chunks(&mut mux, request_id, &tmp[..n]).await?;
                sent += n;
            }
            Ok(())
        }
        .await
    } else if is_chunked {
        stream_chunked_archive_to_guest(client, &mut mux, request_id, leftover, effective_limit)
            .await
    } else {
        send_archive_chunks(&mut mux, request_id, &leftover).await
    };

    if let Err((status, reason, msg)) = stream_res {
        let _ = send_simple_response(client, status, reason, &msg).await;
        return;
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
    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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
            GuestPayload::ExecFinished { exit_code, .. } => {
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
    let (mut mux, _) = match open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        DormantRequestIntent::LiveComputeRequired,
    )
    .await
    {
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
            GuestPayload::ExecFinished { exit_code, .. } => {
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

/// Native `mabox-edge-proxy` `codex-exec-server-protocol` JSON-RPC 2.0 WebSocket
/// endpoint (`GET /_mabox/agent/{sandbox}/codex-exec-server`, ADR-020 Stage C).
///
/// Upgrades immediately without waking a `Dormant` sandbox:
/// - `initialize` / `initialized` and `fs/*` methods route directly to
///   `DormantLocal` pushdown (`0` vCPU / `0` RAM), escalating via coalesced
///   auto-wake only if a kernel pseudo-path or upper quota demands a live kernel.
/// - `process/start` / `process/terminate` / `process/list` trigger a single
///   coalesced auto-wake (`Dormant -> Running`) and stream `process/output` and
///   `process/exited` JSON-RPC notifications without altering any model-facing
///   tool schema.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_codex_exec_server_websocket(
    mut client: TcpStream,
    state: Arc<EdgeProxyState>,
    sandbox_id: String,
    expected_tenant: Option<String>,
    ws_key: &str,
    selected_subprotocol: Option<&str>,
    leftover: Vec<u8>,
) {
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
        .agent_codex_exec_server_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .stats
        .websocket_upgrades
        .fetch_add(1, Ordering::Relaxed);

    let (ws_read_raw, mut ws_write) = tokio::io::split(client);
    let (ws_tx, mut ws_rx) = mpsc::channel::<WsOutbound>(128);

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

    let mut ws_reader = PrefixedReader::new(leftover, ws_read_raw);
    while let Ok(Some((opcode, payload))) = read_ws_frame(&mut ws_reader).await {
        match opcode {
            0x1 | 0x2 => {
                let Ok(text) = String::from_utf8(payload) else {
                    send_jsonrpc_error(
                        &ws_tx,
                        serde_json::Value::Null,
                        -32700,
                        "invalid UTF-8 JSON-RPC frame",
                        None,
                    )
                    .await;
                    continue;
                };
                let envelope: serde_json::Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(err) => {
                        send_jsonrpc_error(
                            &ws_tx,
                            serde_json::Value::Null,
                            -32700,
                            &format!("JSON-RPC parse error: {err}"),
                            None,
                        )
                        .await;
                        continue;
                    }
                };
                let id = envelope.get("id").cloned();
                let Some(method) = envelope.get("method").and_then(serde_json::Value::as_str)
                else {
                    if let Some(req_id) = id {
                        send_jsonrpc_error(&ws_tx, req_id, -32600, "missing JSON-RPC method", None)
                            .await;
                    }
                    continue;
                };
                let method_owned = method.to_owned();
                let params = envelope
                    .get("params")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let state_c = Arc::clone(&state);
                let sandbox_c = sandbox_id.clone();
                let tenant_c = expected_tenant.clone();
                let tx_c = ws_tx.clone();
                tokio::spawn(async move {
                    dispatch_codex_exec_server_rpc(
                        &state_c,
                        &sandbox_c,
                        tenant_c.as_deref(),
                        id,
                        &method_owned,
                        params,
                        &tx_c,
                    )
                    .await;
                });
            }
            0x8 => {
                let _ = ws_tx
                    .send(WsOutbound::Close {
                        code: 1000,
                        reason: "client closed".to_owned(),
                    })
                    .await;
                break;
            }
            0x9 => {
                let _ = ws_tx.send(WsOutbound::Pong(payload)).await;
            }
            _ => {}
        }
    }

    drop(ws_tx);
    let _ = ws_writer_task.await;
}

async fn send_jsonrpc_text(ws_tx: &mpsc::Sender<WsOutbound>, value: &serde_json::Value) {
    let _ = ws_tx
        .send(WsOutbound::Data {
            opcode: 0x1,
            payload: value.to_string().into_bytes(),
        })
        .await;
}

async fn send_jsonrpc_result(
    ws_tx: &mpsc::Sender<WsOutbound>,
    id: serde_json::Value,
    result: serde_json::Value,
) {
    send_jsonrpc_text(
        ws_tx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }),
    )
    .await;
}

async fn send_jsonrpc_error(
    ws_tx: &mpsc::Sender<WsOutbound>,
    id: serde_json::Value,
    code: i64,
    message: &str,
    data: Option<serde_json::Value>,
) {
    let err_obj = if let Some(extra) = data {
        serde_json::json!({ "code": code, "message": message, "data": extra })
    } else {
        serde_json::json!({ "code": code, "message": message })
    };
    send_jsonrpc_text(
        ws_tx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": err_obj,
        }),
    )
    .await;
}

#[allow(clippy::too_many_lines)]
async fn dispatch_codex_exec_server_rpc(
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    id: Option<serde_json::Value>,
    method: &str,
    params: serde_json::Value,
    ws_tx: &mpsc::Sender<WsOutbound>,
) {
    let intent = classify_edge_agent_intent(method);
    match method {
        "initialize" => {
            if let Some(req_id) = id {
                send_jsonrpc_result(
                    ws_tx,
                    req_id,
                    serde_json::json!({
                        "protocolVersion": "1",
                        "serverInfo": {
                            "name": "mabox-edge-proxy",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "capabilities": {
                            "fs": true,
                            "process": true,
                            "dormantPushdown": true,
                        },
                    }),
                )
                .await;
            }
        }
        "initialized" => {}
        "fs/readFile" | "fs/read" => {
            let Some(req_id) = id else { return };
            let Some(path) = params.get("path").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.path", None).await;
                return;
            };
            let max_bytes = params
                .get("maxBytes")
                .or_else(|| params.get("max_bytes"))
                .and_then(serde_json::Value::as_u64);
            let offset = params.get("offset").and_then(serde_json::Value::as_u64);
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                intent,
                GuestPayload::ReadFile {
                    path: path.to_owned(),
                    max_bytes,
                    offset,
                },
            )
            .await
            {
                Ok(GuestPayload::FileData {
                    data,
                    truncated,
                    total_size_bytes,
                    sha256,
                }) => {
                    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
                    send_jsonrpc_result(
                        ws_tx,
                        req_id,
                        serde_json::json!({
                            "dataBase64": base64_std_encode(&data),
                            "text": String::from_utf8_lossy(&data),
                            "truncated": truncated,
                            "totalSizeBytes": total_size_bytes,
                            "sha256": sha256,
                        }),
                    )
                    .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected FileData reply", None)
                        .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "fs/writeFile" | "fs/write" => {
            let Some(req_id) = id else { return };
            let Some(path) = params.get("path").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.path", None).await;
                return;
            };
            let data = if let Some(b64) = params
                .get("dataBase64")
                .or_else(|| params.get("data_base64"))
                .and_then(serde_json::Value::as_str)
            {
                let Some(decoded) = base64_std_decode(b64) else {
                    send_jsonrpc_error(ws_tx, req_id, -32602, "invalid base64 dataBase64", None)
                        .await;
                    return;
                };
                decoded
            } else if let Some(text) = params.get("content").and_then(serde_json::Value::as_str) {
                text.as_bytes().to_vec()
            } else if let Some(arr) = params.get("data").and_then(serde_json::Value::as_array) {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(byte) = item.as_u64().and_then(|v| u8::try_from(v).ok()) else {
                        send_jsonrpc_error(ws_tx, req_id, -32602, "invalid byte in data", None)
                            .await;
                        return;
                    };
                    out.push(byte);
                }
                out
            } else {
                Vec::new()
            };
            let mode = params
                .get("mode")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let create_parents = params
                .get("createParents")
                .or_else(|| params.get("create_parents"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let expected_sha256 = params
                .get("expectedSha256")
                .or_else(|| params.get("expected_sha256"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                intent,
                GuestPayload::WriteFile {
                    path: path.to_owned(),
                    data,
                    mode,
                    create_parents,
                    expected_sha256,
                },
            )
            .await
            {
                Ok(GuestPayload::FileWritten { bytes }) => {
                    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
                    send_jsonrpc_result(ws_tx, req_id, serde_json::json!({ "bytes": bytes })).await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    let rpc_code = if code == "cas_conflict" {
                        -32009
                    } else {
                        -32000
                    };
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        rpc_code,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected WriteFile reply", None)
                        .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "fs/stat" | "fs/getMetadata" => {
            let Some(req_id) = id else { return };
            let Some(path) = params.get("path").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.path", None).await;
                return;
            };
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                intent,
                GuestPayload::StatPath {
                    path: path.to_owned(),
                },
            )
            .await
            {
                Ok(GuestPayload::PathStat {
                    exists,
                    is_dir,
                    is_file,
                    size_bytes,
                    mode,
                }) => {
                    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
                    send_jsonrpc_result(
                        ws_tx,
                        req_id,
                        serde_json::json!({
                            "exists": exists,
                            "isDirectory": is_dir,
                            "isFile": is_file,
                            "sizeBytes": size_bytes,
                            "mode": mode,
                        }),
                    )
                    .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected StatPath reply", None)
                        .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "fs/readDirectory" | "fs/list" => {
            let Some(req_id) = id else { return };
            let Some(path) = params.get("path").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.path", None).await;
                return;
            };
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                intent,
                GuestPayload::ListDir {
                    path: path.to_owned(),
                },
            )
            .await
            {
                Ok(GuestPayload::DirEntries { entries }) => {
                    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
                    send_jsonrpc_result(ws_tx, req_id, serde_json::json!({ "entries": entries }))
                        .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected ListDir reply", None)
                        .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "fs/walk" | "fs/glob" => {
            let Some(req_id) = id else { return };
            let Some(path) = params.get("path").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.path", None).await;
                return;
            };
            let glob = params
                .get("glob")
                .or_else(|| params.get("pattern"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let max_entries = params
                .get("maxEntries")
                .or_else(|| params.get("max_entries"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let max_depth = params
                .get("maxDepth")
                .or_else(|| params.get("max_depth"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let max_duration_ms = params
                .get("maxDurationMs")
                .or_else(|| params.get("max_duration_ms"))
                .and_then(serde_json::Value::as_u64);
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                intent,
                GuestPayload::WalkGlob {
                    path: path.to_owned(),
                    glob,
                    max_entries,
                    max_depth,
                    max_duration_ms,
                },
            )
            .await
            {
                Ok(GuestPayload::WalkEntries { entries, truncated }) => {
                    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
                    send_jsonrpc_result(
                        ws_tx,
                        req_id,
                        serde_json::json!({
                            "entries": entries,
                            "truncated": truncated,
                        }),
                    )
                    .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected WalkGlob reply", None)
                        .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "fs/grep" => {
            let Some(req_id) = id else { return };
            let Some(path) = params.get("path").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.path", None).await;
                return;
            };
            let Some(pattern) = params.get("pattern").and_then(serde_json::Value::as_str) else {
                send_jsonrpc_error(ws_tx, req_id, -32602, "missing params.pattern", None).await;
                return;
            };
            let case_insensitive = params
                .get("caseInsensitive")
                .or_else(|| params.get("case_insensitive"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let glob = params
                .get("glob")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let max_matches = params
                .get("maxMatches")
                .or_else(|| params.get("max_matches"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let max_output_bytes = params
                .get("maxOutputBytes")
                .or_else(|| params.get("max_output_bytes"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let max_file_bytes = params
                .get("maxFileBytes")
                .or_else(|| params.get("max_file_bytes"))
                .and_then(serde_json::Value::as_u64);
            let max_depth = params
                .get("maxDepth")
                .or_else(|| params.get("max_depth"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let max_duration_ms = params
                .get("maxDurationMs")
                .or_else(|| params.get("max_duration_ms"))
                .and_then(serde_json::Value::as_u64);
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                intent,
                GuestPayload::Grep {
                    path: path.to_owned(),
                    pattern: pattern.to_owned(),
                    case_insensitive,
                    glob,
                    max_matches,
                    max_output_bytes,
                    max_file_bytes,
                    max_depth,
                    max_duration_ms,
                },
            )
            .await
            {
                Ok(GuestPayload::GrepMatches {
                    matches,
                    files_searched,
                    truncated,
                }) => {
                    state.stats.agent_fs_total.fetch_add(1, Ordering::Relaxed);
                    send_jsonrpc_result(
                        ws_tx,
                        req_id,
                        serde_json::json!({
                            "matches": matches,
                            "filesSearched": files_searched,
                            "truncated": truncated,
                        }),
                    )
                    .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected Grep reply", None).await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "process/start" | "exec" => {
            let Some(req_id) = id else { return };
            let (program, args) = if let Some(argv) =
                params.get("argv").and_then(serde_json::Value::as_array)
            {
                let mut items = Vec::with_capacity(argv.len());
                for item in argv {
                    let Some(s) = item.as_str() else {
                        send_jsonrpc_error(ws_tx, req_id, -32602, "argv must be strings", None)
                            .await;
                        return;
                    };
                    items.push(s.to_owned());
                }
                let Some((first, rest)) = items.split_first() else {
                    send_jsonrpc_error(ws_tx, req_id, -32602, "argv must not be empty", None).await;
                    return;
                };
                (first.clone(), rest.to_vec())
            } else if let Some(prog) = params.get("program").and_then(serde_json::Value::as_str) {
                if prog.trim().is_empty() {
                    send_jsonrpc_error(ws_tx, req_id, -32602, "program must not be empty", None)
                        .await;
                    return;
                }
                let args: Vec<String> = params
                    .get("args")
                    .and_then(serde_json::Value::as_array)
                    .map_or_default(|arr| {
                        arr.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    });
                (prog.to_owned(), args)
            } else {
                send_jsonrpc_error(
                    ws_tx,
                    req_id,
                    -32602,
                    "missing params.argv or params.program",
                    None,
                )
                .await;
                return;
            };
            let cwd = params
                .get("cwd")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let mut env = BTreeMap::new();
            if let Some(obj) = params.get("env").and_then(serde_json::Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_owned());
                    }
                }
            }
            let timeout_ms = params
                .get("timeoutMs")
                .or_else(|| params.get("timeout_ms"))
                .and_then(serde_json::Value::as_u64);
            let request_id = next_request_id();
            let process_id = params
                .get("processId")
                .or_else(|| params.get("process_id"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map_or_else(|| format!("proc-{request_id}"), ToOwned::to_owned);

            let (mut mux, _) = match open_agent_stream_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                DormantRequestIntent::LiveComputeRequired,
            )
            .await
            {
                Ok(pair) => pair,
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                    return;
                }
            };
            state.stats.agent_exec_total.fetch_add(1, Ordering::Relaxed);
            let frame = GuestFrame {
                version: GUEST_PROTOCOL_VERSION,
                request_id,
                payload: GuestPayload::Exec {
                    program,
                    args,
                    cwd,
                    env,
                    timeout_ms,
                    exec_id: Some(process_id.clone()),
                },
            };
            if let Err(err) = write_guest_frame(&mut mux, &frame).await {
                send_jsonrpc_error(
                    ws_tx,
                    req_id,
                    -32000,
                    &format!("write guest exec frame failed: {err}"),
                    None,
                )
                .await;
                return;
            }

            let mut replied_start = false;
            loop {
                let incoming = match read_guest_frame(&mut mux).await {
                    Ok(f) => f,
                    Err(err) => {
                        if replied_start {
                            send_jsonrpc_text(
                                ws_tx,
                                &serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "method": "process/exited",
                                    "params": {
                                        "processId": process_id,
                                        "exitCode": -1,
                                        "oomKilled": false,
                                        "error": err.to_string(),
                                    },
                                }),
                            )
                            .await;
                        } else {
                            send_jsonrpc_error(
                                ws_tx,
                                req_id,
                                -32000,
                                &format!("read guest exec stream failed: {err}"),
                                None,
                            )
                            .await;
                        }
                        break;
                    }
                };
                match incoming.payload {
                    GuestPayload::Accepted => {
                        if !replied_start {
                            replied_start = true;
                            send_jsonrpc_result(
                                ws_tx,
                                req_id.clone(),
                                serde_json::json!({ "processId": process_id }),
                            )
                            .await;
                        }
                    }
                    GuestPayload::ExecOutput { stream, data } => {
                        if !replied_start {
                            replied_start = true;
                            send_jsonrpc_result(
                                ws_tx,
                                req_id.clone(),
                                serde_json::json!({ "processId": process_id }),
                            )
                            .await;
                        }
                        let stream_name = match stream {
                            GuestOutputStream::Stdout => "stdout",
                            GuestOutputStream::Stderr => "stderr",
                        };
                        send_jsonrpc_text(
                            ws_tx,
                            &serde_json::json!({
                                "jsonrpc": "2.0",
                                "method": "process/output",
                                "params": {
                                    "processId": process_id,
                                    "stream": stream_name,
                                    "chunk": base64_std_encode(&data),
                                    "text": String::from_utf8_lossy(&data),
                                },
                            }),
                        )
                        .await;
                    }
                    GuestPayload::ExecFinished {
                        exit_code,
                        oom_killed,
                    } => {
                        if !replied_start {
                            send_jsonrpc_result(
                                ws_tx,
                                req_id.clone(),
                                serde_json::json!({ "processId": process_id }),
                            )
                            .await;
                        }
                        send_jsonrpc_text(
                            ws_tx,
                            &serde_json::json!({
                                "jsonrpc": "2.0",
                                "method": "process/exited",
                                "params": {
                                    "processId": process_id,
                                    "exitCode": exit_code,
                                    "oomKilled": oom_killed,
                                },
                            }),
                        )
                        .await;
                        break;
                    }
                    GuestPayload::Error { code, message } => {
                        if replied_start {
                            send_jsonrpc_text(
                                ws_tx,
                                &serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "method": "process/exited",
                                    "params": {
                                        "processId": process_id,
                                        "exitCode": -1,
                                        "oomKilled": false,
                                        "code": code,
                                        "error": message,
                                    },
                                }),
                            )
                            .await;
                        } else {
                            send_jsonrpc_error(
                                ws_tx,
                                req_id,
                                -32000,
                                &message,
                                Some(serde_json::json!({ "code": code })),
                            )
                            .await;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        "process/terminate" | "process/signal" => {
            let Some(req_id) = id else { return };
            let process_id = params
                .get("processId")
                .or_else(|| params.get("process_id"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let raw_sig = params.get("signal").and_then(serde_json::Value::as_str);
            let (wire_sig, posix_name) = match normalize_edge_signal_name(raw_sig) {
                Ok(pair) => pair,
                Err(err) => {
                    send_jsonrpc_error(ws_tx, req_id, -32602, &err, None).await;
                    return;
                }
            };
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                DormantRequestIntent::LiveComputeRequired,
                GuestPayload::SignalExec {
                    target_request_id: None,
                    exec_id: process_id,
                    signal: wire_sig.to_owned(),
                },
            )
            .await
            {
                Ok(GuestPayload::ExecSignaled { delivered, pid }) => {
                    send_jsonrpc_result(
                        ws_tx,
                        req_id,
                        serde_json::json!({
                            "delivered": delivered,
                            "pid": pid,
                            "signal": posix_name,
                        }),
                    )
                    .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(ws_tx, req_id, -32603, "unexpected SignalExec reply", None)
                        .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        "process/list" => {
            let Some(req_id) = id else { return };
            match execute_single_guest_rpc_with_intent(
                state,
                sandbox_id,
                expected_tenant,
                DormantRequestIntent::LiveComputeRequired,
                GuestPayload::ListProcesses,
            )
            .await
            {
                Ok(GuestPayload::ProcessList { processes }) => {
                    send_jsonrpc_result(
                        ws_tx,
                        req_id,
                        serde_json::json!({ "processes": processes }),
                    )
                    .await;
                }
                Ok(GuestPayload::Error { code, message }) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &message,
                        Some(serde_json::json!({ "code": code })),
                    )
                    .await;
                }
                Ok(_) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32603,
                        "unexpected ListProcesses reply",
                        None,
                    )
                    .await;
                }
                Err((status, _, msg)) => {
                    send_jsonrpc_error(
                        ws_tx,
                        req_id,
                        -32000,
                        &msg,
                        Some(serde_json::json!({ "httpStatus": status })),
                    )
                    .await;
                }
            }
        }
        other => {
            if let Some(req_id) = id {
                send_jsonrpc_error(
                    ws_tx,
                    req_id,
                    -32601,
                    &format!("unsupported codex-exec-server method {other:?}"),
                    None,
                )
                .await;
            }
        }
    }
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
    if let GuestPayload::ArchiveChunk { data } = &frame.payload {
        let payload_len = BINARY_ARCHIVE_CHUNK_HEADER_LEN
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
        if payload_len > MAX_GUEST_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guest frame exceeds maximum size",
            ));
        }
        let len = u32::try_from(payload_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
        let mut header = [0_u8; 4 + BINARY_ARCHIVE_CHUNK_HEADER_LEN];
        header[..4].copy_from_slice(&len.to_be_bytes());
        header[4] = BINARY_ARCHIVE_CHUNK_TAG;
        header[5..7].copy_from_slice(&frame.version.to_be_bytes());
        header[7..15].copy_from_slice(&frame.request_id.to_be_bytes());
        writer.write_all(&header).await?;
        writer.write_all(data).await?;
        return writer.flush().await;
    }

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
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    let frame = if buf.first() == Some(&BINARY_ARCHIVE_CHUNK_TAG) {
        if buf.len() < BINARY_ARCHIVE_CHUNK_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated binary archive chunk header",
            ));
        }
        let version = u16::from_be_bytes([buf[1], buf[2]]);
        let request_id = u64::from_be_bytes([
            buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10],
        ]);
        let data_len = buf.len() - BINARY_ARCHIVE_CHUNK_HEADER_LEN;
        buf.copy_within(BINARY_ARCHIVE_CHUNK_HEADER_LEN.., 0);
        buf.truncate(data_len);
        GuestFrame {
            version,
            request_id,
            payload: GuestPayload::ArchiveChunk { data: buf },
        }
    } else {
        serde_json::from_slice(&buf)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
    };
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
                payload: GuestPayload::ExecFinished {
                    exit_code: 0,
                    oom_killed: false,
                },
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn codex_exec_server_ws_and_intent_aware_dormant_routing_and_coalesced_wake() {
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::AtomicUsize;

        use crate::edge_proxy::{
            EdgeProxyConfig, EdgeProxyHandle, EdgeRouteResolver, SandboxRouteInfo,
        };
        use crate::ingress_tunnel::{
            DormantAgentConnector, SandboxIngressTarget, WorkerIngressRegistry,
            WorkerTunnelPoolHandle,
        };

        async fn http_post_json(
            addr: std::net::SocketAddr,
            path: &str,
            token: &str,
            body: &str,
        ) -> (u16, serde_json::Value) {
            let mut stream = TcpStream::connect(addr).await.expect("connect edge");
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.expect("write req");
            stream.flush().await.expect("flush req");
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.expect("read resp");
            let text = String::from_utf8_lossy(&raw);
            let (head, body_str) = text.split_once("\r\n\r\n").expect("http split");
            let status: u16 = head
                .lines()
                .next()
                .expect("status line")
                .split_whitespace()
                .nth(1)
                .expect("status code")
                .parse()
                .expect("parse status");
            let json = serde_json::from_str(body_str.trim()).expect("parse resp json");
            (status, json)
        }

        async fn write_masked_ws_text<W: AsyncWrite + Unpin>(writer: &mut W, text: &str) {
            let payload = text.as_bytes();
            let mask = [0x11_u8, 0x22, 0x33, 0x44];
            let mut out = Vec::with_capacity(14 + payload.len());
            out.push(0x81); // FIN + Text
            if payload.len() < 126 {
                out.push(0x80 | u8::try_from(payload.len()).expect("len < 126"));
            } else {
                out.push(0x80 | 0x7e);
                out.extend_from_slice(
                    &u16::try_from(payload.len()).expect("len u16").to_be_bytes(),
                );
            }
            out.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ mask[i % 4]);
            }
            writer.write_all(&out).await.expect("write ws text");
            writer.flush().await.expect("flush ws text");
        }

        struct StatefulDormantResolver {
            observed: StdMutex<String>,
            fence: AtomicU64,
            wake_calls: Arc<AtomicUsize>,
            worker_registry: Arc<WorkerIngressRegistry>,
            live_addr: std::net::SocketAddr,
        }

        impl EdgeRouteResolver for StatefulDormantResolver {
            fn lookup_route<'a>(
                &'a self,
                sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                let id = sandbox_id.to_owned();
                let obs = self.observed.lock().expect("obs").clone();
                let fence = self.fence.load(Ordering::Acquire);
                Box::pin(async move {
                    Ok(Some(SandboxRouteInfo {
                        tenant: "acme".to_owned(),
                        sandbox: id,
                        pool: "default".to_owned(),
                        desired: Some("running".to_owned()),
                        observed: obs,
                        assigned_node: Some("node-stage-c".to_owned()),
                        revision: 1,
                        runtime_generation: 1,
                        fence_token: fence,
                        connection_parking: mabox_core::ConnectionParkingConfig::default(),
                    }))
                })
            }

            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                let wake_calls = Arc::clone(&self.wake_calls);
                let worker_registry = Arc::clone(&self.worker_registry);
                let live_addr = self.live_addr;
                Box::pin(async move {
                    wake_calls.fetch_add(1, Ordering::SeqCst);
                    // Hold briefly so concurrent callers coalesce behind this single leader!
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    worker_registry.register(
                        "sb-stage-c".to_owned(),
                        SandboxIngressTarget::DualTcp {
                            ingress_addr: live_addr,
                            agent_addr: live_addr,
                        },
                    );
                    self.fence.store(8, Ordering::Release);
                    *self.observed.lock().expect("obs") = "running".to_owned();
                    Ok(())
                })
            }
        }

        // Mock live guest agent TCP listener (handles Exec once sandbox wakes to Running).
        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind live guest");
        let live_addr = live_listener.local_addr().expect("live addr");
        let live_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = live_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    while let Ok(frame) = read_guest_frame(&mut sock).await {
                        match frame.payload {
                            GuestPayload::Exec { program, args, .. } => {
                                let _ = write_guest_frame(
                                    &mut sock,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: frame.request_id,
                                        payload: GuestPayload::Accepted,
                                    },
                                )
                                .await;
                                let msg = format!("ran:{program}:{}", args.join(","));
                                let _ = write_guest_frame(
                                    &mut sock,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: frame.request_id,
                                        payload: GuestPayload::ExecOutput {
                                            stream: GuestOutputStream::Stdout,
                                            data: msg.into_bytes(),
                                        },
                                    },
                                )
                                .await;
                                let _ = write_guest_frame(
                                    &mut sock,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: frame.request_id,
                                        payload: GuestPayload::ExecFinished {
                                            exit_code: 0,
                                            oom_killed: false,
                                        },
                                    },
                                )
                                .await;
                            }
                            _ => {
                                let _ = write_guest_frame(
                                    &mut sock,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: frame.request_id,
                                        payload: GuestPayload::Error {
                                            code: "unsupported".to_owned(),
                                            message: "mock live".to_owned(),
                                        },
                                    },
                                )
                                .await;
                            }
                        }
                    }
                });
            }
        });

        let worker_registry = Arc::new(WorkerIngressRegistry::new());
        let expected_sha = "a".repeat(64);
        let expected_sha_c = expected_sha.clone();
        let dormant_connector: DormantAgentConnector = Arc::new(move |_sb, _fence| {
            let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
            let sha = expected_sha_c.clone();
            tokio::spawn(async move {
                while let Ok(frame) = read_guest_frame(&mut server_side).await {
                    let reply = match frame.payload {
                        GuestPayload::ReadFile { offset, .. } => GuestPayload::FileData {
                            data: if offset.unwrap_or(0) > 0 {
                                b"range".to_vec()
                            } else {
                                b"full-range".to_vec()
                            },
                            truncated: offset.unwrap_or(0) > 0,
                            total_size_bytes: Some(10),
                            sha256: if offset.unwrap_or(0) == 0 {
                                Some(sha.clone())
                            } else {
                                None
                            },
                        },
                        GuestPayload::WriteFile {
                            data,
                            expected_sha256,
                            ..
                        } => {
                            if let Some(exp) = expected_sha256
                                && exp != sha
                            {
                                GuestPayload::Error {
                                    code: "cas_conflict".to_owned(),
                                    message: "CAS mismatch".to_owned(),
                                }
                            } else {
                                GuestPayload::FileWritten {
                                    bytes: u64::try_from(data.len()).unwrap_or(0),
                                }
                            }
                        }
                        GuestPayload::WalkGlob { path, .. } => GuestPayload::WalkEntries {
                            entries: vec![GuestWalkEntry {
                                path: format!("{path}/main.rs"),
                                is_dir: false,
                                is_file: true,
                                size_bytes: 10,
                                mode: 0o100_644,
                            }],
                            truncated: false,
                        },
                        GuestPayload::Grep { path, pattern, .. } => GuestPayload::GrepMatches {
                            matches: vec![GuestGrepMatch {
                                path: format!("{path}/main.rs"),
                                line_number: 1,
                                line: format!("matched {pattern}"),
                            }],
                            files_searched: 1,
                            truncated: false,
                        },
                        _ => GuestPayload::Error {
                            code: "wake_required".to_owned(),
                            message: "compute wake required".to_owned(),
                        },
                    };
                    if write_guest_frame(
                        &mut server_side,
                        &GuestFrame {
                            version: GUEST_PROTOCOL_VERSION,
                            request_id: frame.request_id,
                            payload: reply,
                        },
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
            });
            Ok(client_side)
        });
        worker_registry.set_dormant_agent_connector(dormant_connector);
        worker_registry.register(
            "sb-stage-c".to_owned(),
            SandboxIngressTarget::DormantLocal { fence_token: 7 },
        );

        let wake_calls = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(StatefulDormantResolver {
            observed: StdMutex::new("dormant".to_owned()),
            fence: AtomicU64::new(7),
            wake_calls: Arc::clone(&wake_calls),
            worker_registry: Arc::clone(&worker_registry),
            live_addr,
        });

        let edge = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            EdgeProxyConfig {
                control_api_token: Some("edge-secret".to_owned()),
                node_registration_token: Some("tun-tok".to_owned()),
                auto_resume: true,
                auto_resume_timeout: Duration::from_secs(5),
                ..EdgeProxyConfig::default()
            },
            resolver,
        )
        .await
        .expect("bind edge");

        let _pool = WorkerTunnelPoolHandle::spawn(
            vec![edge.tunnel_addr().to_string()],
            "node-stage-c".to_owned(),
            "default".to_owned(),
            "tun-tok".to_owned(),
            Duration::from_millis(50),
            Arc::clone(&worker_registry),
        )
        .expect("spawn tunnel");

        for _ in 0..50 {
            if edge.tunnel_registry().get("node-stage-c").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(edge.tunnel_registry().get("node-stage-c").is_some());

        // 1) Pure HTTP FS pushdown (range read, CAS 409/200, walk, grep) stays at 0 wakes!
        let (st, read_json) = http_post_json(
            edge.public_addr(),
            "/_mabox/agent/sb-stage-c/fs/read",
            "edge-secret",
            r#"{"path":"/workspace/main.rs","offset":5,"max_bytes":5}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(read_json["text"], "range");
        assert_eq!(read_json["total_size_bytes"], 10);

        let (st_conflict, conflict_json) = http_post_json(
            edge.public_addr(),
            "/_mabox/agent/sb-stage-c/fs/write",
            "edge-secret",
            &format!(
                r#"{{"path":"/workspace/main.rs","content":"bad","expected_sha256":"{}"}}"#,
                "0".repeat(64)
            ),
        )
        .await;
        assert_eq!(st_conflict, 409);
        assert_eq!(conflict_json["code"], "cas_conflict");

        let (st_ok, ok_json) = http_post_json(
            edge.public_addr(),
            "/_mabox/agent/sb-stage-c/fs/write",
            "edge-secret",
            &format!(
                r#"{{"path":"/workspace/main.rs","content":"good","expected_sha256":"{expected_sha}"}}"#
            ),
        )
        .await;
        assert_eq!(st_ok, 200);
        assert_eq!(ok_json["bytes"], 4);

        let (st_walk, walk_json) = http_post_json(
            edge.public_addr(),
            "/_mabox/agent/sb-stage-c/fs/walk",
            "edge-secret",
            r#"{"path":"/workspace","glob":"*.rs"}"#,
        )
        .await;
        assert_eq!(st_walk, 200);
        assert_eq!(walk_json["entries"][0]["path"], "/workspace/main.rs");

        let (st_grep, grep_json) = http_post_json(
            edge.public_addr(),
            "/_mabox/agent/sb-stage-c/fs/grep",
            "edge-secret",
            r#"{"path":"/workspace","pattern":"fn main"}"#,
        )
        .await;
        assert_eq!(st_grep, 200);
        assert_eq!(grep_json["matches"][0]["line"], "matched fn main");
        assert_eq!(
            wake_calls.load(Ordering::SeqCst),
            0,
            "Pure FS pushdown must incur ZERO compute wakes"
        );

        // 2) Native `codex-exec-server` WebSocket: upgrades & serves FS ops at 0 wakes,
        //    then coalesces two concurrent `process/start` calls into ONE wake!
        let mut ws = TcpStream::connect(edge.public_addr())
            .await
            .expect("connect ws");
        let upgrade_req = "GET /_mabox/agent/sb-stage-c/codex-exec-server HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer edge-secret\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws.write_all(upgrade_req.as_bytes())
            .await
            .expect("write ws upgrade");
        let mut head_buf = Vec::new();
        let mut byte = [0_u8; 1];
        while !head_buf.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).await.expect("read ws head");
            head_buf.push(byte[0]);
        }
        let head_str = String::from_utf8_lossy(&head_buf);
        assert!(head_str.starts_with("HTTP/1.1 101"), "head={head_str}");
        assert_eq!(wake_calls.load(Ordering::SeqCst), 0);

        let (ws_r, mut ws_w) = tokio::io::split(ws);
        let mut ws_reader = PrefixedReader::new(Vec::new(), ws_r);

        // initialize + fs/readFile + fs/grep all stay in Dormant (0 wakes!).
        write_masked_ws_text(
            &mut ws_w,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await;
        let (_, p1) = read_ws_frame(&mut ws_reader)
            .await
            .expect("init")
            .expect("frame");
        let v1: serde_json::Value = serde_json::from_slice(&p1).expect("init json");
        assert_eq!(v1["result"]["capabilities"]["dormantPushdown"], true);

        write_masked_ws_text(
            &mut ws_w,
            r#"{"jsonrpc":"2.0","id":2,"method":"fs/readFile","params":{"path":"/workspace/main.rs","offset":5,"maxBytes":5}}"#,
        )
        .await;
        let (_, p2) = read_ws_frame(&mut ws_reader)
            .await
            .expect("fs/readFile")
            .expect("frame");
        let v2: serde_json::Value = serde_json::from_slice(&p2).expect("read json");
        assert_eq!(v2["result"]["text"], "range");
        assert_eq!(
            wake_calls.load(Ordering::SeqCst),
            0,
            "codex-exec-server FS calls must incur ZERO wakes"
        );

        // Send TWO concurrent `process/start` calls -> MUST coalesce into ONE wake!
        write_masked_ws_text(
            &mut ws_w,
            r#"{"jsonrpc":"2.0","id":3,"method":"process/start","params":{"processId":"p-1","argv":["/bin/echo","one"]}}"#,
        )
        .await;
        write_masked_ws_text(
            &mut ws_w,
            r#"{"jsonrpc":"2.0","id":4,"method":"process/start","params":{"processId":"p-2","argv":["/bin/echo","two"]}}"#,
        )
        .await;

        let mut seen_exited = 0_usize;
        let mut seen_outputs = Vec::new();
        for _ in 0..6 {
            let (_, raw) = timeout(Duration::from_secs(5), read_ws_frame(&mut ws_reader))
                .await
                .expect("ws msg timeout")
                .expect("ws read")
                .expect("ws frame");
            let msg: serde_json::Value = serde_json::from_slice(&raw).expect("ws json");
            if msg.get("method").and_then(serde_json::Value::as_str) == Some("process/output") {
                seen_outputs.push(msg["params"]["text"].as_str().unwrap_or("").to_owned());
            } else if msg.get("method").and_then(serde_json::Value::as_str)
                == Some("process/exited")
            {
                assert_eq!(msg["params"]["exitCode"], 0);
                assert_eq!(msg["params"]["oomKilled"], false);
                seen_exited += 1;
            }
        }
        assert_eq!(seen_exited, 2);
        seen_outputs.sort();
        assert_eq!(seen_outputs, vec!["ran:/bin/echo:one", "ran:/bin/echo:two"]);
        assert_eq!(
            wake_calls.load(Ordering::SeqCst),
            1,
            "concurrent process/start calls on Dormant must coalesce into EXACTLY ONE wake!"
        );
        let stats = edge.stats();
        assert_eq!(stats.dormant_wake_triggers, 1);
        assert!(stats.dormant_wake_coalesced >= 1);
        assert!(stats.dormant_fs_pushdown_total >= 5);
        assert_eq!(stats.agent_codex_exec_server_total, 1);

        live_task.abort();
        edge.shutdown();
    }

    struct ArchiveTestResolver {
        node_id: String,
    }

    impl crate::edge_proxy::EdgeRouteResolver for ArchiveTestResolver {
        fn lookup_route<'a>(
            &'a self,
            sandbox_id: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Option<crate::edge_proxy::SandboxRouteInfo>, String>,
                    > + Send
                    + 'a,
            >,
        > {
            let sb = sandbox_id.to_owned();
            let node_id = self.node_id.clone();
            Box::pin(async move {
                Ok(Some(crate::edge_proxy::SandboxRouteInfo {
                    tenant: "acme".to_owned(),
                    sandbox: sb,
                    pool: "default".to_owned(),
                    desired: Some("running".to_owned()),
                    observed: "running".to_owned(),
                    assigned_node: Some(node_id),
                    revision: 1,
                    runtime_generation: 1,
                    fence_token: 1,
                    connection_parking: mabox_core::ConnectionParkingConfig::default(),
                }))
            })
        }

        fn trigger_resume<'a>(
            &'a self,
            _route: &'a crate::edge_proxy::SandboxRouteInfo,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn spawn_archive_counting_guest_mock()
    -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind live guest mock");
        let addr = listener.local_addr().expect("live addr");
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut total_bytes = 0_u64;
                    let mut active_req_id = 0_u64;
                    while let Ok(frame) = read_guest_frame(&mut stream).await {
                        match frame.payload {
                            GuestPayload::ArchiveUploadStart { .. } => {
                                active_req_id = frame.request_id;
                                total_bytes = 0;
                            }
                            GuestPayload::ArchiveChunk { data } => {
                                assert_eq!(frame.request_id, active_req_id);
                                total_bytes = total_bytes
                                    .saturating_add(u64::try_from(data.len()).unwrap_or(0));
                            }
                            GuestPayload::ArchiveUploadEnd => {
                                let reply = GuestFrame {
                                    version: GUEST_PROTOCOL_VERSION,
                                    request_id: active_req_id,
                                    payload: GuestPayload::ArchiveFinished {
                                        total_bytes,
                                        entries: 1,
                                    },
                                };
                                let _ = write_guest_frame(&mut stream, &reply).await;
                                break;
                            }
                            GuestPayload::ArchiveDownload { .. } => {
                                let req_id = frame.request_id;
                                let _ = write_guest_frame(
                                    &mut stream,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: req_id,
                                        payload: GuestPayload::ArchiveChunk {
                                            data: b"hello".to_vec(),
                                        },
                                    },
                                )
                                .await;
                                let _ = write_guest_frame(
                                    &mut stream,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: req_id,
                                        payload: GuestPayload::ArchiveChunk { data: Vec::new() },
                                    },
                                )
                                .await;
                                let _ = write_guest_frame(
                                    &mut stream,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: req_id,
                                        payload: GuestPayload::ArchiveChunk {
                                            data: b"-world".to_vec(),
                                        },
                                    },
                                )
                                .await;
                                let _ = write_guest_frame(
                                    &mut stream,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: req_id,
                                        payload: GuestPayload::ArchiveFinished {
                                            total_bytes: 11,
                                            entries: 1,
                                        },
                                    },
                                )
                                .await;
                                break;
                            }
                            GuestPayload::RawFileUpload { path, bytes, .. } => {
                                let req_id = frame.request_id;
                                if path == "/fail" {
                                    let _ = write_guest_frame(
                                        &mut stream,
                                        &GuestFrame {
                                            version: GUEST_PROTOCOL_VERSION,
                                            request_id: req_id,
                                            payload: GuestPayload::Error {
                                                code: "fs_error".to_owned(),
                                                message: "denied".to_owned(),
                                            },
                                        },
                                    )
                                    .await;
                                    break;
                                }
                                let mut buf = vec![0_u8; usize::try_from(bytes).unwrap_or(0)];
                                if matches!(
                                    timeout(
                                        Duration::from_millis(500),
                                        stream.read_exact(&mut buf),
                                    )
                                    .await,
                                    Ok(Ok(_))
                                ) {
                                    let _ = write_guest_frame(
                                        &mut stream,
                                        &GuestFrame {
                                            version: GUEST_PROTOCOL_VERSION,
                                            request_id: req_id,
                                            payload: GuestPayload::FileWritten { bytes },
                                        },
                                    )
                                    .await;
                                }
                                break;
                            }
                            GuestPayload::RawFileDownload {
                                path,
                                offset,
                                length,
                                ..
                            } => {
                                let req_id = frame.request_id;
                                if path == "/missing" {
                                    let _ = write_guest_frame(
                                        &mut stream,
                                        &GuestFrame {
                                            version: GUEST_PROTOCOL_VERSION,
                                            request_id: req_id,
                                            payload: GuestPayload::Error {
                                                code: "fs_error".to_owned(),
                                                message: "not found".to_owned(),
                                            },
                                        },
                                    )
                                    .await;
                                    break;
                                }
                                let full_data: Vec<u8> = if path == "/empty" {
                                    Vec::new()
                                } else if path == "/patterned" {
                                    (0..1024_u32)
                                        .map(|i| u8::try_from(i % 251).unwrap_or(0))
                                        .collect()
                                } else {
                                    vec![0x5A_u8; 5 * 1024 * 1024]
                                };
                                let total = full_data.len() as u64;
                                let slice: &[u8] = if offset.is_some() || length.is_some() {
                                    let start =
                                        usize::try_from(offset.unwrap_or(0)).unwrap_or(usize::MAX);
                                    if full_data.is_empty() || start >= full_data.len() {
                                        let _ = write_guest_frame(
                                            &mut stream,
                                            &GuestFrame {
                                                version: GUEST_PROTOCOL_VERSION,
                                                request_id: req_id,
                                                payload: GuestPayload::Error {
                                                    code: "range_not_satisfiable".to_owned(),
                                                    message: format!("bytes */{total}"),
                                                },
                                            },
                                        )
                                        .await;
                                        break;
                                    }
                                    let avail = full_data.len() - start;
                                    let want = length.map_or(avail, |l| {
                                        usize::try_from(l).unwrap_or(avail).min(avail)
                                    });
                                    &full_data[start..start + want]
                                } else {
                                    &full_data
                                };
                                let _ = write_guest_frame(
                                    &mut stream,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: req_id,
                                        payload: GuestPayload::RawFileReady {
                                            bytes: slice.len() as u64,
                                            total_bytes: Some(total),
                                        },
                                    },
                                )
                                .await;
                                if !slice.is_empty() {
                                    let _ = stream.write_all(slice).await;
                                }
                                let _ = stream.flush().await;
                                break;
                            }
                            GuestPayload::RemovePath { path, recursive } => {
                                let req_id = frame.request_id;
                                let payload = if path == "/" {
                                    GuestPayload::Error {
                                        code: "fs_error".to_owned(),
                                        message: "root forbidden".to_owned(),
                                    }
                                } else {
                                    GuestPayload::PathRemoved {
                                        removed: !recursive || path != "/absent",
                                    }
                                };
                                let _ = write_guest_frame(
                                    &mut stream,
                                    &GuestFrame {
                                        version: GUEST_PROTOCOL_VERSION,
                                        request_id: req_id,
                                        payload,
                                    },
                                )
                                .await;
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    async fn send_archive_http_request(
        addr: std::net::SocketAddr,
        headers: &str,
        chunks: &[&[u8]],
        chunked: bool,
    ) -> String {
        let mut client = TcpStream::connect(addr).await.expect("connect edge");
        client
            .write_all(headers.as_bytes())
            .await
            .expect("write head");
        for part in chunks {
            if chunked {
                let hdr = format!("{:x}\r\n", part.len());
                client.write_all(hdr.as_bytes()).await.expect("chunk hdr");
                client.write_all(part).await.expect("chunk body");
                client.write_all(b"\r\n").await.expect("chunk crlf");
            } else {
                client.write_all(part).await.expect("write body");
            }
        }
        if chunked {
            client.write_all(b"0\r\n\r\n").await.expect("final chunk");
        }
        client.flush().await.expect("flush");
        let _ = client.shutdown().await;
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.expect("read resp");
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn streaming_archive_upload_exceeds_4mib_and_enforces_limit() {
        use crate::edge_proxy::{EdgeProxyConfig, EdgeProxyHandle};
        use crate::ingress_tunnel::{
            SandboxIngressTarget, WorkerIngressRegistry, WorkerTunnelPoolHandle,
        };

        let (live_addr, live_task) = spawn_archive_counting_guest_mock().await;
        let edge = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            EdgeProxyConfig {
                control_api_token: Some("edge-secret".to_owned()),
                node_registration_token: Some("tok-archive".to_owned()),
                ..EdgeProxyConfig::default()
            },
            Arc::new(ArchiveTestResolver {
                node_id: "node-arch".to_owned(),
            }),
        )
        .await
        .expect("bind edge");

        let registry = Arc::new(WorkerIngressRegistry::new());
        registry.register(
            "sb-arch".to_owned(),
            SandboxIngressTarget::DualTcp {
                ingress_addr: live_addr,
                agent_addr: live_addr,
            },
        );
        let _tunnel = WorkerTunnelPoolHandle::spawn(
            vec![edge.tunnel_addr().to_string()],
            "node-arch".to_owned(),
            "default".to_owned(),
            "tok-archive".to_owned(),
            Duration::from_millis(50),
            registry,
        )
        .expect("spawn tunnel");
        for _ in 0..50 {
            if edge.tunnel_registry().get("node-arch").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(edge.tunnel_registry().get("node-arch").is_some());

        // 1. Stream a 5 MiB (> 4 MiB MAX_AGENT_BODY_BYTES) archive upload via Content-Length.
        let payload_len = 5 * 1024 * 1024;
        let payload = vec![b'A'; payload_len];
        let head = format!(
            "PUT /_mabox/agent/sb-arch/archive?path=%2Ftmp&create_parents=true HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: {payload_len}\r\n\
             Connection: close\r\n\r\n"
        );
        let text = send_archive_http_request(edge.public_addr(), &head, &[&payload], false).await;
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "expected 200, got: {text}"
        );
        let (_, body_str) = text.split_once("\r\n\r\n").expect("split");
        let json: serde_json::Value = serde_json::from_str(body_str.trim()).expect("json");
        assert_eq!(json["total_bytes"], payload_len as u64);

        // 2. Stream a 5 MiB archive upload via Transfer-Encoding: chunked.
        let chunked_head = "PUT /_mabox/agent/sb-arch/archive?path=%2Ftmp&create_parents=true HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n";
        let parts: Vec<&[u8]> = payload.chunks(256 * 1024).collect();
        let text_c =
            send_archive_http_request(edge.public_addr(), chunked_head, &parts, true).await;
        assert!(
            text_c.starts_with("HTTP/1.1 200"),
            "expected 200 for chunked, got: {text_c}"
        );
        let (_, body_c) = text_c.split_once("\r\n\r\n").expect("split chunked");
        let json_c: serde_json::Value = serde_json::from_str(body_c.trim()).expect("json chunked");
        assert_eq!(json_c["total_bytes"], payload_len as u64);

        // 3. Reject Content-Length > MAX_AGENT_ARCHIVE_BYTES with 413 Payload Too Large.
        let too_big = MAX_AGENT_ARCHIVE_BYTES + 1;
        let req_413 = format!(
            "PUT /_mabox/agent/sb-arch/archive?path=%2Ftmp HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: {too_big}\r\n\
             Connection: close\r\n\r\n"
        );
        let text_413 = send_archive_http_request(edge.public_addr(), &req_413, &[], false).await;
        assert!(
            text_413.starts_with("HTTP/1.1 413"),
            "expected 413, got: {text_413}"
        );

        // 4. Stream archive download via GET /archive and verify exact HTTP/1.1 chunked framing.
        let req_dl = "GET /_mabox/agent/sb-arch/archive?path=%2Ftmp%2Fhello HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Connection: close\r\n\r\n";
        let text_dl = send_archive_http_request(edge.public_addr(), req_dl, &[], false).await;
        assert!(
            text_dl.starts_with("HTTP/1.1 200 OK\r\n"),
            "expected 200 on archive download, got: {text_dl}"
        );
        let (_, body_dl) = text_dl.split_once("\r\n\r\n").expect("split download");
        assert_eq!(body_dl, "5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n");

        // 5. Raw file upload (5 MiB > 4 MiB body limit), zero-byte, CL+TE 400, chunked 411, oversize 413, guest error 400.
        let raw_up_head = format!(
            "PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fblob.bin&create_parents=true&mode=420 HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: {payload_len}\r\n\
             Connection: close\r\n\r\n"
        );
        let raw_up_resp =
            send_archive_http_request(edge.public_addr(), &raw_up_head, &[&payload], false).await;
        assert!(
            raw_up_resp.starts_with("HTTP/1.1 200"),
            "expected 200 on raw upload, got: {raw_up_resp}"
        );
        let (_, raw_up_body) = raw_up_resp.split_once("\r\n\r\n").expect("split raw up");
        let raw_up_json: serde_json::Value =
            serde_json::from_str(raw_up_body.trim()).expect("raw up json");
        assert_eq!(raw_up_json["bytes"], payload_len as u64);

        let raw_cl_te = "PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fx HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: 4\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_cl_te, &[], false)
                .await
                .starts_with("HTTP/1.1 400")
        );

        let raw_chunked = "PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fx HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_chunked, &[], false)
                .await
                .starts_with("HTTP/1.1 411")
        );

        let raw_oversize = "PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fx&max_bytes=10 HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: 11\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_oversize, &[], false)
                .await
                .starts_with("HTTP/1.1 413")
        );

        let raw_exact_limit = "PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fx&max_bytes=10 HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: 10\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_exact_limit, &[b"0123456789"], false)
                .await
                .starts_with("HTTP/1.1 200")
        );

        // Truncated raw upload body (Content-Length: 100, only 3 bytes sent before EOF) returns 400.
        let mut trunc_client = TcpStream::connect(edge.public_addr())
            .await
            .expect("connect trunc");
        trunc_client
            .write_all(
                b"PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fx HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Authorization: Bearer edge-secret\r\n\
                  Content-Length: 100\r\n\
                  Connection: close\r\n\r\nabc",
            )
            .await
            .expect("write trunc");
        trunc_client.shutdown().await.expect("shutdown write");
        let mut trunc_resp = Vec::new();
        trunc_client
            .read_to_end(&mut trunc_resp)
            .await
            .expect("read trunc resp");
        assert!(
            String::from_utf8_lossy(&trunc_resp).starts_with("HTTP/1.1 400"),
            "expected 400 on truncated raw upload"
        );

        let raw_bad_path = "PUT /_mabox/agent/sb-arch/fs/raw?path=relative HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_bad_path, &[], false)
                .await
                .starts_with("HTTP/1.1 400")
        );

        let raw_guest_err = "PUT /_mabox/agent/sb-arch/fs/raw?path=%2Ffail HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_guest_err, &[], false)
                .await
                .starts_with("HTTP/1.1 400")
        );

        // 6. Raw file download (5 MiB binary + 0-byte + invalid path + guest 400 error).
        let raw_dl_head = "GET /_mabox/agent/sb-arch/fs/raw?path=%2Ftmp%2Fblob.bin HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Connection: close\r\n\r\n";
        let mut dl_client = TcpStream::connect(edge.public_addr())
            .await
            .expect("connect");
        dl_client
            .write_all(raw_dl_head.as_bytes())
            .await
            .expect("write");
        let mut dl_raw = Vec::new();
        dl_client.read_to_end(&mut dl_raw).await.expect("read");
        let split_idx = dl_raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header separator");
        let dl_hdr = std::str::from_utf8(&dl_raw[..split_idx]).expect("utf8 hdr");
        assert!(dl_hdr.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(dl_hdr.contains("Accept-Ranges: bytes\r\n"));
        assert!(dl_hdr.contains(&format!("Content-Length: {payload_len}\r\n")));
        let dl_body = &dl_raw[split_idx + 4..];
        assert_eq!(dl_body.len(), payload_len);
        assert!(dl_body.iter().all(|&b| b == 0x5A));

        // 6b. RFC 9110 Range download: 206 Partial Content (middle slice + open-ended tail) and 416.
        let range_head = "GET /_mabox/agent/sb-arch/fs/raw?path=%2Fpatterned HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Range: bytes=100-199\r\n\
             Connection: close\r\n\r\n";
        let mut r_client = TcpStream::connect(edge.public_addr())
            .await
            .expect("connect range");
        r_client
            .write_all(range_head.as_bytes())
            .await
            .expect("write range");
        let mut r_raw = Vec::new();
        r_client.read_to_end(&mut r_raw).await.expect("read range");
        let r_split = r_raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("range header separator");
        let r_hdr = std::str::from_utf8(&r_raw[..r_split]).expect("range hdr utf8");
        assert!(r_hdr.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(r_hdr.contains("Accept-Ranges: bytes\r\n"));
        assert!(r_hdr.contains("Content-Range: bytes 100-199/1024\r\n"));
        assert!(r_hdr.contains("Content-Length: 100\r\n"));
        let expected_slice: Vec<u8> = (100_u32..200_u32)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        assert_eq!(&r_raw[r_split + 4..], expected_slice.as_slice());

        let range_416_empty = "GET /_mabox/agent/sb-arch/fs/raw?path=%2Fempty HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Range: bytes=0-1023\r\n\
             Connection: close\r\n\r\n";
        let r416_resp =
            send_archive_http_request(edge.public_addr(), range_416_empty, &[], false).await;
        assert!(r416_resp.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
        assert!(r416_resp.contains("Content-Range: bytes */0\r\n"));

        let range_416_oob = "GET /_mabox/agent/sb-arch/fs/raw?path=%2Fpatterned HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Range: bytes=1024-2047\r\n\
             Connection: close\r\n\r\n";
        let r416_oob =
            send_archive_http_request(edge.public_addr(), range_416_oob, &[], false).await;
        assert!(r416_oob.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
        assert!(r416_oob.contains("Content-Range: bytes */1024\r\n"));

        let raw_dl_empty = "GET /_mabox/agent/sb-arch/fs/raw?path=%2Fempty HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Connection: close\r\n\r\n";
        let empty_resp =
            send_archive_http_request(edge.public_addr(), raw_dl_empty, &[], false).await;
        assert!(empty_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(empty_resp.contains("Content-Length: 0\r\n"));

        let raw_dl_missing = "GET /_mabox/agent/sb-arch/fs/raw?path=%2Fmissing HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_dl_missing, &[], false)
                .await
                .starts_with("HTTP/1.1 400")
        );

        let raw_dl_bad = "GET /_mabox/agent/sb-arch/fs/raw?path=relative HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), raw_dl_bad, &[], false)
                .await
                .starts_with("HTTP/1.1 400")
        );

        // 7. POST /fs/remove (removed=true, removed=false, guest error 400, bad JSON 400).
        let rm_ok_body = r#"{"path":"/tmp/x","recursive":true}"#;
        let rm_ok_head = format!(
            "POST /_mabox/agent/sb-arch/fs/remove HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            rm_ok_body.len()
        );
        let rm_ok_resp = send_archive_http_request(
            edge.public_addr(),
            &rm_ok_head,
            &[rm_ok_body.as_bytes()],
            false,
        )
        .await;
        assert!(rm_ok_resp.starts_with("HTTP/1.1 200"));
        assert!(rm_ok_resp.contains("\"removed\":true"));

        let rm_abs_body = r#"{"path":"/absent","recursive":true}"#;
        let rm_abs_head = format!(
            "POST /_mabox/agent/sb-arch/fs/remove HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            rm_abs_body.len()
        );
        let rm_abs_resp = send_archive_http_request(
            edge.public_addr(),
            &rm_abs_head,
            &[rm_abs_body.as_bytes()],
            false,
        )
        .await;
        assert!(rm_abs_resp.starts_with("HTTP/1.1 200"));
        assert!(rm_abs_resp.contains("\"removed\":false"));

        let rm_root_body = r#"{"path":"/","recursive":true}"#;
        let rm_root_head = format!(
            "POST /_mabox/agent/sb-arch/fs/remove HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            rm_root_body.len()
        );
        assert!(
            send_archive_http_request(
                edge.public_addr(),
                &rm_root_head,
                &[rm_root_body.as_bytes()],
                false
            )
            .await
            .starts_with("HTTP/1.1 400")
        );

        let rm_bad_head = "POST /_mabox/agent/sb-arch/fs/remove HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer edge-secret\r\n\
             Content-Length: 3\r\n\
             Connection: close\r\n\r\n";
        assert!(
            send_archive_http_request(edge.public_addr(), rm_bad_head, &[b"bad"], false)
                .await
                .starts_with("HTTP/1.1 400")
        );

        live_task.abort();
        edge.shutdown();
    }

    #[test]
    fn parse_http_byte_range_and_unsatisfiable_header_boundaries() {
        assert_eq!(
            parse_http_byte_range("bytes=0-0"),
            Some(HttpByteRange {
                start: 0,
                length: Some(1)
            })
        );
        assert_eq!(
            parse_http_byte_range("BYTES=100-199"),
            Some(HttpByteRange {
                start: 100,
                length: Some(100)
            })
        );
        assert_eq!(
            parse_http_byte_range("  bytes=4096-  "),
            Some(HttpByteRange {
                start: 4096,
                length: None
            })
        );
        assert_eq!(parse_http_byte_range("items=0-10"), None);
        assert_eq!(parse_http_byte_range("bytes=0-10, 20-30"), None);
        assert_eq!(parse_http_byte_range("bytes=-500"), None);
        assert_eq!(parse_http_byte_range("bytes=200-100"), None);
        assert_eq!(parse_http_byte_range("bytes=0-18446744073709551615"), None);
        assert_eq!(parse_http_byte_range("garbage"), None);

        assert_eq!(
            sanitize_unsatisfiable_content_range("bytes */0"),
            "bytes */0"
        );
        assert_eq!(
            sanitize_unsatisfiable_content_range("bytes */1024"),
            "bytes */1024"
        );
        assert_eq!(
            sanitize_unsatisfiable_content_range("bytes */"),
            "bytes */*"
        );
        assert_eq!(
            sanitize_unsatisfiable_content_range("bytes */10\r\nX-Injected: 1"),
            "bytes */*"
        );
        assert_eq!(sanitize_unsatisfiable_content_range("invalid"), "bytes */*");

        let h200 = format_raw_download_headers(None, 512, Some(512)).expect("200 headers");
        assert!(h200.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(h200.contains("Accept-Ranges: bytes\r\n"));
        assert!(h200.contains("Content-Length: 512\r\n"));

        let h206 = format_raw_download_headers(
            Some(HttpByteRange {
                start: 100,
                length: Some(50),
            }),
            50,
            Some(1024),
        )
        .expect("206 headers");
        assert!(h206.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(h206.contains("Content-Range: bytes 100-149/1024\r\n"));
        assert!(h206.contains("Content-Length: 50\r\n"));

        let h206_fallback = format_raw_download_headers(
            Some(HttpByteRange {
                start: 10,
                length: Some(5),
            }),
            5,
            None,
        )
        .expect("206 fallback total");
        assert!(h206_fallback.contains("Content-Range: bytes 10-14/15\r\n"));

        assert_eq!(
            format_raw_download_headers(
                Some(HttpByteRange {
                    start: 0,
                    length: Some(10),
                }),
                0,
                Some(0),
            ),
            Err("bytes */0".to_owned())
        );
    }
}
