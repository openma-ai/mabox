//! Local stdio proxy server (`mabox acp` and `mabox stdio`, ADR-020).
//!
//! Bridges local `stdin`/`stdout`/`stderr` cleanly over an 8-bit clean 3-pipe
//! stream into a remote or local `mabox` sandbox:
//!
//! - **`mabox acp`**: standard NDJSON JSON-RPC 2.0 ACP proxy for desktop editors
//!   and agent orchestrators (Zed, T3 Code, Antigravity, etc.), with
//!   bidirectional `local_cwd <-> guest_cwd` path rewriting, fail-closed
//!   isolation of `clientCapabilities.fs` / `clientCapabilities.terminal`
//!   (opt-out via `--delegate-local-fs`), and turn-aware idle autopause +
//!   transparent `initialize` / `session/load` replay.
//! - **`mabox stdio` / `mabox acp --raw`**: protocol-agnostic 3-pipe raw
//!   passthrough for any stdio agent protocol (Claude Agent SDK `stream-json`,
//!   `OpenAI` `codex app-server`, Pi `--mode rpc`, MCP, LSP, or arbitrary CLI
//!   processes) with zero handshake interception and optional bidirectional
//!   NDJSON path translation when `--local-cwd` is explicitly passed.
//!
//! Transports:
//! - **Cloud / Edge mode**: RFC 6455 Binary WebSocket to
//!   `GET /_mabox/agent/{sandbox}/stdio` (`mabox_core::stdio` 1-byte channel tags),
//!   plus automatic Control Plane wake/resume (`op: "resume"` / `"restore"`).
//! - **Local microVM mode (`#[cfg(unix)]`)**: direct Virtio-VSOCK stream to
//!   `mabox-guest-agent` port `1024` (`InteractiveStart` / `InteractiveInput` /
//!   `InteractiveEof` / `ExecOutput { Stdout | Stderr }` / `ExecFinished`).
//!
//! # Stdout Discipline
//!
//! During an active session, **nothing** except guest `stdout` frames is ever
//! written to local `stdout`. All proxy diagnostics and guest `stderr` bytes
//! are forwarded strictly to local `stderr`.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{TlsClientOptions, build_rustls_client_config};
use mabox_core::stdio::{StdioFrame, decode_stdio_frame, encode_stdio_frame};
use mabox_protocol::acp::{
    AcpAction, AcpLineFramer, AcpPathMapper, AcpSessionFsm, AcpSessionState,
};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::GlobalOpts;
#[cfg(unix)]
use crate::dev_server::{default_local_state_dir, read_local_node_metadata};
use crate::http_client::ApiClient;
#[cfg(unix)]
use crate::local_attach;

const MAX_WS_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RESUME_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const STDIN_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

static WS_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AcpArgs {
    pub(crate) sandbox: String,
    pub(crate) harness: Option<String>,
    pub(crate) edge_url: Option<String>,
    pub(crate) vsock_path: Option<PathBuf>,
    pub(crate) local_cwd: Option<String>,
    pub(crate) guest_cwd: Option<String>,
    pub(crate) idle_pause_ms: Option<u64>,
    pub(crate) raw_mode: bool,
    pub(crate) delegate_local_fs: bool,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) command: Vec<String>,
    pub(crate) show_help: bool,
}

#[derive(Clone, Debug)]
enum ResolvedTransport {
    EdgeWs {
        base_url: String,
        token: Option<String>,
        tenant: Option<String>,
    },
    #[cfg(unix)]
    LocalVsock { socket_path: PathBuf },
}

#[derive(Debug)]
enum TransportEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
    Closed(String),
}

struct ActiveTransport {
    tx_in: mpsc::Sender<StdioFrame>,
    rx_out: mpsc::Receiver<TransportEvent>,
    task: tokio::task::JoinHandle<()>,
}

impl ActiveTransport {
    fn shutdown(self) {
        drop(self.tx_in);
        self.task.abort();
    }
}

/// Bridges local stdin/stdout/stderr to a sandbox via the server's
/// `GET /_mabox/agent/{sandbox}/stdio` WebSocket endpoint (used as a
/// zero-config fallback by `mabox pipe` / `mabox wt pipe` when `--state-dir`
/// does not match `--endpoint`, is absent, or targets a privileged/remote node).
pub(crate) async fn pipe_via_edge_stdio_ws(
    globals: &GlobalOpts,
    sandbox: &str,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
) -> Result<ExitCode, String> {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    pipe_via_edge_stdio_ws_io(
        globals,
        sandbox,
        program,
        args,
        cwd,
        extra_env,
        io::stdin(),
        &mut stdout,
        &mut stderr,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pipe_via_edge_stdio_ws_io<In, Out, Err>(
    globals: &GlobalOpts,
    sandbox: &str,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    mut stdin_reader: In,
    stdout: &mut Out,
    stderr: &mut Err,
) -> Result<ExitCode, String>
where
    In: io::Read + Send + 'static,
    Out: io::Write,
    Err: io::Write,
{
    let transport = connect_edge_stdio_ws(
        &globals.endpoint,
        globals.token.as_deref(),
        Some(globals.tenant.as_str()),
        sandbox,
        program,
        args,
        cwd,
        extra_env,
    )
    .await?;

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Option<Vec<u8>>>(64);
    std::thread::spawn(move || {
        let mut buf = [0_u8; 8192];
        loop {
            match stdin_reader.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if stdin_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let code = bridge_raw_stdio(transport, &mut stdin_rx, stdout, stderr, None).await?;
    Ok(exit_code_from_i32(code))
}

/// Entrypoint for `mabox stdio` (protocol-agnostic 3-pipe passthrough).
pub(crate) async fn cmd_stdio(
    globals: &GlobalOpts,
    raw_args: &[String],
) -> Result<ExitCode, String> {
    let args = parse_stdio_args(raw_args)?;
    if args.show_help {
        print_stdio_help();
        return Ok(ExitCode::SUCCESS);
    }
    run_stdio_or_acp(globals, args).await
}

/// Entrypoint for `mabox acp`.
pub(crate) async fn cmd_acp(globals: &GlobalOpts, raw_args: &[String]) -> Result<ExitCode, String> {
    let args = parse_acp_args(raw_args)?;
    if args.show_help {
        print_acp_help();
        return Ok(ExitCode::SUCCESS);
    }
    run_stdio_or_acp(globals, args).await
}

#[allow(clippy::too_many_lines)]
async fn run_stdio_or_acp(globals: &GlobalOpts, args: AcpArgs) -> Result<ExitCode, String> {
    let client = if args.vsock_path.is_some() {
        None
    } else {
        Some(globals.client()?)
    };

    // Inspect sandbox metadata to resolve default guest_cwd (and harness acp_command in ACP mode).
    let mut guest_cwd = args.guest_cwd.clone();
    let mut command = args.command.clone();
    if let Some(api) = client.as_ref()
        && let Ok(sb_record) = get_sandbox_record(api, &globals.tenant, &args.sandbox).await
    {
        if guest_cwd.is_none() {
            guest_cwd = sb_record
                .pointer("/policy/template_workdir")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if !args.raw_mode
            && command.is_empty()
            && let Some(arr) = sb_record
                .pointer("/policy/resolved_harness/acp_command")
                .and_then(Value::as_array)
        {
            command = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
    }

    if !args.raw_mode
        && command.is_empty()
        && let (Some(api), Some(harness_ref)) = (client.as_ref(), args.harness.as_deref())
    {
        let encoded_ref = percent_encode_component(harness_ref);
        let path = format!("/v1/harnesses/{encoded_ref}");
        if let Ok(resp) = api.get_json::<Value>(&path).await
            && let Some(arr) = resp
                .pointer("/harness/acp_command")
                .and_then(Value::as_array)
        {
            command = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
    }

    if command.is_empty() {
        return Err(if args.raw_mode {
            "no command specified; pass `-- <program> [args...]` (e.g. `mabox stdio --sandbox sb-dev -- codex app-server`)"
                .to_owned()
        } else {
            "no ACP command specified; pass `-- <acp-binary> [args...]` or configure `acp_command` on the sandbox's harness"
                .to_owned()
        });
    }

    let guest_cwd = guest_cwd.unwrap_or_else(|| "/workspace".to_owned());
    // Fail fast on unsupported flags like `--vsock` on non-Unix before spawning stdin reader.
    let _ = resolve_transport(globals, &args)?;

    // Spawn dedicated OS reader for local stdin so blocking reads never starve Tokio.
    let diag_tag = if args.raw_mode {
        "mabox stdio"
    } else {
        "mabox acp"
    };
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Option<Vec<u8>>>(64);
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0_u8; 8192];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if stdin_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    eprintln!("[{diag_tag}] local stdin read error: {err}");
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
            }
        }
    });

    if args.raw_mode {
        if let Some(api) = client.as_ref() {
            ensure_sandbox_running(api, &globals.tenant, &args.sandbox).await?;
        }
        // Resolve transport AFTER waking the sandbox so local Apple VZ / Firecracker
        // sandboxes resumed from Paused/Dormant pick up their newly created vsock path.
        let transport_spec = resolve_transport(globals, &args)?;
        let transport = open_transport(
            &transport_spec,
            &args.sandbox,
            &command,
            Some(&guest_cwd),
            &args.env,
        )
        .await?;
        let mapper = args
            .local_cwd
            .as_deref()
            .map(|local| AcpPathMapper::new(local, guest_cwd.clone()))
            .filter(|m| m.local_root() != m.guest_root());
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        let code =
            bridge_raw_stdio(transport, &mut stdin_rx, &mut stdout, &mut stderr, mapper).await?;
        return Ok(exit_code_from_i32(code));
    }

    let local_cwd = args.local_cwd.clone().unwrap_or_else(|| {
        env::current_dir().map_or_else(
            |_| "/workspace".to_owned(),
            |p| p.to_string_lossy().into_owned(),
        )
    });
    let mapper = AcpPathMapper::new(local_cwd, guest_cwd.clone());
    let mut fsm = AcpSessionFsm::new(mapper, args.idle_pause_ms)
        .with_delegate_local_fs(args.delegate_local_fs);
    let exec_ctx = AcpExecCtx {
        globals,
        args: &args,
        api: client.as_ref(),
        command: &command,
        guest_cwd: &guest_cwd,
    };

    let mut client_framer = AcpLineFramer::default();
    let mut sandbox_framer = AcpLineFramer::default();
    let mut active: Option<ActiveTransport> = None;
    let mut stdin_closed = false;
    let mut stdin_eof_sent = false;
    let mut eof_drain_deadline: Option<tokio::time::Instant> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if fsm.state() == AcpSessionState::Closed {
            break;
        }
        if stdin_closed
            && !stdin_eof_sent
            && fsm.state() == AcpSessionState::Active
            && let Some(conn) = active.as_ref()
        {
            // Defer `StdinEof` until reconnect replay (`initialize` + `session/load`)
            // and all queued prompts have been flushed to the guest stdin.
            stdin_eof_sent = true;
            let _ = conn.tx_in.send(StdioFrame::StdinEof).await;
            eof_drain_deadline = Some(tokio::time::Instant::now() + STDIN_EOF_DRAIN_TIMEOUT);
        }

        tokio::select! {
            maybe_chunk = stdin_rx.recv(), if !stdin_closed => {
                if let Some(Some(bytes)) = maybe_chunk {
                    match client_framer.push(&bytes) {
                        Ok(lines) => {
                            let now = unix_now_ms();
                            for line in lines {
                                let actions = fsm.on_client_line(&line, now);
                                execute_actions(
                                    actions,
                                    &mut fsm,
                                    &mut active,
                                    &mut sandbox_framer,
                                    &exec_ctx,
                                ).await;
                            }
                        }
                        Err(err) => {
                            eprintln!("[mabox acp] client framing error: {err}");
                            let actions = fsm.on_client_eof();
                            execute_actions(
                                actions,
                                &mut fsm,
                                &mut active,
                                &mut sandbox_framer,
                                &exec_ctx,
                            ).await;
                            break;
                        }
                    }
                } else {
                    stdin_closed = true;
                    if let Ok(Some(line)) = client_framer.finish() {
                        let actions = fsm.on_client_line(&line, unix_now_ms());
                        execute_actions(
                            actions,
                            &mut fsm,
                            &mut active,
                            &mut sandbox_framer,
                            &exec_ctx,
                        ).await;
                    }
                    if active.is_some() {
                        // Start a bounded drain deadline; `StdinEof` itself is sent above once
                        // the FSM is `Active` (so replay handshakes & queued prompts finish first).
                        eof_drain_deadline =
                            Some(tokio::time::Instant::now() + STDIN_EOF_DRAIN_TIMEOUT);
                    } else {
                        let actions = fsm.on_client_eof();
                        execute_actions(
                            actions,
                            &mut fsm,
                            &mut active,
                            &mut sandbox_framer,
                            &exec_ctx,
                        ).await;
                        break;
                    }
                }
            }
            maybe_ev = recv_transport_event(&mut active), if active.is_some() => {
                match maybe_ev {
                    Some(TransportEvent::Stdout(bytes)) => {
                        match sandbox_framer.push(&bytes) {
                            Ok(lines) => {
                                let now = unix_now_ms();
                                for line in lines {
                                    let actions = fsm.on_sandbox_line(&line, now);
                                    execute_actions(
                                        actions,
                                        &mut fsm,
                                        &mut active,
                                        &mut sandbox_framer,
                                        &exec_ctx,
                                    ).await;
                                }
                            }
                            Err(err) => {
                                eprintln!("[mabox acp] sandbox stdout framing error: {err}");
                            }
                        }
                    }
                    Some(TransportEvent::Stderr(bytes)) => {
                        let mut stderr = io::stderr().lock();
                        let _ = stderr.write_all(&bytes);
                        let _ = stderr.flush();
                    }
                    Some(TransportEvent::Exit(code)) => {
                        if let Ok(Some(line)) = sandbox_framer.finish() {
                            let actions = fsm.on_sandbox_line(&line, unix_now_ms());
                            execute_actions(
                                actions,
                                &mut fsm,
                                &mut active,
                                &mut sandbox_framer,
                                &exec_ctx,
                            ).await;
                        }
                        if let Some(conn) = active.take() {
                            conn.shutdown();
                        }
                        if stdin_closed {
                            let _ = fsm.on_client_eof();
                            break;
                        }
                        let actions = fsm.on_transport_closed(&format!("exit status {code}"));
                        execute_actions(
                            actions,
                            &mut fsm,
                            &mut active,
                            &mut sandbox_framer,
                            &exec_ctx,
                        ).await;
                    }
                    Some(TransportEvent::Closed(reason)) => {
                        if let Ok(Some(line)) = sandbox_framer.finish() {
                            let actions = fsm.on_sandbox_line(&line, unix_now_ms());
                            execute_actions(
                                actions,
                                &mut fsm,
                                &mut active,
                                &mut sandbox_framer,
                                &exec_ctx,
                            ).await;
                        }
                        if let Some(conn) = active.take() {
                            conn.shutdown();
                        }
                        if stdin_closed {
                            let _ = fsm.on_client_eof();
                            break;
                        }
                        let actions = fsm.on_transport_closed(&reason);
                        execute_actions(
                            actions,
                            &mut fsm,
                            &mut active,
                            &mut sandbox_framer,
                            &exec_ctx,
                        ).await;
                    }
                    None => {
                        if let Some(conn) = active.take() {
                            conn.shutdown();
                        }
                        if stdin_closed {
                            let _ = fsm.on_client_eof();
                            break;
                        }
                        let actions = fsm.on_transport_closed("stream eof");
                        execute_actions(
                            actions,
                            &mut fsm,
                            &mut active,
                            &mut sandbox_framer,
                            &exec_ctx,
                        ).await;
                    }
                }
            }
            _ = tick.tick() => {
                if stdin_closed {
                    if eof_drain_deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                        let actions = fsm.on_client_eof();
                        execute_actions(
                            actions,
                            &mut fsm,
                            &mut active,
                            &mut sandbox_framer,
                            &exec_ctx,
                        ).await;
                        break;
                    }
                    continue;
                }
                let actions = fsm.on_tick(unix_now_ms());
                if !actions.is_empty() {
                    execute_actions(
                        actions,
                        &mut fsm,
                        &mut active,
                        &mut sandbox_framer,
                        &exec_ctx,
                    ).await;
                }
            }
        }
    }

    if let Some(conn) = active.take() {
        conn.shutdown();
    }
    Ok(ExitCode::SUCCESS)
}

async fn recv_transport_event(active: &mut Option<ActiveTransport>) -> Option<TransportEvent> {
    match active.as_mut() {
        Some(conn) => conn.rx_out.recv().await,
        None => std::future::pending().await,
    }
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    u8::try_from(code).map_or_else(|_| ExitCode::from(u8::from(code != 0)), ExitCode::from)
}

fn rewrite_ndjson_line(line: &str, mapper: &AcpPathMapper, to_guest: bool) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(line) else {
        return line.to_owned();
    };
    if to_guest {
        mapper.rewrite_json_to_guest(&mut val);
    } else {
        mapper.rewrite_json_to_local(&mut val);
    }
    serde_json::to_string(&val).unwrap_or_else(|_| line.to_owned())
}

#[allow(clippy::too_many_lines)]
async fn bridge_raw_stdio<Out, Err>(
    mut transport: ActiveTransport,
    stdin_rx: &mut mpsc::Receiver<Option<Vec<u8>>>,
    stdout: &mut Out,
    stderr: &mut Err,
    mapper: Option<AcpPathMapper>,
) -> Result<i32, String>
where
    Out: io::Write,
    Err: io::Write,
{
    let mut client_framer = mapper.as_ref().map(|_| AcpLineFramer::default());
    let mut sandbox_framer = mapper.as_ref().map(|_| AcpLineFramer::default());
    let mut stdin_closed = false;

    loop {
        tokio::select! {
            maybe_chunk = stdin_rx.recv(), if !stdin_closed => {
                if let Some(Some(bytes)) = maybe_chunk {
                    if let (Some(map), Some(framer)) = (mapper.as_ref(), client_framer.as_mut()) {
                        match framer.push(&bytes) {
                            Ok(lines) => {
                                for line in lines {
                                    let mut payload = rewrite_ndjson_line(&line, map, true).into_bytes();
                                    payload.push(b'\n');
                                    if transport.tx_in.send(StdioFrame::Stdin(payload)).await.is_err() {
                                        stdin_closed = true;
                                        break;
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = writeln!(stderr, "[mabox stdio] client NDJSON framing error: {err}");
                                let _ = stderr.flush();
                                if transport.tx_in.send(StdioFrame::Stdin(bytes)).await.is_err() {
                                    stdin_closed = true;
                                }
                            }
                        }
                    } else if transport.tx_in.send(StdioFrame::Stdin(bytes)).await.is_err() {
                        stdin_closed = true;
                    }
                } else {
                    stdin_closed = true;
                    if let (Some(map), Some(framer)) = (mapper.as_ref(), client_framer.as_mut())
                        && let Ok(Some(line)) = framer.finish()
                    {
                        let mut payload = rewrite_ndjson_line(&line, map, true).into_bytes();
                        payload.push(b'\n');
                        let _ = transport.tx_in.send(StdioFrame::Stdin(payload)).await;
                    }
                    let _ = transport.tx_in.send(StdioFrame::StdinEof).await;
                }
            }
            maybe_ev = transport.rx_out.recv() => {
                match maybe_ev {
                    Some(TransportEvent::Stdout(bytes)) => {
                        if let (Some(map), Some(framer)) = (mapper.as_ref(), sandbox_framer.as_mut()) {
                            match framer.push(&bytes) {
                                Ok(lines) => {
                                    for line in lines {
                                        let rewritten = rewrite_ndjson_line(&line, map, false);
                                        let _ = stdout.write_all(rewritten.as_bytes());
                                        let _ = stdout.write_all(b"\n");
                                    }
                                    let _ = stdout.flush();
                                }
                                Err(err) => {
                                    let _ = writeln!(stderr, "[mabox stdio] sandbox NDJSON framing error: {err}");
                                    let _ = stderr.flush();
                                    let _ = stdout.write_all(&bytes);
                                    let _ = stdout.flush();
                                }
                            }
                        } else {
                            let _ = stdout.write_all(&bytes);
                            let _ = stdout.flush();
                        }
                    }
                    Some(TransportEvent::Stderr(bytes)) => {
                        let _ = stderr.write_all(&bytes);
                        let _ = stderr.flush();
                    }
                    Some(TransportEvent::Exit(code)) => {
                        if let (Some(map), Some(framer)) = (mapper.as_ref(), sandbox_framer.as_mut())
                            && let Ok(Some(line)) = framer.finish()
                        {
                            let rewritten = rewrite_ndjson_line(&line, map, false);
                            let _ = stdout.write_all(rewritten.as_bytes());
                            let _ = stdout.write_all(b"\n");
                            let _ = stdout.flush();
                        }
                        transport.shutdown();
                        return Ok(code);
                    }
                    Some(TransportEvent::Closed(reason)) => {
                        if let (Some(map), Some(framer)) = (mapper.as_ref(), sandbox_framer.as_mut())
                            && let Ok(Some(line)) = framer.finish()
                        {
                            let rewritten = rewrite_ndjson_line(&line, map, false);
                            let _ = stdout.write_all(rewritten.as_bytes());
                            let _ = stdout.write_all(b"\n");
                            let _ = stdout.flush();
                        }
                        transport.shutdown();
                        return Err(format!("remote stdio stream closed before process exit: {reason}"));
                    }
                    None => {
                        transport.shutdown();
                        return Err("remote stdio stream ended before process exit".to_owned());
                    }
                }
            }
        }
    }
}

struct AcpExecCtx<'a> {
    globals: &'a GlobalOpts,
    args: &'a AcpArgs,
    api: Option<&'a ApiClient>,
    command: &'a [String],
    guest_cwd: &'a str,
}

async fn execute_actions(
    initial: Vec<AcpAction>,
    fsm: &mut AcpSessionFsm,
    active: &mut Option<ActiveTransport>,
    sandbox_framer: &mut AcpLineFramer,
    ctx: &AcpExecCtx<'_>,
) {
    let mut queue = std::collections::VecDeque::from(initial);
    while let Some(action) = queue.pop_front() {
        match action {
            AcpAction::LogDiagnostic(msg) => {
                eprintln!("[mabox acp] {msg}");
            }
            AcpAction::SendToClient(line) => {
                let mut stdout = io::stdout().lock();
                let _ = stdout.write_all(line.as_bytes());
                let _ = stdout.write_all(b"\n");
                let _ = stdout.flush();
            }
            AcpAction::SendToSandbox(line) => {
                if let Some(conn) = active.as_ref() {
                    let mut bytes = line.into_bytes();
                    bytes.push(b'\n');
                    if conn.tx_in.send(StdioFrame::Stdin(bytes)).await.is_err() {
                        if let Some(old) = active.take() {
                            old.shutdown();
                        }
                        queue.extend(fsm.on_transport_closed("stdin send failed"));
                    }
                }
            }
            AcpAction::CloseTransport => {
                if let Some(old) = active.take() {
                    old.shutdown();
                }
                *sandbox_framer = AcpLineFramer::default();
            }
            AcpAction::PauseSandbox => {
                if let Some(client) = ctx.api
                    && let Err(err) =
                        pause_sandbox_for_idle(client, &ctx.globals.tenant, &ctx.args.sandbox).await
                {
                    eprintln!("[mabox acp] idle pause warning: {err}");
                }
            }
            AcpAction::EnsureSandboxConnected => {
                if active.is_some() {
                    queue.extend(fsm.on_transport_connected());
                    continue;
                }
                if let Some(client) = ctx.api
                    && let Err(err) =
                        ensure_sandbox_running(client, &ctx.globals.tenant, &ctx.args.sandbox).await
                {
                    eprintln!(
                        "[mabox acp] failed to wake sandbox {}: {err}",
                        ctx.args.sandbox
                    );
                    queue.extend(fsm.on_transport_closed(&err));
                    continue;
                }
                // Re-resolve transport AFTER wake/resume so local Apple VZ / Firecracker
                // sandboxes pick up their fresh vsock_socket_path from vm-config.json.
                let transport_spec = match resolve_transport(ctx.globals, ctx.args) {
                    Ok(spec) => spec,
                    Err(err) => {
                        eprintln!("[mabox acp] transport resolve error: {err}");
                        queue.extend(fsm.on_transport_closed(&err));
                        continue;
                    }
                };
                *sandbox_framer = AcpLineFramer::default();
                match open_transport(
                    &transport_spec,
                    &ctx.args.sandbox,
                    ctx.command,
                    Some(ctx.guest_cwd),
                    &ctx.args.env,
                )
                .await
                {
                    Ok(conn) => {
                        *active = Some(conn);
                        queue.extend(fsm.on_transport_connected());
                    }
                    Err(err) => {
                        eprintln!("[mabox acp] transport connect error: {err}");
                        queue.extend(fsm.on_transport_closed(&err));
                    }
                }
            }
        }
    }
}

pub(crate) fn parse_acp_args(raw: &[String]) -> Result<AcpArgs, String> {
    parse_proxy_args(raw, false)
}

pub(crate) fn parse_stdio_args(raw: &[String]) -> Result<AcpArgs, String> {
    parse_proxy_args(raw, true)
}

#[allow(clippy::too_many_lines)]
fn parse_proxy_args(raw: &[String], default_raw_mode: bool) -> Result<AcpArgs, String> {
    let cmd_name = if default_raw_mode {
        "mabox stdio"
    } else {
        "mabox acp"
    };
    let mut sandbox: Option<String> = None;
    let mut harness: Option<String> = None;
    let mut edge_url: Option<String> = env::var("MABOX_EDGE_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let mut vsock_path: Option<PathBuf> = None;
    let mut local_cwd: Option<String> = None;
    let mut guest_cwd: Option<String> = None;
    let mut idle_pause_ms: Option<u64> = None;
    let mut raw_mode = default_raw_mode;
    let mut delegate_local_fs = false;
    let mut extra_env = BTreeMap::new();
    let mut command = Vec::new();
    let mut show_help = false;

    let mut i = 0;
    while i < raw.len() {
        let token = raw[i].as_str();
        if token == "--" {
            command.extend(raw[i + 1..].iter().cloned());
            break;
        }
        match token {
            "-h" | "--help" => {
                show_help = true;
                return Ok(AcpArgs {
                    sandbox: String::new(),
                    harness: None,
                    edge_url: None,
                    vsock_path: None,
                    local_cwd: None,
                    guest_cwd: None,
                    idle_pause_ms: None,
                    raw_mode,
                    delegate_local_fs: false,
                    env: BTreeMap::new(),
                    command: Vec::new(),
                    show_help,
                });
            }
            "--sandbox" => {
                sandbox = Some(take_val(raw, &mut i, "--sandbox")?);
            }
            "--harness" => {
                harness = Some(take_val(raw, &mut i, "--harness")?);
            }
            "--edge-url" => {
                edge_url = Some(take_val(raw, &mut i, "--edge-url")?);
            }
            "--vsock" => {
                vsock_path = Some(PathBuf::from(take_val(raw, &mut i, "--vsock")?));
            }
            "--local-cwd" => {
                local_cwd = Some(take_val(raw, &mut i, "--local-cwd")?);
            }
            "--guest-cwd" => {
                guest_cwd = Some(take_val(raw, &mut i, "--guest-cwd")?);
            }
            "--raw" => {
                raw_mode = true;
                i += 1;
            }
            "--delegate-local-fs" => {
                delegate_local_fs = true;
                i += 1;
            }
            "--idle-pause-ms" => {
                let v = take_val(raw, &mut i, "--idle-pause-ms")?;
                let parsed: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --idle-pause-ms {v:?}: expected integer ms"))?;
                if parsed < 1_000 {
                    return Err("--idle-pause-ms must be at least 1000".to_owned());
                }
                idle_pause_ms = Some(parsed);
            }
            "--env" | "-e" => {
                let pair = take_val(raw, &mut i, token)?;
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env {pair:?}; expected KEY=VALUE"))?;
                if k.trim().is_empty() {
                    return Err(format!("invalid --env {pair:?}; key must not be empty"));
                }
                extra_env.insert(k.to_owned(), v.to_owned());
            }
            other if !other.starts_with('-') && sandbox.is_none() => {
                sandbox = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown `{cmd_name}` option {other:?}; run `{cmd_name} --help`"
                ));
            }
        }
    }

    if raw_mode && idle_pause_ms.is_some() {
        return Err(
            "--idle-pause-ms requires ACP turn framing and cannot be used with --raw or `mabox stdio`"
                .to_owned(),
        );
    }
    if raw_mode && delegate_local_fs {
        return Err(
            "--delegate-local-fs applies only to ACP sessions and cannot be used with --raw or `mabox stdio`"
                .to_owned(),
        );
    }

    let sandbox = sandbox.ok_or_else(|| {
        format!("missing sandbox id; pass `--sandbox <id>` (or run `{cmd_name} --help`)")
    })?;
    Ok(AcpArgs {
        sandbox,
        harness,
        edge_url,
        vsock_path,
        local_cwd,
        guest_cwd,
        idle_pause_ms,
        raw_mode,
        delegate_local_fs,
        env: extra_env,
        command,
        show_help,
    })
}

fn take_val(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let value = args
        .get(*index)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    *index += 1;
    Ok(value.clone())
}

fn print_acp_help() {
    eprintln!(
        "mabox acp — local stdio ACP server proxy bridged to a mabox sandbox

USAGE
  mabox acp --sandbox <ID> [OPTIONS] [-- <PROGRAM> [ARGS...]]

OPTIONS
  --sandbox ID           Target sandbox ID (required; also accepted as first positional arg)
  --harness REF          Optional harness ref to query default `acp_command` from /v1/harnesses
  --edge-url URL         Edge data-plane base URL (env: MABOX_EDGE_URL; defaults to --endpoint)
  --vsock PATH           Direct local Virtio-VSOCK Unix socket path (bypasses Edge WebSocket)
  --local-cwd PATH       Host workspace path mapped to --guest-cwd (default: current directory)
  --guest-cwd PATH       Sandbox workspace path (default: template_workdir or /workspace)
  --idle-pause-ms MS     Auto-pause sandbox after MS idle between ACP turns (keeps stdio open)
  --delegate-local-fs    Allow sandboxed ACP agent to invoke local client fs/terminal capabilities
  --raw                  Bypass ACP framing and forward 3-pipe stdio verbatim (same as `mabox stdio`)
  -e, --env KEY=VALUE    Pass extra environment variable to guest ACP process (repeatable)

EXAMPLES
  mabox acp --sandbox sb-dev -- codex-acp
  mabox acp --sandbox sb-dev --idle-pause-ms 300000 -- opencode acp
  mabox acp --sandbox sb-dev --vsock ~/.mabox/state/sandboxes/sb-dev/vsock.sock -- codex-acp"
    );
}

fn print_stdio_help() {
    eprintln!(
        "mabox stdio — protocol-agnostic 3-pipe stdio passthrough into a mabox sandbox

USAGE
  mabox stdio --sandbox <ID> [OPTIONS] -- <PROGRAM> [ARGS...]

OPTIONS
  --sandbox ID           Target sandbox ID (required; also accepted as first positional arg)
  --edge-url URL         Edge data-plane base URL (env: MABOX_EDGE_URL; defaults to --endpoint)
  --vsock PATH           Direct local Virtio-VSOCK Unix socket path (bypasses Edge WebSocket)
  --guest-cwd PATH       Sandbox working directory (default: template_workdir or /workspace)
  --local-cwd PATH       Optional host root for bidirectional NDJSON path translation (off by default)
  -e, --env KEY=VALUE    Pass extra environment variable to guest process (repeatable)

EXAMPLES
  mabox stdio --sandbox sb-dev -- claude -p --input-format stream-json --output-format stream-json
  mabox stdio --sandbox sb-dev -- codex app-server
  mabox stdio --sandbox sb-dev -- pi --mode rpc"
    );
}

#[allow(clippy::unnecessary_wraps)]
fn resolve_transport(globals: &GlobalOpts, args: &AcpArgs) -> Result<ResolvedTransport, String> {
    #[cfg(unix)]
    if let Some(vsock) = &args.vsock_path {
        return Ok(ResolvedTransport::LocalVsock {
            socket_path: vsock.clone(),
        });
    }
    #[cfg(not(unix))]
    if args.vsock_path.is_some() {
        return Err("--vsock is only supported on Unix hosts".to_owned());
    }

    if let Some(edge) = &args.edge_url {
        return Ok(ResolvedTransport::EdgeWs {
            base_url: edge.clone(),
            token: globals.token.clone(),
            tenant: Some(globals.tenant.clone()),
        });
    }

    // Auto-detect local Virtio-VSOCK when running against local `mabox dev`.
    #[cfg(unix)]
    {
        let state_dir = default_local_state_dir();
        if let Some(meta) = read_local_node_metadata(&state_dir)
            && crate::endpoints_match(&meta.endpoint, &globals.endpoint)
            && let Some(vsock_socket) =
                local_attach::resolve_local_vsock_socket(&state_dir, meta.runtime, &args.sandbox)
        {
            return Ok(ResolvedTransport::LocalVsock {
                socket_path: vsock_socket,
            });
        }
    }

    Ok(ResolvedTransport::EdgeWs {
        base_url: globals.endpoint.clone(),
        token: globals.token.clone(),
        tenant: Some(globals.tenant.clone()),
    })
}

async fn get_sandbox_record(api: &ApiClient, tenant: &str, sandbox: &str) -> Result<Value, String> {
    api.post_json(
        "/v1/command",
        &json!({
            "op": "get",
            "tenant": tenant,
            "sandbox": sandbox,
        }),
    )
    .await
    .map_err(|err| err.to_string())
}

async fn ensure_sandbox_running(
    api: &ApiClient,
    tenant: &str,
    sandbox: &str,
) -> Result<(), String> {
    let record = get_sandbox_record(api, tenant, sandbox).await?;
    let observed = record
        .get("observed")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if observed == "Running" {
        return Ok(());
    }
    let revision = record.get("revision").and_then(Value::as_u64).unwrap_or(0);
    let has_node = record
        .get("assigned_node")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let idem = format!("acp-wake-{sandbox}-{}", unix_now_ms());

    if observed == "Paused" || observed == "Dormant" {
        if has_node && observed == "Paused" {
            let _: Value = api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "resume",
                        "tenant": tenant,
                        "sandbox": sandbox,
                        "expected_revision": revision,
                        "idempotency_key": idem,
                    }),
                )
                .await
                .map_err(|err| format!("failed to resume sandbox {sandbox}: {err}"))?;
        } else {
            let _: Value = api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "restore",
                        "tenant": tenant,
                        "sandbox": sandbox,
                        "node_id": "auto",
                        "expected_revision": revision,
                        "idempotency_key": idem,
                        "restore_mode": "auto",
                    }),
                )
                .await
                .map_err(|err| format!("failed to restore sandbox {sandbox}: {err}"))?;
        }
    }

    let deadline = tokio::time::Instant::now() + RESUME_WAIT_TIMEOUT;
    loop {
        let cur = get_sandbox_record(api, tenant, sandbox).await?;
        match cur.get("observed").and_then(Value::as_str) {
            Some("Running") => return Ok(()),
            Some("Failed" | "Stopped") => {
                return Err(format!("sandbox {sandbox} entered terminal state"));
            }
            _ => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for sandbox {sandbox} to reach Running"
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn pause_sandbox_for_idle(
    api: &ApiClient,
    tenant: &str,
    sandbox: &str,
) -> Result<(), String> {
    let record = get_sandbox_record(api, tenant, sandbox).await?;
    if record.get("observed").and_then(Value::as_str) != Some("Running") {
        return Ok(());
    }
    let revision = record.get("revision").and_then(Value::as_u64).unwrap_or(0);
    let ts = unix_now_ms();
    let _: Value = api
        .post_json(
            "/v1/command",
            &json!({
                "op": "pause",
                "tenant": tenant,
                "sandbox": sandbox,
                "expected_revision": revision,
                "idempotency_key": format!("acp-idle-pause-{sandbox}-{ts}"),
                "checkpoint_id": format!("acp-idle-{ts}"),
            }),
        )
        .await
        .map_err(|err| err.to_string())?;
    Ok(())
}

async fn open_transport(
    spec: &ResolvedTransport,
    sandbox: &str,
    command: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
) -> Result<ActiveTransport, String> {
    let program = command
        .first()
        .ok_or_else(|| "ACP command must not be empty".to_owned())?;
    let args = &command[1..];
    match spec {
        ResolvedTransport::EdgeWs {
            base_url,
            token,
            tenant,
        } => {
            connect_edge_stdio_ws(
                base_url,
                token.as_deref(),
                tenant.as_deref(),
                sandbox,
                program,
                args,
                cwd,
                extra_env,
            )
            .await
        }
        #[cfg(unix)]
        ResolvedTransport::LocalVsock { socket_path } => {
            connect_vsock_stdio(socket_path, program, args, cwd, extra_env).await
        }
    }
}

pub(crate) fn build_edge_stdio_request_path(
    base_path: &str,
    sandbox: &str,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
) -> String {
    let mut query = format!("program={}", percent_encode_component(program));
    for arg in args {
        let _ = write!(query, "&arg={}", percent_encode_component(arg));
    }
    if let Some(dir) = cwd
        && !dir.is_empty()
    {
        let _ = write!(query, "&cwd={}", percent_encode_component(dir));
    }
    for (k, v) in extra_env {
        let pair = format!("{k}={v}");
        let _ = write!(query, "&env={}", percent_encode_component(&pair));
    }
    let prefix = base_path.trim_end_matches('/');
    format!("{prefix}/_mabox/agent/{sandbox}/stdio?{query}")
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedWsEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    base_path: String,
}

fn parse_ws_endpoint(raw: &str) -> Result<ParsedWsEndpoint, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (use_tls, rest) = if let Some(after) = trimmed.strip_prefix("wss://") {
        (true, after)
    } else if let Some(after) = trimmed.strip_prefix("https://") {
        (true, after)
    } else if let Some(after) = trimmed.strip_prefix("ws://") {
        (false, after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (false, after)
    } else {
        return Err(format!(
            "edge URL must start with ws://, wss://, http://, or https://: {raw}"
        ));
    };
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
        None => (rest, String::new()),
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (addr, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 host in {raw}"))?;
        let port = if let Some(p_raw) = tail.strip_prefix(':') {
            p_raw
                .parse::<u16>()
                .map_err(|_| format!("invalid port in {raw}"))?
        } else {
            default_port
        };
        (addr.to_owned(), port)
    } else if let Some((h, p_raw)) = authority.rsplit_once(':') {
        let port = p_raw
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {raw}"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(format!("missing host in edge URL {raw}"));
    }
    Ok(ParsedWsEndpoint {
        use_tls,
        host,
        port,
        base_path,
    })
}

#[allow(clippy::too_many_arguments)]
async fn connect_edge_stdio_ws(
    base_url: &str,
    token: Option<&str>,
    tenant: Option<&str>,
    sandbox: &str,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
) -> Result<ActiveTransport, String> {
    let parsed = parse_ws_endpoint(base_url)?;
    let req_path =
        build_edge_stdio_request_path(&parsed.base_path, sandbox, program, args, cwd, extra_env);
    let tcp = tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|_| format!("timed out connecting to {}:{}", parsed.host, parsed.port))?
    .map_err(|err| {
        format!(
            "failed connecting to {}:{}: {err}",
            parsed.host, parsed.port
        )
    })?;
    let _ = tcp.set_nodelay(true);

    let host_header = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    if parsed.use_tls {
        mabox_node::install_default_crypto_provider();
        let tls_opts = TlsClientOptions::from_env()?;
        let tls_cfg = build_rustls_client_config(&tls_opts)?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("invalid TLS server name {}", parsed.host))?;
        let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timed out".to_owned())?
            .map_err(|err| format!("TLS handshake failed: {err}"))?;
        handshake_and_spawn_ws(tls_stream, &host_header, &req_path, token, tenant).await
    } else {
        handshake_and_spawn_ws(tcp, &host_header, &req_path, token, tenant).await
    }
}

#[allow(clippy::too_many_lines)]
async fn handshake_and_spawn_ws<S>(
    mut stream: S,
    host_header: &str,
    req_path: &str,
    token: Option<&str>,
    tenant: Option<&str>,
) -> Result<ActiveTransport, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ws_key = generate_ws_key();
    let mut req = format!(
        "GET {req_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(tok) = token.filter(|t| !t.trim().is_empty()) {
        let _ = write!(req, "Authorization: Bearer {tok}\r\n");
    }
    if let Some(t) = tenant.filter(|t| !t.trim().is_empty()) {
        let _ = write!(req, "X-Mabox-Tenant: {t}\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| format!("failed writing WebSocket upgrade request: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("failed flushing WebSocket upgrade request: {err}"))?;

    let leftover = read_ws_upgrade_response(&mut stream).await?;

    let (tx_in, mut rx_in) = mpsc::channel::<StdioFrame>(64);
    let (tx_out, rx_out) = mpsc::channel::<TransportEvent>(64);

    let task = tokio::spawn(async move {
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = PrefixedBufReader::new(leftover, read_half);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<(u8, Vec<u8>)>(16);

        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_frame = rx_in.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        let payload = encode_stdio_frame(&frame);
                        if write_ws_masked_frame(&mut write_half, 0x2, &payload).await.is_err() {
                            break;
                        }
                    }
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some((opcode, payload)) = maybe_ctrl else { break; };
                        if write_ws_masked_frame(&mut write_half, opcode, &payload).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = write_ws_masked_frame(&mut write_half, 0x8, &1000_u16.to_be_bytes()).await;
            let _ = write_half.shutdown().await;
        });

        let mut close_reason = "websocket eof".to_owned();
        loop {
            match read_ws_server_message(&mut reader).await {
                Ok(Some((0x2, payload))) => match decode_stdio_frame(&payload) {
                    Ok(StdioFrame::Stdout(data)) => {
                        if tx_out.send(TransportEvent::Stdout(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(StdioFrame::Stderr(data)) => {
                        if tx_out.send(TransportEvent::Stderr(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(StdioFrame::Exit(code)) => {
                        let _ = tx_out.send(TransportEvent::Exit(code)).await;
                        writer_task.abort();
                        return;
                    }
                    Ok(StdioFrame::Error(msg)) => {
                        close_reason = msg;
                        break;
                    }
                    Ok(_) | Err(_) => {}
                },
                Ok(Some((0x9, payload))) => {
                    let _ = ctrl_tx.send((0xA, payload)).await;
                }
                Ok(Some((0x8, payload))) => {
                    if payload.len() > 2 {
                        close_reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                    }
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(err) => {
                    close_reason = err.to_string();
                    break;
                }
            }
        }
        writer_task.abort();
        let _ = tx_out.send(TransportEvent::Closed(close_reason)).await;
    });

    Ok(ActiveTransport {
        tx_in,
        rx_out,
        task,
    })
}

async fn read_ws_upgrade_response<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0_u8; 512];
    let header_end = loop {
        let n = tokio::time::timeout(CONNECT_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| "timed out waiting for WebSocket 101 response".to_owned())?
            .map_err(|err| format!("WebSocket upgrade read error: {err}"))?;
        if n == 0 {
            return Err("server closed connection before WebSocket 101 response".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_WS_HEADER_BYTES {
            return Err("WebSocket upgrade response headers exceeded limit".to_owned());
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let status_line = head_str.lines().next().unwrap_or_default();
    if !status_line.contains(" 101 ") {
        let body_preview = String::from_utf8_lossy(&buf[header_end..]);
        return Err(format!(
            "WebSocket upgrade rejected ({status_line}): {}",
            body_preview.trim()
        ));
    }
    Ok(buf[header_end..].to_vec())
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn connect_vsock_stdio(
    socket_path: &std::path::Path,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
) -> Result<ActiveTransport, String> {
    use mabox_protocol::{CURRENT_VERSION, Frame, GUEST_AGENT_VSOCK_PORT, OutputStream, Payload};

    let mut stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .map_err(|err| {
            format!(
                "failed connecting to vsock {}: {err}",
                socket_path.display()
            )
        })?;
    let connect_cmd = format!("CONNECT {GUEST_AGENT_VSOCK_PORT}\n");
    stream
        .write_all(connect_cmd.as_bytes())
        .await
        .map_err(|err| format!("vsock CONNECT write error: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("vsock CONNECT flush error: {err}"))?;

    // Read single `OK <port>\n` line.
    let mut hs_line = Vec::with_capacity(64);
    let mut byte = [0_u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|err| format!("vsock handshake read error: {err}"))?;
        if n == 0 {
            return Err("vsock closed during CONNECT handshake".to_owned());
        }
        if byte[0] == b'\n' {
            break;
        }
        hs_line.push(byte[0]);
        if hs_line.len() > 256 {
            return Err("vsock handshake line too long".to_owned());
        }
    }
    let hs_str = String::from_utf8_lossy(&hs_line);
    if !hs_str.starts_with("OK ") {
        return Err(format!("vsock CONNECT rejected: {}", hs_str.trim()));
    }

    let request_id = WS_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let start = Frame {
        version: CURRENT_VERSION,
        request_id,
        payload: Payload::InteractiveStart {
            program: program.to_owned(),
            args: args.to_vec(),
            cwd: cwd.map(str::to_owned),
            env: extra_env.clone(),
        },
    };
    write_guest_frame_async(&mut stream, &start).await?;
    let reply = read_guest_frame_async(&mut stream).await?;
    match reply.payload {
        Payload::Accepted => {}
        Payload::Error { code, message } => {
            return Err(format!(
                "guest InteractiveStart rejected ({code}): {message}"
            ));
        }
        other => {
            return Err(format!(
                "unexpected guest reply to InteractiveStart: {other:?}"
            ));
        }
    }

    let (tx_in, mut rx_in) = mpsc::channel::<StdioFrame>(64);
    let (tx_out, rx_out) = mpsc::channel::<TransportEvent>(64);

    let task = tokio::spawn(async move {
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = rx_in.recv().await {
                let payload = match frame {
                    StdioFrame::Stdin(data) => Payload::InteractiveInput { data },
                    StdioFrame::StdinEof => Payload::InteractiveEof,
                    _ => continue,
                };
                let msg = Frame {
                    version: CURRENT_VERSION,
                    request_id,
                    payload,
                };
                if write_guest_frame_async(&mut write_half, &msg)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = write_half.shutdown().await;
        });

        let mut close_reason = "vsock guest closed".to_owned();
        while let Ok(frame) = read_guest_frame_async(&mut read_half).await {
            match frame.payload {
                Payload::ExecOutput { stream, data } => {
                    let ev = match stream {
                        OutputStream::Stdout => TransportEvent::Stdout(data),
                        OutputStream::Stderr => TransportEvent::Stderr(data),
                    };
                    if tx_out.send(ev).await.is_err() {
                        break;
                    }
                }
                Payload::ExecFinished { exit_code, .. } => {
                    let _ = tx_out.send(TransportEvent::Exit(exit_code)).await;
                    writer_task.abort();
                    return;
                }
                Payload::Error { code, message } => {
                    close_reason = format!("{code}: {message}");
                    break;
                }
                _ => {}
            }
        }
        writer_task.abort();
        let _ = tx_out.send(TransportEvent::Closed(close_reason)).await;
    });

    Ok(ActiveTransport {
        tx_in,
        rx_out,
        task,
    })
}

#[cfg(unix)]
async fn write_guest_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &mabox_protocol::Frame,
) -> Result<(), String> {
    let body = serde_json::to_vec(frame).map_err(|err| err.to_string())?;
    let len = u32::try_from(body.len()).map_err(|_| "guest frame too large".to_owned())?;
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&body);
    writer
        .write_all(&buf)
        .await
        .map_err(|err| format!("guest frame write error: {err}"))?;
    writer
        .flush()
        .await
        .map_err(|err| format!("guest frame flush error: {err}"))
}

#[cfg(unix)]
async fn read_guest_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<mabox_protocol::Frame, String> {
    let mut len_buf = [0_u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|err| format!("guest frame len read error: {err}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > mabox_protocol::MAX_FRAME_BYTES as usize {
        return Err(format!("guest frame length {len} exceeds maximum"));
    }
    let mut body = vec![0_u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|err| format!("guest frame body read error: {err}"))?;
    serde_json::from_slice(&body).map_err(|err| format!("guest frame decode error: {err}"))
}

struct PrefixedBufReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> PrefixedBufReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    async fn read_exact_bytes(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            filled += take;
        }
        if filled < out.len() {
            self.inner.read_exact(&mut out[filled..]).await?;
        }
        Ok(())
    }
}

async fn read_ws_server_message<R: AsyncRead + Unpin>(
    reader: &mut PrefixedBufReader<R>,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut combined_opcode = None;
    let mut combined_payload = Vec::new();
    loop {
        let mut hdr = [0_u8; 2];
        match reader.read_exact_bytes(&mut hdr).await {
            Ok(()) => {}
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
                reader.read_exact_bytes(&mut ext).await?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0_u8; 8];
                reader.read_exact_bytes(&mut ext).await?;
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
            reader.read_exact_bytes(&mut m).await?;
            Some(m)
        } else {
            None
        };
        let mut chunk = vec![0_u8; len];
        if len > 0 {
            reader.read_exact_bytes(&mut chunk).await?;
        }
        if let Some(m) = mask {
            for (idx, b) in chunk.iter_mut().enumerate() {
                *b ^= m[idx & 3];
            }
        }
        // Control frames (Close/Ping/Pong) are never fragmented and may interleave.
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

async fn write_ws_masked_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mask = generate_ws_mask();
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(0x80 | (payload.len() as u8));
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        out.push(0x80 | 0x7E);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(0x80 | 0x7F);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[idx & 3]);
    }
    writer.write_all(&out).await?;
    writer.flush().await
}

fn generate_ws_mask() -> [u8; 4] {
    let seq = WS_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn generate_ws_key() -> String {
    let seq = WS_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = Sha256::new();
    hasher.update(b"mabox-acp-ws-key");
    hasher.update(seq.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    base64_encode(&digest[..16])
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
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

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_acp_cli_args_and_builds_stdio_ws_path() {
        let raw: Vec<String> = vec![
            "--sandbox",
            "sb-acp-1",
            "--edge-url",
            "https://edge.example.com:8443/prefix",
            "--local-cwd",
            "/Users/alice/repo",
            "--guest-cwd",
            "/workspace",
            "--idle-pause-ms",
            "120000",
            "-e",
            "RUST_LOG=info",
            "--",
            "opencode",
            "acp",
            "--stdio",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let parsed = parse_acp_args(&raw).expect("parse acp args");
        assert_eq!(parsed.sandbox, "sb-acp-1");
        assert_eq!(
            parsed.edge_url.as_deref(),
            Some("https://edge.example.com:8443/prefix")
        );
        assert_eq!(parsed.local_cwd.as_deref(), Some("/Users/alice/repo"));
        assert_eq!(parsed.guest_cwd.as_deref(), Some("/workspace"));
        assert_eq!(parsed.idle_pause_ms, Some(120_000));
        assert_eq!(parsed.env.get("RUST_LOG").map(String::as_str), Some("info"));
        assert_eq!(parsed.command, vec!["opencode", "acp", "--stdio"]);

        let ep = parse_ws_endpoint(parsed.edge_url.as_deref().expect("edge url")).expect("ep");
        assert!(ep.use_tls);
        assert_eq!(ep.host, "edge.example.com");
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.base_path, "/prefix");

        let req_path = build_edge_stdio_request_path(
            &ep.base_path,
            &parsed.sandbox,
            &parsed.command[0],
            &parsed.command[1..],
            parsed.guest_cwd.as_deref(),
            &parsed.env,
        );
        assert_eq!(
            req_path,
            "/prefix/_mabox/agent/sb-acp-1/stdio?program=opencode&arg=acp&arg=--stdio&cwd=%2Fworkspace&env=RUST_LOG%3Dinfo"
        );
    }

    #[tokio::test]
    async fn edge_stdio_ws_client_round_trips_masked_3pipe_frames_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("addr");

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req_buf = vec![0_u8; 2048];
            let n = sock.read(&mut req_buf).await.expect("read req");
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.starts_with("GET /_mabox/agent/sb-test/stdio?program=codex-acp"));
            assert!(req_text.contains("Authorization: Bearer tok-secret"));
            assert!(req_text.contains("X-Mabox-Tenant: default\r\n"));

            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.expect("write 101");

            // Read one masked binary frame from client (StdioFrame::Stdin).
            let mut reader = PrefixedBufReader::new(Vec::new(), sock);
            let (op, payload) = read_ws_server_message(&mut reader)
                .await
                .expect("read frame")
                .expect("some");
            assert_eq!(op, 0x2);
            assert_eq!(
                decode_stdio_frame(&payload).expect("decode stdin"),
                StdioFrame::Stdin(b"{\"jsonrpc\":\"2.0\",\"id\":1}\n".to_vec())
            );

            // Emit unmasked stderr, stdout, and exit code 0 back to client.
            let mut sock = reader.inner;
            for frame in [
                StdioFrame::Stderr(b"boot log\n".to_vec()),
                StdioFrame::Stdout(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n".to_vec()),
                StdioFrame::Exit(0),
            ] {
                let bytes = encode_stdio_frame(&frame);
                let mut raw = vec![0x82_u8, u8::try_from(bytes.len()).expect("short")];
                raw.extend_from_slice(&bytes);
                sock.write_all(&raw).await.expect("write server frame");
            }
            sock.flush().await.expect("flush");
        });

        let mut transport = connect_edge_stdio_ws(
            &format!("http://{addr}"),
            Some("tok-secret"),
            Some("default"),
            "sb-test",
            "codex-acp",
            &[],
            Some("/workspace"),
            &BTreeMap::new(),
        )
        .await
        .expect("connect edge ws");

        transport
            .tx_in
            .send(StdioFrame::Stdin(
                b"{\"jsonrpc\":\"2.0\",\"id\":1}\n".to_vec(),
            ))
            .await
            .expect("send stdin");

        match transport.rx_out.recv().await {
            Some(TransportEvent::Stderr(b)) => assert_eq!(b, b"boot log\n"),
            other => panic!("expected Stderr, got {other:?}"),
        }
        match transport.rx_out.recv().await {
            Some(TransportEvent::Stdout(b)) => {
                assert_eq!(b, b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n");
            }
            other => panic!("expected Stdout, got {other:?}"),
        }
        match transport.rx_out.recv().await {
            Some(TransportEvent::Exit(code)) => assert_eq!(code, 0),
            other => panic!("expected Exit(0), got {other:?}"),
        }
        transport.shutdown();
        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn pipe_via_edge_stdio_ws_io_forwards_stdin_stdout_stderr_and_exit_code() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("addr");

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("accept timeout")
                .expect("accept");
            let mut req_buf = vec![0_u8; 2048];
            let n = sock.read(&mut req_buf).await.expect("read req");
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.starts_with("GET /_mabox/agent/sb-pipe/stdio?program=cat"));
            assert!(
                !req_text.contains("X-Mabox-Tenant:"),
                "blank tenant must omit X-Mabox-Tenant header: {req_text}"
            );
            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.expect("write 101");

            let mut reader = PrefixedBufReader::new(Vec::new(), sock);
            let mut received = Vec::new();
            loop {
                let (_, payload) = read_ws_server_message(&mut reader)
                    .await
                    .expect("read frame")
                    .expect("frame");
                match decode_stdio_frame(&payload).expect("decode") {
                    StdioFrame::Stdin(data) => received.extend_from_slice(&data),
                    StdioFrame::StdinEof => break,
                    other => panic!("unexpected client frame: {other:?}"),
                }
            }
            assert_eq!(received, b"hello-ws\n");

            let mut sock = reader.inner;
            for frame in [
                StdioFrame::Stdout(b"hello-ws\n".to_vec()),
                StdioFrame::Stderr(b"warn\n".to_vec()),
                StdioFrame::Exit(9),
            ] {
                let bytes = encode_stdio_frame(&frame);
                let mut raw = vec![0x82_u8, u8::try_from(bytes.len()).expect("short")];
                raw.extend_from_slice(&bytes);
                sock.write_all(&raw).await.expect("write frame");
            }
            sock.flush().await.expect("flush");
        });

        let globals = GlobalOpts {
            endpoint: format!("http://{addr}"),
            token: None,
            tenant: "   ".to_owned(),
            json_output: false,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = pipe_via_edge_stdio_ws_io(
            &globals,
            "sb-pipe",
            "cat",
            &[],
            None,
            &BTreeMap::new(),
            io::Cursor::new(b"hello-ws\n".to_vec()),
            &mut stdout,
            &mut stderr,
        )
        .await
        .expect("pipe over ws");

        assert_eq!(code, ExitCode::from(9));
        assert_eq!(stdout, b"hello-ws\n");
        assert_eq!(stderr, b"warn\n");
        server_task.await.expect("server join");
    }

    #[test]
    fn parses_stdio_and_acp_raw_and_delegate_flags() {
        let stdio_raw: Vec<String> = vec![
            "--sandbox",
            "sb-raw-1",
            "--guest-cwd",
            "/workspace",
            "--",
            "claude",
            "-p",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let parsed = parse_stdio_args(&stdio_raw).expect("parse stdio args");
        assert!(parsed.raw_mode);
        assert!(!parsed.delegate_local_fs);
        assert_eq!(parsed.local_cwd, None);
        assert_eq!(parsed.guest_cwd.as_deref(), Some("/workspace"));
        assert_eq!(
            parsed.command,
            vec![
                "claude",
                "-p",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json"
            ]
        );

        // `mabox acp --raw` rejects `--idle-pause-ms` and `--delegate-local-fs`.
        let bad_idle: Vec<String> = vec![
            "--sandbox",
            "sb-raw-1",
            "--raw",
            "--idle-pause-ms",
            "30000",
            "--",
            "codex",
            "app-server",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(
            parse_acp_args(&bad_idle)
                .expect_err("raw + idle-pause-ms must fail")
                .contains("--idle-pause-ms")
        );

        let bad_delegate: Vec<String> = vec![
            "--sandbox",
            "sb-raw-1",
            "--delegate-local-fs",
            "--",
            "pi",
            "--mode",
            "rpc",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(
            parse_stdio_args(&bad_delegate)
                .expect_err("stdio + delegate-local-fs must fail")
                .contains("--delegate-local-fs")
        );

        // `mabox acp --delegate-local-fs` succeeds in ACP mode.
        let ok_delegate = parse_acp_args(&bad_delegate).expect("acp delegate-local-fs");
        assert!(!ok_delegate.raw_mode);
        assert!(ok_delegate.delegate_local_fs);
    }

    #[tokio::test]
    async fn bridge_raw_stdio_forwards_8bit_bytes_and_preserves_exit_code() {
        let (tx_in, mut rx_in) = mpsc::channel::<StdioFrame>(16);
        let (tx_out, rx_out) = mpsc::channel::<TransportEvent>(16);
        let task = tokio::spawn(async move {
            let mut received = Vec::new();
            while let Some(frame) = rx_in.recv().await {
                match frame {
                    StdioFrame::Stdin(data) => received.extend_from_slice(&data),
                    StdioFrame::StdinEof => break,
                    _ => {}
                }
            }
            // Verify arbitrary 8-bit bytes (including non-UTF-8 and Content-Length framing)
            // arrive untouched without line buffering.
            assert_eq!(received, b"Content-Length: 4\r\n\r\n\x00\xff\xfe!");
            let _ = tx_out
                .send(TransportEvent::Stderr(b"stderr diagnostic\n".to_vec()))
                .await;
            let _ = tx_out
                .send(TransportEvent::Stdout(b"\x89PNG\r\n\x1a\nraw".to_vec()))
                .await;
            let _ = tx_out.send(TransportEvent::Exit(42)).await;
        });

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Option<Vec<u8>>>(8);
        stdin_tx
            .send(Some(b"Content-Length: 4\r\n\r\n".to_vec()))
            .await
            .expect("send part 1");
        stdin_tx
            .send(Some(b"\x00\xff\xfe!".to_vec()))
            .await
            .expect("send part 2");
        stdin_tx.send(None).await.expect("send eof");

        let transport = ActiveTransport {
            tx_in,
            rx_out,
            task,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = bridge_raw_stdio(transport, &mut stdin_rx, &mut stdout, &mut stderr, None)
            .await
            .expect("raw bridge succeeds");
        assert_eq!(code, 42);
        assert_eq!(stdout, b"\x89PNG\r\n\x1a\nraw");
        assert_eq!(stderr, b"stderr diagnostic\n");
    }

    #[tokio::test]
    async fn bridge_raw_stdio_optional_ndjson_path_mapping_does_not_intercept_protocol() {
        let (tx_in, mut rx_in) = mpsc::channel::<StdioFrame>(16);
        let (tx_out, rx_out) = mpsc::channel::<TransportEvent>(16);
        let task = tokio::spawn(async move {
            let Some(StdioFrame::Stdin(line)) = rx_in.recv().await else {
                panic!("expected stdin line");
            };
            let parsed: Value = serde_json::from_slice(&line).expect("json");
            // Path translated, while protocol envelope & capabilities remain completely untouched!
            assert_eq!(parsed["method"], "initialize");
            assert_eq!(parsed["params"]["rootPath"], "/workspace/app");
            assert_eq!(parsed["params"]["clientCapabilities"]["terminal"], true);

            let reply = json!({
                "type": "result",
                "file": "/workspace/app/src/main.rs"
            })
            .to_string();
            let _ = tx_out
                .send(TransportEvent::Stdout(format!("{reply}\n").into_bytes()))
                .await;
            let _ = tx_out.send(TransportEvent::Exit(0)).await;
        });

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Option<Vec<u8>>>(8);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "rootPath": "/Users/alice/repo/app",
                "clientCapabilities": { "terminal": true }
            }
        })
        .to_string();
        stdin_tx
            .send(Some(format!("{req}\n").into_bytes()))
            .await
            .expect("send req");
        stdin_tx.send(None).await.expect("send eof");

        let transport = ActiveTransport {
            tx_in,
            rx_out,
            task,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mapper = Some(AcpPathMapper::new("/Users/alice/repo", "/workspace"));
        let code = bridge_raw_stdio(transport, &mut stdin_rx, &mut stdout, &mut stderr, mapper)
            .await
            .expect("raw ndjson bridge succeeds");
        assert_eq!(code, 0);
        let out_val: Value = serde_json::from_slice(&stdout).expect("stdout json");
        assert_eq!(out_val["type"], "result");
        assert_eq!(out_val["file"], "/Users/alice/repo/app/src/main.rs");
        assert_eq!(stderr, Vec::<u8>::new());
    }
}
