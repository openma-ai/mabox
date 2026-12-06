//! Per-sandbox long-lived VM shim and in-Pod supervisor enabling zero-pause
//! `mabox-node-agent` hot upgrades (ADR-012 Track A).
//!
//! Strictly `#![forbid(unsafe_code)]`. Instead of fragile `SCM_RIGHTS` FD
//! passing across process images, `mabox-vm-shim` runs in an independent
//! session (`setsid`) per sandbox, owns the Firecracker child process and its
//! runtime resources, persists a redacted atomic `shim-state.json`, and serves
//! a versioned local Unix Domain Socket (`shim.sock`) control protocol so a
//! newly started `mabox-node-agent` (`v_new`) can verify `(sandbox_id,
//! generation, fence_token)` and reattach with 0 ms VM pause.

pub mod supervisor;

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_core::fsm::FenceStamp;
use mabox_core::fsm::shim::lifecycle::{PureShimState, ShimLifecycleError, ShimLifecycleState};
use mabox_firecracker::{BalloonUpdate, FirecrackerClient};
use mabox_storage::RuntimeCompatFingerprint;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::sync::{Mutex as AsyncMutex, Notify};

#[cfg(unix)]
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream as StdUnixStream;
#[cfg(unix)]
use tokio::io::AsyncReadExt as _;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Current `mabox-vm-shim` local UDS RPC protocol version.
pub const SHIM_PROTOCOL_VERSION: u16 = 1;
/// Filename for the per-sandbox atomic durable reattach descriptor.
pub const SHIM_STATE_FILE: &str = "shim-state.json";
/// Filename for the per-sandbox UDS control socket.
pub const SHIM_SOCKET_FILE: &str = "shim.sock";
/// Maximum line length for local UDS JSON RPC frames (1 MiB).
const MAX_SHIM_RPC_LINE_BYTES: usize = 1024 * 1024;
#[cfg(unix)]
fn max_shim_rpc_read_limit() -> u64 {
    u64::try_from(MAX_SHIM_RPC_LINE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}
/// Default UDS RPC timeout for agent-to-shim handshake/control calls.
pub const DEFAULT_SHIM_RPC_TIMEOUT: Duration = Duration::from_secs(5);

const fn to_pure_shim_state(state: ShimSandboxState) -> PureShimState {
    match state {
        ShimSandboxState::Running => PureShimState::Running,
        ShimSandboxState::Paused => PureShimState::Paused,
        ShimSandboxState::Stopped => PureShimState::Stopped,
    }
}

const fn from_pure_shim_state(state: PureShimState) -> ShimSandboxState {
    match state {
        PureShimState::Running => ShimSandboxState::Running,
        PureShimState::Paused => ShimSandboxState::Paused,
        PureShimState::Stopped => ShimSandboxState::Stopped,
    }
}

/// Observed lifecycle state persisted in [`ShimStateDescriptor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShimSandboxState {
    Running,
    Paused,
    Stopped,
}

/// Durable, redacted per-sandbox reattach descriptor persisted atomically
/// (`write + fsync + rename`) by `mabox-vm-shim` to
/// `<state_dir>/sandboxes/<sandbox_id>/shim-state.json`.
///
/// Plaintext secrets are **never** written to this file; `policy_redacted`
/// holds only placeholder tokens.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShimStateDescriptor {
    pub shim_protocol_version: u16,
    pub shim_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker_pid: Option<u32>,
    pub shim_sock_path: PathBuf,
    pub firecracker_sock_path: PathBuf,
    pub vsock_uds_path: PathBuf,
    pub tenant: String,
    pub sandbox_id: String,
    pub generation: u64,
    pub fence_token: u64,
    pub state: ShimSandboxState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_compat: Option<RuntimeCompatFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_layer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_rootfs: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<serde_json::Value>,
    #[serde(default)]
    pub policy_redacted: serde_json::Value,
    pub updated_unix_ms: u64,
}

/// Versioned local UDS control requests sent from `mabox-node-agent` to
/// `mabox-vm-shim`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ShimRequest {
    /// Verifies sandbox identity, monotonic fence, and live child/runtime health
    /// during `mabox-node-agent` startup reattach.
    Handshake {
        expected_sandbox_id: String,
        expected_generation: u64,
        expected_fence_token: u64,
    },
    /// Queries current descriptor and liveness without fence verification.
    Status,
    /// Atomically persists an updated fence / state / checkpoint reference.
    UpdateFence {
        generation: u64,
        fence_token: u64,
        state: ShimSandboxState,
        #[serde(default)]
        last_checkpoint: Option<String>,
    },
    /// Pauses the managed Firecracker VM via its API socket (when present).
    Pause,
    /// Resumes the managed Firecracker VM via its API socket (when present).
    Resume,
    /// Adjusts the Firecracker virtio-balloon target in MiB.
    Balloon { amount_mib: u64 },
    /// Signals that an old `mabox-node-agent` is detaching during hot handover;
    /// the shim MUST keep the VM, UFFD server, and egress proxy running untouched.
    Detach,
    /// Terminates the managed Firecracker child, cleans up `shim.sock` and
    /// `shim-state.json`, and exits `mabox-vm-shim`.
    Destroy,
}

/// Response frame returned by `mabox-vm-shim` over `shim.sock`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ShimResponse {
    Ok {
        descriptor: ShimStateDescriptor,
        firecracker_alive: bool,
        uffd_healthy: bool,
        egress_proxy_healthy: bool,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Verified live shim attachment discovered during `mabox-node-agent` startup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedShimAttachment {
    pub descriptor: ShimStateDescriptor,
    pub firecracker_alive: bool,
    pub uffd_healthy: bool,
    pub egress_proxy_healthy: bool,
}

/// Errors produced by `mabox-vm-shim` client/server operations.
#[derive(Debug)]
pub enum ShimError {
    Io(io::Error),
    Json(serde_json::Error),
    Protocol(String),
    Remote { code: String, message: String },
    UnsupportedPlatform(&'static str),
}

impl fmt::Display for ShimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "shim I/O error: {err}"),
            Self::Json(err) => write!(f, "shim JSON error: {err}"),
            Self::Protocol(msg) => write!(f, "shim protocol error: {msg}"),
            Self::Remote { code, message } => write!(f, "shim remote error ({code}): {message}"),
            Self::UnsupportedPlatform(msg) => write!(f, "shim unsupported platform: {msg}"),
        }
    }
}

impl std::error::Error for ShimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Protocol(_) | Self::Remote { .. } | Self::UnsupportedPlatform(_) => None,
        }
    }
}

impl From<io::Error> for ShimError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for ShimError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Current Unix epoch time in milliseconds.
#[must_use]
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Checks whether a process with `pid` is currently alive on this host.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(raw) = i32::try_from(pid) else {
            return false;
        };
        matches!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
            Ok(()) | Err(nix::errno::Errno::EPERM)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Atomically persists a [`ShimStateDescriptor`] via temp file + `sync_all` +
/// `rename`, enforcing owner-only (`0o600`) permissions on Unix.
///
/// # Errors
///
/// Returns [`ShimError`] if serialization, disk write, fsync, or rename fails.
pub fn write_shim_state_atomic(
    path: &Path,
    descriptor: &ShimStateDescriptor,
) -> Result<(), ShimError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let encoded = serde_json::to_vec_pretty(descriptor)?;
    let mut file = File::create(&tmp_path)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    file.write_all(&encoded)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Reads and parses a [`ShimStateDescriptor`] from disk.
///
/// # Errors
///
/// Returns [`ShimError`] if the file cannot be read or contains invalid JSON.
pub fn read_shim_state(path: &Path) -> Result<ShimStateDescriptor, ShimError> {
    let bytes = fs::read(path)?;
    let desc: ShimStateDescriptor = serde_json::from_slice(&bytes)?;
    Ok(desc)
}

/// Synchronous local UDS client for talking to a running `mabox-vm-shim`.
#[derive(Clone, Debug)]
pub struct ShimClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl ShimClient {
    /// Creates a new client targeting `socket_path`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_SHIM_RPC_TIMEOUT,
        }
    }

    /// Overrides the per-RPC read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends one [`ShimRequest`] over `shim.sock` synchronously and returns the
    /// decoded [`ShimResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`ShimError`] if the socket cannot be reached, times out, or
    /// returns malformed data.
    pub fn send(&self, request: &ShimRequest) -> Result<ShimResponse, ShimError> {
        #[cfg(unix)]
        {
            let mut stream = StdUnixStream::connect(&self.socket_path)?;
            stream.set_read_timeout(Some(self.timeout))?;
            stream.set_write_timeout(Some(self.timeout))?;
            let mut line = serde_json::to_string(request)?;
            line.push('\n');
            stream.write_all(line.as_bytes())?;
            stream.flush()?;

            let mut reader = BufReader::new(stream).take(max_shim_rpc_read_limit());
            let mut response_buf = Vec::new();
            let read_bytes = reader.read_until(b'\n', &mut response_buf)?;
            if read_bytes == 0 {
                return Err(ShimError::Protocol(
                    "shim closed connection before responding".to_owned(),
                ));
            }
            if read_bytes > MAX_SHIM_RPC_LINE_BYTES {
                return Err(ShimError::Protocol(format!(
                    "shim response exceeded {MAX_SHIM_RPC_LINE_BYTES} bytes"
                )));
            }
            let response_line = std::str::from_utf8(&response_buf)
                .map_err(|err| ShimError::Protocol(format!("non-UTF-8 shim response: {err}")))?;
            let response: ShimResponse = serde_json::from_str(response_line.trim())?;
            Ok(response)
        }
        #[cfg(not(unix))]
        {
            let _ = request;
            Err(ShimError::UnsupportedPlatform(
                "Unix Domain Sockets require Unix",
            ))
        }
    }

    /// Sends one [`ShimRequest`] asynchronously over `shim.sock`.
    ///
    /// # Errors
    ///
    /// Returns [`ShimError`] if connection, timeout, or decoding fails.
    pub async fn send_async(&self, request: &ShimRequest) -> Result<ShimResponse, ShimError> {
        #[cfg(unix)]
        {
            let mut stream =
                tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
                    .await
                    .map_err(|_| {
                        ShimError::Protocol("timed out connecting to shim.sock".to_owned())
                    })??;
            let mut line = serde_json::to_string(request)?;
            line.push('\n');
            tokio::time::timeout(self.timeout, async {
                stream.write_all(line.as_bytes()).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| ShimError::Protocol("timed out writing to shim.sock".to_owned()))??;

            let mut reader = AsyncBufReader::new(stream).take(max_shim_rpc_read_limit());
            let mut response_buf = Vec::new();
            let read_bytes =
                tokio::time::timeout(self.timeout, reader.read_until(b'\n', &mut response_buf))
                    .await
                    .map_err(|_| {
                        ShimError::Protocol("timed out reading response from shim.sock".to_owned())
                    })??;
            if read_bytes == 0 {
                return Err(ShimError::Protocol(
                    "shim closed connection before responding".to_owned(),
                ));
            }
            if read_bytes > MAX_SHIM_RPC_LINE_BYTES {
                return Err(ShimError::Protocol(format!(
                    "shim response exceeded {MAX_SHIM_RPC_LINE_BYTES} bytes"
                )));
            }
            let response_line = std::str::from_utf8(&response_buf)
                .map_err(|err| ShimError::Protocol(format!("non-UTF-8 shim response: {err}")))?;
            let response: ShimResponse = serde_json::from_str(response_line.trim())?;
            Ok(response)
        }
        #[cfg(not(unix))]
        {
            let _ = request;
            Err(ShimError::UnsupportedPlatform(
                "Unix Domain Sockets require Unix",
            ))
        }
    }

    /// Executes a fenced `Handshake` against `shim.sock` and returns the
    /// verified live attachment.
    ///
    /// # Errors
    ///
    /// Returns [`ShimError`] on transport failure or fence/identity rejection.
    pub fn handshake(
        &self,
        expected_sandbox_id: &str,
        expected_generation: u64,
        expected_fence_token: u64,
    ) -> Result<VerifiedShimAttachment, ShimError> {
        match self.send(&ShimRequest::Handshake {
            expected_sandbox_id: expected_sandbox_id.to_owned(),
            expected_generation,
            expected_fence_token,
        })? {
            ShimResponse::Ok {
                descriptor,
                firecracker_alive,
                uffd_healthy,
                egress_proxy_healthy,
            } => Ok(VerifiedShimAttachment {
                descriptor,
                firecracker_alive,
                uffd_healthy,
                egress_proxy_healthy,
            }),
            ShimResponse::Error { code, message } => Err(ShimError::Remote { code, message }),
        }
    }
}

/// Scans `<state_dir>/sandboxes/*/shim-state.json`, connects to every live
/// `shim.sock`, runs a fenced [`ShimRequest::Handshake`], and returns only
/// verified, alive shims.
///
/// Any descriptor whose shim is dead, unreachable, or whose managed Firecracker
/// process has exited is skipped so the control plane's
/// `reconcile_node_reattach` still fails closed on genuinely crashed sandboxes.
#[must_use]
pub fn discover_verified_shims(state_dir: &Path) -> Vec<VerifiedShimAttachment> {
    let sandboxes_root = state_dir.join("sandboxes");
    let Ok(entries) = fs::read_dir(&sandboxes_root) else {
        return Vec::new();
    };
    let mut verified = Vec::new();
    for entry in entries.flatten() {
        let state_path = entry.path().join(SHIM_STATE_FILE);
        if !state_path.is_file() {
            continue;
        }
        let Ok(desc) = read_shim_state(&state_path) else {
            continue;
        };
        if desc.state == ShimSandboxState::Stopped {
            continue;
        }
        let client = ShimClient::new(&desc.shim_sock_path);
        match client.handshake(&desc.sandbox_id, desc.generation, desc.fence_token) {
            Ok(attachment)
                if ShimLifecycleState::is_discoverable(
                    to_pure_shim_state(attachment.descriptor.state),
                    attachment.descriptor.firecracker_pid.is_some(),
                    attachment.firecracker_alive,
                ) =>
            {
                verified.push(attachment);
            }
            Ok(_) | Err(_) => {}
        }
    }
    verified.sort_by(|a, b| a.descriptor.sandbox_id.cmp(&b.descriptor.sandbox_id));
    verified
}

/// Optional child process specification that `mabox-vm-shim` can spawn and own
/// directly (for example Firecracker `--api-sock <path>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShimManagedProcess {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub workdir: PathBuf,
}

/// Configuration for running an in-process or standalone shim server
/// ([`start_shim_server`]).
#[derive(Clone, Debug)]
pub struct ShimServerConfig {
    pub state_path: PathBuf,
    pub descriptor: ShimStateDescriptor,
    pub managed_process: Option<ShimManagedProcess>,
    pub uffd_healthy: bool,
    pub egress_proxy_healthy: bool,
}

struct ShimRuntimeState {
    /// Authoritative pure Sans-I/O shim lifecycle & monotonic fence FSM (`ShimLifecycleFsm`).
    lifecycle: ShimLifecycleState,
    descriptor: ShimStateDescriptor,
    child: Option<Child>,
    uffd_healthy: bool,
    egress_proxy_healthy: bool,
}

impl ShimRuntimeState {
    fn check_firecracker_alive(&mut self) -> bool {
        if let Some(child) = self.child.as_mut() {
            if let Ok(None) = child.try_wait() {
                return true;
            }
            self.child = None;
            // Clear to 0 (non-None sentinel) so Destroy never signals a recycled
            // host PID while discover_verified_shims still knows a Firecracker
            // child existed and has exited.
            self.descriptor.firecracker_pid = Some(0);
            return false;
        }
        if let Some(pid) = self.descriptor.firecracker_pid {
            if is_pid_alive(pid) {
                return true;
            }
            self.descriptor.firecracker_pid = Some(0);
        }
        false
    }
}

/// Handle to a running async shim server started by [`start_shim_server`]
/// (used by both the standalone `mabox-vm-shim` binary and integration tests).
pub struct ShimServerHandle {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    join: tokio::task::JoinHandle<Result<(), ShimError>>,
}

impl ShimServerHandle {
    /// Path to this shim's bound Unix Domain Socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Waits for the shim server task to exit on its own (for example after a
    /// [`ShimRequest::Destroy`] RPC).
    ///
    /// # Errors
    ///
    /// Returns [`ShimError`] if the server task reported an error or panicked.
    pub async fn wait_for_exit(&mut self) -> Result<(), ShimError> {
        match (&mut self.join).await {
            Ok(res) => res,
            Err(err) => Err(ShimError::Protocol(format!("shim task join error: {err}"))),
        }
    }

    /// Requests the shim server loop to shut down cleanly and waits for exit.
    ///
    /// # Errors
    ///
    /// Returns [`ShimError`] if the server task reported an error.
    pub async fn shutdown(self) -> Result<(), ShimError> {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        match self.join.await {
            Ok(res) => res,
            Err(err) => Err(ShimError::Protocol(format!("shim task join error: {err}"))),
        }
    }
}

#[cfg(unix)]
struct SpawnedChildGuard(Option<Child>);

#[cfg(unix)]
impl Drop for SpawnedChildGuard {
    fn drop(&mut self) {
        if let Some(mut spawned) = self.0.take() {
            let _ = spawned.kill();
            let _ = spawned.wait();
        }
    }
}

/// Starts a shim UDS server listening on `config.descriptor.shim_sock_path`,
/// optionally spawning `config.managed_process`, and persisting
/// `config.state_path` atomically.
///
/// # Errors
///
/// Returns [`ShimError`] if process spawn, descriptor persistence, or UDS bind fails.
#[cfg(unix)]
pub fn start_shim_server(mut config: ShimServerConfig) -> Result<ShimServerHandle, ShimError> {
    let mut child_guard = SpawnedChildGuard(None);
    if let Some(proc_spec) = &config.managed_process {
        let spawned = Command::new(&proc_spec.program)
            .args(&proc_spec.args)
            .current_dir(&proc_spec.workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        config.descriptor.firecracker_pid = Some(spawned.id());
        child_guard.0 = Some(spawned);
    }

    config.descriptor.shim_protocol_version = SHIM_PROTOCOL_VERSION;
    config.descriptor.shim_pid = std::process::id();
    config.descriptor.updated_unix_ms = unix_now_ms();

    let sock_path = config.descriptor.shim_sock_path.clone();
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));

    if let Err(err) = write_shim_state_atomic(&config.state_path, &config.descriptor) {
        let _ = fs::remove_file(&sock_path);
        return Err(err);
    }
    let child = child_guard.0.take();

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let lifecycle = ShimLifecycleState::new(
        to_pure_shim_state(config.descriptor.state),
        FenceStamp::new(config.descriptor.generation, config.descriptor.fence_token),
    );
    let state = Arc::new(AsyncMutex::new(ShimRuntimeState {
        lifecycle,
        descriptor: config.descriptor,
        child,
        uffd_healthy: config.uffd_healthy,
        egress_proxy_healthy: config.egress_proxy_healthy,
    }));

    let task_shutdown = Arc::clone(&shutdown);
    let task_notify = Arc::clone(&shutdown_notify);
    let state_path = config.state_path;
    let task_sock_path = sock_path.clone();

    let join = tokio::spawn(async move {
        loop {
            if task_shutdown.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                () = task_notify.notified() => {
                    if task_shutdown.load(Ordering::Acquire) {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let st = Arc::clone(&state);
                            let sp = state_path.clone();
                            let sd = Arc::clone(&task_shutdown);
                            let sn = Arc::clone(&task_notify);
                            tokio::spawn(async move {
                                let _ = handle_shim_connection(stream, st, sp, sd, sn).await;
                            });
                        }
                        Err(err) => {
                            if task_shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            return Err(ShimError::Io(err));
                        }
                    }
                }
            }
        }
        // Cleanup child if Destroy set shutdown and child still exists.
        {
            let mut guard = state.lock().await;
            if let Some(mut c) = guard.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        let _ = fs::remove_file(&task_sock_path);
        Ok(())
    });

    Ok(ShimServerHandle {
        socket_path: sock_path,
        shutdown,
        shutdown_notify,
        join,
    })
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn handle_shim_connection(
    stream: UnixStream,
    state: Arc<AsyncMutex<ShimRuntimeState>>,
    state_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> Result<(), ShimError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = AsyncBufReader::new(read_half).take(max_shim_rpc_read_limit());
    let mut line_buf = Vec::new();
    let n = reader.read_until(b'\n', &mut line_buf).await?;
    if n == 0 {
        return Ok(());
    }
    if n > MAX_SHIM_RPC_LINE_BYTES {
        let resp = ShimResponse::Error {
            code: "frame_too_large".to_owned(),
            message: format!("request exceeded {MAX_SHIM_RPC_LINE_BYTES} bytes"),
        };
        let mut encoded = serde_json::to_string(&resp)?;
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await?;
        return Ok(());
    }

    let (response, trigger_shutdown) = match std::str::from_utf8(&line_buf)
        .map_err(|err| err.to_string())
        .and_then(|line| {
            serde_json::from_str::<ShimRequest>(line.trim()).map_err(|e| e.to_string())
        }) {
        Ok(req) => process_shim_request(req, &state, &state_path).await,
        Err(message) => (
            ShimResponse::Error {
                code: "invalid_request".to_owned(),
                message,
            },
            false,
        ),
    };

    let mut encoded = serde_json::to_string(&response)?;
    encoded.push('\n');
    let write_res = async {
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await
    }
    .await;
    if trigger_shutdown {
        shutdown.store(true, Ordering::Release);
        shutdown_notify.notify_waiters();
    }
    write_res?;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn process_shim_request(
    request: ShimRequest,
    state: &Arc<AsyncMutex<ShimRuntimeState>>,
    state_path: &Path,
) -> (ShimResponse, bool) {
    let mut guard = state.lock().await;
    match request {
        ShimRequest::Handshake {
            expected_sandbox_id,
            expected_generation,
            expected_fence_token,
        } => {
            let sandbox_matches = guard.descriptor.sandbox_id == expected_sandbox_id;
            if let Err(err) = guard.lifecycle.handshake(
                sandbox_matches,
                expected_generation,
                expected_fence_token,
            ) {
                let (code, message) = match err {
                    ShimLifecycleError::SandboxMismatch => (
                        "sandbox_mismatch".to_owned(),
                        format!(
                            "shim owns sandbox {}, not {expected_sandbox_id}",
                            guard.descriptor.sandbox_id
                        ),
                    ),
                    ShimLifecycleError::StaleFence {
                        current_generation,
                        current_fence_token,
                    } => (
                        "stale_fence".to_owned(),
                        format!(
                            "shim fence is ({current_generation}, {current_fence_token}), expected ({expected_generation}, {expected_fence_token})"
                        ),
                    ),
                    ShimLifecycleError::AlreadyStopped => (
                        "already_stopped".to_owned(),
                        "shim is already stopped".to_owned(),
                    ),
                };
                return (ShimResponse::Error { code, message }, false);
            }
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::Status => {
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::Detach => {
            // Detach intentionally leaves Firecracker, UFFD, and egress proxy
            // completely untouched so the sandbox runs with 0 ms pause.
            if let Err(ShimLifecycleError::AlreadyStopped) = guard.lifecycle.detach() {
                return (
                    ShimResponse::Error {
                        code: "already_stopped".to_owned(),
                        message: "cannot detach a stopped shim".to_owned(),
                    },
                    false,
                );
            }
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::UpdateFence {
            generation,
            fence_token,
            state: next_state,
            last_checkpoint,
        } => {
            let mut next_lifecycle = guard.lifecycle;
            if let Err(err) =
                next_lifecycle.update_fence(generation, fence_token, to_pure_shim_state(next_state))
            {
                let (code, message) = match err {
                    ShimLifecycleError::StaleFence {
                        current_generation,
                        current_fence_token,
                    } => (
                        "stale_fence".to_owned(),
                        format!(
                            "rejected regressive fence ({generation}, {fence_token}) < current ({current_generation}, {current_fence_token})"
                        ),
                    ),
                    ShimLifecycleError::AlreadyStopped => (
                        "already_stopped".to_owned(),
                        "cannot update fence on a stopped shim".to_owned(),
                    ),
                    ShimLifecycleError::SandboxMismatch => {
                        ("sandbox_mismatch".to_owned(), "sandbox mismatch".to_owned())
                    }
                };
                return (ShimResponse::Error { code, message }, false);
            }
            let mut next_descriptor = guard.descriptor.clone();
            next_descriptor.generation = next_lifecycle.fence.generation;
            next_descriptor.fence_token = next_lifecycle.fence.fence_token;
            next_descriptor.state = from_pure_shim_state(next_lifecycle.phase);
            if last_checkpoint.is_some() {
                next_descriptor.last_checkpoint = last_checkpoint;
            }
            next_descriptor.updated_unix_ms = unix_now_ms();
            if let Err(err) = write_shim_state_atomic(state_path, &next_descriptor) {
                return (
                    ShimResponse::Error {
                        code: "persist_failed".to_owned(),
                        message: err.to_string(),
                    },
                    false,
                );
            }
            guard.lifecycle = next_lifecycle;
            guard.descriptor = next_descriptor;
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::Pause => {
            let mut next_lifecycle = guard.lifecycle;
            if next_lifecycle.pause().is_err() {
                return (
                    ShimResponse::Error {
                        code: "already_stopped".to_owned(),
                        message: "cannot pause a stopped shim".to_owned(),
                    },
                    false,
                );
            }
            let fc_sock = guard.descriptor.firecracker_sock_path.clone();
            if fc_sock.exists() {
                let client = FirecrackerClient::new(&fc_sock);
                if let Err(err) = client.pause() {
                    return (
                        ShimResponse::Error {
                            code: "firecracker_pause_failed".to_owned(),
                            message: err.to_string(),
                        },
                        false,
                    );
                }
            }
            guard.lifecycle = next_lifecycle;
            guard.descriptor.state = from_pure_shim_state(guard.lifecycle.phase);
            guard.descriptor.updated_unix_ms = unix_now_ms();
            let _ = write_shim_state_atomic(state_path, &guard.descriptor);
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::Resume => {
            let mut next_lifecycle = guard.lifecycle;
            if next_lifecycle.resume().is_err() {
                return (
                    ShimResponse::Error {
                        code: "already_stopped".to_owned(),
                        message: "cannot resume a stopped shim".to_owned(),
                    },
                    false,
                );
            }
            let fc_sock = guard.descriptor.firecracker_sock_path.clone();
            if fc_sock.exists() {
                let client = FirecrackerClient::new(&fc_sock);
                if let Err(err) = client.resume() {
                    return (
                        ShimResponse::Error {
                            code: "firecracker_resume_failed".to_owned(),
                            message: err.to_string(),
                        },
                        false,
                    );
                }
            }
            guard.lifecycle = next_lifecycle;
            guard.descriptor.state = from_pure_shim_state(guard.lifecycle.phase);
            guard.descriptor.updated_unix_ms = unix_now_ms();
            let _ = write_shim_state_atomic(state_path, &guard.descriptor);
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::Balloon { amount_mib } => {
            let fc_sock = guard.descriptor.firecracker_sock_path.clone();
            if fc_sock.exists() {
                let client = FirecrackerClient::new(&fc_sock);
                let amount_u32 = u32::try_from(amount_mib).unwrap_or(u32::MAX);
                if let Err(err) = client.patch_balloon(&BalloonUpdate {
                    amount_mib: amount_u32,
                }) {
                    return (
                        ShimResponse::Error {
                            code: "firecracker_balloon_failed".to_owned(),
                            message: err.to_string(),
                        },
                        false,
                    );
                }
            }
            let alive = guard.check_firecracker_alive();
            (
                ShimResponse::Ok {
                    descriptor: guard.descriptor.clone(),
                    firecracker_alive: alive,
                    uffd_healthy: guard.uffd_healthy,
                    egress_proxy_healthy: guard.egress_proxy_healthy,
                },
                false,
            )
        }
        ShimRequest::Destroy => {
            if let Some(mut c) = guard.child.take() {
                let _ = c.kill();
                let _ = c.wait();
                guard.descriptor.firecracker_pid = Some(0);
            } else if let Some(pid) = guard.descriptor.firecracker_pid
                && pid > 0
                && let Ok(raw) = i32::try_from(pid)
            {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(raw),
                    nix::sys::signal::Signal::SIGTERM,
                );
                guard.descriptor.firecracker_pid = Some(0);
            }
            guard.lifecycle.destroy();
            guard.descriptor.state = from_pure_shim_state(guard.lifecycle.phase);
            guard.descriptor.updated_unix_ms = unix_now_ms();
            let _ = fs::remove_file(state_path);
            let desc = guard.descriptor.clone();
            (
                ShimResponse::Ok {
                    descriptor: desc,
                    firecracker_alive: false,
                    uffd_healthy: false,
                    egress_proxy_healthy: false,
                },
                true,
            )
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::PathBuf;

    use super::{
        SHIM_PROTOCOL_VERSION, SHIM_SOCKET_FILE, SHIM_STATE_FILE, ShimClient, ShimManagedProcess,
        ShimRequest, ShimResponse, ShimSandboxState, ShimServerConfig, ShimStateDescriptor,
        discover_verified_shims, start_shim_server,
    };

    fn short_tmp_dir(tag: &str) -> PathBuf {
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("ms-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[tokio::test]
    async fn shim_server_handshake_detach_and_discovery_preserve_running_child_with_zero_pause() {
        let state_dir = short_tmp_dir("reattach");
        let sb_dir = state_dir.join("sandboxes").join("sb-live-1");
        std::fs::create_dir_all(&sb_dir).expect("create sb dir");

        let descriptor = ShimStateDescriptor {
            shim_protocol_version: SHIM_PROTOCOL_VERSION,
            shim_pid: 0,
            firecracker_pid: None,
            shim_sock_path: sb_dir.join(SHIM_SOCKET_FILE),
            firecracker_sock_path: sb_dir.join("firecracker.sock"),
            vsock_uds_path: sb_dir.join("guest.vsock"),
            tenant: "acme".to_owned(),
            sandbox_id: "sb-live-1".to_owned(),
            generation: 3,
            fence_token: 9,
            state: ShimSandboxState::Running,
            runtime_compat: None,
            base_layer: Some("sha256:base".to_owned()),
            writable_rootfs: Some(sb_dir.join("rootfs.ext4")),
            last_checkpoint: None,
            spec: None,
            policy_redacted: serde_json::json!({"redacted": true}),
            updated_unix_ms: 0,
        };

        // Spawn a harmless long-lived sleep process representing Firecracker.
        let handle = start_shim_server(ShimServerConfig {
            state_path: sb_dir.join(SHIM_STATE_FILE),
            descriptor,
            managed_process: Some(ShimManagedProcess {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                workdir: sb_dir.clone(),
            }),
            uffd_healthy: true,
            egress_proxy_healthy: true,
        })
        .expect("start shim server");

        let client = ShimClient::new(handle.socket_path());

        // 1. Old agent sends Detach -> child stays alive with 0 ms pause!
        let detach_resp = client
            .send_async(&ShimRequest::Detach)
            .await
            .expect("detach rpc");
        let child_pid = match detach_resp {
            ShimResponse::Ok {
                descriptor,
                firecracker_alive,
                uffd_healthy,
                egress_proxy_healthy,
            } => {
                assert!(firecracker_alive);
                assert!(uffd_healthy);
                assert!(egress_proxy_healthy);
                descriptor.firecracker_pid.expect("child pid")
            }
            ShimResponse::Error { code, message } => panic!("unexpected error {code}: {message}"),
        };

        // 2. Stale fence handshake is rejected.
        let stale = client
            .send_async(&ShimRequest::Handshake {
                expected_sandbox_id: "sb-live-1".to_owned(),
                expected_generation: 3,
                expected_fence_token: 999,
            })
            .await
            .expect("stale handshake rpc");
        assert!(matches!(
            stale,
            ShimResponse::Error { ref code, .. } if code == "stale_fence"
        ));

        // 3. New agent runs discover_verified_shims on startup -> finds sb-live-1!
        let state_dir_clone = state_dir.clone();
        let discovered =
            tokio::task::spawn_blocking(move || discover_verified_shims(&state_dir_clone))
                .await
                .expect("discover task");
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].descriptor.sandbox_id, "sb-live-1");
        assert_eq!(discovered[0].descriptor.generation, 3);
        assert_eq!(discovered[0].descriptor.fence_token, 9);
        assert_eq!(discovered[0].descriptor.firecracker_pid, Some(child_pid));
        assert!(discovered[0].firecracker_alive);

        // 4. Destroy cleans up child, shim-state.json, and exits shim server cleanly.
        let destroy_resp = client
            .send_async(&ShimRequest::Destroy)
            .await
            .expect("destroy rpc");
        assert!(matches!(
            destroy_resp,
            ShimResponse::Ok {
                firecracker_alive: false,
                ..
            }
        ));
        handle.shutdown().await.expect("shim shutdown");
        assert!(!sb_dir.join(SHIM_STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn update_fence_enforces_monotonicity_and_wait_for_exit_completes_on_destroy() {
        let state_dir = short_tmp_dir("fence-mono");
        let sb_dir = state_dir.join("sandboxes").join("sb-fence-1");
        std::fs::create_dir_all(&sb_dir).expect("create sb dir");

        let descriptor = ShimStateDescriptor {
            shim_protocol_version: SHIM_PROTOCOL_VERSION,
            shim_pid: 0,
            firecracker_pid: None,
            shim_sock_path: sb_dir.join(SHIM_SOCKET_FILE),
            firecracker_sock_path: sb_dir.join("firecracker.sock"),
            vsock_uds_path: sb_dir.join("guest.vsock"),
            tenant: "acme".to_owned(),
            sandbox_id: "sb-fence-1".to_owned(),
            generation: 5,
            fence_token: 10,
            state: ShimSandboxState::Running,
            runtime_compat: None,
            base_layer: None,
            writable_rootfs: None,
            last_checkpoint: None,
            spec: None,
            policy_redacted: serde_json::json!({}),
            updated_unix_ms: 0,
        };

        let mut handle = start_shim_server(ShimServerConfig {
            state_path: sb_dir.join(SHIM_STATE_FILE),
            descriptor,
            managed_process: None,
            uffd_healthy: true,
            egress_proxy_healthy: true,
        })
        .expect("start shim server");

        let client = ShimClient::new(handle.socket_path());

        // Regressive generation must be rejected.
        let regressive_gen = client
            .send_async(&ShimRequest::UpdateFence {
                generation: 4,
                fence_token: 11,
                state: ShimSandboxState::Running,
                last_checkpoint: None,
            })
            .await
            .expect("regressive gen rpc");
        assert!(matches!(
            regressive_gen,
            ShimResponse::Error { ref code, .. } if code == "stale_fence"
        ));

        // Regressive fence_token must be rejected.
        let regressive_fence = client
            .send_async(&ShimRequest::UpdateFence {
                generation: 5,
                fence_token: 9,
                state: ShimSandboxState::Running,
                last_checkpoint: None,
            })
            .await
            .expect("regressive fence rpc");
        assert!(matches!(
            regressive_fence,
            ShimResponse::Error { ref code, .. } if code == "stale_fence"
        ));

        // Monotonic advance succeeds and persists.
        let advanced = client
            .send_async(&ShimRequest::UpdateFence {
                generation: 6,
                fence_token: 11,
                state: ShimSandboxState::Paused,
                last_checkpoint: Some("cp-1".to_owned()),
            })
            .await
            .expect("monotonic advance rpc");
        assert!(matches!(
            advanced,
            ShimResponse::Ok { ref descriptor, .. }
                if descriptor.generation == 6
                    && descriptor.fence_token == 11
                    && descriptor.state == ShimSandboxState::Paused
        ));

        // Destroy must allow wait_for_exit() to complete cleanly without calling shutdown().
        let destroy = client
            .send_async(&ShimRequest::Destroy)
            .await
            .expect("destroy rpc");
        assert!(matches!(destroy, ShimResponse::Ok { .. }));
        tokio::time::timeout(std::time::Duration::from_secs(2), handle.wait_for_exit())
            .await
            .expect("wait_for_exit should resolve after Destroy")
            .expect("shim task should exit cleanly");

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn exited_managed_child_clears_firecracker_pid_and_start_cleans_up_on_bind_error() {
        let state_dir = short_tmp_dir("exited-child");
        let sb_dir = state_dir.join("sandboxes").join("sb-exit-1");
        std::fs::create_dir_all(&sb_dir).expect("create sb dir");

        let descriptor = ShimStateDescriptor {
            shim_protocol_version: SHIM_PROTOCOL_VERSION,
            shim_pid: 0,
            firecracker_pid: None,
            shim_sock_path: sb_dir.join(SHIM_SOCKET_FILE),
            firecracker_sock_path: sb_dir.join("firecracker.sock"),
            vsock_uds_path: sb_dir.join("guest.vsock"),
            tenant: "acme".to_owned(),
            sandbox_id: "sb-exit-1".to_owned(),
            generation: 1,
            fence_token: 1,
            state: ShimSandboxState::Running,
            runtime_compat: None,
            base_layer: None,
            writable_rootfs: None,
            last_checkpoint: None,
            spec: None,
            policy_redacted: serde_json::json!({}),
            updated_unix_ms: 0,
        };

        let mut handle = start_shim_server(ShimServerConfig {
            state_path: sb_dir.join(SHIM_STATE_FILE),
            descriptor: descriptor.clone(),
            managed_process: Some(ShimManagedProcess {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "exit 0".to_owned()],
                workdir: sb_dir.clone(),
            }),
            uffd_healthy: true,
            egress_proxy_healthy: true,
        })
        .expect("start shim server");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = ShimClient::new(handle.socket_path());
        let status = client
            .send_async(&ShimRequest::Status)
            .await
            .expect("status rpc");
        match status {
            ShimResponse::Ok {
                descriptor,
                firecracker_alive,
                ..
            } => {
                assert!(!firecracker_alive);
                assert_eq!(descriptor.firecracker_pid, Some(0));
            }
            ShimResponse::Error { code, message } => panic!("unexpected error {code}: {message}"),
        }

        // discover_verified_shims must NOT return a shim whose Firecracker child exited.
        let sd = state_dir.clone();
        let discovered = tokio::task::spawn_blocking(move || discover_verified_shims(&sd))
            .await
            .expect("discover");
        assert_eq!(discovered.len(), 0);

        let _ = client.send_async(&ShimRequest::Destroy).await;
        let _ = handle.wait_for_exit().await;

        // Also test start_shim_server cleans up spawned child when state_path is a directory (persist fails).
        let bad_state_dir = sb_dir.join("state-as-dir");
        std::fs::create_dir_all(&bad_state_dir).expect("create bad state dir");
        let mut fail_desc = descriptor;
        fail_desc.shim_sock_path = sb_dir.join("fail.sock");
        let err = start_shim_server(ShimServerConfig {
            state_path: bad_state_dir,
            descriptor: fail_desc,
            managed_process: Some(ShimManagedProcess {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                workdir: sb_dir.clone(),
            }),
            uffd_healthy: true,
            egress_proxy_healthy: true,
        })
        .err()
        .expect("state persist into directory must fail");
        let _ = err;
        assert!(!sb_dir.join("fail.sock").exists());

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
