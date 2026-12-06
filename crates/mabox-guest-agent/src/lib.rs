//! Guest-side command execution and native filesystem RPCs for the mabox sandbox runtime.

pub mod vfs_bridge;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_protocol::{
    ActiveExecProcess, DirEntry, ExecSignal, Frame, OutputStream, Payload, ServiceProcessState,
    ServiceProcessStatus, read_frame, read_frame_opt, write_frame,
};

const STREAM_CHUNK_BYTES: usize = 16 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 32;
const MAX_READ_FILE_BYTES: u64 = 512 * 1024;
const ARCHIVE_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_SERVICE_LOG_RING_BYTES: usize = 64 * 1024;
const DEFAULT_SERVICE_TAIL_LOG_BYTES: usize = 8 * 1024;
const OCI_WHITEOUT_PREFIX: &str = ".wh.";
const OCI_OPAQUE_MARKER: &str = ".wh..wh..opq";
const EXIT_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const INTERACTIVE_CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);
const DEFAULT_GUEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
#[cfg(unix)]
const GUEST_IMAGE_CONFIG_FILE: &str = "/etc/mabox/image-config.json";

#[derive(Default)]
struct GuestImageDefaults {
    env: BTreeMap<String, String>,
    working_dir: Option<String>,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
}

#[cfg(unix)]
fn parse_guest_image_defaults(bytes: &[u8]) -> GuestImageDefaults {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return GuestImageDefaults::default();
    };
    let mut defaults = GuestImageDefaults::default();
    if let Some(obj) = val.get("env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                defaults.env.insert(k.clone(), s.to_owned());
            }
        }
    }
    if let Some(dir) = val.get("working_dir").and_then(|v| v.as_str())
        && dir.starts_with('/')
        && std::path::Path::new(dir).is_dir()
    {
        defaults.working_dir = Some(dir.to_owned());
    }
    if let Some(arr) = val.get("entrypoint").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str()
                && !s.is_empty()
            {
                defaults.entrypoint.push(s.to_owned());
            }
        }
    }
    if let Some(arr) = val.get("cmd").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str()
                && !s.is_empty()
            {
                defaults.cmd.push(s.to_owned());
            }
        }
    }
    defaults
}

#[cfg(unix)]
fn load_guest_image_defaults() -> GuestImageDefaults {
    let Ok(bytes) = std::fs::read(GUEST_IMAGE_CONFIG_FILE) else {
        return GuestImageDefaults::default();
    };
    parse_guest_image_defaults(&bytes)
}

#[cfg(not(unix))]
fn load_guest_image_defaults() -> GuestImageDefaults {
    GuestImageDefaults::default()
}

/// Releases a tracked child PID from [`GuestAgent`]'s active-child set once
/// its owner finishes waiting on it (or drops early).
#[derive(Debug)]
pub struct TrackedChildGuard {
    pid: u32,
    tracked_pids: Arc<Mutex<HashSet<u32>>>,
}

impl Drop for TrackedChildGuard {
    fn drop(&mut self) {
        let mut tracked = self
            .tracked_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        tracked.remove(&self.pid);
    }
}

#[derive(Clone, Debug)]
struct TrackedExec {
    request_id: u64,
    exec_id: Option<String>,
    pid: u32,
    program: String,
    started_unix_ms: u64,
}

#[derive(Debug)]
struct ServiceLogRing {
    max_bytes: usize,
    buf: VecDeque<u8>,
}

impl Default for ServiceLogRing {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_SERVICE_LOG_RING_BYTES,
            buf: VecDeque::new(),
        }
    }
}

impl ServiceLogRing {
    fn push_bytes(&mut self, bytes: &[u8]) {
        if self.max_bytes == 0 || bytes.is_empty() {
            return;
        }
        if bytes.len() >= self.max_bytes {
            self.buf.clear();
            let start = bytes.len() - self.max_bytes;
            self.buf.extend(&bytes[start..]);
            return;
        }
        let overflow = self
            .buf
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(self.max_bytes);
        if overflow > 0 {
            self.buf.drain(..overflow);
        }
        self.buf.extend(bytes);
    }

    fn tail(&self, max_bytes: usize) -> Vec<u8> {
        let count = max_bytes.min(self.buf.len());
        let skip = self.buf.len().saturating_sub(count);
        self.buf.iter().skip(skip).copied().collect()
    }

    fn clear(&mut self) {
        self.buf.clear();
    }
}

#[derive(Debug, Default)]
struct SupervisedServiceState {
    state: ServiceProcessState,
    starting: bool,
    stop_requested: bool,
    pid: Option<u32>,
    exit_code: Option<i32>,
    oom_killed: bool,
    started_unix_ms: Option<u64>,
    exited_unix_ms: Option<u64>,
    logs: ServiceLogRing,
}

struct ServiceStartingGuard {
    service: Arc<Mutex<SupervisedServiceState>>,
    armed: bool,
}

impl ServiceStartingGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ServiceStartingGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
            svc.starting = false;
        }
    }
}

#[derive(Clone, Debug, Default)]
struct RuntimeExecDefaults {
    env: BTreeMap<String, String>,
    cwd: Option<String>,
}

/// Guest agent implementation with bounded streaming command output,
/// process-group signal tracking, streaming tar archives, native
/// filesystem operations, Serverless service process supervision, and
/// `post-restore` isolation handshakes.
#[derive(Clone, Debug)]
pub struct GuestAgent {
    max_output_bytes: usize,
    tracked_pids: Arc<Mutex<HashSet<u32>>>,
    active_execs: Arc<Mutex<HashMap<u64, TrackedExec>>>,
    service: Arc<Mutex<SupervisedServiceState>>,
    runtime_defaults: Arc<Mutex<RuntimeExecDefaults>>,
    post_restore_env: Arc<Mutex<BTreeMap<String, String>>>,
}

impl Default for GuestAgent {
    fn default() -> Self {
        Self {
            max_output_bytes: 16 * 1024 * 1024,
            tracked_pids: Arc::new(Mutex::new(HashSet::new())),
            active_execs: Arc::new(Mutex::new(HashMap::new())),
            service: Arc::new(Mutex::new(SupervisedServiceState::default())),
            runtime_defaults: Arc::new(Mutex::new(RuntimeExecDefaults::default())),
            post_restore_env: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

struct ExecParams {
    request_id: u64,
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    exec_id: Option<String>,
}

struct ActiveExecGuard {
    active_execs: Arc<Mutex<HashMap<u64, TrackedExec>>>,
    request_id: u64,
}

impl Drop for ActiveExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_execs.lock() {
            guard.remove(&self.request_id);
        }
    }
}

impl GuestAgent {
    /// Creates an agent with a maximum combined stdout and stderr size.
    #[must_use]
    pub fn with_max_output_bytes(max_output_bytes: usize) -> Self {
        Self {
            max_output_bytes,
            tracked_pids: Arc::new(Mutex::new(HashSet::new())),
            active_execs: Arc::new(Mutex::new(HashMap::new())),
            service: Arc::new(Mutex::new(SupervisedServiceState::default())),
            runtime_defaults: Arc::new(Mutex::new(RuntimeExecDefaults::default())),
            post_restore_env: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Computes the effective environment and working directory for a guest
    /// command by layering (lowest to highest priority):
    ///
    /// 1. `/etc/mabox/image-config.json` OCI image defaults (`ENV`, `WORKDIR`)
    /// 2. Sandbox runtime defaults pushed by `mabox-node` via
    ///    [`Payload::ConfigureDefaults`] (`template_env`, harness `PATH`,
    ///    egress `proxy_env`, secret placeholders, `template_workdir`)
    /// 3. Per-replica `post_restore_env` from [`Payload::PostRestoreHandshake`]
    /// 4. Per-request explicit `req_env` and `req_cwd` overrides
    #[must_use]
    pub fn effective_exec_env_and_cwd(
        &self,
        req_env: &BTreeMap<String, String>,
        req_cwd: Option<&str>,
    ) -> (BTreeMap<String, String>, Option<String>) {
        let oci_defaults = load_guest_image_defaults();
        self.effective_exec_env_and_cwd_with_oci(&oci_defaults, req_env, req_cwd)
    }

    fn effective_exec_env_and_cwd_with_oci(
        &self,
        oci_defaults: &GuestImageDefaults,
        req_env: &BTreeMap<String, String>,
        req_cwd: Option<&str>,
    ) -> (BTreeMap<String, String>, Option<String>) {
        let runtime_defaults = self
            .runtime_defaults
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let post_restore = self
            .post_restore_env
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        let mut merged_env = BTreeMap::new();
        merged_env.extend(oci_defaults.env.clone());
        merged_env.extend(runtime_defaults.env);
        merged_env.extend(post_restore);
        for (k, v) in req_env {
            merged_env.insert(k.clone(), v.clone());
        }
        if !merged_env.contains_key("PATH") {
            let needs_default_path = std::env::var("PATH").map_or(true, |val| {
                val.trim().is_empty() || !val.contains("/usr/bin")
            });
            if needs_default_path {
                merged_env.insert("PATH".to_owned(), DEFAULT_GUEST_PATH.to_owned());
            }
        }

        let resolved_cwd = req_cwd
            .map(str::trim)
            .filter(|dir| !dir.is_empty())
            .map(ToOwned::to_owned)
            .or(runtime_defaults.cwd)
            .or_else(|| oci_defaults.working_dir.clone());
        (merged_env, resolved_cwd)
    }

    /// Resolves a bare executable name (no path separator) against `PATH` in
    /// `env` so harness binaries mounted under `/.mabox/harness/bin` and pushed
    /// via [`Payload::ConfigureDefaults`] work deterministically across glibc,
    /// musl, and PTY spawns without mutating PID 1's global environment.
    #[must_use]
    pub fn resolve_program_in_path(program: &str, env: &BTreeMap<String, String>) -> String {
        if program.is_empty() || program.contains('/') || program.contains('\\') {
            return program.to_owned();
        }
        let Some(path_var) = env.get("PATH") else {
            return program.to_owned();
        };
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(program);
            if is_executable_file(&candidate) {
                return candidate.to_string_lossy().into_owned();
            }
        }
        program.to_owned()
    }

    /// Runs `spawn` while serializing against [`Self::try_reap_orphans`] and
    /// registers the spawned child's PID so the PID 1 orphan reaper never steals
    /// its wait status before the caller reaps it.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `spawn`.
    pub fn spawn_tracked<T, E, F, P>(
        &self,
        spawn: F,
        pid_of: P,
    ) -> Result<(T, Option<TrackedChildGuard>), E>
    where
        F: FnOnce() -> Result<T, E>,
        P: FnOnce(&T) -> Option<u32>,
    {
        let mut tracked = self
            .tracked_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let child = spawn()?;
        let guard = pid_of(&child).map(|pid| {
            tracked.insert(pid);
            TrackedChildGuard {
                pid,
                tracked_pids: Arc::clone(&self.tracked_pids),
            }
        });
        Ok((child, guard))
    }

    /// Reaps any orphaned zombie children when running as Linux PID 1 without
    /// racing active [`Self::serve_one`], [`Self::serve_connection`],
    /// [`Self::serve_stream`], or PTY child waits, and without starving orphan
    /// reaping while long-running exec/PTY children are alive.
    #[must_use]
    pub fn try_reap_orphans(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            let my_pid = std::process::id();
            let mut reaped = 0_usize;
            if let Ok(entries) = fs::read_dir("/proc") {
                let mut candidate_zombies = Vec::new();
                for entry in entries.flatten() {
                    let Ok(pid) = entry
                        .file_name()
                        .to_str()
                        .unwrap_or_default()
                        .parse::<u32>()
                    else {
                        continue;
                    };
                    if pid == my_pid {
                        continue;
                    }
                    let stat_path = entry.path().join("stat");
                    if let Ok(stat) = fs::read_to_string(stat_path)
                        && parse_proc_stat_state_and_ppid(&stat) == Some(('Z', my_pid))
                    {
                        candidate_zombies.push(pid);
                    }
                }
                if !candidate_zombies.is_empty() {
                    let tracked = self
                        .tracked_pids
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for pid in candidate_zombies {
                        if tracked.contains(&pid) {
                            continue;
                        }
                        let Ok(raw_pid) = i32::try_from(pid) else {
                            continue;
                        };
                        if let Ok(status) = nix::sys::wait::waitpid(
                            Some(nix::unistd::Pid::from_raw(raw_pid)),
                            Some(nix::sys::wait::WaitPidFlag::WNOHANG),
                        ) && status != nix::sys::wait::WaitStatus::StillAlive
                        {
                            reaped += 1;
                        }
                    }
                }
                return reaped;
            }
            // Fallback when /proc is unavailable: peek with waitid(WNOWAIT) so
            // tracked children are never stolen, then reap only untracked zombies.
            let tracked = self
                .tracked_pids
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            while let Ok(status) = nix::sys::wait::waitid(
                nix::sys::wait::Id::All,
                nix::sys::wait::WaitPidFlag::WEXITED
                    | nix::sys::wait::WaitPidFlag::WNOHANG
                    | nix::sys::wait::WaitPidFlag::WNOWAIT,
            ) {
                let Some(pid) = status.pid() else {
                    break;
                };
                let Ok(pid_u32) = u32::try_from(pid.as_raw()) else {
                    break;
                };
                if tracked.contains(&pid_u32) {
                    break;
                }
                match nix::sys::wait::waitpid(Some(pid), Some(nix::sys::wait::WaitPidFlag::WNOHANG))
                {
                    Ok(nix::sys::wait::WaitStatus::StillAlive) | Err(_) => break,
                    Ok(_) => reaped += 1,
                }
            }
            reaped
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &self.tracked_pids;
            0
        }
    }

    /// Handles sequential request frames on a persistent stream until the peer
    /// closes the connection cleanly between frames.
    ///
    /// Backwards-compatible with single-shot clients: a clean EOF before the
    /// next frame header returns `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when a frame is truncated/invalid or writing a
    /// response fails.
    pub fn serve_connection<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<()> {
        while let Some(request) = read_frame_opt(reader)? {
            self.dispatch_request(request.request_id, request.payload, reader, writer)?;
        }
        Ok(())
    }

    /// Handles one persistent request stream using an owned full-duplex `reader`,
    /// supporting both real-time bidirectional [`Payload::InteractiveStart`] sessions
    /// and sequential keep-alive single-request RPCs until clean EOF.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when framing fails or the response cannot be sent.
    pub fn serve_stream<R: Read + Send + 'static, W: Write>(
        &self,
        mut reader: R,
        writer: &mut W,
    ) -> io::Result<()> {
        while let Some(request) = read_frame_opt(&mut reader)? {
            let request_id = request.request_id;
            if let Payload::InteractiveStart {
                program,
                args,
                cwd,
                env,
            } = request.payload
            {
                return self.handle_interactive_stream(
                    request_id,
                    &program,
                    &args,
                    cwd.as_deref(),
                    &env,
                    reader,
                    writer,
                );
            }
            self.dispatch_request(request_id, request.payload, &mut reader, writer)?;
        }
        Ok(())
    }

    /// Handles one request frame and writes the corresponding response frames.
    ///
    /// The transport is deliberately generic. The production entrypoint can
    /// provide a Linux `AF_VSOCK` stream, while unit tests can use any reader
    /// and writer pair.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when framing fails or the response cannot be sent.
    pub fn serve_one<R: Read, W: Write>(&self, reader: &mut R, writer: &mut W) -> io::Result<()> {
        let request = read_frame(reader)?;
        self.dispatch_request(request.request_id, request.payload, reader, writer)
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_request<R: Read, W: Write>(
        &self,
        request_id: u64,
        payload: Payload,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<()> {
        match payload {
            Payload::Exec {
                program,
                args,
                cwd,
                env,
                timeout_ms,
                exec_id,
            } => self.handle_exec(
                ExecParams {
                    request_id,
                    program,
                    args,
                    cwd,
                    env,
                    timeout_ms,
                    exec_id,
                },
                writer,
            ),
            Payload::SignalExec {
                target_request_id,
                exec_id,
                signal,
            } => self.handle_signal_exec(
                request_id,
                target_request_id,
                exec_id.as_deref(),
                signal,
                writer,
            ),
            Payload::ListProcesses => self.handle_list_processes(request_id, writer),
            Payload::ArchiveDownload { path, max_bytes } => {
                handle_archive_download(request_id, &path, max_bytes, writer)
            }
            Payload::ArchiveUploadStart {
                dest_dir,
                create_parents,
                max_bytes,
            } => handle_archive_upload(
                request_id,
                &dest_dir,
                create_parents,
                max_bytes,
                reader,
                writer,
            ),
            Payload::InteractiveStart {
                program,
                args,
                cwd,
                env,
            } => self.handle_interactive_buffered(
                request_id,
                &program,
                &args,
                cwd.as_deref(),
                &env,
                reader,
                writer,
            ),
            Payload::ReadFile { path, max_bytes } => {
                handle_read_file(request_id, &path, max_bytes, writer)
            }
            Payload::WriteFile {
                path,
                data,
                mode,
                create_parents,
            } => handle_write_file(request_id, &path, &data, mode, create_parents, writer),
            Payload::StatPath { path } => handle_stat_path(request_id, &path, writer),
            Payload::ListDir { path } => handle_list_dir(request_id, &path, writer),
            Payload::Status => write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::StatusReport {
                        state: "running".to_owned(),
                    },
                ),
            ),
            // Lease authority remains in the control plane. The guest agent
            // must not extend its own deadline without a controller decision.
            Payload::Renew { .. } => write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "renew_requires_control_plane".to_owned(),
                        message: "lease renewal must be requested through the control plane"
                            .to_owned(),
                    },
                ),
            ),
            // Explicit quiesce barrier for a host-side snapshot or pre-drain warning.
            Payload::PreparePause | Payload::DrainWarning { .. } => {
                write_and_flush(writer, &Frame::new(request_id, Payload::Accepted))
            }
            Payload::SyncClock { unix_ms } => handle_sync_clock(request_id, unix_ms, writer),
            Payload::StartServiceProcess {
                program,
                args,
                cwd,
                env,
                port,
            } => self.handle_start_service_process(
                request_id,
                &program,
                &args,
                cwd.as_deref(),
                &env,
                port,
                writer,
            ),
            Payload::GetServiceProcessStatus { tail_log_bytes } => {
                self.handle_get_service_status(request_id, tail_log_bytes, writer)
            }
            Payload::StopServiceProcess { signal, grace_ms } => {
                self.handle_stop_service_process(request_id, signal, grace_ms, writer)
            }
            Payload::PostRestoreHandshake {
                replica_id,
                revision_id,
                instance_epoch,
                clock_unix_ms,
                entropy_seed_hex,
                env,
                post_restore_cmd,
            } => self.handle_post_restore_handshake(
                request_id,
                &replica_id,
                &revision_id,
                instance_epoch,
                clock_unix_ms,
                entropy_seed_hex.as_deref(),
                &env,
                post_restore_cmd.as_deref(),
                writer,
            ),
            Payload::ApplyDormantUpperTar {
                target_root,
                tar_bytes,
            } => handle_apply_dormant_upper_tar(
                request_id,
                target_root.as_deref().unwrap_or("/"),
                &tar_bytes,
                writer,
            ),
            Payload::ConfigureDefaults { env, cwd } => {
                self.handle_configure_defaults(request_id, env, cwd, writer)
            }
            Payload::Hello {
                min_version,
                max_version,
                ..
            } => {
                let peer = mabox_protocol::ProtocolRange::new(min_version, max_version);
                let local = mabox_protocol::supported_version_range();
                match local.negotiate(peer) {
                    Some(negotiated_version) => write_and_flush(
                        writer,
                        &Frame::with_version(
                            negotiated_version,
                            request_id,
                            Payload::HelloAck {
                                negotiated_version,
                                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                                capabilities: vec![
                                    "exec".to_owned(),
                                    "fs".to_owned(),
                                    "interactive".to_owned(),
                                    "drain_warning".to_owned(),
                                    "service_supervisor".to_owned(),
                                    "post_restore".to_owned(),
                                    "dormant_flush".to_owned(),
                                    "configure_defaults".to_owned(),
                                ],
                            },
                        ),
                    ),
                    None => write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "unsupported_protocol_range".to_owned(),
                                message: format!(
                                    "peer range {}..={} does not overlap guest range {}..={}",
                                    peer.min, peer.max, local.min, local.max
                                ),
                            },
                        ),
                    ),
                }
            }
            _ => write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "invalid_request".to_owned(),
                        message: "the guest agent accepts requests only".to_owned(),
                    },
                ),
            ),
        }
    }

    fn handle_configure_defaults<W: Write>(
        &self,
        request_id: u64,
        env: BTreeMap<String, String>,
        cwd: Option<String>,
        writer: &mut W,
    ) -> io::Result<()> {
        let normalized_cwd = cwd.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        {
            let mut defaults = self
                .runtime_defaults
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            defaults.env = env;
            defaults.cwd = normalized_cwd;
        }
        write_and_flush(writer, &Frame::new(request_id, Payload::Accepted))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_start_service_process<W: Write>(
        &self,
        request_id: u64,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        port: Option<u16>,
        writer: &mut W,
    ) -> io::Result<()> {
        {
            let mut svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
            if svc.state == ServiceProcessState::Running || svc.starting {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "service_already_running".to_owned(),
                            message: format!(
                                "supervised service process is already running or starting (pid {:?})",
                                svc.pid
                            ),
                        },
                    ),
                );
            }
            svc.starting = true;
        }
        let mut starting_guard = ServiceStartingGuard {
            service: Arc::clone(&self.service),
            armed: true,
        };

        let oci_defaults = load_guest_image_defaults();
        let (resolved_program, resolved_args): (String, Vec<String>) = if program.trim().is_empty()
        {
            let mut default_cmd = oci_defaults.entrypoint.clone();
            default_cmd.extend(oci_defaults.cmd.iter().cloned());
            if default_cmd.is_empty() {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "missing_service_command".to_owned(),
                            message: "no service program provided and /etc/mabox/image-config.json has no entrypoint/cmd".to_owned(),
                        },
                    ),
                );
            }
            let first = default_cmd.remove(0);
            (first, default_cmd)
        } else {
            (program.to_owned(), args.to_vec())
        };

        let (mut merged_env, resolved_cwd) =
            self.effective_exec_env_and_cwd_with_oci(&oci_defaults, env, cwd);
        if let Some(p) = port
            && !env.contains_key("PORT")
        {
            merged_env.insert("PORT".to_owned(), p.to_string());
        }
        let spawn_program = Self::resolve_program_in_path(&resolved_program, &merged_env);
        let mut command = Command::new(&spawn_program);
        command.args(&resolved_args);
        if let Some(dir) = resolved_cwd {
            command.current_dir(dir);
        }
        command.env("PATH", DEFAULT_GUEST_PATH);
        command.envs(&merged_env);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);

        let (mut child, tracked_guard) =
            match self.spawn_tracked(|| command.spawn(), |child| Some(child.id())) {
                Ok(pair) => pair,
                Err(err) => {
                    return write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "service_start_failed".to_owned(),
                                message: err.to_string(),
                            },
                        ),
                    );
                }
            };

        let pid = child.id();
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        {
            let mut svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
            svc.state = ServiceProcessState::Running;
            svc.starting = false;
            svc.stop_requested = false;
            svc.pid = Some(pid);
            svc.exit_code = None;
            svc.oom_killed = false;
            svc.started_unix_ms = Some(started_unix_ms);
            svc.exited_unix_ms = None;
            svc.logs.clear();
            starting_guard.disarm();
        }

        if let Some(stdout) = child.stdout.take() {
            let svc_ref = Arc::clone(&self.service);
            thread::spawn(move || drain_service_pipe(stdout, &svc_ref));
        }
        if let Some(stderr) = child.stderr.take() {
            let svc_ref = Arc::clone(&self.service);
            thread::spawn(move || drain_service_pipe(stderr, &svc_ref));
        }

        let svc_wait = Arc::clone(&self.service);
        thread::spawn(move || {
            let _guard = tracked_guard;
            let exit_code = child.wait().ok().map(exit_code_from_status);
            let exited_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .unwrap_or(0);
            let mut svc = svc_wait.lock().unwrap_or_else(PoisonError::into_inner);
            if svc.pid == Some(pid) {
                svc.state = ServiceProcessState::Exited;
                svc.exit_code = exit_code;
                svc.oom_killed = exit_code == Some(137) && !svc.stop_requested;
                svc.exited_unix_ms = Some(exited_unix_ms);
            }
        });

        write_and_flush(
            writer,
            &Frame::new(request_id, Payload::ServiceProcessStarted { pid }),
        )
    }

    fn handle_get_service_status<W: Write>(
        &self,
        request_id: u64,
        tail_log_bytes: Option<usize>,
        writer: &mut W,
    ) -> io::Result<()> {
        let max_tail = tail_log_bytes
            .unwrap_or(DEFAULT_SERVICE_TAIL_LOG_BYTES)
            .min(DEFAULT_SERVICE_LOG_RING_BYTES);
        let status = {
            let svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
            ServiceProcessStatus {
                state: svc.state,
                pid: svc.pid,
                exit_code: svc.exit_code,
                oom_killed: svc.oom_killed,
                started_unix_ms: svc.started_unix_ms,
                exited_unix_ms: svc.exited_unix_ms,
                recent_logs: svc.logs.tail(max_tail),
            }
        };
        write_and_flush(
            writer,
            &Frame::new(request_id, Payload::ServiceProcessStatusReport(status)),
        )
    }

    fn handle_stop_service_process<W: Write>(
        &self,
        request_id: u64,
        signal: ExecSignal,
        grace_ms: u64,
        writer: &mut W,
    ) -> io::Result<()> {
        let running_pid = {
            let mut svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
            if svc.state == ServiceProcessState::Running {
                svc.stop_requested = true;
                svc.pid
            } else {
                None
            }
        };
        if let Some(pid) = running_pid {
            let _ = deliver_signal_to_process_group(pid, signal);
            let deadline = Instant::now() + Duration::from_millis(grace_ms.min(10_000));
            loop {
                {
                    let svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
                    if svc.state != ServiceProcessState::Running || svc.pid != Some(pid) {
                        break;
                    }
                }
                if Instant::now() >= deadline {
                    let _ = deliver_signal_to_process_group(pid, ExecSignal::Kill);
                    let kill_deadline = Instant::now() + Duration::from_millis(500);
                    while Instant::now() < kill_deadline {
                        let svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
                        if svc.state != ServiceProcessState::Running || svc.pid != Some(pid) {
                            break;
                        }
                        drop(svc);
                        thread::sleep(EXIT_WAIT_POLL_INTERVAL);
                    }
                    break;
                }
                thread::sleep(EXIT_WAIT_POLL_INTERVAL);
            }
        }
        let (exit_code, oom_killed) = {
            let svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
            (svc.exit_code, svc.oom_killed)
        };
        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ServiceProcessExited {
                    exit_code,
                    oom_killed,
                },
            ),
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_post_restore_handshake<W: Write>(
        &self,
        request_id: u64,
        replica_id: &str,
        revision_id: &str,
        instance_epoch: u64,
        clock_unix_ms: Option<u64>,
        entropy_seed_hex: Option<&str>,
        env: &BTreeMap<String, String>,
        post_restore_cmd: Option<&[String]>,
        writer: &mut W,
    ) -> io::Result<()> {
        if replica_id.trim().is_empty() || revision_id.trim().is_empty() {
            return write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "invalid_post_restore".to_owned(),
                        message: "replica_id and revision_id must not be empty".to_owned(),
                    },
                ),
            );
        }

        let merged_env = {
            let mut guard = self
                .post_restore_env
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.insert("MABOX_REPLICA_ID".to_owned(), replica_id.to_owned());
            guard.insert("MABOX_REVISION_ID".to_owned(), revision_id.to_owned());
            guard.insert(
                "MABOX_INSTANCE_EPOCH".to_owned(),
                instance_epoch.to_string(),
            );
            for (k, v) in env {
                guard.insert(k.clone(), v.clone());
            }
            guard.clone()
        };

        let clock_synced = match clock_unix_ms {
            Some(ts) if ts > 0 => apply_guest_clock_sync(ts),
            _ => false,
        };

        let entropy_mixed = match entropy_seed_hex {
            Some(hex_str) if !hex_str.trim().is_empty() => match decode_hex_bytes(hex_str.trim()) {
                Ok(seed) => mix_host_entropy(&seed),
                Err(msg) => {
                    return write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "invalid_entropy_seed".to_owned(),
                                message: msg,
                            },
                        ),
                    );
                }
            },
            _ => false,
        };

        let hook_exit_code = if let Some(argv) = post_restore_cmd
            && let Some((prog, rest)) = argv.split_first()
        {
            let mut cmd = Command::new(prog);
            cmd.args(rest)
                .env("PATH", DEFAULT_GUEST_PATH)
                .envs(&merged_env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            match self.spawn_tracked(|| cmd.spawn(), |c| Some(c.id())) {
                Ok((mut child, _guard)) => {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    loop {
                        match child.try_wait() {
                            Ok(Some(st)) => break Some(exit_code_from_status(st)),
                            Ok(None) if Instant::now() >= deadline => {
                                kill_and_reap(&mut child);
                                break Some(124);
                            }
                            Ok(None) => thread::sleep(EXIT_WAIT_POLL_INTERVAL),
                            Err(_) => break Some(1),
                        }
                    }
                }
                Err(err) => {
                    return write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "post_restore_hook_failed".to_owned(),
                                message: err.to_string(),
                            },
                        ),
                    );
                }
            }
        } else {
            None
        };

        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::PostRestoreAck {
                    clock_synced,
                    entropy_mixed,
                    hook_exit_code,
                    replica_id: replica_id.to_owned(),
                },
            ),
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_interactive_stream<R: Read + Send + 'static, W: Write>(
        &self,
        request_id: u64,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        mut reader: R,
        writer: &mut W,
    ) -> io::Result<()> {
        let (merged_env, resolved_cwd) = self.effective_exec_env_and_cwd(env, cwd);
        let spawn_program = Self::resolve_program_in_path(program, &merged_env);
        let mut command = Command::new(&spawn_program);
        command.args(args);
        if let Some(dir) = resolved_cwd {
            command.current_dir(dir);
        }
        if !merged_env.is_empty() {
            command.envs(&merged_env);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let (mut child, _tracked_guard) =
            match self.spawn_tracked(|| command.spawn(), |child| Some(child.id())) {
                Ok(pair) => pair,
                Err(error) => {
                    return write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "exec_failed".to_owned(),
                                message: error.to_string(),
                            },
                        ),
                    );
                }
            };

        if let Err(err) = write_and_flush(writer, &Frame::new(request_id, Payload::Accepted)) {
            kill_and_reap(&mut child);
            return Err(err);
        }

        let peer_disconnected = Arc::new(AtomicBool::new(false));
        let disconnect_flag = Arc::clone(&peer_disconnected);
        let mut child_stdin = child.stdin.take();
        thread::spawn(move || {
            loop {
                let Ok(frame) = read_frame(&mut reader) else {
                    drop(child_stdin.take());
                    disconnect_flag.store(true, Ordering::Release);
                    break;
                };
                match frame.payload {
                    Payload::InteractiveInput { data } => {
                        if !data.is_empty()
                            && let Some(stdin) = child_stdin.as_mut()
                            && (stdin.write_all(&data).is_err() || stdin.flush().is_err())
                        {
                            drop(child_stdin.take());
                        }
                    }
                    Payload::InteractiveEof => {
                        // Close child stdin without leaving the reader loop so
                        // subsequent transport disconnect still signals teardown
                        // for commands that ignore stdin EOF.
                        drop(child_stdin.take());
                    }
                    _ => {}
                }
            }
        });

        let interrupted = stream_child_output(
            &mut child,
            request_id,
            self.max_output_bytes,
            None,
            Some(&peer_disconnected),
            writer,
        )?;
        if interrupted {
            kill_and_reap(&mut child);
            return Ok(());
        }

        let status = match wait_child_with_deadline(&mut child, None) {
            Ok(Some(status)) => status,
            Ok(None) => {
                kill_and_reap(&mut child);
                return Ok(());
            }
            Err(error) => {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "exec_failed".to_owned(),
                            message: error.to_string(),
                        },
                    ),
                );
            }
        };

        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code: status.code().unwrap_or(128),
                },
            ),
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_interactive_buffered<R: Read, W: Write>(
        &self,
        request_id: u64,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<()> {
        let (merged_env, resolved_cwd) = self.effective_exec_env_and_cwd(env, cwd);
        let spawn_program = Self::resolve_program_in_path(program, &merged_env);
        let mut command = Command::new(&spawn_program);
        command.args(args);
        if let Some(dir) = resolved_cwd {
            command.current_dir(dir);
        }
        if !merged_env.is_empty() {
            command.envs(&merged_env);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let (mut child, _tracked_guard) =
            match self.spawn_tracked(|| command.spawn(), |child| Some(child.id())) {
                Ok(pair) => pair,
                Err(error) => {
                    return write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "exec_failed".to_owned(),
                                message: error.to_string(),
                            },
                        ),
                    );
                }
            };

        if let Err(err) = write_and_flush(writer, &Frame::new(request_id, Payload::Accepted)) {
            kill_and_reap(&mut child);
            return Err(err);
        }

        // Drain stdout and stderr concurrently with stdin writes so commands
        // producing >64 KiB output while reading stdin never deadlock on full pipes.
        let collected = Arc::new(Mutex::new((0_usize, Vec::new())));
        let stdout_handle = child.stdout.take().map(|stdout| {
            spawn_buffered_pipe_drainer(
                stdout,
                OutputStream::Stdout,
                Arc::clone(&collected),
                self.max_output_bytes,
            )
        });
        let stderr_handle = child.stderr.take().map(|stderr| {
            spawn_buffered_pipe_drainer(
                stderr,
                OutputStream::Stderr,
                Arc::clone(&collected),
                self.max_output_bytes,
            )
        });

        if let Some(mut stdin) = child.stdin.take() {
            while let Ok(frame) = read_frame(reader) {
                match frame.payload {
                    Payload::InteractiveInput { data } => {
                        if !data.is_empty() && stdin.write_all(&data).is_err() {
                            break;
                        }
                    }
                    Payload::InteractiveEof => break,
                    _ => {}
                }
            }
            let _ = stdin.flush();
        }

        if let Some(handle) = stdout_handle {
            let _ = handle.join();
        }
        if let Some(handle) = stderr_handle {
            let _ = handle.join();
        }
        let chunks = {
            let mut guard = collected.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut guard.1)
        };
        for (stream, data) in chunks {
            if let Err(err) = write_and_flush(
                writer,
                &Frame::new(request_id, Payload::ExecOutput { stream, data }),
            ) {
                kill_and_reap(&mut child);
                return Err(err);
            }
        }

        let status = match child.wait() {
            Ok(status) => status,
            Err(error) => {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "exec_failed".to_owned(),
                            message: error.to_string(),
                        },
                    ),
                );
            }
        };
        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code: status.code().unwrap_or(128),
                },
            ),
        )
    }

    fn handle_signal_exec<W: Write>(
        &self,
        request_id: u64,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
        writer: &mut W,
    ) -> io::Result<()> {
        let target_pid = {
            let guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(eid) = exec_id {
                guard
                    .values()
                    .find(|entry| entry.exec_id.as_deref() == Some(eid))
                    .map(|entry| entry.pid)
            } else {
                target_request_id
                    .and_then(|rid| guard.get(&rid))
                    .map(|entry| entry.pid)
            }
        };

        let Some(pid) = target_pid else {
            return write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::ExecSignaled {
                        delivered: false,
                        pid: None,
                    },
                ),
            );
        };

        match deliver_signal_to_process_group(pid, signal) {
            Ok(delivered) => write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::ExecSignaled {
                        delivered,
                        pid: Some(pid),
                    },
                ),
            ),
            Err(error) => write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "signal_failed".to_owned(),
                        message: error,
                    },
                ),
            ),
        }
    }

    fn handle_list_processes<W: Write>(&self, request_id: u64, writer: &mut W) -> io::Result<()> {
        let mut processes: Vec<ActiveExecProcess> = {
            let guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .values()
                .map(|entry| ActiveExecProcess {
                    request_id: entry.request_id,
                    exec_id: entry.exec_id.clone(),
                    pid: entry.pid,
                    program: entry.program.clone(),
                    started_unix_ms: entry.started_unix_ms,
                })
                .collect()
        };
        processes.sort_by_key(|p| p.started_unix_ms);
        write_and_flush(
            writer,
            &Frame::new(request_id, Payload::ProcessList { processes }),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn handle_exec<W: Write>(&self, params: ExecParams, writer: &mut W) -> io::Result<()> {
        let request_id = params.request_id;
        let program_name = params.program.clone();
        write_and_flush(writer, &Frame::new(request_id, Payload::Accepted))?;

        let (merged_env, resolved_cwd) =
            self.effective_exec_env_and_cwd(&params.env, params.cwd.as_deref());
        let spawn_program = Self::resolve_program_in_path(&params.program, &merged_env);
        let mut command = Command::new(&spawn_program);
        command.args(params.args);
        if let Some(dir) = resolved_cwd {
            command.current_dir(dir);
        }
        if !merged_env.is_empty() {
            command.envs(&merged_env);
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);

        let (mut child, _tracked_guard) =
            match self.spawn_tracked(|| command.spawn(), |child| Some(child.id())) {
                Ok(pair) => pair,
                Err(error) => {
                    return write_and_flush(
                        writer,
                        &Frame::new(
                            request_id,
                            Payload::Error {
                                code: "exec_failed".to_owned(),
                                message: error.to_string(),
                            },
                        ),
                    );
                }
            };

        let child_pid = child.id();
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        {
            let mut guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.insert(
                request_id,
                TrackedExec {
                    request_id,
                    exec_id: params.exec_id,
                    pid: child_pid,
                    program: program_name,
                    started_unix_ms,
                },
            );
        }
        let _active_guard = ActiveExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            request_id,
        };

        let deadline = params
            .timeout_ms
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let timed_out = stream_child_output(
            &mut child,
            request_id,
            self.max_output_bytes,
            deadline,
            None,
            writer,
        )?;
        if timed_out {
            kill_and_reap(&mut child);
            return write_timeout_error(writer, request_id, params.timeout_ms.unwrap_or(0));
        }

        let status = match wait_child_with_deadline(&mut child, deadline) {
            Ok(Some(status)) => status,
            Ok(None) => {
                kill_and_reap(&mut child);
                return write_timeout_error(writer, request_id, params.timeout_ms.unwrap_or(0));
            }
            Err(error) => {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "exec_failed".to_owned(),
                            message: error.to_string(),
                        },
                    ),
                );
            }
        };

        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code: exit_code_from_status(status),
                },
            ),
        )
    }
}

fn stream_child_output<W: Write>(
    child: &mut Child,
    request_id: u64,
    max_output_bytes: usize,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
    writer: &mut W,
) -> io::Result<bool> {
    let (tx, rx) = mpsc::sync_channel::<(OutputStream, Vec<u8>)>(STREAM_CHANNEL_CAPACITY);
    let stdout_handle = child
        .stdout
        .take()
        .map(|stdout| spawn_stream_reader(stdout, OutputStream::Stdout, tx.clone()));
    let stderr_handle = child
        .stderr
        .take()
        .map(|stderr| spawn_stream_reader(stderr, OutputStream::Stderr, tx.clone()));
    drop(tx);

    let mut remaining_budget = max_output_bytes;
    let mut interrupted = false;
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            interrupted = true;
            break;
        }
        let received = match recv_chunk(&rx, deadline, cancel.is_some()) {
            ChunkRecv::Chunk(stream, data) => Some((stream, data)),
            ChunkRecv::Closed => None,
            ChunkRecv::PollAgain => continue,
            ChunkRecv::TimedOut => {
                interrupted = true;
                break;
            }
        };
        let Some((stream, mut data)) = received else {
            break;
        };
        if remaining_budget > 0 && !data.is_empty() {
            let take = data.len().min(remaining_budget);
            data.truncate(take);
            remaining_budget -= take;
            if let Err(err) = write_and_flush(
                writer,
                &Frame::new(request_id, Payload::ExecOutput { stream, data }),
            ) {
                drop(rx);
                kill_and_reap(child);
                return Err(err);
            }
        }
    }

    if interrupted {
        drop(rx);
        return Ok(true);
    }

    if let Some(handle) = stdout_handle {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }
    Ok(false)
}

enum ChunkRecv {
    Chunk(OutputStream, Vec<u8>),
    Closed,
    PollAgain,
    TimedOut,
}

fn recv_chunk(
    rx: &mpsc::Receiver<(OutputStream, Vec<u8>)>,
    deadline: Option<Instant>,
    poll_for_cancel: bool,
) -> ChunkRecv {
    let Some(deadline) = deadline else {
        if poll_for_cancel {
            return match rx.recv_timeout(INTERACTIVE_CANCEL_POLL_INTERVAL) {
                Ok((stream, data)) => ChunkRecv::Chunk(stream, data),
                Err(mpsc::RecvTimeoutError::Timeout) => ChunkRecv::PollAgain,
                Err(mpsc::RecvTimeoutError::Disconnected) => ChunkRecv::Closed,
            };
        }
        return match rx.recv() {
            Ok((stream, data)) => ChunkRecv::Chunk(stream, data),
            Err(_) => ChunkRecv::Closed,
        };
    };
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return ChunkRecv::TimedOut;
    };
    let wait = if poll_for_cancel {
        remaining.min(INTERACTIVE_CANCEL_POLL_INTERVAL)
    } else {
        remaining
    };
    match rx.recv_timeout(wait) {
        Ok((stream, data)) => ChunkRecv::Chunk(stream, data),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            if Instant::now() >= deadline {
                ChunkRecv::TimedOut
            } else {
                ChunkRecv::PollAgain
            }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => ChunkRecv::Closed,
    }
}

type BufferedPipeOutput = Arc<Mutex<(usize, Vec<(OutputStream, Vec<u8>)>)>>;

fn spawn_buffered_pipe_drainer<R: Read + Send + 'static>(
    mut pipe: R,
    stream: OutputStream,
    collected: BufferedPipeOutput,
    max_output_bytes: usize,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0_u8; STREAM_CHUNK_BYTES];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut guard = collected.lock().unwrap_or_else(PoisonError::into_inner);
                    let remaining = max_output_bytes.saturating_sub(guard.0);
                    if remaining > 0 {
                        let take = n.min(remaining);
                        guard.0 = guard.0.saturating_add(take);
                        guard.1.push((stream, buf[..take].to_vec()));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    })
}

fn spawn_stream_reader<R: Read + Send + 'static>(
    mut reader: R,
    stream: OutputStream,
    tx: mpsc::SyncSender<(OutputStream, Vec<u8>)>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0_u8; STREAM_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send((stream, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_stat_state_and_ppid(stat: &str) -> Option<(char, u32)> {
    let close_idx = stat.rfind(')')?;
    let rest = stat.get(close_idx + 1..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some((state, ppid))
}

#[cfg(target_os = "linux")]
fn collect_linux_descendants(root_pid: u32) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in entries.flatten() {
        let Ok(pid) = entry
            .file_name()
            .to_str()
            .unwrap_or_default()
            .parse::<u32>()
        else {
            continue;
        };
        let stat_path = entry.path().join("stat");
        if let Ok(stat) = fs::read_to_string(stat_path)
            && let Some((_, ppid)) = parse_proc_stat_state_and_ppid(&stat)
        {
            children_by_ppid.entry(ppid).or_default().push(pid);
        }
    }
    let self_pid = std::process::id();
    let mut visited = HashSet::from([root_pid]);
    let mut stack = vec![root_pid];
    let mut descendants = Vec::new();
    while let Some(parent) = stack.pop() {
        if let Some(children) = children_by_ppid.get(&parent) {
            for &child_pid in children {
                if child_pid > 1 && child_pid != self_pid && visited.insert(child_pid) {
                    descendants.push(child_pid);
                    stack.push(child_pid);
                }
            }
        }
    }
    descendants
}

fn drain_service_pipe<R: Read>(mut reader: R, service: &Arc<Mutex<SupervisedServiceState>>) {
    let mut chunk = [0_u8; 4096];
    while let Ok(read) = reader.read(&mut chunk) {
        if read == 0 {
            break;
        }
        let mut svc = service.lock().unwrap_or_else(PoisonError::into_inner);
        svc.logs.push_bytes(&chunk[..read]);
    }
}

fn apply_guest_clock_sync(unix_ms: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        let ts = nix::sys::time::TimeSpec::from_duration(Duration::from_millis(unix_ms));
        nix::time::clock_settime(nix::time::ClockId::CLOCK_REALTIME, ts).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        unix_ms > 0
    }
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("entropy_seed_hex must have even length".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character in entropy_seed_hex".to_owned())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character in entropy_seed_hex".to_owned())?;
        #[allow(clippy::cast_possible_truncation)]
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn mix_host_entropy(seed: &[u8]) -> bool {
    if seed.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open("/dev/urandom") {
            return file.write_all(seed).is_ok();
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        !seed.is_empty()
    }
}

#[allow(clippy::too_many_lines)]
fn handle_apply_dormant_upper_tar<W: Write>(
    request_id: u64,
    target_root: &str,
    tar_bytes: &[u8],
    writer: &mut W,
) -> io::Result<()> {
    let root = Path::new(target_root);
    if !root.is_absolute() {
        return write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::Error {
                    code: "dormant_flush_error".to_owned(),
                    message: format!("target_root must be absolute: {target_root:?}"),
                },
            ),
        );
    }

    let mut archive = tar::Archive::new(tar_bytes);
    let entries = match archive.entries() {
        Ok(iter) => iter,
        Err(err) => {
            return write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "dormant_flush_error".to_owned(),
                        message: format!("invalid dormant_upper tar: {err}"),
                    },
                ),
            );
        }
    };

    let mut files_written = 0_u64;
    let mut dirs_created = 0_u64;
    let mut entries_deleted = 0_u64;

    for entry_res in entries {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "dormant_flush_error".to_owned(),
                            message: err.to_string(),
                        },
                    ),
                );
            }
        };
        let rel = match entry.path() {
            Ok(p) => p.into_owned(),
            Err(err) => {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "dormant_flush_error".to_owned(),
                            message: err.to_string(),
                        },
                    ),
                );
            }
        };
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
        {
            return write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "dormant_flush_error".to_owned(),
                        message: format!("dormant tar entry escapes rootfs: {}", rel.display()),
                    },
                ),
            );
        }
        let file_name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let parent_dir = rel
            .parent()
            .map_or_else(|| root.to_path_buf(), |p| root.join(p));

        if file_name == OCI_OPAQUE_MARKER {
            if parent_dir.is_dir()
                && let Ok(read_dir) = fs::read_dir(&parent_dir)
            {
                for item in read_dir.flatten() {
                    let p = item.path();
                    let removed = if p.is_dir() {
                        fs::remove_dir_all(&p).is_ok()
                    } else {
                        fs::remove_file(&p).is_ok()
                    };
                    if removed {
                        entries_deleted = entries_deleted.saturating_add(1);
                    }
                }
            }
            continue;
        }
        if let Some(deleted_name) = file_name.strip_prefix(OCI_WHITEOUT_PREFIX) {
            let target = parent_dir.join(deleted_name);
            let removed = if target.is_dir() {
                fs::remove_dir_all(&target).is_ok()
            } else if target.exists() || fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target).is_ok()
            } else {
                false
            };
            if removed {
                entries_deleted = entries_deleted.saturating_add(1);
            }
            continue;
        }

        let target = root.join(&rel);
        if entry.header().entry_type().is_dir() {
            if let Err(err) = fs::create_dir_all(&target) {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "dormant_flush_error".to_owned(),
                            message: err.to_string(),
                        },
                    ),
                );
            }
            dirs_created = dirs_created.saturating_add(1);
        } else if entry.header().entry_type().is_file() {
            if let Some(p) = target.parent()
                && let Err(err) = fs::create_dir_all(p)
            {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "dormant_flush_error".to_owned(),
                            message: err.to_string(),
                        },
                    ),
                );
            }
            let mut data = Vec::new();
            if let Err(err) = entry.read_to_end(&mut data) {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "dormant_flush_error".to_owned(),
                            message: err.to_string(),
                        },
                    ),
                );
            }
            if let Err(err) = fs::write(&target, &data) {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "dormant_flush_error".to_owned(),
                            message: err.to_string(),
                        },
                    ),
                );
            }
            #[cfg(unix)]
            if let Ok(mode) = entry.header().mode() {
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o7777));
            }
            files_written = files_written.saturating_add(1);
        }
    }

    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::DormantUpperApplied {
                files_written,
                dirs_created,
                entries_deleted,
            },
        ),
    )
}

fn handle_sync_clock<W: Write>(request_id: u64, unix_ms: u64, writer: &mut W) -> io::Result<()> {
    if unix_ms == 0 {
        return write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::Error {
                    code: "clock_sync_failed".to_owned(),
                    message: "unix_ms must be greater than zero".to_owned(),
                },
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let ts = nix::sys::time::TimeSpec::from_duration(Duration::from_millis(unix_ms));
        match nix::time::clock_settime(nix::time::ClockId::CLOCK_REALTIME, ts) {
            Ok(()) => write_and_flush(writer, &Frame::new(request_id, Payload::ClockSynced)),
            Err(err) => write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "clock_sync_failed".to_owned(),
                        message: format!("clock_settime(CLOCK_REALTIME) failed: {err}"),
                    },
                ),
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        write_and_flush(writer, &Frame::new(request_id, Payload::ClockSynced))
    }
}

fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = status.signal() {
        return 128 + sig;
    }
    128
}

#[cfg(unix)]
fn deliver_signal_to_process_group(pid: u32, signal: ExecSignal) -> Result<bool, String> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, kill, killpg};
    use nix::unistd::Pid;

    let raw_pid = i32::try_from(pid).map_err(|_| format!("invalid process id {pid}"))?;
    let nix_sig = match signal {
        ExecSignal::Interrupt => Signal::SIGINT,
        ExecSignal::Terminate => Signal::SIGTERM,
        ExecSignal::Kill => Signal::SIGKILL,
        ExecSignal::Hangup => Signal::SIGHUP,
        ExecSignal::Quit => Signal::SIGQUIT,
        ExecSignal::Usr1 => Signal::SIGUSR1,
        ExecSignal::Usr2 => Signal::SIGUSR2,
    };
    let group_id = Pid::from_raw(raw_pid);
    match killpg(group_id, nix_sig) {
        Ok(()) => Ok(true),
        Err(Errno::ESRCH) => match kill(group_id, nix_sig) {
            Ok(()) => Ok(true),
            Err(Errno::ESRCH) => Ok(false),
            Err(err) => Err(format!("kill({pid}, {signal}) failed: {err}")),
        },
        Err(err) => Err(format!("killpg({pid}, {signal}) failed: {err}")),
    }
}

#[cfg(not(unix))]
fn deliver_signal_to_process_group(_pid: u32, _signal: ExecSignal) -> Result<bool, String> {
    Err("POSIX process signaling is only supported on Unix guests".to_owned())
}

fn kill_and_reap(child: &mut Child) {
    #[cfg(target_os = "linux")]
    let descendants = collect_linux_descendants(child.id());
    #[cfg(unix)]
    {
        let _ = deliver_signal_to_process_group(child.id(), ExecSignal::Kill);
    }
    let _ = child.kill();
    #[cfg(target_os = "linux")]
    for pid in descendants {
        if let Ok(raw_pid) = i32::try_from(pid) {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(raw_pid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
    let _ = child.wait();
}

fn wait_child_with_deadline(
    child: &mut Child,
    deadline: Option<Instant>,
) -> io::Result<Option<ExitStatus>> {
    let Some(deadline) = deadline else {
        return child.wait().map(Some);
    };
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(None);
        };
        if remaining.is_zero() {
            return Ok(None);
        }
        thread::sleep(remaining.min(EXIT_WAIT_POLL_INTERVAL));
    }
}

fn write_timeout_error<W: Write>(
    writer: &mut W,
    request_id: u64,
    timeout_ms: u64,
) -> io::Result<()> {
    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::Error {
                code: "exec_timed_out".to_owned(),
                message: format!("command timed out after {timeout_ms} ms"),
            },
        ),
    )
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn write_and_flush<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    write_frame(writer, frame)?;
    writer.flush()
}

fn validate_fs_path(path: &str) -> Result<&Path, String> {
    if path.is_empty() {
        return Err("path must not be empty".to_owned());
    }
    if !path.starts_with('/') {
        return Err("path must be absolute".to_owned());
    }
    if path.as_bytes().contains(&0) {
        return Err("path must not contain NUL bytes".to_owned());
    }
    Ok(Path::new(path))
}

fn send_fs_error<W: Write>(
    writer: &mut W,
    request_id: u64,
    message: impl Into<String>,
) -> io::Result<()> {
    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::Error {
                code: "fs_error".to_owned(),
                message: message.into(),
            },
        ),
    )
}

#[cfg(unix)]
fn metadata_mode(meta: &Metadata) -> u32 {
    meta.permissions().mode()
}

#[cfg(not(unix))]
fn metadata_mode(_meta: &Metadata) -> u32 {
    0
}

fn handle_read_file<W: Write>(
    request_id: u64,
    raw_path: &str,
    max_bytes: Option<u64>,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    let limit = max_bytes
        .unwrap_or(MAX_READ_FILE_BYTES)
        .min(MAX_READ_FILE_BYTES);
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let mut data = Vec::new();
    if let Err(error) = file.take(limit.saturating_add(1)).read_to_end(&mut data) {
        return send_fs_error(writer, request_id, error.to_string());
    }
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let truncated = data.len() > limit_usize;
    if truncated {
        data.truncate(limit_usize);
    }
    write_and_flush(
        writer,
        &Frame::new(request_id, Payload::FileData { data, truncated }),
    )
}

fn handle_write_file<W: Write>(
    request_id: u64,
    raw_path: &str,
    data: &[u8],
    mode: Option<u32>,
    create_parents: bool,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    if create_parents
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(error) = fs::create_dir_all(parent)
    {
        return send_fs_error(writer, request_id, error.to_string());
    }
    if let Err(error) = fs::write(path, data) {
        return send_fs_error(writer, request_id, error.to_string());
    }
    #[cfg(unix)]
    if let Some(mode) = mode
        && let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(mode))
    {
        return send_fs_error(writer, request_id, error.to_string());
    }
    #[cfg(not(unix))]
    let _ = mode;

    let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
    write_and_flush(
        writer,
        &Frame::new(request_id, Payload::FileWritten { bytes }),
    )
}

fn handle_stat_path<W: Write>(request_id: u64, raw_path: &str, writer: &mut W) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    let payload = match fs::metadata(path) {
        Ok(meta) => Payload::PathStat {
            exists: true,
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            size_bytes: meta.len(),
            mode: metadata_mode(&meta),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Payload::PathStat {
            exists: false,
            is_dir: false,
            is_file: false,
            size_bytes: 0,
            mode: 0,
        },
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    write_and_flush(writer, &Frame::new(request_id, payload))
}

fn handle_list_dir<W: Write>(request_id: u64, raw_path: &str, writer: &mut W) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    let read_dir = match fs::read_dir(path) {
        Ok(read_dir) => read_dir,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let mut entries = Vec::new();
    for item in read_dir {
        let entry = match item {
            Ok(entry) => entry,
            Err(error) => return send_fs_error(writer, request_id, error.to_string()),
        };
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(error) => return send_fs_error(writer, request_id, error.to_string()),
        };
        entries.push(DirEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            size_bytes: meta.len(),
            mode: metadata_mode(&meta),
        });
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    write_and_flush(
        writer,
        &Frame::new(request_id, Payload::DirEntries { entries }),
    )
}

fn send_archive_error<W: Write>(
    writer: &mut W,
    request_id: u64,
    message: impl Into<String>,
) -> io::Result<()> {
    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::Error {
                code: "archive_error".to_owned(),
                message: message.into(),
            },
        ),
    )
}

struct ArchiveChunkWriter<'a, W: Write> {
    request_id: u64,
    writer: &'a mut W,
    buf: Vec<u8>,
    max_bytes: u64,
    total_bytes: u64,
}

impl<'a, W: Write> ArchiveChunkWriter<'a, W> {
    fn new(request_id: u64, writer: &'a mut W, max_bytes: u64) -> Self {
        Self {
            request_id,
            writer,
            buf: Vec::with_capacity(ARCHIVE_CHUNK_BYTES),
            max_bytes,
            total_bytes: 0,
        }
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.buf);
        self.buf.reserve(ARCHIVE_CHUNK_BYTES);
        write_and_flush(
            self.writer,
            &Frame::new(self.request_id, Payload::ArchiveChunk { data }),
        )
    }
}

impl<W: Write> Write for ArchiveChunkWriter<'_, W> {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let written = src.len();
        let next_total = self.total_bytes.saturating_add(written as u64);
        if next_total > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "archive exceeds maximum allowed size of {} bytes",
                    self.max_bytes
                ),
            ));
        }
        self.total_bytes = next_total;
        while !src.is_empty() {
            let space = ARCHIVE_CHUNK_BYTES.saturating_sub(self.buf.len());
            let take = src.len().min(space);
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() >= ARCHIVE_CHUNK_BYTES {
                self.flush_chunk()?;
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()
    }
}

fn append_tar_dir_recursive<W: Write>(
    builder: &mut tar::Builder<W>,
    base_dir: &Path,
    rel_prefix: &Path,
    entries_count: &mut u64,
) -> io::Result<()> {
    let mut items: Vec<_> = fs::read_dir(base_dir)?.collect::<io::Result<Vec<_>>>()?;
    items.sort_by_key(fs::DirEntry::file_name);
    for item in items {
        let path = item.path();
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(item.file_name())
        } else {
            rel_prefix.join(item.file_name())
        };
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            builder.append_dir(&rel, &path)?;
            *entries_count = entries_count.saturating_add(1);
            append_tar_dir_recursive(builder, &path, &rel, entries_count)?;
        } else {
            builder.append_path_with_name(&path, &rel)?;
            *entries_count = entries_count.saturating_add(1);
        }
    }
    Ok(())
}

fn handle_archive_download<W: Write>(
    request_id: u64,
    raw_path: &str,
    max_bytes: Option<u64>,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_archive_error(writer, request_id, message),
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) => return send_archive_error(writer, request_id, error.to_string()),
    };
    let limit = max_bytes
        .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
        .min(DEFAULT_MAX_ARCHIVE_BYTES);

    let result = (|| -> Result<(u64, u64), String> {
        let chunk_writer = ArchiveChunkWriter::new(request_id, writer, limit);
        let mut builder = tar::Builder::new(chunk_writer);
        builder.follow_symlinks(false);

        let mut entries_count = 0_u64;
        if meta.is_dir() {
            append_tar_dir_recursive(&mut builder, path, Path::new(""), &mut entries_count)
                .map_err(|e| e.to_string())?;
        } else {
            let file_name = path
                .file_name()
                .ok_or_else(|| "path has no filename".to_owned())?;
            entries_count = 1;
            builder
                .append_path_with_name(path, file_name)
                .map_err(|e| e.to_string())?;
        }

        let mut chunk_writer = builder.into_inner().map_err(|e| e.to_string())?;
        chunk_writer.flush_chunk().map_err(|e| e.to_string())?;
        Ok((chunk_writer.total_bytes, entries_count))
    })();

    match result {
        Ok((total_bytes, entries)) => write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ArchiveFinished {
                    total_bytes,
                    entries,
                },
            ),
        ),
        Err(message) => send_archive_error(writer, request_id, message),
    }
}

struct ArchiveChunkReader<'a, R: Read> {
    request_id: u64,
    reader: &'a mut R,
    current: Vec<u8>,
    pos: usize,
    finished: bool,
    max_bytes: u64,
    total_bytes: u64,
}

impl<'a, R: Read> ArchiveChunkReader<'a, R> {
    fn new(request_id: u64, reader: &'a mut R, max_bytes: u64) -> Self {
        Self {
            request_id,
            reader,
            current: Vec::new(),
            pos: 0,
            finished: false,
            max_bytes,
            total_bytes: 0,
        }
    }

    fn drain_until_end(&mut self) {
        while !self.finished {
            match read_frame(self.reader) {
                Ok(frame) if frame.request_id == self.request_id => match frame.payload {
                    Payload::ArchiveChunk { .. } => {}
                    Payload::ArchiveUploadEnd => {
                        self.finished = true;
                        break;
                    }
                    _ => break,
                },
                _ => break,
            }
        }
    }
}

impl<R: Read> Read for ArchiveChunkReader<'_, R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.current.len() {
                let avail = &self.current[self.pos..];
                let take = avail.len().min(dst.len());
                dst[..take].copy_from_slice(&avail[..take]);
                self.pos += take;
                return Ok(take);
            }
            if self.finished {
                return Ok(0);
            }
            let frame = read_frame(self.reader)?;
            if frame.request_id != self.request_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected request_id during archive upload",
                ));
            }
            match frame.payload {
                Payload::ArchiveChunk { data } => {
                    let next_total = self.total_bytes.saturating_add(data.len() as u64);
                    if next_total > self.max_bytes {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "uploaded archive exceeds maximum allowed size of {} bytes",
                                self.max_bytes
                            ),
                        ));
                    }
                    self.total_bytes = next_total;
                    self.current = data;
                    self.pos = 0;
                }
                Payload::ArchiveUploadEnd => {
                    self.finished = true;
                    return Ok(0);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected frame during archive upload",
                    ));
                }
            }
        }
    }
}

fn sanitize_archive_rel_path(raw: &Path) -> Result<PathBuf, String> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "unsafe archive entry path {:?} rejected (path traversal/absolute path)",
                    raw.display()
                ));
            }
        }
    }
    Ok(clean)
}

fn handle_archive_upload<R: Read, W: Write>(
    request_id: u64,
    raw_dest_dir: &str,
    create_parents: bool,
    max_bytes: Option<u64>,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    let limit = max_bytes
        .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
        .min(DEFAULT_MAX_ARCHIVE_BYTES);
    let mut chunk_reader = ArchiveChunkReader::new(request_id, reader, limit);

    let dest_dir = match validate_fs_path(raw_dest_dir) {
        Ok(path) => path.to_path_buf(),
        Err(message) => {
            chunk_reader.drain_until_end();
            return send_archive_error(writer, request_id, message);
        }
    };
    if create_parents && let Err(err) = fs::create_dir_all(&dest_dir) {
        chunk_reader.drain_until_end();
        return send_archive_error(writer, request_id, err.to_string());
    }
    if !dest_dir.is_dir() {
        chunk_reader.drain_until_end();
        return send_archive_error(
            writer,
            request_id,
            format!(
                "destination directory {} does not exist",
                dest_dir.display()
            ),
        );
    }

    let extract_res = (|| -> Result<u64, String> {
        let mut archive = tar::Archive::new(&mut chunk_reader);
        archive.set_preserve_permissions(true);
        archive.set_overwrite(true);
        let mut entries_extracted = 0_u64;
        let entries = archive.entries().map_err(|e| e.to_string())?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            let entry_path = entry.path().map_err(|e| e.to_string())?.into_owned();
            let rel = sanitize_archive_rel_path(&entry_path)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let entry_type = entry.header().entry_type();
            if (entry_type.is_symlink() || entry_type.is_hard_link())
                && let Ok(Some(link)) = entry.link_name()
            {
                let link_path = link.as_ref();
                if link_path.is_absolute()
                    || link_path
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                {
                    return Err(format!(
                        "unsafe archive link target {:?} rejected",
                        link_path.display()
                    ));
                }
            }
            let target = dest_dir.join(&rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            entry.unpack(&target).map_err(|e| e.to_string())?;
            entries_extracted = entries_extracted.saturating_add(1);
        }
        Ok(entries_extracted)
    })();

    chunk_reader.drain_until_end();
    match extract_res {
        Ok(entries) => write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ArchiveFinished {
                    total_bytes: chunk_reader.total_bytes,
                    entries,
                },
            ),
        ),
        Err(message) => send_archive_error(writer, request_id, message),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{self, Cursor, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{GuestAgent, MAX_READ_FILE_BYTES};
    use mabox_protocol::{Frame, OutputStream, Payload, read_frame, write_frame};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "mabox-guest-agent-{prefix}-{}-{seq}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn decode_all_frames(bytes: Vec<u8>) -> Vec<Frame> {
        let total = u64::try_from(bytes.len()).expect("len fits in u64");
        let mut cursor = Cursor::new(bytes);
        let mut frames = Vec::new();
        while cursor.position() < total {
            frames.push(read_frame(&mut cursor).expect("response frame should decode"));
        }
        frames
    }

    fn serve_frames(agent: &GuestAgent, request: &Frame) -> Vec<Frame> {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, request).expect("request should encode");
        let mut input = Cursor::new(encoded);
        let mut output = Vec::new();
        agent
            .serve_one(&mut input, &mut output)
            .expect("guest agent should serve request");
        decode_all_frames(output)
    }

    #[test]
    fn executes_command_and_streams_result_frames() {
        let frames = serve_frames(
            &GuestAgent::default(),
            &Frame::new(
                9,
                Payload::Exec {
                    program: "/bin/echo".to_owned(),
                    args: vec!["hello".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                    exec_id: None,
                },
            ),
        );
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].payload, Payload::Accepted);
        assert_eq!(
            frames[1].payload,
            Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data: b"hello\n".to_vec(),
            }
        );
        assert_eq!(frames[2].payload, Payload::ExecFinished { exit_code: 0 });
    }

    #[test]
    fn reports_missing_program_without_panicking() {
        let frames = serve_frames(
            &GuestAgent::default(),
            &Frame::new(
                10,
                Payload::Exec {
                    program: "/missing/program".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                    exec_id: None,
                },
            ),
        );
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].payload, Payload::Accepted);
        assert!(matches!(
            &frames[1].payload,
            Payload::Error { code, .. } if code == "exec_failed"
        ));
    }

    #[test]
    fn bounds_combined_output() {
        let frames = serve_frames(
            &GuestAgent::with_max_output_bytes(4),
            &Frame::new(
                11,
                Payload::Exec {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "printf 123456789".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                    exec_id: None,
                },
            ),
        );
        assert_eq!(frames[0].payload, Payload::Accepted);
        let mut combined = Vec::new();
        for frame in &frames[1..frames.len() - 1] {
            if let Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data,
            } = &frame.payload
            {
                combined.extend_from_slice(data);
            }
        }
        assert_eq!(combined, b"1234");
        assert_eq!(
            frames.last().expect("finished").payload,
            Payload::ExecFinished { exit_code: 0 }
        );
    }

    #[test]
    fn streaming_exec_emits_multiple_incremental_frames_applies_env_and_flushes() {
        struct FlushingBuffer {
            bytes: Vec<u8>,
            flush_times: Vec<Instant>,
        }

        impl Write for FlushingBuffer {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                self.flush_times.push(Instant::now());
                Ok(())
            }
        }

        let mut env = BTreeMap::new();
        env.insert("MABOX_GREETING".to_owned(), "alpha-env".to_owned());

        let mut encoded = Vec::new();
        write_frame(
            &mut encoded,
            &Frame::new(
                12,
                Payload::Exec {
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        "printf '%s-1\n' \"$MABOX_GREETING\"; sleep 0.12; printf '%s-2\n' \"$MABOX_GREETING\"".to_owned(),
                    ],
                    cwd: None,
                    env,
                    timeout_ms: Some(5_000),
                    exec_id: None,
                },
            ),
        )
        .expect("encode request");

        let mut input = Cursor::new(encoded);
        let mut output = FlushingBuffer {
            bytes: Vec::new(),
            flush_times: Vec::new(),
        };
        GuestAgent::default()
            .serve_one(&mut input, &mut output)
            .expect("streaming exec should succeed");

        let frames = decode_all_frames(output.bytes);
        assert_eq!(frames[0].payload, Payload::Accepted);
        assert_eq!(
            frames.last().expect("finished").payload,
            Payload::ExecFinished { exit_code: 0 }
        );

        let output_frames: Vec<&[u8]> = frames
            .iter()
            .filter_map(|frame| match &frame.payload {
                Payload::ExecOutput {
                    stream: OutputStream::Stdout,
                    data,
                } => Some(data.as_slice()),
                _ => None,
            })
            .collect();
        assert!(
            output_frames.len() >= 2,
            "expected incremental streaming frames, got {output_frames:?}"
        );
        let combined: Vec<u8> = output_frames.iter().copied().flatten().copied().collect();
        assert_eq!(combined, b"alpha-env-1\nalpha-env-2\n");

        // Flush must happen after each streamed frame, with measurable delay between chunks.
        assert!(output.flush_times.len() >= 4);
        let delta = output.flush_times[2].saturating_duration_since(output.flush_times[1]);
        assert!(
            delta >= Duration::from_millis(60),
            "expected real-time flush separation, got {delta:?}"
        );
    }

    #[test]
    fn exec_timeout_kills_slow_process_and_emits_timeout_error() {
        let started = Instant::now();
        let frames = serve_frames(
            &GuestAgent::default(),
            &Frame::new(
                13,
                Payload::Exec {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "printf start; sleep 10".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(150),
                    exec_id: None,
                },
            ),
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "timed out command must be killed promptly, took {elapsed:?}"
        );
        assert_eq!(frames[0].payload, Payload::Accepted);
        assert!(matches!(
            &frames.last().expect("error frame").payload,
            Payload::Error { code, .. } if code == "exec_timed_out"
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn native_fs_write_read_stat_and_list_dir_work() {
        let dir = TempDir::new("fs");
        let agent = GuestAgent::default();

        let nested_file = dir.path.join("nested").join("sub").join("hello.txt");
        let nested_str = nested_file.to_string_lossy().into_owned();

        // WriteFile with create_parents + mode.
        let write_frames = serve_frames(
            &agent,
            &Frame::new(
                30,
                Payload::WriteFile {
                    path: nested_str.clone(),
                    data: b"0123456789".to_vec(),
                    mode: Some(0o640),
                    create_parents: true,
                },
            ),
        );
        assert_eq!(write_frames.len(), 1);
        assert_eq!(write_frames[0].payload, Payload::FileWritten { bytes: 10 });

        // StatPath on existing file.
        let stat_frames = serve_frames(
            &agent,
            &Frame::new(
                31,
                Payload::StatPath {
                    path: nested_str.clone(),
                },
            ),
        );
        match &stat_frames[0].payload {
            Payload::PathStat {
                exists,
                is_dir,
                is_file,
                size_bytes,
                mode,
            } => {
                assert!(*exists);
                assert!(!*is_dir);
                assert!(*is_file);
                assert_eq!(*size_bytes, 10);
                #[cfg(unix)]
                assert_eq!(*mode & 0o777, 0o640);
                #[cfg(not(unix))]
                let _ = mode;
            }
            other => panic!("expected PathStat, got {other:?}"),
        }

        // StatPath on missing file.
        let missing_path = dir
            .path
            .join("does-not-exist")
            .to_string_lossy()
            .into_owned();
        let missing_stat = serve_frames(
            &agent,
            &Frame::new(32, Payload::StatPath { path: missing_path }),
        );
        assert_eq!(
            missing_stat[0].payload,
            Payload::PathStat {
                exists: false,
                is_dir: false,
                is_file: false,
                size_bytes: 0,
                mode: 0,
            }
        );

        // ReadFile exact.
        let read_exact = serve_frames(
            &agent,
            &Frame::new(
                33,
                Payload::ReadFile {
                    path: nested_str.clone(),
                    max_bytes: Some(10),
                },
            ),
        );
        assert_eq!(
            read_exact[0].payload,
            Payload::FileData {
                data: b"0123456789".to_vec(),
                truncated: false,
            }
        );

        // ReadFile truncated.
        let read_trunc = serve_frames(
            &agent,
            &Frame::new(
                34,
                Payload::ReadFile {
                    path: nested_str,
                    max_bytes: Some(4),
                },
            ),
        );
        assert_eq!(
            read_trunc[0].payload,
            Payload::FileData {
                data: b"0123".to_vec(),
                truncated: true,
            }
        );

        // ReadFile caps at 512 KiB even for worst-case 0xFF binary files.
        let big_file = dir.path.join("big.bin");
        let big_len = usize::try_from(MAX_READ_FILE_BYTES).expect("usize") + 32;
        fs::write(&big_file, vec![0xFF_u8; big_len]).expect("write big file");
        let read_big = serve_frames(
            &agent,
            &Frame::new(
                35,
                Payload::ReadFile {
                    path: big_file.to_string_lossy().into_owned(),
                    max_bytes: Some(MAX_READ_FILE_BYTES * 2),
                },
            ),
        );
        match &read_big[0].payload {
            Payload::FileData { data, truncated } => {
                assert_eq!(
                    data.len(),
                    usize::try_from(MAX_READ_FILE_BYTES).expect("usize")
                );
                assert!(*truncated);
            }
            other => panic!("expected FileData, got {other:?}"),
        }

        // ListDir returns sorted entries.
        let z_file = dir.path.join("z.txt");
        let a_file = dir.path.join("a.txt");
        fs::write(&z_file, b"z").expect("write z");
        fs::write(&a_file, b"aa").expect("write a");
        let list_frames = serve_frames(
            &agent,
            &Frame::new(
                36,
                Payload::ListDir {
                    path: dir.path.to_string_lossy().into_owned(),
                },
            ),
        );
        match &list_frames[0].payload {
            Payload::DirEntries { entries } => {
                let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
                assert_eq!(names, vec!["a.txt", "big.bin", "nested", "z.txt"]);
                assert!(entries[0].is_file);
                assert_eq!(entries[0].size_bytes, 2);
                assert!(entries[2].is_dir);
            }
            other => panic!("expected DirEntries, got {other:?}"),
        }

        // Rejects relative paths and NUL bytes cleanly with fs_error.
        for bad_path in ["relative/path.txt", "", "/tmp/bad\0path"] {
            let err_frames = serve_frames(
                &agent,
                &Frame::new(
                    37,
                    Payload::ReadFile {
                        path: bad_path.to_owned(),
                        max_bytes: None,
                    },
                ),
            );
            assert!(matches!(
                &err_frames[0].payload,
                Payload::Error { code, .. } if code == "fs_error"
            ));
        }
    }

    #[test]
    fn reports_running_status_and_accepts_prepare_pause() {
        for (request_id, payload, expected) in [
            (
                21,
                Payload::Status,
                Payload::StatusReport {
                    state: "running".to_owned(),
                },
            ),
            (22, Payload::PreparePause, Payload::Accepted),
        ] {
            let frames = serve_frames(&GuestAgent::default(), &Frame::new(request_id, payload));
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].payload, expected);
        }
    }

    #[test]
    fn refuses_guest_owned_lease_renewal() {
        let frames = serve_frames(
            &GuestAgent::default(),
            &Frame::new(
                23,
                Payload::Renew {
                    requested_until_unix_ms: 99_000,
                },
            ),
        );
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            &frames[0].payload,
            Payload::Error { code, .. } if code == "renew_requires_control_plane"
        ));
    }

    #[test]
    fn interactive_stream_supports_bidirectional_stdin_stdout_and_clean_exit() {
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accept");
            let reader = sock.try_clone().expect("clone");
            let mut writer = sock;
            GuestAgent::default()
                .serve_stream(reader, &mut writer)
                .expect("serve interactive");
        });

        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        write_frame(
            &mut client,
            &Frame::new(
                77,
                Payload::InteractiveStart {
                    program: "/bin/sh".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::from([("MABOX_INTERACTIVE".to_owned(), "wave9".to_owned())]),
                },
            ),
        )
        .expect("send start");
        client.flush().expect("flush");

        assert_eq!(
            read_frame(&mut client).expect("accepted").payload,
            Payload::Accepted
        );

        write_frame(
            &mut client,
            &Frame::new(
                77,
                Payload::InteractiveInput {
                    data: b"printf 'hello-%s\\n' \"$MABOX_INTERACTIVE\"\n".to_vec(),
                },
            ),
        )
        .expect("send first input");
        client.flush().expect("flush");

        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("hello-wave9\n") {
            let frame = read_frame(&mut client).expect("read first stdout");
            if let Payload::ExecOutput { data, .. } = frame.payload {
                seen.extend_from_slice(&data);
            }
        }

        write_frame(
            &mut client,
            &Frame::new(
                77,
                Payload::InteractiveInput {
                    data: b"echo bye; exit 7\n".to_vec(),
                },
            ),
        )
        .expect("send second input");
        client.flush().expect("flush");

        let exit_code = loop {
            let frame = read_frame(&mut client).expect("read trailing frame");
            match frame.payload {
                Payload::ExecOutput { data, .. } => seen.extend_from_slice(&data),
                Payload::ExecFinished { exit_code: code } => {
                    break code;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        };
        assert_eq!(exit_code, 7);
        assert!(String::from_utf8_lossy(&seen).contains("bye\n"));
        drop(client);
        server.join().expect("server thread join");
    }

    #[test]
    fn serve_connection_handles_multiple_sequential_requests_and_clean_eof() {
        let dir = TempDir::new("persistent");
        let target = dir.path.join("hello.txt");
        let target_str = target.display().to_string();

        let requests = [
            Frame::new(1, Payload::Status),
            Frame::new(
                2,
                Payload::WriteFile {
                    path: target_str.clone(),
                    data: b"pooled-vsock".to_vec(),
                    mode: Some(0o644),
                    create_parents: true,
                },
            ),
            Frame::new(
                3,
                Payload::ReadFile {
                    path: target_str,
                    max_bytes: None,
                },
            ),
            Frame::new(
                4,
                Payload::Exec {
                    program: "/bin/echo".to_owned(),
                    args: vec!["ok".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(2_000),
                    exec_id: None,
                },
            ),
        ];

        let mut encoded = Vec::new();
        for req in &requests {
            write_frame(&mut encoded, req).expect("encode request");
        }
        let mut input = Cursor::new(encoded);
        let mut output = Vec::new();
        GuestAgent::default()
            .serve_connection(&mut input, &mut output)
            .expect("serve_connection should complete cleanly on EOF");

        let frames = decode_all_frames(output);
        assert!(frames.iter().any(|f| {
            f.request_id == 1
                && matches!(&f.payload, Payload::StatusReport { state } if state == "running")
        }));
        assert!(
            frames
                .iter()
                .any(|f| f.request_id == 2 && f.payload == Payload::FileWritten { bytes: 12 })
        );
        assert!(frames.iter().any(|f| {
            f.request_id == 3
                && f.payload
                    == Payload::FileData {
                        data: b"pooled-vsock".to_vec(),
                        truncated: false,
                    }
        }));
        assert!(
            frames
                .iter()
                .any(|f| f.request_id == 4 && f.payload == Payload::ExecFinished { exit_code: 0 })
        );
    }

    #[test]
    fn serve_connection_accepts_empty_eof_and_rejects_truncated_header() {
        let agent = GuestAgent::default();
        let mut empty = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        agent
            .serve_connection(&mut empty, &mut out)
            .expect("empty stream is clean EOF");
        assert_eq!(out, Vec::<u8>::new());

        let mut truncated = Cursor::new(vec![0_u8, 1]);
        let err = agent
            .serve_connection(&mut truncated, &mut out)
            .expect_err("truncated header must fail");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn sync_clock_proc_stat_parser_and_interactive_eof_disconnect_teardown() {
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::thread;

        // 1) SyncClock rejects zero and handles positive unix_ms without invalid_request.
        let zero_resp = serve_frames(
            &GuestAgent::default(),
            &Frame::new(90, Payload::SyncClock { unix_ms: 0 }),
        );
        assert!(matches!(
            &zero_resp[0].payload,
            Payload::Error { code, .. } if code == "clock_sync_failed"
        ));
        let ok_or_eperm = serve_frames(
            &GuestAgent::default(),
            &Frame::new(
                91,
                Payload::SyncClock {
                    unix_ms: 1_700_000_000_000,
                },
            ),
        );
        match &ok_or_eperm[0].payload {
            Payload::ClockSynced => {}
            Payload::Error { code, .. } if code == "clock_sync_failed" => {}
            other => panic!("unexpected SyncClock response: {other:?}"),
        }

        // 2) `/proc/<pid>/stat` parser handles comm names with spaces & nested parentheses.
        assert_eq!(
            super::parse_proc_stat_state_and_ppid("42 (weird (proc) name) Z 1 42 42 0"),
            Some(('Z', 1))
        );
        assert_eq!(
            super::parse_proc_stat_state_and_ppid("99 (sleep) S 50 99 99 0"),
            Some(('S', 50))
        );

        // 3) InteractiveEof closes stdin WITHOUT disabling subsequent disconnect teardown
        //    for commands that ignore stdin EOF (e.g., `sleep 10`).
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accept");
            let reader = sock.try_clone().expect("clone");
            let mut writer = sock;
            GuestAgent::default()
                .serve_stream(reader, &mut writer)
                .expect("serve interactive");
        });

        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        write_frame(
            &mut client,
            &Frame::new(
                92,
                Payload::InteractiveStart {
                    program: "/bin/sleep".to_owned(),
                    args: vec!["10".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                },
            ),
        )
        .expect("start");
        client.flush().expect("flush");
        assert_eq!(
            read_frame(&mut client).expect("accepted").payload,
            Payload::Accepted
        );
        write_frame(&mut client, &Frame::new(92, Payload::InteractiveEof)).expect("eof");
        client.flush().expect("flush");
        thread::sleep(Duration::from_millis(50));
        // Now close the transport write side: guest agent must detect disconnect and kill `sleep 10`.
        let started = Instant::now();
        let _ = client.shutdown(Shutdown::Both);
        drop(client);
        server
            .join()
            .expect("server joins promptly after disconnect");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "sleep 10 must be terminated promptly on transport disconnect even after InteractiveEof"
        );
    }

    #[cfg(unix)]
    #[test]
    fn signal_exec_terminates_process_group_and_list_processes_tracks_active_exec() {
        use mabox_protocol::ExecSignal;

        let agent = GuestAgent::default();
        let exec_agent = agent.clone();
        let started = Instant::now();

        let worker = std::thread::spawn(move || {
            serve_frames(
                &exec_agent,
                &Frame::new(
                    77,
                    Payload::Exec {
                        program: "/bin/sh".to_owned(),
                        args: vec!["-c".to_owned(), "sleep 30 & wait".to_owned()],
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: Some(15_000),
                        exec_id: Some("op-signal-test-77".to_owned()),
                    },
                ),
            )
        });

        // Wait until ListProcesses observes our running exec.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut observed_pid = None;
        while Instant::now() < deadline {
            let list_frames = serve_frames(&agent, &Frame::new(88, Payload::ListProcesses));
            if let Some(Frame {
                payload: Payload::ProcessList { processes },
                ..
            }) = list_frames.first()
                && let Some(proc_info) = processes
                    .iter()
                    .find(|p| p.exec_id.as_deref() == Some("op-signal-test-77"))
            {
                observed_pid = Some(proc_info.pid);
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let pid = observed_pid.expect("running exec must appear in ListProcesses");

        // Send SIGTERM by exec_id; entire process group (sh + child sleep) must terminate promptly.
        let sig_frames = serve_frames(
            &agent,
            &Frame::new(
                89,
                Payload::SignalExec {
                    target_request_id: None,
                    exec_id: Some("op-signal-test-77".to_owned()),
                    signal: ExecSignal::Terminate,
                },
            ),
        );
        assert_eq!(
            sig_frames.first().expect("signal response").payload,
            Payload::ExecSignaled {
                delivered: true,
                pid: Some(pid),
            }
        );

        let exec_frames = worker.join().expect("exec thread joins");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "signaled process group must terminate promptly, took {:?}",
            started.elapsed()
        );
        assert_eq!(exec_frames[0].payload, Payload::Accepted);
        assert!(matches!(
            exec_frames.last().expect("finished").payload,
            Payload::ExecFinished { exit_code } if exit_code != 0
        ));

        // After exit, ListProcesses is empty and signaling again returns delivered=false.
        let after_list = serve_frames(&agent, &Frame::new(90, Payload::ListProcesses));
        assert_eq!(
            after_list[0].payload,
            Payload::ProcessList {
                processes: Vec::new()
            }
        );
        let after_sig = serve_frames(
            &agent,
            &Frame::new(
                91,
                Payload::SignalExec {
                    target_request_id: Some(77),
                    exec_id: None,
                    signal: ExecSignal::Kill,
                },
            ),
        );
        assert_eq!(
            after_sig[0].payload,
            Payload::ExecSignaled {
                delivered: false,
                pid: None,
            }
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn streaming_tar_archive_upload_download_round_trip_and_zip_slip_rejection() {
        let dir = TempDir::new("archive");
        let agent = GuestAgent::default();
        let dest = dir.path.join("uploaded");

        // Build a multi-file tar archive in memory (> ARCHIVE_CHUNK_BYTES to test multi-chunk).
        let big_payload: Vec<u8> = (0..140_000_usize)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut hdr1 = tar::Header::new_gnu();
            hdr1.set_size(11);
            hdr1.set_mode(0o644);
            hdr1.set_cksum();
            builder
                .append_data(&mut hdr1, "sub/hello.txt", &b"hello-world"[..])
                .expect("append hello.txt");

            let mut hdr2 = tar::Header::new_gnu();
            hdr2.set_size(big_payload.len() as u64);
            hdr2.set_mode(0o600);
            hdr2.set_cksum();
            builder
                .append_data(&mut hdr2, "blob.bin", big_payload.as_slice())
                .expect("append blob.bin");
            builder.finish().expect("finish tar");
        }

        // Upload across multiple 32 KiB frames.
        let mut upload_wire = Vec::new();
        write_frame(
            &mut upload_wire,
            &Frame::new(
                201,
                Payload::ArchiveUploadStart {
                    dest_dir: dest.display().to_string(),
                    create_parents: true,
                    max_bytes: Some(1024 * 1024),
                },
            ),
        )
        .expect("encode start");
        for chunk in tar_bytes.chunks(32 * 1024) {
            write_frame(
                &mut upload_wire,
                &Frame::new(
                    201,
                    Payload::ArchiveChunk {
                        data: chunk.to_vec(),
                    },
                ),
            )
            .expect("encode chunk");
        }
        write_frame(
            &mut upload_wire,
            &Frame::new(201, Payload::ArchiveUploadEnd),
        )
        .expect("encode end");

        let mut upload_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(upload_wire), &mut upload_out)
            .expect("archive upload succeeds");
        let upload_frames = decode_all_frames(upload_out);
        assert_eq!(upload_frames.len(), 1);
        assert!(matches!(
            upload_frames[0].payload,
            Payload::ArchiveFinished {
                entries: 2,
                total_bytes
            } if total_bytes == tar_bytes.len() as u64
        ));
        assert_eq!(
            fs::read(dest.join("sub/hello.txt")).expect("read hello.txt"),
            b"hello-world"
        );
        assert_eq!(
            fs::read(dest.join("blob.bin")).expect("read blob.bin"),
            big_payload
        );

        // Download the directory back via streaming ArchiveDownload.
        let dl_frames = serve_frames(
            &agent,
            &Frame::new(
                202,
                Payload::ArchiveDownload {
                    path: dest.display().to_string(),
                    max_bytes: Some(1024 * 1024),
                },
            ),
        );
        let mut downloaded_tar = Vec::new();
        let mut chunk_count = 0_usize;
        for frame in &dl_frames {
            if let Payload::ArchiveChunk { data } = &frame.payload {
                chunk_count += 1;
                downloaded_tar.extend_from_slice(data);
            }
        }
        assert!(
            chunk_count >= 2,
            "expected multi-chunk archive download, got {chunk_count} chunks"
        );
        assert!(matches!(
            dl_frames.last().expect("finished").payload,
            Payload::ArchiveFinished { entries, .. } if entries >= 2
        ));
        let mut decoded_entries = BTreeMap::new();
        let mut archive = tar::Archive::new(Cursor::new(downloaded_tar));
        for entry in archive.entries().expect("tar entries") {
            let mut entry = entry.expect("entry");
            if entry.header().entry_type().is_file() {
                let path = entry.path().expect("path").display().to_string();
                let mut content = Vec::new();
                io::Read::read_to_end(&mut entry, &mut content).expect("read entry");
                decoded_entries.insert(path, content);
            }
        }
        assert_eq!(
            decoded_entries.get("sub/hello.txt").map(Vec::as_slice),
            Some(b"hello-world".as_slice())
        );
        assert_eq!(
            decoded_entries.get("blob.bin").map(Vec::as_slice),
            Some(big_payload.as_slice())
        );

        // Verify Zip-Slip traversal entry (`../escape.txt`) is strictly rejected
        // AND does not desynchronize subsequent requests on the same persistent connection!
        let mut evil_tar = Vec::new();
        {
            let mut hdr = tar::Header::new_gnu();
            let raw_name = b"../escape.txt";
            hdr.as_gnu_mut().expect("gnu").name[..raw_name.len()].copy_from_slice(raw_name);
            hdr.set_size(4);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            evil_tar.extend_from_slice(hdr.as_bytes());
            let mut block = [0_u8; 512];
            block[..4].copy_from_slice(b"evil");
            evil_tar.extend_from_slice(&block);
            evil_tar.extend_from_slice(&[0_u8; 1024]);
        }
        let mut evil_wire = Vec::new();
        write_frame(
            &mut evil_wire,
            &Frame::new(
                203,
                Payload::ArchiveUploadStart {
                    dest_dir: dest.display().to_string(),
                    create_parents: false,
                    max_bytes: None,
                },
            ),
        )
        .expect("start evil");
        write_frame(
            &mut evil_wire,
            &Frame::new(203, Payload::ArchiveChunk { data: evil_tar }),
        )
        .expect("chunk evil");
        write_frame(&mut evil_wire, &Frame::new(203, Payload::ArchiveUploadEnd)).expect("end evil");
        // Follow immediately with a Status frame to verify connection stays synchronized!
        write_frame(&mut evil_wire, &Frame::new(204, Payload::Status)).expect("status");

        let mut evil_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(evil_wire), &mut evil_out)
            .expect("persistent connection survives rejected upload");
        let evil_frames = decode_all_frames(evil_out);
        assert_eq!(evil_frames.len(), 2);
        assert!(matches!(
            &evil_frames[0].payload,
            Payload::Error { code, .. } if code == "archive_error"
        ));
        assert_eq!(
            evil_frames[1].payload,
            Payload::StatusReport {
                state: "running".to_owned()
            }
        );
        assert!(!dir.path.join("escape.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn service_supervisor_post_restore_handshake_and_dormant_tar_flush() {
        use mabox_protocol::{ExecSignal, ServiceProcessState};
        use std::thread;

        let agent = GuestAgent::default();
        let dir = TempDir::new("service-sup");

        // 1. PostRestoreHandshake sets replica env, syncs clock, mixes entropy,
        // and runs post_restore_cmd hook.
        let hook_marker = dir.path.join("restored.txt");
        let mut req_wire = Vec::new();
        write_frame(
            &mut req_wire,
            &Frame::new(
                301,
                Payload::PostRestoreHandshake {
                    replica_id: "rep-blue-1".to_owned(),
                    revision_id: "rev-007".to_owned(),
                    instance_epoch: 9,
                    clock_unix_ms: Some(1_700_000_000_000),
                    entropy_seed_hex: Some("0123456789abcdef".to_owned()),
                    env: BTreeMap::from([("CUSTOM_FLAG".to_owned(), "enabled".to_owned())]),
                    post_restore_cmd: Some(vec![
                        "/bin/sh".to_owned(),
                        "-c".to_owned(),
                        format!(
                            "printf '%s:%s:%s:%s' \"$MABOX_REPLICA_ID\" \"$MABOX_REVISION_ID\" \"$MABOX_INSTANCE_EPOCH\" \"$CUSTOM_FLAG\" > {}",
                            hook_marker.display()
                        ),
                    ]),
                },
            ),
        )
        .expect("write post-restore");
        let mut out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(req_wire), &mut out)
            .expect("serve post-restore");
        let frames = decode_all_frames(out);
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            &frames[0].payload,
            Payload::PostRestoreAck {
                hook_exit_code: Some(0),
                replica_id,
                ..
            } if replica_id == "rep-blue-1"
        ));
        assert_eq!(
            fs::read_to_string(&hook_marker).expect("hook marker"),
            "rep-blue-1:rev-007:9:enabled"
        );

        // 2. Start supervised service process, capture ring logs, inspect status,
        // and gracefully stop it.
        let mut start_wire = Vec::new();
        write_frame(
            &mut start_wire,
            &Frame::new(
                302,
                Payload::StartServiceProcess {
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        "echo \"svc-ready-$MABOX_REPLICA_ID-$PORT\"; sleep 30".to_owned(),
                    ],
                    cwd: None,
                    env: BTreeMap::new(),
                    port: Some(8080),
                },
            ),
        )
        .expect("write start");
        let mut start_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(start_wire), &mut start_out)
            .expect("serve start");
        let start_frames = decode_all_frames(start_out);
        assert!(matches!(
            &start_frames[0].payload,
            Payload::ServiceProcessStarted { pid } if *pid > 0
        ));

        // Poll status briefly until stdout hits ring buffer.
        let mut saw_log = false;
        for _ in 0..40 {
            let mut st_wire = Vec::new();
            write_frame(
                &mut st_wire,
                &Frame::new(
                    303,
                    Payload::GetServiceProcessStatus {
                        tail_log_bytes: Some(1024),
                    },
                ),
            )
            .expect("write status");
            let mut st_out = Vec::new();
            agent
                .serve_connection(&mut Cursor::new(st_wire), &mut st_out)
                .expect("serve status");
            let st_frames = decode_all_frames(st_out);
            if let Payload::ServiceProcessStatusReport(report) = &st_frames[0].payload {
                assert_eq!(report.state, ServiceProcessState::Running);
                if String::from_utf8_lossy(&report.recent_logs)
                    .contains("svc-ready-rep-blue-1-8080")
                {
                    saw_log = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(saw_log, "expected supervised service stdout in ring buffer");

        let mut stop_wire = Vec::new();
        write_frame(
            &mut stop_wire,
            &Frame::new(
                304,
                Payload::StopServiceProcess {
                    signal: ExecSignal::Terminate,
                    grace_ms: 1_000,
                },
            ),
        )
        .expect("write stop");
        let mut stop_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(stop_wire), &mut stop_out)
            .expect("serve stop");
        let stop_frames = decode_all_frames(stop_out);
        assert!(matches!(
            &stop_frames[0].payload,
            Payload::ServiceProcessExited {
                exit_code: Some(_),
                ..
            }
        ));

        // 3. ApplyDormantUpperTar applies new files and OCI .wh.* whiteouts safely.
        let target = dir.path.join("rootfs");
        fs::create_dir_all(target.join("app")).expect("mkdir app");
        fs::write(target.join("app/old.txt"), b"remove-me").expect("old");
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut h1 = tar::Header::new_gnu();
            let payload = b"hello-dormant-flush";
            h1.set_size(payload.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "app/new.txt", &payload[..])
                .expect("append new");

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(0);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "app/.wh.old.txt", &[][..])
                .expect("append wh");
            builder.finish().expect("finish tar");
        }
        let mut flush_wire = Vec::new();
        write_frame(
            &mut flush_wire,
            &Frame::new(
                305,
                Payload::ApplyDormantUpperTar {
                    target_root: Some(target.display().to_string()),
                    tar_bytes,
                },
            ),
        )
        .expect("write flush");
        let mut flush_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(flush_wire), &mut flush_out)
            .expect("serve flush");
        let flush_frames = decode_all_frames(flush_out);
        assert_eq!(
            flush_frames[0].payload,
            Payload::DormantUpperApplied {
                files_written: 1,
                dirs_created: 0,
                entries_deleted: 1,
            }
        );
        assert_eq!(
            fs::read(target.join("app/new.txt")).expect("read new"),
            b"hello-dormant-flush"
        );
        assert!(!target.join("app/old.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn stop_service_sigkill_escalation_is_not_classified_as_oom_killed() {
        use mabox_protocol::ExecSignal;

        let agent = GuestAgent::default();
        // Trap SIGTERM so StopServiceProcess must escalate to SIGKILL after grace_ms.
        let mut start_wire = Vec::new();
        write_frame(
            &mut start_wire,
            &Frame::new(
                401,
                Payload::StartServiceProcess {
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        "trap '' TERM; while true; do sleep 0.1; done".to_owned(),
                    ],
                    cwd: None,
                    env: BTreeMap::new(),
                    port: None,
                },
            ),
        )
        .expect("encode start");
        let mut start_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(start_wire), &mut start_out)
            .expect("serve start");
        let start_frames = decode_all_frames(start_out);
        assert!(matches!(
            start_frames[0].payload,
            Payload::ServiceProcessStarted { .. }
        ));

        // Let the shell install its SIGTERM trap.
        std::thread::sleep(Duration::from_millis(80));

        let mut stop_wire = Vec::new();
        write_frame(
            &mut stop_wire,
            &Frame::new(
                402,
                Payload::StopServiceProcess {
                    signal: ExecSignal::Terminate,
                    grace_ms: 50,
                },
            ),
        )
        .expect("encode stop");
        let mut stop_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(stop_wire), &mut stop_out)
            .expect("serve stop");
        let stop_frames = decode_all_frames(stop_out);
        assert!(matches!(
            stop_frames[0].payload,
            Payload::ServiceProcessExited {
                exit_code: Some(137),
                oom_killed: false,
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn handle_start_service_rejects_concurrent_start_while_starting() {
        let agent = GuestAgent::default();
        {
            let mut svc = agent.service.lock().unwrap();
            svc.starting = true;
        }
        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &Frame::new(
                403,
                Payload::StartServiceProcess {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "exit 0".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    port: None,
                },
            ),
        )
        .expect("encode start");
        let mut out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(wire), &mut out)
            .expect("serve start");
        let frames = decode_all_frames(out);
        assert!(matches!(
            &frames[0].payload,
            Payload::Error { code, .. } if code == "service_already_running"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn interactive_buffered_drains_large_output_without_pipe_deadlock() {
        let agent = GuestAgent::default();
        let payload = vec![b'x'; 256 * 1024]; // 256 KiB (> 64 KiB OS pipe buffer)
        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &Frame::new(
                404,
                Payload::InteractiveStart {
                    program: "/bin/cat".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                },
            ),
        )
        .expect("encode start");
        for chunk in payload.chunks(32 * 1024) {
            write_frame(
                &mut wire,
                &Frame::new(
                    404,
                    Payload::InteractiveInput {
                        data: chunk.to_vec(),
                    },
                ),
            )
            .expect("encode input");
        }
        write_frame(&mut wire, &Frame::new(404, Payload::InteractiveEof)).expect("encode eof");

        let mut out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(wire), &mut out)
            .expect("buffered interactive with >64 KiB echoed output must not deadlock");
        let frames = decode_all_frames(out);
        let mut received = Vec::new();
        let mut saw_finished = false;
        for frame in frames {
            match frame.payload {
                Payload::ExecOutput {
                    stream: OutputStream::Stdout,
                    data,
                } => received.extend_from_slice(&data),
                Payload::ExecFinished { exit_code: 0 } => saw_finished = true,
                _ => {}
            }
        }
        assert!(saw_finished);
        assert_eq!(received.len(), payload.len());
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn configure_defaults_applies_to_interactive_and_exec_and_replaces_stale_values() {
        use std::os::unix::fs::PermissionsExt;

        let agent = GuestAgent::default();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!(
            "mabox-configure-defaults-{}-{nanos}",
            std::process::id()
        ));
        let bin_dir = temp_dir.join("harness-bin");
        let work_dir = temp_dir.join("workspace");
        fs::create_dir_all(&bin_dir).expect("create harness bin");
        fs::create_dir_all(&work_dir).expect("create work dir");

        let helper_script = bin_dir.join("mabox-test-harness-cli");
        fs::write(
            &helper_script,
            "#!/bin/sh\nprintf 'cwd=%s|proxy=%s|secret=%s|stale=%s\\n' \"$PWD\" \"$HTTP_PROXY\" \"$OPENAI_API_KEY\" \"${STALE_VAR:-unset}\"\n",
        )
        .expect("write harness script");
        let mut perms = fs::metadata(&helper_script).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&helper_script, perms).expect("chmod");

        let base_path =
            std::env::var("PATH").unwrap_or_else(|_| crate::DEFAULT_GUEST_PATH.to_owned());
        let mut first_env = BTreeMap::new();
        first_env.insert(
            "PATH".to_owned(),
            format!("{}:{base_path}", bin_dir.display()),
        );
        first_env.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:18080".to_owned());
        first_env.insert(
            "OPENAI_API_KEY".to_owned(),
            "mabox_secret_v1_placeholder".to_owned(),
        );
        first_env.insert("STALE_VAR".to_owned(), "old-value".to_owned());

        // 1. Push ConfigureDefaults, then run InteractiveStart with empty env & cwd
        //    invoking the bare harness binary name (`mabox-test-harness-cli`) over a
        //    real full-duplex stream so `serve_stream` stays open until `ExecFinished`.
        let (mut client_stream, server_stream) =
            std::os::unix::net::UnixStream::pair().expect("unix stream pair");
        let server_reader = server_stream.try_clone().expect("clone server reader");
        let mut server_writer = server_stream;
        let agent_for_server = agent.clone();
        let server_thread = std::thread::spawn(move || {
            agent_for_server
                .serve_stream(server_reader, &mut server_writer)
                .expect("serve stream");
        });

        write_frame(
            &mut client_stream,
            &Frame::new(
                501,
                Payload::ConfigureDefaults {
                    env: first_env,
                    cwd: Some(work_dir.display().to_string()),
                },
            ),
        )
        .expect("encode configure defaults");
        let cfg_ack = read_frame(&mut client_stream).expect("read configure_defaults ack");
        assert!(matches!(cfg_ack.payload, Payload::Accepted));

        write_frame(
            &mut client_stream,
            &Frame::new(
                502,
                Payload::InteractiveStart {
                    program: "mabox-test-harness-cli".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                },
            ),
        )
        .expect("encode interactive start");
        write_frame(
            &mut client_stream,
            &Frame::new(502, Payload::InteractiveEof),
        )
        .expect("encode eof");

        let start_ack = read_frame(&mut client_stream).expect("read interactive ack");
        assert!(matches!(start_ack.payload, Payload::Accepted));
        let mut stdout = Vec::new();
        loop {
            let frame = read_frame(&mut client_stream).expect("read interactive frame");
            match frame.payload {
                Payload::ExecOutput {
                    stream: OutputStream::Stdout,
                    data,
                } => stdout.extend_from_slice(&data),
                Payload::ExecFinished { exit_code } => {
                    assert_eq!(exit_code, 0);
                    break;
                }
                _ => {}
            }
        }
        drop(client_stream);
        server_thread.join().expect("server thread exit");
        let line = String::from_utf8(stdout).expect("utf8");
        let canonical_work_dir = fs::canonicalize(&work_dir).expect("canonical work dir");
        assert!(
            line.contains(&format!("cwd={}", canonical_work_dir.display()))
                || line.contains(&format!("cwd={}", work_dir.display())),
            "expected configured default cwd in {line:?}"
        );
        assert!(
            line.contains("proxy=http://127.0.0.1:18080"),
            "expected proxy env in {line:?}"
        );
        assert!(
            line.contains("secret=mabox_secret_v1_placeholder"),
            "expected secret placeholder in {line:?}"
        );
        assert!(
            line.contains("stale=old-value"),
            "expected STALE_VAR in {line:?}"
        );

        // 2. Replace defaults (simulating restore with policy_override) and check
        //    that stale vars disappear and explicit per-request overrides win.
        let mut second_env = BTreeMap::new();
        second_env.insert(
            "PATH".to_owned(),
            format!("{}:{base_path}", bin_dir.display()),
        );
        second_env.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:18080".to_owned());
        second_env.insert(
            "OPENAI_API_KEY".to_owned(),
            "mabox_secret_v2_rotated".to_owned(),
        );
        let mut req_env = BTreeMap::new();
        req_env.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:19999".to_owned());

        let mut wire2 = Vec::new();
        write_frame(
            &mut wire2,
            &Frame::new(
                503,
                Payload::ConfigureDefaults {
                    env: second_env,
                    cwd: Some(work_dir.display().to_string()),
                },
            ),
        )
        .expect("encode second configure defaults");
        write_frame(
            &mut wire2,
            &Frame::new(
                504,
                Payload::Exec {
                    program: "mabox-test-harness-cli".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: req_env,
                    timeout_ms: Some(5_000),
                    exec_id: None,
                },
            ),
        )
        .expect("encode exec");
        let mut out2 = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(wire2), &mut out2)
            .expect("serve exec after replace");
        let frames2 = decode_all_frames(out2);
        let mut stdout2 = Vec::new();
        for frame in &frames2 {
            if let Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data,
            } = &frame.payload
            {
                stdout2.extend_from_slice(data);
            }
        }
        let line2 = String::from_utf8(stdout2).expect("utf8");
        assert!(
            line2.contains("proxy=http://127.0.0.1:19999"),
            "explicit request env must override default: {line2:?}"
        );
        assert!(
            line2.contains("secret=mabox_secret_v2_rotated"),
            "rotated secret placeholder must apply: {line2:?}"
        );
        assert!(
            line2.contains("stale=unset"),
            "replaced defaults must drop stale vars: {line2:?}"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
