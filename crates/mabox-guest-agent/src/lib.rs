//! Guest-side command execution and native filesystem RPCs for the mabox sandbox runtime.

pub mod cgroup;
pub mod vfs_bridge;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom, Write};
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

use mabox_core::fsm::guest_vfs::{GuestServicePhaseKind, GuestServiceProcessState};
use mabox_protocol::{
    ActiveExecProcess, CURRENT_VERSION, DirEntry, ExecSignal, Frame, GrepMatch, OutputStream,
    Payload, ServiceProcessState, ServiceProcessStatus, WalkEntry, read_frame, read_frame_opt,
    write_binary_archive_chunk, write_frame,
};

const STREAM_CHUNK_BYTES: usize = 16 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 32;
const MAX_READ_FILE_BYTES: u64 = 512 * 1024;
const ARCHIVE_CHUNK_BYTES: usize = 1_048_576;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_OCI_LAYER_ARCHIVE_BYTES: u64 = 4_294_967_296;
const DEFAULT_SERVICE_LOG_RING_BYTES: usize = 64 * 1024;
const DEFAULT_SERVICE_TAIL_LOG_BYTES: usize = 8 * 1024;
const OCI_WHITEOUT_PREFIX: &str = ".wh.";
const OCI_OPAQUE_MARKER: &str = ".wh..wh..opq";
const EXIT_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const INTERACTIVE_CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);
const DEFAULT_GUEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC_LE: [u8; 4] = 0xE0F5_E1E2_u32.to_le_bytes();

/// Inspects a block/pmem device's on-disk superblock magic bytes to distinguish
/// `xfs`, `erofs`, and default `ext4` filesystems for guest PID 1 auto-mount.
#[must_use]
pub fn detect_block_fs_type(device: &str) -> &'static str {
    let Ok(mut file) = File::open(device) else {
        return "ext4";
    };
    let mut magic = [0_u8; 4];
    if file.read_exact(&mut magic).is_ok() && &magic == b"XFSB" {
        return "xfs";
    }
    if file.seek(SeekFrom::Start(EROFS_SUPER_OFFSET)).is_ok()
        && file.read_exact(&mut magic).is_ok()
        && magic == EROFS_SUPER_MAGIC_LE
    {
        return "erofs";
    }
    "ext4"
}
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
    signal_requested: bool,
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
    /// Authoritative pure Sans-I/O service process lifecycle FSM (`GuestServiceProcessFsm`).
    process: GuestServiceProcessState,
    logs: ServiceLogRing,
}

const fn to_protocol_service_phase(phase: GuestServicePhaseKind) -> ServiceProcessState {
    match phase {
        GuestServicePhaseKind::NotStarted => ServiceProcessState::Idle,
        GuestServicePhaseKind::Running => ServiceProcessState::Running,
        GuestServicePhaseKind::Exited => ServiceProcessState::Exited,
    }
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
            svc.process.abort_start();
        }
    }
}

#[derive(Clone, Debug, Default)]
struct RuntimeExecDefaults {
    env: BTreeMap<String, String>,
    cwd: Option<String>,
}

/// Parsed East-West `PrivateMesh` peer route configured via `MABOX_MESH_PEERS`
/// (format: `<service_name>:<port>@<loopback_ip>`, comma-separated).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestMeshPeerRoute {
    pub service_name: String,
    pub port: u16,
    pub loopback_ip: std::net::Ipv4Addr,
}

/// Parses `MABOX_MESH_PEERS` (`postgres:5432@127.240.0.2,redis:6379@127.240.0.3`).
#[must_use]
pub fn parse_mesh_peers_spec(raw: &str) -> Vec<GuestMeshPeerRoute> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((host_port, ip_raw)) = trimmed.split_once('@') else {
            continue;
        };
        let Some((name, port_raw)) = host_port.rsplit_once(':') else {
            continue;
        };
        let name = name.trim();
        let Ok(port) = port_raw.trim().parse::<u16>() else {
            continue;
        };
        let Ok(ip) = ip_raw.trim().parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        if !name.is_empty() && port > 0 && ip.is_loopback() {
            out.push(GuestMeshPeerRoute {
                service_name: name.to_owned(),
                port,
                loopback_ip: ip,
            });
        }
    }
    out
}

/// Updates `/etc/hosts` (or a custom hosts path in tests) with deterministic
/// `# mabox-mesh` entries mapping each peer's `<loopback_ip>` to `<name>` and
/// `<name>.internal` without disturbing existing host entries.
///
/// # Errors
///
/// Returns an [`io::Error`] if writing `hosts_path` fails.
pub fn sync_mesh_etc_hosts(hosts_path: &Path, routes: &[GuestMeshPeerRoute]) -> io::Result<()> {
    let existing = fs::read_to_string(hosts_path).unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| !line.ends_with("# mabox-mesh"))
        .map(ToOwned::to_owned)
        .collect();
    let mut seen = HashSet::new();
    for route in routes {
        if seen.insert((route.loopback_ip, route.service_name.clone())) {
            let short = route.service_name.trim_end_matches(".internal");
            lines.push(format!(
                "{} {} {}.internal # mabox-mesh",
                route.loopback_ip, short, short
            ));
        }
    }
    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    fs::write(hosts_path, content)
}

/// Claims a unique `(loopback_ip, port)` listener slot so repeated
/// `ConfigureDefaults` pushes never bind duplicate loopback TCP forwarders.
#[must_use]
pub fn claim_mesh_listener_slot<S: std::hash::BuildHasher>(
    bound: &Mutex<HashSet<(std::net::Ipv4Addr, u16), S>>,
    route: &GuestMeshPeerRoute,
) -> bool {
    let mut guard = bound.lock().unwrap_or_else(PoisonError::into_inner);
    guard.insert((route.loopback_ip, route.port))
}

/// Sends a line-framed `DIAL <host> <port>\n` request over a `PrivateMesh`
/// vsock stream and parses the bounded `OK\n` / `ERR ...\n` response line.
///
/// Returns `Ok(true)` only when the host relay replies with `OK`, `Ok(false)`
/// on `ERR`, clean EOF, or an oversized (`> 256` byte) response line, and
/// `Err(...)` when writing/flushing the dial line fails.
///
/// # Errors
///
/// Returns an [`io::Error`] if writing or flushing the dial request fails.
pub fn perform_mesh_vsock_dial_handshake<S: Read + Write>(
    stream: &mut S,
    host: &str,
    port: u16,
) -> io::Result<bool> {
    let dial_line = format!("DIAL {host} {port}\n");
    stream.write_all(dial_line.as_bytes())?;
    stream.flush()?;
    let mut reply = Vec::with_capacity(64);
    let mut byte = [0_u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(1) => {
                if byte[0] == b'\n' {
                    break;
                }
                reply.push(byte[0]);
                if reply.len() > 256 {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(reply.starts_with(b"OK"))
}

type MeshRouteHook = Arc<dyn Fn(&[GuestMeshPeerRoute]) + Send + Sync>;

/// Guest agent implementation with bounded streaming command output,
/// process-group signal tracking, streaming tar archives, native
/// filesystem operations, Serverless service process supervision, and
/// `post-restore` isolation handshakes.
#[derive(Clone)]
pub struct GuestAgent {
    max_output_bytes: usize,
    tracked_pids: Arc<Mutex<HashSet<u32>>>,
    active_execs: Arc<Mutex<HashMap<u64, TrackedExec>>>,
    service: Arc<Mutex<SupervisedServiceState>>,
    runtime_defaults: Arc<Mutex<RuntimeExecDefaults>>,
    post_restore_env: Arc<Mutex<BTreeMap<String, String>>>,
    mesh_route_hook: Option<MeshRouteHook>,
}

impl std::fmt::Debug for GuestAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestAgent")
            .field("max_output_bytes", &self.max_output_bytes)
            .finish_non_exhaustive()
    }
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
            mesh_route_hook: None,
        }
    }
}

impl GuestAgent {
    /// Registers a transport callback invoked whenever `MABOX_MESH_PEERS` is
    /// configured via [`Payload::ConfigureDefaults`].
    #[must_use]
    pub fn with_mesh_route_hook(
        mut self,
        hook: impl Fn(&[GuestMeshPeerRoute]) + Send + Sync + 'static,
    ) -> Self {
        self.mesh_route_hook = Some(Arc::new(hook));
        self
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
            mesh_route_hook: None,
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
            let closes_framed_stream = matches!(
                request.payload,
                Payload::RawFileDownload { .. } | Payload::RawFileUpload { .. }
            );
            self.dispatch_request(request.request_id, request.payload, reader, writer)?;
            if closes_framed_stream {
                break;
            }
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
            let closes_framed_stream = matches!(
                request.payload,
                Payload::RawFileDownload { .. } | Payload::RawFileUpload { .. }
            );
            self.dispatch_request(request_id, request.payload, &mut reader, writer)?;
            if closes_framed_stream {
                break;
            }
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
                oci_layer,
            } => handle_archive_upload(
                request_id,
                &dest_dir,
                create_parents,
                max_bytes,
                oci_layer,
                reader,
                writer,
            ),
            Payload::RawFileDownload {
                path,
                max_bytes,
                offset,
                length,
            } => handle_raw_file_download(request_id, &path, max_bytes, offset, length, writer),
            Payload::RawFileUpload {
                path,
                bytes,
                mode,
                create_parents,
            } => handle_raw_file_upload(
                request_id,
                &path,
                bytes,
                mode,
                create_parents,
                reader,
                writer,
            ),
            Payload::RemovePath { path, recursive } => {
                handle_remove_path(request_id, &path, recursive, writer)
            }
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
            Payload::ReadFile {
                path,
                max_bytes,
                offset,
            } => handle_read_file(request_id, &path, offset.unwrap_or(0), max_bytes, writer),
            Payload::WriteFile {
                path,
                data,
                mode,
                create_parents,
                expected_sha256,
            } => handle_write_file(
                request_id,
                &path,
                &data,
                mode,
                create_parents,
                expected_sha256.as_deref(),
                writer,
            ),
            Payload::StatPath { path } => handle_stat_path(request_id, &path, writer),
            Payload::ListDir { path } => handle_list_dir(request_id, &path, writer),
            Payload::WalkGlob {
                path,
                glob,
                max_entries,
                max_depth,
                max_duration_ms,
            } => handle_walk_glob(
                request_id,
                &path,
                glob.as_deref(),
                max_entries,
                max_depth,
                max_duration_ms,
                writer,
            ),
            Payload::Grep {
                path,
                pattern,
                case_insensitive,
                glob,
                max_matches,
                max_output_bytes,
                max_file_bytes,
                max_depth,
                max_duration_ms,
            } => handle_grep(
                request_id,
                &path,
                &pattern,
                case_insensitive,
                glob.as_deref(),
                max_matches,
                max_output_bytes,
                max_file_bytes,
                max_depth,
                max_duration_ms,
                writer,
            ),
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
        let mesh_peers_raw = env.get("MABOX_MESH_PEERS").cloned();
        {
            let mut defaults = self
                .runtime_defaults
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            defaults.env = env;
            defaults.cwd = normalized_cwd;
        }
        if let Some(raw) = mesh_peers_raw {
            let routes = parse_mesh_peers_spec(&raw);
            if !routes.is_empty() {
                let _ = sync_mesh_etc_hosts(Path::new("/etc/hosts"), &routes);
                if let Some(hook) = &self.mesh_route_hook {
                    hook(&routes);
                }
            }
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
            if svc.process.begin_start().is_err() {
                return write_and_flush(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "service_already_running".to_owned(),
                            message: format!(
                                "supervised service process is already running or starting (pid {:?})",
                                svc.process.pid()
                            ),
                        },
                    ),
                );
            }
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
            let _ = svc.process.mark_started(pid, started_unix_ms);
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
            let _ = svc.process.record_exit(pid, exit_code, exited_unix_ms);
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
                state: to_protocol_service_phase(svc.process.phase_kind()),
                pid: svc.process.pid(),
                exit_code: svc.process.exit_code(),
                oom_killed: svc.process.oom_killed(),
                started_unix_ms: svc.process.started_unix_ms(),
                exited_unix_ms: svc.process.exited_unix_ms(),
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
            svc.process.request_stop()
        };
        if let Some(pid) = running_pid {
            let _ = deliver_signal_to_process_group(pid, signal);
            let deadline = Instant::now() + Duration::from_millis(grace_ms.min(10_000));
            loop {
                {
                    let svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
                    if !svc.process.is_running_pid(pid) {
                        break;
                    }
                }
                if Instant::now() >= deadline {
                    let _ = deliver_signal_to_process_group(pid, ExecSignal::Kill);
                    let kill_deadline = Instant::now() + Duration::from_millis(500);
                    while Instant::now() < kill_deadline {
                        let svc = self.service.lock().unwrap_or_else(PoisonError::into_inner);
                        if !svc.process.is_running_pid(pid) {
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
            (svc.process.exit_code(), svc.process.oom_killed())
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

        let exit_code = exit_code_from_status(status);
        let oom_killed = exit_code == 137 && !peer_disconnected.load(Ordering::Acquire);
        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code,
                    oom_killed,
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
        let exit_code = exit_code_from_status(status);
        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code,
                    oom_killed: exit_code == 137,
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
            let mut guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let matched = if let Some(eid) = exec_id {
                guard
                    .values_mut()
                    .find(|entry| entry.exec_id.as_deref() == Some(eid))
            } else {
                target_request_id.and_then(|rid| guard.get_mut(&rid))
            };
            matched.map(|entry| {
                // Record explicit operator signal before delivery so a
                // caller-requested SIGKILL (exit code 137) is NEVER
                // misclassified as `oom_killed`.
                entry.signal_requested = true;
                entry.pid
            })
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
                    signal_requested: false,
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

        let exit_code = exit_code_from_status(status);
        let signal_requested = self
            .active_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&request_id)
            .is_some_and(|entry| entry.signal_requested);
        let oom_killed = exit_code == 137 && !signal_requested;

        write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code,
                    oom_killed,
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

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux_crng {
    use std::os::fd::RawFd;

    // Linux uapi/linux/random.h: `#define RNDRESEEDCRNG _IO('R', 0x07)` (Linux >= 4.17).
    // Forces `drivers/char/random.c` to immediately reseed `base_crng` from the
    // input pool containing the freshly written host CSPRNG seed so sibling
    // snapshot forks cannot draw correlated ChaCha20 keystreams from getrandom(2).
    nix::ioctl_none!(rnd_reseed_crng_ioctl, b'R', 0x07);

    pub(super) fn force_reseed_crng(fd: RawFd) -> bool {
        // SAFETY: `RNDRESEEDCRNG` takes no pointer arguments and operates solely on
        // the open `/dev/urandom` file descriptor `fd`.
        match unsafe { rnd_reseed_crng_ioctl(fd) } {
            // Pre-4.17 kernels without RNDRESEEDCRNG report ENOTTY; unprivileged
            // non-root unit test runners report EPERM. Inside a guest microVM
            // where guest-agent runs as root, any other failure fails closed.
            Ok(_) | Err(nix::errno::Errno::ENOTTY) => true,
            Err(nix::errno::Errno::EPERM) => !nix::unistd::geteuid().is_root(),
            Err(_) => false,
        }
    }
}

fn mix_host_entropy(seed: &[u8]) -> bool {
    if seed.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        if let Ok(mut file) = fs::OpenOptions::new().write(true).open("/dev/urandom") {
            if file.write_all(seed).is_err() {
                return false;
            }
            return linux_crng::force_reseed_crng(file.as_raw_fd());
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
    offset: u64,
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
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let total_size_bytes = file.metadata().ok().map(|m| m.len());
    if offset > 0
        && let Err(error) = file.seek(SeekFrom::Start(offset))
    {
        return send_fs_error(writer, request_id, error.to_string());
    }
    let mut data = Vec::new();
    if let Err(error) = file.take(limit.saturating_add(1)).read_to_end(&mut data) {
        return send_fs_error(writer, request_id, error.to_string());
    }
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let truncated = data.len() > limit_usize;
    if truncated {
        data.truncate(limit_usize);
    }
    let sha256 = if offset == 0 && !truncated {
        Some(sha256_hex(&data))
    } else {
        None
    };
    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::FileData {
                data,
                truncated,
                total_size_bytes,
                sha256,
            },
        ),
    )
}

fn handle_write_file<W: Write>(
    request_id: u64,
    raw_path: &str,
    data: &[u8],
    mode: Option<u32>,
    create_parents: bool,
    expected_sha256: Option<&str>,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    if let Some(raw_expected) = expected_sha256 {
        let trimmed = raw_expected.trim();
        let expected = trimmed
            .strip_prefix("sha256:")
            .or_else(|| trimmed.strip_prefix("SHA256:"))
            .unwrap_or(trimmed);
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return send_fs_error(
                writer,
                request_id,
                format!("invalid expected_sha256 digest: {raw_expected:?}"),
            );
        }
        let expected_lower = expected.to_ascii_lowercase();
        let actual = match File::open(path) {
            Ok(file) => match hash_reader_sha256(file) {
                Ok(digest) => Some(digest),
                Err(error) => return send_fs_error(writer, request_id, error.to_string()),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return send_fs_error(writer, request_id, error.to_string()),
        };
        if actual.as_deref() != Some(expected_lower.as_str()) {
            return write_and_flush(
                writer,
                &Frame::new(
                    request_id,
                    Payload::Error {
                        code: "cas_conflict".to_owned(),
                        message: format!(
                            "CAS digest mismatch for {raw_path}: expected sha256={expected_lower}, actual={}",
                            actual.as_deref().unwrap_or("<missing>")
                        ),
                    },
                ),
            );
        }
    }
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

fn copy_exact_buffered<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    total_bytes: u64,
) -> io::Result<u64> {
    const RAW_IO_BUF_BYTES: usize = 262_144;
    let mut buf = vec![0_u8; RAW_IO_BUF_BYTES];
    let mut copied = 0_u64;
    while copied != total_bytes {
        let remaining = total_bytes - copied;
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        copied += u64::try_from(n).unwrap_or(0);
    }
    Ok(copied)
}

fn send_range_not_satisfiable<W: Write>(
    writer: &mut W,
    request_id: u64,
    file_size: u64,
) -> io::Result<()> {
    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::Error {
                code: "range_not_satisfiable".to_owned(),
                message: format!("bytes */{file_size}"),
            },
        ),
    )
}

fn handle_raw_file_download<W: Write>(
    request_id: u64,
    raw_path: &str,
    max_bytes: Option<u64>,
    offset: Option<u64>,
    length: Option<u64>,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    let limit = max_bytes
        .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
        .min(DEFAULT_MAX_ARCHIVE_BYTES);
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    if !meta.is_file() {
        return send_fs_error(
            writer,
            request_id,
            format!("path {} is not a regular file", path.display()),
        );
    }
    let file_size = meta.len();
    let bytes = if offset.is_some() || length.is_some() {
        let start = offset.unwrap_or(0);
        if start >= file_size {
            return send_range_not_satisfiable(writer, request_id, file_size);
        }
        let avail = file_size - start;
        let send_bytes = length.map_or(avail, |len| len.min(avail));
        if send_bytes == 0 {
            return send_range_not_satisfiable(writer, request_id, file_size);
        }
        if send_bytes > limit {
            return send_fs_error(
                writer,
                request_id,
                format!(
                    "requested range size {send_bytes} exceeds maximum allowed size of {limit} bytes"
                ),
            );
        }
        if let Err(error) = file.seek(io::SeekFrom::Start(start)) {
            return send_fs_error(writer, request_id, error.to_string());
        }
        send_bytes
    } else {
        if file_size > limit {
            return send_fs_error(
                writer,
                request_id,
                format!("file size {file_size} exceeds maximum allowed size of {limit} bytes"),
            );
        }
        file_size
    };
    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::RawFileReady {
                bytes,
                total_bytes: Some(file_size),
            },
        ),
    )?;
    let copied = copy_exact_buffered(&mut file, writer, bytes)?;
    if copied != bytes {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("file truncated during raw download: expected {bytes}, copied {copied}"),
        ));
    }
    writer.flush()
}

fn handle_raw_file_upload<R: Read, W: Write>(
    request_id: u64,
    raw_path: &str,
    bytes: u64,
    mode: Option<u32>,
    create_parents: bool,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    handle_raw_file_upload_with_limit(
        request_id,
        raw_path,
        bytes,
        mode,
        create_parents,
        DEFAULT_MAX_ARCHIVE_BYTES,
        reader,
        writer,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_raw_file_upload_with_limit<R: Read, W: Write>(
    request_id: u64,
    raw_path: &str,
    bytes: u64,
    mode: Option<u32>,
    create_parents: bool,
    max_bytes: u64,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    if bytes > max_bytes {
        return send_fs_error(
            writer,
            request_id,
            format!("raw upload size {bytes} exceeds maximum allowed size of {max_bytes} bytes"),
        );
    }
    if path.file_name().is_none() {
        return send_fs_error(writer, request_id, "path must refer to a file");
    }
    let Some(parent) = path.parent() else {
        return send_fs_error(writer, request_id, "path must have a parent directory");
    };
    if create_parents
        && !parent.as_os_str().is_empty()
        && let Err(error) = fs::create_dir_all(parent)
    {
        return send_fs_error(writer, request_id, error.to_string());
    }
    let tmp_path = parent.join(format!(
        ".mabox-raw-{}-{request_id}.tmp",
        std::process::id()
    ));
    let mut tmp_file = match File::create(&tmp_path) {
        Ok(file) => file,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let copy_res = copy_exact_buffered(reader, &mut tmp_file, bytes);
    drop(tmp_file);
    let copied = match copy_res {
        Ok(n) => n,
        Err(error) => {
            let _ = fs::remove_file(&tmp_path);
            return send_fs_error(writer, request_id, error.to_string());
        }
    };
    if copied != bytes {
        let _ = fs::remove_file(&tmp_path);
        return send_fs_error(
            writer,
            request_id,
            format!("truncated raw upload: expected {bytes} bytes, received {copied}"),
        );
    }
    #[cfg(unix)]
    if let Some(mode) = mode
        && let Err(error) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))
    {
        let _ = fs::remove_file(&tmp_path);
        return send_fs_error(writer, request_id, error.to_string());
    }
    #[cfg(not(unix))]
    let _ = mode;

    if let Err(error) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return send_fs_error(writer, request_id, error.to_string());
    }
    write_and_flush(
        writer,
        &Frame::new(request_id, Payload::FileWritten { bytes }),
    )
}

fn handle_remove_path<W: Write>(
    request_id: u64,
    raw_path: &str,
    recursive: bool,
    writer: &mut W,
) -> io::Result<()> {
    let path = match validate_fs_path(raw_path) {
        Ok(path) => path,
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    if !path
        .components()
        .any(|component| matches!(component, Component::Normal(_)))
    {
        return send_fs_error(writer, request_id, "refusing to remove filesystem root");
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if recursive {
                return write_and_flush(
                    writer,
                    &Frame::new(request_id, Payload::PathRemoved { removed: false }),
                );
            }
            return send_fs_error(writer, request_id, error.to_string());
        }
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let remove_res = if meta.is_dir() {
        if recursive {
            fs::remove_dir_all(path)
        } else {
            fs::remove_dir(path)
        }
    } else {
        fs::remove_file(path)
    };
    match remove_res {
        Ok(()) => write_and_flush(
            writer,
            &Frame::new(request_id, Payload::PathRemoved { removed: true }),
        ),
        Err(error) => send_fs_error(writer, request_id, error.to_string()),
    }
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

#[allow(clippy::too_many_arguments)]
fn handle_walk_glob<W: Write>(
    request_id: u64,
    raw_path: &str,
    glob: Option<&str>,
    max_entries: Option<usize>,
    max_depth: Option<usize>,
    max_duration_ms: Option<u64>,
    writer: &mut W,
) -> io::Result<()> {
    let root = match validate_fs_path(raw_path) {
        Ok(path) => path.to_path_buf(),
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    let root_meta = match fs::symlink_metadata(&root) {
        Ok(meta) => meta,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };
    let max_entries = max_entries.unwrap_or(1_000).min(10_000);
    let max_depth = max_depth.unwrap_or(32).min(64);
    let deadline =
        Instant::now() + Duration::from_millis(max_duration_ms.unwrap_or(2_000).clamp(1, 10_000));
    let glob_pat = glob.map(str::trim).filter(|p| !p.is_empty());

    let mut entries = Vec::new();
    let mut truncated = false;
    if !root_meta.is_dir() {
        let full = root.to_string_lossy().into_owned();
        let name = root.file_name().map_or("/", |n| n.to_str().unwrap_or(""));
        if glob_pat.is_none_or(|pat| guest_glob_matches_path(pat, name, &full)) {
            if max_entries == 0 {
                truncated = true;
            } else {
                entries.push(WalkEntry {
                    path: full,
                    is_dir: false,
                    is_file: root_meta.is_file(),
                    size_bytes: root_meta.len(),
                    mode: metadata_mode(&root_meta),
                });
            }
        }
        return write_and_flush(
            writer,
            &Frame::new(request_id, Payload::WalkEntries { entries, truncated }),
        );
    }

    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root, String::new(), 0)];
    while let Some((dir, rel_prefix, depth)) = stack.pop() {
        if Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<(String, PathBuf)> = read_dir
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (name, child_path) in children {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let full = child_path.to_string_lossy().into_owned();
            if glob_pat.is_none_or(|pat| guest_glob_matches_path(pat, &rel, &full)) {
                if entries.len() >= max_entries {
                    truncated = true;
                    break;
                }
                entries.push(WalkEntry {
                    path: full,
                    is_dir: meta.is_dir(),
                    is_file: meta.is_file(),
                    size_bytes: if meta.is_file() { meta.len() } else { 0 },
                    mode: metadata_mode(&meta),
                });
            }
            if meta.is_dir() {
                if depth < max_depth {
                    subdirs.push((child_path, rel, depth + 1));
                } else {
                    truncated = true;
                }
            }
        }
        if truncated && entries.len() >= max_entries {
            break;
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    write_and_flush(
        writer,
        &Frame::new(request_id, Payload::WalkEntries { entries, truncated }),
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_grep<W: Write>(
    request_id: u64,
    raw_path: &str,
    pattern: &str,
    case_insensitive: bool,
    glob: Option<&str>,
    max_matches: Option<usize>,
    max_output_bytes: Option<usize>,
    max_file_bytes: Option<u64>,
    max_depth: Option<usize>,
    max_duration_ms: Option<u64>,
    writer: &mut W,
) -> io::Result<()> {
    if pattern.is_empty() {
        return send_fs_error(writer, request_id, "grep pattern must not be empty");
    }
    let root = match validate_fs_path(raw_path) {
        Ok(path) => path.to_path_buf(),
        Err(message) => return send_fs_error(writer, request_id, message),
    };
    let root_meta = match fs::symlink_metadata(&root) {
        Ok(meta) => meta,
        Err(error) => return send_fs_error(writer, request_id, error.to_string()),
    };

    let max_matches = max_matches.unwrap_or(200).min(2_000);
    let max_output_bytes = max_output_bytes.unwrap_or(256 * 1024).min(1024 * 1024);
    let max_file_bytes = max_file_bytes
        .unwrap_or(2 * 1024 * 1024)
        .min(8 * 1024 * 1024);
    let max_depth = max_depth.unwrap_or(32).min(64);
    let deadline =
        Instant::now() + Duration::from_millis(max_duration_ms.unwrap_or(3_000).clamp(1, 10_000));
    let glob_pat = glob.map(str::trim).filter(|p| !p.is_empty());
    let needle_lower = if case_insensitive {
        pattern.to_lowercase()
    } else {
        String::new()
    };

    let mut matches = Vec::new();
    let mut files_searched = 0_u64;
    let mut output_bytes = 0_usize;
    let mut truncated = false;

    let scan_one = |file_path: &Path,
                    matches: &mut Vec<GrepMatch>,
                    files_searched: &mut u64,
                    output_bytes: &mut usize,
                    truncated: &mut bool| {
        let Ok(meta) = fs::symlink_metadata(file_path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }
        if meta.len() > max_file_bytes {
            *truncated = true;
            return;
        }
        let Ok(file) = File::open(file_path) else {
            return;
        };
        let mut data = Vec::new();
        if file.take(max_file_bytes).read_to_end(&mut data).is_err() {
            return;
        }
        let probe_len = data.len().min(8192);
        if data[..probe_len].contains(&0) {
            return;
        }
        *files_searched = files_searched.saturating_add(1);
        let full = file_path.to_string_lossy().into_owned();
        let text = String::from_utf8_lossy(&data);
        for (idx, raw_line) in text.lines().enumerate() {
            if Instant::now() >= deadline {
                *truncated = true;
                break;
            }
            let hit = if case_insensitive {
                raw_line.to_lowercase().contains(&needle_lower)
            } else {
                raw_line.contains(pattern)
            };
            if !hit {
                continue;
            }
            if matches.len() >= max_matches {
                *truncated = true;
                break;
            }
            let overhead = full.len().saturating_add(16);
            let rem = max_output_bytes.saturating_sub(*output_bytes);
            if rem <= overhead {
                *truncated = true;
                break;
            }
            let max_line = rem.saturating_sub(overhead);
            let mut end = raw_line.len().min(max_line);
            while end > 0 && !raw_line.is_char_boundary(end) {
                end -= 1;
            }
            let line = raw_line[..end].to_owned();
            let line_truncated = line.len() < raw_line.len();
            *output_bytes = output_bytes
                .saturating_add(overhead)
                .saturating_add(line.len());
            matches.push(GrepMatch {
                path: full.clone(),
                line_number: u64::try_from(idx + 1).unwrap_or(u64::MAX),
                line,
            });
            if line_truncated || *output_bytes >= max_output_bytes {
                *truncated = true;
                break;
            }
        }
    };

    if !root_meta.is_dir() {
        scan_one(
            &root,
            &mut matches,
            &mut files_searched,
            &mut output_bytes,
            &mut truncated,
        );
        return write_and_flush(
            writer,
            &Frame::new(
                request_id,
                Payload::GrepMatches {
                    matches,
                    files_searched,
                    truncated,
                },
            ),
        );
    }

    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root, String::new(), 0)];
    'walk: while let Some((dir, rel_prefix, depth)) = stack.pop() {
        if Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<(String, PathBuf)> = read_dir
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (name, child_path) in children {
            if Instant::now() >= deadline {
                truncated = true;
                break 'walk;
            }
            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            if meta.is_dir() {
                if depth < max_depth {
                    subdirs.push((child_path, rel, depth + 1));
                } else {
                    truncated = true;
                }
                continue;
            }
            let full = child_path.to_string_lossy().into_owned();
            if glob_pat.is_some_and(|pat| !guest_glob_matches_path(pat, &rel, &full)) {
                continue;
            }
            scan_one(
                &child_path,
                &mut matches,
                &mut files_searched,
                &mut output_bytes,
                &mut truncated,
            );
            if matches.len() >= max_matches
                || output_bytes >= max_output_bytes
                || Instant::now() >= deadline
            {
                truncated = true;
                break 'walk;
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    write_and_flush(
        writer,
        &Frame::new(
            request_id,
            Payload::GrepMatches {
                matches,
                files_searched,
                truncated,
            },
        ),
    )
}

fn guest_glob_matches_path(pattern: &str, rel: &str, full: &str) -> bool {
    if pattern.starts_with('/') {
        return guest_glob_matches(pattern, full);
    }
    if pattern.contains('/') {
        return guest_glob_matches(pattern, rel);
    }
    let basename = rel.rsplit('/').next().unwrap_or(rel);
    guest_glob_matches(pattern, basename) || guest_glob_matches(pattern, rel)
}

fn guest_glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    let mut i = 0;
    while i < p.len() {
        let mut next = vec![false; t.len() + 1];
        if p[i] == '*' {
            if i + 1 < p.len() && p[i + 1] == '*' {
                while i + 1 < p.len() && p[i + 1] == '*' {
                    i += 1;
                }
                let with_slash = i + 1 < p.len() && p[i + 1] == '/';
                let mut seen = false;
                for j in 0..=t.len() {
                    if dp[j] {
                        seen = true;
                        next[j] = true;
                    }
                    if seen && (!with_slash || (j > 0 && t[j - 1] == '/')) {
                        next[j] = true;
                    }
                }
                i += if with_slash { 2 } else { 1 };
            } else {
                let mut seen = false;
                for j in 0..=t.len() {
                    if j > 0 && t[j - 1] == '/' {
                        seen = false;
                    }
                    if dp[j] {
                        seen = true;
                    }
                    next[j] = seen;
                }
                i += 1;
            }
        } else if p[i] == '?' {
            for j in 0..t.len() {
                if dp[j] && t[j] != '/' {
                    next[j + 1] = true;
                }
            }
            i += 1;
        } else {
            let expected = p[i];
            for j in 0..t.len() {
                if dp[j] && t[j] == expected {
                    next[j + 1] = true;
                }
            }
            i += 1;
        }
        dp = next;
    }
    dp[t.len()]
}

/// Minimal FIPS 180-4 SHA-256 implementation (`#![forbid(unsafe_code)]`, zero extra deps)
/// for optimistic CAS `WriteFile(expected_sha256)` inside `mabox-guest-agent`.
struct MiniSha256 {
    state: [u32; 8],
    total_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl MiniSha256 {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            total_len: 0,
            buf: [0; 64],
            buf_len: 0,
        }
    }

    #[allow(clippy::many_single_char_names)]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self
            .total_len
            .saturating_add(u64::try_from(input.len()).unwrap_or(0));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            for b in word.to_be_bytes() {
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0x0f)]));
            }
        }
        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = MiniSha256::new();
    h.update(bytes);
    h.finalize_hex()
}

fn hash_reader_sha256<R: Read>(mut reader: R) -> io::Result<String> {
    let mut h = MiniSha256::new();
    let mut buf = [0_u8; 8 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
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
        let res =
            write_binary_archive_chunk(self.writer, CURRENT_VERSION, self.request_id, &self.buf);
        self.buf.clear();
        res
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
            if take == 0 {
                return Err(io::Error::other("archive chunk buffer failed to drain"));
            }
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

fn is_protected_oci_guest_rel_path(rel: &Path) -> bool {
    let mut parts = rel.components().filter_map(|c| match c {
        Component::Normal(p) => p.to_str(),
        _ => None,
    });
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("proc" | "sys" | "dev" | "run"), None, _)
            | (Some("sbin"), Some("mabox-init"), None)
            | (Some("etc"), Some("mabox"), Some("image-config.json"))
    )
}

fn remove_existing_oci_target(path: &Path) -> io::Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn apply_oci_uid_gid(path: &Path, uid: Option<u32>, gid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        if uid.is_some() || gid.is_some() {
            std::os::unix::fs::lchown(path, uid, gid).is_ok()
        } else {
            false
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, uid, gid);
        false
    }
}

#[allow(clippy::too_many_lines)]
fn extract_oci_layer_stream<R: Read>(reader: &mut R, dest_dir: &Path) -> Result<u64, String> {
    let mut archive = tar::Archive::new(reader);
    let mut entries_applied = 0_u64;
    let mut created_in_layer: HashSet<PathBuf> = HashSet::new();
    let entries = archive.entries().map_err(|e| e.to_string())?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        let entry_path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let rel = sanitize_archive_rel_path(&entry_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        let file_name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // 1. Opaque directory whiteout (`.wh..wh..opq`): delete lower-layer
        //    entries while preserving items already created in this layer and
        //    never removing protected runtime paths.
        if file_name == OCI_OPAQUE_MARKER {
            let parent_abs = dest_dir.join(parent_rel);
            if parent_abs.is_dir() {
                let read_dir = fs::read_dir(&parent_abs).map_err(|e| e.to_string())?;
                for child_res in read_dir {
                    let child = child_res.map_err(|e| e.to_string())?;
                    let child_rel = parent_rel.join(child.file_name());
                    if created_in_layer.contains(&child_rel)
                        || is_protected_oci_guest_rel_path(&child_rel)
                    {
                        continue;
                    }
                    remove_existing_oci_target(&child.path()).map_err(|e| e.to_string())?;
                    entries_applied = entries_applied.saturating_add(1);
                }
            }
            continue;
        }

        // 2. Single-entry whiteout (`.wh.<name>`).
        if let Some(deleted_name) = file_name.strip_prefix(OCI_WHITEOUT_PREFIX) {
            if deleted_name.is_empty() || deleted_name == "." || deleted_name == ".." {
                continue;
            }
            let deleted_rel = parent_rel.join(deleted_name);
            if !is_protected_oci_guest_rel_path(&deleted_rel) {
                remove_existing_oci_target(&dest_dir.join(&deleted_rel))
                    .map_err(|e| e.to_string())?;
                entries_applied = entries_applied.saturating_add(1);
            }
            continue;
        }

        if is_protected_oci_guest_rel_path(&rel) {
            continue;
        }

        let target = dest_dir.join(&rel);
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();
        let uid = entry
            .header()
            .uid()
            .ok()
            .and_then(|u| u32::try_from(u).ok());
        let gid = entry
            .header()
            .gid()
            .ok()
            .and_then(|g| u32::try_from(g).ok());

        if entry_type.is_dir() {
            if let Ok(meta) = fs::symlink_metadata(&target)
                && !meta.file_type().is_dir()
            {
                fs::remove_file(&target).map_err(|e| e.to_string())?;
            }
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if let Some(m) = mode {
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(m & 0o7777));
            }
            apply_oci_uid_gid(&target, uid, gid);
        } else if entry_type.is_symlink() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            remove_existing_oci_target(&target).map_err(|e| e.to_string())?;
            let link_target = entry
                .link_name()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("symlink entry {:?} missing link target", rel.display()))?
                .into_owned();
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &target).map_err(|e| e.to_string())?;
                apply_oci_uid_gid(&target, uid, gid);
            }
            #[cfg(not(unix))]
            let _ = link_target;
        } else if entry_type.is_hard_link() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            remove_existing_oci_target(&target).map_err(|e| e.to_string())?;
            let raw_link = entry
                .link_name()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("hardlink entry {:?} missing link target", rel.display()))?
                .into_owned();
            let clean_link = sanitize_archive_rel_path(&raw_link)?;
            let link_src = dest_dir.join(&clean_link);
            fs::hard_link(&link_src, &target).map_err(|e| e.to_string())?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            remove_existing_oci_target(&target).map_err(|e| e.to_string())?;
            let mut dst = File::create(&target).map_err(|e| e.to_string())?;
            io::copy(&mut entry, &mut dst).map_err(|e| e.to_string())?;
            drop(dst);
            #[cfg(unix)]
            if let Some(m) = mode {
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(m & 0o7777));
            }
            apply_oci_uid_gid(&target, uid, gid);
        } else {
            continue;
        }

        created_in_layer.insert(rel);
        entries_applied = entries_applied.saturating_add(1);
    }

    // Flush dirty ext4 data and journal blocks inside the guest kernel before
    // returning `ArchiveFinished` so host-side `live_disk_snapshot` observes a
    // clean, complete rootfs delta even on distroless/scratch images lacking
    // `/bin/sh` or `/bin/sync` (#97).
    #[cfg(target_os = "linux")]
    nix::unistd::sync();

    Ok(entries_applied)
}

fn handle_archive_upload<R: Read, W: Write>(
    request_id: u64,
    raw_dest_dir: &str,
    create_parents: bool,
    max_bytes: Option<u64>,
    oci_layer: bool,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    let cap = if oci_layer {
        MAX_OCI_LAYER_ARCHIVE_BYTES
    } else {
        DEFAULT_MAX_ARCHIVE_BYTES
    };
    let limit = max_bytes.unwrap_or(cap).min(cap);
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

    let extract_res = if oci_layer {
        extract_oci_layer_stream(&mut chunk_reader, &dest_dir)
    } else {
        (|| -> Result<u64, String> {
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
        })()
    };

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
        assert_eq!(
            frames[2].payload,
            Payload::ExecFinished {
                exit_code: 0,
                oom_killed: false
            }
        );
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
            Payload::ExecFinished {
                exit_code: 0,
                oom_killed: false
            }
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
            Payload::ExecFinished {
                exit_code: 0,
                oom_killed: false
            }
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
                    expected_sha256: None,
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
                    offset: None,
                },
            ),
        );
        assert!(matches!(
            &read_exact[0].payload,
            Payload::FileData {
                data,
                truncated: false,
                total_size_bytes: Some(10),
                sha256: Some(_),
            } if data == b"0123456789"
        ));

        // ReadFile truncated.
        let read_trunc = serve_frames(
            &agent,
            &Frame::new(
                34,
                Payload::ReadFile {
                    path: nested_str,
                    max_bytes: Some(4),
                    offset: None,
                },
            ),
        );
        assert_eq!(
            read_trunc[0].payload,
            Payload::FileData {
                data: b"0123".to_vec(),
                truncated: true,
                total_size_bytes: Some(10),
                sha256: None,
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
                    offset: None,
                },
            ),
        );
        match &read_big[0].payload {
            Payload::FileData {
                data, truncated, ..
            } => {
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
                        offset: None,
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
                Payload::ExecFinished {
                    exit_code: code, ..
                } => {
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
                    expected_sha256: None,
                },
            ),
            Frame::new(
                3,
                Payload::ReadFile {
                    path: target_str,
                    max_bytes: None,
                    offset: None,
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
                && matches!(
                    &f.payload,
                    Payload::FileData {
                        data,
                        truncated: false,
                        ..
                    } if data == b"pooled-vsock"
                )
        }));
        assert!(frames.iter().any(|f| {
            f.request_id == 4
                && f.payload
                    == Payload::ExecFinished {
                        exit_code: 0,
                        oom_killed: false,
                    }
        }));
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
            Payload::ExecFinished {
                exit_code,
                oom_killed: false,
            } if exit_code != 0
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
        let big_payload: Vec<u8> = (0..(super::ARCHIVE_CHUNK_BYTES + 32_768))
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
                    max_bytes: Some((super::ARCHIVE_CHUNK_BYTES as u64) * 2),
                    oci_layer: false,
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
                    max_bytes: Some((super::ARCHIVE_CHUNK_BYTES as u64) * 2),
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
                    oci_layer: false,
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn streaming_oci_layer_upload_applies_whiteouts_opaque_dirs_symlinks_hardlinks_and_protects_init()
     {
        use std::path::Path;

        assert!(super::is_protected_oci_guest_rel_path(Path::new("proc")));
        assert!(super::is_protected_oci_guest_rel_path(Path::new("sys")));
        assert!(super::is_protected_oci_guest_rel_path(Path::new("dev")));
        assert!(super::is_protected_oci_guest_rel_path(Path::new("run")));
        assert!(super::is_protected_oci_guest_rel_path(Path::new(
            "sbin/mabox-init"
        )));
        assert!(super::is_protected_oci_guest_rel_path(Path::new(
            "etc/mabox/image-config.json"
        )));
        assert!(!super::is_protected_oci_guest_rel_path(Path::new(
            "app/hello.txt"
        )));

        let root_dir = TempDir::new("oci-layer-stream");
        let root = &root_dir.path;
        fs::create_dir_all(root.join("app/old_dir")).expect("mkdir old_dir");
        fs::create_dir_all(root.join("etc/mabox")).expect("mkdir etc/mabox");
        fs::create_dir_all(root.join("sbin")).expect("mkdir sbin");
        fs::create_dir_all(root.join("opt/cache")).expect("mkdir opt/cache");
        fs::write(root.join("app/keep.txt"), b"keep").expect("write keep");
        fs::write(root.join("app/remove_me.txt"), b"gone").expect("write remove_me");
        fs::write(root.join("app/file_becomes_dir"), b"was-file").expect("write file_becomes_dir");
        fs::write(root.join("app/old_dir/nested.txt"), b"nested").expect("write nested");
        fs::write(root.join("opt/cache/stale.bin"), b"stale").expect("write stale");
        fs::write(root.join("sbin/mabox-init"), b"protected-init").expect("write init");
        fs::write(root.join("etc/mabox/image-config.json"), b"{}").expect("write img cfg");

        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            for wh in [
                "app/.wh.remove_me.txt",
                "app/.wh.old_dir",
                "sbin/.wh.mabox-init",
                "app/.wh.",
                "app/.wh..",
                "app/.wh...",
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(0);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, wh, &b""[..]).expect("append wh");
            }
            let mut h_fresh = tar::Header::new_gnu();
            h_fresh.set_size(5);
            h_fresh.set_mode(0o644);
            h_fresh.set_cksum();
            b.append_data(&mut h_fresh, "opt/cache/fresh.bin", &b"fresh"[..])
                .expect("append fresh");
            let mut h_opq = tar::Header::new_gnu();
            h_opq.set_size(0);
            h_opq.set_mode(0o644);
            h_opq.set_cksum();
            b.append_data(&mut h_opq, "opt/cache/.wh..wh..opq", &b""[..])
                .expect("append opq");

            let mut h_dir = tar::Header::new_gnu();
            h_dir.set_entry_type(tar::EntryType::Directory);
            h_dir.set_size(0);
            h_dir.set_mode(0o755);
            h_dir.set_cksum();
            b.append_data(&mut h_dir, "app/file_becomes_dir", &b""[..])
                .expect("append dir replacing file");

            let mut h_new = tar::Header::new_gnu();
            h_new.set_size(7);
            h_new.set_mode(0o755);
            h_new.set_cksum();
            b.append_data(&mut h_new, "app/new.sh", &b"#!/bin\n"[..])
                .expect("append new.sh");

            let mut h_hl = tar::Header::new_gnu();
            h_hl.set_entry_type(tar::EntryType::Link);
            h_hl.set_size(0);
            h_hl.set_cksum();
            b.append_link(&mut h_hl, "app/new_hardlink.sh", "app/new.sh")
                .expect("append hardlink");

            let mut symlink_hdr = tar::Header::new_gnu();
            symlink_hdr.set_entry_type(tar::EntryType::Symlink);
            symlink_hdr.set_size(0);
            symlink_hdr.set_cksum();
            b.append_link(&mut symlink_hdr, "app/abs_link", "/usr/bin/python3")
                .expect("append symlink");

            let mut h_init = tar::Header::new_gnu();
            h_init.set_size(4);
            h_init.set_mode(0o755);
            h_init.set_cksum();
            b.append_data(&mut h_init, "sbin/mabox-init", &b"evil"[..])
                .expect("append init");

            b.finish().expect("finish tar");
        }

        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &Frame::new(
                301,
                Payload::ArchiveUploadStart {
                    dest_dir: root.display().to_string(),
                    create_parents: false,
                    max_bytes: None,
                    oci_layer: true,
                },
            ),
        )
        .expect("start");
        write_frame(
            &mut wire,
            &Frame::new(301, Payload::ArchiveChunk { data: tar_bytes }),
        )
        .expect("chunk");
        write_frame(&mut wire, &Frame::new(301, Payload::ArchiveUploadEnd)).expect("end");

        let agent = GuestAgent::default();
        let mut out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(wire), &mut out)
            .expect("oci layer upload succeeds");
        let frames = decode_all_frames(out);
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            frames[0].payload,
            Payload::ArchiveFinished { entries, .. } if entries >= 7
        ));

        assert_eq!(fs::read(root.join("app/keep.txt")).unwrap(), b"keep");
        assert!(!root.join("app/remove_me.txt").exists());
        assert!(!root.join("app/old_dir").exists());
        assert!(root.join("app/file_becomes_dir").is_dir());
        assert!(!root.join("opt/cache/stale.bin").exists());
        assert_eq!(
            fs::read(root.join("opt/cache/fresh.bin")).unwrap(),
            b"fresh"
        );
        assert_eq!(fs::read(root.join("app/new.sh")).unwrap(), b"#!/bin\n");
        assert_eq!(super::MAX_OCI_LAYER_ARCHIVE_BYTES, 4_294_967_296);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let dir_mode = fs::metadata(root.join("app/file_becomes_dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(dir_mode, 0o755);
            let file_meta = fs::metadata(root.join("app/new.sh")).unwrap();
            assert_eq!(file_meta.permissions().mode() & 0o7777, 0o755);
            let uid = file_meta.uid();
            let gid = file_meta.gid();
            assert!(super::apply_oci_uid_gid(
                &root.join("app/new.sh"),
                Some(uid),
                None
            ));
            assert!(super::apply_oci_uid_gid(
                &root.join("app/new.sh"),
                None,
                Some(gid)
            ));
            assert!(!super::apply_oci_uid_gid(
                &root.join("app/new.sh"),
                None,
                None
            ));
        }

        // Non-OCI archive upload must still reject both absolute and `..` symlinks/hardlinks.
        for (link_name, link_target, is_hard) in [
            ("abs_sym", "/etc/passwd", false),
            ("rel_escape", "../outside.txt", false),
            ("abs_hl", "/etc/passwd", true),
        ] {
            let mut bad_tar = Vec::new();
            {
                let mut b = tar::Builder::new(&mut bad_tar);
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(if is_hard {
                    tar::EntryType::Link
                } else {
                    tar::EntryType::Symlink
                });
                h.set_size(0);
                h.set_cksum();
                b.append_link(&mut h, link_name, link_target).unwrap();
                b.finish().unwrap();
            }
            let mut bad_wire = Vec::new();
            write_frame(
                &mut bad_wire,
                &Frame::new(
                    302,
                    Payload::ArchiveUploadStart {
                        dest_dir: root.display().to_string(),
                        create_parents: false,
                        max_bytes: None,
                        oci_layer: false,
                    },
                ),
            )
            .unwrap();
            write_frame(
                &mut bad_wire,
                &Frame::new(302, Payload::ArchiveChunk { data: bad_tar }),
            )
            .unwrap();
            write_frame(&mut bad_wire, &Frame::new(302, Payload::ArchiveUploadEnd)).unwrap();
            let mut bad_out = Vec::new();
            agent
                .serve_connection(&mut Cursor::new(bad_wire), &mut bad_out)
                .unwrap();
            let bad_frames = decode_all_frames(bad_out);
            assert!(
                matches!(
                    bad_frames.first().map(|f| &f.payload),
                    Some(Payload::Error { code, .. }) if code == "archive_error"
                ),
                "expected archive_error for {link_name} -> {link_target}, got {bad_frames:?}"
            );
        }
        assert_eq!(
            fs::read(root.join("app/new_hardlink.sh")).unwrap(),
            b"#!/bin\n"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(root.join("app/abs_link")).unwrap(),
            PathBuf::from("/usr/bin/python3")
        );
        assert_eq!(
            fs::read(root.join("sbin/mabox-init")).unwrap(),
            b"protected-init"
        );
        assert_eq!(
            fs::read(root.join("etc/mabox/image-config.json")).unwrap(),
            b"{}"
        );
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
            svc.process.begin_start().unwrap();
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
                Payload::ExecFinished {
                    exit_code: 0,
                    oom_killed: false,
                } => saw_finished = true,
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
        client_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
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
                Payload::ExecFinished {
                    exit_code,
                    oom_killed: false,
                } => {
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

    #[cfg(unix)]
    #[test]
    fn exec_oom_killed_distinguishes_unrequested_sigkill_from_operator_signal() {
        let agent = GuestAgent::default();

        // 1) Unrequested SIGKILL (simulating kernel OOM killer) -> exit_code 137, oom_killed == true.
        let oom_frames = serve_frames(
            &agent,
            &Frame::new(
                801,
                Payload::Exec {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "kill -9 $$".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                    exec_id: Some("oom-sim".to_owned()),
                },
            ),
        );
        assert_eq!(
            oom_frames.last().expect("finished").payload,
            Payload::ExecFinished {
                exit_code: 137,
                oom_killed: true,
            }
        );

        // 2) Operator-requested SignalExec(SIGKILL) -> exit_code 137, oom_killed == false!
        let agent_bg = agent.clone();
        let handle = std::thread::spawn(move || {
            serve_frames(
                &agent_bg,
                &Frame::new(
                    802,
                    Payload::Exec {
                        program: "/bin/sh".to_owned(),
                        args: vec!["-c".to_owned(), "sleep 10".to_owned()],
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: Some(15_000),
                        exec_id: Some("op-sigkill".to_owned()),
                    },
                ),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let list = serve_frames(&agent, &Frame::new(803, Payload::ListProcesses));
            if let Payload::ProcessList { processes } = &list[0].payload
                && processes
                    .iter()
                    .any(|p| p.exec_id.as_deref() == Some("op-sigkill"))
            {
                break;
            }
            assert!(Instant::now() < deadline, "exec never registered");
            std::thread::sleep(Duration::from_millis(15));
        }
        let sig = serve_frames(
            &agent,
            &Frame::new(
                804,
                Payload::SignalExec {
                    target_request_id: None,
                    exec_id: Some("op-sigkill".to_owned()),
                    signal: crate::ExecSignal::Kill,
                },
            ),
        );
        assert!(matches!(
            sig[0].payload,
            Payload::ExecSignaled {
                delivered: true,
                ..
            }
        ));
        let killed_frames = handle.join().expect("join");
        assert_eq!(
            killed_frames.last().expect("finished").payload,
            Payload::ExecFinished {
                exit_code: 137,
                oom_killed: false,
            }
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn guest_fs_range_read_cas_write_walk_and_grep() {
        let dir = TempDir::new("stage-c-fs");
        let file_a = dir.path.join("src/main.rs");
        let file_a_str = file_a.to_string_lossy().into_owned();
        let agent = GuestAgent::default();

        // Write initial file.
        let w1 = serve_frames(
            &agent,
            &Frame::new(
                900,
                Payload::WriteFile {
                    path: file_a_str.clone(),
                    data: b"fn alpha() {}\nfn beta() {}\n".to_vec(),
                    mode: Some(0o644),
                    create_parents: true,
                    expected_sha256: None,
                },
            ),
        );
        assert_eq!(w1[0].payload, Payload::FileWritten { bytes: 27 });

        // Range read from offset 14.
        let r_range = serve_frames(
            &agent,
            &Frame::new(
                901,
                Payload::ReadFile {
                    path: file_a_str.clone(),
                    max_bytes: Some(12),
                    offset: Some(14),
                },
            ),
        );
        assert_eq!(
            r_range[0].payload,
            Payload::FileData {
                data: b"fn beta() {}".to_vec(),
                truncated: true,
                total_size_bytes: Some(27),
                sha256: None,
            }
        );

        // Full read returns exact SHA-256 matching FIPS 180-4; CAS mismatch fails with cas_conflict.
        let r_full = serve_frames(
            &agent,
            &Frame::new(
                902,
                Payload::ReadFile {
                    path: file_a_str.clone(),
                    max_bytes: None,
                    offset: None,
                },
            ),
        );
        let digest = match &r_full[0].payload {
            Payload::FileData {
                sha256: Some(d), ..
            } => d.clone(),
            other => panic!("expected sha256, got {other:?}"),
        };
        let conflict = serve_frames(
            &agent,
            &Frame::new(
                903,
                Payload::WriteFile {
                    path: file_a_str.clone(),
                    data: b"nope".to_vec(),
                    mode: None,
                    create_parents: false,
                    expected_sha256: Some("f".repeat(64)),
                },
            ),
        );
        assert!(matches!(
            &conflict[0].payload,
            Payload::Error { code, .. } if code == "cas_conflict"
        ));
        let cas_ok = serve_frames(
            &agent,
            &Frame::new(
                904,
                Payload::WriteFile {
                    path: file_a_str,
                    data: b"fn alpha_v2() {}\n".to_vec(),
                    mode: None,
                    create_parents: false,
                    expected_sha256: Some(digest),
                },
            ),
        );
        assert_eq!(cas_ok[0].payload, Payload::FileWritten { bytes: 17 });

        // WalkGlob & Grep.
        let root_str = dir.path.to_string_lossy().into_owned();
        let walked = serve_frames(
            &agent,
            &Frame::new(
                905,
                Payload::WalkGlob {
                    path: root_str.clone(),
                    glob: Some("*.rs".to_owned()),
                    max_entries: Some(10),
                    max_depth: Some(4),
                    max_duration_ms: Some(1_000),
                },
            ),
        );
        assert!(matches!(
            &walked[0].payload,
            Payload::WalkEntries { entries, truncated: false } if entries.len() == 1
        ));

        let grepped = serve_frames(
            &agent,
            &Frame::new(
                906,
                Payload::Grep {
                    path: root_str,
                    pattern: "alpha_v2".to_owned(),
                    case_insensitive: false,
                    glob: Some("*.rs".to_owned()),
                    max_matches: Some(10),
                    max_output_bytes: Some(4096),
                    max_file_bytes: Some(1024 * 1024),
                    max_depth: Some(4),
                    max_duration_ms: Some(1_000),
                },
            ),
        );
        assert!(matches!(
            &grepped[0].payload,
            Payload::GrepMatches { matches, files_searched: 1, truncated: false }
                if matches.len() == 1 && matches[0].line_number == 1
        ));
    }

    #[test]
    fn archive_chunk_writer_emits_1mib_frames_and_enforces_limit() {
        assert_eq!(super::MAX_READ_FILE_BYTES, 524_288);
        let mut wire = Vec::new();
        let mut writer = super::ArchiveChunkWriter::new(77, &mut wire, 2 * 1024 * 1024);
        let payload = vec![0xAB_u8; super::ARCHIVE_CHUNK_BYTES + 512 * 1024];
        writer.write_all(&payload).expect("write 1.5 MiB payload");
        writer.flush().expect("flush trailing chunk");
        // Writing past max_bytes fails closed without emitting frames.
        assert!(writer.write_all(&vec![0_u8; 1024 * 1024]).is_err());
        drop(writer);

        let mut cursor = wire.as_slice();
        let mut chunks = Vec::new();
        while let Some(frame) = super::read_frame_opt(&mut cursor).expect("decode archive frame") {
            assert_eq!(frame.request_id, 77);
            match frame.payload {
                Payload::ArchiveChunk { data } => chunks.push(data.len()),
                other => panic!("unexpected payload: {other:?}"),
            }
        }
        assert_eq!(chunks, vec![1_048_576, 512 * 1024]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn raw_file_upload_download_and_remove_path_enforce_boundaries() {
        use std::io::Read;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("raw-fs-ops");
        let agent = GuestAgent::default();

        // 1. Raw upload > 256 KiB (crosses 262_144 RAW_IO_BUF_BYTES boundary) with create_parents & mode.
        let target = dir.path.join("nested/sub/blob.bin");
        let target_str = target.to_string_lossy().into_owned();
        let payload: Vec<u8> = (0_usize..307_200)
            .map(|i| u8::try_from((i * 13) % 251).expect("mod fits u8"))
            .collect();
        let mut up_in = Vec::new();
        write_frame(
            &mut up_in,
            &Frame::new(
                950,
                Payload::RawFileUpload {
                    path: target_str.clone(),
                    bytes: payload.len() as u64,
                    mode: Some(0o640),
                    create_parents: true,
                },
            ),
        )
        .expect("encode upload frame");
        up_in.extend_from_slice(&payload);
        // Trailing bytes past `payload.len()` prove `copy_exact_buffered` stops at exact `total_bytes`.
        up_in.extend_from_slice(b"EXTRA_TRAILING_BYTES");
        let mut up_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(up_in), &mut up_out)
            .expect("serve raw upload");
        let up_frames = decode_all_frames(up_out);
        assert_eq!(up_frames.len(), 1);
        assert_eq!(
            up_frames[0].payload,
            Payload::FileWritten {
                bytes: payload.len() as u64
            }
        );
        assert_eq!(fs::read(&target).expect("read uploaded"), payload);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&target).expect("meta").permissions().mode() & 0o777,
            0o640
        );

        // 2. Raw download at exact max_bytes limit succeeds; limit - 1 fails closed.
        let mut dl_in = Vec::new();
        write_frame(
            &mut dl_in,
            &Frame::new(
                951,
                Payload::RawFileDownload {
                    path: target_str.clone(),
                    max_bytes: Some(payload.len() as u64),
                    offset: None,
                    length: None,
                },
            ),
        )
        .expect("encode download frame");
        // Trailing garbage proves serve_connection breaks cleanly after RawFileDownload.
        dl_in.extend_from_slice(b"TRAILING_GARBAGE_NOT_A_FRAME");
        let mut dl_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(dl_in), &mut dl_out)
            .expect("serve raw download");
        let mut dl_cursor = Cursor::new(dl_out);
        let ready = read_frame(&mut dl_cursor).expect("read RawFileReady");
        assert_eq!(
            ready.payload,
            Payload::RawFileReady {
                bytes: payload.len() as u64,
                total_bytes: Some(payload.len() as u64),
            }
        );
        let mut downloaded = Vec::new();
        dl_cursor
            .read_to_end(&mut downloaded)
            .expect("read raw bytes");
        assert_eq!(downloaded, payload);

        // 2b. Ranged raw downloads: head slice, middle slice (seek > 0), open-ended tail, clamped EOF, and 416 boundaries.
        let run_range_dl =
            |req_id: u64, offset: Option<u64>, length: Option<u64>, max_bytes: Option<u64>| {
                let mut req_buf = Vec::new();
                write_frame(
                    &mut req_buf,
                    &Frame::new(
                        req_id,
                        Payload::RawFileDownload {
                            path: target_str.clone(),
                            max_bytes,
                            offset,
                            length,
                        },
                    ),
                )
                .expect("encode ranged dl");
                let mut resp_buf = Vec::new();
                agent
                    .serve_connection(&mut Cursor::new(req_buf), &mut resp_buf)
                    .expect("serve ranged dl");
                let mut cur = Cursor::new(resp_buf);
                let frame = read_frame(&mut cur).expect("read reply frame");
                let mut body = Vec::new();
                cur.read_to_end(&mut body).expect("read body");
                (frame.payload, body)
            };

        let (head_p, head_body) = run_range_dl(960, Some(0), Some(1024), None);
        assert_eq!(
            head_p,
            Payload::RawFileReady {
                bytes: 1024,
                total_bytes: Some(payload.len() as u64),
            }
        );
        assert_eq!(head_body, &payload[..1024]);

        let (mid_p, mid_body) = run_range_dl(961, Some(123_456), Some(65_536), Some(65_536));
        assert_eq!(
            mid_p,
            Payload::RawFileReady {
                bytes: 65_536,
                total_bytes: Some(payload.len() as u64),
            }
        );
        assert_eq!(mid_body, &payload[123_456..123_456 + 65_536]);

        let tail_start = payload.len() - 777;
        let (tail_p, tail_body) = run_range_dl(962, Some(tail_start as u64), None, None);
        assert_eq!(
            tail_p,
            Payload::RawFileReady {
                bytes: 777,
                total_bytes: Some(payload.len() as u64),
            }
        );
        assert_eq!(tail_body, &payload[tail_start..]);

        let (clamped_p, clamped_body) =
            run_range_dl(963, Some(tail_start as u64), Some(10_000), None);
        assert_eq!(
            clamped_p,
            Payload::RawFileReady {
                bytes: 777,
                total_bytes: Some(payload.len() as u64),
            }
        );
        assert_eq!(clamped_body, &payload[tail_start..]);

        let (eof_p, eof_body) = run_range_dl(964, Some(payload.len() as u64), Some(16), None);
        assert_eq!(
            eof_p,
            Payload::Error {
                code: "range_not_satisfiable".to_owned(),
                message: format!("bytes */{}", payload.len()),
            }
        );
        assert_eq!(eof_body, Vec::<u8>::new());

        let (zero_len_p, _) = run_range_dl(965, Some(0), Some(0), None);
        assert_eq!(
            zero_len_p,
            Payload::Error {
                code: "range_not_satisfiable".to_owned(),
                message: format!("bytes */{}", payload.len()),
            }
        );

        let (over_limit_p, _) = run_range_dl(966, Some(0), Some(100), Some(99));
        assert!(matches!(over_limit_p, Payload::Error { code, .. } if code == "fs_error"));

        let too_small = serve_frames(
            &agent,
            &Frame::new(
                952,
                Payload::RawFileDownload {
                    path: target_str.clone(),
                    max_bytes: Some((payload.len() - 1) as u64),
                    offset: None,
                    length: None,
                },
            ),
        );
        assert!(matches!(&too_small[0].payload, Payload::Error { code, .. } if code == "fs_error"));

        // Downloading a directory fails closed.
        let dir_dl = serve_frames(
            &agent,
            &Frame::new(
                953,
                Payload::RawFileDownload {
                    path: dir.path.to_string_lossy().into_owned(),
                    max_bytes: None,
                    offset: None,
                    length: None,
                },
            ),
        );
        assert!(matches!(&dir_dl[0].payload, Payload::Error { code, .. } if code == "fs_error"));

        // 3. Zero-byte raw upload + zero-byte raw download round-trip (and ranged 416 on empty file).
        let empty_path = dir.path.join("empty.bin");
        let empty_str = empty_path.to_string_lossy().into_owned();
        let empty_up = serve_frames(
            &agent,
            &Frame::new(
                954,
                Payload::RawFileUpload {
                    path: empty_str.clone(),
                    bytes: 0,
                    mode: None,
                    create_parents: false,
                },
            ),
        );
        assert_eq!(empty_up[0].payload, Payload::FileWritten { bytes: 0 });
        let mut empty_dl_in = Vec::new();
        write_frame(
            &mut empty_dl_in,
            &Frame::new(
                955,
                Payload::RawFileDownload {
                    path: empty_str.clone(),
                    max_bytes: None,
                    offset: None,
                    length: None,
                },
            ),
        )
        .expect("encode empty dl");
        let mut empty_dl_out = Vec::new();
        agent
            .serve_stream(Cursor::new(empty_dl_in), &mut empty_dl_out)
            .expect("serve_stream empty dl");
        let mut empty_cursor = Cursor::new(empty_dl_out);
        assert_eq!(
            read_frame(&mut empty_cursor).expect("ready").payload,
            Payload::RawFileReady {
                bytes: 0,
                total_bytes: Some(0),
            }
        );
        let mut rem = Vec::new();
        empty_cursor.read_to_end(&mut rem).expect("rem");
        assert_eq!(rem.len(), 0);

        let empty_ranged = serve_frames(
            &agent,
            &Frame::new(
                967,
                Payload::RawFileDownload {
                    path: empty_str.clone(),
                    max_bytes: None,
                    offset: Some(0),
                    length: Some(1024),
                },
            ),
        );
        assert_eq!(
            empty_ranged[0].payload,
            Payload::Error {
                code: "range_not_satisfiable".to_owned(),
                message: "bytes */0".to_owned(),
            }
        );

        // 4. Truncated upload & invalid path (with trailing raw bytes) fail closed and stop framed loop.
        let trunc_target = dir.path.join("trunc.bin");
        let mut trunc_in = Vec::new();
        write_frame(
            &mut trunc_in,
            &Frame::new(
                956,
                Payload::RawFileUpload {
                    path: trunc_target.to_string_lossy().into_owned(),
                    bytes: 100,
                    mode: None,
                    create_parents: false,
                },
            ),
        )
        .expect("encode trunc");
        trunc_in.extend_from_slice(&[1, 2, 3]);
        let mut trunc_out = Vec::new();
        agent
            .serve_connection(&mut Cursor::new(trunc_in), &mut trunc_out)
            .expect("serve trunc");
        let trunc_frames = decode_all_frames(trunc_out);
        assert!(
            matches!(&trunc_frames[0].payload, Payload::Error { code, .. } if code == "fs_error")
        );
        assert!(!trunc_target.exists());

        let mut bad_in = Vec::new();
        write_frame(
            &mut bad_in,
            &Frame::new(
                957,
                Payload::RawFileUpload {
                    path: "relative.bin".to_owned(),
                    bytes: 8,
                    mode: None,
                    create_parents: false,
                },
            ),
        )
        .expect("encode bad");
        bad_in.extend_from_slice(b"RAWBYTES");
        let mut bad_out = Vec::new();
        agent
            .serve_stream(Cursor::new(bad_in), &mut bad_out)
            .expect("serve_stream stops on RawFileUpload error");
        let bad_frames = decode_all_frames(bad_out);
        assert!(
            matches!(&bad_frames[0].payload, Payload::Error { code, .. } if code == "fs_error")
        );

        let oversize_up = serve_frames(
            &agent,
            &Frame::new(
                958,
                Payload::RawFileUpload {
                    path: empty_str.clone(),
                    bytes: super::DEFAULT_MAX_ARCHIVE_BYTES + 1,
                    mode: None,
                    create_parents: false,
                },
            ),
        );
        assert!(
            matches!(&oversize_up[0].payload, Payload::Error { code, message } if code == "fs_error" && message.contains("exceeds maximum allowed size"))
        );

        // Exact limit succeeds while limit + 1 fails closed with "exceeds maximum allowed size".
        let exact_lim_path = dir.path.join("exact-lim.bin");
        let exact_lim_str = exact_lim_path.to_string_lossy().into_owned();
        let mut exact_lim_out = Vec::new();
        super::handle_raw_file_upload_with_limit(
            9581,
            &exact_lim_str,
            4,
            None,
            false,
            4,
            &mut Cursor::new(b"abcdEXTRA"),
            &mut exact_lim_out,
        )
        .expect("exact limit upload");
        assert_eq!(
            decode_all_frames(exact_lim_out)[0].payload,
            Payload::FileWritten { bytes: 4 }
        );
        assert_eq!(fs::read(&exact_lim_path).expect("read exact"), b"abcd");
        let mut over_lim_out = Vec::new();
        super::handle_raw_file_upload_with_limit(
            9582,
            &exact_lim_str,
            5,
            None,
            false,
            4,
            &mut Cursor::new(b"abcde"),
            &mut over_lim_out,
        )
        .expect("over limit upload");
        assert!(
            matches!(&decode_all_frames(over_lim_out)[0].payload, Payload::Error { code, message } if code == "fs_error" && message.contains("exceeds maximum allowed size"))
        );

        let missing_parent = serve_frames(
            &agent,
            &Frame::new(
                959,
                Payload::RawFileUpload {
                    path: dir
                        .path
                        .join("no-such-dir/x.bin")
                        .to_string_lossy()
                        .into_owned(),
                    bytes: 0,
                    mode: None,
                    create_parents: false,
                },
            ),
        );
        assert!(
            matches!(&missing_parent[0].payload, Payload::Error { code, .. } if code == "fs_error")
        );

        // 5. RemovePath: root rejected, missing non-recursive errors, missing recursive returns false,
        //    file & recursive directory remove succeed, non-recursive non-empty dir errors.
        let rm_root = serve_frames(
            &agent,
            &Frame::new(
                960,
                Payload::RemovePath {
                    path: "/".to_owned(),
                    recursive: true,
                },
            ),
        );
        assert!(matches!(&rm_root[0].payload, Payload::Error { code, .. } if code == "fs_error"));

        let missing_path = dir
            .path
            .join("does-not-exist")
            .to_string_lossy()
            .into_owned();
        let rm_missing_strict = serve_frames(
            &agent,
            &Frame::new(
                961,
                Payload::RemovePath {
                    path: missing_path.clone(),
                    recursive: false,
                },
            ),
        );
        assert!(
            matches!(&rm_missing_strict[0].payload, Payload::Error { code, .. } if code == "fs_error")
        );

        let rm_missing_rec = serve_frames(
            &agent,
            &Frame::new(
                962,
                Payload::RemovePath {
                    path: missing_path,
                    recursive: true,
                },
            ),
        );
        assert_eq!(
            rm_missing_rec[0].payload,
            Payload::PathRemoved { removed: false }
        );

        // Non-NotFound metadata error (ENOTDIR: child under a regular file) must fail closed even when recursive=true.
        let not_a_dir_child = exact_lim_path.join("child").to_string_lossy().into_owned();
        let rm_enotdir = serve_frames(
            &agent,
            &Frame::new(
                9621,
                Payload::RemovePath {
                    path: not_a_dir_child,
                    recursive: true,
                },
            ),
        );
        assert!(
            matches!(&rm_enotdir[0].payload, Payload::Error { code, .. } if code == "fs_error")
        );

        let rm_file = serve_frames(
            &agent,
            &Frame::new(
                963,
                Payload::RemovePath {
                    path: empty_str,
                    recursive: false,
                },
            ),
        );
        assert_eq!(rm_file[0].payload, Payload::PathRemoved { removed: true });
        assert!(!empty_path.exists());

        let nested_dir = dir.path.join("nested").to_string_lossy().into_owned();
        let rm_dir_nonrec = serve_frames(
            &agent,
            &Frame::new(
                964,
                Payload::RemovePath {
                    path: nested_dir.clone(),
                    recursive: false,
                },
            ),
        );
        assert!(
            matches!(&rm_dir_nonrec[0].payload, Payload::Error { code, .. } if code == "fs_error")
        );

        let rm_dir_rec = serve_frames(
            &agent,
            &Frame::new(
                965,
                Payload::RemovePath {
                    path: nested_dir,
                    recursive: true,
                },
            ),
        );
        assert_eq!(
            rm_dir_rec[0].payload,
            Payload::PathRemoved { removed: true }
        );
        assert!(!dir.path.join("nested").exists());
    }

    #[test]
    fn detect_block_fs_type_distinguishes_xfs_erofs_and_ext4() {
        let dir = TempDir::new("detect-block-fs");
        let xfs_file = dir.path.join("vol.xfs");
        let erofs_file = dir.path.join("vol.erofs");
        let short_ext4 = dir.path.join("short.ext4");
        let long_ext4 = dir.path.join("long.ext4");
        fs::write(&xfs_file, b"XFSB\x00\x00\x10\x00").expect("write xfs");
        fs::write(&short_ext4, b"\x00\x00\x00\x00ext4").expect("write short ext4");
        fs::write(&long_ext4, vec![0_u8; 1028]).expect("write long ext4");
        let mut erofs_buf = vec![0_u8; 1028];
        erofs_buf[1024..1028].copy_from_slice(&0xE0F5_E1E2_u32.to_le_bytes());
        fs::write(&erofs_file, &erofs_buf).expect("write erofs");

        assert_eq!(
            super::detect_block_fs_type(xfs_file.to_str().unwrap()),
            "xfs"
        );
        assert_eq!(
            super::detect_block_fs_type(erofs_file.to_str().unwrap()),
            "erofs"
        );
        assert_eq!(
            super::detect_block_fs_type(short_ext4.to_str().unwrap()),
            "ext4"
        );
        assert_eq!(
            super::detect_block_fs_type(long_ext4.to_str().unwrap()),
            "ext4"
        );
        assert_eq!(
            super::detect_block_fs_type(dir.path.join("missing.img").to_str().unwrap()),
            "ext4"
        );
    }

    #[test]
    fn parse_mesh_peers_spec_and_sync_hosts_cover_edges() {
        let parsed = super::parse_mesh_peers_spec(
            " postgres:5432@127.240.0.2 , , missing_at, badport:abc@127.240.0.3, \
             :5432@127.240.0.4, zero:0@127.240.0.5, nonloop:5432@10.0.0.2, \
             badip:5432@999.1.1.1, redis.internal:6379@127.240.0.6 ",
        );
        assert_eq!(
            parsed,
            vec![
                super::GuestMeshPeerRoute {
                    service_name: "postgres".to_owned(),
                    port: 5432,
                    loopback_ip: std::net::Ipv4Addr::new(127, 240, 0, 2),
                },
                super::GuestMeshPeerRoute {
                    service_name: "redis.internal".to_owned(),
                    port: 6379,
                    loopback_ip: std::net::Ipv4Addr::new(127, 240, 0, 6),
                },
            ]
        );

        let dir = TempDir::new("mesh-etc-hosts");
        let hosts = dir.path.join("hosts");
        fs::write(
            &hosts,
            "127.0.0.1 localhost\n127.240.0.99 stale stale.internal # mabox-mesh\n",
        )
        .expect("seed hosts");
        let dup_routes = vec![parsed[0].clone(), parsed[0].clone(), parsed[1].clone()];
        super::sync_mesh_etc_hosts(&hosts, &dup_routes).expect("sync hosts");
        let text = fs::read_to_string(&hosts).expect("read hosts");
        assert!(text.contains("127.0.0.1 localhost\n"));
        assert!(!text.contains("stale"));
        assert_eq!(
            text.matches("127.240.0.2 postgres postgres.internal # mabox-mesh")
                .count(),
            1
        );
        assert_eq!(
            text.matches("127.240.0.6 redis redis.internal # mabox-mesh")
                .count(),
            1
        );
        assert!(text.ends_with('\n'));

        // Empty hosts + empty routes must write empty file without stray newline.
        let empty_hosts = dir.path.join("empty-hosts");
        super::sync_mesh_etc_hosts(&empty_hosts, &[]).expect("sync empty");
        assert_eq!(fs::read_to_string(&empty_hosts).expect("read empty"), "");

        // Writing to a directory path returns Err.
        assert!(super::sync_mesh_etc_hosts(&dir.path, &parsed).is_err());
    }

    #[test]
    fn guest_agent_debug_configure_defaults_and_mesh_dial_handshake() {
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};

        let sized = GuestAgent::with_max_output_bytes(4321);
        let dbg = format!("{sized:?}");
        assert!(dbg.contains("GuestAgent") && dbg.contains("4321"), "{dbg}");

        let seen: Arc<Mutex<Vec<Vec<super::GuestMeshPeerRoute>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        let agent = GuestAgent::default().with_mesh_route_hook(move |routes| {
            seen_cb.lock().expect("lock").push(routes.to_vec());
        });

        // Invalid MABOX_MESH_PEERS must not fire the hook.
        let bad_resp = serve_frames(
            &agent,
            &Frame::new(
                701,
                Payload::ConfigureDefaults {
                    env: BTreeMap::from([(
                        "MABOX_MESH_PEERS".to_owned(),
                        "bad:0@10.0.0.1".to_owned(),
                    )]),
                    cwd: None,
                },
            ),
        );
        assert_eq!(bad_resp[0].payload, Payload::Accepted);
        assert!(seen.lock().expect("lock").is_empty());

        // Valid MABOX_MESH_PEERS must fire the hook with parsed routes.
        let ok_resp = serve_frames(
            &agent,
            &Frame::new(
                702,
                Payload::ConfigureDefaults {
                    env: BTreeMap::from([(
                        "MABOX_MESH_PEERS".to_owned(),
                        "postgres:5432@127.240.0.2".to_owned(),
                    )]),
                    cwd: Some("/work".to_owned()),
                },
            ),
        );
        assert_eq!(ok_resp[0].payload, Payload::Accepted);
        let calls = seen.lock().expect("lock").clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0][0].service_name, "postgres");
        assert_eq!(calls[0][0].port, 5432);

        // Slot claiming deduplicates identical (ip, port) pairs.
        let bound: Mutex<HashSet<(std::net::Ipv4Addr, u16)>> = Mutex::new(HashSet::new());
        assert!(super::claim_mesh_listener_slot(&bound, &calls[0][0]));
        assert!(!super::claim_mesh_listener_slot(&bound, &calls[0][0]));
    }

    #[test]
    fn mesh_vsock_dial_handshake_enforces_status_and_256_byte_limit() {
        use std::io::Read;

        struct MockStream {
            read_buf: io::Cursor<Vec<u8>>,
            written: Vec<u8>,
            fail_write: bool,
        }
        impl Read for MockStream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.read_buf.read(buf)
            }
        }
        impl Write for MockStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.fail_write {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "boom"));
                }
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut ok_stream = MockStream {
            read_buf: io::Cursor::new(b"OK\n".to_vec()),
            written: Vec::new(),
            fail_write: false,
        };
        assert!(
            super::perform_mesh_vsock_dial_handshake(&mut ok_stream, "postgres", 5432)
                .expect("ok dial")
        );
        assert_eq!(ok_stream.written, b"DIAL postgres 5432\n");

        let mut err_stream = MockStream {
            read_buf: io::Cursor::new(b"ERR denied\n".to_vec()),
            written: Vec::new(),
            fail_write: false,
        };
        assert!(
            !super::perform_mesh_vsock_dial_handshake(&mut err_stream, "postgres", 5432)
                .expect("err dial")
        );

        let mut eof_stream = MockStream {
            read_buf: io::Cursor::new(Vec::new()),
            written: Vec::new(),
            fail_write: false,
        };
        assert!(
            !super::perform_mesh_vsock_dial_handshake(&mut eof_stream, "postgres", 5432)
                .expect("eof dial")
        );

        // Exact 256-byte reply passes; 257-byte reply is rejected.
        let mut exact_256 = b"OK".to_vec();
        exact_256.extend(std::iter::repeat_n(b'x', 254));
        exact_256.push(b'\n');
        let mut exact_stream = MockStream {
            read_buf: io::Cursor::new(exact_256),
            written: Vec::new(),
            fail_write: false,
        };
        assert!(
            super::perform_mesh_vsock_dial_handshake(&mut exact_stream, "postgres", 5432)
                .expect("exact 256")
        );

        let mut over_257 = b"OK".to_vec();
        over_257.extend(std::iter::repeat_n(b'x', 255));
        over_257.push(b'\n');
        let mut over_stream = MockStream {
            read_buf: io::Cursor::new(over_257),
            written: Vec::new(),
            fail_write: false,
        };
        assert!(
            !super::perform_mesh_vsock_dial_handshake(&mut over_stream, "postgres", 5432)
                .expect("over 256")
        );

        let mut fail_stream = MockStream {
            read_buf: io::Cursor::new(b"OK\n".to_vec()),
            written: Vec::new(),
            fail_write: true,
        };
        assert!(
            super::perform_mesh_vsock_dial_handshake(&mut fail_stream, "postgres", 5432).is_err()
        );
    }
}
