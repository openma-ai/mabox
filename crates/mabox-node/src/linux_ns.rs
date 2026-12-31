//! Native daemonless Linux kernel namespace sandbox runtime (`LinuxNamespaceRuntime`).
//!
//! Used on Linux developer machines without `/dev/kvm` (when `/dev/kvm` IS
//! present, cloud-parity [`crate::FirecrackerRuntime`] is always preferred).
//! Requires zero Docker or Podman daemon:
//!
//! - Isolates workloads directly with Linux `user`, `mount`, `pid`, `ipc`,
//!   `uts`, and optional air-gapped `net` namespaces (`unshare` / `nsenter`).
//! - Materializes private sandbox rootfs trees using copy-on-write reflinks
//!   ([`mabox_storage::clone_file_cow`]) backed by `LocalFS` [`LayerStore`].
//! - Enforces domain egress allowlists and placeholder secret injection via the
//!   exact same built-in [`mabox_proxy::EgressProxyServer`] (zero plaintext
//!   secrets inside the sandbox).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    GoldenSnapshotRef, MountKind, MountWriteMode, NetworkAction, SandboxPolicy,
    TemplateOciMetadata, TemplateSpec,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ObservedEgressHostsHandle, ProxyAuditEvent, ProxyDecision,
    ProxyError, ProxyServerHandle,
};
use mabox_storage::{LayerStore, StorageError, clone_file_cow};
use serde::{Deserialize, Serialize};

use crate::container::stream_child_output_with_limits;
use crate::engine_kit::ChunkedTarWriter;
use crate::gvisor::resolve_confined_rootfs_path;

use super::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GuestArchiveStats, GuestDirEntry,
    GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat,
    RuntimeControl, SandboxTelemetrySnapshot, TemplateBuildOutcome, default_local_artifacts_dir,
    template_builder,
};

const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const SANDBOX_PROXY_CA_REL: &str = "etc/mabox/proxy-ca.pem";
const SANDBOX_PROXY_CA_PATH: &str = "/etc/mabox/proxy-ca.pem";

/// Observational Linux native namespace capability report.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LinuxNamespaceCapabilities {
    /// True on Linux hosts with `unshare` installed and unprivileged user
    /// namespaces enabled.
    pub supported: bool,
    /// True when an extracted Linux rootfs directory is available locally.
    pub rootfs_ready: bool,
    /// True when `LinuxNamespaceRuntime` can launch sandboxes immediately.
    pub available: bool,
    /// Resolved default rootfs directory path, if present.
    pub rootfs_dir: Option<PathBuf>,
    /// Human-readable status or setup guidance.
    pub detail: Option<String>,
}

/// Discovers an extracted local Linux rootfs directory from `MABOX_ROOTFS_DIR`
/// or `~/.mabox/artifacts/rootfs`.
#[must_use]
pub fn discover_local_rootfs_dir() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_ROOTFS_DIR")
        && !raw.is_empty()
    {
        let path = PathBuf::from(raw);
        if path.is_dir() {
            return Some(path);
        }
    }
    let candidate = default_local_artifacts_dir().join("rootfs");
    candidate.is_dir().then_some(candidate)
}

/// Probes whether native daemonless Linux kernel namespaces are available.
#[must_use]
pub fn probe_linux_namespace_capabilities() -> LinuxNamespaceCapabilities {
    #[cfg(not(target_os = "linux"))]
    {
        LinuxNamespaceCapabilities {
            supported: false,
            rootfs_ready: false,
            available: false,
            rootfs_dir: None,
            detail: Some("Linux kernel namespaces are only available on Linux".to_owned()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let unshare_ok = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--pid",
                "--fork",
                "true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let rootfs_dir = discover_local_rootfs_dir();
        let rootfs_ready = rootfs_dir.is_some();
        let available = unshare_ok && rootfs_ready;
        let detail = if !unshare_ok {
            Some(
                "unprivileged Linux user namespaces are disabled or `unshare` is missing"
                    .to_owned(),
            )
        } else if !rootfs_ready {
            Some(format!(
                "Linux user namespaces ready; run `mabox init` to populate {}",
                default_local_artifacts_dir().join("rootfs").display()
            ))
        } else {
            Some("daemonless Linux user/mount/pid/ipc/uts/net namespaces ready".to_owned())
        };
        LinuxNamespaceCapabilities {
            supported: unshare_ok,
            rootfs_ready,
            available,
            rootfs_dir,
            detail,
        }
    }
}

/// Configuration for [`LinuxNamespaceRuntime`].
#[derive(Clone, Debug)]
pub struct LinuxNamespaceConfig {
    /// Working directory for sandbox rootfs trees and checkpoints.
    pub work_dir: PathBuf,
    /// Default extracted rootfs tree cloned `CoW` for each sandbox.
    pub default_rootfs_dir: PathBuf,
    /// Path to `unshare` binary (defaults to `"unshare"`).
    pub unshare_bin: PathBuf,
    /// Path to `nsenter` binary (defaults to `"nsenter"`).
    pub nsenter_bin: PathBuf,
    /// `LocalFS` [`LayerStore`] used for unified artifact/storage management.
    pub storage: LayerStore,
    /// Optional secret values resolved locally by secret name.
    pub secret_overrides: BTreeMap<String, String>,
    /// Extra upstream CA PEM trusted by `mabox-proxy` (tests).
    pub proxy_extra_upstream_ca_pem: Option<String>,
    /// Optional DNS overrides for `mabox-proxy` (tests).
    pub proxy_dns_overrides: BTreeMap<String, std::net::IpAddr>,
}

impl LinuxNamespaceConfig {
    /// Creates a configuration rooted at `work_dir` backed by `LocalFS` [`LayerStore`].
    #[must_use]
    pub fn new(work_dir: impl Into<PathBuf>, default_rootfs_dir: impl Into<PathBuf>) -> Self {
        let work_dir = work_dir.into();
        let storage = LayerStore::open_local_fs(work_dir.join("storage"));
        Self {
            work_dir,
            default_rootfs_dir: default_rootfs_dir.into(),
            unshare_bin: PathBuf::from("unshare"),
            nsenter_bin: PathBuf::from("nsenter"),
            storage,
            secret_overrides: BTreeMap::new(),
            proxy_extra_upstream_ca_pem: None,
            proxy_dns_overrides: BTreeMap::new(),
        }
    }
}

/// Errors returned by [`LinuxNamespaceRuntime`].
#[derive(Debug)]
pub enum LinuxNamespaceError {
    Io(io::Error),
    Storage(StorageError),
    Proxy(ProxyError),
    Policy(String),
    CommandFailed(String),
    NotFound(SandboxId),
    AlreadyExists(SandboxId),
    CheckpointNotFound(String),
    Unsupported(String),
}

impl fmt::Display for LinuxNamespaceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "linux-ns I/O error: {error}"),
            Self::Storage(error) => write!(formatter, "linux-ns storage error: {error}"),
            Self::Proxy(error) => write!(formatter, "linux-ns proxy error: {error}"),
            Self::Policy(msg) => write!(formatter, "linux-ns policy error: {msg}"),
            Self::CommandFailed(msg) => write!(formatter, "linux-ns command error: {msg}"),
            Self::NotFound(id) => write!(formatter, "linux-ns sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "linux-ns sandbox {id} already exists"),
            Self::CheckpointNotFound(id) => {
                write!(formatter, "linux-ns checkpoint {id} was not found")
            }
            Self::Unsupported(msg) => write!(formatter, "linux-ns unsupported: {msg}"),
        }
    }
}

impl std::error::Error for LinuxNamespaceError {}

impl From<io::Error> for LinuxNamespaceError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<StorageError> for LinuxNamespaceError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LinuxNsCheckpointMeta {
    image_ref: String,
    vcpu_count: u8,
    memory_mib: u32,
    policy: SandboxPolicy,
    #[serde(
        default,
        skip_serializing_if = "mabox_core::CheckpointKind::is_full_memory_and_disk"
    )]
    snapshot_kind: mabox_core::CheckpointKind,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
struct LinuxNsActiveExec {
    request_id: u64,
    exec_id: Option<String>,
    pid: u32,
    program: String,
    started_unix_ms: u64,
}

struct LinuxNsExecGuard {
    active_execs: Arc<Mutex<HashMap<String, LinuxNsActiveExec>>>,
    key: String,
}

impl Drop for LinuxNsExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_execs.lock() {
            guard.remove(&self.key);
        }
    }
}

/// Lock-free concurrent handle for executing streaming commands, signaling
/// active `nsenter` processes, and running root-confined host FS/archive RPCs
/// against a live [`LinuxNamespaceRuntime`] sandbox (Issue #285).
#[derive(Clone, Debug)]
pub struct LinuxNamespaceExecHandle {
    nsenter_bin: PathBuf,
    holder_pid: u32,
    rootfs_dir: PathBuf,
    airgapped: bool,
    template_env: BTreeMap<String, String>,
    proxy_env: BTreeMap<String, String>,
    template_workdir: Option<String>,
    active_execs: Arc<Mutex<HashMap<String, LinuxNsActiveExec>>>,
}

impl LinuxNamespaceExecHandle {
    /// Executes one command inside the namespace sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when spawning or waiting fails.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, LinuxNamespaceError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command inside the namespace sandbox with live streaming
    /// stdout/stderr chunks and active-process signal tracking.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when spawning or streaming fails.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, LinuxNamespaceError> {
        let mut cmd = Command::new(&self.nsenter_bin);
        cmd.arg("--target").arg(self.holder_pid.to_string()).args([
            "--preserve-credentials",
            "--user",
            "--mount",
            "--pid",
            "--ipc",
            "--uts",
        ]);
        if self.airgapped {
            cmd.arg("--net");
        }
        cmd.arg(format!("--root={}", self.rootfs_dir.display()));
        if let Some(cwd) = request.cwd.as_deref().or(self.template_workdir.as_deref()) {
            cmd.arg(format!("--wd={cwd}"));
        }
        cmd.arg("--").arg(&request.program).args(&request.args);
        cmd.env_clear();
        cmd.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        cmd.env("HOME", "/root");
        for (k, v) in &self.template_env {
            cmd.env(k, v);
        }
        for (k, v) in &self.proxy_env {
            cmd.env(k, v);
        }
        for (k, v) in &request.env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn()?;
        let pid = child.id();
        let key = exec_id.map_or_else(|| format!("req:{}", request.request_id), ToOwned::to_owned);
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        {
            let mut guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.insert(
                key.clone(),
                LinuxNsActiveExec {
                    request_id: request.request_id,
                    exec_id: exec_id.map(ToOwned::to_owned),
                    pid,
                    program: request.program.clone(),
                    started_unix_ms,
                },
            );
        }
        let _guard = LinuxNsExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            key,
        };

        let timeout = request
            .timeout_ms
            .map_or_else(|| Duration::from_secs(60), Duration::from_millis);
        match stream_child_output_with_limits(child, Some(timeout), MAX_EXEC_OUTPUT_BYTES, on_chunk)
        {
            Ok(result) => Ok(result),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(GuestExecResult {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 124,
            }),
            Err(error) => Err(LinuxNamespaceError::Io(error)),
        }
    }

    /// Sends a POSIX signal to an active `nsenter` process.
    ///
    /// # Errors
    ///
    /// Never fails on missing target; returns `delivered: false`.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, LinuxNamespaceError> {
        let target_pid = {
            let guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(eid) = exec_id {
                guard.get(eid).map(|e| e.pid)
            } else {
                target_request_id
                    .and_then(|rid| guard.values().find(|e| e.request_id == rid).map(|e| e.pid))
            }
        };
        let Some(pid) = target_pid else {
            return Ok(GuestExecSignalResult {
                delivered: false,
                pid: None,
            });
        };
        #[cfg(unix)]
        {
            let sig = match signal {
                ExecSignal::Interrupt => nix::sys::signal::Signal::SIGINT,
                ExecSignal::Terminate => nix::sys::signal::Signal::SIGTERM,
                ExecSignal::Kill => nix::sys::signal::Signal::SIGKILL,
                ExecSignal::Hangup => nix::sys::signal::Signal::SIGHUP,
                ExecSignal::Quit => nix::sys::signal::Signal::SIGQUIT,
                ExecSignal::Usr1 => nix::sys::signal::Signal::SIGUSR1,
                ExecSignal::Usr2 => nix::sys::signal::Signal::SIGUSR2,
            };
            let raw_pid = i32::try_from(pid).unwrap_or(i32::MAX);
            let delivered =
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), sig).is_ok();
            Ok(GuestExecSignalResult {
                delivered,
                pid: delivered.then_some(pid),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (pid, signal);
            Ok(GuestExecSignalResult {
                delivered: false,
                pid: None,
            })
        }
    }

    /// Lists active `nsenter` processes currently running inside the sandbox.
    ///
    /// # Errors
    ///
    /// Never fails.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, LinuxNamespaceError> {
        let guard = self
            .active_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveExecProcess> = guard
            .values()
            .map(|e| ActiveExecProcess {
                request_id: e.request_id,
                exec_id: e.exec_id.clone(),
                pid: e.pid,
                program: e.program.clone(),
                started_unix_ms: e.started_unix_ms,
            })
            .collect();
        out.sort_by_key(|p| (p.started_unix_ms, p.pid));
        Ok(out)
    }

    /// Reads binary file bytes directly from the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when the path is invalid or unreadable.
    pub fn read_file(
        &self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, LinuxNamespaceError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        let mut file = fs::File::open(&host_path)?;
        let meta = file.metadata()?;
        let limit = max_bytes.unwrap_or(u64::MAX);
        let truncated = meta.len() > limit;
        let mut data = Vec::new();
        file.by_ref().take(limit).read_to_end(&mut data)?;
        Ok(GuestFileData { data, truncated })
    }

    /// Writes binary bytes directly into the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when the path escapes rootfs or write fails.
    pub fn write_file(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, LinuxNamespaceError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, true)
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        let canonical_root = fs::canonicalize(&self.rootfs_dir)?;
        if host_path == canonical_root {
            return Err(LinuxNamespaceError::CommandFailed(
                "cannot write to /".to_owned(),
            ));
        }
        if let Some(parent) = host_path.parent() {
            if !parent.exists() {
                if create_parents {
                    fs::create_dir_all(parent)?;
                } else {
                    return Err(LinuxNamespaceError::CommandFailed(format!(
                        "parent directory does not exist for {path:?}"
                    )));
                }
            }
            let canonical_parent = fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&canonical_root) {
                return Err(LinuxNamespaceError::CommandFailed(format!(
                    "parent directory for {path:?} escapes sandbox rootfs"
                )));
            }
        }
        let written = u64::try_from(data.len()).unwrap_or(u64::MAX);
        fs::write(&host_path, data)?;
        #[cfg(unix)]
        if let Some(raw_mode) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&host_path, fs::Permissions::from_mode(raw_mode & 0o7777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(written)
    }

    /// Queries metadata for a path inside the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] on invalid/escaping path.
    pub fn stat_path(&self, path: &str) -> Result<GuestPathStat, LinuxNamespaceError> {
        let host_path = match resolve_confined_rootfs_path(&self.rootfs_dir, path, false) {
            Ok(p) => p,
            Err(crate::GVisorRuntimeError::Fs(msg)) if msg.starts_with("No such file") => {
                return Ok(GuestPathStat::default());
            }
            Err(err) => return Err(LinuxNamespaceError::CommandFailed(err.to_string())),
        };
        let meta = fs::metadata(&host_path)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            meta.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = if meta.is_dir() { 0o040_755 } else { 0o100_644 };
        Ok(GuestPathStat {
            exists: true,
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            size_bytes: if meta.is_file() { meta.len() } else { 0 },
            mode,
        })
    }

    /// Lists entries inside a directory in the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if the path is not a directory or escapes rootfs.
    pub fn list_dir(&self, path: &str) -> Result<Vec<GuestDirEntry>, LinuxNamespaceError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        if !host_path.is_dir() {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "path is not a directory: {path:?}"
            )));
        }
        let mut entries = Vec::new();
        for item in fs::read_dir(&host_path)? {
            let item = item?;
            let meta = fs::symlink_metadata(item.path())?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt as _;
                meta.permissions().mode()
            };
            #[cfg(not(unix))]
            let mode = if meta.is_dir() { 0o040_755 } else { 0o100_644 };
            entries.push(GuestDirEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
                mode,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Streams a `tar` archive of a sandbox file or directory to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] on archiving or streaming failure.
    pub fn archive_download(
        &self,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, LinuxNamespaceError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut entries = 0_u64;
        let writer = ChunkedTarWriter::new(limit, on_chunk);
        let mut builder = tar::Builder::new(writer);
        if host_path.is_file() {
            let name = host_path
                .file_name()
                .ok_or_else(|| LinuxNamespaceError::CommandFailed("missing file name".into()))?;
            builder.append_path_with_name(&host_path, name)?;
            entries = 1;
        } else {
            builder.append_dir_all(".", &host_path)?;
        }
        let writer = builder.into_inner()?;
        let total_bytes = writer.finish()?;
        Ok(GuestArchiveStats {
            total_bytes,
            entries,
        })
    }

    /// Streams a `tar` archive upload into `dest_dir` inside the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if extraction or confinement fails.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn io::Read,
    ) -> Result<GuestArchiveStats, LinuxNamespaceError> {
        let host_dest = resolve_confined_rootfs_path(&self.rootfs_dir, dest_dir, true)
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        if !host_dest.exists() {
            if create_parents {
                fs::create_dir_all(&host_dest)?;
            } else {
                return Err(LinuxNamespaceError::CommandFailed(format!(
                    "destination directory does not exist: {dest_dir:?}"
                )));
            }
        }
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut limited = reader.take(limit.saturating_add(1));
        let mut raw = Vec::new();
        limited.read_to_end(&mut raw)?;
        let bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        if bytes > limit {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "archive upload exceeded limit of {limit} bytes"
            )));
        }
        let mut archive = tar::Archive::new(io::Cursor::new(raw));
        let mut entries = 0_u64;
        for entry in archive.entries()? {
            let mut entry = entry?;
            entry.unpack_in(&host_dest)?;
            entries = entries.saturating_add(1);
        }
        Ok(GuestArchiveStats {
            total_bytes: bytes,
            entries,
        })
    }
}

#[derive(Debug)]
struct ManagedNsSandbox {
    holder: Option<Child>,
    sandbox_dir: PathBuf,
    rootfs_dir: PathBuf,
    spec: SandboxSpec,
    policy: SandboxPolicy,
    airgapped: bool,
    proxy_handle: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
    active_execs: Arc<Mutex<HashMap<String, LinuxNsActiveExec>>>,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
}

/// Native daemonless Linux kernel-namespace runtime implementing [`RuntimeControl`].
#[derive(Debug)]
pub struct LinuxNamespaceRuntime {
    config: LinuxNamespaceConfig,
    sandboxes: HashMap<SandboxId, ManagedNsSandbox>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
    secret_resolver: crate::secret_resolver::SecretResolver,
}

impl LinuxNamespaceRuntime {
    /// Creates a new native Linux namespace runtime.
    #[must_use]
    pub fn new(config: LinuxNamespaceConfig) -> Self {
        Self {
            config,
            sandboxes: HashMap::new(),
            last_telemetry: HashMap::new(),
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
        }
    }

    /// Overrides the host-side [`crate::SecretResolver`] used for `mabox-proxy`
    /// secret resolution (`vault://`, `gcp://`, `aws-sm://`, `env://`, `file://`).
    #[must_use]
    pub fn with_secret_resolver(
        mut self,
        resolver: crate::secret_resolver::SecretResolver,
    ) -> Self {
        self.secret_resolver = resolver;
        self
    }

    /// Returns the backing `LocalFS` [`LayerStore`].
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Returns the host-side `rootfs/` directory for a tracked sandbox, if any.
    #[must_use]
    pub fn sandbox_rootfs_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        self.sandboxes.get(id).map(|sb| sb.rootfs_dir.clone())
    }

    /// Returns a lock-free concurrent [`LinuxNamespaceExecHandle`] for `id` (Issue #285).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when `id` is missing, paused, or stopped.
    pub fn exec_handle(
        &self,
        id: &SandboxId,
    ) -> Result<LinuxNamespaceExecHandle, LinuxNamespaceError> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        if sandbox.lifecycle.is_paused() {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "cannot exec in paused sandbox {id}"
            )));
        }
        let holder_pid =
            sandbox.holder.as_ref().map(Child::id).ok_or_else(|| {
                LinuxNamespaceError::CommandFailed("sandbox holder stopped".into())
            })?;
        Ok(LinuxNamespaceExecHandle {
            nsenter_bin: self.config.nsenter_bin.clone(),
            holder_pid,
            rootfs_dir: sandbox.rootfs_dir.clone(),
            airgapped: sandbox.airgapped,
            template_env: sandbox.policy.template_env.clone(),
            proxy_env: sandbox.proxy_env.clone(),
            template_workdir: sandbox.policy.template_workdir.clone(),
            active_execs: Arc::clone(&sandbox.active_execs),
        })
    }

    /// Returns a lock-free handle for reading observed egress hostnames of `id`.
    #[must_use]
    pub fn observed_egress_hosts_handle(
        &self,
        id: &SandboxId,
    ) -> Option<ObservedEgressHostsHandle> {
        self.sandboxes
            .get(id)
            .and_then(|sb| sb.proxy_handle.as_ref())
            .map(ProxyServerHandle::observed_egress_hosts_handle)
    }

    /// Reclaims stale orphaned sandbox directories not in `active_ids` older than `min_age`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError::Io`] on directory scan failure.
    #[allow(clippy::implicit_hasher)]
    pub fn reclaim_stale_orphan_sandbox_dirs(
        &self,
        active_ids: &HashSet<String>,
        min_age: Duration,
    ) -> Result<usize, LinuxNamespaceError> {
        let dir = self.config.work_dir.join("sandboxes");
        if !dir.is_dir() {
            return Ok(0);
        }
        let active_sanitized: HashSet<String> =
            active_ids.iter().map(|s| sanitize_name(s)).collect();
        let now = SystemTime::now();
        let mut removed = 0_usize;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if active_sanitized.contains(&name) {
                continue;
            }
            let path = entry.path();
            let older = fs::symlink_metadata(&path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age >= min_age);
            if older && fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Takes and clears the most recent lifecycle metering telemetry for `id`.
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Cleans up orphaned namespace holder processes left behind by a prior crash.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError::Io`] if scanning the sandbox directory fails.
    pub fn cleanup_orphaned_processes(&self) -> Result<usize, LinuxNamespaceError> {
        let dir = self.config.work_dir.join("sandboxes");
        if !dir.is_dir() {
            return Ok(0);
        }
        let mut cleaned = 0_usize;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let pid_path = entry.path().join("holder.pid");
            if !pid_path.is_file() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&pid_path)
                && let Ok(pid) = raw.trim().parse::<i32>()
                && pid > 0
            {
                #[cfg(unix)]
                {
                    use nix::sys::signal::{Signal, kill};
                    use nix::unistd::Pid;
                    if kill(Pid::from_raw(pid), Signal::SIGKILL).is_ok() {
                        cleaned += 1;
                    }
                }
            }
            let _ = fs::remove_file(&pid_path);
        }
        Ok(cleaned)
    }

    /// Builds a dynamic OCI template directly into a Linux namespace rootfs
    /// directory (zero Docker / zero `mke2fs` required) and optionally snapshots
    /// it after executing `spec.steps`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if OCI pull, step execution, or snapshot fails.
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, LinuxNamespaceError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Builds a dynamic template on `LinuxNamespaceRuntime`, either from an OCI
    /// image / local rootfs or incrementally by CoW-forking a `Ready` parent
    /// template (`parent`, Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if OCI pull, parent CoW-fork, step
    /// execution, or snapshot fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, LinuxNamespaceError> {
        let mut logs = Vec::new();
        let safe_tenant = template_builder::sanitize_template_path_segment(tenant);
        let safe_template = template_builder::sanitize_template_path_segment(template_id);
        let tmpl_dir = self
            .config
            .work_dir
            .join("templates")
            .join(&safe_tenant)
            .join(format!("{safe_template}-v{version}"));
        let _ = fs::remove_dir_all(&tmpl_dir);
        fs::create_dir_all(&tmpl_dir).map_err(LinuxNamespaceError::Io)?;

        let mut resolved_oci_digest = None;
        let mut oci_metadata = TemplateOciMetadata::default();
        let mut parent_golden_for_fork: Option<GoldenSnapshotRef> = None;
        let rootfs_dir = if let Some(parent) = parent {
            resolved_oci_digest.clone_from(&parent.resolved_oci_digest);
            oci_metadata = parent.oci_metadata.clone();
            parent_golden_for_fork.clone_from(&parent.golden_snapshot);
            if Path::new(&spec.base_image).is_dir() {
                PathBuf::from(&spec.base_image)
            } else {
                self.config.default_rootfs_dir.clone()
            }
        } else if template_builder::is_oci_base_image(&spec.base_image) {
            let cache_dir = self.config.work_dir.join("oci-cache");
            let built = template_builder::prepare_oci_rootfs_blocking(
                spec,
                &tmpl_dir,
                Some(cache_dir),
                false,
            )
            .map_err(LinuxNamespaceError::CommandFailed)?;
            resolved_oci_digest = Some(built.resolved_manifest_digest.clone());
            oci_metadata = template_builder::oci_config_to_metadata(&built.config);
            logs.push(format!(
                "linux-ns: unpacked OCI image {} ({} layers)",
                spec.base_image, built.unpack_report.layers_applied
            ));
            built.rootfs_dir
        } else if Path::new(&spec.base_image).is_dir() {
            PathBuf::from(&spec.base_image)
        } else {
            self.config.default_rootfs_dir.clone()
        };

        let bake_sandbox_name =
            template_builder::format_template_bake_sandbox_name(tenant, template_id, version);
        let bake_id = SandboxId::new(bake_sandbox_name.clone())
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        let checkpoint_id = format!("golden-v{version}");
        let checkpoint_ref = CheckpointRef::new(checkpoint_id.clone());
        let build_spec = SandboxSpec {
            image_ref: rootfs_dir.display().to_string(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl: Some(Duration::from_secs(3600)),
            lease_ttl: Some(Duration::from_secs(600)),
            renewal_window: Duration::from_secs(30),
        };
        if let Some(pg) = &parent_golden_for_fork {
            let build_policy = template_builder::build_isolated_incremental_build_policy_for_host(
                spec, None, false,
            );
            let parent_cp =
                CheckpointRef::from_source(pg.source_sandbox.clone(), pg.checkpoint_id.clone());
            logs.push(format!(
                "linux-ns: incremental CoW fork from parent Golden Snapshot {}/{}",
                pg.source_sandbox, pg.checkpoint_id
            ));
            self.restore_from_with_spec_and_policy(
                &bake_id,
                &build_spec,
                &pg.source_sandbox,
                &parent_cp,
                &build_policy,
            )?;
        } else {
            let build_policy = template_builder::build_isolated_build_policy(spec, None);
            self.launch_with_policy(&bake_id, &build_spec, &build_policy)?;
        }
        let run_res: Result<Option<GoldenSnapshotRef>, LinuxNamespaceError> = (|| {
            let mut req_id = 1_u64;
            template_builder::run_build_steps_on_runtime(
                self,
                &bake_id,
                &spec.steps,
                &mut oci_metadata,
                &mut req_id,
                &mut logs,
            )
            .map_err(LinuxNamespaceError::CommandFailed)?;
            if spec.bake_snapshot {
                self.pause(&bake_id)?;
                self.snapshot(&bake_id, &checkpoint_ref)?;
                Ok(Some(GoldenSnapshotRef {
                    source_sandbox: bake_sandbox_name.clone(),
                    checkpoint_id: checkpoint_id.clone(),
                    working_set: None,
                }))
            } else {
                logs.push(
                    "linux-ns: bake_snapshot=false; skipping golden snapshot commit".to_owned(),
                );
                Ok(None)
            }
        })();
        let destroy_res = self.destroy(&bake_id);
        let golden = run_res?;
        destroy_res?;

        let cache_key = if let Some(parent) = parent {
            template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
        } else {
            let cache_seed = resolved_oci_digest
                .as_deref()
                .unwrap_or(spec.base_image.as_str());
            template_builder::compute_template_cache_key(cache_seed, &spec.steps)
        };
        Ok(TemplateBuildOutcome {
            resolved_oci_digest,
            golden_snapshot: golden,
            oci_metadata,
            cache_key: Some(cache_key),
            logs,
            ..TemplateBuildOutcome::default()
        })
    }

    fn resolve_base_rootfs(&self, spec: &SandboxSpec) -> Result<PathBuf, LinuxNamespaceError> {
        let candidate = Path::new(&spec.image_ref);
        if candidate.is_dir() {
            return Ok(candidate.to_path_buf());
        }
        if self.config.default_rootfs_dir.is_dir() {
            return Ok(self.config.default_rootfs_dir.clone());
        }
        Err(LinuxNamespaceError::CommandFailed(format!(
            "rootfs directory {} does not exist (and default {} is missing); run `mabox init` or set MABOX_ROOTFS_DIR",
            spec.image_ref,
            self.config.default_rootfs_dir.display()
        )))
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
    }

    fn is_airgapped(policy: &SandboxPolicy) -> bool {
        policy.network.default_egress == NetworkAction::Deny
            && policy.network.allowed_hosts.is_empty()
            && policy.secrets.is_empty()
            && policy.network.upstream_proxy.is_none()
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.proxy_handle.as_ref())
            .map_or_else(Vec::new, ProxyServerHandle::observed_egress_hosts)
    }

    /// Hot-reloads the running Linux namespace sandbox's host-side `mabox-proxy` policy.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when the sandbox or its active proxy cannot
    /// be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &mabox_control::NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), LinuxNamespaceError> {
        let Some(record) = self.sandboxes.get(id) else {
            return Err(LinuxNamespaceError::Policy(format!(
                "sandbox {} not found on LinuxNamespace runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy_handle.as_ref() else {
            return Err(LinuxNamespaceError::Policy(format!(
                "sandbox {} has no active host-side egress proxy for live hot-reload",
                id.as_str()
            )));
        };
        let tenant = record.policy.labels.get("mabox.tenant").map(String::as_str);
        crate::egress_proxy::hot_reload_proxy_handle(
            id,
            handle,
            network,
            drain_active,
            |secret_ref, label| {
                self.resolve_secret_value(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(LinuxNamespaceError::Policy)
    }

    fn resolve_secret_value(
        &self,
        secret_ref: &str,
        name: &str,
        tenant: Option<&str>,
    ) -> Result<String, LinuxNamespaceError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            name,
            tenant,
        )
        .map_err(LinuxNamespaceError::Policy)
    }

    fn start_proxy(
        &self,
        id: &SandboxId,
        rootfs_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Result<(Option<ProxyServerHandle>, BTreeMap<String, String>), LinuxNamespaceError> {
        let mut normalized = policy.clone();
        normalized.ensure_secret_placeholders();
        if !Self::policy_uses_builtin_proxy(&normalized) {
            return Ok((None, BTreeMap::new()));
        }

        let tenant = normalized.labels.get("mabox.tenant").map(String::as_str);
        let (proxy_policy, mut proxy_env) = crate::egress_proxy::build_egress_proxy_policy(
            id,
            &normalized,
            self.config.proxy_extra_upstream_ca_pem.clone(),
            self.config.proxy_dns_overrides.clone(),
            |secret_ref, label| {
                self.resolve_secret_value(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(LinuxNamespaceError::Policy)?;

        let sandbox_name = id.as_str().to_owned();
        let emit_all = env::var_os("MABOX_PROXY_AUDIT").is_some();
        let audit: AuditCallback = Arc::new(move |event: ProxyAuditEvent| {
            let alert = matches!(
                event.decision,
                ProxyDecision::BlockedCrossHostExfil | ProxyDecision::BlockedPlaintextSecret
            );
            if (emit_all || alert)
                && let Ok(encoded) = event.to_json()
            {
                eprintln!("mabox_proxy_audit sandbox_id={sandbox_name} event={encoded}");
            }
        });

        let bind_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let handle = EgressProxyServer::spawn_tcp(bind_addr, proxy_policy, Some(audit))
            .map_err(LinuxNamespaceError::Proxy)?;
        let addr = handle
            .local_addr()
            .ok_or_else(|| LinuxNamespaceError::Policy("TCP proxy has no bound addr".into()))?;
        let proxy_url = format!("http://127.0.0.1:{}", addr.port());

        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(&normalized);
        if needs_mitm_ca {
            let ca_dst = rootfs_dir.join(SANDBOX_PROXY_CA_REL);
            if let Some(parent) = ca_dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&ca_dst, handle.ca_cert_pem())?;
        }

        proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
        proxy_env.insert("https_proxy".to_owned(), proxy_url);
        proxy_env.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
        if needs_mitm_ca {
            proxy_env.insert("SSL_CERT_FILE".to_owned(), SANDBOX_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "NODE_EXTRA_CA_CERTS".to_owned(),
                SANDBOX_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert(
                "CURL_CA_BUNDLE".to_owned(),
                SANDBOX_PROXY_CA_PATH.to_owned(),
            );
        }

        Ok((Some(handle), proxy_env))
    }

    fn volumes_root(&self) -> PathBuf {
        crate::storage_mounts::resolve_volumes_root_with_fallback(
            &self.config.work_dir.join("volumes"),
        )
    }

    /// Removes a deleted persistent volume directory under `<work_dir>/volumes`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError::Policy`] on invalid identifiers or I/O failure.
    pub fn remove_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<bool, LinuxNamespaceError> {
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(LinuxNamespaceError::Policy)?;
        let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(volume_id, "volume_id")
            .map_err(LinuxNamespaceError::Policy)?;
        let dir = self.volumes_root().join(safe_tenant).join(safe_vol);
        match fs::remove_dir_all(&dir) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(LinuxNamespaceError::Io(err)),
        }
    }

    /// Clones a persistent volume directory using `CoW` tree copy within the same tenant.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] on invalid identifiers or I/O failure.
    pub fn clone_volume(
        &self,
        tenant: &str,
        src_volume_id: &str,
        dst_volume_id: &str,
    ) -> Result<PathBuf, LinuxNamespaceError> {
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(LinuxNamespaceError::Policy)?;
        let safe_src =
            crate::storage_mounts::sanitize_volume_path_segment(src_volume_id, "source volume_id")
                .map_err(LinuxNamespaceError::Policy)?;
        let safe_dst =
            crate::storage_mounts::sanitize_volume_path_segment(dst_volume_id, "target volume_id")
                .map_err(LinuxNamespaceError::Policy)?;
        let root = self.volumes_root().join(&safe_tenant);
        let src = root.join(safe_src);
        if !src.is_dir() {
            return Err(LinuxNamespaceError::Policy(format!(
                "source persistent volume directory {} does not exist",
                src.display()
            )));
        }
        let dst = root.join(safe_dst);
        if dst.exists() {
            fs::remove_dir_all(&dst)?;
        }
        copy_tree_cow_with_hides(&src, &dst, &[])?;
        Ok(dst)
    }

    fn apply_shadow_mounts(
        volumes_root: &Path,
        rootfs_dir: &Path,
        policy: &SandboxPolicy,
        include_shadow: bool,
    ) -> Result<Vec<(PathBuf, PathBuf, bool)>, LinuxNamespaceError> {
        let mut bind_mounts = Vec::new();
        let tenant = policy
            .labels
            .get("mabox.tenant")
            .map_or("default", String::as_str);
        for mount in &policy.mounts {
            match mount.kind {
                MountKind::Shadow => {
                    if !include_shadow {
                        continue;
                    }
                    let src = PathBuf::from(&mount.source);
                    if !src.is_dir() {
                        return Err(LinuxNamespaceError::Policy(format!(
                            "shadow mount {} source {} must be a directory",
                            mount.name, mount.source
                        )));
                    }
                    let dst = resolve_safe_rootfs_mount_path(rootfs_dir, &mount.mount_path)?;
                    if dst.exists() {
                        fs::remove_dir_all(&dst)?;
                    }
                    copy_tree_cow_with_hides(&src, &dst, &mount.hide_paths)?;
                    if mount.read_only || mount.write_mode == MountWriteMode::ReadOnly {
                        set_tree_readonly(&dst)?;
                    }
                }
                MountKind::Memory => {
                    let dst = resolve_safe_rootfs_mount_path(rootfs_dir, &mount.mount_path)?;
                    fs::create_dir_all(dst)?;
                }
                MountKind::HostPath => {
                    let src = PathBuf::from(&mount.source);
                    if !src.exists() {
                        return Err(LinuxNamespaceError::Policy(format!(
                            "host_path mount {} source {} does not exist",
                            mount.name, mount.source
                        )));
                    }
                    let dst = resolve_safe_rootfs_mount_path(rootfs_dir, &mount.mount_path)?;
                    if src.is_dir() {
                        fs::create_dir_all(&dst)?;
                    } else if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                        if !dst.exists() {
                            fs::File::create(&dst)?;
                        }
                    }
                    let ro = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                    bind_mounts.push((src, dst, ro));
                }
                MountKind::Volume => {
                    let vol_cfg = mount.volume.as_ref().ok_or_else(|| {
                        LinuxNamespaceError::Policy(format!(
                            "persistent volume mount {} is missing volume metadata",
                            mount.name
                        ))
                    })?;
                    let safe_tenant =
                        crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
                            .map_err(LinuxNamespaceError::Policy)?;
                    let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(
                        &vol_cfg.volume_id,
                        "volume_id",
                    )
                    .map_err(LinuxNamespaceError::Policy)?;
                    let vol_dir = volumes_root.join(safe_tenant).join(safe_vol);
                    fs::create_dir_all(&vol_dir)?;
                    let dst = resolve_safe_rootfs_mount_path(rootfs_dir, &mount.mount_path)?;
                    fs::create_dir_all(&dst)?;
                    let ro = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                    bind_mounts.push((vol_dir, dst, ro));
                }
                MountKind::Block => {
                    return Err(LinuxNamespaceError::Policy(format!(
                        "raw block mount {} is only supported on microVM runtimes",
                        mount.name
                    )));
                }
                MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs => {
                    return Err(LinuxNamespaceError::Policy(format!(
                        "host-managed VFS mount {} ({:?}) requires Dormant, crun, or gVisor runtime",
                        mount.name, mount.kind
                    )));
                }
            }
        }
        Ok(bind_mounts)
    }

    fn spawn_namespace_holder(
        &self,
        sandbox_dir: &Path,
        rootfs_dir: &Path,
        airgapped: bool,
        bind_mounts: &[(PathBuf, PathBuf, bool)],
    ) -> Result<Child, LinuxNamespaceError> {
        let mut cmd = Command::new(&self.config.unshare_bin);
        cmd.args([
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--ipc",
            "--uts",
        ]);
        if airgapped {
            cmd.arg("--net");
        }
        if bind_mounts.is_empty() {
            cmd.args([
                "--root",
                &rootfs_dir.display().to_string(),
                "/bin/sh",
                "-c",
                "while true; do sleep 3600; done",
            ]);
        } else {
            let quote = |raw: &str| format!("'{}'", raw.replace('\'', "'\\''"));
            let mut setup = Vec::new();
            for (src, dst, ro) in bind_mounts {
                let s = quote(&src.display().to_string());
                let d = quote(&dst.display().to_string());
                setup.push(format!("mount --bind {s} {d}"));
                if *ro {
                    setup.push(format!("mount -o remount,ro,bind {d}"));
                }
            }
            let root_q = quote(&rootfs_dir.display().to_string());
            setup.push(format!(
                "exec chroot {root_q} /bin/sh -c 'while true; do sleep 3600; done'"
            ));
            cmd.args(["/bin/sh", "-c", &setup.join(" && ")]);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn()?;
        let _ = fs::write(sandbox_dir.join("holder.pid"), child.id().to_string());
        Ok(child)
    }

    fn checkpoint_dir(&self, source_sandbox: &str, checkpoint_id: &str) -> PathBuf {
        self.config
            .work_dir
            .join("checkpoints")
            .join(sanitize_name(source_sandbox))
            .join(sanitize_name(checkpoint_id))
    }

    /// Resolves the canonical `.ext4` staging file path for cross-control-plane
    /// persistent volume transfer (Issue #243).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError::Policy`] if `tenant` or `volume_id` is invalid.
    pub(crate) fn migration_volume_path(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<PathBuf, LinuxNamespaceError> {
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(LinuxNamespaceError::Policy)?;
        let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(volume_id, "volume_id")
            .map_err(LinuxNamespaceError::Policy)?;
        Ok(self
            .config
            .work_dir
            .join("migration-staging")
            .join("volumes")
            .join(safe_tenant)
            .join(format!("{safe_vol}.ext4")))
    }

    /// Packs a `linux-ns` persistent volume directory into a portable `.ext4`
    /// image for sparse cross-plane export (Issue #243).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if the source directory is missing or
    /// `mke2fs` fails.
    pub(crate) fn prepare_migration_volume_export(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<PathBuf, LinuxNamespaceError> {
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(LinuxNamespaceError::Policy)?;
        let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(volume_id, "volume_id")
            .map_err(LinuxNamespaceError::Policy)?;
        let vol_dir = self.volumes_root().join(&safe_tenant).join(&safe_vol);
        if !vol_dir.is_dir() {
            return Err(LinuxNamespaceError::Policy(format!(
                "persistent volume directory {} does not exist",
                vol_dir.display()
            )));
        }
        let staged = self.migration_volume_path(tenant, volume_id)?;
        pack_dir_to_ext4(&vol_dir, &staged)?;
        Ok(staged)
    }

    /// Unpacks an imported `.ext4` volume image into the `linux-ns` persistent
    /// volume directory (Issue #243).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if unpacking fails.
    pub(crate) fn finalize_migration_volume_import(
        &self,
        tenant: &str,
        volume_id: &str,
        staged_ext4: &Path,
    ) -> Result<(), LinuxNamespaceError> {
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(LinuxNamespaceError::Policy)?;
        let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(volume_id, "volume_id")
            .map_err(LinuxNamespaceError::Policy)?;
        let vol_dir = self.volumes_root().join(&safe_tenant).join(&safe_vol);
        unpack_ext4_to_dir(staged_ext4, &vol_dir)?;
        let _ = fs::remove_file(staged_ext4);
        Ok(())
    }

    /// Resolves the staging bundle directory for cross-control-plane checkpoint
    /// transfer (Issue #243).
    #[must_use]
    pub(crate) fn migration_checkpoint_dir(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> PathBuf {
        self.config
            .work_dir
            .join("migration-staging")
            .join("checkpoints")
            .join(sanitize_name(source_sandbox))
            .join(sanitize_name(checkpoint_id))
    }

    /// Packs a `linux-ns` checkpoint rootfs directory into a portable
    /// `rootfs.ext4` bundle for sparse cross-plane export (Issue #243).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if the checkpoint is missing or `mke2fs` fails.
    pub(crate) fn prepare_migration_checkpoint_export(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<PathBuf, LinuxNamespaceError> {
        let cp_dir = self.checkpoint_dir(source_sandbox, checkpoint_id);
        let cp_rootfs = cp_dir.join("rootfs");
        if !cp_rootfs.is_dir() {
            return Err(LinuxNamespaceError::CheckpointNotFound(format!(
                "{source_sandbox}:{checkpoint_id}"
            )));
        }
        let out_dir = self.migration_checkpoint_dir(source_sandbox, checkpoint_id);
        fs::create_dir_all(&out_dir)?;
        pack_dir_to_ext4(&cp_rootfs, &out_dir.join("rootfs.ext4"))?;
        let meta_src = cp_dir.join("checkpoint.json");
        if meta_src.is_file() {
            let _ = fs::copy(&meta_src, out_dir.join("checkpoint.json"));
        }
        Ok(out_dir)
    }

    /// Unpacks an imported `rootfs.ext4` checkpoint bundle into the native
    /// `linux-ns` checkpoint directory and ensures `checkpoint.json` exists
    /// (Issue #243).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] if `rootfs.ext4` is missing or unpacking fails.
    pub(crate) fn finalize_migration_checkpoint_import(
        &self,
        target_sandbox: &str,
        checkpoint_id: &str,
        staged_dir: &Path,
    ) -> Result<(), LinuxNamespaceError> {
        let rootfs_ext4 = staged_dir.join("rootfs.ext4");
        if !rootfs_ext4.is_file() {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "imported checkpoint bundle {} is missing rootfs.ext4",
                staged_dir.display()
            )));
        }
        let dst_cp_dir = self.checkpoint_dir(target_sandbox, checkpoint_id);
        let dst_rootfs = dst_cp_dir.join("rootfs");
        fs::create_dir_all(&dst_cp_dir)?;
        unpack_ext4_to_dir(&rootfs_ext4, &dst_rootfs)?;
        let meta = LinuxNsCheckpointMeta {
            image_ref: dst_rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 512,
            policy: SandboxPolicy::default(),
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: BTreeMap::new(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|err| {
            LinuxNamespaceError::CommandFailed(format!("serialize imported checkpoint meta: {err}"))
        })?;
        fs::write(dst_cp_dir.join("checkpoint.json"), meta_bytes)?;
        let _ = fs::remove_dir_all(staged_dir);
        Ok(())
    }

    /// Removes a persisted Linux-namespace checkpoint directory and CAS
    /// manifest, then runs best-effort GC to reclaim unreferenced blobs.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxNamespaceError`] when removing the checkpoint files or
    /// running storage GC fails with a non-contention error.
    pub fn remove_checkpoint(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<mabox_storage::GcReport>, LinuxNamespaceError> {
        let cp_dir = self.checkpoint_dir(source_sandbox, checkpoint_id);
        match fs::remove_dir_all(&cp_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(LinuxNamespaceError::Io(error)),
        }
        self.config
            .storage
            .remove_checkpoint(source_sandbox, checkpoint_id)?;
        match self.config.storage.gc(std::time::SystemTime::now()) {
            Ok(report) => Ok(Some(report)),
            Err(StorageError::GcInProgress) => Ok(None),
            Err(error) => Err(LinuxNamespaceError::Storage(error)),
        }
    }

    fn launch_from_rootfs(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        base_rootfs_dir: &Path,
        apply_mounts: bool,
    ) -> Result<(), LinuxNamespaceError> {
        if self.sandboxes.contains_key(id) {
            return Err(LinuxNamespaceError::AlreadyExists(id.clone()));
        }
        let sandbox_dir = self
            .config
            .work_dir
            .join("sandboxes")
            .join(sanitize_name(id.as_str()));
        let rootfs_dir = sandbox_dir.join("rootfs");
        if sandbox_dir.exists() {
            fs::remove_dir_all(&sandbox_dir)?;
        }
        let copied_bytes = copy_tree_cow_with_hides(base_rootfs_dir, &rootfs_dir, &[])?;
        let volumes_root = self.volumes_root();
        let bind_mounts =
            Self::apply_shadow_mounts(&volumes_root, &rootfs_dir, policy, apply_mounts)?;

        let (proxy_handle, proxy_env) = self.start_proxy(id, &rootfs_dir, policy)?;
        let airgapped = Self::is_airgapped(policy);
        let holder =
            match self.spawn_namespace_holder(&sandbox_dir, &rootfs_dir, airgapped, &bind_mounts) {
                Ok(child) => Some(child),
                Err(error) => {
                    if let Some(mut handle) = proxy_handle {
                        handle.shutdown();
                    }
                    let _ = fs::remove_dir_all(&sandbox_dir);
                    return Err(error);
                }
            };

        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: None,
                paused_storage_bytes: Some(copied_bytes),
            },
        );
        self.sandboxes.insert(
            id.clone(),
            ManagedNsSandbox {
                holder,
                sandbox_dir,
                rootfs_dir,
                spec: spec.clone(),
                policy: policy.clone(),
                airgapped,
                proxy_handle,
                proxy_env,
                active_execs: Arc::new(Mutex::new(HashMap::new())),
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            },
        );
        Ok(())
    }

    fn restore_internal(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        spec_override: Option<&SandboxSpec>,
        policy_override: Option<&SandboxPolicy>,
        apply_mounts: bool,
    ) -> Result<(), LinuxNamespaceError> {
        let cp_dir = self.checkpoint_dir(source_sandbox, &checkpoint.id);
        let meta_path = cp_dir.join("checkpoint.json");
        if !meta_path.is_file() {
            return Err(LinuxNamespaceError::CheckpointNotFound(format!(
                "{source_sandbox}:{}",
                checkpoint.id
            )));
        }
        let meta: LinuxNsCheckpointMeta =
            serde_json::from_slice(&fs::read(&meta_path)?).map_err(|error| {
                LinuxNamespaceError::CommandFailed(format!("corrupt checkpoint.json: {error}"))
            })?;
        let spec = if let Some(override_spec) = spec_override {
            let mut merged = override_spec.clone();
            if merged.image_ref.trim().is_empty() {
                merged.image_ref = meta.image_ref;
            }
            merged
        } else {
            SandboxSpec {
                image_ref: meta.image_ref,
                vcpu_count: meta.vcpu_count,
                memory_mib: meta.memory_mib,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            }
        };
        let policy = policy_override.cloned().unwrap_or(meta.policy);
        self.launch_from_rootfs(id, &spec, &policy, &cp_dir.join("rootfs"), apply_mounts)
    }
}

impl Drop for LinuxNamespaceRuntime {
    fn drop(&mut self) {
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
    }
}

impl RuntimeControl for LinuxNamespaceRuntime {
    type Error = LinuxNamespaceError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        if let Some(golden) = &policy.template_snapshot {
            let cp_dir = self.checkpoint_dir(&golden.source_sandbox, &golden.checkpoint_id);
            if cp_dir.join("checkpoint.json").is_file() {
                let cp_ref = CheckpointRef::new(golden.checkpoint_id.clone());
                // Issue #284: Template Golden Snapshots do not hold the
                // caller's shadow mounts; apply them on fresh launch.
                return self.restore_internal(
                    id,
                    &golden.source_sandbox,
                    &cp_ref,
                    Some(spec),
                    Some(policy),
                    true,
                );
            }
        }
        let base_rootfs = self.resolve_base_rootfs(spec)?;
        self.launch_from_rootfs(id, spec, policy, &base_rootfs, true)
    }

    #[allow(clippy::too_many_lines)]
    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        if sandbox.lifecycle.is_paused() {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "cannot exec in paused sandbox {id}"
            )));
        }
        let holder_pid =
            sandbox.holder.as_ref().map(Child::id).ok_or_else(|| {
                LinuxNamespaceError::CommandFailed("sandbox holder stopped".into())
            })?;

        let mut cmd = Command::new(&self.config.nsenter_bin);
        cmd.arg("--target").arg(holder_pid.to_string()).args([
            "--preserve-credentials",
            "--user",
            "--mount",
            "--pid",
            "--ipc",
            "--uts",
        ]);
        if sandbox.airgapped {
            cmd.arg("--net");
        }
        cmd.arg(format!("--root={}", sandbox.rootfs_dir.display()));
        if let Some(cwd) = request
            .cwd
            .as_deref()
            .or(sandbox.policy.template_workdir.as_deref())
        {
            cmd.arg(format!("--wd={cwd}"));
        }
        cmd.arg("--").arg(&request.program).args(&request.args);
        cmd.env_clear();
        cmd.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        cmd.env("HOME", "/root");
        for (k, v) in &sandbox.policy.template_env {
            cmd.env(k, v);
        }
        for (k, v) in &sandbox.proxy_env {
            cmd.env(k, v);
        }
        for (k, v) in &request.env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        // Drain stdout and stderr concurrently BEFORE waiting so child output
        // exceeding the 64 KiB OS pipe buffer never deadlocks `try_wait()`.
        let stdout_handle = child
            .stdout
            .take()
            .map(|out| spawn_bounded_pipe_reader(out, MAX_EXEC_OUTPUT_BYTES));
        let stderr_handle = child
            .stderr
            .take()
            .map(|err| spawn_bounded_pipe_reader(err, MAX_EXEC_OUTPUT_BYTES));

        let timeout = request
            .timeout_ms
            .map_or_else(|| Duration::from_secs(60), Duration::from_millis);
        let deadline = Instant::now() + timeout;

        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                None => thread::sleep(Duration::from_millis(2)),
            }
        };

        let stdout = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        if let Some(handle) = &sandbox.proxy_handle {
            let proxy_stats = handle.stats();
            self.last_telemetry.insert(
                id.clone(),
                SandboxTelemetrySnapshot {
                    proxy_egress_bytes: Some(
                        proxy_stats.bytes_tx.saturating_add(proxy_stats.bytes_rx),
                    ),
                    paused_storage_bytes: None,
                },
            );
        }

        let exit_code = if timed_out {
            124
        } else {
            exit_status.code().unwrap_or(-1)
        };
        Ok(GuestExecResult {
            stdout,
            stderr,
            exit_code,
        })
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstancePausePlan;
        let sandbox = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        let plan = sandbox
            .lifecycle
            .plan_pause()
            .map_err(|_| LinuxNamespaceError::NotFound(id.clone()))?;
        if plan == InstancePausePlan::AlreadyPausedNoOp {
            return Ok(());
        }
        if plan.should_fence_before_pause()
            && let Some(handle) = sandbox.proxy_handle.as_ref()
        {
            handle.fence();
        }
        #[cfg(unix)]
        if let Some(holder) = &sandbox.holder
            && let Ok(pid) = i32::try_from(holder.id())
        {
            use nix::sys::signal::{Signal, kill};
            use nix::unistd::Pid;
            let _ = kill(Pid::from_raw(pid), Signal::SIGSTOP);
        }
        let _ = sandbox.lifecycle.commit_paused();
        Ok(())
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        if !sandbox.lifecycle.is_paused() {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "sandbox {id} must be paused before snapshot"
            )));
        }
        let cp_dir = self.checkpoint_dir(id.as_str(), &checkpoint.id);
        let cp_rootfs = cp_dir.join("rootfs");
        if cp_rootfs.exists() {
            fs::remove_dir_all(&cp_rootfs)?;
        }
        let bytes = copy_tree_cow_with_hides(&sandbox.rootfs_dir, &cp_rootfs, &[])?;
        let mut sanitized = sandbox.policy.clone();
        sanitized.ensure_secret_placeholders();
        let meta = LinuxNsCheckpointMeta {
            image_ref: sandbox.spec.image_ref.clone(),
            vcpu_count: sandbox.spec.vcpu_count,
            memory_mib: sandbox.spec.memory_mib,
            policy: sanitized,
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: BTreeMap::new(),
        };
        fs::write(
            cp_dir.join("checkpoint.json"),
            serde_json::to_vec_pretty(&meta).map_err(|error| {
                LinuxNamespaceError::CommandFailed(format!("serialize checkpoint meta: {error}"))
            })?,
        )?;
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: None,
                paused_storage_bytes: Some(bytes),
            },
        );
        Ok(())
    }

    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        if !matches!(
            sandbox.lifecycle,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen
                | mabox_core::fsm::node::RuntimeInstancePhase::RunningQuarantined
        ) {
            return Err(LinuxNamespaceError::CommandFailed(format!(
                "sandbox {id} must be Running for live_disk_snapshot (phase={:?})",
                sandbox.lifecycle
            )));
        }
        // Non-negotiable invariant: NEVER send SIGSTOP and NEVER fence proxy egress.
        let cp_dir = self.checkpoint_dir(id.as_str(), &checkpoint.id);
        let cp_rootfs = cp_dir.join("rootfs");
        if cp_rootfs.exists() {
            fs::remove_dir_all(&cp_rootfs)?;
        }
        let bytes = copy_tree_cow_with_hides(&sandbox.rootfs_dir, &cp_rootfs, &[])?;
        let mut sanitized = sandbox.policy.clone();
        sanitized.ensure_secret_placeholders();
        let meta = LinuxNsCheckpointMeta {
            image_ref: sandbox.spec.image_ref.clone(),
            vcpu_count: sandbox.spec.vcpu_count,
            memory_mib: sandbox.spec.memory_mib,
            policy: sanitized,
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: metadata.clone(),
        };
        fs::write(
            cp_dir.join("checkpoint.json"),
            serde_json::to_vec_pretty(&meta).map_err(|error| {
                LinuxNamespaceError::CommandFailed(format!("serialize checkpoint meta: {error}"))
            })?,
        )?;
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: None,
                paused_storage_bytes: Some(bytes),
            },
        );
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        self.restore_internal(id, source, checkpoint, None, None, false)
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        self.restore_internal(id, source, checkpoint, None, Some(policy), false)
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, None, None, false)
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, None, Some(policy), false)
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_internal(
            id,
            source_sandbox,
            checkpoint,
            Some(spec),
            Some(policy),
            false,
        )
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstanceResumePlan;
        let sandbox = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        let plan = sandbox
            .lifecycle
            .plan_resume()
            .map_err(|_| LinuxNamespaceError::NotFound(id.clone()))?;
        if plan == InstanceResumePlan::AlreadyRunningNoOp {
            return Ok(());
        }
        #[cfg(unix)]
        if let Some(holder) = &sandbox.holder
            && let Ok(pid) = i32::try_from(holder.id())
        {
            use nix::sys::signal::{Signal, kill};
            use nix::unistd::Pid;
            let _ = kill(Pid::from_raw(pid), Signal::SIGCONT);
        }
        if let Some(handle) = sandbox.proxy_handle.as_ref() {
            handle.unfence();
        }
        let _ = sandbox.lifecycle.commit_resumed(true);
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let Some(mut sandbox) = self.sandboxes.remove(id) else {
            return Ok(());
        };
        sandbox.lifecycle.mark_destroyed();
        if let Some(mut handle) = sandbox.proxy_handle.take() {
            handle.fence();
            handle.shutdown();
        }
        if let Some(mut holder) = sandbox.holder.take() {
            let _ = holder.kill();
            let _ = holder.wait();
        }
        let _ = fs::remove_dir_all(&sandbox.sandbox_dir);
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if let Some(sandbox) = self.sandboxes.get_mut(id) {
            if let Some(handle) = sandbox.proxy_handle.as_ref() {
                handle.fence();
            }
            let _ = sandbox.lifecycle.commit_quarantine_fence();
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes.get(id).is_some_and(|sandbox| {
            sandbox.lifecycle.is_egress_fenced()
                || sandbox
                    .proxy_handle
                    .as_ref()
                    .is_some_and(ProxyServerHandle::is_fenced)
        })
    }

    fn copy_host_file_into_sandbox(
        &mut self,
        id: &SandboxId,
        host_src: &Path,
        dest: &str,
        mode: u32,
    ) -> Result<Option<u64>, Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| LinuxNamespaceError::NotFound(id.clone()))?;
        let host_dest = resolve_confined_rootfs_path(&sandbox.rootfs_dir, dest, true)
            .map_err(|e| LinuxNamespaceError::CommandFailed(e.to_string()))?;
        if let Some(parent) = host_dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let copied = fs::copy(host_src, &host_dest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&host_dest, fs::Permissions::from_mode(mode & 0o7777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(Some(copied))
    }
}

fn sanitize_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "sandbox".to_owned()
    } else {
        out
    }
}

fn normalize_hide_path(raw: &str) -> Result<PathBuf, LinuxNamespaceError> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(LinuxNamespaceError::Policy(
            "hide_paths entry must not be empty".to_owned(),
        ));
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LinuxNamespaceError::Policy(format!(
                    "hide_paths entry {raw:?} must be a safe relative path"
                )));
            }
        }
    }
    Ok(normalized)
}

fn copy_tree_cow_with_hides(
    src: &Path,
    dst: &Path,
    hide_paths: &[String],
) -> Result<u64, LinuxNamespaceError> {
    let hides: Vec<PathBuf> = hide_paths
        .iter()
        .map(|raw| normalize_hide_path(raw))
        .collect::<Result<_, _>>()?;
    copy_tree_recursive(src, dst, Path::new(""), &hides)
}

fn copy_tree_recursive(
    src_root: &Path,
    dst_root: &Path,
    rel: &Path,
    hides: &[PathBuf],
) -> Result<u64, LinuxNamespaceError> {
    let src_dir = if rel.as_os_str().is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel)
    };
    let dst_dir = if rel.as_os_str().is_empty() {
        dst_root.to_path_buf()
    } else {
        dst_root.join(rel)
    };
    fs::create_dir_all(&dst_dir)?;
    let mut total_bytes = 0_u64;
    for entry in fs::read_dir(&src_dir)? {
        let entry = entry?;
        let child_rel = rel.join(entry.file_name());
        if hides
            .iter()
            .any(|hide| child_rel == *hide || child_rel.starts_with(hide))
        {
            continue;
        }
        let file_type = entry.file_type()?;
        let dst_path = dst_root.join(&child_rel);
        if file_type.is_symlink() {
            let target = fs::read_link(entry.path())?;
            let targets_hidden = if hides.is_empty() {
                false
            } else {
                let mut stack: Vec<std::ffi::OsString> = Vec::new();
                if let Some(parent) = child_rel.parent() {
                    for comp in parent.components() {
                        if let Component::Normal(part) = comp {
                            stack.push(part.to_os_string());
                        }
                    }
                }
                let mut escaped = false;
                for comp in target.components() {
                    match comp {
                        Component::CurDir => {}
                        Component::ParentDir => {
                            if stack.pop().is_none() {
                                escaped = true;
                                break;
                            }
                        }
                        Component::Normal(part) => stack.push(part.to_os_string()),
                        Component::RootDir | Component::Prefix(_) => {
                            escaped = true;
                            break;
                        }
                    }
                }
                if escaped {
                    false
                } else {
                    let resolved_rel: PathBuf = stack.into_iter().collect();
                    hides
                        .iter()
                        .any(|hide| resolved_rel == *hide || resolved_rel.starts_with(hide))
                }
            };
            if !targets_hidden {
                #[cfg(unix)]
                {
                    let _ = fs::remove_file(&dst_path);
                    std::os::unix::fs::symlink(&target, &dst_path)?;
                }
            }
        } else if file_type.is_dir() {
            total_bytes = total_bytes
                .saturating_add(copy_tree_recursive(src_root, dst_root, &child_rel, hides)?);
        } else if file_type.is_file() {
            let outcome = clone_file_cow(&entry.path(), &dst_path)?;
            if let Ok(meta) = entry.metadata() {
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
            total_bytes = total_bytes.saturating_add(outcome.bytes);
        }
    }
    Ok(total_bytes)
}

fn resolve_safe_rootfs_mount_path(
    rootfs_dir: &Path,
    mount_path: &str,
) -> Result<PathBuf, LinuxNamespaceError> {
    if mount_path.is_empty() || mount_path.as_bytes().contains(&0) {
        return Err(LinuxNamespaceError::Policy(format!(
            "invalid mount path {mount_path:?}"
        )));
    }
    let mut clean_rel = PathBuf::new();
    for component in Path::new(mount_path).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => clean_rel.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(LinuxNamespaceError::Policy(format!(
                    "mount path {mount_path:?} must not contain '..' or path prefixes"
                )));
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(LinuxNamespaceError::Policy(format!(
            "mount path {mount_path:?} must not target root '/'"
        )));
    }
    let dst = rootfs_dir.join(&clean_rel);
    if let Ok(canonical_root) = fs::canonicalize(rootfs_dir) {
        let mut probe = canonical_root.clone();
        for comp in clean_rel.components() {
            if let Component::Normal(seg) = comp {
                probe.push(seg);
                if probe.exists() || fs::symlink_metadata(&probe).is_ok() {
                    if let Ok(resolved) = fs::canonicalize(&probe)
                        && !resolved.starts_with(&canonical_root)
                    {
                        return Err(LinuxNamespaceError::Policy(format!(
                            "mount path {mount_path:?} escapes rootfs via symlink"
                        )));
                    }
                } else {
                    break;
                }
            }
        }
    }
    Ok(dst)
}

fn spawn_bounded_pipe_reader<R: io::Read + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0_u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = max_bytes.saturating_sub(out.len());
                    if remaining > 0 {
                        out.extend_from_slice(&buf[..n.min(remaining)]);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        out
    })
}

fn set_tree_readonly(dir: &Path) -> Result<(), LinuxNamespaceError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            set_tree_readonly(&path)?;
        }
        let mut perms = fs::metadata(&path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms)?;
    }
    Ok(())
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        } else if ft.is_file()
            && let Ok(meta) = entry.metadata()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn find_e2fs_tool(name: &str) -> PathBuf {
    for prefix in ["/sbin", "/usr/sbin", "/opt/homebrew/opt/e2fsprogs/sbin"] {
        let candidate = Path::new(prefix).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

fn compute_ext4_pack_size_mib(data_bytes: u64) -> u64 {
    (data_bytes / 1_048_576)
        .saturating_mul(2)
        .saturating_add(64)
}

fn pack_dir_to_ext4(src_dir: &Path, dst_ext4: &Path) -> Result<(), LinuxNamespaceError> {
    if let Some(parent) = dst_ext4.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(dst_ext4);
    let data_bytes = dir_size_bytes(src_dir);
    let size_mib = compute_ext4_pack_size_mib(data_bytes);
    let mke2fs = find_e2fs_tool("mke2fs");
    let output = Command::new(&mke2fs)
        .args(["-t", "ext4", "-F", "-q", "-d"])
        .arg(src_dir)
        .arg(dst_ext4)
        .arg(format!("{size_mib}M"))
        .output()
        .map_err(|err| {
            LinuxNamespaceError::CommandFailed(format!(
                "failed invoking {} to pack ext4 image: {err}",
                mke2fs.display()
            ))
        })?;
    if !output.status.success() {
        return Err(LinuxNamespaceError::CommandFailed(format!(
            "mke2fs failed packing {}: {}",
            src_dir.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn try_unpack_ext4_via_loop_mount_with(
    src_ext4: &Path,
    dst_dir: &Path,
    mount_bin: &Path,
    cp_bin: &Path,
    umount_bin: &Path,
) -> Result<bool, LinuxNamespaceError> {
    let tmp_mnt = dst_dir.with_extension(format!("mnt.{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_mnt);
    if fs::create_dir_all(&tmp_mnt).is_err() {
        return Ok(false);
    }
    let mounted = Command::new(mount_bin)
        .args(["-o", "loop,ro"])
        .arg(src_ext4)
        .arg(&tmp_mnt)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !mounted {
        let _ = fs::remove_dir_all(&tmp_mnt);
        return Ok(false);
    }
    let copy_out = Command::new(cp_bin)
        .args(["-a"])
        .arg(format!("{}/.", tmp_mnt.display()))
        .arg(dst_dir)
        .output();
    let _ = Command::new(umount_bin).arg(&tmp_mnt).status();
    let _ = fs::remove_dir_all(&tmp_mnt);
    match copy_out {
        Ok(out) if out.status.success() => {
            let _ = fs::remove_dir(dst_dir.join("lost+found"));
            Ok(true)
        }
        Ok(out) => Err(LinuxNamespaceError::CommandFailed(format!(
            "cp -a failed unpacking {}: {}",
            src_ext4.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
        Err(err) => Err(LinuxNamespaceError::Io(err)),
    }
}

fn unpack_ext4_to_dir(src_ext4: &Path, dst_dir: &Path) -> Result<(), LinuxNamespaceError> {
    if dst_dir.exists() {
        fs::remove_dir_all(dst_dir)?;
    }
    fs::create_dir_all(dst_dir)?;

    // Prefer loop mount + `cp -a` when permitted (preserves all symlinks,
    // permissions, and special files bit-for-bit); fall back to unprivileged
    // `debugfs rdump` when running without CAP_SYS_ADMIN.
    if try_unpack_ext4_via_loop_mount_with(
        src_ext4,
        dst_dir,
        Path::new("mount"),
        Path::new("cp"),
        Path::new("umount"),
    )? {
        return Ok(());
    }

    let debugfs = find_e2fs_tool("debugfs");
    let rdump_cmd = format!("rdump / {}", dst_dir.display());
    let output = Command::new(&debugfs)
        .args(["-R", &rdump_cmd])
        .arg(src_ext4)
        .output()
        .map_err(|err| {
            LinuxNamespaceError::CommandFailed(format!(
                "failed invoking {} to unpack ext4 image: {err}",
                debugfs.display()
            ))
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() || stderr.contains("Filesystem not open") {
        return Err(LinuxNamespaceError::CommandFailed(format!(
            "debugfs failed unpacking {}: {}",
            src_ext4.display(),
            stderr.trim()
        )));
    }
    let _ = fs::remove_dir(dst_dir.join("lost+found"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_safe_rootfs_mount_path_rejects_traversal_and_root() {
        let base = std::env::temp_dir().join(format!("mbx-lns-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");

        assert!(resolve_safe_rootfs_mount_path(&rootfs, "/../../etc").is_err());
        assert!(resolve_safe_rootfs_mount_path(&rootfs, "/workspace/../../../victim").is_err());
        assert!(resolve_safe_rootfs_mount_path(&rootfs, "/").is_err());
        assert!(resolve_safe_rootfs_mount_path(&rootfs, "").is_err());

        let ok = resolve_safe_rootfs_mount_path(&rootfs, "/workspace/app").expect("valid path");
        assert_eq!(ok, rootfs.join("workspace/app"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bounded_pipe_reader_drains_large_payload_without_blocking() {
        let data = vec![b'a'; 128 * 1024];
        let cursor = io::Cursor::new(data);
        let out = spawn_bounded_pipe_reader(cursor, 1024)
            .join()
            .expect("reader thread");
        assert_eq!(out.len(), 1024);
    }

    fn unique_lns_dir(prefix: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!(
            "mabox-lns-{prefix}-{}-{id}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir lns temp");
        dir
    }

    #[cfg(unix)]
    fn write_mock_ns_scripts(dir: &Path) -> (PathBuf, PathBuf) {
        let unshare = dir.join("fake-unshare.sh");
        crate::test_script_util::write_executable_test_script(
            &unshare,
            "#!/bin/sh\nwhile true; do sleep 60; done\n",
        );

        let nsenter = dir.join("fake-nsenter.sh");
        crate::test_script_util::write_executable_test_script(
            &nsenter,
            concat!(
                "#!/bin/sh\n",
                "case \"$*\" in\n",
                "  *\"sleep-forever\"*) exec sleep 5 ;;\n",
                "  *\"reap-early\"*) (sleep 0.25) & printf 'ready\\n'; exit 0 ;;\n",
                "  *) printf 'mock-nsenter-ok\\n'; exit 0 ;;\n",
                "esac\n"
            ),
        );
        (unshare, nsenter)
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_ns_exec_handle_covers_streaming_signal_fs_and_archive_rpcs() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_lns_dir("exec-handle");
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(rootfs.join("existing")).expect("mkdir rootfs");
        fs::write(rootfs.join("data.txt"), b"0123456789").expect("write data.txt");
        let (_unshare, nsenter) = write_mock_ns_scripts(&dir);

        let handle = LinuxNamespaceExecHandle {
            nsenter_bin: nsenter,
            holder_pid: std::process::id(),
            rootfs_dir: rootfs.clone(),
            airgapped: false,
            template_env: BTreeMap::new(),
            proxy_env: BTreeMap::new(),
            template_workdir: None,
            active_execs: Arc::new(Mutex::new(HashMap::new())),
        };

        // 0. Guard exact archive/output byte cap constants against arithmetic mutations.
        assert_eq!(MAX_EXEC_OUTPUT_BYTES, 16_777_216);
        assert_eq!(DEFAULT_MAX_ARCHIVE_BYTES, 268_435_456);

        // 1. exec & exec_streaming happy path + timeout exit_code 124.
        let direct_ok = handle
            .exec(&ExecRequest {
                request_id: 9,
                program: "/bin/echo".to_owned(),
                args: vec!["hi".to_owned()],
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: Some(2_000),
            })
            .expect("exec ok");
        assert_eq!(direct_ok.exit_code, 0);
        assert_eq!(direct_ok.stdout, b"mock-nsenter-ok\n");

        let mut streamed = Vec::new();
        let ok = handle
            .exec_streaming(
                &ExecRequest {
                    request_id: 10,
                    program: "/bin/echo".to_owned(),
                    args: vec!["hi".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(2_000),
                },
                Some("op-ok"),
                &mut |_, b| streamed.extend_from_slice(b),
            )
            .expect("exec_streaming ok");
        assert_eq!(ok.exit_code, 0);
        assert_eq!(streamed, b"mock-nsenter-ok\n");
        assert_eq!(handle.list_processes().expect("list").len(), 0);

        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        let timed = handle
            .exec_streaming(
                &ExecRequest {
                    request_id: 11,
                    program: "sleep-forever".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(150),
                },
                Some("op-timeout"),
                &mut noop,
            )
            .expect("timeout returns Ok with exit_code 124");
        assert_eq!(timed.exit_code, 124);

        // 2. signal_exec lookup by request_id: non-matching vs matching.
        let mut sleeper = Command::new("/bin/sh")
            .args(["-c", "exec sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeper");
        let pid = sleeper.id();
        handle.active_execs.lock().expect("lock").insert(
            "req:77".to_owned(),
            LinuxNsActiveExec {
                request_id: 77,
                exec_id: None,
                pid,
                program: "sleep".to_owned(),
                started_unix_ms: 1,
            },
        );
        let miss = handle
            .signal_exec(Some(999), None, ExecSignal::Terminate)
            .expect("miss");
        assert!(!miss.delivered && miss.pid.is_none());
        let hit = handle
            .signal_exec(Some(77), None, ExecSignal::Terminate)
            .expect("hit");
        assert!(hit.delivered && hit.pid == Some(pid));
        handle.active_execs.lock().expect("lock").clear();
        let _ = sleeper.wait();

        // 3. read_file: full, exact limit, under limit.
        let rf_all = handle.read_file("/data.txt", None).expect("read all");
        assert_eq!(rf_all.data, b"0123456789");
        assert!(!rf_all.truncated);
        let rf_eq = handle.read_file("/data.txt", Some(10)).expect("read exact");
        assert_eq!(rf_eq.data, b"0123456789");
        assert!(!rf_eq.truncated);
        let rf_trunc = handle.read_file("/data.txt", Some(5)).expect("read trunc");
        assert_eq!(rf_trunc.data, b"01234");
        assert!(rf_trunc.truncated);

        // 4. write_file: reject "/", reject missing parent when create_parents=false,
        //    succeed with existing parent & created parent, and check exact mode masking.
        assert!(handle.write_file("/", b"x".to_vec(), None, true).is_err());
        assert!(
            handle
                .write_file("/missing/file.txt", b"abc".to_vec(), None, false)
                .is_err()
        );
        let w_exist = handle
            .write_file("/existing/a.txt", b"abcd".to_vec(), Some(0o640), false)
            .expect("write existing parent");
        assert_eq!(w_exist, 4);
        let mode_a = fs::metadata(rootfs.join("existing/a.txt"))
            .expect("meta a")
            .permissions()
            .mode();
        assert_eq!(mode_a & 0o777, 0o640);

        let w_new = handle
            .write_file(
                "/created/sub/b.txt",
                b"hello world".to_vec(),
                Some(0o100_640),
                true,
            )
            .expect("write new parent");
        assert_eq!(w_new, 11);
        let mode_b = fs::metadata(rootfs.join("created/sub/b.txt"))
            .expect("meta b")
            .permissions()
            .mode();
        assert_eq!(mode_b & 0o777, 0o640);

        // 5. stat_path: missing returns default (exists=false), escaping symlink errors,
        //    file & dir return metadata.
        let st_missing = handle.stat_path("/no-such-file").expect("stat missing");
        assert!(!st_missing.exists && !st_missing.is_file && !st_missing.is_dir);
        std::os::unix::fs::symlink("/etc/passwd", rootfs.join("escape_link"))
            .expect("create escaping symlink");
        assert!(
            handle.stat_path("/escape_link").is_err(),
            "non-'No such file' GVisorRuntimeError::Fs (symlink escape) must error"
        );
        let st_file = handle.stat_path("/data.txt").expect("stat file");
        assert!(st_file.exists && st_file.is_file && st_file.size_bytes == 10);
        let st_dir = handle.stat_path("/existing").expect("stat dir");
        assert!(st_dir.exists && st_dir.is_dir && st_dir.size_bytes == 0);

        // Non-TimedOut IO error from `stream_child_output_with_limits` (reaped child -> ECHILD)
        // must surface as `Err(LinuxNamespaceError::Io(_))`, never `Ok(exit_code=124)`.
        let handle_for_reap = handle.clone();
        let mut reaped = false;
        let reap_res = handle.exec_streaming(
            &ExecRequest {
                request_id: 99,
                program: "reap-early".to_owned(),
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: Some(5_000),
            },
            Some("op-reap"),
            &mut |_stream, _chunk| {
                if !reaped {
                    reaped = true;
                    if let Ok(procs) = handle_for_reap.list_processes()
                        && let Some(p) = procs.iter().find(|p| p.request_id == 99)
                        && let Ok(raw_pid) = i32::try_from(p.pid)
                    {
                        let _ = nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(raw_pid), None);
                    }
                }
            },
        );
        assert!(
            matches!(reap_res, Err(LinuxNamespaceError::Io(_))),
            "reaped child ECHILD must return Err(Io), got {reap_res:?}"
        );

        // 6. list_dir: directory succeeds, file errors.
        let listed = handle.list_dir("/existing").expect("list dir");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "a.txt");
        assert!(handle.list_dir("/data.txt").is_err());

        // 7. archive_upload: existing dir, missing dir (create_parents false/true), exact & over limit.
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let payload = b"tar-body";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "hello.txt", &payload[..])
                .expect("append tar entry");
            builder.finish().expect("finish tar");
        }
        let tar_len = tar_bytes.len() as u64;

        let up_exist = handle
            .archive_upload(
                "/existing",
                false,
                Some(tar_len),
                &mut io::Cursor::new(&tar_bytes),
            )
            .expect("upload to existing dir at exact limit");
        assert_eq!(up_exist.total_bytes, tar_len);
        assert_eq!(up_exist.entries, 1);
        assert_eq!(
            fs::read(rootfs.join("existing/hello.txt")).expect("read unpacked"),
            b"tar-body"
        );

        assert!(
            handle
                .archive_upload(
                    "/no-such-dest",
                    false,
                    Some(tar_len),
                    &mut io::Cursor::new(&tar_bytes),
                )
                .is_err()
        );
        assert!(
            handle
                .archive_upload(
                    "/new-dest",
                    true,
                    Some(tar_len - 1),
                    &mut io::Cursor::new(&tar_bytes),
                )
                .is_err()
        );
        let up_created = handle
            .archive_upload(
                "/new-dest/sub",
                true,
                Some(tar_len),
                &mut io::Cursor::new(&tar_bytes),
            )
            .expect("upload with create_parents");
        assert_eq!(up_created.entries, 1);
        assert_eq!(
            fs::read(rootfs.join("new-dest/sub/hello.txt")).expect("read unpacked 2"),
            b"tar-body"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_ns_runtime_covers_orphan_reclaim_proxy_restores_copy_and_template_build() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_lns_dir("runtime-full");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir base rootfs");
        fs::write(base_rootfs.join("etc/os-release"), b"mabox\n").expect("write os-release");
        let (unshare, nsenter) = write_mock_ns_scripts(&dir);

        let mut cfg = LinuxNamespaceConfig::new(dir.join("work"), &base_rootfs);
        cfg.unshare_bin = unshare;
        cfg.nsenter_bin = nsenter;
        cfg.secret_overrides
            .insert("env://API_KEY".to_owned(), "real-secret-value".to_owned());
        let mut rt = LinuxNamespaceRuntime::new(cfg);

        // 1. reclaim_stale_orphan_sandbox_dirs: missing dir -> 0, fresh -> 0, stale -> 2.
        assert_eq!(
            rt.reclaim_stale_orphan_sandbox_dirs(&HashSet::new(), Duration::ZERO)
                .expect("reclaim missing root"),
            0
        );
        let sb_root = dir.join("work/sandboxes");
        fs::create_dir_all(sb_root.join("orphan-1")).expect("mkdir o1");
        fs::create_dir_all(sb_root.join("orphan-2")).expect("mkdir o2");
        fs::create_dir_all(sb_root.join("active-1")).expect("mkdir a1");
        let mut active = HashSet::new();
        active.insert("active-1".to_owned());
        assert_eq!(
            rt.reclaim_stale_orphan_sandbox_dirs(&active, Duration::from_secs(3600))
                .expect("reclaim fresh"),
            0
        );
        assert!(sb_root.join("orphan-1").is_dir());
        assert_eq!(
            rt.reclaim_stale_orphan_sandbox_dirs(&active, Duration::ZERO)
                .expect("reclaim stale"),
            2
        );
        assert!(!sb_root.join("orphan-1").exists());
        assert!(!sb_root.join("orphan-2").exists());
        assert!(sb_root.join("active-1").is_dir());

        // 2. start_proxy: default policy -> None + empty; restricted+secret -> Some + CA + env.
        let sb_proxy = SandboxId::new("sb-proxy").expect("id");
        let proxy_rootfs = dir.join("proxy-rootfs");
        fs::create_dir_all(&proxy_rootfs).expect("mkdir proxy rootfs");
        let (no_handle, no_env) = rt
            .start_proxy(&sb_proxy, &proxy_rootfs, &SandboxPolicy::default())
            .expect("default no proxy");
        assert!(no_handle.is_none() && no_env.is_empty());

        let mut proxy_policy = SandboxPolicy::default();
        proxy_policy.network.default_egress = NetworkAction::Deny;
        proxy_policy.network.allowed_hosts = vec!["api.example.com".to_owned()];
        proxy_policy.secrets.push(mabox_control::SecretBinding {
            env_name: "MY_API_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "env://API_KEY".to_owned(),
        });
        let (proxy_handle, proxy_env) = rt
            .start_proxy(&sb_proxy, &proxy_rootfs, &proxy_policy)
            .expect("start_proxy");
        let mut proxy_handle = proxy_handle.expect("proxy handle must be Some");
        assert!(
            proxy_env
                .get("HTTP_PROXY")
                .is_some_and(|v| v.starts_with("http://127.0.0.1:"))
        );
        assert_eq!(
            proxy_env.get("SSL_CERT_FILE").map(String::as_str),
            Some(SANDBOX_PROXY_CA_PATH)
        );
        assert!(proxy_rootfs.join(SANDBOX_PROXY_CA_REL).is_file());
        proxy_handle.shutdown();

        // 3. launch_with_policy + copy_host_file_into_sandbox + pause + snapshot + all 5 restores.
        let sb_id = SandboxId::new("sb-lns-1").expect("id");
        let spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.launch_with_policy(&sb_id, &spec, &proxy_policy)
            .expect("launch_with_policy");
        assert!(
            rt.observed_egress_hosts_handle(&sb_id).is_some(),
            "proxied linux_ns sandbox must expose observed_egress_hosts_handle"
        );
        assert!(
            rt.observed_egress_hosts_handle(&SandboxId::new("missing-lns").expect("missing id"))
                .is_none()
        );
        let live_rootfs = rt.sandbox_rootfs_dir(&sb_id).expect("rootfs dir");
        assert!(live_rootfs.join("etc/os-release").is_file());

        let host_src = dir.join("payload.bin");
        fs::write(&host_src, b"1234567").expect("write payload");
        let copied = rt
            .copy_host_file_into_sandbox(&sb_id, &host_src, "/opt/copied.bin", 0o640)
            .expect("copy_host_file_into_sandbox");
        assert_eq!(copied, Some(7));
        assert_eq!(
            fs::read(live_rootfs.join("opt/copied.bin")).expect("read copied"),
            b"1234567"
        );
        let copied_mode = fs::metadata(live_rootfs.join("opt/copied.bin"))
            .expect("meta copied")
            .permissions()
            .mode();
        assert_eq!(copied_mode & 0o777, 0o640);

        let cp = CheckpointRef::new("cp-1");
        rt.pause(&sb_id).expect("pause");
        rt.snapshot(&sb_id, &cp).expect("snapshot");
        rt.destroy(&sb_id).expect("destroy");

        // All 5 restore entrypoints must recreate sandbox rootfs with persisted marker file.
        rt.restore(&sb_id, &cp).expect("restore");
        assert!(
            rt.sandbox_rootfs_dir(&sb_id)
                .expect("restored rootfs")
                .join("opt/copied.bin")
                .is_file()
        );
        rt.destroy(&sb_id).expect("destroy after restore");

        rt.restore_with_policy(&sb_id, &cp, &SandboxPolicy::default())
            .expect("restore_with_policy");
        assert!(
            rt.sandbox_rootfs_dir(&sb_id)
                .expect("restored rootfs 2")
                .join("opt/copied.bin")
                .is_file()
        );
        rt.destroy(&sb_id)
            .expect("destroy after restore_with_policy");

        let fork1 = SandboxId::new("sb-lns-fork-1").expect("fork1");
        rt.restore_from(&fork1, sb_id.as_str(), &cp)
            .expect("restore_from");
        assert!(
            rt.sandbox_rootfs_dir(&fork1)
                .expect("fork1 rootfs")
                .join("opt/copied.bin")
                .is_file()
        );
        rt.destroy(&fork1).expect("destroy fork1");

        let fork2 = SandboxId::new("sb-lns-fork-2").expect("fork2");
        rt.restore_from_with_policy(&fork2, sb_id.as_str(), &cp, &SandboxPolicy::default())
            .expect("restore_from_with_policy");
        assert!(
            rt.sandbox_rootfs_dir(&fork2)
                .expect("fork2 rootfs")
                .join("opt/copied.bin")
                .is_file()
        );
        rt.destroy(&fork2).expect("destroy fork2");

        let fork3 = SandboxId::new("sb-lns-fork-3").expect("fork3");
        rt.restore_from_with_spec_and_policy(
            &fork3,
            &spec,
            sb_id.as_str(),
            &cp,
            &SandboxPolicy::default(),
        )
        .expect("restore_from_with_spec_and_policy");
        assert!(
            rt.sandbox_rootfs_dir(&fork3)
                .expect("fork3 rootfs")
                .join("opt/copied.bin")
                .is_file()
        );
        rt.destroy(&fork3).expect("destroy fork3");

        assert!(matches!(
            rt.restore_from(&fork3, "missing-sb", &CheckpointRef::new("missing-cp")),
            Err(LinuxNamespaceError::CheckpointNotFound(_))
        ));

        // 4. build_template_with_parent with local rootfs dir.
        let mut tmpl_spec: TemplateSpec =
            serde_json::from_str(&format!(r#"{{"base_image":"{}"}}"#, base_rootfs.display()))
                .expect("tmpl spec");
        tmpl_spec.bake_snapshot = true;
        let built = rt
            .build_template_with_parent("acme", "lns-tmpl", 1, &tmpl_spec, None)
            .expect("build_template_with_parent");
        assert!(built.golden_snapshot.is_some());
        assert!(built.rootfs_digest.is_none());
        assert!(built.cache_key.is_some());

        let parent_record: mabox_control::ResolvedParentTemplate = serde_json::from_str(
            r#"{
                "template_id": "lns-tmpl",
                "version": 1,
                "resolved_oci_digest": "sha256:lnsparent1234"
            }"#,
        )
        .expect("parent template record");
        let child_built = rt
            .build_template_with_parent(
                "acme",
                "lns-tmpl-child",
                1,
                &tmpl_spec,
                Some(&parent_record),
            )
            .expect("build_template_with_parent child");
        assert_eq!(
            child_built.resolved_oci_digest.as_deref(),
            Some("sha256:lnsparent1234")
        );
        assert!(child_built.cache_key.is_some());

        drop(rt);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn copy_tree_recursive_counts_bytes_and_filters_hidden_symlink_targets() {
        use std::os::unix::fs::symlink;

        let dir = unique_lns_dir("copy-tree");
        let src = dir.join("src");
        fs::create_dir_all(src.join("sub")).expect("mkdir sub");
        fs::create_dir_all(src.join("secrets")).expect("mkdir secrets");
        fs::write(src.join("a.txt"), b"0123456789").expect("write a.txt");
        fs::write(src.join("sub/b.txt"), b"12345").expect("write b.txt");
        fs::write(src.join(".env"), b"SECRET=1").expect("write .env");
        fs::write(src.join("secrets/key.pem"), b"PRIVATE").expect("write key");

        // Safe relative symlink, absolute symlink, hidden file symlink, hidden-dir child symlink.
        symlink("../a.txt", src.join("sub/link-ok")).expect("link ok");
        symlink("/usr/bin/env", src.join("sub/link-abs")).expect("link abs");
        symlink("../.env", src.join("sub/link-env")).expect("link env");
        symlink("../secrets/key.pem", src.join("sub/link-secret-child"))
            .expect("link secret child");

        let dst = dir.join("dst");
        let bytes =
            copy_tree_cow_with_hides(&src, &dst, &[".env".to_owned(), "secrets".to_owned()])
                .expect("copy with hides");
        assert_eq!(bytes, 15);
        assert_eq!(fs::read(dst.join("a.txt")).expect("read a"), b"0123456789");
        assert_eq!(fs::read(dst.join("sub/b.txt")).expect("read b"), b"12345");
        assert!(!dst.join(".env").exists());
        assert!(!dst.join("secrets").exists());
        assert_eq!(
            fs::read_link(dst.join("sub/link-ok")).expect("safe link"),
            PathBuf::from("../a.txt")
        );
        assert_eq!(
            fs::read_link(dst.join("sub/link-abs")).expect("abs link"),
            PathBuf::from("/usr/bin/env")
        );
        assert!(
            fs::symlink_metadata(dst.join("sub/link-env")).is_err(),
            "symlink to hidden .env must be omitted"
        );
        assert!(
            fs::symlink_metadata(dst.join("sub/link-secret-child")).is_err(),
            "symlink to child inside hidden directory must be omitted"
        );

        // Copy with empty hides copies all symlinks and all file bytes.
        let dst_all = dir.join("dst-all");
        let all_bytes = copy_tree_cow_with_hides(&src, &dst_all, &[]).expect("copy no hides");
        assert_eq!(all_bytes, 15 + 8 + 7);
        assert!(fs::symlink_metadata(dst_all.join("sub/link-env")).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_ns_volumes_clone_remove_and_bind_mounts_are_strict() {
        let dir = unique_lns_dir("vol-p1");
        let cfg = LinuxNamespaceConfig::new(dir.join("work"), dir.join("base-rootfs"));
        let mut rt = LinuxNamespaceRuntime::new(cfg);

        // volumes_root defaults to <work_dir>/volumes (and honours non-empty MABOX_VOLUMES_DIR).
        assert_eq!(rt.volumes_root(), dir.join("work").join("volumes"));

        let vols_root = rt.volumes_root();
        let rootfs_dir = dir.join("rootfs");
        fs::create_dir_all(&rootfs_dir).expect("mkdir rootfs");
        let host_dir = dir.join("host-dir");
        fs::create_dir_all(&host_dir).expect("mkdir host-dir");
        let host_file = dir.join("host.txt");
        fs::write(&host_file, b"hello").expect("write host_file");

        // apply_shadow_mounts: HostPath (dir rw + file ro via write_mode) + Volume (rw + ro via read_only).
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.mounts.push(mabox_control::MountSpec {
            name: "hp-dir".to_owned(),
            kind: MountKind::HostPath,
            source: host_dir.display().to_string(),
            mount_path: "/mnt/dir".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            ..mabox_control::MountSpec::default()
        });
        pol.mounts.push(mabox_control::MountSpec {
            name: "hp-file".to_owned(),
            kind: MountKind::HostPath,
            source: host_file.display().to_string(),
            mount_path: "/mnt/file.txt".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadOnly,
            ..mabox_control::MountSpec::default()
        });
        pol.mounts.push(mabox_control::MountSpec {
            name: "vol-rw".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/var/lib/data".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "pgdata".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        pol.mounts.push(mabox_control::MountSpec {
            name: "vol-ro".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/var/lib/ro".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "rodata".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        let binds = LinuxNamespaceRuntime::apply_shadow_mounts(&vols_root, &rootfs_dir, &pol, true)
            .expect("apply mounts");
        assert_eq!(binds.len(), 4);
        assert_eq!(
            binds[0],
            (host_dir.clone(), rootfs_dir.join("mnt/dir"), false)
        );
        assert_eq!(
            binds[1],
            (host_file.clone(), rootfs_dir.join("mnt/file.txt"), true)
        );
        assert!(rootfs_dir.join("mnt/file.txt").is_file());
        assert_eq!(
            binds[2],
            (
                vols_root.join("acme/pgdata"),
                rootfs_dir.join("var/lib/data"),
                false
            )
        );
        assert_eq!(
            binds[3],
            (
                vols_root.join("acme/rodata"),
                rootfs_dir.join("var/lib/ro"),
                true
            )
        );

        // Missing HostPath fails closed.
        let mut bad_hp = SandboxPolicy::default();
        bad_hp.mounts.push(mabox_control::MountSpec {
            name: "missing".to_owned(),
            kind: MountKind::HostPath,
            source: dir.join("does-not-exist").display().to_string(),
            mount_path: "/mnt/missing".to_owned(),
            ..mabox_control::MountSpec::default()
        });
        assert!(
            LinuxNamespaceRuntime::apply_shadow_mounts(&vols_root, &rootfs_dir, &bad_hp, true)
                .is_err()
        );

        // clone_volume & remove_volume (existing, absent, and non-directory Io error).
        fs::write(vols_root.join("acme/pgdata/marker.txt"), b"ok").expect("write marker");
        assert!(rt.clone_volume("acme", "missing-src", "dst").is_err());
        let cloned = rt.clone_volume("acme", "pgdata", "pgclone").expect("clone");
        assert_eq!(fs::read(cloned.join("marker.txt")).expect("read"), b"ok");
        assert!(rt.remove_volume("acme", "pgdata").expect("rm existing"));
        assert!(!rt.remove_volume("acme", "pgdata").expect("rm absent"));
        // Overwrite existing file at vol path triggers non-NotFound Io error in remove_dir_all.
        let file_obstacle = vols_root.join("acme").join("file-not-dir");
        fs::write(&file_obstacle, b"x").expect("write obstacle");
        assert!(rt.remove_volume("acme", "file-not-dir").is_err());

        // Error-path guards for spawn_namespace_holder & launch_from_rootfs with nonexistent unshare_bin.
        rt.config.unshare_bin = PathBuf::from("/nonexistent/unshare-bin");
        assert!(
            rt.spawn_namespace_holder(&dir, &rootfs_dir, true, &binds)
                .is_err()
        );
        let sb_id = SandboxId::new("lns-err").expect("id");
        let spec = SandboxSpec {
            image_ref: "oci://example/alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 128,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        assert!(
            rt.launch_from_rootfs(&sb_id, &spec, &pol, &dir.join("missing-src-rootfs"), false)
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_ns_migration_ext4_bridge_symlinks_and_shadow_toggle() {
        let dir = std::env::temp_dir().join(format!("mbx-lns-mig-bridge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 1. Pure helpers: compute_ext4_pack_size_mib, dir_size_bytes, find_e2fs_tool
        assert_eq!(compute_ext4_pack_size_mib(0), 64);
        assert_eq!(compute_ext4_pack_size_mib(1_048_575), 64);
        assert_eq!(compute_ext4_pack_size_mib(1_048_576), 66);
        assert_eq!(compute_ext4_pack_size_mib(5 * 1_048_576), 74);

        let sized_dir = dir.join("sized");
        fs::create_dir_all(sized_dir.join("nested")).expect("nested");
        fs::write(sized_dir.join("a.bin"), vec![1u8; 100]).expect("a");
        fs::write(sized_dir.join("nested/b.bin"), vec![2u8; 250]).expect("b");
        assert_eq!(dir_size_bytes(&sized_dir), 350);
        assert_eq!(dir_size_bytes(&dir.join("does-not-exist")), 0);
        assert_eq!(
            find_e2fs_tool("nonexistent-mabox-e2fs-tool"),
            PathBuf::from("nonexistent-mabox-e2fs-tool")
        );
        let found_mke2fs = find_e2fs_tool("mke2fs");
        assert!(found_mke2fs.to_string_lossy().contains("mke2fs"));

        // 2. apply_shadow_mounts skips shadow when include_shadow == false
        let shadow_src = dir.join("shadow-src");
        let rootfs_a = dir.join("rootfs-a");
        let vols_root = dir.join("vols");
        fs::create_dir_all(&shadow_src).expect("shadow_src");
        fs::write(shadow_src.join("marker.txt"), b"shadow").expect("shadow marker");
        fs::create_dir_all(&rootfs_a).expect("rootfs_a");
        fs::create_dir_all(&vols_root).expect("vols_root");
        let mut pol = SandboxPolicy::default();
        pol.mounts.push(mabox_control::MountSpec {
            name: "ws".to_owned(),
            kind: MountKind::Shadow,
            source: shadow_src.display().to_string(),
            mount_path: "/workspace".to_owned(),
            read_only: false,
            ..mabox_control::MountSpec::default()
        });
        let binds_no_shadow =
            LinuxNamespaceRuntime::apply_shadow_mounts(&vols_root, &rootfs_a, &pol, false)
                .expect("skip shadow");
        assert_eq!(binds_no_shadow.len(), 0);
        assert!(!rootfs_a.join("workspace/marker.txt").exists());
        let binds_with_shadow =
            LinuxNamespaceRuntime::apply_shadow_mounts(&vols_root, &rootfs_a, &pol, true)
                .expect("with shadow");
        assert_eq!(binds_with_shadow.len(), 0);
        assert!(rootfs_a.join("workspace/marker.txt").is_file());

        // 3. copy_tree_recursive preserves and replaces symlinks
        #[cfg(unix)]
        {
            let tree_src = dir.join("tree-src");
            let tree_dst = dir.join("tree-dst");
            fs::create_dir_all(&tree_src).expect("tree_src");
            fs::create_dir_all(&tree_dst).expect("tree_dst");
            fs::write(tree_src.join("file.txt"), b"hello").expect("file");
            std::os::unix::fs::symlink("file.txt", tree_src.join("link.txt")).expect("symlink");
            // Pre-populate stale symlink in dst to exercise overwrite branch.
            std::os::unix::fs::symlink("stale.txt", tree_dst.join("link.txt")).expect("stale");
            let copied = copy_tree_cow_with_hides(&tree_src, &tree_dst, &[]).expect("copy tree");
            assert_eq!(copied, 5);
            assert_eq!(
                fs::read_link(tree_dst.join("link.txt")).expect("read link"),
                PathBuf::from("file.txt")
            );
        }

        // 4. Loop-mount helper paths (fail, ok + removes lost+found, cp failure)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let scripts_dir = dir.join("scripts");
            fs::create_dir_all(&scripts_dir).expect("scripts");
            let write_script = |name: &str, body: &str| -> PathBuf {
                let p = scripts_dir.join(name);
                fs::write(&p, body).expect("write script");
                let mut perms = fs::metadata(&p).expect("meta").permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&p, perms).expect("chmod");
                p
            };
            let mount_fail = write_script("mount_fail.sh", "#!/bin/sh\nexit 1\n");
            let mount_ok = write_script(
                "mount_ok.sh",
                "#!/bin/sh\n# $4 is mountpoint\nmkdir -p \"$4/lost+found\"\necho hi > \"$4/hello.txt\"\nexit 0\n",
            );
            let cp_ok = write_script(
                "cp_ok.sh",
                "#!/bin/sh\n# $2 is src/. $3 is dst\nmkdir -p \"$3/lost+found\"\necho copied > \"$3/copied.txt\"\nexit 0\n",
            );
            let cp_fail = write_script("cp_fail.sh", "#!/bin/sh\necho cp-err >&2\nexit 1\n");
            let umount_ok = write_script("umount_ok.sh", "#!/bin/sh\nexit 0\n");

            let loop_dst = dir.join("loop-dst");
            fs::create_dir_all(&loop_dst).expect("loop_dst");
            let dummy_ext4 = dir.join("dummy.ext4");
            fs::write(&dummy_ext4, b"img").expect("dummy");

            assert!(
                !try_unpack_ext4_via_loop_mount_with(
                    &dummy_ext4,
                    &loop_dst,
                    &mount_fail,
                    &cp_ok,
                    &umount_ok,
                )
                .expect("mount fail returns false")
            );

            assert!(
                try_unpack_ext4_via_loop_mount_with(
                    &dummy_ext4,
                    &loop_dst,
                    &mount_ok,
                    &cp_ok,
                    &umount_ok,
                )
                .expect("mount+cp ok returns true")
            );
            assert!(loop_dst.join("copied.txt").is_file());
            assert!(!loop_dst.join("lost+found").exists());

            assert!(
                try_unpack_ext4_via_loop_mount_with(
                    &dummy_ext4,
                    &loop_dst,
                    &mount_ok,
                    &cp_fail,
                    &umount_ok,
                )
                .is_err()
            );
        }

        // 5. Real mke2fs + debugfs round-trip through LinuxNamespaceRuntime migration APIs
        let rt = LinuxNamespaceRuntime::new(LinuxNamespaceConfig::new(
            dir.join("lns-work"),
            dir.join("lns-base-rootfs"),
        ));
        let vol_stage_path = rt
            .migration_volume_path("acme", "v1")
            .expect("vol stage path");
        assert!(vol_stage_path.ends_with(Path::new("acme").join("v1.ext4")));
        assert!(rt.migration_volume_path("../bad", "v1").is_err());
        assert!(rt.migration_volume_path("acme", "../bad").is_err());
        assert!(
            rt.prepare_migration_volume_export("acme", "missing")
                .is_err()
        );

        let src_vol_dir = rt.volumes_root().join("acme").join("v1");
        fs::create_dir_all(&src_vol_dir).expect("src_vol_dir");
        fs::write(src_vol_dir.join("state.txt"), b"persisted-volume-data").expect("state");

        let mig_cp = rt.migration_checkpoint_dir("sb-1", "cp-1");
        assert!(mig_cp.ends_with(Path::new("sb-1").join("cp-1")));
        assert!(
            rt.prepare_migration_checkpoint_export("sb-1", "missing")
                .is_err()
        );

        // Missing rootfs.ext4 fails closed even without external e2fsprogs.
        let bad_cp_dir = dir.join("bad-cp");
        fs::create_dir_all(&bad_cp_dir).expect("bad_cp");
        assert!(
            rt.finalize_migration_checkpoint_import("sb-2", "cp-bad", &bad_cp_dir)
                .is_err()
        );

        // Real mke2fs + debugfs round-trip (always enforced on Linux; optional on
        // non-Linux hosts such as CI macOS runners that do not preinstall e2fsprogs).
        let has_e2fs = cfg!(target_os = "linux")
            || (Command::new(find_e2fs_tool("mke2fs"))
                .arg("-V")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
                && Command::new(find_e2fs_tool("debugfs"))
                    .arg("-V")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success()));
        if has_e2fs {
            let exported_vol = rt
                .prepare_migration_volume_export("acme", "v1")
                .expect("export vol ext4");
            assert!(exported_vol.is_file());
            rt.finalize_migration_volume_import("acme", "v2", &exported_vol)
                .expect("import vol ext4");
            assert!(!exported_vol.exists());
            assert_eq!(
                fs::read(rt.volumes_root().join("acme").join("v2").join("state.txt"))
                    .expect("read imported vol"),
                b"persisted-volume-data"
            );

            let src_cp_dir = rt.checkpoint_dir("sb-1", "cp-1");
            fs::create_dir_all(src_cp_dir.join("rootfs")).expect("cp rootfs");
            fs::write(src_cp_dir.join("rootfs/app.txt"), b"checkpoint-rootfs-data").expect("app");
            fs::write(src_cp_dir.join("checkpoint.json"), b"{}").expect("meta");
            let exported_cp = rt
                .prepare_migration_checkpoint_export("sb-1", "cp-1")
                .expect("export cp ext4");
            assert!(exported_cp.join("rootfs.ext4").is_file());
            assert!(exported_cp.join("checkpoint.json").is_file());

            // Pre-populate stale file in target rootfs to exercise dst_dir.exists() cleanup.
            let dst_cp_dir = rt.checkpoint_dir("sb-2", "cp-1");
            fs::create_dir_all(dst_cp_dir.join("rootfs")).expect("dst_cp_dir");
            fs::write(dst_cp_dir.join("rootfs/stale.txt"), b"stale").expect("stale");
            rt.finalize_migration_checkpoint_import("sb-2", "cp-1", &exported_cp)
                .expect("import cp ext4");
            assert!(!exported_cp.exists());
            assert!(!dst_cp_dir.join("rootfs/stale.txt").exists());
            assert_eq!(
                fs::read(dst_cp_dir.join("rootfs/app.txt")).expect("read imported rootfs"),
                b"checkpoint-rootfs-data"
            );
            assert!(dst_cp_dir.join("checkpoint.json").is_file());
        }

        // Invalid ext4 fails unpack_ext4_to_dir.
        let corrupt = dir.join("corrupt.ext4");
        fs::write(&corrupt, b"not-an-ext4-image").expect("corrupt");
        let corrupt_out = dir.join("corrupt-out");
        assert!(unpack_ext4_to_dir(&corrupt, &corrupt_out).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
