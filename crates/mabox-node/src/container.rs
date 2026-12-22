//! Cross-platform local-dev container runtime (`docker` / `podman`).
//!
//! Provides a real isolated sandbox backend for developer workstations on
//! macOS, Windows, and Linux hosts without `/dev/kvm`. On macOS and Windows,
//! Docker Desktop / `OrbStack` / Colima / Podman Machine run containers inside a
//! Linux VM boundary; on Linux without KVM, containers enforce namespace,
//! cgroup, capability-drop, and `no-new-privileges` isolation.
//!
//! This backend is strictly for local development and testing. Cloud and
//! production profiles remain fail-closed on [`crate::FirecrackerRuntime`] with
//! `/dev/kvm`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    GoldenSnapshotRef, MountKind, MountSpec, MountWriteMode, NetworkAction, NetworkPolicy,
    ProfileCatalog, SandboxPolicy, TemplateBuildStep, TemplateSpec,
};
use mabox_core::{SandboxId, SandboxSpec, effective_cpu_millicores};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ObservedEgressHostsHandle, ProxyAuditEvent, ProxyDecision,
    ProxyError, ProxyServerHandle,
};
use serde::{Deserialize, Serialize};

use super::{
    ActiveExecProcess, CheckpointRef, CpuPinLease, ExecRequest, ExecSignal, GuestArchiveStats,
    GuestDirEntry, GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream,
    GuestPathStat, PhysicalCoreAllocator, RuntimeControl, SandboxTelemetrySnapshot,
    TemplateBuildOutcome, template_builder,
};

/// Default OCI image used when a sandbox spec references a Firecracker raw
/// rootfs path (such as `/rootfs.ext4`) in local container mode.
pub const DEFAULT_LOCAL_CONTAINER_IMAGE: &str = "alpine:3.20";

const DEFAULT_CONTAINER_PROXY_HOST: &str = "host.docker.internal";
const CONTAINER_PROXY_CA_PATH: &str = "/etc/mabox/proxy-ca.pem";
const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const EXEC_POLL_INTERVAL: Duration = Duration::from_millis(10);
const DEFAULT_MIN_PIDS_LIMIT: u64 = 1024;
const DEFAULT_PIDS_PER_VCPU: u64 = 512;
const MIN_PIDS_LIMIT: u64 = 32;
const SIGNAL_HELPER_TIMEOUT: Duration = Duration::from_secs(3);

/// Optional CPU affinity policy applied to containers via `--cpuset-cpus`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerCpusetMode {
    /// Use Docker/Podman CFS `--cpus` quota only without CPU affinity pinning.
    #[default]
    None,
    /// Assign a round-robin `vcpu_count`-wide `--cpuset-cpus` slice so
    /// `nproc` / `os.availableParallelism()` aligns with `vcpu_count` while
    /// still allowing oversubscription across concurrent containers.
    SharedSlice,
    /// Exclusively reserve disjoint physical host cores via
    /// [`PhysicalCoreAllocator`] (`tpc=1`) and pass `--cpuset-cpus`.
    Exclusive,
}

/// Summary of reclaimed local container runtime artifacts from TTL GC.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContainerGcReport {
    pub removed_sandbox_dirs: usize,
    pub removed_checkpoints: usize,
    pub removed_images: usize,
}

/// Computes the effective `--pids-limit` for a container sandbox.
///
/// Precedence: explicit `policy.pids_limit` -> runtime config override
/// (`MABOX_CONTAINER_PIDS_LIMIT`) -> `max(1024, vcpu_count * 512)` (Issue #287).
#[must_use]
pub fn effective_container_pids_limit(
    vcpu_count: u8,
    policy_pids_limit: Option<u64>,
    config_pids_limit: Option<u64>,
) -> u64 {
    let default_limit = u64::from(vcpu_count.max(1))
        .saturating_mul(DEFAULT_PIDS_PER_VCPU)
        .max(DEFAULT_MIN_PIDS_LIMIT);
    policy_pids_limit
        .or(config_pids_limit)
        .unwrap_or(default_limit)
        .max(MIN_PIDS_LIMIT)
}

fn format_docker_cpus(vcpu_count: u8, cpu_millicores: Option<u32>) -> String {
    let mc = effective_cpu_millicores(vcpu_count, cpu_millicores);
    let whole = mc / 1000;
    let frac = mc % 1000;
    if frac == 0 {
        whole.to_string()
    } else {
        let mut s = format!("{whole}.{frac:03}");
        while s.ends_with('0') {
            s.pop();
        }
        s
    }
}

fn format_cpuset_csv(cpus: &[usize]) -> String {
    cpus.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Supported local OCI container engines.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerEngineKind {
    Docker,
    Podman,
}

impl ContainerEngineKind {
    /// Returns the conventional CLI binary name for this engine.
    #[must_use]
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

impl fmt::Display for ContainerEngineKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.binary_name())
    }
}

/// Observational probe of host container-engine availability.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContainerCapabilities {
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<ContainerEngineKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Probes whether a reachable local `docker` or `podman` engine is available.
///
/// Honors `MABOX_CONTAINER_ENGINE` when set; otherwise checks `docker` first
/// and falls back to `podman`.
#[must_use]
pub fn probe_container_capabilities() -> ContainerCapabilities {
    if let Ok(raw) = env::var("MABOX_CONTAINER_ENGINE") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            let kind = infer_engine_kind(&path);
            return probe_single_engine(&path, kind);
        }
    }

    let mut last_detail = None;
    for kind in [ContainerEngineKind::Docker, ContainerEngineKind::Podman] {
        let path = PathBuf::from(kind.binary_name());
        let probed = probe_single_engine(&path, kind);
        if probed.available {
            return probed;
        }
        if probed.detail.is_some() {
            last_detail = probed.detail;
        }
    }

    ContainerCapabilities {
        available: false,
        engine: None,
        binary: None,
        server_version: None,
        detail: last_detail.or_else(|| {
            Some("neither docker nor podman daemon is reachable on this host".to_owned())
        }),
    }
}

fn infer_engine_kind(path: &Path) -> ContainerEngineKind {
    let lower = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if lower.contains("podman") {
        ContainerEngineKind::Podman
    } else {
        ContainerEngineKind::Docker
    }
}

fn probe_single_engine(binary: &Path, kind: ContainerEngineKind) -> ContainerCapabilities {
    let mut command = Command::new(binary);
    command
        .arg("info")
        .arg("--format")
        .arg("{{.ServerVersion}}")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = match run_command_with_timeout(command, PROBE_TIMEOUT) {
        Ok(output) => output,
        Err(error) => {
            return ContainerCapabilities {
                available: false,
                engine: Some(kind),
                binary: Some(binary.to_path_buf()),
                server_version: None,
                detail: Some(error.to_string()),
            };
        }
    };

    if output.status.success() {
        let version = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        ContainerCapabilities {
            available: true,
            engine: Some(kind),
            binary: Some(binary.to_path_buf()),
            server_version: (!version.is_empty()).then_some(version),
            detail: None,
        }
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        ContainerCapabilities {
            available: false,
            engine: Some(kind),
            binary: Some(binary.to_path_buf()),
            server_version: None,
            detail: Some(if stderr.is_empty() {
                format!("{kind} daemon is not running")
            } else {
                stderr
            }),
        }
    }
}

/// Configuration for the cross-platform local-dev [`ContainerRuntime`].
#[derive(Clone)]
pub struct ContainerRuntimeConfig {
    /// Path or executable name of the OCI container CLI (`docker` or `podman`).
    pub engine_bin: PathBuf,
    /// Detected or configured container engine flavor.
    pub engine_kind: ContainerEngineKind,
    /// Host directory storing checkpoint metadata, CA certificates, and shadow mount staging.
    pub state_dir: PathBuf,
    /// Node identity recorded in container labels for safe restart cleanup.
    pub node_id: String,
    /// Default OCI image used when `spec.image_ref` is empty or a Firecracker rootfs path.
    pub default_image: String,
    /// Maximum aggregate vCPU units accepted by this runtime (`0` = unlimited).
    pub capacity_vcpus: u32,
    /// Maximum aggregate memory in MiB accepted by this runtime (`0` = unlimited).
    pub capacity_memory_mib: u64,
    /// Optional default `--pids-limit` override when `policy.pids_limit` is unset.
    /// Defaults to `max(1024, vcpu_count * 512)` (Issue #287).
    pub default_pids_limit: Option<u64>,
    /// Optional `--cpuset-cpus` pinning strategy (`None`, `SharedSlice`, `Exclusive`).
    pub cpuset_mode: ContainerCpusetMode,
    /// Host bind address for per-sandbox `mabox-proxy` TCP listeners.
    pub proxy_bind_addr: String,
    /// Hostname containers use to reach host-bound `mabox-proxy` listeners.
    pub proxy_host_alias: String,
    /// Optional host-memory secret overrides (`secret_ref -> plaintext`) for `mabox-proxy`.
    pub secret_overrides: BTreeMap<String, String>,
    /// Optional extra upstream root CA PEM trusted by `mabox-proxy`.
    pub proxy_extra_upstream_ca_pem: Option<String>,
    /// Optional host-to-IP DNS overrides applied by `mabox-proxy`.
    pub proxy_dns_overrides: BTreeMap<String, IpAddr>,
    /// Workload trimming profile catalog shared with the control plane.
    pub profiles: ProfileCatalog,
}

impl fmt::Debug for ContainerRuntimeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContainerRuntimeConfig")
            .field("engine_bin", &self.engine_bin)
            .field("engine_kind", &self.engine_kind)
            .field("state_dir", &self.state_dir)
            .field("node_id", &self.node_id)
            .field("default_image", &self.default_image)
            .field("capacity_vcpus", &self.capacity_vcpus)
            .field("capacity_memory_mib", &self.capacity_memory_mib)
            .field("default_pids_limit", &self.default_pids_limit)
            .field("cpuset_mode", &self.cpuset_mode)
            .field("proxy_bind_addr", &self.proxy_bind_addr)
            .field("proxy_host_alias", &self.proxy_host_alias)
            .field(
                "secret_overrides",
                &format!("[{} redacted]", self.secret_overrides.len()),
            )
            .field(
                "proxy_extra_upstream_ca_pem",
                &self.proxy_extra_upstream_ca_pem.as_ref().map(|_| "[PEM]"),
            )
            .field("proxy_dns_overrides", &self.proxy_dns_overrides)
            .finish_non_exhaustive()
    }
}

impl ContainerRuntimeConfig {
    /// Creates a local-dev container configuration with sensible cross-platform defaults.
    #[must_use]
    pub fn new(engine_bin: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        let engine_bin = engine_bin.into();
        let engine_kind = infer_engine_kind(&engine_bin);
        let default_bind = if cfg!(target_os = "linux") {
            "0.0.0.0:0"
        } else {
            "127.0.0.1:0"
        };
        let default_image = env::var("MABOX_LOCAL_DEFAULT_IMAGE")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_LOCAL_CONTAINER_IMAGE.to_owned());
        let proxy_bind_addr = env::var("MABOX_CONTAINER_PROXY_BIND")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default_bind.to_owned());
        let proxy_host_alias = env::var("MABOX_CONTAINER_PROXY_HOST")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_CONTAINER_PROXY_HOST.to_owned());

        let default_pids_limit = env::var("MABOX_CONTAINER_PIDS_LIMIT")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|value| *value > 0);
        let cpuset_mode = parse_cpuset_mode_from_env();

        Self {
            engine_bin,
            engine_kind,
            state_dir: state_dir.into(),
            node_id: "local-dev".to_owned(),
            default_image,
            capacity_vcpus: 0,
            capacity_memory_mib: 0,
            default_pids_limit,
            cpuset_mode,
            proxy_bind_addr,
            proxy_host_alias,
            secret_overrides: BTreeMap::new(),
            proxy_extra_upstream_ca_pem: None,
            proxy_dns_overrides: BTreeMap::new(),
            profiles: ProfileCatalog::builtin(),
        }
    }

    /// Sets the owning node identifier recorded in container labels.
    #[must_use]
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = node_id.into();
        self
    }

    /// Sets the aggregate resource budget enforced before starting a container.
    #[must_use]
    pub const fn with_capacity(mut self, vcpus: u32, memory_mib: u64) -> Self {
        self.capacity_vcpus = vcpus;
        self.capacity_memory_mib = memory_mib;
        self
    }

    /// Overrides the default `--pids-limit` when `policy.pids_limit` is unset.
    #[must_use]
    pub const fn with_default_pids_limit(mut self, pids_limit: Option<u64>) -> Self {
        self.default_pids_limit = pids_limit;
        self
    }

    /// Sets the container `--cpuset-cpus` pinning mode.
    #[must_use]
    pub const fn with_cpuset_mode(mut self, mode: ContainerCpusetMode) -> Self {
        self.cpuset_mode = mode;
        self
    }
}

fn parse_cpuset_mode_from_env() -> ContainerCpusetMode {
    let is_truthy = |key: &str| {
        env::var(key).is_ok_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    };
    if is_truthy("MABOX_CONTAINER_PIN_CPUS") || is_truthy("MABOX_PIN_CPUS") {
        ContainerCpusetMode::Exclusive
    } else if is_truthy("MABOX_CONTAINER_CPUSET_AUTO") {
        ContainerCpusetMode::SharedSlice
    } else {
        ContainerCpusetMode::None
    }
}

/// Errors returned by [`ContainerRuntime`].
#[derive(Debug)]
pub enum ContainerRuntimeError {
    Io(io::Error),
    CommandFailed {
        operation: &'static str,
        status: Option<i32>,
        stderr: String,
    },
    Timeout {
        operation: &'static str,
        timeout_ms: u64,
    },
    Capacity {
        requested_vcpus: u32,
        requested_memory_mib: u64,
        available_vcpus: Option<u32>,
        available_memory_mib: Option<u64>,
    },
    InvalidImage(String),
    InvalidPathComponent(String),
    MissingCheckpoint {
        source_sandbox: String,
        checkpoint_id: String,
    },
    Policy(String),
    Mount(String),
    Proxy(ProxyError),
    NotFound(SandboxId),
    AlreadyExists(SandboxId),
}

impl fmt::Display for ContainerRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "container runtime I/O failed: {error}"),
            Self::CommandFailed {
                operation,
                status,
                stderr,
            } => write!(
                formatter,
                "container {operation} failed status={status:?}: {stderr}"
            ),
            Self::Timeout {
                operation,
                timeout_ms,
            } => write!(
                formatter,
                "container {operation} timed out after {timeout_ms}ms"
            ),
            Self::Capacity {
                requested_vcpus,
                requested_memory_mib,
                available_vcpus,
                available_memory_mib,
            } => write!(
                formatter,
                "container runtime capacity exceeded requested_vcpus={requested_vcpus} requested_memory_mib={requested_memory_mib} available_vcpus={available_vcpus:?} available_memory_mib={available_memory_mib:?}"
            ),
            Self::InvalidImage(image) => write!(formatter, "invalid container image ref: {image}"),
            Self::InvalidPathComponent(component) => {
                write!(formatter, "invalid path component: {component}")
            }
            Self::MissingCheckpoint {
                source_sandbox,
                checkpoint_id,
            } => write!(
                formatter,
                "container checkpoint {source_sandbox}/{checkpoint_id} was not found"
            ),
            Self::Policy(message) => write!(formatter, "container policy error: {message}"),
            Self::Mount(message) => write!(formatter, "container mount error: {message}"),
            Self::Proxy(error) => write!(formatter, "container egress proxy failed: {error}"),
            Self::NotFound(id) => write!(formatter, "container sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "container sandbox {id} already exists"),
        }
    }
}

impl std::error::Error for ContainerRuntimeError {}

impl From<io::Error> for ContainerRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedContainerCheckpoint {
    source_sandbox: String,
    checkpoint_id: String,
    image_tag: String,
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
struct ContainerActiveExec {
    request_id: u64,
    exec_id: Option<String>,
    host_pid: u32,
    token: String,
    program: String,
    started_unix_ms: u64,
}

struct ContainerExecGuard {
    active_execs: Arc<Mutex<HashMap<String, ContainerActiveExec>>>,
    key: String,
}

impl Drop for ContainerExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_execs.lock() {
            guard.remove(&self.key);
        }
    }
}

/// Lock-free concurrent handle for executing streaming commands, signaling
/// guest processes, and running file/archive RPCs against a live
/// [`ContainerRuntime`] sandbox without holding the shard mutex (Issue #285).
#[derive(Clone, Debug)]
pub struct ContainerExecHandle {
    sandbox_id: String,
    engine_bin: PathBuf,
    container_name: String,
    template_env: BTreeMap<String, String>,
    proxy_env: BTreeMap<String, String>,
    template_workdir: Option<String>,
    active_execs: Arc<Mutex<HashMap<String, ContainerActiveExec>>>,
}

impl ContainerExecHandle {
    /// Executes one command inside the container and returns buffered output.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] when spawning, streaming, or timing out fails.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, ContainerRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command inside the container with live stdout/stderr chunk
    /// streaming, active-process tracking, timeout enforcement, and orphan-safe
    /// cancellation cleanup.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on spawn failure, I/O error, or timeout.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, ContainerRuntimeError> {
        static EXEC_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = EXEC_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let token = format!("mbx-{}-{}-{seq}", std::process::id(), request.request_id);

        let mut command = Command::new(&self.engine_bin);
        command.arg("exec");
        if let Some(cwd) = request.cwd.as_deref().or(self.template_workdir.as_deref()) {
            command.arg("-w").arg(cwd);
        }

        // Merge template OCI env, proxy + placeholder secret env, then caller overrides
        // (matching FirecrackerRuntime's env precedence).
        let mut merged_env = self.template_env.clone();
        for (key, value) in &self.proxy_env {
            merged_env.insert(key.clone(), value.clone());
        }
        for (key, value) in &request.env {
            merged_env.insert(key.clone(), value.clone());
        }
        merged_env.insert("MABOX_EXEC_TOKEN".to_owned(), token.clone());
        for (key, value) in &merged_env {
            command.arg("-e").arg(format!("{key}={value}"));
        }
        command
            .arg(&self.container_name)
            .arg(&request.program)
            .args(&request.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = command.spawn().map_err(ContainerRuntimeError::Io)?;
        let host_pid = child.id();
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
                ContainerActiveExec {
                    request_id: request.request_id,
                    exec_id: exec_id.map(ToOwned::to_owned),
                    host_pid,
                    token: token.clone(),
                    program: request.program.clone(),
                    started_unix_ms,
                },
            );
        }
        let _guard = ContainerExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            key,
        };

        let timeout = request.timeout_ms.map(Duration::from_millis);
        match stream_child_output_with_limits(child, timeout, MAX_EXEC_OUTPUT_BYTES, on_chunk) {
            Ok(result) => Ok(result),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                // Best-effort terminate the guest process inside the container so
                // timed-out commands do not linger inside the container either.
                let _ = signal_container_guest_by_token(
                    &self.engine_bin,
                    &self.container_name,
                    &token,
                    ExecSignal::Kill,
                );
                Err(ContainerRuntimeError::Timeout {
                    operation: "exec",
                    timeout_ms: request.timeout_ms.unwrap_or(0),
                })
            }
            Err(error) => Err(ContainerRuntimeError::Io(error)),
        }
    }

    /// Sends a POSIX signal to an active `docker exec` process inside the
    /// container and ensures the host `docker exec` client does not stay orphaned.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on fatal dispatch failure.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, ContainerRuntimeError> {
        let target = {
            let guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(eid) = exec_id {
                guard.get(eid).cloned()
            } else {
                target_request_id.and_then(|rid| {
                    guard
                        .values()
                        .find(|entry| entry.request_id == rid)
                        .cloned()
                })
            }
        };
        let Some(entry) = target else {
            return Ok(GuestExecSignalResult {
                delivered: false,
                pid: None,
            });
        };

        // 1. Signal matching guest process(es) inside the container using the
        //    unique `MABOX_EXEC_TOKEN` marker so the guest process group exits.
        let guest_signaled = signal_container_guest_by_token(
            &self.engine_bin,
            &self.container_name,
            &entry.token,
            signal,
        );

        // 2. Also signal the host `docker exec` CLI child on termination
        //    signals so client disconnects never leave orphaned `docker exec`.
        let host_signaled = if matches!(
            signal,
            ExecSignal::Terminate | ExecSignal::Kill | ExecSignal::Interrupt
        ) {
            signal_host_pid(entry.host_pid, signal)
        } else {
            false
        };

        let delivered = guest_signaled || host_signaled;
        Ok(GuestExecSignalResult {
            delivered,
            pid: delivered.then_some(entry.host_pid),
        })
    }

    /// Lists active `docker exec` commands currently tracked for this sandbox.
    ///
    /// # Errors
    ///
    /// Never fails; returns tracked active processes sorted by start time.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, ContainerRuntimeError> {
        let guard = self
            .active_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveExecProcess> = guard
            .values()
            .map(|entry| ActiveExecProcess {
                request_id: entry.request_id,
                exec_id: entry.exec_id.clone(),
                pid: entry.host_pid,
                program: entry.program.clone(),
                started_unix_ms: entry.started_unix_ms,
            })
            .collect();
        out.sort_by_key(|p| (p.started_unix_ms, p.pid));
        Ok(out)
    }

    /// Reads binary file bytes directly from the container without base64 bloat.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] if path validation or reading fails.
    pub fn read_file(
        &self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, ContainerRuntimeError> {
        validate_guest_file_path(path)?;
        let limit = max_bytes.unwrap_or(u64::try_from(MAX_EXEC_OUTPUT_BYTES).unwrap_or(u64::MAX));
        let mut cmd = Command::new(&self.engine_bin);
        cmd.arg("exec")
            .arg(&self.container_name)
            .arg("/bin/sh")
            .arg("-c")
            .arg("if [ ! -f \"$1\" ]; then exit 44; fi; cat \"$1\"")
            .arg("--")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut data = Vec::new();
        let mut truncated = false;
        if let Some(ref mut out) = stdout {
            let cap = limit.saturating_add(1);
            out.take(cap).read_to_end(&mut data)?;
            if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
                data.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
                truncated = true;
                let _ = child.kill();
            }
        }
        let mut err_buf = Vec::new();
        if let Some(ref mut err) = stderr {
            let _ = err.take(8192).read_to_end(&mut err_buf);
        }
        let status = child.wait()?;
        if !truncated && !status.success() {
            return Err(ContainerRuntimeError::CommandFailed {
                operation: "read_file",
                status: status.code(),
                stderr: String::from_utf8_lossy(&err_buf).trim().to_owned(),
            });
        }
        Ok(GuestFileData { data, truncated })
    }

    /// Writes binary file bytes directly into the container via `docker cp`
    /// (bypassing shell `argv` size limits cleanly).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on invalid path, staging, or copy failure.
    pub fn write_file(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, ContainerRuntimeError> {
        static WRITE_SEQ: AtomicU64 = AtomicU64::new(1);
        validate_guest_file_path(path)?;
        let seq = WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = env::temp_dir().join(format!(
            "mabox-container-write-{}-{}-{seq}.tmp",
            sanitize_component(&self.sandbox_id),
            std::process::id()
        ));
        let written = u64::try_from(data.len()).unwrap_or(u64::MAX);
        fs::write(&tmp_path, data)?;
        let res = self.copy_host_file_in(&tmp_path, path, mode, create_parents);
        let _ = fs::remove_file(&tmp_path);
        res?;
        Ok(written)
    }

    /// Copies a host file directly into `dest` inside the container via
    /// `docker cp`, optionally creating parent directories and applying `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] if path validation or engine commands fail.
    pub fn copy_host_file_in(
        &self,
        host_src: &Path,
        dest: &str,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<(), ContainerRuntimeError> {
        validate_guest_file_path(dest)?;
        if create_parents
            && let Some(parent) = Path::new(dest)
                .parent()
                .and_then(Path::to_str)
                .filter(|p| !p.is_empty() && *p != "/")
        {
            let mut mkdir = Command::new(&self.engine_bin);
            mkdir
                .arg("exec")
                .arg(&self.container_name)
                .arg("mkdir")
                .arg("-p")
                .arg(parent);
            run_command("write_file_mkdir", mkdir)?;
        }
        let mut cp = Command::new(&self.engine_bin);
        cp.arg("cp")
            .arg(host_src)
            .arg(format!("{}:{dest}", self.container_name));
        run_command("write_file_cp", cp)?;
        if let Some(raw_mode) = mode {
            let mut chmod = Command::new(&self.engine_bin);
            chmod
                .arg("exec")
                .arg(&self.container_name)
                .arg("chmod")
                .arg(format!("{:o}", raw_mode & 0o7777))
                .arg(dest);
            run_command("write_file_chmod", chmod)?;
        }
        Ok(())
    }

    /// Queries metadata for a path inside the container.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on invalid path or exec failure.
    pub fn stat_path(&self, path: &str) -> Result<GuestPathStat, ContainerRuntimeError> {
        validate_guest_file_path(path)?;
        let mut cmd = Command::new(&self.engine_bin);
        cmd.arg("exec")
            .arg(&self.container_name)
            .arg("/bin/sh")
            .arg("-c")
            .arg("if [ ! -e \"$1\" ]; then printf 'MISSING\\n'; exit 0; fi; t=other; [ -d \"$1\" ] && t=dir; [ -f \"$1\" ] && t=file; sz=$(wc -c < \"$1\" 2>/dev/null || echo 0); printf '%s %s\\n' \"$t\" \"$sz\"")
            .arg("--")
            .arg(path);
        let output = run_command("stat_path", cmd)?;
        let line = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if line == "MISSING" || line.is_empty() {
            return Ok(GuestPathStat::default());
        }
        let mut parts = line.split_whitespace();
        let kind = parts.next().unwrap_or("other");
        let size_bytes = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let is_dir = kind == "dir";
        let is_file = kind == "file";
        let mode = if is_dir { 0o040_755 } else { 0o100_644 };
        Ok(GuestPathStat {
            exists: true,
            is_dir,
            is_file,
            size_bytes: if is_file { size_bytes } else { 0 },
            mode,
        })
    }

    /// Lists entries inside a directory inside the container.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on invalid path or exec failure.
    pub fn list_dir(&self, path: &str) -> Result<Vec<GuestDirEntry>, ContainerRuntimeError> {
        validate_guest_file_path(path)?;
        let mut cmd = Command::new(&self.engine_bin);
        cmd.arg("exec")
            .arg(&self.container_name)
            .arg("/bin/sh")
            .arg("-c")
            .arg("if [ ! -d \"$1\" ]; then exit 2; fi; for p in \"$1\"/* \"$1\"/.[!.]* \"$1\"/..?*; do [ -e \"$p\" ] || [ -L \"$p\" ] || continue; name=${p##*/}; t=o; sz=0; if [ -d \"$p\" ]; then t=d; elif [ -f \"$p\" ]; then t=f; sz=$(wc -c < \"$p\" 2>/dev/null || echo 0); fi; printf '%s\\t%s\\t%s\\n' \"$t\" \"$sz\" \"$name\"; done")
            .arg("--")
            .arg(path);
        let output = run_command("list_dir", cmd)?;
        let mut entries = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut parts = line.splitn(3, '\t');
            let kind = parts.next().unwrap_or("");
            let size_bytes = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let Some(name) = parts.next() else {
                continue;
            };
            let is_dir = kind == "d";
            let is_file = kind == "f";
            entries.push(GuestDirEntry {
                name: name.to_owned(),
                is_dir,
                is_file,
                size_bytes: if is_file { size_bytes } else { 0 },
                mode: if is_dir { 0o040_755 } else { 0o100_644 },
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Streams a `tar` archive of a container path to `on_chunk` via `docker cp`.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on invalid path, size limit, or engine failure.
    pub fn archive_download(
        &self,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, ContainerRuntimeError> {
        validate_guest_file_path(path)?;
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut cmd = Command::new(&self.engine_bin);
        cmd.arg("cp")
            .arg(format!("{}:{path}", self.container_name))
            .arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut total_bytes = 0_u64;
        let mut buf = vec![0_u8; 64 * 1024];
        if let Some(ref mut out) = stdout {
            loop {
                let n = out.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                if total_bytes > limit {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ContainerRuntimeError::Mount(format!(
                        "archive download exceeded limit of {limit} bytes"
                    )));
                }
                on_chunk(&buf[..n])?;
            }
        }
        let mut err_buf = Vec::new();
        if let Some(ref mut err) = stderr {
            let _ = err.take(8192).read_to_end(&mut err_buf);
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(ContainerRuntimeError::CommandFailed {
                operation: "archive_download",
                status: status.code(),
                stderr: String::from_utf8_lossy(&err_buf).trim().to_owned(),
            });
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries: 0,
        })
    }

    /// Streams a `tar` archive upload into `dest_dir` inside the container via `docker cp -`.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on invalid path, size limit, or engine failure.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn io::Read,
    ) -> Result<GuestArchiveStats, ContainerRuntimeError> {
        validate_guest_file_path(dest_dir)?;
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        if create_parents {
            let mut mkdir = Command::new(&self.engine_bin);
            mkdir
                .arg("exec")
                .arg(&self.container_name)
                .arg("mkdir")
                .arg("-p")
                .arg(dest_dir);
            run_command("archive_upload_mkdir", mkdir)?;
        }
        let mut cmd = Command::new(&self.engine_bin);
        cmd.arg("cp")
            .arg("-")
            .arg(format!("{}:{dest_dir}", self.container_name))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let mut total_bytes = 0_u64;
        let mut buf = vec![0_u8; 64 * 1024];
        if let Some(mut stdin) = child.stdin.take() {
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                if total_bytes > limit {
                    drop(stdin);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ContainerRuntimeError::Mount(format!(
                        "archive upload exceeded limit of {limit} bytes"
                    )));
                }
                stdin.write_all(&buf[..n])?;
            }
            let _ = stdin.flush();
        }
        let mut err_buf = Vec::new();
        if let Some(err) = child.stderr.take() {
            let _ = err.take(8192).read_to_end(&mut err_buf);
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(ContainerRuntimeError::CommandFailed {
                operation: "archive_upload",
                status: status.code(),
                stderr: String::from_utf8_lossy(&err_buf).trim().to_owned(),
            });
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries: 0,
        })
    }
}

struct ContainerRecord {
    container_name: String,
    sandbox_dir: PathBuf,
    vcpu_count: u8,
    memory_mib: u32,
    policy: SandboxPolicy,
    proxy: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
    active_execs: Arc<Mutex<HashMap<String, ContainerActiveExec>>>,
    _cpu_lease: Option<CpuPinLease>,
}

impl fmt::Debug for ContainerRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContainerRecord")
            .field("container_name", &self.container_name)
            .field("sandbox_dir", &self.sandbox_dir)
            .field("vcpu_count", &self.vcpu_count)
            .field("memory_mib", &self.memory_mib)
            .finish_non_exhaustive()
    }
}

/// Cross-platform OCI container backend implementing [`RuntimeControl`] for
/// local development on macOS, Windows, and Linux without KVM.
#[derive(Debug)]
pub struct ContainerRuntime {
    config: ContainerRuntimeConfig,
    sandboxes: HashMap<SandboxId, ContainerRecord>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
    used_vcpus: u32,
    used_memory_mib: u64,
    secret_resolver: crate::secret_resolver::SecretResolver,
    cpu_allocator: PhysicalCoreAllocator,
    shared_cpuset_cursor: AtomicU64,
    daemon_ncpu: OnceLock<usize>,
}

struct StagedShadowMount {
    staged_path: PathBuf,
    is_dir: bool,
    mount_path: String,
    read_only: bool,
}

impl ContainerRuntime {
    /// Creates a new local container runtime using the supplied configuration.
    #[must_use]
    pub fn new(config: ContainerRuntimeConfig) -> Self {
        Self {
            config,
            sandboxes: HashMap::new(),
            last_telemetry: HashMap::new(),
            used_vcpus: 0,
            used_memory_mib: 0,
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
            cpu_allocator: PhysicalCoreAllocator::detect_host(),
            shared_cpuset_cursor: AtomicU64::new(0),
            daemon_ncpu: OnceLock::new(),
        }
    }

    /// Returns a lock-free concurrent [`ContainerExecHandle`] for `id` so
    /// streaming `exec`, `signal_exec`, and file/archive RPCs run without
    /// holding the runtime shard lock (Issue #285).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError::NotFound`] if `id` is not running.
    pub fn exec_handle(
        &self,
        id: &SandboxId,
    ) -> Result<ContainerExecHandle, ContainerRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;
        Ok(ContainerExecHandle {
            sandbox_id: id.as_str().to_owned(),
            engine_bin: self.config.engine_bin.clone(),
            container_name: record.container_name.clone(),
            template_env: record.policy.template_env.clone(),
            proxy_env: record.proxy_env.clone(),
            template_workdir: record.policy.template_workdir.clone(),
            active_execs: Arc::clone(&record.active_execs),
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
            .and_then(|record| record.proxy.as_ref())
            .map(ProxyServerHandle::observed_egress_hosts_handle)
    }

    /// Reclaims stale orphaned `container-sandboxes/` directories not in
    /// `active_ids` and older than `min_age` (Issue #289).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError::Io`] if the sandbox state directory cannot be read.
    #[allow(clippy::implicit_hasher)]
    pub fn reclaim_stale_orphan_sandbox_dirs(
        &self,
        active_ids: &HashSet<String>,
        min_age: Duration,
    ) -> Result<usize, ContainerRuntimeError> {
        let root = self.config.state_dir.join("container-sandboxes");
        if !root.is_dir() {
            return Ok(0);
        }
        let active_sanitized: HashSet<String> =
            active_ids.iter().map(|id| sanitize_component(id)).collect();
        let now = SystemTime::now();
        let mut removed = 0_usize;
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if active_sanitized.contains(&name) {
                continue;
            }
            let path = entry.path();
            if is_entry_older_than(&path, now, min_age) && remove_dir_all_if_exists(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Sweeps expired local container runtime artifacts (`container-sandboxes/`,
    /// non-golden `container-checkpoints/`, and unreferenced `mabox-cp-*`
    /// images) older than `max_age` (Issue #289).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] on fatal state-directory I/O failures.
    #[allow(clippy::implicit_hasher)]
    pub fn gc_local_artifacts(
        &self,
        active_ids: &HashSet<String>,
        max_age: Duration,
    ) -> Result<ContainerGcReport, ContainerRuntimeError> {
        let mut report = ContainerGcReport {
            removed_sandbox_dirs: self.reclaim_stale_orphan_sandbox_dirs(active_ids, max_age)?,
            removed_checkpoints: 0,
            removed_images: 0,
        };
        let now = SystemTime::now();
        let mut referenced_tags: HashSet<String> = HashSet::new();
        let cp_root = self.config.state_dir.join("container-checkpoints");
        if cp_root.is_dir() {
            for sb_entry in fs::read_dir(&cp_root)? {
                let sb_entry = sb_entry?;
                let sb_dir = sb_entry.path();
                if !sb_dir.is_dir() {
                    continue;
                }
                let sb_name = sb_entry.file_name().to_string_lossy().into_owned();
                let is_active_or_template =
                    active_ids.contains(&sb_name) || sb_name.starts_with("tmpl-");
                for cp_entry in fs::read_dir(&sb_dir)? {
                    let cp_entry = cp_entry?;
                    let cp_path = cp_entry.path();
                    if !cp_path.is_file() {
                        continue;
                    }
                    let meta = fs::read(&cp_path).ok().and_then(|raw| {
                        serde_json::from_slice::<PersistedContainerCheckpoint>(&raw).ok()
                    });
                    let is_golden = meta
                        .as_ref()
                        .is_some_and(|m| m.checkpoint_id.starts_with("golden-"));
                    if is_active_or_template
                        || is_golden
                        || !is_entry_older_than(&cp_path, now, max_age)
                    {
                        if let Some(m) = meta {
                            referenced_tags.insert(m.image_tag);
                        }
                        continue;
                    }
                    if fs::remove_file(&cp_path).is_ok() {
                        report.removed_checkpoints += 1;
                        if let Some(m) = meta {
                            let mut rmi = Command::new(&self.config.engine_bin);
                            rmi.arg("rmi").arg("-f").arg(&m.image_tag);
                            if rmi
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status()
                                .is_ok_and(|s| s.success())
                            {
                                report.removed_images += 1;
                            }
                        }
                    }
                }
                let _ = fs::remove_dir(&sb_dir);
            }
        }

        // Best-effort sweep of dangling `mabox-cp-*` images that are no longer
        // referenced by any remaining checkpoint metadata file.
        let mut images_cmd = Command::new(&self.config.engine_bin);
        images_cmd
            .arg("images")
            .arg("--format")
            .arg("{{.Repository}}:{{.Tag}}")
            .arg("--filter")
            .arg("reference=mabox-cp-*")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Ok(output) = run_command_with_timeout(images_cmd, PROBE_TIMEOUT)
            && output.status.success()
        {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let tag = line.trim();
                if tag.is_empty() || !tag.starts_with("mabox-cp-") || referenced_tags.contains(tag)
                {
                    continue;
                }
                let mut rmi = Command::new(&self.config.engine_bin);
                rmi.arg("rmi").arg("-f").arg(tag);
                if rmi
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    report.removed_images += 1;
                }
            }
        }
        Ok(report)
    }

    fn detect_daemon_ncpu(&self) -> usize {
        *self.daemon_ncpu.get_or_init(|| {
            let mut cmd = Command::new(&self.config.engine_bin);
            cmd.arg("info")
                .arg("--format")
                .arg("{{.NCPU}}")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            run_command_with_timeout(cmd, PROBE_TIMEOUT)
                .ok()
                .filter(|out| out.status.success())
                .and_then(|out| {
                    String::from_utf8_lossy(&out.stdout)
                        .trim()
                        .parse::<usize>()
                        .ok()
                })
                .filter(|n| *n > 0)
                .unwrap_or_else(|| {
                    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
                })
        })
    }

    fn allocate_container_cpuset(
        &self,
        vcpu_count: u8,
    ) -> Result<(Option<String>, Option<CpuPinLease>), ContainerRuntimeError> {
        let count = usize::from(vcpu_count.max(1));
        match self.config.cpuset_mode {
            ContainerCpusetMode::None => Ok((None, None)),
            ContainerCpusetMode::Exclusive => {
                let lease = self.cpu_allocator.allocate(count).ok_or_else(|| {
                    ContainerRuntimeError::Policy(format!(
                        "insufficient free physical CPU cores to pin {count} vCPU(s) exclusively (free={})",
                        self.cpu_allocator.free_core_count()
                    ))
                })?;
                let csv = format_cpuset_csv(lease.logical_cpus());
                Ok((Some(csv), Some(lease)))
            }
            ContainerCpusetMode::SharedSlice => {
                let ncpu = self.detect_daemon_ncpu();
                if ncpu <= count {
                    return Ok((None, None));
                }
                let start = usize::try_from(
                    self.shared_cpuset_cursor
                        .fetch_add(u64::try_from(count).unwrap_or(1), Ordering::Relaxed),
                )
                .unwrap_or(0);
                let cpus: Vec<usize> = (0..count).map(|offset| (start + offset) % ncpu).collect();
                Ok((Some(format_cpuset_csv(&cpus)), None))
            }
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

    /// Returns the active runtime configuration.
    #[must_use]
    pub const fn config(&self) -> &ContainerRuntimeConfig {
        &self.config
    }

    /// Returns the deterministic container name used for `id` on this node.
    #[must_use]
    pub fn container_name(&self, id: &SandboxId) -> String {
        deterministic_container_name(&self.config.node_id, id.as_str())
    }

    /// Takes and clears the most recent lifecycle metering telemetry recorded
    /// for `id` (populated on `snapshot` and `destroy`).
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Removes orphaned containers previously created by this node identity.
    ///
    /// Preserves fail-closed restart reconciliation semantics matching
    /// [`crate::FirecrackerRuntime::cleanup_orphaned_processes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the container engine cannot be queried.
    pub fn cleanup_orphaned_containers(&self) -> Result<usize, ContainerRuntimeError> {
        let mut list = Command::new(&self.config.engine_bin);
        list.arg("ps")
            .arg("-aq")
            .arg("--filter")
            .arg("label=mabox.managed=true")
            .arg("--filter")
            .arg(format!("label=mabox.node={}", self.config.node_id));
        let output = run_command("cleanup_list", list)?;
        let ids: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }
        let mut rm = Command::new(&self.config.engine_bin);
        rm.arg("rm").arg("-f");
        for cid in &ids {
            rm.arg(cid);
        }
        let _ = run_command("cleanup_rm", rm);
        Ok(ids.len())
    }

    fn sandbox_dir(&self, id: &SandboxId) -> PathBuf {
        self.config
            .state_dir
            .join("container-sandboxes")
            .join(sanitize_component(id.as_str()))
    }

    fn checkpoint_path(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<PathBuf, ContainerRuntimeError> {
        validate_component(source_sandbox)?;
        validate_component(checkpoint_id)?;
        Ok(self
            .config
            .state_dir
            .join("container-checkpoints")
            .join(source_sandbox)
            .join(format!("{checkpoint_id}.json")))
    }

    /// Removes a persisted container checkpoint metadata file and best-effort
    /// deletes its committed image tag from the container engine.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] when path validation fails or removing
    /// the metadata file encounters a fatal I/O error.
    pub fn remove_checkpoint(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<(), ContainerRuntimeError> {
        let checkpoint_path = self.checkpoint_path(source_sandbox, checkpoint_id)?;
        let image_tag = fs::read(&checkpoint_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<PersistedContainerCheckpoint>(&raw).ok())
            .map_or_else(
                || checkpoint_image_tag(source_sandbox, checkpoint_id),
                |meta| meta.image_tag,
            );
        match fs::remove_file(&checkpoint_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(ContainerRuntimeError::Io(error)),
        }
        let mut rmi = Command::new(&self.config.engine_bin);
        rmi.arg("rmi").arg("-f").arg(&image_tag);
        let _ = rmi
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        Ok(())
    }

    fn resolve_image(
        &self,
        image_ref: &str,
        policy: &SandboxPolicy,
    ) -> Result<String, ContainerRuntimeError> {
        let profile_image = policy
            .profile
            .as_deref()
            .and_then(|name| self.config.profiles.get(name))
            .and_then(|profile| profile.rootfs_ref.as_deref())
            .filter(|candidate| !is_firecracker_disk_path(candidate));

        let trimmed = image_ref.trim();
        let chosen = if trimmed.is_empty() || is_firecracker_disk_path(trimmed) {
            profile_image.unwrap_or(&self.config.default_image)
        } else {
            trimmed
        };
        if chosen.is_empty()
            || chosen.starts_with('-')
            || chosen.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(ContainerRuntimeError::InvalidImage(chosen.to_owned()));
        }
        Ok(chosen.to_owned())
    }

    fn reserve(&mut self, vcpu_count: u8, memory_mib: u32) -> Result<(), ContainerRuntimeError> {
        let vcpus = u32::from(vcpu_count);
        let mem = u64::from(memory_mib);
        let available_vcpus = (self.config.capacity_vcpus > 0)
            .then(|| self.config.capacity_vcpus.saturating_sub(self.used_vcpus));
        let available_memory_mib = (self.config.capacity_memory_mib > 0).then(|| {
            self.config
                .capacity_memory_mib
                .saturating_sub(self.used_memory_mib)
        });
        if available_vcpus.is_some_and(|avail| vcpus > avail)
            || available_memory_mib.is_some_and(|avail| mem > avail)
        {
            return Err(ContainerRuntimeError::Capacity {
                requested_vcpus: vcpus,
                requested_memory_mib: mem,
                available_vcpus,
                available_memory_mib,
            });
        }
        self.used_vcpus = self.used_vcpus.saturating_add(vcpus);
        self.used_memory_mib = self.used_memory_mib.saturating_add(mem);
        Ok(())
    }

    fn release(&mut self, vcpu_count: u8, memory_mib: u32) {
        self.used_vcpus = self.used_vcpus.saturating_sub(u32::from(vcpu_count));
        self.used_memory_mib = self.used_memory_mib.saturating_sub(u64::from(memory_mib));
    }

    fn resolve_secret_ref(
        &self,
        secret_ref: &str,
        alias: &str,
        tenant: Option<&str>,
    ) -> Result<String, ContainerRuntimeError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            alias,
            tenant,
        )
        .map_err(ContainerRuntimeError::Policy)
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
    }

    fn policy_is_airgapped(policy: &SandboxPolicy) -> bool {
        policy.network != NetworkPolicy::default()
            && policy.network.default_egress == NetworkAction::Deny
            && policy.network.allowed_hosts.is_empty()
            && policy.network.rules.is_empty()
            && policy.secrets.is_empty()
            && policy.network.upstream_proxy.is_none()
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.proxy.as_ref())
            .map_or_else(Vec::new, ProxyServerHandle::observed_egress_hosts)
    }

    /// Hot-reloads the running container's host-side `mabox-proxy` policy
    /// (including upstream proxy slot / sticky session rotation).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] when the sandbox or its active proxy
    /// cannot be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), ContainerRuntimeError> {
        let Some(record) = self.sandboxes.get(id) else {
            return Err(ContainerRuntimeError::Policy(format!(
                "sandbox {} not found on container runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy.as_ref() else {
            return Err(ContainerRuntimeError::Policy(format!(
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
                self.resolve_secret_ref(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(ContainerRuntimeError::Policy)
    }

    #[allow(clippy::too_many_lines)]
    fn start_builtin_egress_proxy(
        &self,
        id: &SandboxId,
        sandbox_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Result<StartedContainerProxy, ContainerRuntimeError> {
        if !Self::policy_uses_builtin_proxy(policy) {
            return Ok((None, None, BTreeMap::new()));
        }

        let tenant = policy.labels.get("mabox.tenant").map(String::as_str);
        let (proxy_policy, mut proxy_env) = crate::egress_proxy::build_egress_proxy_policy(
            id,
            policy,
            self.config.proxy_extra_upstream_ca_pem.clone(),
            self.config.proxy_dns_overrides.clone(),
            |secret_ref, label| {
                self.resolve_secret_ref(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(ContainerRuntimeError::Policy)?;

        let sandbox_name = id.as_str().to_owned();
        let emit_all_audit = env::var_os("MABOX_PROXY_AUDIT").is_some();
        let audit: AuditCallback = Arc::new(move |event: ProxyAuditEvent| {
            let is_security_alert = matches!(
                event.decision,
                ProxyDecision::BlockedCrossHostExfil | ProxyDecision::BlockedPlaintextSecret
            );
            if (emit_all_audit || is_security_alert)
                && let Ok(encoded) = event.to_json()
            {
                eprintln!("mabox_proxy_audit sandbox_id={sandbox_name} event={encoded}");
            }
        });

        let bind_addr: SocketAddr = self.config.proxy_bind_addr.parse().map_err(|error| {
            ContainerRuntimeError::Policy(format!(
                "invalid proxy bind address {}: {error}",
                self.config.proxy_bind_addr
            ))
        })?;
        let handle = EgressProxyServer::spawn_tcp(bind_addr, proxy_policy, Some(audit))
            .map_err(ContainerRuntimeError::Proxy)?;
        let Some(bound_addr) = handle.local_addr() else {
            let mut handle = handle;
            handle.shutdown();
            return Err(ContainerRuntimeError::Policy(
                "TCP egress proxy did not report a bound local address".to_owned(),
            ));
        };

        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(policy);
        let ca_path = if needs_mitm_ca {
            let ca_path = sandbox_dir.join("proxy-ca.pem");
            if let Err(error) = fs::write(&ca_path, handle.ca_cert_pem()) {
                let mut handle = handle;
                handle.shutdown();
                return Err(ContainerRuntimeError::Io(error));
            }
            Some(ca_path)
        } else {
            None
        };

        let proxy_url = format!(
            "http://{}:{}",
            self.config.proxy_host_alias,
            bound_addr.port()
        );
        proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
        proxy_env.insert("https_proxy".to_owned(), proxy_url);
        proxy_env.insert("NO_PROXY".to_owned(), "localhost,127.0.0.1".to_owned());
        proxy_env.insert("no_proxy".to_owned(), "localhost,127.0.0.1".to_owned());
        if needs_mitm_ca {
            proxy_env.insert(
                "SSL_CERT_FILE".to_owned(),
                CONTAINER_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert(
                "NODE_EXTRA_CA_CERTS".to_owned(),
                CONTAINER_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert(
                "REQUESTS_CA_BUNDLE".to_owned(),
                CONTAINER_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert(
                "CURL_CA_BUNDLE".to_owned(),
                CONTAINER_PROXY_CA_PATH.to_owned(),
            );
        }

        Ok((Some(handle), ca_path, proxy_env))
    }

    fn validate_policy_unsupported(policy: &SandboxPolicy) -> Result<(), ContainerRuntimeError> {
        if !policy.network.rules.is_empty() {
            return Err(ContainerRuntimeError::Policy(
                "raw CIDR network.rules require Linux KVM + MABOX_NETWORK_HOOK; use L7 network.allowed_hosts/blocked_hosts in local container mode".to_owned(),
            ));
        }
        if !policy.vaults.is_empty() {
            return Err(ContainerRuntimeError::Policy(
                "external vaults require MABOX_VAULT_HOOK; use policy.secrets placeholder injection in local container mode".to_owned(),
            ));
        }
        Ok(())
    }

    fn prepare_mounts(
        sandbox_dir: &Path,
        mounts: &[MountSpec],
        stage_shadow_copies: bool,
    ) -> Result<(Vec<String>, Vec<StagedShadowMount>), ContainerRuntimeError> {
        let mut args = Vec::new();
        let mut shadows = Vec::new();
        for (index, mount) in mounts.iter().enumerate() {
            validate_guest_mount_path(&mount.mount_path)?;
            match mount.kind {
                MountKind::Memory => {
                    args.push("--mount".to_owned());
                    args.push(format!("type=tmpfs,destination={}", mount.mount_path));
                }
                MountKind::HostPath => {
                    if mount.source.trim().is_empty() {
                        return Err(ContainerRuntimeError::Mount(format!(
                            "host_path mount {} requires a non-empty source path",
                            mount.mount_path
                        )));
                    }
                    let source = PathBuf::from(&mount.source);
                    if !source.exists() {
                        return Err(ContainerRuntimeError::Mount(format!(
                            "host_path mount source does not exist: {}",
                            source.display()
                        )));
                    }
                    let canonical = fs::canonicalize(&source).unwrap_or(source);
                    let readonly = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                    args.push("--mount".to_owned());
                    let mut spec = format!(
                        "type=bind,source={},destination={}",
                        canonical.display(),
                        mount.mount_path
                    );
                    if readonly {
                        spec.push_str(",readonly");
                    }
                    args.push(spec);
                }
                MountKind::Shadow => {
                    if !stage_shadow_copies {
                        // On checkpoint restore / fork, the committed container image
                        // already holds the snapshotted shadow layer state.
                        continue;
                    }
                    if mount.source.trim().is_empty() {
                        return Err(ContainerRuntimeError::Mount(format!(
                            "shadow mount {} requires a non-empty source path",
                            mount.mount_path
                        )));
                    }
                    let source = PathBuf::from(&mount.source);
                    if !source.exists() {
                        return Err(ContainerRuntimeError::Mount(format!(
                            "shadow mount source does not exist: {}",
                            source.display()
                        )));
                    }
                    let staged = sandbox_dir
                        .join("shadow")
                        .join(format!("{index}-{}", sanitize_component(&mount.name)));
                    materialize_shadow_copy(&source, &staged, &mount.hide_paths)?;
                    let is_dir = staged.is_dir();
                    let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                    shadows.push(StagedShadowMount {
                        staged_path: staged,
                        is_dir,
                        mount_path: mount.mount_path.clone(),
                        read_only,
                    });
                }
                MountKind::Block | MountKind::Volume => {
                    return Err(ContainerRuntimeError::Mount(format!(
                        "persistent block/volume mount {} requires a Linux Firecracker microVM runtime",
                        mount.mount_path
                    )));
                }
                MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs => {
                    return Err(ContainerRuntimeError::Mount(format!(
                        "host-managed VFS mount {} ({:?}) requires Dormant, crun, or gVisor runtime",
                        mount.mount_path, mount.kind
                    )));
                }
            }
        }
        Ok((args, shadows))
    }

    fn populate_container_files(
        &self,
        container_name: &str,
        ca_path: Option<&Path>,
        shadows: &[StagedShadowMount],
    ) -> Result<(), ContainerRuntimeError> {
        if let Some(ca_file) = ca_path {
            let mut mkdir = Command::new(&self.config.engine_bin);
            mkdir
                .arg("exec")
                .arg(container_name)
                .arg("mkdir")
                .arg("-p")
                .arg("/etc/mabox");
            run_command("proxy_ca_mkdir", mkdir)?;

            let mut cp = Command::new(&self.config.engine_bin);
            cp.arg("cp")
                .arg(ca_file)
                .arg(format!("{container_name}:{CONTAINER_PROXY_CA_PATH}"));
            run_command("proxy_ca_cp", cp)?;
        }

        for shadow in shadows {
            if shadow.is_dir {
                let mut mkdir = Command::new(&self.config.engine_bin);
                mkdir
                    .arg("exec")
                    .arg(container_name)
                    .arg("mkdir")
                    .arg("-p")
                    .arg(&shadow.mount_path);
                run_command("shadow_mkdir", mkdir)?;

                let mut cp = Command::new(&self.config.engine_bin);
                cp.arg("cp")
                    .arg(shadow.staged_path.join("."))
                    .arg(format!("{container_name}:{}", shadow.mount_path));
                run_command("shadow_cp", cp)?;
            } else {
                if let Some(parent) = Path::new(&shadow.mount_path)
                    .parent()
                    .and_then(Path::to_str)
                    .filter(|p| !p.is_empty() && *p != "/")
                {
                    let mut mkdir = Command::new(&self.config.engine_bin);
                    mkdir
                        .arg("exec")
                        .arg(container_name)
                        .arg("mkdir")
                        .arg("-p")
                        .arg(parent);
                    run_command("shadow_mkdir", mkdir)?;
                }
                let mut cp = Command::new(&self.config.engine_bin);
                cp.arg("cp")
                    .arg(&shadow.staged_path)
                    .arg(format!("{container_name}:{}", shadow.mount_path));
                run_command("shadow_cp", cp)?;
            }

            // Use `-Rh` (no-dereference) so preserved symlinks—including
            // out-of-repo pnpm global virtual store links—do not cause `chown`
            // to fail on dangling targets or touch read-only bind mounts.
            let mut chown = Command::new(&self.config.engine_bin);
            chown
                .arg("exec")
                .arg(container_name)
                .arg("chown")
                .arg("-Rh")
                .arg("0:0")
                .arg(&shadow.mount_path);
            run_command("shadow_chown", chown)?;

            if shadow.read_only {
                let mut chmod = Command::new(&self.config.engine_bin);
                chmod
                    .arg("exec")
                    .arg(container_name)
                    .arg("/bin/sh")
                    .arg("-c")
                    .arg("find \"$1\" ! -type l -exec chmod a-w {} +")
                    .arg("--")
                    .arg(&shadow.mount_path);
                run_command("shadow_readonly", chmod)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    /// Builds a dynamic template inside an ephemeral isolated container from
    /// `spec.base_image`, executes all `TemplateBuildStep`s, commits a local
    /// container checkpoint image, and cleans up the temporary container.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] if container start, step execution,
    /// snapshot commit, or cleanup fails.
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, ContainerRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Builds a container template from `spec.base_image` or incrementally from
    /// a `Ready` parent template's committed container checkpoint (`parent`,
    /// Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerRuntimeError`] if container start/fork, step
    /// execution, snapshot commit, or cleanup fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, ContainerRuntimeError> {
        let mut logs = vec![format!(
            "container builder: base_image={} parent={} steps={} bake_snapshot={}",
            spec.base_image,
            parent.map_or("none", |p| p.template_id.as_str()),
            spec.steps.len(),
            spec.bake_snapshot
        )];
        let cache_key = if let Some(parent) = parent {
            template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
        } else {
            template_builder::compute_template_cache_key(&spec.base_image, &spec.steps)
        };
        let mut oci_metadata = parent.map_or_default(|p| p.oci_metadata.clone());

        // Issue #284: Honor `--no-snapshot` (`bake_snapshot: false`). When there
        // are no filesystem-mutating build steps and no parent image to layer on,
        // avoid launching or committing an ephemeral container altogether.
        if !spec.bake_snapshot && parent.is_none() && !template_steps_have_fs_mutations(&spec.steps)
        {
            for step in &spec.steps {
                match step {
                    TemplateBuildStep::Env { vars } => {
                        for (k, v) in vars {
                            oci_metadata.env.insert(k.clone(), v.clone());
                        }
                    }
                    TemplateBuildStep::Workdir { path } => {
                        oci_metadata.working_dir = Some(path.clone());
                    }
                    _ => {}
                }
            }
            logs.push(
                "bake_snapshot=false with metadata-only steps; skipping container commit"
                    .to_owned(),
            );
            return Ok(TemplateBuildOutcome {
                oci_metadata,
                cache_key: Some(cache_key),
                logs,
                ..TemplateBuildOutcome::default()
            });
        }

        let bake_sandbox_name =
            template_builder::format_template_bake_sandbox_name(tenant, template_id, version);
        let bake_id = SandboxId::new(bake_sandbox_name.clone())
            .map_err(|e| ContainerRuntimeError::Policy(e.to_string()))?;
        let checkpoint_id = format!("golden-v{version}");
        let checkpoint_ref = CheckpointRef::new(checkpoint_id.clone());
        let effective_base_image = parent
            .and_then(|p| p.artifacts_by_format.get("container_image"))
            .cloned()
            .unwrap_or_else(|| spec.base_image.clone());
        let build_spec = SandboxSpec {
            image_ref: effective_base_image,
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl: Some(Duration::from_secs(3600)),
            lease_ttl: Some(Duration::from_secs(600)),
            renewal_window: Duration::from_secs(30),
        };
        let mut build_policy = template_builder::build_isolated_build_policy(spec, None);
        if let Some(parent) = parent
            && let Some(pg) = &parent.golden_snapshot
        {
            logs.push(format!(
                "container incremental fork from parent template {} snapshot {}/{}",
                parent.template_id, pg.source_sandbox, pg.checkpoint_id
            ));
            build_policy.template_snapshot = Some(pg.clone());
        }
        self.launch_with_policy(&bake_id, &build_spec, &build_policy)?;

        let run_res: Result<
            (Option<GoldenSnapshotRef>, BTreeMap<String, String>),
            ContainerRuntimeError,
        > = (|| {
            let mut req_id = 1_u64;
            template_builder::run_build_steps_on_runtime(
                self,
                &bake_id,
                &spec.steps,
                &mut oci_metadata,
                &mut req_id,
                &mut logs,
            )
            .map_err(ContainerRuntimeError::Policy)?;
            if spec.bake_snapshot {
                self.pause(&bake_id)?;
                self.snapshot(&bake_id, &checkpoint_ref)?;
                logs.push(format!(
                    "committed container template snapshot {bake_sandbox_name}/{checkpoint_id}"
                ));
                Ok((
                    Some(GoldenSnapshotRef {
                        source_sandbox: bake_sandbox_name.clone(),
                        checkpoint_id: checkpoint_id.clone(),
                        working_set: None,
                    }),
                    BTreeMap::new(),
                ))
            } else {
                // Commit build layers into a regular local OCI image tag so
                // `--no-snapshot` leaves `golden_snapshot: None` while keeping
                // `--run` / `--copy` mutations intact for subsequent launches.
                let image_tag = template_image_tag(tenant, template_id, version);
                let container_name = self.container_name(&bake_id);
                let mut commit = Command::new(&self.config.engine_bin);
                commit.arg("commit").arg(&container_name).arg(&image_tag);
                run_command("template_commit_image", commit)?;
                logs.push(format!(
                    "bake_snapshot=false: committed local container image {image_tag} without golden_snapshot"
                ));
                let mut formats = BTreeMap::new();
                formats.insert("container_image".to_owned(), image_tag);
                Ok((None, formats))
            }
        })();
        let destroy_res = self.destroy(&bake_id);
        let (golden_snapshot, artifacts_by_format) = run_res?;
        destroy_res?;

        Ok(TemplateBuildOutcome {
            resolved_oci_digest: parent.and_then(|p| p.resolved_oci_digest.clone()),
            artifacts_by_format,
            golden_snapshot,
            oci_metadata,
            cache_key: Some(cache_key),
            logs,
            ..TemplateBuildOutcome::default()
        })
    }

    fn launch_with_policy_inner(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), ContainerRuntimeError> {
        if let Some(golden) = &policy.template_snapshot {
            let cp = CheckpointRef::from_source(
                golden.source_sandbox.clone(),
                golden.checkpoint_id.clone(),
            );
            // Issue #284: Launching a fresh sandbox from a template's Golden
            // Snapshot MUST stage and populate `MountKind::Shadow` mounts
            // (unlike restoring a worktree's own checkpoint) and honor the
            // caller's requested `spec` (`vcpu_count`, `memory_mib`).
            return self.restore_from_with_spec_and_policy_inner(
                id,
                &golden.source_sandbox,
                &cp,
                Some(spec),
                policy,
                true,
            );
        }
        let image = self.resolve_image(&spec.image_ref, policy)?;
        self.start_container(id, &image, spec.vcpu_count, spec.memory_mib, policy, true)
    }

    fn restore_from_with_spec_and_policy_inner(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        spec_override: Option<&SandboxSpec>,
        policy: &SandboxPolicy,
        populate_shadow_mounts: bool,
    ) -> Result<(), ContainerRuntimeError> {
        let checkpoint_path = self.checkpoint_path(source_sandbox, &checkpoint.id)?;
        let raw = fs::read(&checkpoint_path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                ContainerRuntimeError::MissingCheckpoint {
                    source_sandbox: source_sandbox.to_owned(),
                    checkpoint_id: checkpoint.id.clone(),
                }
            } else {
                ContainerRuntimeError::Io(error)
            }
        })?;
        let persisted: PersistedContainerCheckpoint = serde_json::from_slice(&raw)
            .map_err(|error| ContainerRuntimeError::Policy(error.to_string()))?;
        let effective_policy = if *policy == SandboxPolicy::default() {
            &persisted.policy
        } else {
            policy
        };
        let vcpu_count = spec_override.map_or(persisted.vcpu_count, |s| s.vcpu_count);
        let memory_mib = spec_override.map_or(persisted.memory_mib, |s| s.memory_mib);
        self.start_container(
            id,
            &persisted.image_tag,
            vcpu_count,
            memory_mib,
            effective_policy,
            populate_shadow_mounts,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn start_container(
        &mut self,
        id: &SandboxId,
        image: &str,
        vcpu_count: u8,
        memory_mib: u32,
        policy: &SandboxPolicy,
        populate_shadow_mounts: bool,
    ) -> Result<(), ContainerRuntimeError> {
        validate_component(id.as_str())?;
        if self.sandboxes.contains_key(id) {
            return Err(ContainerRuntimeError::AlreadyExists(id.clone()));
        }
        let mut effective_policy = policy.clone();
        effective_policy.ensure_secret_placeholders();
        Self::validate_policy_unsupported(&effective_policy)?;

        self.reserve(vcpu_count, memory_mib)?;

        let sandbox_dir = self.sandbox_dir(id);
        let _ = remove_dir_all_if_exists(&sandbox_dir);
        if let Err(error) = fs::create_dir_all(&sandbox_dir) {
            self.release(vcpu_count, memory_mib);
            return Err(ContainerRuntimeError::Io(error));
        }

        let (mount_args, staged_shadows) = match Self::prepare_mounts(
            &sandbox_dir,
            &effective_policy.mounts,
            populate_shadow_mounts,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                let _ = remove_dir_all_if_exists(&sandbox_dir);
                self.release(vcpu_count, memory_mib);
                return Err(error);
            }
        };

        let (mut proxy, ca_path, proxy_env) =
            match self.start_builtin_egress_proxy(id, &sandbox_dir, &effective_policy) {
                Ok(started) => started,
                Err(error) => {
                    let _ = remove_dir_all_if_exists(&sandbox_dir);
                    self.release(vcpu_count, memory_mib);
                    return Err(error);
                }
            };

        let (cpuset_cpus, cpu_lease) = match self.allocate_container_cpuset(vcpu_count) {
            Ok(allocated) => allocated,
            Err(error) => {
                if let Some(ref mut handle) = proxy {
                    handle.shutdown();
                }
                let _ = remove_dir_all_if_exists(&sandbox_dir);
                self.release(vcpu_count, memory_mib);
                return Err(error);
            }
        };

        let container_name = self.container_name(id);
        // Remove any stale container with the same deterministic name before launching.
        let mut pre_rm = Command::new(&self.config.engine_bin);
        pre_rm.arg("rm").arg("-f").arg(&container_name);
        let _ = pre_rm
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let shm_size_arg = effective_policy.shm_size_bytes.map_or_else(
            || format!("{}m", (memory_mib / 2).clamp(64, 2048)),
            |bytes| bytes.to_string(),
        );
        let cpus_arg = format_docker_cpus(vcpu_count, effective_policy.cpu_millicores);
        let pids_limit_arg = effective_container_pids_limit(
            vcpu_count,
            effective_policy.pids_limit,
            self.config.default_pids_limit,
        )
        .to_string();
        let mut command = Command::new(&self.config.engine_bin);
        command
            .arg("run")
            .arg("-d")
            .arg("--name")
            .arg(&container_name)
            .arg("--cpus")
            .arg(&cpus_arg)
            .arg("--memory")
            .arg(format!("{memory_mib}m"))
            .arg("--shm-size")
            .arg(&shm_size_arg)
            .arg("--pids-limit")
            .arg(&pids_limit_arg);
        if let Some(ref cpuset) = cpuset_cpus {
            command.arg("--cpuset-cpus").arg(cpuset);
        }
        if let Some(nofile) = effective_policy.rlimit_nofile {
            command
                .arg("--ulimit")
                .arg(format!("nofile={nofile}:{nofile}"));
        }
        command
            .arg("--cap-drop")
            .arg("ALL")
            .arg("--cap-add")
            .arg("CHOWN")
            .arg("--cap-add")
            .arg("FOWNER")
            .arg("--cap-add")
            .arg("SETUID")
            .arg("--cap-add")
            .arg("SETGID")
            .arg("--security-opt")
            .arg("no-new-privileges:true")
            .arg("--label")
            .arg("mabox.managed=true")
            .arg("--label")
            .arg(format!("mabox.node={}", self.config.node_id))
            .arg("--label")
            .arg(format!("mabox.sandbox={}", id.as_str()));

        if Self::policy_is_airgapped(&effective_policy) {
            command.arg("--network").arg("none");
        } else if proxy.is_some() {
            command
                .arg("--add-host")
                .arg(format!("{}:host-gateway", self.config.proxy_host_alias));
        }

        for (key, value) in &proxy_env {
            command.arg("-e").arg(format!("{key}={value}"));
        }

        command.args(&mount_args);
        command
            .arg(image)
            .arg("/bin/sh")
            .arg("-c")
            .arg("trap 'exit 0' TERM INT; while :; do sleep 60 & wait $!; done");

        if let Err(error) = run_command("launch", command) {
            if let Some(ref mut handle) = proxy {
                handle.shutdown();
            }
            let _ = remove_dir_all_if_exists(&sandbox_dir);
            self.release(vcpu_count, memory_mib);
            return Err(error);
        }

        if let Err(error) =
            self.populate_container_files(&container_name, ca_path.as_deref(), &staged_shadows)
        {
            let mut rm = Command::new(&self.config.engine_bin);
            rm.arg("rm").arg("-f").arg(&container_name);
            let _ = rm
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if let Some(ref mut handle) = proxy {
                handle.shutdown();
            }
            let _ = remove_dir_all_if_exists(&sandbox_dir);
            self.release(vcpu_count, memory_mib);
            return Err(error);
        }

        // Remove host shadow staging once copied into the container layer.
        let _ = remove_dir_all_if_exists(&sandbox_dir.join("shadow"));

        self.sandboxes.insert(
            id.clone(),
            ContainerRecord {
                container_name,
                sandbox_dir,
                vcpu_count,
                memory_mib,
                policy: effective_policy,
                proxy,
                proxy_env,
                active_execs: Arc::new(Mutex::new(HashMap::new())),
                _cpu_lease: cpu_lease,
            },
        );
        Ok(())
    }
}

impl RuntimeControl for ContainerRuntime {
    type Error = ContainerRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.launch_with_policy_inner(id, spec, policy)
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        self.exec_handle(id)?.exec(request)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;
        if let Some(handle) = record.proxy.as_ref() {
            handle.fence();
        }
        let mut command = Command::new(&self.config.engine_bin);
        command.arg("pause").arg(&record.container_name);
        run_command("pause", command).map(|_| ())
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;
        let source_sandbox = checkpoint.source_sandbox.as_deref().unwrap_or(id.as_str());
        let checkpoint_path = self.checkpoint_path(source_sandbox, &checkpoint.id)?;
        if let Some(parent) = checkpoint_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let image_tag = checkpoint_image_tag(source_sandbox, &checkpoint.id);

        let mut commit = Command::new(&self.config.engine_bin);
        commit
            .arg("commit")
            .arg(&record.container_name)
            .arg(&image_tag);
        run_command("snapshot", commit)?;

        let meta = PersistedContainerCheckpoint {
            source_sandbox: source_sandbox.to_owned(),
            checkpoint_id: checkpoint.id.clone(),
            image_tag,
            vcpu_count: record.vcpu_count,
            memory_mib: record.memory_mib,
            policy: record.policy.clone(),
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: BTreeMap::new(),
        };
        let encoded = serde_json::to_vec_pretty(&meta)
            .map_err(|error| ContainerRuntimeError::Policy(error.to_string()))?;
        fs::write(&checkpoint_path, encoded)?;

        let proxy_egress_bytes = record.proxy.as_ref().map(|handle| {
            handle
                .stats()
                .bytes_tx
                .saturating_add(handle.stats().bytes_rx)
        });
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes,
                paused_storage_bytes: None,
                consumed_cpu_usec: None,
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
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;
        let source_sandbox = checkpoint.source_sandbox.as_deref().unwrap_or(id.as_str());
        let checkpoint_path = self.checkpoint_path(source_sandbox, &checkpoint.id)?;
        if let Some(parent) = checkpoint_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let image_tag = checkpoint_image_tag(source_sandbox, &checkpoint.id);

        // Zero-intrusion invariant: commit with `--pause=false`, never pause or fence.
        let mut commit = Command::new(&self.config.engine_bin);
        commit
            .arg("commit")
            .arg("--pause=false")
            .arg(&record.container_name)
            .arg(&image_tag);
        run_command("live_disk_snapshot", commit)?;

        let meta = PersistedContainerCheckpoint {
            source_sandbox: source_sandbox.to_owned(),
            checkpoint_id: checkpoint.id.clone(),
            image_tag,
            vcpu_count: record.vcpu_count,
            memory_mib: record.memory_mib,
            policy: record.policy.clone(),
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: metadata.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&meta)
            .map_err(|error| ContainerRuntimeError::Policy(error.to_string()))?;
        fs::write(&checkpoint_path, encoded)?;

        let proxy_egress_bytes = record.proxy.as_ref().map(|handle| {
            handle
                .stats()
                .bytes_tx
                .saturating_add(handle.stats().bytes_rx)
        });
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes,
                paused_storage_bytes: None,
                consumed_cpu_usec: None,
            },
        );
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let source = checkpoint.source_sandbox.as_deref().unwrap_or(id.as_str());
        self.restore_from_with_policy(id, source, checkpoint, &SandboxPolicy::default())
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let source = checkpoint.source_sandbox.as_deref().unwrap_or(id.as_str());
        self.restore_from_with_policy(id, source, checkpoint, policy)
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_from_with_policy(id, source_sandbox, checkpoint, &SandboxPolicy::default())
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_from_with_spec_and_policy_inner(
            id,
            source_sandbox,
            checkpoint,
            None,
            policy,
            false,
        )
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_from_with_spec_and_policy_inner(
            id,
            source_sandbox,
            checkpoint,
            Some(spec),
            policy,
            false,
        )
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;
        let mut command = Command::new(&self.config.engine_bin);
        command.arg("unpause").arg(&record.container_name);
        run_command("resume", command)?;
        if let Some(handle) = record.proxy.as_ref() {
            handle.unfence();
        }
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let mut record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;
        let active_pids: Vec<u32> = record
            .active_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|entry| entry.host_pid)
            .collect();
        for pid in active_pids {
            let _ = signal_host_pid(pid, ExecSignal::Kill);
        }
        let proxy_egress_bytes = record.proxy.as_ref().map(|handle| {
            handle
                .stats()
                .bytes_tx
                .saturating_add(handle.stats().bytes_rx)
        });
        if let Some(mut handle) = record.proxy.take() {
            handle.shutdown();
        }
        let mut rm = Command::new(&self.config.engine_bin);
        rm.arg("rm").arg("-f").arg(&record.container_name);
        let rm_result = run_command("destroy", rm);
        let _ = remove_dir_all_if_exists(&record.sandbox_dir);
        self.release(record.vcpu_count, record.memory_mib);
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes,
                paused_storage_bytes: Some(0),
                consumed_cpu_usec: None,
            },
        );
        rm_result.map(|_| ())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if let Some(record) = self.sandboxes.get(id)
            && let Some(handle) = record.proxy.as_ref()
        {
            handle.fence();
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes
            .get(id)
            .and_then(|record| record.proxy.as_ref())
            .is_some_and(ProxyServerHandle::is_fenced)
    }

    fn copy_host_file_into_sandbox(
        &mut self,
        id: &SandboxId,
        host_src: &Path,
        dest: &str,
        mode: u32,
    ) -> Result<Option<u64>, Self::Error> {
        let len = fs::metadata(host_src)?.len();
        self.exec_handle(id)?
            .copy_host_file_in(host_src, dest, Some(mode), true)?;
        Ok(Some(len))
    }
}

impl Drop for ContainerRuntime {
    fn drop(&mut self) {
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
    }
}

type StartedContainerProxy = (
    Option<ProxyServerHandle>,
    Option<PathBuf>,
    BTreeMap<String, String>,
);

fn is_firecracker_disk_path(image_ref: &str) -> bool {
    if image_ref.starts_with('/') {
        return true;
    }
    Path::new(image_ref)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("ext4")
                || ext.eq_ignore_ascii_case("xfs")
                || ext.eq_ignore_ascii_case("img")
                || ext.eq_ignore_ascii_case("squashfs")
                || ext.eq_ignore_ascii_case("erofs")
        })
}

fn validate_component(component: &str) -> Result<(), ContainerRuntimeError> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
        || component.contains('\0')
    {
        return Err(ContainerRuntimeError::InvalidPathComponent(
            component.to_owned(),
        ));
    }
    Ok(())
}

fn validate_guest_mount_path(path: &str) -> Result<(), ContainerRuntimeError> {
    if !path.starts_with('/')
        || path == "/"
        || path.contains('\0')
        || path.contains(',')
        || Path::new(path)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ContainerRuntimeError::Mount(format!(
            "invalid guest mount path: {path}"
        )));
    }
    Ok(())
}

fn sanitize_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "sandbox".to_owned()
    } else {
        out
    }
}

fn fnv1a_64(parts: &[&str]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn deterministic_container_name(node_id: &str, sandbox_id: &str) -> String {
    let clean_node = sanitize_component(node_id);
    let clean_sb = sanitize_component(sandbox_id);
    let suffix = fnv1a_64(&[node_id, sandbox_id]);
    let prefix = format!("mabox-{clean_node}-{clean_sb}");
    let truncated = if prefix.len() > 48 {
        &prefix[..48]
    } else {
        &prefix
    };
    let trimmed = truncated.trim_end_matches(['-', '_', '.']);
    format!("{trimmed}-{suffix:08x}")
}

fn checkpoint_image_tag(source_sandbox: &str, checkpoint_id: &str) -> String {
    let hash = fnv1a_64(&[source_sandbox, checkpoint_id]);
    format!("mabox-cp-{hash:016x}:latest")
}

fn template_image_tag(tenant: &str, template_id: &str, version: u64) -> String {
    let ver = version.to_string();
    let hash = fnv1a_64(&[tenant, template_id, &ver]);
    format!("mabox-tmpl-{hash:016x}:v{version}")
}

fn template_steps_have_fs_mutations(steps: &[TemplateBuildStep]) -> bool {
    steps.iter().any(|step| {
        !matches!(
            step,
            TemplateBuildStep::Env { .. } | TemplateBuildStep::Workdir { .. }
        )
    })
}

fn validate_guest_file_path(path: &str) -> Result<(), ContainerRuntimeError> {
    if !path.starts_with('/')
        || path.contains('\0')
        || Path::new(path)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ContainerRuntimeError::Mount(format!(
            "invalid guest file path: {path}"
        )));
    }
    Ok(())
}

fn is_entry_older_than(path: &Path, now: SystemTime, min_age: Duration) -> bool {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|modified| now.duration_since(modified).ok())
        .is_some_and(|age| age >= min_age)
}

fn signal_container_guest_by_token(
    engine_bin: &Path,
    container_name: &str,
    token: &str,
    signal: ExecSignal,
) -> bool {
    let sig_name = signal.posix_name().strip_prefix("SIG").unwrap_or("TERM");
    let script = concat!(
        "sig=\"$1\"; tok=\"$2\"; hit=0; ",
        "for f in /proc/[0-9]*/environ; do ",
        "pid=\"${f#/proc/}\"; pid=\"${pid%/environ}\"; ",
        "[ \"$pid\" = \"$$\" ] && continue; ",
        "if tr '\\0' '\\n' < \"$f\" 2>/dev/null | grep -Fxq \"MABOX_EXEC_TOKEN=$tok\"; then ",
        "kill -\"$sig\" \"$pid\" 2>/dev/null && hit=1; ",
        "fi; ",
        "done; ",
        "[ \"$hit\" = 1 ]"
    );
    let mut cmd = Command::new(engine_bin);
    cmd.arg("exec")
        .arg(container_name)
        .arg("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg("--")
        .arg(sig_name)
        .arg(token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    run_command_with_timeout(cmd, SIGNAL_HELPER_TIMEOUT).is_ok_and(|out| out.status.success())
}

fn signal_host_pid(pid: u32, signal: ExecSignal) -> bool {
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
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), sig).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, signal);
        false
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn stream_child_output_with_limits(
    mut child: Child,
    timeout: Option<Duration>,
    max_output_bytes: usize,
    on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
) -> io::Result<GuestExecResult> {
    let (tx, rx) = mpsc::channel::<(GuestOutputStream, Vec<u8>)>();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let tx_out = tx.clone();
    let stdout_thread = thread::spawn(move || {
        if let Some(mut pipe) = stdout_pipe {
            let mut buf = [0_u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx_out
                            .send((GuestOutputStream::Stdout, buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });
    let tx_err = tx;
    let stderr_thread = thread::spawn(move || {
        if let Some(mut pipe) = stderr_pipe {
            let mut buf = [0_u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx_err
                            .send((GuestOutputStream::Stderr, buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    let deadline = timeout.map(|limit| Instant::now() + limit);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut timed_out = false;

    loop {
        let recv_res = match deadline {
            Some(dl) => {
                let Some(remaining) = dl.checked_duration_since(Instant::now()) else {
                    timed_out = true;
                    break;
                };
                match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
                    Ok(item) => Ok(Some(item)),
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if Instant::now() >= dl {
                            timed_out = true;
                            break;
                        }
                        Ok(None)
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => Err(()),
                }
            }
            None => rx.recv().map(Some).map_err(|_| ()),
        };
        match recv_res {
            Ok(Some((stream, chunk))) => {
                on_chunk(stream, &chunk);
                let combined = stdout.len().saturating_add(stderr.len());
                let avail = max_output_bytes.saturating_sub(combined);
                let take = chunk.len().min(avail);
                match stream {
                    GuestOutputStream::Stdout => stdout.extend_from_slice(&chunk[..take]),
                    GuestOutputStream::Stderr => stderr.extend_from_slice(&chunk[..take]),
                }
            }
            Ok(None) => {}
            Err(()) => break,
        }
    }

    if timed_out {
        let _ = child.kill();
        let _ = child.wait();
        drop(rx);
        let _ = stdout_thread.join();
        let _ = stderr_thread.join();
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "command timed out after {}ms",
                timeout.map_or(0, |t| t.as_millis())
            ),
        ));
    }

    let status = match deadline {
        Some(dl) => loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= dl {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "command timed out after {}ms",
                        timeout.map_or(0, |t| t.as_millis())
                    ),
                ));
            }
            thread::sleep(EXEC_POLL_INTERVAL);
        },
        None => child.wait()?,
    };
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();

    Ok(GuestExecResult {
        stdout,
        stderr,
        exit_code: status.code().unwrap_or(-1),
    })
}

fn normalize_hide_pattern(raw: &str) -> Result<String, ContainerRuntimeError> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || Path::new(trimmed)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ContainerRuntimeError::Mount(format!(
            "invalid shadow hide_path: {raw}"
        )));
    }
    Ok(trimmed.replace('\\', "/"))
}

fn path_is_hidden(rel_posix: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        rel_posix == pattern
            || rel_posix.starts_with(&format!("{pattern}/"))
            || rel_posix
                .rsplit('/')
                .next()
                .is_some_and(|name| name == pattern)
    })
}

fn symlink_targets_hidden_path(
    src_root: &Path,
    rel_link_path: &Path,
    target: &Path,
    patterns: &[String],
) -> bool {
    if patterns.is_empty() {
        return false;
    }
    if target.is_relative() {
        let mut stack: Vec<String> = Vec::new();
        if let Some(parent) = rel_link_path.parent() {
            for comp in parent.components() {
                if let Component::Normal(part) = comp {
                    stack.push(part.to_string_lossy().into_owned());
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
                Component::Normal(part) => stack.push(part.to_string_lossy().into_owned()),
                Component::RootDir | Component::Prefix(_) => {
                    escaped = true;
                    break;
                }
            }
        }
        if !escaped {
            let resolved_rel = stack.join("/");
            if path_is_hidden(&resolved_rel, patterns) {
                return true;
            }
        }
    } else if let Ok(canonical_root) = fs::canonicalize(src_root)
        && let Ok(rel_inside) = target.strip_prefix(&canonical_root)
    {
        let rel_posix = rel_inside.to_string_lossy().replace('\\', "/");
        if path_is_hidden(&rel_posix, patterns) {
            return true;
        }
    }
    false
}

fn materialize_shadow_copy(
    source: &Path,
    destination: &Path,
    hide_paths: &[String],
) -> Result<(), ContainerRuntimeError> {
    let patterns: Vec<String> = hide_paths
        .iter()
        .map(|raw| normalize_hide_pattern(raw))
        .collect::<Result<_, _>>()?;
    let metadata = fs::symlink_metadata(source)?;
    if metadata.is_file() {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, destination)?;
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(ContainerRuntimeError::Mount(format!(
            "shadow mount source must be a regular file or directory: {}",
            source.display()
        )));
    }
    fs::create_dir_all(destination)?;
    copy_dir_filtered(source, source, destination, Path::new(""), &patterns)
}

fn copy_dir_filtered(
    src_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &Path,
    patterns: &[String],
) -> Result<(), ContainerRuntimeError> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let rel_path = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&file_name)
        } else {
            rel_prefix.join(&file_name)
        };
        let rel_posix = rel_path.to_string_lossy().replace('\\', "/");
        if path_is_hidden(&rel_posix, patterns) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&file_name);
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            // Issue #289: Preserve symlinks verbatim (including out-of-repo
            // pnpm 12 global virtual store links) because `docker cp` transfers
            // symlinks without dereferencing and the container's mount namespace
            // confines resolution. Block only symlinks pointing to `hide_paths`.
            let target = fs::read_link(&src_path)?;
            if symlink_targets_hidden_path(src_root, &rel_path, &target, patterns) {
                continue;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&target, &dst_path)?;
            }
            #[cfg(windows)]
            {
                let res = if fs::metadata(&src_path).is_ok_and(|m| m.is_dir()) {
                    std::os::windows::fs::symlink_dir(&target, &dst_path)
                } else {
                    std::os::windows::fs::symlink_file(&target, &dst_path)
                };
                if res.is_err() {
                    continue;
                }
            }
            continue;
        }
        if meta.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_filtered(src_root, &src_path, &dst_path, &rel_path, patterns)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn run_command(
    operation: &'static str,
    mut command: Command,
) -> Result<Output, ContainerRuntimeError> {
    let output = command.output()?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(ContainerRuntimeError::CommandFailed {
            operation,
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

fn run_command_with_timeout(mut command: Command, timeout: Duration) -> io::Result<Output> {
    let mut child: Child = command.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe
                .by_ref()
                .take(u64::try_from(MAX_EXEC_OUTPUT_BYTES).unwrap_or(u64::MAX))
                .read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe
                .by_ref()
                .take(u64::try_from(MAX_EXEC_OUTPUT_BYTES).unwrap_or(u64::MAX))
                .read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("command timed out after {}ms", timeout.as_millis()),
            ));
        }
        thread::sleep(EXEC_POLL_INTERVAL);
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn remove_dir_all_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = env::temp_dir().join(format!(
                "mabox-container-{prefix}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolves_firecracker_rootfs_to_default_oci_image_and_preserves_oci_refs() {
        let dir = TempDir::new("image-resolve");
        let mut cfg = ContainerRuntimeConfig::new("docker", &dir.0);
        cfg.default_image = "alpine:3.20".to_owned();
        let runtime = ContainerRuntime::new(cfg);

        assert_eq!(
            runtime
                .resolve_image("/rootfs.ext4", &SandboxPolicy::default())
                .expect("default rootfs maps to oci image"),
            "alpine:3.20"
        );
        assert_eq!(
            runtime
                .resolve_image("python:3.12-slim", &SandboxPolicy::default())
                .expect("oci image preserved"),
            "python:3.12-slim"
        );
        assert!(
            runtime
                .resolve_image("--privileged", &SandboxPolicy::default())
                .is_err()
        );
    }

    #[test]
    fn shadow_mount_hides_secrets_and_isolates_host_files() {
        let dir = TempDir::new("shadow");
        let repo = dir.0.join("repo");
        fs::create_dir_all(repo.join(".git/hooks")).expect("create hooks");
        fs::create_dir_all(repo.join("src")).expect("create src");
        fs::write(repo.join(".env"), "SECRET=super-secret").expect("write .env");
        fs::write(repo.join(".git/hooks/pre-commit"), "echo hook").expect("write hook");
        fs::write(repo.join("src/main.rs"), "fn main() {}").expect("write main.rs");

        let staged = dir.0.join("staged");
        materialize_shadow_copy(
            &repo,
            &staged,
            &[".env".to_owned(), ".git/hooks".to_owned()],
        )
        .expect("materialize shadow copy");

        assert!(staged.join("src/main.rs").is_file());
        assert!(!staged.join(".env").exists(), ".env must be hidden");
        assert!(
            !staged.join(".git/hooks").exists(),
            ".git/hooks must be hidden"
        );

        // Path traversal hide patterns are rejected fail-closed.
        let bad = materialize_shadow_copy(&repo, &dir.0.join("bad"), &["../escape".to_owned()]);
        assert!(bad.is_err());
        assert!(normalize_hide_pattern("").is_err());
        assert!(normalize_hide_pattern("/etc/passwd").is_err());
        assert!(normalize_hide_pattern("../escape").is_err());
        assert_eq!(
            normalize_hide_pattern("./secrets/").expect("normalize"),
            "secrets"
        );
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_container_engine_exercises_full_lifecycle_proxy_mounts_and_fork() {
        let dir = TempDir::new("mock-lifecycle");
        let log_file = dir.0.join("engine.log");
        let fake_engine = dir.0.join("fake-docker.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\ncase \"$1\" in\n  exec)\n    printf 'hello-from-mock\\n'\n    exit 0\n    ;;\n  ps)\n    printf 'cid-orphan-1\\n'\n    exit 0\n    ;;\n  *)\n    printf 'ok\\n'\n    exit 0\n    ;;\nesac\n",
            log_file.display()
        );
        crate::test_script_util::write_executable_test_script(&fake_engine, script);

        let repo = dir.0.join("workspace-src");
        fs::create_dir_all(&repo).expect("create repo");
        fs::write(repo.join("README.md"), "hi").expect("write readme");
        fs::write(repo.join(".env"), "TOP_SECRET=1").expect("write .env");

        let mut cfg = ContainerRuntimeConfig::new(&fake_engine, dir.0.join("state"))
            .with_node_id("dev-node")
            .with_capacity(4, 2048);
        cfg.secret_overrides.insert(
            "env://GH_TOKEN".to_owned(),
            "ghp_real_secret_value".to_owned(),
        );
        let cfg_debug = format!("{cfg:?}");
        assert!(
            cfg_debug.contains("ContainerRuntimeConfig")
                && cfg_debug.contains("redacted")
                && !cfg_debug.contains("ghp_real_secret_value"),
            "ContainerRuntimeConfig Debug must format struct and redact secrets: {cfg_debug}"
        );

        let mut runtime = ContainerRuntime::new(cfg);
        let cleaned = runtime
            .cleanup_orphaned_containers()
            .expect("orphan cleanup");
        assert_eq!(cleaned, 1);

        let sb_id = SandboxId::new("sb-local-1").expect("id");
        let spec = SandboxSpec {
            image_ref: "/rootfs.ext4".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(10),
        };
        let mut policy = SandboxPolicy::default();
        policy.network.default_egress = NetworkAction::Deny;
        policy.network.allowed_hosts = vec!["api.github.com".to_owned()];
        policy.secrets.push(mabox_control::SecretBinding {
            env_name: "GITHUB_TOKEN".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.github.com".to_owned()],
            secret_ref: "env://GH_TOKEN".to_owned(),
        });
        policy.mounts.push(MountSpec {
            name: "repo".to_owned(),
            source: repo.display().to_string(),
            mount_path: "/repo".to_owned(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::Ephemeral,
            hide_paths: vec![".env".to_owned()],
            ..MountSpec::default()
        });

        runtime
            .launch_with_policy(&sb_id, &spec, &policy)
            .expect("launch");
        assert!(
            runtime.observed_egress_hosts_handle(&sb_id).is_some(),
            "proxied container sandbox must expose observed_egress_hosts_handle"
        );
        assert!(
            runtime
                .observed_egress_hosts_handle(&SandboxId::new("missing-sb").expect("missing id"))
                .is_none()
        );

        let exec_res = runtime
            .exec(
                &sb_id,
                &ExecRequest {
                    request_id: 1,
                    program: "/bin/echo".to_owned(),
                    args: vec!["ok".to_owned()],
                    cwd: Some("/repo".to_owned()),
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            )
            .expect("exec");
        assert_eq!(exec_res.exit_code, 0);
        assert_eq!(exec_res.stdout, b"hello-from-mock\n");

        runtime.pause(&sb_id).expect("pause");
        let cp = CheckpointRef::new("cp-1");
        runtime.snapshot(&sb_id, &cp).expect("snapshot");
        runtime.resume(&sb_id).expect("resume");

        // Fork child from parent checkpoint.
        let child_id = SandboxId::new("sb-child-1").expect("child id");
        runtime
            .restore_from_with_policy(&child_id, sb_id.as_str(), &cp, &policy)
            .expect("fork restore");

        runtime.destroy(&child_id).expect("destroy child");
        runtime.destroy(&sb_id).expect("destroy parent");
        assert!(runtime.take_last_telemetry(&sb_id).is_some());
        assert!(
            runtime.take_last_telemetry(&sb_id).is_none(),
            "take_last_telemetry must consume and return None on second call"
        );

        let log = fs::read_to_string(&log_file).expect("read engine log");
        assert!(log.contains("run -d"));
        assert!(log.contains("GITHUB_TOKEN=mabox_secret_"));
        assert!(
            !log.contains("ghp_real_secret_value"),
            "plaintext secret MUST NEVER appear in container CLI args or env"
        );
        assert!(log.contains("pause "));
        assert!(log.contains("commit "));
        assert!(log.contains("unpause "));
        assert!(log.contains("rm -f"));
    }

    #[cfg(unix)]
    #[test]
    fn shadow_copy_preserves_relative_and_out_of_repo_symlinks_but_blocks_hidden_targets() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("shadow-symlinks");
        let repo = dir.0.join("repo");
        fs::create_dir_all(repo.join("node_modules/.bin")).expect("mkdir .bin");
        fs::create_dir_all(repo.join("node_modules/pkg")).expect("mkdir pkg");
        fs::write(repo.join("node_modules/pkg/cli.js"), "console.log('ok')").expect("write cli");
        fs::write(repo.join(".env"), "SECRET=1").expect("write .env");

        // 1. Safe intra-repo relative symlink.
        symlink("../pkg/cli.js", repo.join("node_modules/.bin/pkg")).expect("intra-repo symlink");
        // 2. Out-of-repo pnpm 12 global virtual store symlink (dangling on staging,
        //    resolved inside container mount namespace when store is bind-mounted).
        symlink("/pnpm-store/v10/lodash", repo.join("node_modules/lodash"))
            .expect("global store symlink");
        // 3. Symlink targeting a hidden file MUST be skipped.
        symlink("../.env", repo.join("node_modules/leak-env")).expect("hidden target symlink");

        let staged = dir.0.join("staged");
        materialize_shadow_copy(&repo, &staged, &[".env".to_owned()])
            .expect("materialize shadow with symlinks");

        assert_eq!(
            fs::read_link(staged.join("node_modules/.bin/pkg")).expect("read intra-repo link"),
            PathBuf::from("../pkg/cli.js")
        );
        assert_eq!(
            fs::read_link(staged.join("node_modules/lodash")).expect("read pnpm store link"),
            PathBuf::from("/pnpm-store/v10/lodash")
        );
        assert!(
            fs::symlink_metadata(staged.join("node_modules/leak-env")).is_err(),
            "symlink pointing to hidden .env MUST NOT be copied into shadow dir"
        );
    }

    #[test]
    fn effective_pids_limit_and_cpu_millicores_scaling() {
        assert_eq!(effective_container_pids_limit(1, None, None), 1024);
        assert_eq!(effective_container_pids_limit(2, None, None), 1024);
        assert_eq!(effective_container_pids_limit(4, None, None), 2048);
        assert_eq!(effective_container_pids_limit(8, None, None), 4096);
        assert_eq!(effective_container_pids_limit(4, None, Some(3072)), 3072);
        assert_eq!(
            effective_container_pids_limit(4, Some(4096), Some(3072)),
            4096
        );
        assert_eq!(effective_container_pids_limit(4, Some(8), None), 32);

        assert_eq!(format_docker_cpus(4, None), "4");
        assert_eq!(format_docker_cpus(1, Some(500)), "0.5");
        assert_eq!(format_docker_cpus(2, Some(1250)), "1.25");
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn template_snapshot_launch_populates_shadow_mounts_and_honors_no_snapshot_and_limits() {
        let dir = TempDir::new("issue-284-287");
        let log_file = dir.0.join("engine.log");
        let fake_engine = dir.0.join("fake-docker.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\ncase \"$1\" in\n  info)\n    printf '8\\n'\n    exit 0\n    ;;\n  exec)\n    printf 'ok\\n'\n    exit 0\n    ;;\n  *)\n    printf 'ok\\n'\n    exit 0\n    ;;\nesac\n",
            log_file.display()
        );
        crate::test_script_util::write_executable_test_script(&fake_engine, script);

        let repo = dir.0.join("repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::write(repo.join("index.js"), "console.log(1)").expect("write index.js");

        let cfg = ContainerRuntimeConfig::new(&fake_engine, dir.0.join("state"))
            .with_node_id("dev-node")
            .with_cpuset_mode(ContainerCpusetMode::SharedSlice);
        let mut runtime = ContainerRuntime::new(cfg);

        // 1. `--no-snapshot` with metadata-only steps skips container commit completely.
        let mut meta_only: TemplateSpec =
            serde_json::from_str(r#"{"base_image":"node:24-bookworm-slim"}"#).expect("spec");
        meta_only.bake_snapshot = false;
        meta_only.steps = vec![TemplateBuildStep::Workdir {
            path: "/workspace".to_owned(),
        }];
        let out_meta = runtime
            .build_template("default", "meta-only", 1, &meta_only)
            .expect("build metadata-only no-snapshot template");
        assert!(out_meta.golden_snapshot.is_none());
        assert!(out_meta.artifacts_by_format.is_empty());
        assert!(
            out_meta
                .cache_key
                .as_deref()
                .is_some_and(|key| !key.is_empty()),
            "metadata-only template build must populate cache_key"
        );
        assert!(
            !out_meta.logs.is_empty(),
            "metadata-only template build must emit build logs"
        );

        // 2. `--no-snapshot` with `--run` commits a container image tag WITHOUT golden_snapshot.
        let mut run_nosnap: TemplateSpec =
            serde_json::from_str(r#"{"base_image":"node:24-bookworm-slim"}"#).expect("spec");
        run_nosnap.bake_snapshot = false;
        run_nosnap.steps = vec![TemplateBuildStep::Run {
            cmd: "node -v".to_owned(),
            cwd: None,
            env: BTreeMap::new(),
        }];
        let out_nosnap = runtime
            .build_template("default", "dev-nosnap", 1, &run_nosnap)
            .expect("build no-snapshot template with run step");
        assert!(out_nosnap.golden_snapshot.is_none());
        assert!(
            out_nosnap
                .artifacts_by_format
                .get("container_image")
                .is_some_and(|tag| tag.starts_with("mabox-tmpl-"))
        );

        // 3. Regular template with `bake_snapshot: true` produces golden_snapshot.
        let mut snapped: TemplateSpec =
            serde_json::from_str(r#"{"base_image":"node:24-bookworm-slim"}"#).expect("spec");
        snapped.bake_snapshot = true;
        snapped.vcpu_count = 1;
        snapped.memory_mib = 512;
        snapped.steps = vec![TemplateBuildStep::Run {
            cmd: "node -v".to_owned(),
            cwd: None,
            env: BTreeMap::new(),
        }];
        let out_snap = runtime
            .build_template("default", "dev-node24", 1, &snapped)
            .expect("build snapped template");
        let golden = out_snap.golden_snapshot.expect("golden snapshot");

        // 3b. Incremental child build preserves parent's resolved_oci_digest & cache_key.
        let parent_record: mabox_control::ResolvedParentTemplate = serde_json::from_str(
            r#"{
                "template_id": "dev-node24",
                "version": 1,
                "resolved_oci_digest": "sha256:parentdigest1234"
            }"#,
        )
        .expect("parent template record");
        let out_child = runtime
            .build_template_with_parent("default", "dev-child", 1, &snapped, Some(&parent_record))
            .expect("build child template with parent");
        assert_eq!(
            out_child.resolved_oci_digest.as_deref(),
            Some("sha256:parentdigest1234"),
            "child template build must propagate parent resolved_oci_digest"
        );
        assert!(out_child.cache_key.is_some());

        // Clear engine log so we inspect ONLY the fresh worktree launch from template_snapshot.
        fs::write(&log_file, "").expect("clear log");

        let sb_id = SandboxId::new("wt-smoke").expect("id");
        let cname = runtime.container_name(&sb_id);
        assert!(
            cname.starts_with("mabox-"),
            "container_name must return deterministic mabox-* name, got {cname:?}"
        );
        let spec = SandboxSpec {
            image_ref: "node:24-bookworm-slim".to_owned(),
            vcpu_count: 4,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut policy = SandboxPolicy {
            template_snapshot: Some(golden),
            rlimit_nofile: Some(65_536),
            mounts: vec![MountSpec {
                name: "workspace".to_owned(),
                source: repo.display().to_string(),
                mount_path: "/workspace".to_owned(),
                read_only: false,
                kind: MountKind::Shadow,
                write_mode: MountWriteMode::Ephemeral,
                hide_paths: Vec::new(),
                ..MountSpec::default()
            }],
            ..SandboxPolicy::default()
        };
        policy.network.allow_private_ips = true;

        runtime
            .launch_with_policy(&sb_id, &spec, &policy)
            .expect("launch worktree from template snapshot");

        let log = fs::read_to_string(&log_file).expect("read engine log");
        // #284: MountKind::Shadow MUST be staged and copied into /workspace!
        assert!(
            log.contains("cp ") && log.contains(":/workspace"),
            "template snapshot launch must copy MountKind::Shadow into /workspace; log:\n{log}"
        );
        assert!(
            log.contains("chown -Rh 0:0 /workspace"),
            "shadow chown must use -Rh (no-dereference); log:\n{log}"
        );
        // #287: Caller vcpu=4 => --cpus 4, --pids-limit 2048, --cpuset-cpus, --ulimit nofile!
        assert!(log.contains("--cpus 4"), "expected --cpus 4 in log:\n{log}");
        assert!(
            log.contains("--pids-limit 2048"),
            "expected scaled --pids-limit 2048 for 4 vCPU in log:\n{log}"
        );
        assert!(
            log.contains("--cpuset-cpus 3,4,5,6"),
            "expected round-robin shared slice --cpuset-cpus in log:\n{log}"
        );
        assert!(
            log.contains("--ulimit nofile=65536:65536"),
            "expected --ulimit nofile in log:\n{log}"
        );
        // #286: allow_private_ips=true alone MUST NOT spawn proxy or inject HTTP_PROXY/SSL_CERT_FILE!
        assert!(
            !log.contains("HTTP_PROXY="),
            "allow_private_ips alone must NOT inject HTTP_PROXY; log:\n{log}"
        );
        assert!(
            !log.contains("SSL_CERT_FILE="),
            "allow_private_ips alone must NOT inject SSL_CERT_FILE; log:\n{log}"
        );

        // #285: Lock-free concurrent streaming exec via ContainerExecHandle!
        let handle = runtime.exec_handle(&sb_id).expect("exec_handle");
        let mut streamed = Vec::new();
        let res = handle
            .exec_streaming(
                &ExecRequest {
                    request_id: 77,
                    program: "/bin/echo".to_owned(),
                    args: vec!["hi".to_owned()],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
                Some("op-77"),
                &mut |_stream, bytes| streamed.extend_from_slice(bytes),
            )
            .expect("streaming exec");
        assert_eq!(res.exit_code, 0);
        assert_eq!(streamed, b"ok\n");

        runtime.destroy(&sb_id).expect("destroy");
        assert!(
            runtime.destroy(&sb_id).is_err(),
            "second destroy on already-destroyed sandbox must fail with NotFound"
        );
        let log_after_destroy = fs::read_to_string(&log_file).expect("read log after destroy");
        assert!(
            log_after_destroy.contains(&format!("rm -f {cname}")),
            "destroy must invoke `rm -f {cname}`; log:\n{log_after_destroy}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_local_gc_sweeps_expired_non_golden_checkpoints_and_orphan_dirs() {
        let dir = TempDir::new("gc");
        let fake_engine = dir.0.join("fake-docker.sh");
        crate::test_script_util::write_executable_test_script(
            &fake_engine,
            "#!/bin/sh\ncase \"$1\" in\n  images) printf 'mabox-cp-deadbeef00000001:latest\\n' ;;\n  *) exit 0 ;;\nesac\n",
        );

        let state_dir = dir.0.join("state");
        let orphan_sb = state_dir.join("container-sandboxes/old-sb");
        fs::create_dir_all(&orphan_sb).expect("mkdir orphan");
        let cp_dir = state_dir.join("container-checkpoints/old-sb");
        fs::create_dir_all(&cp_dir).expect("mkdir cp");
        let cp_meta = PersistedContainerCheckpoint {
            source_sandbox: "old-sb".to_owned(),
            checkpoint_id: "cp-1".to_owned(),
            image_tag: "mabox-cp-1111111111111111:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            policy: SandboxPolicy::default(),
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: BTreeMap::new(),
        };
        fs::write(
            cp_dir.join("cp-1.json"),
            serde_json::to_vec(&cp_meta).expect("encode"),
        )
        .expect("write cp");
        // Golden template checkpoint must be preserved even when min_age is 0!
        let golden_dir = state_dir.join("container-checkpoints/tmpl-default-node-v1");
        fs::create_dir_all(&golden_dir).expect("mkdir golden");
        let golden_meta = PersistedContainerCheckpoint {
            source_sandbox: "tmpl-default-node-v1".to_owned(),
            checkpoint_id: "golden-v1".to_owned(),
            image_tag: "mabox-cp-2222222222222222:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            policy: SandboxPolicy::default(),
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: BTreeMap::new(),
        };
        fs::write(
            golden_dir.join("golden-v1.json"),
            serde_json::to_vec(&golden_meta).expect("encode"),
        )
        .expect("write golden");

        let runtime = ContainerRuntime::new(ContainerRuntimeConfig::new(&fake_engine, &state_dir));
        let report = runtime
            .gc_local_artifacts(&HashSet::new(), Duration::ZERO)
            .expect("gc");
        assert_eq!(report.removed_sandbox_dirs, 1);
        assert_eq!(report.removed_checkpoints, 1);
        assert!(report.removed_images >= 1);
        assert!(!orphan_sb.exists());
        assert!(!cp_dir.join("cp-1.json").exists());
        assert!(
            golden_dir.join("golden-v1.json").is_file(),
            "golden template checkpoint must be preserved by TTL GC"
        );
    }

    #[test]
    fn container_constants_path_validation_and_age_helpers() {
        assert_eq!(DEFAULT_MAX_ARCHIVE_BYTES, 268_435_456);
        assert_eq!(MAX_EXEC_OUTPUT_BYTES, 16 * 1024 * 1024);

        assert!(validate_guest_file_path("/workspace/file.txt").is_ok());
        assert!(validate_guest_file_path("relative/file.txt").is_err());
        assert!(validate_guest_file_path("/bad\0path").is_err());
        assert!(validate_guest_file_path("/workspace/../etc/passwd").is_err());

        let dir = TempDir::new("age-helper");
        let file = dir.0.join("fresh.txt");
        fs::write(&file, b"hi").expect("write");
        let now = SystemTime::now();
        assert!(!is_entry_older_than(&file, now, Duration::from_secs(3600)));
        assert!(is_entry_older_than(
            &file,
            now + Duration::from_secs(10),
            Duration::from_secs(5),
        ));
        assert!(!is_entry_older_than(
            &dir.0.join("missing.txt"),
            now,
            Duration::ZERO,
        ));

        // ContainerExecGuard::drop removes the active exec entry on drop.
        let active_execs = Arc::new(Mutex::new(HashMap::new()));
        active_execs.lock().expect("lock").insert(
            "op-1".to_owned(),
            ContainerActiveExec {
                request_id: 1,
                exec_id: Some("op-1".to_owned()),
                host_pid: 1234,
                token: "tok-1".to_owned(),
                program: "/bin/true".to_owned(),
                started_unix_ms: 1,
            },
        );
        {
            let _guard = ContainerExecGuard {
                active_execs: Arc::clone(&active_execs),
                key: "op-1".to_owned(),
            };
            assert!(active_execs.lock().expect("lock").contains_key("op-1"));
        }
        assert!(
            !active_execs.lock().expect("lock").contains_key("op-1"),
            "ContainerExecGuard::drop must remove active exec key"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_gc_preserves_active_golden_fresh_and_counts_images_accurately() {
        let dir = TempDir::new("gc-branches");
        let log_file = dir.0.join("docker.log");
        let fake_engine = dir.0.join("fake-docker.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\ncase \"$1\" in\n  images)\n    printf 'mabox-cp-dangling00000001:latest\\n'\n    printf 'alpine:3.20\\n'\n    printf 'mabox-cp-golden0000000001:latest\\n'\n    ;;\n  *) exit 0 ;;\nesac\n",
            log_file.display()
        );
        crate::test_script_util::write_executable_test_script(&fake_engine, script);

        let state_dir = dir.0.join("state");
        let write_cp = |sb: &str, cp_id: &str, tag: &str| {
            let d = state_dir.join("container-checkpoints").join(sb);
            fs::create_dir_all(&d).expect("mkdir cp");
            let meta = PersistedContainerCheckpoint {
                source_sandbox: sb.to_owned(),
                checkpoint_id: cp_id.to_owned(),
                image_tag: tag.to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                policy: SandboxPolicy::default(),
                snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
                metadata: BTreeMap::new(),
            };
            fs::write(
                d.join(format!("{cp_id}.json")),
                serde_json::to_vec(&meta).expect("encode"),
            )
            .expect("write cp");
        };

        // 1. Active non-golden sandbox (in active_ids, not tmpl-, not golden-).
        write_cp("active-sb", "cp-active", "mabox-cp-active0000000001:latest");
        // 2. Non-active non-tmpl golden checkpoint (is_golden=true alone).
        write_cp("other-sb", "golden-v1", "mabox-cp-golden0000000001:latest");
        // 3. Expired non-active non-golden checkpoint (must be deleted).
        write_cp("old-sb", "cp-old", "mabox-cp-old0000000000001:latest");

        let runtime = ContainerRuntime::new(ContainerRuntimeConfig::new(&fake_engine, &state_dir));
        let mut active = HashSet::new();
        active.insert("active-sb".to_owned());

        // First pass with 1h max_age: old-sb/cp-old is fresh (!is_entry_older_than=true) -> preserved!
        let fresh_report = runtime
            .gc_local_artifacts(&active, Duration::from_secs(3600))
            .expect("gc fresh");
        assert_eq!(fresh_report.removed_checkpoints, 0);
        assert!(
            state_dir
                .join("container-checkpoints/old-sb/cp-old.json")
                .is_file()
        );

        // Second pass with ZERO max_age: active-sb and other-sb/golden-v1 preserved, old-sb deleted.
        fs::write(&log_file, "").expect("clear log");
        let report = runtime
            .gc_local_artifacts(&active, Duration::ZERO)
            .expect("gc zero");
        assert_eq!(report.removed_checkpoints, 1);
        // 1 removed checkpoint image + 1 dangling mabox-cp-* image = 2 exactly.
        assert_eq!(report.removed_images, 2);
        assert!(
            state_dir
                .join("container-checkpoints/active-sb/cp-active.json")
                .is_file()
        );
        assert!(
            state_dir
                .join("container-checkpoints/other-sb/golden-v1.json")
                .is_file()
        );
        assert!(
            !state_dir
                .join("container-checkpoints/old-sb/cp-old.json")
                .exists()
        );

        let log = fs::read_to_string(&log_file).expect("read log");
        assert!(log.contains("rmi -f mabox-cp-old0000000000001:latest"));
        assert!(log.contains("rmi -f mabox-cp-dangling00000001:latest"));
        assert!(!log.contains("rmi -f alpine:3.20"));
        assert!(!log.contains("rmi -f mabox-cp-golden0000000001:latest"));

        // Third pass with NO dangling images verifies checkpoint rmi increments removed_images from 0 -> 1.
        let fake_no_dangling = dir.0.join("fake-docker-no-dangling.sh");
        crate::test_script_util::write_executable_test_script(
            &fake_no_dangling,
            "#!/bin/sh\nexit 0\n",
        );
        write_cp("old-sb-2", "cp-old-2", "mabox-cp-old0000000000002:latest");
        let rt2 = ContainerRuntime::new(ContainerRuntimeConfig::new(&fake_no_dangling, &state_dir));
        let report2 = rt2
            .gc_local_artifacts(&active, Duration::ZERO)
            .expect("gc2");
        assert_eq!(report2.removed_checkpoints, 1);
        assert_eq!(report2.removed_images, 1);
    }

    #[cfg(unix)]
    #[test]
    fn container_detect_ncpu_cpuset_metadata_only_env_and_missing_checkpoint() {
        let dir = TempDir::new("ncpu-meta-cp");
        let engine_zero = dir.0.join("docker-zero.sh");
        crate::test_script_util::write_executable_test_script(
            &engine_zero,
            "#!/bin/sh\nprintf '0\\n'\n",
        );
        let rt_zero = ContainerRuntime::new(ContainerRuntimeConfig::new(
            &engine_zero,
            dir.0.join("state-zero"),
        ));
        assert!(
            rt_zero.detect_daemon_ncpu() >= 1,
            "zero NCPU from daemon must fall back to host parallelism >= 1"
        );

        let engine_77 = dir.0.join("docker-77.sh");
        crate::test_script_util::write_executable_test_script(
            &engine_77,
            "#!/bin/sh\nprintf '77\\n'\n",
        );
        let rt_77 = ContainerRuntime::new(ContainerRuntimeConfig::new(
            &engine_77,
            dir.0.join("state-77"),
        ));
        assert_eq!(rt_77.detect_daemon_ncpu(), 77);

        // SharedSlice wrap-around check with ncpu=6 and vcpu_count=4.
        let engine_6 = dir.0.join("docker-6.sh");
        crate::test_script_util::write_executable_test_script(
            &engine_6,
            "#!/bin/sh\nprintf '6\\n'\n",
        );
        let mut rt_6 = ContainerRuntime::new(
            ContainerRuntimeConfig::new(&engine_6, dir.0.join("state-6"))
                .with_cpuset_mode(ContainerCpusetMode::SharedSlice),
        );
        assert_eq!(
            rt_6.allocate_container_cpuset(4)
                .expect("slice 1")
                .0
                .as_deref(),
            Some("0,1,2,3")
        );
        assert_eq!(
            rt_6.allocate_container_cpuset(4)
                .expect("slice 2")
                .0
                .as_deref(),
            Some("4,5,0,1")
        );

        // Metadata-only --no-snapshot build records BOTH Env and Workdir.
        let mut spec: TemplateSpec =
            serde_json::from_str(r#"{"base_image":"alpine:3.20"}"#).expect("spec");
        spec.bake_snapshot = false;
        let mut vars = BTreeMap::new();
        vars.insert("APP_MODE".to_owned(), "dev".to_owned());
        spec.steps = vec![
            TemplateBuildStep::Env { vars },
            TemplateBuildStep::Workdir {
                path: "/srv/app".to_owned(),
            },
        ];
        let out = rt_6
            .build_template_with_parent("acme", "meta", 1, &spec, None)
            .expect("metadata-only build");
        assert_eq!(
            out.oci_metadata.env.get("APP_MODE").map(String::as_str),
            Some("dev")
        );
        assert_eq!(out.oci_metadata.working_dir.as_deref(), Some("/srv/app"));
        assert!(out.init_path.is_none());

        // Missing checkpoint returns MissingCheckpoint (not generic Io).
        let sb_id = SandboxId::new("sb-missing-cp").expect("id");
        let err = rt_6
            .restore_from(&sb_id, "no-such-src", &CheckpointRef::new("cp-none"))
            .expect_err("missing checkpoint must fail");
        assert!(
            matches!(err, ContainerRuntimeError::MissingCheckpoint { .. }),
            "expected MissingCheckpoint, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn container_exec_handle_rpc_methods_and_signal_helpers_are_verified() {
        let dir = TempDir::new("exec-handle-rpc");
        let log_file = dir.0.join("engine.log");
        let copied_out = dir.0.join("copied-file.bin");
        let uploaded_out = dir.0.join("uploaded-tar.bin");
        let fake_engine = dir.0.join("fake-docker.sh");
        let script = format!(
            concat!(
                "#!/bin/sh\n",
                "printf '%s\\n' \"$*\" >> \"{log}\"\n",
                "case \"$1\" in\n",
                "  cp)\n",
                "    if [ \"$2\" = \"-\" ]; then\n",
                "      cat > \"{up}\"\n",
                "      exit 0\n",
                "    elif [ \"$3\" = \"-\" ]; then\n",
                "      case \"$2\" in\n",
                "        *:/dl-5) printf '12345'; exit 0 ;;\n",
                "        *:/dl-10) printf '0123456789'; exit 0 ;;\n",
                "        *:/dl-12) printf '0123456789ab'; exit 0 ;;\n",
                "        *:/dl-fail) printf 'missing' >&2; exit 1 ;;\n",
                "      esac\n",
                "    else\n",
                "      cp \"$2\" \"{cp_out}\"\n",
                "      exit 0\n",
                "    fi\n",
                "    ;;\n",
                "  exec)\n",
                "    case \"$*\" in\n",
                "      *\"/f-3\") printf 'abc'; exit 0 ;;\n",
                "      *\"/f-5\") printf 'hello'; exit 0 ;;\n",
                "      *\"/f-10\") printf '0123456789'; exit 0 ;;\n",
                "      *\"/f-missing\") printf 'no file' >&2; exit 44 ;;\n",
                "      *\"/s-file\") printf 'file 42\\n'; exit 0 ;;\n",
                "      *\"/s-dir\") printf 'dir 0\\n'; exit 0 ;;\n",
                "      *\"/s-none\") printf 'MISSING\\n'; exit 0 ;;\n",
                "      *\"/ls-dir\") printf 'f\\t12\\tz.txt\\nd\\t0\\ta_dir\\n'; exit 0 ;;\n",
                "      *\"sleep-forever\") exec sleep 5 ;;\n",
                "      *\"reap-early\") (sleep 0.25) & printf 'ready\\n'; exit 0 ;;\n",
                "      *\"tok-fail\"*) exit 1 ;;\n",
                "      *) exit 0 ;;\n",
                "    esac\n",
                "    ;;\n",
                "  *) exit 0 ;;\n",
                "esac\n"
            ),
            log = log_file.display(),
            up = uploaded_out.display(),
            cp_out = copied_out.display(),
        );
        crate::test_script_util::write_executable_test_script(&fake_engine, script);

        let mut rt = ContainerRuntime::new(ContainerRuntimeConfig::new(
            &fake_engine,
            dir.0.join("state"),
        ));
        let sb_id = SandboxId::new("sb-rpc-1").expect("id");
        let spec = SandboxSpec {
            image_ref: "alpine:3.20".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.launch(&sb_id, &spec).expect("launch");
        let handle = rt.exec_handle(&sb_id).expect("exec_handle");

        // 1. read_file: under, exact, over limit, and error.
        let r3 = handle.read_file("/f-3", Some(5)).expect("read 3");
        assert_eq!(r3.data, b"abc");
        assert!(!r3.truncated);
        let r5 = handle.read_file("/f-5", Some(5)).expect("read 5 exact");
        assert_eq!(r5.data, b"hello");
        assert!(!r5.truncated);
        let r10 = handle.read_file("/f-10", Some(5)).expect("read 10 trunc");
        assert_eq!(r10.data, b"01234");
        assert!(r10.truncated);
        assert!(handle.read_file("/f-missing", Some(5)).is_err());

        // 2. write_file + copy_host_file_in + RuntimeControl::copy_host_file_into_sandbox.
        fs::write(&log_file, "").expect("clear log");
        let written = handle
            .write_file(
                "/nested/dir/out.bin",
                b"hello world".to_vec(),
                Some(0o640),
                true,
            )
            .expect("write_file");
        assert_eq!(written, 11);
        assert_eq!(fs::read(&copied_out).expect("copied"), b"hello world");
        let log_w = fs::read_to_string(&log_file).expect("read log");
        assert!(log_w.contains("mkdir -p /nested/dir"));
        assert!(log_w.contains("chmod 640 /nested/dir/out.bin"));

        // copy_host_file_in targeting "/" parent MUST NOT run `mkdir -p /`.
        fs::write(&log_file, "").expect("clear log");
        let src_host = dir.0.join("src7.bin");
        fs::write(&src_host, b"1234567").expect("write src7");
        handle
            .copy_host_file_in(&src_host, "/top.bin", None, true)
            .expect("copy to root");
        let log_top = fs::read_to_string(&log_file).expect("read log");
        assert!(!log_top.contains("mkdir -p"));
        assert!(
            handle
                .copy_host_file_in(&src_host, "rel.bin", None, true)
                .is_err()
        );

        let copied_len = rt
            .copy_host_file_into_sandbox(&sb_id, &src_host, "/opt/d.bin", 0o644)
            .expect("copy_host_file_into_sandbox");
        assert_eq!(copied_len, Some(7));

        // 3. stat_path: file, dir, missing.
        let sf = handle.stat_path("/s-file").expect("stat file");
        assert!(
            sf.exists && sf.is_file && !sf.is_dir && sf.size_bytes == 42 && sf.mode == 0o100_644
        );
        let sd = handle.stat_path("/s-dir").expect("stat dir");
        assert!(
            sd.exists && sd.is_dir && !sd.is_file && sd.size_bytes == 0 && sd.mode == 0o040_755
        );
        let sm = handle.stat_path("/s-none").expect("stat none");
        assert!(!sm.exists && !sm.is_dir && !sm.is_file);

        // 4. list_dir: sorted entries with distinct file/dir metadata.
        let entries = handle.list_dir("/ls-dir").expect("list_dir");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "a_dir");
        assert!(
            entries[0].is_dir
                && !entries[0].is_file
                && entries[0].size_bytes == 0
                && entries[0].mode == 0o040_755
        );
        assert_eq!(entries[1].name, "z.txt");
        assert!(
            entries[1].is_file
                && !entries[1].is_dir
                && entries[1].size_bytes == 12
                && entries[1].mode == 0o100_644
        );

        // 5. archive_download: under, exact, over limit, and non-zero exit.
        let mut dl_buf = Vec::new();
        let dl5 = handle
            .archive_download("/dl-5", Some(10), &mut |c| {
                dl_buf.extend_from_slice(c);
                Ok(())
            })
            .expect("dl 5");
        assert_eq!(dl5.total_bytes, 5);
        assert_eq!(dl_buf, b"12345");

        dl_buf.clear();
        let dl10 = handle
            .archive_download("/dl-10", Some(10), &mut |c| {
                dl_buf.extend_from_slice(c);
                Ok(())
            })
            .expect("dl 10 exact");
        assert_eq!(dl10.total_bytes, 10);
        assert_eq!(dl_buf, b"0123456789");

        assert!(matches!(
            handle.archive_download("/dl-12", Some(10), &mut |_| Ok(())),
            Err(ContainerRuntimeError::Mount(_))
        ));
        assert!(matches!(
            handle.archive_download("/dl-fail", Some(10), &mut |_| Ok(())),
            Err(ContainerRuntimeError::CommandFailed {
                operation: "archive_download",
                ..
            })
        ));

        // 6. archive_upload: under, exact, over limit.
        let up5 = handle
            .archive_upload(
                "/up",
                true,
                Some(10),
                &mut io::Cursor::new(b"12345".as_slice()),
            )
            .expect("up 5");
        assert_eq!(up5.total_bytes, 5);
        assert_eq!(fs::read(&uploaded_out).expect("up5 file"), b"12345");

        let up10 = handle
            .archive_upload(
                "/up",
                false,
                Some(10),
                &mut io::Cursor::new(b"0123456789".as_slice()),
            )
            .expect("up 10 exact");
        assert_eq!(up10.total_bytes, 10);
        assert_eq!(fs::read(&uploaded_out).expect("up10 file"), b"0123456789");

        assert!(matches!(
            handle.archive_upload(
                "/up",
                false,
                Some(10),
                &mut io::Cursor::new(b"0123456789ab".as_slice()),
            ),
            Err(ContainerRuntimeError::Mount(_))
        ));

        // 7. exec_streaming timeout + non-TimedOut IO error branch.
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        let timeout_err = handle
            .exec_streaming(
                &ExecRequest {
                    request_id: 90,
                    program: "sleep-forever".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(150),
                },
                Some("op-timeout"),
                &mut noop,
            )
            .expect_err("sleeping exec must time out");
        assert!(
            matches!(
                timeout_err,
                ContainerRuntimeError::Timeout {
                    operation: "exec",
                    timeout_ms: 150,
                }
            ),
            "expected Timeout, got {timeout_err:?}"
        );
        assert_eq!(handle.list_processes().expect("list").len(), 0);

        // Reap the direct child PID while a background grandchild holds stdout open so
        // `child.wait()` returns ECHILD (non-TimedOut IO error), killing match-guard -> true.
        let handle_for_cb = handle.clone();
        let mut reaped = false;
        let io_err = handle
            .exec_streaming(
                &ExecRequest {
                    request_id: 91,
                    program: "reap-early".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
                Some("op-reap"),
                &mut |_stream, _chunk| {
                    if !reaped {
                        reaped = true;
                        if let Ok(procs) = handle_for_cb.list_processes()
                            && let Some(p) = procs.iter().find(|p| p.request_id == 91)
                            && let Ok(raw_pid) = i32::try_from(p.pid)
                        {
                            let _ =
                                nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(raw_pid), None);
                        }
                    }
                },
            )
            .expect_err("reaped child must produce Io error, not Timeout");
        assert!(
            matches!(io_err, ContainerRuntimeError::Io(_)),
            "expected Io error for ECHILD, got {io_err:?}"
        );

        // 8. signal_container_guest_by_token, signal_host_pid, and signal_exec branches.
        assert!(!signal_container_guest_by_token(
            &fake_engine,
            "c1",
            "tok-fail",
            ExecSignal::Terminate,
        ));
        assert!(signal_container_guest_by_token(
            &fake_engine,
            "c1",
            "tok-ok",
            ExecSignal::Terminate,
        ));
        assert!(!signal_host_pid(i32::MAX as u32, ExecSignal::Terminate));

        let mut direct_sig_child = Command::new("/bin/sh")
            .args(["-c", "exec sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn direct signal child");
        assert!(signal_host_pid(
            direct_sig_child.id(),
            ExecSignal::Terminate
        ));
        let _ = direct_sig_child.wait();

        // Active exec lookup by request_id (non-matching vs matching) + OR branches:
        // Case A: guest_signaled=true, host_signaled=false (ExecSignal::Usr1).
        let mut sleeper = Command::new("/bin/sh")
            .args(["-c", "exec sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeper");
        let sleeper_pid = sleeper.id();
        handle.active_execs.lock().expect("lock").insert(
            "req:42".to_owned(),
            ContainerActiveExec {
                request_id: 42,
                exec_id: None,
                host_pid: sleeper_pid,
                token: "tok-ok".to_owned(),
                program: "sleep".to_owned(),
                started_unix_ms: 1,
            },
        );
        let miss = handle
            .signal_exec(Some(999), None, ExecSignal::Usr1)
            .expect("signal miss");
        assert!(!miss.delivered && miss.pid.is_none());
        let hit_guest_only = handle
            .signal_exec(Some(42), None, ExecSignal::Usr1)
            .expect("signal guest only");
        assert!(hit_guest_only.delivered && hit_guest_only.pid == Some(sleeper_pid));

        // Case B: guest_signaled=false (tok-fail), host_signaled=true (Terminate kills sleeper).
        handle.active_execs.lock().expect("lock").insert(
            "req:43".to_owned(),
            ContainerActiveExec {
                request_id: 43,
                exec_id: Some("op-43".to_owned()),
                host_pid: sleeper_pid,
                token: "tok-fail".to_owned(),
                program: "sleep".to_owned(),
                started_unix_ms: 2,
            },
        );
        let hit_host_only = handle
            .signal_exec(Some(43), None, ExecSignal::Terminate)
            .expect("signal host only");
        assert!(hit_host_only.delivered && hit_host_only.pid == Some(sleeper_pid));
        handle.active_execs.lock().expect("lock").clear();
        let _ = sleeper.wait();

        rt.destroy(&sb_id).expect("destroy");
    }

    #[cfg(unix)]
    #[test]
    fn stream_child_output_handles_slow_output_caps_and_signal_exit_code() {
        // 1. Slow child (>50ms recv_timeout poll, <2s deadline) succeeds (kills >= -> <).
        let slow_child = Command::new("/bin/sh")
            .args(["-c", "sleep 0.12; printf 'done\\n'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn slow");
        let mut streamed = Vec::new();
        let res = stream_child_output_with_limits(
            slow_child,
            Some(Duration::from_secs(2)),
            1024,
            &mut |_, b| streamed.extend_from_slice(b),
        )
        .expect("slow child should succeed before deadline");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout, b"done\n");
        assert_eq!(streamed, b"done\n");

        // 2. Output cap truncates stored buffers while streaming all chunks.
        let loud_child = Command::new("/bin/sh")
            .args(["-c", "printf '1234567890'; printf 'abcdefghij' >&2"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn loud");
        let mut total_streamed = 0_usize;
        let capped = stream_child_output_with_limits(
            loud_child,
            Some(Duration::from_secs(2)),
            5,
            &mut |_, b| total_streamed += b.len(),
        )
        .expect("loud child");
        assert_eq!(capped.stdout.len() + capped.stderr.len(), 5);
        assert_eq!(total_streamed, 20);

        // 3. Signal-terminated child produces exit_code == -1 (kills delete -).
        let killed_child = Command::new("/bin/sh")
            .args(["-c", "kill -9 $$"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn killed");
        let killed_res = stream_child_output_with_limits(
            killed_child,
            Some(Duration::from_secs(2)),
            1024,
            &mut |_, _| {},
        )
        .expect("killed child");
        assert_eq!(killed_res.exit_code, -1);
    }

    #[test]
    fn parse_cpuset_mode_from_env_honors_pin_and_auto_env_vars() {
        if let Ok(expected) = std::env::var("MABOX_TEST_CPUSET_EXPECT") {
            let actual = parse_cpuset_mode_from_env();
            let expected_mode = match expected.as_str() {
                "exclusive" => ContainerCpusetMode::Exclusive,
                "shared" => ContainerCpusetMode::SharedSlice,
                "none" => ContainerCpusetMode::None,
                other => panic!("unexpected mode {other}"),
            };
            assert_eq!(actual, expected_mode);
            return;
        }

        let exe = std::env::current_exe().expect("current test exe");
        let test_name = "container::tests::parse_cpuset_mode_from_env_honors_pin_and_auto_env_vars";
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[], "none"),
            (&[("MABOX_CONTAINER_PIN_CPUS", "1")], "exclusive"),
            (&[("MABOX_PIN_CPUS", "true")], "exclusive"),
            (&[("MABOX_CONTAINER_CPUSET_AUTO", "yes")], "shared"),
        ];
        for (vars, expected) in cases {
            let mut cmd = Command::new(&exe);
            cmd.arg("--exact")
                .arg(test_name)
                .env_remove("MABOX_CONTAINER_PIN_CPUS")
                .env_remove("MABOX_PIN_CPUS")
                .env_remove("MABOX_CONTAINER_CPUSET_AUTO")
                .env("MABOX_TEST_CPUSET_EXPECT", expected);
            for (k, v) in *vars {
                cmd.env(k, v);
            }
            let out = cmd.output().expect("spawn cpuset env probe");
            assert!(
                out.status.success(),
                "env probe failed for {vars:?} -> {expected}: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
