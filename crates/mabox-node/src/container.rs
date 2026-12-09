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

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::{
    GoldenSnapshotRef, MountKind, MountSpec, MountWriteMode, NetworkAction, NetworkPolicy,
    ProfileCatalog, SandboxPolicy, TemplateSpec,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle,
};
use serde::{Deserialize, Serialize};

use super::{
    CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl, SandboxTelemetrySnapshot,
    TemplateBuildOutcome, template_builder,
};

/// Default OCI image used when a sandbox spec references a Firecracker raw
/// rootfs path (such as `/rootfs.ext4`) in local container mode.
pub const DEFAULT_LOCAL_CONTAINER_IMAGE: &str = "alpine:3.20";

const DEFAULT_CONTAINER_PROXY_HOST: &str = "host.docker.internal";
const CONTAINER_PROXY_CA_PATH: &str = "/etc/mabox/proxy-ca.pem";
const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const EXEC_POLL_INTERVAL: Duration = Duration::from_millis(10);
const DEFAULT_PIDS_LIMIT: &str = "512";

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

        Self {
            engine_bin,
            engine_kind,
            state_dir: state_dir.into(),
            node_id: "local-dev".to_owned(),
            default_image,
            capacity_vcpus: 0,
            capacity_memory_mib: 0,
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

struct ContainerRecord {
    container_name: String,
    sandbox_dir: PathBuf,
    vcpu_count: u8,
    memory_mib: u32,
    policy: SandboxPolicy,
    proxy: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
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
        }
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

    fn resolve_secret_ref(&self, secret_ref: &str) -> Result<String, ContainerRuntimeError> {
        if let Some(value) = self.config.secret_overrides.get(secret_ref) {
            if value.is_empty() {
                return Err(ContainerRuntimeError::Policy(format!(
                    "secret override for {secret_ref} must not be empty"
                )));
            }
            return Ok(value.clone());
        }
        if let Some(var_name) = secret_ref.strip_prefix("env://") {
            if var_name.is_empty()
                || var_name
                    .bytes()
                    .any(|byte| byte == b'=' || byte == 0 || byte.is_ascii_control())
            {
                return Err(ContainerRuntimeError::Policy(format!(
                    "invalid env secret_ref: {secret_ref}"
                )));
            }
            let value = env::var(var_name).map_err(|_| {
                ContainerRuntimeError::Policy(format!(
                    "required secret environment variable {var_name} is not set on host"
                ))
            })?;
            if value.is_empty() {
                return Err(ContainerRuntimeError::Policy(format!(
                    "required secret environment variable {var_name} is empty on host"
                )));
            }
            return Ok(value);
        }
        if let Some(raw_path) = secret_ref.strip_prefix("file://") {
            let path = Path::new(raw_path);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, Component::ParentDir))
            {
                return Err(ContainerRuntimeError::Policy(format!(
                    "file secret_ref must be a clean absolute path: {secret_ref}"
                )));
            }
            let raw = fs::read_to_string(path).map_err(|error| {
                ContainerRuntimeError::Policy(format!(
                    "failed to read secret file {raw_path}: {error}"
                ))
            })?;
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(ContainerRuntimeError::Policy(format!(
                    "secret file {raw_path} is empty"
                )));
            }
            return Ok(trimmed.to_owned());
        }
        Err(ContainerRuntimeError::Policy(format!(
            "unsupported secret_ref scheme: {secret_ref} (expected env:// or file://)"
        )))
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
        crate::egress_proxy::hot_reload_proxy_handle(
            id,
            handle,
            network,
            drain_active,
            |secret_ref, _label| {
                self.resolve_secret_ref(secret_ref)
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

        let (proxy_policy, mut proxy_env) = crate::egress_proxy::build_egress_proxy_policy(
            id,
            policy,
            self.config.proxy_extra_upstream_ca_pem.clone(),
            self.config.proxy_dns_overrides.clone(),
            |secret_ref, _label| {
                self.resolve_secret_ref(secret_ref)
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

        let ca_path = sandbox_dir.join("proxy-ca.pem");
        if let Err(error) = fs::write(&ca_path, handle.ca_cert_pem()) {
            let mut handle = handle;
            handle.shutdown();
            return Err(ContainerRuntimeError::Io(error));
        }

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

        Ok((Some(handle), Some(ca_path), proxy_env))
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
                MountKind::Block => {
                    return Err(ContainerRuntimeError::Mount(format!(
                        "block mount {} is only supported on microVM runtimes",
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

            let mut chown = Command::new(&self.config.engine_bin);
            chown
                .arg("exec")
                .arg(container_name)
                .arg("chown")
                .arg("-R")
                .arg("0:0")
                .arg(&shadow.mount_path);
            run_command("shadow_chown", chown)?;

            if shadow.read_only {
                let mut chmod = Command::new(&self.config.engine_bin);
                chmod
                    .arg("exec")
                    .arg(container_name)
                    .arg("chmod")
                    .arg("-R")
                    .arg("a-w")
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
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, ContainerRuntimeError> {
        let mut logs = vec![format!(
            "container builder: base_image={} parent={} steps={}",
            spec.base_image,
            parent.map_or("none", |p| p.template_id.as_str()),
            spec.steps.len()
        )];
        let safe_tenant = template_builder::sanitize_template_path_segment(tenant);
        let safe_template = template_builder::sanitize_template_path_segment(template_id);
        let bake_sandbox_name = format!("tmpl-{safe_tenant}-{safe_template}-v{version}");
        let bake_id = SandboxId::new(bake_sandbox_name.clone())
            .map_err(|e| ContainerRuntimeError::Policy(e.to_string()))?;
        let checkpoint_id = format!("golden-v{version}");
        let checkpoint_ref = CheckpointRef::new(checkpoint_id.clone());
        let build_spec = SandboxSpec {
            image_ref: spec.base_image.clone(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl: Some(Duration::from_secs(3600)),
            lease_ttl: Some(Duration::from_secs(600)),
            renewal_window: Duration::from_secs(30),
        };
        let mut build_policy = template_builder::build_isolated_build_policy(spec, None);
        let mut oci_metadata = parent.map_or_default(|p| p.oci_metadata.clone());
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

        let run_res: Result<GoldenSnapshotRef, ContainerRuntimeError> = (|| {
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
            self.pause(&bake_id)?;
            self.snapshot(&bake_id, &checkpoint_ref)?;
            logs.push(format!(
                "committed container template snapshot {bake_sandbox_name}/{checkpoint_id}"
            ));
            Ok(GoldenSnapshotRef {
                source_sandbox: bake_sandbox_name.clone(),
                checkpoint_id: checkpoint_id.clone(),
                working_set: None,
            })
        })();
        let destroy_res = self.destroy(&bake_id);
        let golden = run_res?;
        destroy_res?;

        let cache_key = if let Some(parent) = parent {
            template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
        } else {
            template_builder::compute_template_cache_key(&spec.base_image, &spec.steps)
        };
        Ok(TemplateBuildOutcome {
            resolved_oci_digest: parent.and_then(|p| p.resolved_oci_digest.clone()),
            rootfs_digest: None,
            golden_snapshot: Some(golden),
            init_path: None,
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
            return self.restore_from_with_policy(id, &golden.source_sandbox, &cp, policy);
        }
        let image = self.resolve_image(&spec.image_ref, policy)?;
        self.start_container(id, &image, spec.vcpu_count, spec.memory_mib, policy, true)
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

        let container_name = self.container_name(id);
        // Remove any stale container with the same deterministic name before launching.
        let mut pre_rm = Command::new(&self.config.engine_bin);
        pre_rm.arg("rm").arg("-f").arg(&container_name);
        let _ = pre_rm
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let shm_size_mib = (memory_mib / 2).clamp(64, 2048);
        let mut command = Command::new(&self.config.engine_bin);
        command
            .arg("run")
            .arg("-d")
            .arg("--name")
            .arg(&container_name)
            .arg("--cpus")
            .arg(vcpu_count.to_string())
            .arg("--memory")
            .arg(format!("{memory_mib}m"))
            .arg("--shm-size")
            .arg(format!("{shm_size_mib}m"))
            .arg("--pids-limit")
            .arg(DEFAULT_PIDS_LIMIT)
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
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| ContainerRuntimeError::NotFound(id.clone()))?;

        let mut command = Command::new(&self.config.engine_bin);
        command.arg("exec");
        if let Some(cwd) = request
            .cwd
            .as_deref()
            .or(record.policy.template_workdir.as_deref())
        {
            command.arg("-w").arg(cwd);
        }

        // Merge template OCI env, proxy + placeholder secret env, then caller overrides
        // (matching FirecrackerRuntime's env precedence).
        let mut merged_env = record.policy.template_env.clone();
        for (key, value) in &record.proxy_env {
            merged_env.insert(key.clone(), value.clone());
        }
        for (key, value) in &request.env {
            merged_env.insert(key.clone(), value.clone());
        }
        for (key, value) in &merged_env {
            command.arg("-e").arg(format!("{key}={value}"));
        }
        command
            .arg(&record.container_name)
            .arg(&request.program)
            .args(&request.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let timeout = request.timeout_ms.map(Duration::from_millis);
        let output = match timeout {
            Some(limit) => run_command_with_timeout(command, limit).map_err(|error| {
                if error.kind() == io::ErrorKind::TimedOut {
                    ContainerRuntimeError::Timeout {
                        operation: "exec",
                        timeout_ms: request.timeout_ms.unwrap_or(0),
                    }
                } else {
                    ContainerRuntimeError::Io(error)
                }
            })?,
            None => command.output().map_err(ContainerRuntimeError::Io)?,
        };

        let mut stdout = output.stdout;
        let mut stderr = output.stderr;
        truncate_combined_output(&mut stdout, &mut stderr, MAX_EXEC_OUTPUT_BYTES);

        Ok(GuestExecResult {
            stdout,
            stderr,
            exit_code: output.status.code().unwrap_or(-1),
        })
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
        self.start_container(
            id,
            &persisted.image_tag,
            persisted.vcpu_count,
            persisted.memory_mib,
            effective_policy,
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
    copy_dir_filtered(source, destination, Path::new(""), &patterns)
}

fn copy_dir_filtered(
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
            // Skip host symlinks inside shadow copies to prevent escaping outside the repo root.
            continue;
        }
        if meta.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_filtered(&src_path, &dst_path, &rel_path, patterns)?;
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

fn truncate_combined_output(stdout: &mut Vec<u8>, stderr: &mut Vec<u8>, limit: usize) {
    if stdout.len() > limit {
        stdout.truncate(limit);
        stderr.clear();
        return;
    }
    let remaining = limit.saturating_sub(stdout.len());
    if stderr.len() > remaining {
        stderr.truncate(remaining);
    }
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
    }

    #[cfg(unix)]
    #[test]
    fn mock_container_engine_exercises_full_lifecycle_proxy_mounts_and_fork() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("mock-lifecycle");
        let log_file = dir.0.join("engine.log");
        let fake_engine = dir.0.join("fake-docker.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\ncase \"$1\" in\n  exec)\n    printf 'hello-from-mock\\n'\n    exit 0\n    ;;\n  ps)\n    printf 'cid-orphan-1\\n'\n    exit 0\n    ;;\n  *)\n    printf 'ok\\n'\n    exit 0\n    ;;\nesac\n",
            log_file.display()
        );
        fs::write(&fake_engine, script).expect("write mock engine");
        fs::set_permissions(&fake_engine, fs::Permissions::from_mode(0o755))
            .expect("chmod mock engine");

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
}
