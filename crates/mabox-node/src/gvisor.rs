//! Production gVisor (`runsc`) user-space kernel runtime (`IsolationClass::UserKernel`, ADR-014).
//!
//! Enables strong multi-tenant isolation on regular Linux cloud VMs without
//! `/dev/kvm` and unlocks cloud NVIDIA GPU Serverless via gVisor `--nvproxy`:
//!
//! - **Per-sandbox OCI bundles**: dynamically generates hardened OCI Runtime
//!   Spec v1.0.2 `config.json` with sub-core CPU CFS quotas (`cpu_millicores`),
//!   memory & PID limits, dropped privileged capabilities, masked kernel paths,
//!   and `CoW` rootfs cloning via [`mabox_storage::clone_file_cow`].
//! - **NVIDIA GPU (`--nvproxy`)**: tracks exclusive physical GPU slot leases
//!   per node, injects `NVIDIA_VISIBLE_DEVICES`, and passes `--nvproxy` to
//!   `runsc` while failing closed when GPU slots are exhausted.
//! - **Lock-free concurrent data plane**: [`GVisorExecHandle`] executes
//!   concurrent `runsc exec` streams (with signal delivery and active-process
//!   tracking) plus symlink-safe, root-confined host-side `fs/*` and streaming
//!   `tar` archive RPCs directly on the sandbox's `rootfs/` directory.
//! - **Checkpoint / Restore**: supports `runsc checkpoint` / `runsc restore`
//!   paired with rootfs archive snapshots for durable pause/resume and fork.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{MountKind, ProfileCatalog, SandboxPolicy};
use mabox_core::{RuntimeCapability, SandboxId, SandboxSpec, effective_cpu_millicores};
use mabox_storage::{LayerStore, StorageError, clone_file_cow};
use mabox_vfs::{PreparedHostVfsBind, SandboxVfsManager, VfsError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GuestArchiveStats, GuestDirEntry,
    GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat,
    RuntimeControl, SandboxTelemetrySnapshot,
};

const DEFAULT_PIDS_LIMIT: i64 = 512;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const CFS_PERIOD_US: u64 = 100_000;

/// gVisor execution platform passed to `runsc --platform=<platform>`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GVisorPlatform {
    /// Default zero-KVM user-space syscall interception (`systrap`).
    #[default]
    Systrap,
    /// KVM-accelerated gVisor platform (`kvm`).
    Kvm,
    /// Legacy ptrace fallback (`ptrace`).
    Ptrace,
}

impl GVisorPlatform {
    /// Returns the CLI argument value expected by `runsc --platform`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Systrap => "systrap",
            Self::Kvm => "kvm",
            Self::Ptrace => "ptrace",
        }
    }

    /// Parses a `MABOX_GVISOR_PLATFORM` value (`systrap`, `kvm`, `ptrace`).
    ///
    /// # Errors
    ///
    /// Returns an error when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Systrap);
        };
        match value.to_ascii_lowercase().as_str() {
            "systrap" => Ok(Self::Systrap),
            "kvm" => Ok(Self::Kvm),
            "ptrace" => Ok(Self::Ptrace),
            other => Err(format!(
                "unsupported gVisor platform {other:?}; use systrap, kvm, or ptrace"
            )),
        }
    }
}

/// gVisor network stack mode passed to `runsc --network=<mode>`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GVisorNetworkMode {
    /// Fail-closed air-gapped network namespace (default).
    #[default]
    None,
    /// Isolated gVisor netstack inside the container network namespace.
    Sandbox,
    /// Shares the host network stack (restricted to trusted environments).
    Host,
}

impl GVisorNetworkMode {
    /// Returns the CLI argument value expected by `runsc --network`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sandbox => "sandbox",
            Self::Host => "host",
        }
    }

    /// Parses a `MABOX_GVISOR_NETWORK` value (`none`, `sandbox`, `host`).
    ///
    /// # Errors
    ///
    /// Returns an error when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::None);
        };
        match value.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "sandbox" => Ok(Self::Sandbox),
            "host" => Ok(Self::Host),
            other => Err(format!(
                "unsupported gVisor network mode {other:?}; use none, sandbox, or host"
            )),
        }
    }
}

/// Configuration for [`GVisorRuntime`].
#[derive(Clone, Debug)]
pub struct GVisorRuntimeConfig {
    /// Path to the `runsc` executable.
    pub runsc_bin: PathBuf,
    /// Directory containing prebuilt OCI bundles or rootfs directories.
    /// Relative `SandboxSpec::image_ref` paths are resolved below this directory.
    pub bundle_root: PathBuf,
    /// `runsc` state directory passed with `--root` (also hosts generated
    /// bundles, checkpoints, and local CAS storage).
    pub state_dir: PathBuf,
    /// Maximum aggregate whole vCPU units accepted by this runtime (`0` = unlimited).
    pub capacity_vcpus: u32,
    /// Maximum aggregate CPU millicores (`0` = derive from `capacity_vcpus * 1000`).
    pub capacity_cpu_millicores: u64,
    /// Maximum aggregate memory in MiB accepted by this runtime (`0` = unlimited).
    pub capacity_memory_mib: u64,
    /// Schedulable NVIDIA GPU slots on this host (`0` = CPU-only).
    pub capacity_gpus: u32,
    /// Explicit NVIDIA GPU device identifiers (`["0", "1"]` or GPU UUIDs).
    /// When empty and `capacity_gpus > 0`, auto-populates `"0"..capacity_gpus`.
    pub gpu_devices: Vec<String>,
    /// Enables gVisor `--nvproxy` GPU device passthrough.
    pub nvproxy: bool,
    /// gVisor platform (`systrap`, `kvm`, `ptrace`).
    pub platform: GVisorPlatform,
    /// gVisor network mode (`none`, `sandbox`, `host`).
    pub network_mode: GVisorNetworkMode,
    /// Optional fallback extracted rootfs directory used when `spec.image_ref`
    /// is not a local bundle or directory path.
    pub default_rootfs_dir: Option<PathBuf>,
    /// Per-sandbox `pids.limit` written into OCI `config.json`.
    pub pids_limit: i64,
    /// Timeout retained for bounded startup policies.
    pub startup_timeout: Duration,
    /// Runtime profile catalog for workload defaults.
    pub profiles: ProfileCatalog,
    /// Optional host-managed VFS manager for zero-credential `ObjectStore` mounts.
    pub vfs_manager: Option<Arc<SandboxVfsManager>>,
    /// Optional shared node-wide physical GPU allocation set so sharded
    /// [`GVisorRuntime`] instances never double-allocate the same physical GPU.
    pub shared_allocated_gpus: Option<Arc<Mutex<BTreeSet<String>>>>,
}

impl GVisorRuntimeConfig {
    /// Creates a configuration with conservative, fail-closed defaults.
    #[must_use]
    pub fn new(
        runsc_bin: impl Into<PathBuf>,
        bundle_root: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            runsc_bin: runsc_bin.into(),
            bundle_root: bundle_root.into(),
            state_dir: state_dir.into(),
            capacity_vcpus: std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .try_into()
                .unwrap_or(u32::MAX),
            capacity_cpu_millicores: 0,
            capacity_memory_mib: 0,
            capacity_gpus: 0,
            gpu_devices: Vec::new(),
            nvproxy: false,
            platform: GVisorPlatform::Systrap,
            network_mode: GVisorNetworkMode::None,
            default_rootfs_dir: None,
            pids_limit: DEFAULT_PIDS_LIMIT,
            startup_timeout: Duration::from_secs(10),
            profiles: ProfileCatalog::builtin(),
            vfs_manager: None,
            shared_allocated_gpus: None,
        }
    }

    /// Attaches a node-wide [`SandboxVfsManager`] for host-managed VFS mounts.
    #[must_use]
    pub fn with_vfs_manager(mut self, manager: Arc<SandboxVfsManager>) -> Self {
        self.vfs_manager = Some(manager);
        self
    }

    /// Attaches a node-wide shared physical GPU allocator across worker shards.
    #[must_use]
    pub fn with_shared_gpu_allocator(
        mut self,
        allocated_gpus: Arc<Mutex<BTreeSet<String>>>,
    ) -> Self {
        self.shared_allocated_gpus = Some(allocated_gpus);
        self
    }

    /// Sets the aggregate vCPU and memory budget used before starting a container.
    #[must_use]
    pub const fn with_capacity(mut self, vcpus: u32, memory_mib: u64) -> Self {
        self.capacity_vcpus = vcpus;
        self.capacity_memory_mib = memory_mib;
        self
    }

    /// Configures NVIDIA GPU slots and enables `--nvproxy` passthrough.
    #[must_use]
    pub fn with_gpus(mut self, gpu_count: u32, devices: Vec<String>) -> Self {
        self.capacity_gpus = gpu_count;
        self.gpu_devices = devices;
        self.nvproxy = gpu_count > 0;
        self
    }

    /// Returns the effective CPU capacity in millicores (`None` when unlimited).
    #[must_use]
    pub fn effective_capacity_cpu_millicores(&self) -> Option<u64> {
        if self.capacity_cpu_millicores > 0 {
            Some(self.capacity_cpu_millicores)
        } else if self.capacity_vcpus > 0 {
            Some(u64::from(self.capacity_vcpus).saturating_mul(1_000))
        } else {
            None
        }
    }

    /// Returns the ordered list of physical GPU device identifiers managed by this runtime.
    #[must_use]
    pub fn effective_gpu_devices(&self) -> Vec<String> {
        if !self.gpu_devices.is_empty() {
            return self.gpu_devices.clone();
        }
        (0..self.capacity_gpus).map(|idx| idx.to_string()).collect()
    }
}

#[derive(Clone, Debug)]
struct GVisorActiveExec {
    request_id: u64,
    exec_id: Option<String>,
    pid: u32,
    program: String,
    started_unix_ms: u64,
}

#[derive(Clone, Debug)]
struct GVisorRecord {
    cpu_millicores: u64,
    memory_mib: u64,
    allocated_gpus: Vec<String>,
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    owns_bundle: bool,
    nvproxy_enabled: bool,
    active_execs: Arc<Mutex<HashMap<String, GVisorActiveExec>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GVisorCheckpointMeta {
    source_sandbox: String,
    checkpoint_id: String,
    cpu_millicores: u64,
    memory_mib: u64,
    gpu_count: u32,
    has_runsc_image: bool,
    has_rootfs_archive: bool,
}

/// Errors returned by [`GVisorRuntime`].
#[derive(Debug)]
pub enum GVisorRuntimeError {
    /// A host process or filesystem operation failed.
    Io(io::Error),
    /// Backing `LayerStore` CAS operation failed.
    Storage(StorageError),
    /// `runsc` exited with a non-zero status.
    CommandFailed {
        operation: &'static str,
        status: Option<i32>,
        stderr: String,
    },
    /// The sandbox specification cannot be mapped to a valid OCI bundle.
    InvalidBundle(String),
    /// Path or filesystem RPC validation failed.
    Fs(String),
    /// The runtime has no capacity for the requested sandbox.
    Capacity {
        requested_vcpus: u32,
        requested_memory_mib: u64,
        available_vcpus: Option<u32>,
        available_memory_mib: Option<u64>,
    },
    /// GPU slots are exhausted or `--nvproxy` is not enabled on this host.
    GpuUnavailable {
        requested_gpus: u32,
        available_gpus: u32,
        reason: String,
    },
    /// The operation is not provided by this backend.
    Unsupported(&'static str),
    /// The lifecycle requested a sandbox that is not tracked by this runtime.
    NotFound(SandboxId),
    /// A second launch used an existing sandbox identifier.
    AlreadyExists(SandboxId),
}

impl fmt::Display for GVisorRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "gVisor I/O failed: {error}"),
            Self::Storage(error) => write!(formatter, "gVisor storage failed: {error}"),
            Self::CommandFailed {
                operation,
                status,
                stderr,
            } => write!(
                formatter,
                "gVisor {operation} failed status={status:?}: {stderr}"
            ),
            Self::InvalidBundle(message) => write!(formatter, "invalid gVisor bundle: {message}"),
            Self::Fs(message) => write!(formatter, "gVisor filesystem error: {message}"),
            Self::Capacity {
                requested_vcpus,
                requested_memory_mib,
                available_vcpus,
                available_memory_mib,
            } => write!(
                formatter,
                "gVisor capacity exceeded requested_vcpus={requested_vcpus} requested_memory_mib={requested_memory_mib} available_vcpus={available_vcpus:?} available_memory_mib={available_memory_mib:?}"
            ),
            Self::GpuUnavailable {
                requested_gpus,
                available_gpus,
                reason,
            } => write!(
                formatter,
                "gVisor GPU unavailable requested_gpus={requested_gpus} available_gpus={available_gpus}: {reason}"
            ),
            Self::Unsupported(operation) => {
                write!(formatter, "gVisor does not support {operation}")
            }
            Self::NotFound(id) => write!(formatter, "gVisor sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "gVisor sandbox {id} already exists"),
        }
    }
}

impl std::error::Error for GVisorRuntimeError {}

impl From<io::Error> for GVisorRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<StorageError> for GVisorRuntimeError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// Builds the global CLI flags passed to `runsc` before its subcommand.
#[must_use]
pub fn build_runsc_base_args(
    state_dir: &Path,
    platform: GVisorPlatform,
    network_mode: GVisorNetworkMode,
    nvproxy: bool,
) -> Vec<String> {
    let mut args = vec![
        "--root".to_owned(),
        state_dir.display().to_string(),
        format!("--platform={}", platform.as_str()),
        format!("--network={}", network_mode.as_str()),
    ];
    if nvproxy {
        args.push("--nvproxy".to_owned());
        args.push("--nvproxy-docker=false".to_owned());
    }
    args
}

/// Generates a hardened OCI Runtime Spec v1.0.2 `config.json` document enforcing
/// ADR-014 sub-core CPU millicores, memory & PID limits, minimal capabilities,
/// and optional NVIDIA `--nvproxy` GPU exposure.
#[must_use]
pub fn build_oci_runtime_spec_json(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    allocated_gpus: &[String],
    network_mode: GVisorNetworkMode,
    pids_limit: i64,
) -> Value {
    build_oci_runtime_spec_json_with_mounts(
        sandbox_id,
        spec,
        policy,
        allocated_gpus,
        network_mode,
        pids_limit,
        &[],
    )
}

/// Generates a hardened OCI Runtime Spec v1.0.2 `config.json` for gVisor with
/// host-managed VFS bind mounts (served via `gofer`) and optional Sentry
/// `/dev/fuse` device exposure for `RuntimeCapability::GuestFuse` (ADR-015 §5).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_oci_runtime_spec_json_with_mounts(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    allocated_gpus: &[String],
    network_mode: GVisorNetworkMode,
    pids_limit: i64,
    extra_vfs_binds: &[PreparedHostVfsBind],
) -> Value {
    let cpu_millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
    // Exact Linux CFS quota: 1000m -> 100_000 / 100_000 (1.0 core),
    // 250m -> 25_000 / 100_000 (0.25 core).
    let cpu_quota_us = i64::from(cpu_millicores).saturating_mul(100);
    let memory_limit_bytes = u64::from(spec.memory_mib).saturating_mul(1024 * 1024);

    let cwd = policy
        .template_workdir
        .as_deref()
        .filter(|dir| dir.starts_with('/'))
        .unwrap_or("/");

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    env_map.insert(
        "PATH".to_owned(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    );
    env_map.insert("TERM".to_owned(), "xterm-256color".to_owned());
    env_map.insert("MABOX_SANDBOX_ID".to_owned(), sandbox_id.to_owned());
    for (k, v) in &policy.template_env {
        env_map.insert(k.clone(), v.clone());
    }
    for secret in &policy.secrets {
        if !secret.env_name.is_empty() && !secret.placeholder.is_empty() {
            env_map.insert(secret.env_name.clone(), secret.placeholder.clone());
        }
    }
    if !allocated_gpus.is_empty() {
        env_map.insert(
            "NVIDIA_VISIBLE_DEVICES".to_owned(),
            allocated_gpus.join(","),
        );
        env_map
            .entry("NVIDIA_DRIVER_CAPABILITIES".to_owned())
            .or_insert_with(|| "compute,utility".to_owned());
    }
    let env_list: Vec<String> = env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    let safe_caps = json!([
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_AUDIT_WRITE"
    ]);

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
    ];
    if network_mode != GVisorNetworkMode::Host {
        namespaces.push(json!({ "type": "network" }));
    }

    let mut mounts = vec![
        json!({ "destination": "/proc", "type": "proc", "source": "proc" }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/dev/pts",
            "type": "devpts",
            "source": "devpts",
            "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]
        }),
        json!({
            "destination": "/dev/shm",
            "type": "tmpfs",
            "source": "shm",
            "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]
        }),
        json!({
            "destination": "/sys",
            "type": "sysfs",
            "source": "sysfs",
            "options": ["nosuid", "noexec", "nodev", "ro"]
        }),
    ];
    for vfs_bind in extra_vfs_binds {
        let rw_flag = if vfs_bind.read_only { "ro" } else { "rw" };
        mounts.push(json!({
            "destination": vfs_bind.guest_mount_path,
            "type": "bind",
            "source": vfs_bind.host_dir.display().to_string(),
            "options": ["rbind", rw_flag, "nosuid", "nodev"]
        }));
    }

    let mut linux = json!({
        "resources": {
            "cpu": {
                "quota": cpu_quota_us,
                "period": CFS_PERIOD_US
            },
            "memory": {
                "limit": memory_limit_bytes
            },
            "pids": {
                "limit": pids_limit.max(16)
            }
        },
        "namespaces": namespaces,
        "maskedPaths": [
            "/proc/acpi",
            "/proc/kcore",
            "/proc/keys",
            "/proc/latency_stats",
            "/proc/timer_list",
            "/proc/timer_stats",
            "/proc/sched_debug",
            "/proc/scsi",
            "/sys/firmware"
        ],
        "readonlyPaths": [
            "/proc/asound",
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ]
    });
    if policy
        .isolation
        .required_capabilities
        .contains(&RuntimeCapability::GuestFuse)
    {
        linux["devices"] = json!([
            {
                "path": "/dev/fuse",
                "type": "c",
                "major": 10,
                "minor": 229,
                "fileMode": 0o666,
                "uid": 0,
                "gid": 0
            }
        ]);
    }

    json!({
        "ociVersion": "1.0.2",
        "hostname": sandbox_id,
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600; done"],
            "env": env_list,
            "cwd": cwd,
            "capabilities": {
                "bounding": safe_caps,
                "effective": safe_caps,
                "inheritable": safe_caps,
                "permitted": safe_caps
            },
            "noNewPrivileges": true
        },
        "root": {
            "path": "rootfs",
            "readonly": false
        },
        "mounts": mounts,
        "linux": linux
    })
}

/// Resolves `guest_path` strictly inside `rootfs_dir`, rejecting NUL bytes,
/// relative paths, and any symlink or `..` traversal escaping `rootfs_dir`.
///
/// # Errors
///
/// Returns [`GVisorRuntimeError::Fs`] when the path is malformed or escapes
/// `rootfs_dir`.
pub fn resolve_confined_rootfs_path(
    rootfs_dir: &Path,
    guest_path: &str,
    allow_missing_tail: bool,
) -> Result<PathBuf, GVisorRuntimeError> {
    if guest_path.is_empty() || !guest_path.starts_with('/') || guest_path.as_bytes().contains(&0) {
        return Err(GVisorRuntimeError::Fs(format!(
            "sandbox path must be a clean absolute path: {guest_path:?}"
        )));
    }
    let canonical_root = fs::canonicalize(rootfs_dir).map_err(|err| {
        GVisorRuntimeError::Fs(format!(
            "cannot canonicalize rootfs {}: {err}",
            rootfs_dir.display()
        ))
    })?;

    let mut clean_segments: Vec<String> = Vec::new();
    for comp in Path::new(guest_path).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                clean_segments.pop();
            }
            Component::Normal(seg) => {
                clean_segments.push(seg.to_string_lossy().into_owned());
            }
            Component::Prefix(_) => {
                return Err(GVisorRuntimeError::Fs(format!(
                    "unsupported path prefix in {guest_path:?}"
                )));
            }
        }
    }

    let mut current = canonical_root.clone();
    for (idx, seg) in clean_segments.iter().enumerate() {
        let next = current.join(seg);
        if next.exists() || fs::symlink_metadata(&next).is_ok() {
            let resolved = fs::canonicalize(&next).map_err(|err| {
                GVisorRuntimeError::Fs(format!(
                    "cannot resolve {guest_path:?} component {seg:?}: {err}"
                ))
            })?;
            if !resolved.starts_with(&canonical_root) {
                return Err(GVisorRuntimeError::Fs(format!(
                    "path {guest_path:?} escapes sandbox rootfs via symlink"
                )));
            }
            current = resolved;
        } else if allow_missing_tail {
            // Append remaining clean lexical segments under the verified canonical parent.
            for tail in &clean_segments[idx..] {
                current.push(tail);
            }
            if !current.starts_with(&canonical_root) {
                return Err(GVisorRuntimeError::Fs(format!(
                    "path {guest_path:?} escapes sandbox rootfs"
                )));
            }
            return Ok(current);
        } else {
            return Err(GVisorRuntimeError::Fs(format!(
                "No such file or directory: {guest_path}"
            )));
        }
    }

    Ok(current)
}

/// Lock-free concurrent handle for executing commands and root-confined host FS
/// RPCs against a live [`GVisorRuntime`] sandbox without holding the shard lock.
#[derive(Clone, Debug)]
pub struct GVisorExecHandle {
    sandbox_id: String,
    runsc_bin: PathBuf,
    state_dir: PathBuf,
    platform: GVisorPlatform,
    network_mode: GVisorNetworkMode,
    nvproxy: bool,
    rootfs_dir: PathBuf,
    active_execs: Arc<Mutex<HashMap<String, GVisorActiveExec>>>,
    vfs_manager: Option<Arc<SandboxVfsManager>>,
}

struct GVisorExecGuard {
    active_execs: Arc<Mutex<HashMap<String, GVisorActiveExec>>>,
    key: String,
}

impl Drop for GVisorExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_execs.lock() {
            guard.remove(&self.key);
        }
    }
}

impl GVisorExecHandle {
    /// Executes one command inside the gVisor container via `runsc exec`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] when `runsc exec` fails to spawn or complete.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, GVisorRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command inside the gVisor container with live stdout/stderr
    /// chunk callbacks and active-process tracking.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] when spawning or waiting fails.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, GVisorRuntimeError> {
        let mut cmd = Command::new(&self.runsc_bin);
        for arg in build_runsc_base_args(
            &self.state_dir,
            self.platform,
            self.network_mode,
            self.nvproxy,
        ) {
            cmd.arg(arg);
        }
        cmd.arg("exec");
        if let Some(cwd) = &request.cwd {
            cmd.arg("--cwd").arg(cwd);
        }
        for (k, v) in &request.env {
            cmd.arg("--env").arg(format!("{k}={v}"));
        }
        cmd.arg(&self.sandbox_id)
            .arg(&request.program)
            .args(&request.args)
            .stdin(Stdio::null())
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
                GVisorActiveExec {
                    request_id: request.request_id,
                    exec_id: exec_id.map(ToOwned::to_owned),
                    pid,
                    program: request.program.clone(),
                    started_unix_ms,
                },
            );
        }
        let _guard = GVisorExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            key,
        };

        let output = child.wait_with_output()?;
        if !output.stdout.is_empty() {
            on_chunk(GuestOutputStream::Stdout, &output.stdout);
        }
        if !output.stderr.is_empty() {
            on_chunk(GuestOutputStream::Stderr, &output.stderr);
        }
        Ok(GuestExecResult {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.status.code().unwrap_or(-1),
        })
    }

    /// Sends a POSIX signal to an active `runsc exec` process.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] on signal dispatch failure.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, GVisorRuntimeError> {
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

    /// Lists active `runsc exec` processes currently running in this sandbox.
    ///
    /// # Errors
    ///
    /// Never fails; returns an ordered list of tracked active processes.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, GVisorRuntimeError> {
        let guard = self
            .active_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveExecProcess> = guard
            .values()
            .map(|entry| ActiveExecProcess {
                request_id: entry.request_id,
                exec_id: entry.exec_id.clone(),
                pid: entry.pid,
                program: entry.program.clone(),
                started_unix_ms: entry.started_unix_ms,
            })
            .collect();
        out.sort_by_key(|p| p.started_unix_ms);
        Ok(out)
    }

    /// Reads binary bytes from a file inside the sandbox `rootfs/` without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Fs`] on invalid, escaping, or missing paths.
    pub fn read_file(
        &self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            let (data, truncated) = engine
                .direct_read_file(&rel_path, max_bytes)
                .map_err(|err| GVisorRuntimeError::Fs(err.to_string()))?;
            return Ok(GuestFileData { data, truncated });
        }
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)?;
        let mut file = fs::File::open(&host_path)
            .map_err(|err| GVisorRuntimeError::Fs(format!("failed to open {path:?}: {err}")))?;
        let meta = file.metadata()?;
        let limit = max_bytes.unwrap_or(u64::MAX);
        let truncated = meta.len() > limit;
        let to_read = usize::try_from(meta.len().min(limit)).unwrap_or(usize::MAX);
        let mut data = Vec::with_capacity(to_read.min(1024 * 1024));
        file.by_ref().take(limit).read_to_end(&mut data)?;
        Ok(GuestFileData { data, truncated })
    }

    /// Writes binary bytes directly into the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Fs`] on invalid/escaping paths or missing parents.
    pub fn write_file(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            return engine
                .direct_write_file(&rel_path, &data, create_parents)
                .map_err(|err| GVisorRuntimeError::Fs(err.to_string()));
        }
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, true)?;
        let canonical_root = fs::canonicalize(&self.rootfs_dir)?;
        if host_path == canonical_root {
            return Err(GVisorRuntimeError::Fs("cannot write to /".to_owned()));
        }
        if let Some(parent) = host_path.parent() {
            if !parent.exists() {
                if create_parents {
                    fs::create_dir_all(parent)?;
                } else {
                    return Err(GVisorRuntimeError::Fs(format!(
                        "parent directory does not exist for {path:?}"
                    )));
                }
            }
            let canonical_parent = fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&canonical_root) {
                return Err(GVisorRuntimeError::Fs(format!(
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
    /// Returns [`GVisorRuntimeError::Fs`] when the path is malformed or escapes rootfs.
    pub fn stat_path(&self, path: &str) -> Result<GuestPathStat, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            return match engine.getattr_by_path(&rel_path) {
                Ok(attr) => Ok(GuestPathStat {
                    exists: true,
                    is_dir: attr.is_dir,
                    is_file: !attr.is_dir,
                    size_bytes: attr.size,
                    mode: attr.mode,
                }),
                Err(VfsError::NotFound(_)) => Ok(GuestPathStat::default()),
                Err(err) => Err(GVisorRuntimeError::Fs(err.to_string())),
            };
        }
        let host_path = match resolve_confined_rootfs_path(&self.rootfs_dir, path, false) {
            Ok(p) => p,
            Err(GVisorRuntimeError::Fs(msg)) if msg.starts_with("No such file") => {
                return Ok(GuestPathStat {
                    exists: false,
                    is_dir: false,
                    is_file: false,
                    size_bytes: 0,
                    mode: 0,
                });
            }
            Err(err) => return Err(err),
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
    /// Returns [`GVisorRuntimeError::Fs`] if the directory does not exist or escapes rootfs.
    pub fn list_dir(&self, path: &str) -> Result<Vec<GuestDirEntry>, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            let entries = engine
                .readdir_by_path(&rel_path)
                .map_err(|err| GVisorRuntimeError::Fs(err.to_string()))?;
            return Ok(entries
                .into_iter()
                .map(|e| GuestDirEntry {
                    name: e.name,
                    is_dir: e.is_dir,
                    is_file: !e.is_dir,
                    size_bytes: e.size_bytes,
                    mode: e.mode,
                })
                .collect());
        }
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)?;
        if !host_path.is_dir() {
            return Err(GVisorRuntimeError::Fs(format!(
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
    /// Returns [`GVisorRuntimeError`] when archiving or streaming fails.
    pub fn archive_download(
        &self,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, GVisorRuntimeError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)?;
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut buf: Vec<u8> = Vec::new();
        let mut entries = 0_u64;
        {
            let mut builder = tar::Builder::new(&mut buf);
            if host_path.is_file() {
                let name = host_path
                    .file_name()
                    .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
                builder.append_path_with_name(&host_path, name)?;
                entries = 1;
            } else if host_path.is_dir() {
                entries = append_dir_to_tar(&mut builder, &host_path, Path::new(""))?;
            }
            builder.finish()?;
        }
        let total_bytes = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if total_bytes > limit {
            return Err(GVisorRuntimeError::Fs(format!(
                "archive exceeds max_bytes limit ({total_bytes} > {limit})"
            )));
        }
        for chunk in buf.chunks(64 * 1024) {
            on_chunk(chunk)?;
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries,
        })
    }

    /// Streams a `tar` archive upload into `dest_dir` inside the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] on zip-slip path traversal or extraction failure.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn io::Read,
    ) -> Result<GuestArchiveStats, GVisorRuntimeError> {
        let host_dest = resolve_confined_rootfs_path(&self.rootfs_dir, dest_dir, create_parents)?;
        if !host_dest.exists() {
            if create_parents {
                fs::create_dir_all(&host_dest)?;
            } else {
                return Err(GVisorRuntimeError::Fs(format!(
                    "destination directory does not exist: {dest_dir:?}"
                )));
            }
        }
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut raw = Vec::new();
        reader.take(limit.saturating_add(1)).read_to_end(&mut raw)?;
        let total_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        if total_bytes > limit {
            return Err(GVisorRuntimeError::Fs(format!(
                "uploaded archive exceeds max_bytes limit ({total_bytes} > {limit})"
            )));
        }
        let canonical_dest = fs::canonicalize(&host_dest)?;
        let mut archive = tar::Archive::new(raw.as_slice());
        let mut entries = 0_u64;
        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let rel = entry.path()?.into_owned();
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
            {
                return Err(GVisorRuntimeError::Fs(format!(
                    "archive entry escapes destination: {}",
                    rel.display()
                )));
            }
            let target = canonical_dest.join(&rel);
            if entry.header().entry_type().is_dir() {
                fs::create_dir_all(&target)?;
            } else if entry.header().entry_type().is_file() {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                entry.unpack(&target)?;
            }
            entries = entries.saturating_add(1);
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries,
        })
    }
}

fn append_dir_to_tar<W: io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &Path,
) -> Result<u64, GVisorRuntimeError> {
    let mut count = 0_u64;
    let mut items: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    items.sort();
    for path in items {
        let Some(name) = path.file_name() else {
            continue;
        };
        let rel = prefix.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            builder.append_dir(&rel, &path)?;
            count = count.saturating_add(1);
            count = count.saturating_add(append_dir_to_tar(builder, &path, &rel)?);
        } else if meta.file_type().is_file() {
            builder.append_path_with_name(&path, &rel)?;
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

fn clone_tree_cow(src: &Path, dst: &Path) -> Result<(), GVisorRuntimeError> {
    fs::create_dir_all(dst)?;
    let src_dir_meta = fs::symlink_metadata(src)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            clone_tree_cow(&src_path, &dst_path)?;
        } else if ft.is_file() {
            clone_file_cow(&src_path, &dst_path)?;
            // `clone_file_cow` normalizes single-disk images to `0o600`; restore the
            // original rootfs file mode so executables (`/bin/busybox`, shared libs) stay runnable.
            let _ = fs::set_permissions(&dst_path, meta.permissions());
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
        }
    }
    let _ = fs::set_permissions(dst, src_dir_meta.permissions());
    Ok(())
}

/// Production [`RuntimeControl`] implementation backed by gVisor `runsc`
/// (`IsolationClass::UserKernel`, supporting sub-core millicores and `--nvproxy` GPU).
#[derive(Debug)]
pub struct GVisorRuntime {
    config: GVisorRuntimeConfig,
    storage: LayerStore,
    sandboxes: HashMap<SandboxId, GVisorRecord>,
    used_cpu_millicores: u64,
    used_memory_mib: u64,
    allocated_gpu_devices: Arc<Mutex<BTreeSet<String>>>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
}

impl GVisorRuntime {
    /// Creates an empty gVisor runtime.
    #[must_use]
    pub fn new(config: GVisorRuntimeConfig) -> Self {
        let storage = LayerStore::open_local_fs(config.state_dir.join("storage"));
        let allocated_gpu_devices = config
            .shared_allocated_gpus
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(BTreeSet::new())));
        Self {
            config,
            storage,
            sandboxes: HashMap::new(),
            used_cpu_millicores: 0,
            used_memory_mib: 0,
            allocated_gpu_devices,
            last_telemetry: HashMap::new(),
        }
    }

    /// Returns the configured `runsc` state root.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.config.state_dir
    }

    /// Returns the backing local `CAS` [`LayerStore`].
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.storage
    }

    /// Returns the number of unallocated NVIDIA GPU slots on this host.
    #[must_use]
    pub fn available_gpus(&self) -> u32 {
        let total = u32::try_from(self.config.effective_gpu_devices().len()).unwrap_or(u32::MAX);
        let used = u32::try_from(
            self.allocated_gpu_devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
        )
        .unwrap_or(u32::MAX);
        total.saturating_sub(used)
    }

    /// Takes and clears the most recent lifecycle metering telemetry for `id`.
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Returns the host-side `rootfs/` directory for a running sandbox, if tracked.
    #[must_use]
    pub fn sandbox_rootfs_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        self.sandboxes.get(id).map(|rec| rec.rootfs_dir.clone())
    }

    /// Returns a lock-free [`GVisorExecHandle`] for concurrent `exec` and
    /// host-side confined `fs/*` RPCs against a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::NotFound`] when `id` is not tracked.
    pub fn exec_handle(&self, id: &SandboxId) -> Result<GVisorExecHandle, GVisorRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        Ok(GVisorExecHandle {
            sandbox_id: id.as_str().to_owned(),
            runsc_bin: self.config.runsc_bin.clone(),
            state_dir: self.config.state_dir.clone(),
            platform: self.config.platform,
            network_mode: self.config.network_mode,
            nvproxy: record.nvproxy_enabled,
            rootfs_dir: record.rootfs_dir.clone(),
            active_execs: Arc::clone(&record.active_execs),
            vfs_manager: self.config.vfs_manager.clone(),
        })
    }

    /// Cleans up orphaned generated bundle directories under `<state_dir>/bundles/`
    /// left behind by a prior crashed worker process.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Io`] on directory scan failure.
    pub fn cleanup_orphaned_sandboxes(&self) -> Result<usize, GVisorRuntimeError> {
        let bundles_root = self.config.state_dir.join("bundles");
        if !bundles_root.is_dir() {
            return Ok(0);
        }
        let active: HashSet<&str> = self.sandboxes.keys().map(SandboxId::as_str).collect();
        let mut cleaned = 0_usize;
        for entry in fs::read_dir(&bundles_root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if active.contains(name.as_str()) {
                continue;
            }
            let mut del = self.command(self.config.nvproxy);
            del.arg("delete").arg("--force").arg(&name);
            let _ = del.output();
            let _ = fs::remove_dir_all(entry.path());
            cleaned += 1;
        }
        Ok(cleaned)
    }

    /// Removes one local checkpoint directory under `<state_dir>/checkpoints/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Io`] if directory deletion fails.
    pub fn remove_checkpoint(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<(), GVisorRuntimeError> {
        let cp_dir = self.checkpoint_dir(source_sandbox, checkpoint_id);
        if cp_dir.exists() {
            fs::remove_dir_all(cp_dir)?;
        }
        Ok(())
    }

    fn checkpoint_dir(&self, source_sandbox: &str, checkpoint_id: &str) -> PathBuf {
        self.config
            .state_dir
            .join("checkpoints")
            .join(source_sandbox)
            .join(checkpoint_id)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_bundle(
        &self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        allocated_gpus: &[String],
    ) -> Result<(PathBuf, PathBuf, bool), GVisorRuntimeError> {
        let image = Path::new(&spec.image_ref);
        let candidate = if image.is_absolute() {
            image.to_path_buf()
        } else {
            self.config.bundle_root.join(image)
        };

        // 1) Prebuilt OCI bundle with `config.json` (preserves legacy caller & CI compat).
        if candidate.is_dir() && candidate.join("config.json").is_file() {
            let rootfs_dir = candidate.join("rootfs");
            return Ok((candidate, rootfs_dir, false));
        }

        // 2) Dynamic per-sandbox OCI bundle from an extracted rootfs directory.
        let source_rootfs = if candidate.is_dir() {
            candidate
        } else if let Some(default_rootfs) = &self.config.default_rootfs_dir
            && default_rootfs.is_dir()
        {
            default_rootfs.clone()
        } else {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "bundle or rootfs {} is not a directory and no default_rootfs_dir is configured",
                candidate.display()
            )));
        };

        let bundle_dir = self.config.state_dir.join("bundles").join(id.as_str());
        if bundle_dir.exists() {
            fs::remove_dir_all(&bundle_dir)?;
        }
        let rootfs_dir = bundle_dir.join("rootfs");
        clone_tree_cow(&source_rootfs, &rootfs_dir)?;

        let mut extra_vfs_binds = Vec::new();
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            let tenant_id = policy
                .labels
                .get("mabox.tenant")
                .map_or("default", String::as_str);
            let empty_secrets = HashMap::new();
            for mount in &policy.mounts {
                if matches!(
                    mount.kind,
                    MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs
                ) {
                    match vfs_mgr.attach_mount_spec(
                        id.as_str(),
                        tenant_id,
                        1,
                        mount,
                        &empty_secrets,
                        cfg!(target_os = "linux"),
                    ) {
                        Ok(Some(bind)) => extra_vfs_binds.push(bind),
                        Ok(None) => {}
                        Err(err) => {
                            vfs_mgr.teardown_sandbox(id.as_str(), None);
                            return Err(GVisorRuntimeError::InvalidBundle(format!(
                                "failed to attach VFS mount {:?}: {err}",
                                mount.name
                            )));
                        }
                    }
                }
            }
            // Auto-bind direct `lisafs` Unix domain sockets for zero-FUSE-hop Sentry I/O
            // on Unix hosts (zero-config Pareto fast path, ADR-015 Phase 3).
            #[cfg(unix)]
            {
                let lisafs_dir = bundle_dir.join("lisafs");
                let _ = vfs_mgr.bind_lisafs_sockets(id.as_str(), &lisafs_dir);
            }
        }

        let spec_json = build_oci_runtime_spec_json_with_mounts(
            id.as_str(),
            spec,
            policy,
            allocated_gpus,
            self.config.network_mode,
            self.config.pids_limit,
            &extra_vfs_binds,
        );
        let rendered = serde_json::to_vec_pretty(&spec_json).map_err(|err| {
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(id.as_str(), None);
            }
            GVisorRuntimeError::InvalidBundle(format!("failed to serialize OCI config.json: {err}"))
        })?;
        if let Err(err) = fs::write(bundle_dir.join("config.json"), rendered) {
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(id.as_str(), None);
            }
            return Err(GVisorRuntimeError::Io(err));
        }
        Ok((bundle_dir, rootfs_dir, true))
    }

    fn reserve_with_policy(
        &mut self,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(u64, u64, Vec<String>), GVisorRuntimeError> {
        let cpu_millicores = u64::from(effective_cpu_millicores(
            spec.vcpu_count,
            policy.cpu_millicores,
        ));
        let memory_mib = u64::from(spec.memory_mib);

        let available_millicores = self
            .config
            .effective_capacity_cpu_millicores()
            .map(|cap| cap.saturating_sub(self.used_cpu_millicores));
        let available_memory_mib = if self.config.capacity_memory_mib == 0 {
            None
        } else {
            Some(
                self.config
                    .capacity_memory_mib
                    .saturating_sub(self.used_memory_mib),
            )
        };

        if available_millicores.is_some_and(|avail| cpu_millicores > avail)
            || available_memory_mib.is_some_and(|avail| memory_mib > avail)
        {
            let requested_vcpus = u32::try_from(cpu_millicores.div_ceil(1_000)).unwrap_or(u32::MAX);
            let available_vcpus =
                available_millicores.map(|m| u32::try_from(m / 1_000).unwrap_or(u32::MAX));
            return Err(GVisorRuntimeError::Capacity {
                requested_vcpus,
                requested_memory_mib: memory_mib,
                available_vcpus,
                available_memory_mib,
            });
        }

        let requested_gpus = u32::from(policy.gpu_count);
        let mut allocated_gpus = Vec::new();
        if requested_gpus > 0 {
            if !self.config.nvproxy {
                return Err(GVisorRuntimeError::GpuUnavailable {
                    requested_gpus,
                    available_gpus: 0,
                    reason: "gVisor --nvproxy is disabled on this node".to_owned(),
                });
            }
            let pool = self.config.effective_gpu_devices();
            let mut gpu_guard = self
                .allocated_gpu_devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let free: Vec<String> = pool
                .into_iter()
                .filter(|dev| !gpu_guard.contains(dev))
                .collect();
            let available_gpus = u32::try_from(free.len()).unwrap_or(u32::MAX);
            if available_gpus < requested_gpus {
                return Err(GVisorRuntimeError::GpuUnavailable {
                    requested_gpus,
                    available_gpus,
                    reason: "insufficient unallocated NVIDIA GPU slots on this host".to_owned(),
                });
            }
            let take_count = usize::try_from(requested_gpus).unwrap_or(0);
            allocated_gpus.extend(free.into_iter().take(take_count));
            for dev in &allocated_gpus {
                gpu_guard.insert(dev.clone());
            }
        }

        self.used_cpu_millicores = self.used_cpu_millicores.saturating_add(cpu_millicores);
        self.used_memory_mib = self.used_memory_mib.saturating_add(memory_mib);
        Ok((cpu_millicores, memory_mib, allocated_gpus))
    }

    fn release_resources(&mut self, cpu_millicores: u64, memory_mib: u64, gpus: &[String]) {
        self.used_cpu_millicores = self.used_cpu_millicores.saturating_sub(cpu_millicores);
        self.used_memory_mib = self.used_memory_mib.saturating_sub(memory_mib);
        if !gpus.is_empty() {
            let mut gpu_guard = self
                .allocated_gpu_devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for dev in gpus {
                gpu_guard.remove(dev);
            }
        }
    }

    fn command(&self, nvproxy: bool) -> Command {
        let mut command = Command::new(&self.config.runsc_bin);
        for arg in build_runsc_base_args(
            &self.config.state_dir,
            self.config.platform,
            self.config.network_mode,
            nvproxy,
        ) {
            command.arg(arg);
        }
        command
    }

    fn run_command(
        operation: &'static str,
        mut command: Command,
    ) -> Result<Output, GVisorRuntimeError> {
        let output = command.output()?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(GVisorRuntimeError::CommandFailed {
                operation,
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            })
        }
    }

    /// Runs a detached `runsc` command (`run --detach` / `restore --detach`) with
    /// file-backed stdio instead of pipes so the detached container process cannot
    /// inherit an open pipe FD and stall the parent forever.
    fn run_detached_command(
        operation: &'static str,
        mut command: Command,
        log_path: &Path,
    ) -> Result<(), GVisorRuntimeError> {
        let log_out = fs::File::create(log_path)?;
        let log_err = log_out.try_clone()?;
        let status = command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .status()?;
        if status.success() {
            Ok(())
        } else {
            let stderr = fs::read_to_string(log_path).unwrap_or_default();
            Err(GVisorRuntimeError::CommandFailed {
                operation,
                status: status.code(),
                stderr: stderr.trim().to_owned(),
            })
        }
    }
}

impl RuntimeControl for GVisorRuntime {
    type Error = GVisorRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        if self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::AlreadyExists(id.clone()));
        }
        fs::create_dir_all(&self.config.state_dir)?;
        let (cpu_millicores, memory_mib, allocated_gpus) =
            self.reserve_with_policy(spec, policy)?;
        let prepared = self.prepare_bundle(id, spec, policy, &allocated_gpus);
        let (bundle_dir, rootfs_dir, owns_bundle) = match prepared {
            Ok(tuple) => tuple,
            Err(err) => {
                self.release_resources(cpu_millicores, memory_mib, &allocated_gpus);
                return Err(err);
            }
        };
        let nvproxy_enabled = self.config.nvproxy || !allocated_gpus.is_empty();
        let mut command = self.command(nvproxy_enabled);
        command
            .arg("run")
            .arg("--detach")
            .arg("--bundle")
            .arg(bundle_dir.as_os_str())
            .arg(id.as_str());
        let log_path = bundle_dir.join("runtime.log");
        if let Err(error) = Self::run_detached_command("launch", command, &log_path) {
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(id.as_str(), None);
            }
            self.release_resources(cpu_millicores, memory_mib, &allocated_gpus);
            if owns_bundle {
                let _ = fs::remove_dir_all(&bundle_dir);
            }
            return Err(error);
        }
        self.sandboxes.insert(
            id.clone(),
            GVisorRecord {
                cpu_millicores,
                memory_mib,
                allocated_gpus,
                bundle_dir,
                rootfs_dir,
                owns_bundle,
                nvproxy_enabled,
                active_execs: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let handle = self.exec_handle(id)?;
        handle.exec(request)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        let mut command = self.command(record.nvproxy_enabled);
        command.arg("pause").arg(id.as_str());
        Self::run_command("pause", command).map(|_| ())
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .cloned()
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or(id.as_str())
            .to_owned();
        let cp_dir = self.checkpoint_dir(&source_sandbox, &checkpoint.id);
        fs::create_dir_all(&cp_dir)?;
        let image_dir = cp_dir.join("runsc-image");
        fs::create_dir_all(&image_dir)?;

        let mut command = self.command(record.nvproxy_enabled);
        command
            .arg("checkpoint")
            .arg("--leave-running")
            .arg("--image-path")
            .arg(image_dir.as_os_str())
            .arg(id.as_str());
        Self::run_command("snapshot", command)?;

        let mut has_rootfs_archive = false;
        let mut archive_bytes = 0_u64;
        if record.rootfs_dir.is_dir() {
            let tar_path = cp_dir.join("rootfs.tar");
            let file = fs::File::create(&tar_path)?;
            let mut builder = tar::Builder::new(file);
            let _ = append_dir_to_tar(&mut builder, &record.rootfs_dir, Path::new(""))?;
            builder.finish()?;
            archive_bytes = fs::metadata(&tar_path).map_or(0, |m| m.len());
            has_rootfs_archive = true;
        }
        let meta = GVisorCheckpointMeta {
            source_sandbox,
            checkpoint_id: checkpoint.id.clone(),
            cpu_millicores: record.cpu_millicores,
            memory_mib: record.memory_mib,
            gpu_count: u32::try_from(record.allocated_gpus.len()).unwrap_or(0),
            has_runsc_image: true,
            has_rootfs_archive,
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|err| {
            GVisorRuntimeError::InvalidBundle(format!("failed to encode checkpoint meta: {err}"))
        })?;
        fs::write(cp_dir.join("metadata.json"), meta_bytes)?;
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                paused_storage_bytes: Some(archive_bytes),
                proxy_egress_bytes: None,
            },
        );
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.restore_with_policy(id, checkpoint, &SandboxPolicy::default())
    }

    #[allow(clippy::too_many_lines)]
    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        if self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::AlreadyExists(id.clone()));
        }
        let source_sandbox = checkpoint.source_sandbox.as_deref().unwrap_or(id.as_str());
        let cp_dir = self.checkpoint_dir(source_sandbox, &checkpoint.id);
        let meta_raw = fs::read(cp_dir.join("metadata.json")).map_err(|err| {
            GVisorRuntimeError::InvalidBundle(format!(
                "missing checkpoint metadata in {}: {err}",
                cp_dir.display()
            ))
        })?;
        let meta: GVisorCheckpointMeta = serde_json::from_slice(&meta_raw).map_err(|err| {
            GVisorRuntimeError::InvalidBundle(format!("invalid checkpoint metadata: {err}"))
        })?;

        let vcpu_count =
            u8::try_from(meta.cpu_millicores.div_ceil(1_000).clamp(1, 255)).unwrap_or(1);
        let memory_mib =
            u32::try_from(meta.memory_mib.clamp(1, u64::from(u32::MAX))).unwrap_or(256);
        let synthetic_spec = SandboxSpec {
            image_ref: "checkpoint".to_owned(),
            vcpu_count,
            memory_mib,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut effective_policy = policy.clone();
        if effective_policy.cpu_millicores.is_none() {
            effective_policy.cpu_millicores = u32::try_from(meta.cpu_millicores).ok();
        }
        if effective_policy.gpu_count == 0 && meta.gpu_count > 0 {
            effective_policy.gpu_count = u8::try_from(meta.gpu_count).unwrap_or(1);
        }

        let (cpu_millicores, reserved_mem, allocated_gpus) =
            self.reserve_with_policy(&synthetic_spec, &effective_policy)?;
        let bundle_dir = self.config.state_dir.join("bundles").join(id.as_str());
        let rootfs_dir = bundle_dir.join("rootfs");
        let nvproxy_enabled = self.config.nvproxy || !allocated_gpus.is_empty();

        let restore_res: Result<(), GVisorRuntimeError> = (|| {
            if bundle_dir.exists() {
                fs::remove_dir_all(&bundle_dir)?;
            }
            fs::create_dir_all(&rootfs_dir)?;

            if meta.has_rootfs_archive {
                let tar_file = fs::File::open(cp_dir.join("rootfs.tar"))?;
                let mut archive = tar::Archive::new(tar_file);
                archive.unpack(&rootfs_dir)?;
            }
            let spec_json = build_oci_runtime_spec_json(
                id.as_str(),
                &synthetic_spec,
                &effective_policy,
                &allocated_gpus,
                self.config.network_mode,
                self.config.pids_limit,
            );
            let rendered = serde_json::to_vec_pretty(&spec_json).map_err(|err| {
                GVisorRuntimeError::InvalidBundle(format!(
                    "failed to encode OCI config.json: {err}"
                ))
            })?;
            fs::write(bundle_dir.join("config.json"), rendered)?;

            let mut command = self.command(nvproxy_enabled);
            if meta.has_runsc_image {
                command
                    .arg("restore")
                    .arg("--detach")
                    .arg("--image-path")
                    .arg(cp_dir.join("runsc-image").as_os_str())
                    .arg("--bundle")
                    .arg(bundle_dir.as_os_str())
                    .arg(id.as_str());
            } else {
                command
                    .arg("run")
                    .arg("--detach")
                    .arg("--bundle")
                    .arg(bundle_dir.as_os_str())
                    .arg(id.as_str());
            }
            let log_path = bundle_dir.join("runtime.log");
            Self::run_detached_command("restore", command, &log_path)
        })();

        if let Err(err) = restore_res {
            self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
            let _ = fs::remove_dir_all(&bundle_dir);
            return Err(err);
        }

        self.sandboxes.insert(
            id.clone(),
            GVisorRecord {
                cpu_millicores,
                memory_mib: reserved_mem,
                allocated_gpus,
                bundle_dir,
                rootfs_dir,
                owns_bundle: true,
                nvproxy_enabled,
                active_execs: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        Ok(())
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        let mut command = self.command(record.nvproxy_enabled);
        command.arg("resume").arg(id.as_str());
        Self::run_command("resume", command).map(|_| ())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        let mut kill = self.command(record.nvproxy_enabled);
        kill.arg("kill").arg(id.as_str()).arg("KILL");
        let _ = kill.output();
        let mut delete = self.command(record.nvproxy_enabled);
        delete.arg("delete").arg("--force").arg(id.as_str());
        let delete_res = Self::run_command("delete", delete);
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            vfs_mgr.teardown_sandbox(id.as_str(), None);
        }
        self.release_resources(
            record.cpu_millicores,
            record.memory_mib,
            &record.allocated_gpus,
        );
        if record.owns_bundle {
            let _ = fs::remove_dir_all(&record.bundle_dir);
        }
        delete_res.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn oci_spec_encodes_sub_core_millicores_gpu_nvproxy_and_security_hardening() {
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut policy = SandboxPolicy {
            cpu_millicores: Some(250),
            gpu_count: 1,
            template_workdir: Some("/workspace".to_owned()),
            ..SandboxPolicy::default()
        };
        policy
            .template_env
            .insert("APP_MODE".to_owned(), "serverless".to_owned());

        let doc = build_oci_runtime_spec_json(
            "sb-gv-1",
            &spec,
            &policy,
            &["0".to_owned()],
            GVisorNetworkMode::None,
            256,
        );
        assert_eq!(doc["linux"]["resources"]["cpu"]["quota"], 25_000);
        assert_eq!(doc["linux"]["resources"]["cpu"]["period"], 100_000);
        assert_eq!(
            doc["linux"]["resources"]["memory"]["limit"],
            512 * 1024 * 1024
        );
        assert_eq!(doc["linux"]["resources"]["pids"]["limit"], 256);
        assert_eq!(doc["process"]["cwd"], "/workspace");
        assert_eq!(doc["process"]["noNewPrivileges"], true);
        let env_arr = doc["process"]["env"].as_array().expect("env array");
        assert!(env_arr.iter().any(|v| v == "NVIDIA_VISIBLE_DEVICES=0"));
        assert!(env_arr.iter().any(|v| v == "APP_MODE=serverless"));

        let args = build_runsc_base_args(
            Path::new("/var/lib/mabox/gvisor"),
            GVisorPlatform::Systrap,
            GVisorNetworkMode::None,
            true,
        );
        assert!(args.contains(&"--platform=systrap".to_owned()));
        assert!(args.contains(&"--network=none".to_owned()));
        assert!(args.contains(&"--nvproxy".to_owned()));
        assert!(args.contains(&"--nvproxy-docker=false".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn confined_rootfs_resolution_blocks_symlink_escape_and_allows_nested_paths() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("mabox-gvisor-confine");
        let rootfs = root.join("rootfs");
        let outside = root.join("outside-secret.txt");
        fs::create_dir_all(rootfs.join("workspace")).expect("mkdir workspace");
        fs::write(&outside, b"top-secret").expect("write outside");
        symlink(&outside, rootfs.join("workspace/escape")).expect("symlink escape");

        let ok = resolve_confined_rootfs_path(&rootfs, "/workspace/new/file.txt", true)
            .expect("valid nested write target");
        assert!(ok.ends_with("workspace/new/file.txt"));

        let err = resolve_confined_rootfs_path(&rootfs, "/workspace/escape", false)
            .expect_err("symlink escaping rootfs must fail closed");
        assert!(err.to_string().contains("escapes sandbox rootfs"));

        assert!(resolve_confined_rootfs_path(&rootfs, "relative/path", true).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_runsc_exercises_gpu_slots_sub_core_exec_fs_and_checkpoint_restore() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_dir("mabox-gvisor-mock");
        let mock_bin = root.join("mock-runsc.sh");
        let log_file = root.join("runsc.log");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> {}\nfor a in \"$@\"; do\n  case \"$a\" in\n    exec)\n      echo \"gvisor-exec-ok\"\n      exit 0\n      ;;\n  esac\ndone\nexit 0\n",
            log_file.display()
        );
        fs::write(&mock_bin, script).expect("write mock runsc");
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");
        fs::write(base_rootfs.join("etc/os-release"), b"NAME=MaboxLinux\n").expect("write");

        let mut cfg = GVisorRuntimeConfig::new(&mock_bin, &root, root.join("state"))
            .with_capacity(2, 2048)
            .with_gpus(1, vec!["gpu-0".to_owned()]);
        cfg.default_rootfs_dir = Some(base_rootfs);

        let mut rt = GVisorRuntime::new(cfg);
        let sb1 = SandboxId::new("sb-gv-gpu-1").expect("id");
        let sb2 = SandboxId::new("sb-gv-gpu-2").expect("id");
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            cpu_millicores: Some(500),
            gpu_count: 1,
            ..SandboxPolicy::default()
        };

        // 1) Launch first GPU sandbox -> consumes sole GPU slot.
        rt.launch_with_policy(&sb1, &spec, &gpu_policy)
            .expect("launch gpu sb1");
        assert_eq!(rt.available_gpus(), 0);

        // 2) Second GPU sandbox fails closed with GpuUnavailable!
        let gpu_err = rt
            .launch_with_policy(&sb2, &spec, &gpu_policy)
            .expect_err("second GPU sandbox must fail closed");
        assert!(matches!(gpu_err, GVisorRuntimeError::GpuUnavailable { .. }));

        // 3) Concurrent handle supports host-side fs read/write/stat/list/archive + runsc exec.
        let handle = rt.exec_handle(&sb1).expect("exec handle");
        let os_rel = handle.read_file("/etc/os-release", None).expect("read");
        assert_eq!(os_rel.data, b"NAME=MaboxLinux\n");
        handle
            .write_file(
                "/workspace/hello.txt",
                b"hi gvisor".to_vec(),
                Some(0o644),
                true,
            )
            .expect("write");
        let stat = handle.stat_path("/workspace/hello.txt").expect("stat");
        assert!(stat.exists && stat.is_file && stat.size_bytes == 9);
        let listing = handle.list_dir("/workspace").expect("list");
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].name, "hello.txt");

        let exec_res = handle
            .exec(&ExecRequest {
                request_id: 1,
                program: "/bin/echo".to_owned(),
                args: vec!["hi".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env: BTreeMap::new(),
                timeout_ms: Some(5_000),
            })
            .expect("exec");
        assert_eq!(exec_res.exit_code, 0);
        assert!(String::from_utf8_lossy(&exec_res.stdout).contains("gvisor-exec-ok"));

        // 4) Pause + snapshot + destroy releases GPU slot, then restore into sb2 succeeds!
        rt.pause(&sb1).expect("pause");
        let cp = CheckpointRef {
            id: "cp-1".to_owned(),
            source_sandbox: Some(sb1.as_str().to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        rt.snapshot(&sb1, &cp).expect("snapshot");
        rt.destroy(&sb1).expect("destroy");
        assert_eq!(rt.available_gpus(), 1);

        rt.restore_with_policy(&sb2, &cp, &gpu_policy)
            .expect("restore into sb2");
        assert_eq!(rt.available_gpus(), 0);
        let restored = rt
            .exec_handle(&sb2)
            .expect("handle sb2")
            .read_file("/workspace/hello.txt", None)
            .expect("read restored file");
        assert_eq!(restored.data, b"hi gvisor");

        rt.destroy(&sb2).expect("destroy sb2");
        assert_eq!(rt.available_gpus(), 1);

        let inv_log = fs::read_to_string(&log_file).expect("read log");
        assert!(inv_log.contains("--nvproxy"));
        assert!(inv_log.contains("checkpoint"));
        assert!(inv_log.contains("restore"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gvisor_oci_spec_injects_vfs_bind_mounts_and_sentry_guest_fuse_device() {
        let spec = SandboxSpec {
            image_ref: "alpine:3.20".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut policy = SandboxPolicy::default();
        policy
            .isolation
            .required_capabilities
            .push(RuntimeCapability::GuestFuse);

        let binds = vec![PreparedHostVfsBind {
            mount_name: "outputs".into(),
            host_dir: PathBuf::from("/var/lib/mabox/vfs/mnt/outputs"),
            guest_mount_path: "/mnt/outputs".into(),
            read_only: false,
        }];
        let oci = build_oci_runtime_spec_json_with_mounts(
            "sb-gv-vfs",
            &spec,
            &policy,
            &[],
            GVisorNetworkMode::None,
            256,
            &binds,
        );
        let mounts_arr = oci["mounts"].as_array().unwrap();
        assert!(mounts_arr.iter().any(|m| {
            m["destination"] == "/mnt/outputs"
                && m["source"] == "/var/lib/mabox/vfs/mnt/outputs"
                && m["options"].as_array().unwrap().iter().any(|o| o == "rw")
        }));
        let devs = oci["linux"]["devices"].as_array().unwrap();
        assert!(devs.iter().any(|d| d["path"] == "/dev/fuse"));
    }

    #[cfg(unix)]
    #[test]
    fn shared_gpu_allocator_prevents_cross_shard_double_allocation_and_releases_on_errors() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_dir("mabox-gvisor-shared-gpu");
        let mock_bin = root.join("mock-runsc.sh");
        // Fail on `delete` to verify destroy still releases GPUs & removes sandbox record.
        let script = "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"delete\" ]; then echo \"already gone\" >&2; exit 1; fi\ndone\nexit 0\n";
        fs::write(&mock_bin, script).expect("write mock runsc");
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(&base_rootfs).expect("mkdir rootfs");

        let shared_gpus = Arc::new(Mutex::new(BTreeSet::new()));
        let mut cfg = GVisorRuntimeConfig::new(&mock_bin, &root, root.join("state"))
            .with_capacity(4, 4096)
            .with_gpus(1, vec!["0".to_owned()])
            .with_shared_gpu_allocator(Arc::clone(&shared_gpus));
        cfg.default_rootfs_dir = Some(base_rootfs);

        let mut shard0 = GVisorRuntime::new(cfg.clone());
        let mut shard1 = GVisorRuntime::new(cfg);

        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        let sb0 = SandboxId::new("sb-shard-0").expect("id");
        let sb1 = SandboxId::new("sb-shard-1").expect("id");

        shard0
            .launch_with_policy(&sb0, &spec, &gpu_policy)
            .expect("shard0 gets GPU 0");
        assert_eq!(shard1.available_gpus(), 0);
        let err = shard1
            .launch_with_policy(&sb1, &spec, &gpu_policy)
            .expect_err("shard1 must not double-allocate GPU 0");
        assert!(matches!(err, GVisorRuntimeError::GpuUnavailable { .. }));

        // destroy fails on `runsc delete`, yet must still remove sb0 and free GPU 0!
        assert!(shard0.destroy(&sb0).is_err());
        assert!(!shard0.sandboxes.contains_key(&sb0));
        assert_eq!(shard0.available_gpus(), 1);
        assert_eq!(shard1.available_gpus(), 1);

        // restore_with_policy early error (missing rootfs.tar) must also release GPU 0!
        let cp_dir = shard1.checkpoint_dir("sb-shard-0", "cp-corrupt");
        fs::create_dir_all(&cp_dir).expect("mkdir cp");
        let meta = GVisorCheckpointMeta {
            source_sandbox: "sb-shard-0".to_owned(),
            checkpoint_id: "cp-corrupt".to_owned(),
            cpu_millicores: 1000,
            memory_mib: 512,
            gpu_count: 1,
            has_runsc_image: false,
            has_rootfs_archive: true,
        };
        fs::write(
            cp_dir.join("metadata.json"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .expect("write meta");
        let cp = CheckpointRef {
            id: "cp-corrupt".to_owned(),
            source_sandbox: Some("sb-shard-0".to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        assert!(shard1.restore_with_policy(&sb1, &cp, &gpu_policy).is_err());
        assert_eq!(shard1.available_gpus(), 1);
        assert_eq!(shard1.used_cpu_millicores, 0);
        assert_eq!(shard1.used_memory_mib, 0);

        let _ = fs::remove_dir_all(&root);
    }
}
