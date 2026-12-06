//! Production daemonless hardened Linux OCI container runtime (`CrunRuntime`,
//! `IsolationClass::Container`, ADR-014 §2.2B).
//!
//! Designed strictly for single-tenant trusted pools and BYOC internal
//! clusters with **zero Docker / Podman / containerd daemon**:
//!
//! - **Kernel hardening baseline**: independent `pid`/`ipc`/`uts`/`mount`/
//!   `network` (and optional `user`) namespaces, `noNewPrivileges: true`,
//!   `CAP_ALL` stripped, read-only rootfs (`readonly: true`) + isolated
//!   `tmpfs` `/tmp`, masked `/proc` & `/sys` sensitive paths, mandatory
//!   `cgroup v2` CPU (`cpu_millicores`) / memory / PID ceilings, and an
//!   embedded `seccomp-bpf` deny-list blocking high-risk kernel syscalls.
//! - **Fail-closed tenant admission**: cloud nodes MUST either pin a single
//!   `trusted_tenant_scope` or explicitly enable
//!   `allow_trusted_internal_cluster`; unauthorized tenants are rejected before
//!   spawning any container process.
//! - **Confined host FS**: [`CrunExecHandle`] reuses symlink-confined
//!   [`crate::resolve_confined_rootfs_path`] for `fs/*` RPCs without escaping
//!   the sandbox rootfs.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::{MountKind, SandboxPolicy};
use mabox_core::{RuntimeCapability, SandboxId, SandboxSpec, effective_cpu_millicores};
use mabox_storage::{LayerStore, StorageError, clone_file_cow};
use mabox_vfs::{PreparedHostVfsBind, SandboxVfsManager, VfsError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::gvisor::resolve_confined_rootfs_path;
use crate::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GuestArchiveStats, GuestDirEntry,
    GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat,
    RuntimeControl,
};

const CFS_PERIOD_US: u64 = 100_000;
const DEFAULT_PIDS_LIMIT: i64 = 512;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// High-risk Linux syscalls blocked by default via OCI `seccomp-bpf`
/// (`SCMP_ACT_ERRNO`, `EPERM = 1`) in [`build_hardened_crun_oci_spec_json`].
pub const DEFAULT_DENIED_SYSCALLS: &[&str] = &[
    "acct",
    "add_key",
    "bpf",
    "clock_settime",
    "delete_module",
    "finit_module",
    "init_module",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "mount",
    "open_by_handle_at",
    "perf_event_open",
    "pivot_root",
    "ptrace",
    "reboot",
    "request_key",
    "setns",
    "settimeofday",
    "swapoff",
    "swapon",
    "umount2",
    "unshare",
    "userfaultfd",
];

/// Observational probe of host daemonless `crun` + `cgroup v2` readiness.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CrunCapabilities {
    pub supported: bool,
    pub cgroup_v2: bool,
    pub crun_version: Option<String>,
    pub detail: Option<String>,
}

/// Probes whether `crun` and Linux `cgroup v2` are available on the current host.
#[must_use]
pub fn probe_crun_capabilities() -> CrunCapabilities {
    #[cfg(not(target_os = "linux"))]
    {
        CrunCapabilities {
            supported: false,
            cgroup_v2: false,
            crun_version: None,
            detail: Some("daemonless crun container runtime requires Linux".to_owned()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
        let output = Command::new("crun")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let first_line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or("crun")
                    .trim()
                    .to_owned();
                CrunCapabilities {
                    supported: true,
                    cgroup_v2,
                    crun_version: Some(first_line),
                    detail: Some(if cgroup_v2 {
                        "daemonless crun + cgroup v2 ready".to_owned()
                    } else {
                        "crun found, but cgroup v2 controllers are not mounted".to_owned()
                    }),
                }
            }
            _ => CrunCapabilities {
                supported: false,
                cgroup_v2,
                crun_version: None,
                detail: Some("crun binary not found in PATH".to_owned()),
            },
        }
    }
}

/// Configuration for [`CrunRuntime`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct CrunRuntimeConfig {
    /// Path to `crun` executable (defaults to `"crun"`).
    pub crun_bin: PathBuf,
    /// Per-sandbox bundle & state working directory.
    pub work_dir: PathBuf,
    /// Default extracted Linux rootfs directory cloned `CoW` for each sandbox.
    pub default_rootfs_dir: PathBuf,
    /// Mount sandbox rootfs read-only with writable `/tmp` & `/workspace` (default `true`).
    pub read_only_rootfs: bool,
    /// Enforce default `seccomp-bpf` syscall deny-list (default `true`).
    pub enable_seccomp: bool,
    /// Enable isolated `user` namespace mapping (default `true`).
    pub enable_user_namespace: bool,
    /// Hard `cgroup v2` PIDs limit per container (default `512`).
    pub pids_limit: i64,
    /// Optional single-tenant exclusive lock (`Some("acme")` rejects all other tenants).
    pub trusted_tenant_scope: Option<String>,
    /// Explicitly authorizes cross-tenant trusted internal clusters (ADR-014).
    pub allow_trusted_internal_cluster: bool,
    /// Local development mode relaxes the cloud single-tenant scope lock.
    pub local_dev: bool,
    /// Explicitly permits guest-side `/dev/fuse` inside isolated single-tenant
    /// `user` namespaces (`MABOX_CRUN_ALLOW_USERNS_FUSE=true`; default `false`
    /// fail-closed, ADR-015 §5.2).
    pub allow_userns_fuse: bool,
    /// Optional host-managed VFS manager for zero-credential `ObjectStore` mounts.
    pub vfs_manager: Option<Arc<SandboxVfsManager>>,
    /// Unified CAS `LayerStore`.
    pub storage: LayerStore,
}

impl CrunRuntimeConfig {
    /// Creates a hardened default [`CrunRuntimeConfig`] rooted at `work_dir`.
    #[must_use]
    pub fn new(work_dir: impl Into<PathBuf>, default_rootfs_dir: impl Into<PathBuf>) -> Self {
        let work_dir = work_dir.into();
        let storage = LayerStore::new(work_dir.join("cas"));
        Self {
            crun_bin: PathBuf::from("crun"),
            work_dir,
            default_rootfs_dir: default_rootfs_dir.into(),
            read_only_rootfs: true,
            enable_seccomp: true,
            enable_user_namespace: true,
            pids_limit: DEFAULT_PIDS_LIMIT,
            trusted_tenant_scope: None,
            allow_trusted_internal_cluster: false,
            local_dev: false,
            allow_userns_fuse: false,
            vfs_manager: None,
            storage,
        }
    }

    /// Opts a trusted single-tenant `crun` node into isolated `userns` `/dev/fuse`
    /// (`RuntimeCapability::GuestFuse`, ADR-015 §5.2).
    #[must_use]
    pub const fn with_allow_userns_fuse(mut self, enabled: bool) -> Self {
        self.allow_userns_fuse = enabled;
        self
    }

    /// Attaches a node-wide [`SandboxVfsManager`] for host-managed VFS bind mounts.
    #[must_use]
    pub fn with_vfs_manager(mut self, manager: Arc<SandboxVfsManager>) -> Self {
        self.vfs_manager = Some(manager);
        self
    }

    /// Returns `true` when this `crun` node is authorized to expose isolated
    /// `userns` `/dev/fuse` (`RuntimeCapability::GuestFuse`).
    #[must_use]
    pub const fn permits_userns_guest_fuse(&self) -> bool {
        self.allow_userns_fuse
            && self.enable_user_namespace
            && (self.trusted_tenant_scope.is_some() || self.local_dev)
    }

    /// Pins this node's `crun` runtime exclusively to a single `tenant`.
    #[must_use]
    pub fn with_trusted_tenant_scope(mut self, tenant: impl Into<String>) -> Self {
        self.trusted_tenant_scope = Some(tenant.into());
        self
    }

    /// Explicitly marks this cluster as a trusted single-organization internal cluster.
    #[must_use]
    pub const fn with_trusted_internal_cluster(mut self, enabled: bool) -> Self {
        self.allow_trusted_internal_cluster = enabled;
        self
    }

    /// Overrides the `crun` binary path (used for custom installs or mock tests).
    #[must_use]
    pub fn with_crun_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.crun_bin = bin.into();
        self
    }
}

/// Errors produced by [`CrunRuntime`].
#[derive(Debug)]
pub enum CrunRuntimeError {
    TenantScopeDenied(String),
    Config(String),
    Io(io::Error),
    Storage(StorageError),
    CommandFailed {
        subcommand: String,
        exit_code: Option<i32>,
        stderr: String,
    },
    SandboxNotFound(String),
    SandboxAlreadyExists(String),
    UnsupportedOperation(String),
}

impl fmt::Display for CrunRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TenantScopeDenied(msg) => write!(formatter, "crun tenant scope denied: {msg}"),
            Self::Config(msg) => write!(formatter, "crun config error: {msg}"),
            Self::Io(err) => write!(formatter, "crun I/O error: {err}"),
            Self::Storage(err) => write!(formatter, "crun storage error: {err}"),
            Self::CommandFailed {
                subcommand,
                exit_code,
                stderr,
            } => write!(
                formatter,
                "crun {subcommand} failed (exit {exit_code:?}): {}",
                stderr.trim()
            ),
            Self::SandboxNotFound(id) => write!(formatter, "crun sandbox {id:?} not found"),
            Self::SandboxAlreadyExists(id) => {
                write!(formatter, "crun sandbox {id:?} already exists")
            }
            Self::UnsupportedOperation(msg) => write!(formatter, "crun unsupported: {msg}"),
        }
    }
}

impl std::error::Error for CrunRuntimeError {}

impl From<io::Error> for CrunRuntimeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<StorageError> for CrunRuntimeError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

/// Builds a hardened OCI Runtime Spec v1.0.2 `config.json` tailored for
/// daemonless `crun` with `cgroup v2`, dropped `CAP_ALL`, `noNewPrivileges`,
/// read-only rootfs, masked kernel paths, and `seccomp-bpf` syscall filtering.
#[must_use]
pub fn build_hardened_crun_oci_spec_json(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    cfg: &CrunRuntimeConfig,
    workspace_host_dir: Option<&Path>,
) -> Value {
    build_hardened_crun_oci_spec_json_with_mounts(
        sandbox_id,
        spec,
        policy,
        cfg,
        workspace_host_dir,
        &[],
    )
}

/// Builds a hardened OCI Runtime Spec v1.0.2 `config.json` for `crun` including
/// host-managed VFS bind mounts (`nosuid,nodev,rslave`) and optional trusted
/// single-tenant `userns` `/dev/fuse` exposure (ADR-015 §5).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_hardened_crun_oci_spec_json_with_mounts(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    cfg: &CrunRuntimeConfig,
    workspace_host_dir: Option<&Path>,
    extra_vfs_binds: &[PreparedHostVfsBind],
) -> Value {
    let millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
    let cpu_quota = u64::from(millicores).saturating_mul(100);
    let mem_bytes = u64::from(spec.memory_mib).saturating_mul(1024 * 1024);

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    env_map.insert(
        "PATH".to_owned(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    );
    env_map.insert("MABOX_SANDBOX_ID".to_owned(), sandbox_id.to_owned());
    env_map.insert("MABOX_ISOLATION_CLASS".to_owned(), "container".to_owned());
    for (k, v) in &policy.template_env {
        env_map.insert(k.clone(), v.clone());
    }
    // Zero-trust: inject ONLY secret placeholders (real secret values remain in mabox-proxy).
    for secret in &policy.secrets {
        env_map.insert(secret.env_name.clone(), secret.placeholder.clone());
    }
    let env_vec: Vec<String> = env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    let cwd = policy
        .template_workdir
        .clone()
        .unwrap_or_else(|| "/workspace".to_owned());

    let mut mounts = vec![
        json!({
            "destination": "/proc",
            "type": "proc",
            "source": "proc",
            "options": ["nosuid", "noexec", "nodev"]
        }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/tmp",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "noexec", "mode=1777", "size=262144k"]
        }),
    ];
    if let Some(ws_dir) = workspace_host_dir {
        mounts.push(json!({
            "destination": "/workspace",
            "type": "bind",
            "source": ws_dir.display().to_string(),
            "options": ["rbind", "rw", "nosuid", "nodev"]
        }));
    }
    for vfs_bind in extra_vfs_binds {
        let rw_flag = if vfs_bind.read_only { "ro" } else { "rw" };
        mounts.push(json!({
            "destination": vfs_bind.guest_mount_path,
            "type": "bind",
            "source": vfs_bind.host_dir.display().to_string(),
            "options": ["rbind", rw_flag, "nosuid", "nodev", "rslave"]
        }));
    }

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
        json!({ "type": "network" }),
    ];
    if cfg.enable_user_namespace {
        namespaces.push(json!({ "type": "user" }));
    }

    let mut linux = json!({
        "namespaces": namespaces,
        "resources": {
            "cpu": {
                "quota": cpu_quota,
                "period": CFS_PERIOD_US
            },
            "memory": {
                "limit": mem_bytes
            },
            "pids": {
                "limit": cfg.pids_limit.max(32)
            }
        },
        "maskedPaths": [
            "/proc/acpi",
            "/proc/asound",
            "/proc/kcore",
            "/proc/keys",
            "/proc/latency_stats",
            "/proc/timer_list",
            "/proc/timer_stats",
            "/proc/sched_debug",
            "/sys/firmware",
            "/proc/scsi"
        ],
        "readonlyPaths": [
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ]
    });

    let grant_userns_fuse = cfg.permits_userns_guest_fuse()
        && policy
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::GuestFuse);
    if grant_userns_fuse {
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

    if cfg.enable_seccomp {
        let denied: Vec<&str> = if grant_userns_fuse {
            DEFAULT_DENIED_SYSCALLS
                .iter()
                .copied()
                .filter(|&sc| sc != "mount" && sc != "umount2")
                .collect()
        } else {
            DEFAULT_DENIED_SYSCALLS.to_vec()
        };
        linux["seccomp"] = json!({
            "defaultAction": "SCMP_ACT_ALLOW",
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
            "syscalls": [
                {
                    "names": denied,
                    "action": "SCMP_ACT_ERRNO",
                    "errnoRet": 1
                }
            ]
        });
    }

    json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 60; done"],
            "env": env_vec,
            "cwd": cwd,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
                "ambient": []
            },
            "rlimits": [
                { "type": "RLIMIT_NOFILE", "hard": 4096, "soft": 4096 }
            ]
        },
        "root": {
            "path": "rootfs",
            "readonly": cfg.read_only_rootfs
        },
        "hostname": sandbox_id,
        "mounts": mounts,
        "linux": linux
    })
}

#[derive(Clone, Debug)]
struct CrunSandboxEntry {
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    paused: bool,
    started_unix_ms: u64,
}

/// Lock-free concurrent handle for exec and confined host-side FS RPCs on one
/// running [`CrunRuntime`] sandbox.
#[derive(Clone, Debug)]
pub struct CrunExecHandle {
    sandbox_id: String,
    crun_bin: PathBuf,
    state_root: PathBuf,
    rootfs_dir: PathBuf,
    vfs_manager: Option<Arc<SandboxVfsManager>>,
}

impl CrunExecHandle {
    /// Executes one command inside the container via `crun exec`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on process spawn error.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, CrunRuntimeError> {
        let mut cmd = Command::new(&self.crun_bin);
        cmd.arg("--root").arg(&self.state_root).arg("exec");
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
        let output: Output = cmd.output()?;
        Ok(GuestExecResult {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.status.code().unwrap_or(1),
        })
    }

    /// Executes one command inside the container via `crun exec`, streaming
    /// captured stdout/stderr chunks to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on process spawn error.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        _exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, CrunRuntimeError> {
        let res = self.exec(request)?;
        if !res.stdout.is_empty() {
            on_chunk(GuestOutputStream::Stdout, &res.stdout);
        }
        if !res.stderr.is_empty() {
            on_chunk(GuestOutputStream::Stderr, &res.stderr);
        }
        Ok(res)
    }

    /// Sends a POSIX signal to the container process via `crun kill`.
    ///
    /// # Errors
    ///
    /// Never fails hard if the process already exited; returns delivery status.
    pub fn signal_exec(
        &self,
        _target_request_id: Option<u64>,
        _exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, CrunRuntimeError> {
        let sig_name = match signal {
            ExecSignal::Interrupt => "SIGINT",
            ExecSignal::Terminate => "SIGTERM",
            ExecSignal::Kill => "SIGKILL",
            ExecSignal::Hangup => "SIGHUP",
            ExecSignal::Quit => "SIGQUIT",
            ExecSignal::Usr1 => "SIGUSR1",
            ExecSignal::Usr2 => "SIGUSR2",
        };
        let delivered = Command::new(&self.crun_bin)
            .arg("--root")
            .arg(&self.state_root)
            .arg("kill")
            .arg(&self.sandbox_id)
            .arg(sig_name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        Ok(GuestExecSignalResult {
            delivered,
            pid: None,
        })
    }

    /// Lists active processes currently tracked for this `crun` sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] only on unexpected probe failures.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, CrunRuntimeError> {
        Ok(Vec::new())
    }

    /// Reads a file inside the container rootfs with strict symlink confinement.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn read_file(
        &self,
        guest_path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
        {
            let (data, truncated) = engine
                .direct_read_file(&rel_path, max_bytes)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
            return Ok(GuestFileData { data, truncated });
        }
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        let mut bytes = fs::read(&resolved)?;
        let limit = usize::try_from(max_bytes.unwrap_or(512 * 1024)).unwrap_or(512 * 1024);
        let truncated = bytes.len() > limit;
        if truncated {
            bytes.truncate(limit);
        }
        Ok(GuestFileData {
            data: bytes,
            truncated,
        })
    }

    /// Writes a file inside the container rootfs with strict symlink confinement.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn write_file(
        &self,
        guest_path: &str,
        data: &[u8],
        create_parents: bool,
    ) -> Result<u64, CrunRuntimeError> {
        self.write_file_with_mode(guest_path, data, None, create_parents)
    }

    /// Writes a file with optional POSIX permissions inside the confined rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn write_file_with_mode(
        &self,
        guest_path: &str,
        data: &[u8],
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
        {
            return engine
                .direct_write_file(&rel_path, data, create_parents)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()));
        }
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, create_parents)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        if create_parents && let Some(parent) = resolved.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&resolved, data)?;
        #[cfg(unix)]
        if let Some(raw_mode) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&resolved, fs::Permissions::from_mode(raw_mode & 0o7777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(u64::try_from(data.len()).unwrap_or(u64::MAX))
    }

    /// Queries metadata for a path inside the container rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal error.
    pub fn stat_path(&self, guest_path: &str) -> Result<GuestPathStat, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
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
                Err(err) => Err(CrunRuntimeError::Config(err.to_string())),
            };
        }
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        match fs::symlink_metadata(&resolved) {
            Ok(meta) => Ok(GuestPathStat {
                exists: true,
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                size_bytes: meta.len(),
                mode: host_meta_mode(&meta),
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(GuestPathStat::default()),
            Err(err) => Err(CrunRuntimeError::Io(err)),
        }
    }

    /// Lists entries in a directory inside the container rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn list_dir(&self, guest_path: &str) -> Result<Vec<GuestDirEntry>, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
        {
            let entries = engine
                .readdir_by_path(&rel_path)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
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
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        let mut entries = Vec::new();
        for item in fs::read_dir(&resolved)? {
            let item = item?;
            let meta = fs::symlink_metadata(item.path())?;
            entries.push(GuestDirEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                size_bytes: meta.len(),
                mode: host_meta_mode(&meta),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Streams a `tar` archive of a sandbox path to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal, size cap, or I/O error.
    pub fn archive_download(
        &self,
        guest_path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, CrunRuntimeError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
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
                entries = append_crun_dir_to_tar(&mut builder, &host_path, Path::new(""))?;
            }
            builder.finish()?;
        }
        let total_bytes = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if total_bytes > limit {
            return Err(CrunRuntimeError::Config(format!(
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

    /// Streams a `tar` archive upload into `dest_dir` with zip-slip protection.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on zip-slip path traversal or extraction failure.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, CrunRuntimeError> {
        let host_dest = resolve_confined_rootfs_path(&self.rootfs_dir, dest_dir, create_parents)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        if !host_dest.exists() {
            if create_parents {
                fs::create_dir_all(&host_dest)?;
            } else {
                return Err(CrunRuntimeError::Config(format!(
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
            return Err(CrunRuntimeError::Config(format!(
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
                return Err(CrunRuntimeError::Config(format!(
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
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                fs::write(&target, &data)?;
            }
            entries = entries.saturating_add(1);
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries,
        })
    }
}

/// Production daemonless hardened Linux OCI container runtime (`crun`).
#[derive(Debug)]
pub struct CrunRuntime {
    config: CrunRuntimeConfig,
    state_root: PathBuf,
    sandboxes: Arc<Mutex<HashMap<String, CrunSandboxEntry>>>,
}

impl CrunRuntime {
    /// Creates a new [`CrunRuntime`], initializing its bundle and `crun` state directories.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Io`] if working directories cannot be created.
    pub fn new(config: CrunRuntimeConfig) -> Result<Self, CrunRuntimeError> {
        let state_root = config.work_dir.join("crun-state");
        fs::create_dir_all(config.work_dir.join("bundles"))?;
        fs::create_dir_all(&state_root)?;
        Ok(Self {
            config,
            state_root,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Enforces ADR-014 fail-closed container tenant admission before starting a sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::TenantScopeDenied`] if `tenant` is not
    /// authorized for this `Container` node.
    pub fn authorize_tenant(&self, tenant: Option<&str>) -> Result<(), CrunRuntimeError> {
        if let Some(scope) = self.config.trusted_tenant_scope.as_deref() {
            return match tenant {
                Some(t) if t == scope => Ok(()),
                other => Err(CrunRuntimeError::TenantScopeDenied(format!(
                    "node is locked to trusted_tenant_scope={scope:?}, rejected tenant {other:?}"
                ))),
            };
        }
        if self.config.allow_trusted_internal_cluster || self.config.local_dev {
            return Ok(());
        }
        Err(CrunRuntimeError::TenantScopeDenied(
            "cloud Container node requires either trusted_tenant_scope or allow_trusted_internal_cluster=true"
                .to_owned(),
        ))
    }

    /// Returns the host-side `rootfs/` directory for a tracked sandbox, if any.
    #[must_use]
    pub fn sandbox_rootfs_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(id.as_str()).map(|entry| entry.rootfs_dir.clone())
    }

    /// Returns a lock-free [`CrunExecHandle`] for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::SandboxNotFound`] if `id` is not running.
    pub fn exec_handle(&self, id: &SandboxId) -> Result<CrunExecHandle, CrunRuntimeError> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .get(id.as_str())
            .ok_or_else(|| CrunRuntimeError::SandboxNotFound(id.as_str().to_owned()))?;
        Ok(CrunExecHandle {
            sandbox_id: id.as_str().to_owned(),
            crun_bin: self.config.crun_bin.clone(),
            state_root: self.state_root.clone(),
            rootfs_dir: entry.rootfs_dir.clone(),
            vfs_manager: self.config.vfs_manager.clone(),
        })
    }

    /// Returns the shared CAS [`LayerStore`] configured for this runtime.
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Cleans up orphaned bundle directories left by a prior crashed node agent.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Io`] if scanning the bundle directory fails.
    pub fn cleanup_orphaned_sandboxes(&self) -> Result<usize, CrunRuntimeError> {
        let bundles_dir = self.config.work_dir.join("bundles");
        if !bundles_dir.is_dir() {
            return Ok(0);
        }
        let active: std::collections::HashSet<String> = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut cleaned = 0_usize;
        for item in fs::read_dir(&bundles_dir)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            if active.contains(&name) {
                continue;
            }
            let _ = self.run_crun("delete", &["--force".to_owned(), name]);
            if fs::remove_dir_all(item.path()).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
        }
        Ok(cleaned)
    }

    /// Returns the UNIX epoch timestamp (ms) when `id` started, if tracked.
    #[must_use]
    pub fn started_unix_ms(&self, id: &SandboxId) -> Option<u64> {
        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id.as_str())
            .map(|entry| entry.started_unix_ms)
    }

    fn run_crun_detached(
        &self,
        subcommand: &str,
        args: &[String],
        log_path: &Path,
    ) -> Result<(), CrunRuntimeError> {
        let log_out = fs::File::create(log_path)?;
        let log_err = log_out.try_clone()?;
        let status = Command::new(&self.config.crun_bin)
            .arg("--root")
            .arg(&self.state_root)
            .arg(subcommand)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .status()?;
        if !status.success() {
            let stderr = fs::read_to_string(log_path).unwrap_or_default();
            return Err(CrunRuntimeError::CommandFailed {
                subcommand: subcommand.to_owned(),
                exit_code: status.code(),
                stderr: stderr.trim().to_owned(),
            });
        }
        Ok(())
    }

    fn run_crun(&self, subcommand: &str, args: &[String]) -> Result<Output, CrunRuntimeError> {
        let out = Command::new(&self.config.crun_bin)
            .arg("--root")
            .arg(&self.state_root)
            .arg(subcommand)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !out.status.success() {
            return Err(CrunRuntimeError::CommandFailed {
                subcommand: subcommand.to_owned(),
                exit_code: out.status.code(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(out)
    }
}

impl RuntimeControl for CrunRuntime {
    type Error = CrunRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    #[allow(clippy::too_many_lines)]
    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let tenant = policy.labels.get("mabox.tenant").map(String::as_str);
        self.authorize_tenant(tenant)?;

        if policy
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::GuestFuse)
            && !self.config.permits_userns_guest_fuse()
        {
            return Err(CrunRuntimeError::UnsupportedOperation(
                "multi-tenant L1 crun denies GuestFuse by default (fail-closed); auto-upgrade to L2 gVisor or L3 MicroVM, or enable MABOX_CRUN_ALLOW_USERNS_FUSE=true on a single-tenant node"
                    .to_owned(),
            ));
        }

        let id_str = id.as_str().to_owned();
        {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(&id_str) {
                return Err(CrunRuntimeError::SandboxAlreadyExists(id_str));
            }
        }

        let bundle_dir = self.config.work_dir.join("bundles").join(&id_str);
        let rootfs_dir = bundle_dir.join("rootfs");
        if bundle_dir.exists() {
            let _ = fs::remove_dir_all(&bundle_dir);
        }
        fs::create_dir_all(&rootfs_dir)?;

        let source_rootfs = resolve_source_rootfs(&self.config.default_rootfs_dir, &spec.image_ref);
        if source_rootfs.is_dir() {
            clone_tree_cow(&source_rootfs, &rootfs_dir)?;
        }
        // Keep `/workspace` inside `rootfs_dir` and bind-mount it RW over the RO rootfs
        // so host-side confined FS RPCs and in-container `/workspace` share the exact directory.
        let workspace_dir = rootfs_dir.join("workspace");
        fs::create_dir_all(&workspace_dir)?;

        let mut extra_vfs_binds = Vec::new();
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            let tenant_id = tenant.unwrap_or("default");
            let empty_secrets = HashMap::new();
            for mount in &policy.mounts {
                if matches!(
                    mount.kind,
                    MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs
                ) {
                    match vfs_mgr.attach_mount_spec(
                        &id_str,
                        tenant_id,
                        1,
                        mount,
                        &empty_secrets,
                        cfg!(target_os = "linux"),
                    ) {
                        Ok(Some(bind)) => extra_vfs_binds.push(bind),
                        Ok(None) => {}
                        Err(err) => {
                            vfs_mgr.teardown_sandbox(&id_str, None);
                            return Err(CrunRuntimeError::Config(format!(
                                "failed to attach VFS mount {:?}: {err}",
                                mount.name
                            )));
                        }
                    }
                }
            }
        }

        let oci_spec = build_hardened_crun_oci_spec_json_with_mounts(
            &id_str,
            spec,
            policy,
            &self.config,
            Some(&workspace_dir),
            &extra_vfs_binds,
        );
        let config_path = bundle_dir.join("config.json");
        let launch_res: Result<(), CrunRuntimeError> = (|| {
            let encoded = serde_json::to_vec_pretty(&oci_spec)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
            fs::write(&config_path, encoded)?;
            self.run_crun_detached(
                "run",
                &[
                    "-d".to_owned(),
                    "--bundle".to_owned(),
                    bundle_dir.display().to_string(),
                    id_str.clone(),
                ],
                &bundle_dir.join("runtime.log"),
            )
        })();
        if let Err(err) = launch_res {
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(&id_str, None);
            }
            let _ = fs::remove_dir_all(&bundle_dir);
            return Err(err);
        }

        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id_str,
                CrunSandboxEntry {
                    bundle_dir,
                    rootfs_dir,
                    paused: false,
                    started_unix_ms,
                },
            );
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        self.exec_handle(id)?.exec(request)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let id_str = id.as_str();
        self.run_crun("pause", &[id_str.to_owned()])?;
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id_str)
        {
            entry.paused = true;
        }
        Ok(())
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let id_str = id.as_str();
        self.run_crun("resume", &[id_str.to_owned()])?;
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id_str)
        {
            entry.paused = false;
        }
        Ok(())
    }

    fn snapshot(
        &mut self,
        _id: &SandboxId,
        _checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        Err(CrunRuntimeError::UnsupportedOperation(
            "crun Container runtime does not advertise MemoryCheckpoint; use MicroVm or UserKernel"
                .to_owned(),
        ))
    }

    fn restore(&mut self, _id: &SandboxId, _checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        Err(CrunRuntimeError::UnsupportedOperation(
            "crun Container runtime does not support MemoryCheckpoint restore".to_owned(),
        ))
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let id_str = id.as_str();
        let entry = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id_str)
            .ok_or_else(|| CrunRuntimeError::SandboxNotFound(id_str.to_owned()))?;
        let _ = self.run_crun("kill", &[id_str.to_owned(), "SIGTERM".to_owned()]);
        let _ = self.run_crun("delete", &["--force".to_owned(), id_str.to_owned()]);
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            vfs_mgr.teardown_sandbox(id_str, None);
        }
        let _ = fs::remove_dir_all(&entry.bundle_dir);
        Ok(())
    }
}

fn resolve_source_rootfs(default_rootfs_dir: &Path, image_ref: &str) -> PathBuf {
    let candidate = Path::new(image_ref);
    if candidate.is_absolute() && candidate.is_dir() {
        candidate.to_path_buf()
    } else {
        default_rootfs_dir.to_path_buf()
    }
}

fn clone_tree_cow(src: &Path, dst: &Path) -> Result<(), CrunRuntimeError> {
    fs::create_dir_all(dst)?;
    let src_dir_meta = fs::symlink_metadata(src)?;
    for item in fs::read_dir(src)? {
        let item = item?;
        let src_path = item.path();
        let dst_path = dst.join(item.file_name());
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

#[cfg(unix)]
fn host_meta_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    meta.mode()
}

#[cfg(not(unix))]
fn host_meta_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

fn append_crun_dir_to_tar<W: io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    rel_prefix: &Path,
) -> Result<u64, CrunRuntimeError> {
    let mut entries = 0_u64;
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let rel = rel_prefix.join(item.file_name());
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            builder.append_dir(&rel, &path)?;
            entries = entries.saturating_add(1);
            entries = entries.saturating_add(append_crun_dir_to_tar(builder, &path, &rel)?);
        } else if meta.is_file() {
            builder.append_path_with_name(&path, &rel)?;
            entries = entries.saturating_add(1);
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::SecretBinding;
    use std::time::Duration;

    fn unique_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mabox-crun-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn sample_spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "oci://example/service:v1".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        }
    }

    #[test]
    fn builds_hardened_oci_spec_with_cgroup_v2_seccomp_dropped_caps_and_readonly_rootfs() {
        let dir = unique_dir("spec");
        let cfg = CrunRuntimeConfig::new(&dir, dir.join("base")).with_trusted_tenant_scope("acme");
        let mut policy = SandboxPolicy {
            cpu_millicores: Some(250),
            ..SandboxPolicy::default()
        };
        policy.secrets.push(SecretBinding {
            env_name: "OPENAI_API_KEY".to_owned(),
            placeholder: "mabox_secret_placeholder_1".to_owned(),
            secret_ref: "vault://openai".to_owned(),
            allowed_hosts: vec!["api.openai.com".to_owned()],
        });

        let spec_json = build_hardened_crun_oci_spec_json(
            "sb-crun-1",
            &sample_spec(),
            &policy,
            &cfg,
            Some(&dir.join("ws")),
        );

        assert_eq!(spec_json["root"]["readonly"], true);
        assert_eq!(spec_json["process"]["noNewPrivileges"], true);
        assert_eq!(
            spec_json["process"]["capabilities"]["bounding"]
                .as_array()
                .expect("caps")
                .len(),
            0
        );
        // 250 millicores -> 25_000 / 100_000 CFS quota.
        assert_eq!(spec_json["linux"]["resources"]["cpu"]["quota"], 25_000);
        assert_eq!(spec_json["linux"]["resources"]["cpu"]["period"], 100_000);
        assert_eq!(
            spec_json["linux"]["resources"]["memory"]["limit"],
            256_u64 * 1024 * 1024
        );
        assert_eq!(
            spec_json["linux"]["seccomp"]["syscalls"][0]["action"],
            "SCMP_ACT_ERRNO"
        );
        let denied = spec_json["linux"]["seccomp"]["syscalls"][0]["names"]
            .as_array()
            .expect("denied syscalls");
        assert!(denied.iter().any(|v| v == "kexec_load"));
        assert!(denied.iter().any(|v| v == "ptrace"));
        assert!(denied.iter().any(|v| v == "bpf"));
        // Placeholder secret injected, never real secret value.
        let envs = spec_json["process"]["env"].as_array().expect("envs");
        assert!(
            envs.iter()
                .any(|v| v == "OPENAI_API_KEY=mabox_secret_placeholder_1")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn enforces_trusted_tenant_scope_and_runs_mock_crun_lifecycle_and_confined_fs() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = unique_dir("lifecycle");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");
        fs::write(base_rootfs.join("etc/hostname"), b"crun-box\n").expect("write hostname");

        let mock_crun = dir.join("mock-crun.sh");
        fs::write(
            &mock_crun,
            "#!/bin/sh\n\
             while [ \"$#\" -gt 0 ]; do\n\
               case \"$1\" in\n\
                 --root) shift 2 ;;\n\
                 run|pause|resume|kill|delete) exit 0 ;;\n\
                 exec)\n\
                   shift\n\
                   while [ \"$#\" -gt 0 ]; do\n\
                     case \"$1\" in\n\
                       --cwd|--env) shift 2 ;;\n\
                       *) shift; break ;;\n\
                     esac\n\
                   done\n\
                   printf 'mock-crun-exec:%s' \"$*\"\n\
                   exit 0 ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             exit 0\n",
        )
        .expect("write mock crun");
        fs::set_permissions(&mock_crun, fs::Permissions::from_mode(0o755)).expect("chmod");

        // 1. Default cloud config without tenant scope or trusted cluster flag MUST fail closed.
        let locked_cfg =
            CrunRuntimeConfig::new(dir.join("locked"), &base_rootfs).with_crun_bin(&mock_crun);
        let mut locked_rt = CrunRuntime::new(locked_cfg).expect("new locked");
        assert!(matches!(
            locked_rt.launch(&SandboxId::new("sb-0").expect("id"), &sample_spec()),
            Err(CrunRuntimeError::TenantScopeDenied(_))
        ));

        // 2. Tenant-scoped node rejects "mallory" and admits "acme".
        let scoped_cfg = CrunRuntimeConfig::new(dir.join("scoped"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme");
        let mut rt = CrunRuntime::new(scoped_cfg).expect("new scoped");

        let mut mallory_policy = SandboxPolicy::default();
        mallory_policy
            .labels
            .insert("mabox.tenant".to_owned(), "mallory".to_owned());
        assert!(matches!(
            rt.launch_with_policy(
                &SandboxId::new("sb-bad").expect("id"),
                &sample_spec(),
                &mallory_policy
            ),
            Err(CrunRuntimeError::TenantScopeDenied(_))
        ));

        let mut acme_policy = SandboxPolicy::default();
        acme_policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let sb_id = SandboxId::new("sb-acme-1").expect("id");
        rt.launch_with_policy(&sb_id, &sample_spec(), &acme_policy)
            .expect("launch acme");

        let res = rt
            .exec(
                &sb_id,
                &ExecRequest {
                    request_id: 1,
                    program: "echo".to_owned(),
                    args: vec!["hello".to_owned()],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
            )
            .expect("exec");
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&res.stdout),
            "mock-crun-exec:echo hello"
        );

        let handle = rt.exec_handle(&sb_id).expect("handle");
        assert_eq!(
            handle.read_file("/etc/hostname", None).expect("read").data,
            b"crun-box\n"
        );
        handle
            .write_file("/app/out.txt", b"ok", true)
            .expect("write");
        assert!(handle.stat_path("/app/out.txt").expect("stat").exists);
        assert!(handle.read_file("/../../etc/passwd", None).is_err());

        rt.pause(&sb_id).expect("pause");
        rt.resume(&sb_id).expect("resume");
        assert!(matches!(
            rt.snapshot(
                &sb_id,
                &CheckpointRef {
                    id: "cp-1".to_owned(),
                    source_sandbox: None,
                    local_only: false,
                    eager_handoff: false,
                }
            ),
            Err(CrunRuntimeError::UnsupportedOperation(_))
        ));
        rt.destroy(&sb_id).expect("destroy");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crun_oci_spec_binds_vfs_mounts_and_gates_guest_fuse_fail_closed() {
        let dir = std::env::temp_dir().join(format!("crun-vfs-spec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let spec = SandboxSpec {
            image_ref: "alpine:3.20".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };

        let mut policy = SandboxPolicy::default();
        policy
            .isolation
            .required_capabilities
            .push(RuntimeCapability::GuestFuse);

        let binds = vec![PreparedHostVfsBind {
            mount_name: "inputs".into(),
            host_dir: PathBuf::from("/var/lib/mabox/vfs/mnt/inputs"),
            guest_mount_path: "/mnt/inputs".into(),
            read_only: true,
        }];

        // 1) Default/multi-tenant crun denies GuestFuse (no /dev/fuse, mount still blocked in seccomp).
        let default_cfg = CrunRuntimeConfig::new(&dir, &rootfs);
        assert!(!default_cfg.permits_userns_guest_fuse());
        let default_oci = build_hardened_crun_oci_spec_json_with_mounts(
            "sb-crun-1",
            &spec,
            &policy,
            &default_cfg,
            None,
            &binds,
        );
        assert!(default_oci["linux"]["devices"].is_null());
        let mounts_arr = default_oci["mounts"].as_array().unwrap();
        assert!(mounts_arr.iter().any(|m| {
            m["destination"] == "/mnt/inputs"
                && m["source"] == "/var/lib/mabox/vfs/mnt/inputs"
                && m["options"].as_array().unwrap().iter().any(|o| o == "ro")
        }));

        // 2) Trusted single-tenant crun with allow_userns_fuse=true exposes /dev/fuse in userns.
        let single_tenant_cfg = CrunRuntimeConfig::new(&dir, &rootfs)
            .with_trusted_tenant_scope("acme")
            .with_allow_userns_fuse(true);
        assert!(single_tenant_cfg.permits_userns_guest_fuse());
        let fuse_oci = build_hardened_crun_oci_spec_json_with_mounts(
            "sb-crun-2",
            &spec,
            &policy,
            &single_tenant_cfg,
            None,
            &binds,
        );
        let devs = fuse_oci["linux"]["devices"].as_array().unwrap();
        assert!(devs.iter().any(|d| d["path"] == "/dev/fuse"));

        let _ = fs::remove_dir_all(&dir);
    }
}
