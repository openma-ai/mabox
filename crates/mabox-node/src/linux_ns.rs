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

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::{
    GoldenSnapshotRef, MountKind, MountWriteMode, NetworkAction, SandboxPolicy,
    TemplateOciMetadata, TemplateSpec,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle,
};
use mabox_storage::{LayerStore, StorageError, clone_file_cow};
use serde::{Deserialize, Serialize};

use super::{
    CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl, SandboxTelemetrySnapshot,
    TemplateBuildOutcome, default_local_artifacts_dir, template_builder,
};

const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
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

        let bake_sandbox_name = format!("tmpl-{safe_tenant}-{safe_template}-v{version}");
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
        let run_res: Result<GoldenSnapshotRef, LinuxNamespaceError> = (|| {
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
            self.pause(&bake_id)?;
            self.snapshot(&bake_id, &checkpoint_ref)?;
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
            let cache_seed = resolved_oci_digest
                .as_deref()
                .unwrap_or(spec.base_image.as_str());
            template_builder::compute_template_cache_key(cache_seed, &spec.steps)
        };
        Ok(TemplateBuildOutcome {
            resolved_oci_digest,
            rootfs_digest: None,
            golden_snapshot: Some(golden),
            init_path: None,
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

        let ca_dst = rootfs_dir.join(SANDBOX_PROXY_CA_REL);
        if let Some(parent) = ca_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&ca_dst, handle.ca_cert_pem())?;

        proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
        proxy_env.insert("https_proxy".to_owned(), proxy_url);
        proxy_env.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
        proxy_env.insert("SSL_CERT_FILE".to_owned(), SANDBOX_PROXY_CA_PATH.to_owned());
        proxy_env.insert(
            "NODE_EXTRA_CA_CERTS".to_owned(),
            SANDBOX_PROXY_CA_PATH.to_owned(),
        );
        proxy_env.insert(
            "CURL_CA_BUNDLE".to_owned(),
            SANDBOX_PROXY_CA_PATH.to_owned(),
        );

        Ok((Some(handle), proxy_env))
    }

    fn volumes_root(&self) -> PathBuf {
        env::var_os("MABOX_VOLUMES_DIR")
            .filter(|v| !v.is_empty())
            .map_or_else(|| self.config.work_dir.join("volumes"), PathBuf::from)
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
        self.launch_from_rootfs(id, &spec, &policy, &cp_dir.join("rootfs"), false)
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
                return self.restore_internal(
                    id,
                    &golden.source_sandbox,
                    &cp_ref,
                    Some(spec),
                    Some(policy),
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
        self.restore_internal(id, source, checkpoint, None, None)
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
        self.restore_internal(id, source, checkpoint, None, Some(policy))
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, None, None)
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, None, Some(policy))
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, Some(spec), Some(policy))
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
        if file_type.is_dir() {
            total_bytes = total_bytes
                .saturating_add(copy_tree_recursive(src_root, dst_root, &child_rel, hides)?);
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(entry.path())?;
                if dst_path.exists() || fs::symlink_metadata(&dst_path).is_ok() {
                    let _ = fs::remove_file(&dst_path);
                }
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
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

fn pack_dir_to_ext4(src_dir: &Path, dst_ext4: &Path) -> Result<(), LinuxNamespaceError> {
    if let Some(parent) = dst_ext4.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(dst_ext4);
    let data_bytes = dir_size_bytes(src_dir);
    let size_mib = (data_bytes / (1024 * 1024))
        .saturating_mul(2)
        .saturating_add(64)
        .max(64);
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

fn unpack_ext4_to_dir(src_ext4: &Path, dst_dir: &Path) -> Result<(), LinuxNamespaceError> {
    if dst_dir.exists() {
        fs::remove_dir_all(dst_dir)?;
    }
    fs::create_dir_all(dst_dir)?;

    // Prefer loop mount + `cp -a` when permitted (preserves all symlinks,
    // permissions, and special files bit-for-bit); fall back to unprivileged
    // `debugfs rdump` when running without CAP_SYS_ADMIN.
    let tmp_mnt = dst_dir.with_extension(format!("mnt.{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_mnt);
    if fs::create_dir_all(&tmp_mnt).is_ok() {
        let mounted = Command::new("mount")
            .args(["-o", "loop,ro"])
            .arg(src_ext4)
            .arg(&tmp_mnt)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if mounted {
            let copy_out = Command::new("cp")
                .args(["-a"])
                .arg(format!("{}/.", tmp_mnt.display()))
                .arg(dst_dir)
                .output();
            let _ = Command::new("umount").arg(&tmp_mnt).status();
            let _ = fs::remove_dir_all(&tmp_mnt);
            match copy_out {
                Ok(out) if out.status.success() => {
                    let _ = fs::remove_dir(dst_dir.join("lost+found"));
                    return Ok(());
                }
                Ok(out) => {
                    return Err(LinuxNamespaceError::CommandFailed(format!(
                        "cp -a failed unpacking {}: {}",
                        src_ext4.display(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Err(err) => return Err(LinuxNamespaceError::Io(err)),
            }
        }
        let _ = fs::remove_dir_all(&tmp_mnt);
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
    if !output.status.success() {
        return Err(LinuxNamespaceError::CommandFailed(format!(
            "debugfs failed unpacking {}: {}",
            src_ext4.display(),
            String::from_utf8_lossy(&output.stderr).trim()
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
}
