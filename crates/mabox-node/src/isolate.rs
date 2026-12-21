//! L0 `<5ms` software-sandboxed Isolate runtime (`IsolateRuntime`,
//! `IsolationClass::Isolate`, ADR-014 §2.2C).
//!
//! Provides high-density, sub-core HTTP function execution over two standard
//! engines without introducing fake shell emulation (`just-bash`) or
//! multi-tenant V8 sharing:
//!
//! - **`Wasmtime` (`wasi:http` / WASI Preview 2 — preferred default)**:
//!   memory-safe Rust runtime supporting Rust, Go (`TinyGo`), JS
//!   (`componentize-js`), and Python (`componentize-py`) with pooling allocator,
//!   precompiled `.cwasm` cache, and epoch/fuel CPU preemption.
//! - **`Workerd` (Cloudflare open-source JS/TS Workers adapter — optional)**:
//!   generates per-tenant Cap'n Proto configs and enforces **strict per-tenant
//!   OS process isolation** (`require_per_tenant_process_isolation = true` by
//!   default) so untrusted public tenants never share a V8 process.
//! - **Orthogonal Capability Contract**: advertises only
//!   `[RuntimeCapability::InvokeHttp, RuntimeCapability::SubCoreCpu]` and
//!   strictly rejects arbitrary POSIX `exec` with
//!   [`IsolateRuntimeError::UnsupportedCapability`].

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{NetworkPolicy, SandboxPolicy, TemplateSpec};
use mabox_core::{
    IsolationClass, RuntimeCapability, SandboxId, SandboxSpec, effective_cpu_millicores,
};
use mabox_oci::{
    Ext4PackOptions, OciBuildRequest, OciPlatform, OciSource, RegistryAuth, build_rootfs_from_oci,
};
use mabox_proxy::ingress_tunnel::SandboxIngressTarget;
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle,
};
use mabox_storage::{Digest, LayerStore, StorageError, parse_cas_ref};
use serde::{Deserialize, Serialize};

use crate::cpu_pinning::apply_process_cpu_affinity;
use crate::engine_kit::{EnginePlatform, EnginePlatformConfig, PinnedEngineCpus};
use crate::{HostPreset, RuntimeBackendKind};

use crate::template_builder::{self, TemplateBuildOutcome};
use crate::{CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl};

const DEFAULT_MAX_MEMORY_MIB: u32 = 128;
const DEFAULT_MAX_WASM_STACK_BYTES: u64 = 1_048_576;
const DEFAULT_WORKERD_COMPAT_DATE: &str = "2025-01-01";

/// Concrete L0 isolate execution engine.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolateEngineKind {
    /// Memory-safe Rust `wasmtime` WASI Preview 2 (`wasi:http`) runtime.
    #[default]
    Wasmtime,
    /// Open-source `workerd` JS/TS Workers runtime with mandatory per-tenant process isolation.
    Workerd,
}

impl IsolateEngineKind {
    /// Canonical lowercase engine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wasmtime => "wasmtime",
            Self::Workerd => "workerd",
        }
    }

    /// Parses `MABOX_ISOLATE_ENGINE` (`wasmtime` or `workerd`).
    ///
    /// # Errors
    ///
    /// Returns an error if the string names an unsupported isolate engine.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Wasmtime);
        };
        match value.to_ascii_lowercase().as_str() {
            "wasmtime" | "wasm" | "wasi" => Ok(Self::Wasmtime),
            "workerd" | "workers" => Ok(Self::Workerd),
            other => Err(format!(
                "unsupported isolate engine {other:?}; use wasmtime or workerd"
            )),
        }
    }
}

/// Observational host probe for L0 isolate binaries (`wasmtime` and `workerd`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IsolateCapabilities {
    pub wasmtime_available: bool,
    pub wasmtime_version: Option<String>,
    pub workerd_available: bool,
    pub workerd_version: Option<String>,
}

impl IsolateCapabilities {
    /// Returns `true` if at least one L0 isolate engine (`wasmtime` or `workerd`)
    /// is installed on this host.
    #[must_use]
    pub const fn any_available(&self) -> bool {
        self.wasmtime_available || self.workerd_available
    }
}

/// Probes host availability of `wasmtime` and `workerd` executables.
#[must_use]
pub fn probe_isolate_capabilities() -> IsolateCapabilities {
    let wasmtime_version = probe_binary_version("wasmtime", &["--version"]);
    let workerd_version = probe_binary_version("workerd", &["--version"]);
    IsolateCapabilities {
        wasmtime_available: wasmtime_version.is_some(),
        wasmtime_version,
        workerd_available: workerd_version.is_some(),
        workerd_version,
    }
}

fn probe_binary_version(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    line.or_else(|| Some(bin.to_owned()))
}

/// Configuration for [`IsolateRuntime`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct IsolateRuntimeConfig {
    pub engine: IsolateEngineKind,
    pub work_dir: PathBuf,
    pub wasmtime_bin: PathBuf,
    pub workerd_bin: PathBuf,
    pub precompile_cache_dir: PathBuf,
    pub max_memory_mib_per_isolate: u32,
    pub max_wasm_stack_bytes: u64,
    pub epoch_interruption: bool,
    pub pooling_allocator: bool,
    /// When `true`, automatically AOT-compiles `.wasm` artifacts into cached
    /// `.cwasm` binaries under `precompile_cache_dir` before `wasmtime serve`.
    pub precompile_wasm: bool,
    /// When `true`, automatically pulls remote OCI Wasm/JS artifacts via
    /// `mabox-oci` (`oci-layout://` and `cas://` are always supported).
    pub pull_remote_oci_images: bool,
    /// Optional TCP readiness timeout waited on `listen_addr` after spawning
    /// the isolate process (`None` skips the probe for mock-script unit tests).
    pub readiness_timeout: Option<Duration>,
    pub workerd_compatibility_date: String,
    /// Enforces ADR-014 invariant: every tenant MUST run inside its own OS
    /// process when using `workerd` (never sharing one V8 process across tenants).
    pub require_per_tenant_process_isolation: bool,
    /// Optional unprivileged Unix UID to drop isolate child processes (`wasmtime`
    /// and `workerd`) to via safe `CommandExt::uid` so host `nftables`
    /// `meta skuid <uid>` rules unconditionally drop cloud IMDS (`169.254.169.254`)
    /// traffic without affecting `mabox-node-agent` metadata probes.
    pub run_as_uid: Option<u32>,
    /// Optional unprivileged Unix GID paired with [`Self::run_as_uid`].
    pub run_as_gid: Option<u32>,
    /// Optional secret values keyed by `secret_ref` for built-in `mabox-proxy`.
    pub secret_overrides: BTreeMap<String, String>,
    /// Optional extra upstream CA PEM trusted by `mabox-proxy`.
    pub proxy_extra_upstream_ca_pem: Option<String>,
    /// Optional DNS overrides for `mabox-proxy`.
    pub proxy_dns_overrides: BTreeMap<String, IpAddr>,
    /// Semantic host preset (`Balanced`, `AgentDensity`, `CiDedicated`).
    pub host_preset: HostPreset,
    /// Optional override for SMT/NUMA physical core pinning (`None` inherits `host_preset`).
    pub pin_physical_cores: Option<bool>,
    pub storage: LayerStore,
}

impl IsolateRuntimeConfig {
    /// Creates a hardened default [`IsolateRuntimeConfig`] using `engine`.
    #[must_use]
    pub fn new(work_dir: impl Into<PathBuf>, engine: IsolateEngineKind) -> Self {
        let work_dir = work_dir.into();
        let storage = LayerStore::new(work_dir.join("cas"));
        let precompile_cache_dir = work_dir.join("cwasm-cache");
        Self {
            engine,
            work_dir,
            wasmtime_bin: PathBuf::from("wasmtime"),
            workerd_bin: PathBuf::from("workerd"),
            precompile_cache_dir,
            max_memory_mib_per_isolate: DEFAULT_MAX_MEMORY_MIB,
            max_wasm_stack_bytes: DEFAULT_MAX_WASM_STACK_BYTES,
            epoch_interruption: true,
            pooling_allocator: true,
            precompile_wasm: false,
            pull_remote_oci_images: false,
            readiness_timeout: None,
            workerd_compatibility_date: DEFAULT_WORKERD_COMPAT_DATE.to_owned(),
            require_per_tenant_process_isolation: true,
            run_as_uid: None,
            run_as_gid: None,
            secret_overrides: BTreeMap::new(),
            proxy_extra_upstream_ca_pem: None,
            proxy_dns_overrides: BTreeMap::new(),
            host_preset: HostPreset::Balanced,
            pin_physical_cores: None,
            storage,
        }
    }

    /// Creates a production cloud L0 configuration with `.wasm -> .cwasm` AOT
    /// caching, remote OCI artifact pulling, and bounded TCP readiness probing.
    #[must_use]
    pub fn for_cloud(work_dir: impl Into<PathBuf>, engine: IsolateEngineKind) -> Self {
        Self::new(work_dir, engine)
            .with_precompile_wasm(true)
            .with_pull_remote_oci_images(true)
            .with_readiness_timeout(Some(Duration::from_secs(5)))
    }

    /// Overrides the `wasmtime` executable path.
    #[must_use]
    pub fn with_wasmtime_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.wasmtime_bin = bin.into();
        self
    }

    /// Overrides the `workerd` executable path.
    #[must_use]
    pub fn with_workerd_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.workerd_bin = bin.into();
        self
    }

    /// Enables or disables `.wasm -> .cwasm` AOT precompilation caching.
    #[must_use]
    pub const fn with_precompile_wasm(mut self, enabled: bool) -> Self {
        self.precompile_wasm = enabled;
        self
    }

    /// Enables or disables remote OCI Wasm/JS artifact pulling via `mabox-oci`.
    #[must_use]
    pub const fn with_pull_remote_oci_images(mut self, enabled: bool) -> Self {
        self.pull_remote_oci_images = enabled;
        self
    }

    /// Configures the TCP readiness timeout waited on `listen_addr` after spawn.
    #[must_use]
    pub const fn with_readiness_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.readiness_timeout = timeout;
        self
    }

    /// Configures unprivileged Unix UID/GID privilege drop for isolate child
    /// processes (`wasmtime` and `workerd`) so host `nftables` `meta skuid`
    /// IMDS guards enforce kernel-level `169.254.169.254` blocking.
    #[must_use]
    pub const fn with_run_as_uid_gid(mut self, uid: Option<u32>, gid: Option<u32>) -> Self {
        self.run_as_uid = uid;
        self.run_as_gid = gid;
        self
    }

    /// Adds a secret value override used by built-in `mabox-proxy` substitution.
    #[must_use]
    pub fn with_secret_override(
        mut self,
        secret_ref: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.secret_overrides
            .insert(secret_ref.into(), value.into());
        self
    }

    /// Sets the semantic [`HostPreset`] (`Balanced`, `AgentDensity`, `CiDedicated`).
    #[must_use]
    pub const fn with_host_preset(mut self, preset: HostPreset) -> Self {
        self.host_preset = preset;
        self
    }

    /// Enables or disables SMT/NUMA physical core pinning for isolate child processes.
    #[must_use]
    pub const fn with_pin_physical_cores(mut self, enabled: bool) -> Self {
        self.pin_physical_cores = Some(enabled);
        self
    }
}

/// Errors produced by [`IsolateRuntime`].
#[derive(Debug)]
pub enum IsolateRuntimeError {
    /// Requested operation requires a capability L0 `Isolate` intentionally
    /// does not provide (e.g. `PosixExec`, `MemoryCheckpoint`, `Pty`).
    UnsupportedCapability(String),
    /// Tenant isolation invariant violated (e.g. missing tenant label on `workerd`).
    TenantIsolationViolation(String),
    Config(String),
    Io(io::Error),
    Storage(StorageError),
    Proxy(ProxyError),
    SandboxNotFound(String),
    SandboxAlreadyExists(String),
}

impl fmt::Display for IsolateRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedCapability(cap) => write!(
                formatter,
                "isolate runtime does not support capability {cap:?}; schedule on Container, UserKernel, or MicroVm"
            ),
            Self::TenantIsolationViolation(msg) => {
                write!(formatter, "isolate tenant isolation violation: {msg}")
            }
            Self::Config(msg) => write!(formatter, "isolate config error: {msg}"),
            Self::Io(err) => write!(formatter, "isolate I/O error: {err}"),
            Self::Storage(err) => write!(formatter, "isolate storage error: {err}"),
            Self::Proxy(err) => write!(formatter, "isolate proxy error: {err}"),
            Self::SandboxNotFound(id) => write!(formatter, "isolate sandbox {id:?} not found"),
            Self::SandboxAlreadyExists(id) => {
                write!(formatter, "isolate sandbox {id:?} already exists")
            }
        }
    }
}

impl std::error::Error for IsolateRuntimeError {}

impl From<io::Error> for IsolateRuntimeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<StorageError> for IsolateRuntimeError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<ProxyError> for IsolateRuntimeError {
    fn from(err: ProxyError) -> Self {
        Self::Proxy(err)
    }
}

/// Builds deterministic CLI arguments for `wasmtime serve` (`wasi:http` P2)
/// with pooling allocator, epoch interruption, stack limits, and optional
/// precompiled `.cwasm` loading.
#[must_use]
pub fn build_wasmtime_serve_args(
    artifact_path: &Path,
    listen_addr: SocketAddr,
    cfg: &IsolateRuntimeConfig,
    is_precompiled_cwasm: bool,
) -> Vec<String> {
    build_wasmtime_serve_args_with_env(
        artifact_path,
        listen_addr,
        cfg,
        is_precompiled_cwasm,
        &BTreeMap::new(),
    )
}

/// Builds `wasmtime serve` arguments injecting explicit `--env K=V` bindings
/// (preventing ambient host environment variable leakage into Wasm guests).
#[must_use]
pub fn build_wasmtime_serve_args_with_env(
    artifact_path: &Path,
    listen_addr: SocketAddr,
    cfg: &IsolateRuntimeConfig,
    is_precompiled_cwasm: bool,
    env_bindings: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut args = vec![
        "serve".to_owned(),
        "--addr".to_owned(),
        listen_addr.to_string(),
        "-S".to_owned(),
        "http".to_owned(),
        "-W".to_owned(),
        format!("max-wasm-stack={}", cfg.max_wasm_stack_bytes),
    ];
    if cfg.pooling_allocator {
        args.push("-O".to_owned());
        args.push("pooling-allocator=y".to_owned());
    }
    if cfg.epoch_interruption {
        args.push("-W".to_owned());
        args.push("epoch-interruption=y".to_owned());
    }
    if is_precompiled_cwasm {
        args.push("--allow-precompiled".to_owned());
    }
    for (k, v) in env_bindings {
        args.push("--env".to_owned());
        args.push(format!("{k}={v}"));
    }
    args.push(artifact_path.display().to_string());
    args
}

/// Generates a deterministic, tenant-isolated Cap'n Proto configuration file
/// for Cloudflare `workerd` binding one ES-module worker to `listen_addr`,
/// enforcing unconditional cloud IMDS (`169.254.169.254` / `169.254.0.0/16`)
/// and anti-SSRF private-network denial.
#[must_use]
pub fn build_workerd_capnp_config(
    tenant: &str,
    service_id: &str,
    listen_addr: SocketAddr,
    module_filename: &str,
    env_bindings: &BTreeMap<String, String>,
    compatibility_date: &str,
) -> String {
    build_workerd_capnp_config_with_network(
        tenant,
        service_id,
        listen_addr,
        module_filename,
        env_bindings,
        compatibility_date,
        false,
        None,
    )
}

/// Generates a tenant-isolated Cap'n Proto configuration for `workerd` with
/// explicit outbound network rules (always denying cloud IMDS
/// `169.254.169.254/32`, `169.254.0.0/16`, and `fe80::/10` even when
/// `allow_private_ips` is `true`, and permitting loopback proxy access only
/// when `proxy_addr` is configured).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_workerd_capnp_config_with_network(
    tenant: &str,
    service_id: &str,
    listen_addr: SocketAddr,
    module_filename: &str,
    env_bindings: &BTreeMap<String, String>,
    compatibility_date: &str,
    allow_private_ips: bool,
    proxy_addr: Option<SocketAddr>,
) -> String {
    build_workerd_capnp_config_with_modules(
        tenant,
        service_id,
        listen_addr,
        &[("worker.mjs".to_owned(), module_filename.to_owned())],
        env_bindings,
        compatibility_date,
        allow_private_ips,
        proxy_addr,
    )
}

/// Generates a tenant-isolated Cap'n Proto configuration for `workerd` supporting
/// multi-module distilled bundles (ESM chunks + `.wasm` sub-modules) where
/// `modules[0]` is the main entry module.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_workerd_capnp_config_with_modules(
    tenant: &str,
    service_id: &str,
    listen_addr: SocketAddr,
    modules: &[(String, String)],
    env_bindings: &BTreeMap<String, String>,
    compatibility_date: &str,
    allow_private_ips: bool,
    proxy_addr: Option<SocketAddr>,
) -> String {
    use std::fmt::Write as _;

    let safe_name = sanitize_capnp_ident(service_id);
    let safe_tenant = escape_capnp_string(tenant);
    let safe_date = escape_capnp_string(compatibility_date);

    let mut allow_list = vec!["\"public\"".to_owned()];
    if allow_private_ips {
        allow_list.push("\"private\"".to_owned());
    }
    if let Some(proxy) = proxy_addr {
        allow_list.push(format!("\"{}/32\"", proxy.ip()));
    }
    let mut deny_list = vec![
        "\"169.254.169.254/32\"".to_owned(),
        "\"169.254.0.0/16\"".to_owned(),
        "\"fe80::/10\"".to_owned(),
    ];
    if !allow_private_ips {
        deny_list.push("\"private\"".to_owned());
        deny_list.push("\"local\"".to_owned());
    }

    let mut module_entries = Vec::with_capacity(modules.len().max(1));
    for (mod_name, rel_file) in modules {
        let safe_mod = escape_capnp_string(mod_name);
        let safe_file = escape_capnp_string(rel_file);
        let ext = Path::new(mod_name)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default();
        let kind = if ext.eq_ignore_ascii_case("wasm") {
            "wasm"
        } else if ext.eq_ignore_ascii_case("cjs") {
            "commonJsModule"
        } else if ext.eq_ignore_ascii_case("json") {
            "json"
        } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
            "esModule"
        } else {
            "data"
        };
        module_entries.push(format!(
            "(name = \"{safe_mod}\", {kind} = embed \"{safe_file}\")"
        ));
    }

    let mut out = String::with_capacity(768);
    let _ = writeln!(out, "using Workerd = import \"/workerd/workerd.capnp\";");
    let _ = writeln!(out, "const config :Workerd.Config = (");
    let _ = writeln!(out, "  services = [");
    let _ = writeln!(out, "    (name = \"{safe_name}\", worker = .tenantWorker),");
    let _ = writeln!(
        out,
        "    (name = \"internet\", network = (allow = [{}], deny = [{}])),",
        allow_list.join(", "),
        deny_list.join(", "),
    );
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  sockets = [");
    let _ = writeln!(
        out,
        "    (name = \"http\", address = \"{listen_addr}\", http = (), service = \"{safe_name}\"),"
    );
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, ");");
    let _ = writeln!(out, "const tenantWorker :Workerd.Worker = (");
    let _ = writeln!(out, "  modules = [{}],", module_entries.join(", "));
    let _ = writeln!(out, "  compatibilityDate = \"{safe_date}\",");
    let _ = writeln!(out, "  globalOutbound = \"internet\",");
    let _ = writeln!(out, "  bindings = [");
    let _ = writeln!(
        out,
        "    (name = \"MABOX_TENANT\", text = \"{safe_tenant}\"),"
    );
    for (k, v) in env_bindings {
        let ek = escape_capnp_string(k);
        let ev = escape_capnp_string(v);
        let _ = writeln!(out, "    (name = \"{ek}\", text = \"{ev}\"),");
    }
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, ");");
    out
}

fn sanitize_capnp_ident(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, 's');
    }
    out
}

fn escape_capnp_string(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

/// Live local ingress endpoint metadata for one running L0 isolate instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolateEndpoint {
    pub sandbox_id: String,
    pub tenant: String,
    pub engine: IsolateEngineKind,
    pub listen_addr: SocketAddr,
    pub pid: u32,
    pub ingress_target: SandboxIngressTarget,
    pub started_unix_ms: u64,
}

/// Sub-millisecond invocation metering snapshot for one L0 isolate instance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IsolateMeteringSnapshot {
    pub request_count: u64,
    pub active_cpu_ms: u64,
}

#[derive(Default)]
struct StartedIsolateProxy {
    handle: Option<ProxyServerHandle>,
    env: BTreeMap<String, String>,
    addr: Option<SocketAddr>,
}

struct ResolvedIsolateArtifact {
    path: PathBuf,
    is_cwasm: bool,
}

struct IsolateEntry {
    tenant: String,
    engine: IsolateEngineKind,
    listen_addr: SocketAddr,
    work_dir: PathBuf,
    child: Child,
    proxy_handle: Option<ProxyServerHandle>,
    pinned_cpus: Option<PinnedEngineCpus>,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
    started_unix_ms: u64,
    request_count: Arc<AtomicU64>,
    active_cpu_ms: Arc<AtomicU64>,
}

/// L0 `<5ms` software-sandboxed Isolate runtime hosting `wasmtime` (`wasi:http`)
/// and per-tenant isolated `workerd` workers.
pub struct IsolateRuntime {
    config: IsolateRuntimeConfig,
    platform: EnginePlatform,
    sandboxes: Arc<Mutex<HashMap<String, IsolateEntry>>>,
    secret_resolver: crate::secret_resolver::SecretResolver,
}

impl fmt::Debug for IsolateRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("IsolateRuntime")
            .field("engine", &self.config.engine)
            .field("active_isolates", &count)
            .finish_non_exhaustive()
    }
}

impl IsolateRuntime {
    /// Creates a new [`IsolateRuntime`] rooted at `config.work_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`IsolateRuntimeError::Io`] if working directories cannot be created.
    pub fn new(config: IsolateRuntimeConfig) -> Result<Self, IsolateRuntimeError> {
        fs::create_dir_all(&config.work_dir)?;
        fs::create_dir_all(&config.precompile_cache_dir)?;
        let mut platform_cfg = EnginePlatformConfig::new(
            "isolate",
            RuntimeBackendKind::Isolate,
            &config.work_dir,
            config.storage.clone(),
        );
        platform_cfg.host_preset = config.host_preset;
        platform_cfg.pin_physical_cores = config.pin_physical_cores;
        let platform = EnginePlatform::new(platform_cfg);
        Ok(Self {
            config,
            platform,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
        })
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

    /// Returns the shared [`EnginePlatform`] powering this runtime.
    #[must_use]
    pub const fn platform(&self) -> &EnginePlatform {
        &self.platform
    }

    /// Returns the abstract ADR-014 isolation tier (`IsolationClass::Isolate`).
    #[must_use]
    pub const fn isolation_class() -> IsolationClass {
        IsolationClass::Isolate
    }

    /// Returns the active L0 isolate engine (`Wasmtime` or `Workerd`).
    #[must_use]
    pub const fn engine(&self) -> IsolateEngineKind {
        self.config.engine
    }

    /// Returns the root working directory hosting tenant dirs and OCI/AOT caches.
    #[must_use]
    pub fn work_dir(&self) -> &Path {
        &self.config.work_dir
    }

    /// Returns the shared CAS [`LayerStore`] configured for this runtime.
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Packages an L0 Wasm component / JS worker artifact (local file, `cas://`,
    /// or OCI image) into the shared CAS [`LayerStore`], optionally warming the
    /// `.wasm -> .cwasm` AOT precompilation cache, and returns a
    /// [`TemplateBuildOutcome`] launchable via `cas://<rootfs_digest>`.
    ///
    /// # Errors
    ///
    /// Returns [`IsolateRuntimeError`] on artifact resolution, AOT compile, or CAS error.
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, IsolateRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Builds an L0 isolate template from `spec.base_image` or by inheriting
    /// the CAS artifact from a `Ready` parent isolate template (`parent`,
    /// Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`IsolateRuntimeError`] on artifact resolution, AOT compile, or CAS error.
    pub fn build_template_with_parent(
        &mut self,
        _tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, IsolateRuntimeError> {
        let mut logs = Vec::new();
        let policy = SandboxPolicy::default();
        let source_ref = if let Some(parent) = parent {
            let _ = template_builder::protect_parent_template_artifacts(
                &self.config.storage,
                parent,
                None,
            );
            parent
                .rootfs_digest
                .as_deref()
                .map_or_else(|| spec.base_image.clone(), |d| format!("cas://{d}"))
        } else {
            spec.base_image.clone()
        };
        let resolved = self.resolve_isolate_artifact(&source_ref, &policy)?;
        let blob_ref = self.config.storage.put_file(&resolved.path)?;
        let rootfs_digest = blob_ref.digest.as_str().to_owned();
        logs.push(format!(
            "stored L0 isolate artifact {} into CAS ({rootfs_digest}, {} bytes)",
            resolved.path.display(),
            blob_ref.bytes
        ));

        if self.config.engine == IsolateEngineKind::Wasmtime
            && self.config.precompile_wasm
            && !resolved.is_cwasm
        {
            let compiled = self.maybe_precompile_wasm(&resolved.path)?;
            logs.push(format!(
                "precompiled Wasm AOT artifact at {}",
                compiled.display()
            ));
        }

        let cache_key = if let Some(parent) = parent {
            template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
        } else {
            template_builder::compute_template_cache_key(&rootfs_digest, &spec.steps)
        };
        let mut oci_metadata = parent.map_or_default(|p| p.oci_metadata.clone());
        for step in &spec.steps {
            if let mabox_control::TemplateBuildStep::Env { vars } = step {
                for (k, v) in vars {
                    oci_metadata.env.insert(k.clone(), v.clone());
                }
            }
        }
        oci_metadata
            .env
            .insert("MABOX_TEMPLATE_ID".to_owned(), template_id.to_owned());
        oci_metadata
            .env
            .insert("MABOX_TEMPLATE_VERSION".to_owned(), version.to_string());

        Ok(TemplateBuildOutcome {
            resolved_oci_digest: Some(format!("sha256:{rootfs_digest}")),
            rootfs_digest: Some(rootfs_digest),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata,
            cache_key: Some(cache_key),
            logs,
        })
    }

    fn resolve_secret_value(
        &self,
        secret_ref: &str,
        env_name: &str,
        tenant: Option<&str>,
    ) -> Result<String, IsolateRuntimeError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            env_name,
            tenant,
        )
        .map_err(IsolateRuntimeError::Config)
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(id.as_str())
            .and_then(|record| record.proxy_handle.as_ref())
            .map_or_else(Vec::new, ProxyServerHandle::observed_egress_hosts)
    }

    /// Hot-reloads the running isolate sandbox's host-side `mabox-proxy` policy.
    ///
    /// # Errors
    ///
    /// Returns [`IsolateRuntimeError`] when the sandbox or its active proxy cannot
    /// be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), IsolateRuntimeError> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(record) = guard.get(id.as_str()) else {
            return Err(IsolateRuntimeError::Config(format!(
                "sandbox {} not found on isolate runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy_handle.as_ref() else {
            return Err(IsolateRuntimeError::Config(format!(
                "sandbox {} has no active host-side egress proxy for live hot-reload",
                id.as_str()
            )));
        };
        let tenant = (!record.tenant.is_empty()).then_some(record.tenant.as_str());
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
        .map_err(IsolateRuntimeError::Config)
    }

    fn start_egress_proxy_if_needed(
        &self,
        id: &SandboxId,
        policy: &SandboxPolicy,
        isolate_dir: &Path,
    ) -> Result<StartedIsolateProxy, IsolateRuntimeError> {
        let mut normalized = policy.clone();
        normalized.ensure_secret_placeholders();
        if !Self::policy_uses_builtin_proxy(&normalized) {
            return Ok(StartedIsolateProxy::default());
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
        .map_err(IsolateRuntimeError::Config)?;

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

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = EgressProxyServer::spawn_tcp(bind_addr, proxy_policy, Some(audit))?;
        let Some(bound_addr) = handle.local_addr() else {
            let mut handle = handle;
            handle.shutdown();
            return Err(IsolateRuntimeError::Config(
                "isolate egress proxy did not report a bound local address".to_owned(),
            ));
        };
        let proxy_url = format!("http://{bound_addr}");
        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(&normalized);
        let ca_path = isolate_dir.join("proxy-ca.pem");
        if needs_mitm_ca {
            fs::write(&ca_path, handle.ca_cert_pem())?;
        }
        let ca_str = ca_path.display().to_string();

        proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
        proxy_env.insert("https_proxy".to_owned(), proxy_url);
        proxy_env.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
        if needs_mitm_ca {
            proxy_env.insert("SSL_CERT_FILE".to_owned(), ca_str.clone());
            proxy_env.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca_str.clone());
            proxy_env.insert("CURL_CA_BUNDLE".to_owned(), ca_str.clone());
            proxy_env.insert("REQUESTS_CA_BUNDLE".to_owned(), ca_str);
        }

        Ok(StartedIsolateProxy {
            handle: Some(handle),
            env: proxy_env,
            addr: Some(bound_addr),
        })
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_isolate_artifact(
        &self,
        image_ref: &str,
        policy: &SandboxPolicy,
    ) -> Result<ResolvedIsolateArtifact, IsolateRuntimeError> {
        let trimmed = image_ref.trim();

        // 1) Content-addressed CAS blob (`cas://<sha256>`).
        if let Some(cas_res) = parse_cas_ref(trimmed) {
            let digest = cas_res?;
            let (_blob_ref, blob_path) = self.config.storage.ensure_blob_local(&digest)?;
            let is_wasm_magic = fs::read(&blob_path).is_ok_and(|b| b.starts_with(b"\0asm"));
            let explicit_cwasm = policy
                .labels
                .get("mabox.isolate_format")
                .is_some_and(|v| v.eq_ignore_ascii_case("cwasm"));
            let is_cwasm = explicit_cwasm
                || (self.config.engine == IsolateEngineKind::Wasmtime && !is_wasm_magic);
            return Ok(ResolvedIsolateArtifact {
                path: blob_path,
                is_cwasm,
            });
        }

        // 2) Local OCI Image Layout (`oci-layout:///...`) or remote OCI Wasm/JS image.
        let is_local_layout = trimmed.starts_with("oci-layout://");
        let should_pull_oci = is_local_layout
            || (self.config.pull_remote_oci_images
                && template_builder::is_oci_base_image(trimmed)
                && OciSource::parse(trimmed).is_ok());
        if should_pull_oci {
            let cache_key = mabox_oci::compute_step_cache_key("isolate-oci-v1", trimmed.as_bytes());
            let cache_entry = self
                .config
                .work_dir
                .join("oci-cache")
                .join(format!("oci-{}", &cache_key[..24.min(cache_key.len())]));
            let cached_rootfs = cache_entry.join("rootfs");
            let marker = cache_entry.join(".complete");

            if !(marker.is_file() && cached_rootfs.is_dir()) {
                let auth = match policy
                    .labels
                    .get("mabox.registry_auth_ref")
                    .map(String::as_str)
                {
                    Some(secret_ref) => RegistryAuth::from_secret_ref(secret_ref)
                        .map_err(|err| IsolateRuntimeError::Config(err.to_string()))?,
                    None => RegistryAuth::Anonymous,
                };
                let staging = cache_entry.join("staging");
                let _ = fs::remove_dir_all(&staging);
                fs::create_dir_all(&staging)?;
                let req = OciBuildRequest {
                    image_ref: trimmed.to_owned(),
                    platform: OciPlatform::host_linux(),
                    auth,
                    cache_dir: Some(self.config.work_dir.join("oci-blobs")),
                    output_dir: staging.clone(),
                    guest_agent_bin: None,
                    pack_ext4: false,
                    ext4_options: Ext4PackOptions::default(),
                    pack_erofs: false,
                    erofs_options: mabox_oci::ErofsPackOptions::default(),
                };
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| {
                        IsolateRuntimeError::Config(format!("tokio runtime for OCI pull: {err}"))
                    })?;
                let built = rt.block_on(build_rootfs_from_oci(&req)).map_err(|err| {
                    IsolateRuntimeError::Config(format!(
                        "OCI isolate artifact pull {trimmed:?} failed: {err}"
                    ))
                })?;
                let _ = fs::remove_dir_all(&cached_rootfs);
                fs::rename(&built.rootfs_dir, &cached_rootfs)?;
                let _ = fs::remove_dir_all(&staging);
                fs::write(&marker, built.resolved_manifest_digest.as_bytes())?;
            }

            let entry_path = discover_oci_isolate_entry(
                &cached_rootfs,
                self.config.engine,
                policy.labels.get("mabox.isolate_entry").map(String::as_str),
            )?;
            let is_cwasm = entry_path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("cwasm"));
            return Ok(ResolvedIsolateArtifact {
                path: entry_path,
                is_cwasm,
            });
        }

        // 3) Direct local file path.
        let path = PathBuf::from(trimmed);
        let is_cwasm = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cwasm"));
        Ok(ResolvedIsolateArtifact { path, is_cwasm })
    }

    fn maybe_precompile_wasm(&self, wasm_path: &Path) -> Result<PathBuf, IsolateRuntimeError> {
        let raw = fs::read(wasm_path)?;
        let digest = Digest::from_bytes(&raw);
        let cached = self
            .config
            .precompile_cache_dir
            .join(format!("{}.cwasm", digest.as_str()));
        if cached.is_file() {
            return Ok(cached);
        }
        fs::create_dir_all(&self.config.precompile_cache_dir)?;
        let tmp_out = self.config.precompile_cache_dir.join(format!(
            ".{}-{}.cwasm.tmp",
            digest.as_str(),
            std::process::id()
        ));
        let mut cmd = Command::new(&self.config.wasmtime_bin);
        cmd.arg("compile").arg("-W").arg(format!(
            "max-wasm-stack={}",
            self.config.max_wasm_stack_bytes
        ));
        if self.config.pooling_allocator {
            cmd.arg("-O").arg("pooling-allocator=y");
        }
        if self.config.epoch_interruption {
            cmd.arg("-W").arg("epoch-interruption=y");
        }
        cmd.arg("-o")
            .arg(&tmp_out)
            .arg(wasm_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = cmd.output()?;
        if !out.status.success() {
            let _ = fs::remove_file(&tmp_out);
            return Err(IsolateRuntimeError::Config(format!(
                "wasmtime compile failed (status {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        fs::rename(&tmp_out, &cached)?;
        if self.config.run_as_uid.is_some() {
            ensure_world_readable_file(&cached);
        }
        Ok(cached)
    }

    /// Removes orphaned isolate sandbox directories left by a previous crash
    /// across both `work_dir/tenants/<tenant>/<sandbox_id>` (current layout)
    /// and legacy `work_dir/isolates/<sandbox_id>`.
    ///
    /// # Errors
    ///
    /// Returns [`IsolateRuntimeError::Io`] on directory scan errors.
    pub fn cleanup_orphaned_isolates(&self) -> Result<usize, IsolateRuntimeError> {
        let active: std::collections::HashSet<String> = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut cleaned = 0_usize;

        let tenants_dir = self.config.work_dir.join("tenants");
        if tenants_dir.is_dir() {
            for tenant_entry in fs::read_dir(&tenants_dir)? {
                let tenant_entry = tenant_entry?;
                let tenant_path = tenant_entry.path();
                if !tenant_path.is_dir() {
                    continue;
                }
                for sb_entry in fs::read_dir(&tenant_path)? {
                    let sb_entry = sb_entry?;
                    let sb_name = sb_entry.file_name().to_string_lossy().into_owned();
                    if active.contains(&sb_name) {
                        continue;
                    }
                    let sb_path = sb_entry.path();
                    let removed = if sb_path.is_dir() {
                        fs::remove_dir_all(&sb_path).is_ok()
                    } else {
                        fs::remove_file(&sb_path).is_ok()
                    };
                    if removed {
                        cleaned = cleaned.saturating_add(1);
                    }
                }
                // Remove tenant dir if now completely empty.
                let _ = fs::remove_dir(&tenant_path);
            }
        }

        // Legacy layout fallback (`work_dir/isolates/<sandbox_id>`).
        let legacy_dir = self.config.work_dir.join("isolates");
        if legacy_dir.is_dir() {
            for item in fs::read_dir(&legacy_dir)? {
                let item = item?;
                let name = item.file_name().to_string_lossy().into_owned();
                if active.contains(&name) {
                    continue;
                }
                if fs::remove_dir_all(item.path()).is_ok() {
                    cleaned = cleaned.saturating_add(1);
                }
            }
        }
        Ok(cleaned)
    }

    /// Returns the orthogonal capabilities supported by L0 `Isolate` (strictly
    /// `InvokeHttp` + `SubCoreCpu`; never `PosixExec` or `Pty`).
    #[must_use]
    pub fn capabilities() -> Vec<RuntimeCapability> {
        vec![RuntimeCapability::InvokeHttp, RuntimeCapability::SubCoreCpu]
    }

    /// Returns the live local ingress endpoint (`SandboxIngressTarget::FixedTcp`)
    /// for wiring directly into `WorkerIngressRegistry` (`MaboxMux`).
    #[must_use]
    pub fn ingress_endpoint(&self, id: &SandboxId) -> Option<IsolateEndpoint> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get(id.as_str())?;
        Some(IsolateEndpoint {
            sandbox_id: id.as_str().to_owned(),
            tenant: entry.tenant.clone(),
            engine: entry.engine,
            listen_addr: entry.listen_addr,
            pid: entry.child.id(),
            ingress_target: SandboxIngressTarget::FixedTcp {
                addr: entry.listen_addr,
            },
            started_unix_ms: entry.started_unix_ms,
        })
    }

    /// Records one completed HTTP invocation and its active CPU milliseconds.
    pub fn record_invocation(&self, id: &SandboxId, active_cpu_ms: u64) {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.get(id.as_str()) {
            entry.request_count.fetch_add(1, Ordering::Relaxed);
            entry
                .active_cpu_ms
                .fetch_add(active_cpu_ms, Ordering::Relaxed);
        }
    }

    /// Reads accumulated invocation & active CPU metering for `id`.
    #[must_use]
    pub fn metering_snapshot(&self, id: &SandboxId) -> Option<IsolateMeteringSnapshot> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get(id.as_str())?;
        Some(IsolateMeteringSnapshot {
            request_count: entry.request_count.load(Ordering::Acquire),
            active_cpu_ms: entry.active_cpu_ms.load(Ordering::Acquire),
        })
    }
}

impl RuntimeControl for IsolateRuntime {
    type Error = IsolateRuntimeError;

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
        let id_str = id.as_str().to_owned();
        {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(&id_str) {
                return Err(IsolateRuntimeError::SandboxAlreadyExists(id_str));
            }
        }

        let tenant = policy
            .labels
            .get("mabox.tenant")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if self.config.engine == IsolateEngineKind::Workerd
            && self.config.require_per_tenant_process_isolation
            && tenant.is_none()
        {
            return Err(IsolateRuntimeError::TenantIsolationViolation(
                "workerd requires explicit policy.labels[\"mabox.tenant\"] for strict per-tenant OS process isolation"
                    .to_owned(),
            ));
        }
        let tenant_id = tenant.unwrap_or_else(|| "default".to_owned());

        let isolate_dir = self
            .config
            .work_dir
            .join("tenants")
            .join(sanitize_capnp_ident(&tenant_id))
            .join(&id_str);
        if isolate_dir.exists() {
            let _ = fs::remove_dir_all(&isolate_dir);
        }
        fs::create_dir_all(&isolate_dir)?;
        if self.config.run_as_uid.is_some() {
            ensure_world_traversable_dir(&self.config.work_dir);
            ensure_world_traversable_dir(&self.config.work_dir.join("tenants"));
            ensure_world_traversable_dir(
                &self
                    .config
                    .work_dir
                    .join("tenants")
                    .join(sanitize_capnp_ident(&tenant_id)),
            );
            ensure_world_traversable_dir(&isolate_dir);
            ensure_world_traversable_dir(&self.config.precompile_cache_dir);
            ensure_world_traversable_dir(&self.config.work_dir.join("oci-cache"));
        }

        let listen_addr = reserve_loopback_addr()?;
        let StartedIsolateProxy {
            handle: mut proxy_handle,
            env: proxy_env,
            addr: proxy_addr,
        } = self.start_egress_proxy_if_needed(id, policy, &isolate_dir)?;
        if self.config.run_as_uid.is_some() {
            let ca_path = isolate_dir.join("proxy-ca.pem");
            if ca_path.is_file() {
                ensure_world_readable_file(&ca_path);
            }
        }

        let mut env_bindings: BTreeMap<String, String> = policy.template_env.clone();
        for (k, v) in proxy_env {
            env_bindings.insert(k, v);
        }
        // Zero-trust: only secret placeholders enter isolate env; real secrets stay in mabox-proxy.
        for secret in &policy.secrets {
            if !secret.env_name.is_empty() && !secret.placeholder.is_empty() {
                env_bindings.insert(secret.env_name.clone(), secret.placeholder.clone());
            }
        }

        let resolved = match self.resolve_isolate_artifact(&spec.image_ref, policy) {
            Ok(res) => res,
            Err(err) => {
                if let Some(mut h) = proxy_handle.take() {
                    h.shutdown();
                }
                let _ = fs::remove_dir_all(&isolate_dir);
                return Err(err);
            }
        };

        let mut child = match self.config.engine {
            IsolateEngineKind::Wasmtime => {
                let (artifact_path, is_cwasm) =
                    if self.config.precompile_wasm && !resolved.is_cwasm && resolved.path.is_file()
                    {
                        match self.maybe_precompile_wasm(&resolved.path) {
                            Ok(compiled) => (compiled, true),
                            Err(err) => {
                                if let Some(mut h) = proxy_handle.take() {
                                    h.shutdown();
                                }
                                let _ = fs::remove_dir_all(&isolate_dir);
                                return Err(err);
                            }
                        }
                    } else {
                        (resolved.path, resolved.is_cwasm)
                    };
                let mut guest_env = env_bindings.clone();
                guest_env.insert("MABOX_TENANT".to_owned(), tenant_id.clone());
                guest_env.insert("MABOX_SANDBOX_ID".to_owned(), id_str.clone());
                let args = build_wasmtime_serve_args_with_env(
                    &artifact_path,
                    listen_addr,
                    &self.config,
                    is_cwasm,
                    &guest_env,
                );
                let mut cmd = Command::new(&self.config.wasmtime_bin);
                cmd.args(&args)
                    .current_dir(&isolate_dir)
                    .env_clear()
                    .envs(&guest_env)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if let Some(path) = env::var_os("PATH") {
                    cmd.env("PATH", path);
                }
                apply_isolate_privilege_drop(&mut cmd, &self.config);
                match cmd.spawn() {
                    Ok(child) => child,
                    Err(err) => {
                        if let Some(mut h) = proxy_handle.take() {
                            h.shutdown();
                        }
                        let _ = fs::remove_dir_all(&isolate_dir);
                        return Err(IsolateRuntimeError::Io(err));
                    }
                }
            }
            IsolateEngineKind::Workerd => {
                let compat_date = policy
                    .labels
                    .get("mabox.isolate_compat_date")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&self.config.workerd_compatibility_date);
                let is_bundle_tar = policy
                    .labels
                    .get("mabox.isolate_bundle_format")
                    .is_some_and(|v| v.eq_ignore_ascii_case("tar"));
                let mut module_list: Vec<(String, String)> = Vec::new();
                if is_bundle_tar && resolved.path.is_file() {
                    let tar_bytes = fs::read(&resolved.path)?;
                    let (files, _) = crate::promote::extract_and_validate_clean_tar(
                        &tar_bytes,
                        mabox_core::DEFAULT_MAX_DISTILL_BUNDLE_BYTES,
                    )
                    .map_err(|(_, msg)| IsolateRuntimeError::Config(msg))?;
                    let entry_rel = policy
                        .labels
                        .get("mabox.isolate_entry")
                        .cloned()
                        .unwrap_or_else(|| "index.js".to_owned());
                    if !files.contains_key(&entry_rel) {
                        return Err(IsolateRuntimeError::Config(format!(
                            "distilled workerd bundle tar is missing declared entry {entry_rel:?}"
                        )));
                    }
                    // Write clean files under isolate_dir and put entry module first.
                    for (rel, content) in &files {
                        let dst = isolate_dir.join(rel);
                        if let Some(parent) = dst.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&dst, content)?;
                        if self.config.run_as_uid.is_some() {
                            ensure_world_readable_file(&dst);
                        }
                    }
                    module_list.push((entry_rel.clone(), entry_rel.clone()));
                    for rel in files.keys() {
                        if rel != &entry_rel {
                            module_list.push((rel.clone(), rel.clone()));
                        }
                    }
                } else {
                    let module_file = "worker.mjs";
                    let dst_module = isolate_dir.join(module_file);
                    if resolved.path.is_file() {
                        fs::copy(&resolved.path, &dst_module)?;
                    } else {
                        fs::write(
                            &dst_module,
                            "export default { async fetch() { return new Response('ok'); } };\n",
                        )?;
                    }
                    if self.config.run_as_uid.is_some() {
                        ensure_world_readable_file(&dst_module);
                    }
                    module_list.push((module_file.to_owned(), module_file.to_owned()));
                }
                let capnp = build_workerd_capnp_config_with_modules(
                    &tenant_id,
                    &id_str,
                    listen_addr,
                    &module_list,
                    &env_bindings,
                    compat_date,
                    policy.network.allow_private_ips,
                    proxy_addr,
                );
                let capnp_path = isolate_dir.join("config.capnp");
                fs::write(&capnp_path, capnp)?;
                if self.config.run_as_uid.is_some() {
                    ensure_world_readable_file(&capnp_path);
                }

                let mut cmd = Command::new(&self.config.workerd_bin);
                cmd.arg("serve")
                    .arg(&capnp_path)
                    .current_dir(&isolate_dir)
                    .env_clear()
                    .env("MABOX_TENANT", &tenant_id)
                    .env("MABOX_SANDBOX_ID", &id_str)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if let Some(path) = env::var_os("PATH") {
                    cmd.env("PATH", path);
                }
                apply_isolate_privilege_drop(&mut cmd, &self.config);
                match cmd.spawn() {
                    Ok(child) => child,
                    Err(err) => {
                        if let Some(mut h) = proxy_handle.take() {
                            h.shutdown();
                        }
                        let _ = fs::remove_dir_all(&isolate_dir);
                        return Err(IsolateRuntimeError::Io(err));
                    }
                }
            }
        };

        if let Some(timeout) = self.config.readiness_timeout
            && let Err(err) = wait_for_isolate_ready(&mut child, listen_addr, timeout)
        {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(mut h) = proxy_handle.take() {
                h.shutdown();
            }
            let _ = fs::remove_dir_all(&isolate_dir);
            return Err(err);
        }

        let cpu_millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
        let pinned_cpus = self.platform.pin_cpus(cpu_millicores);
        if let Some(pinned) = &pinned_cpus {
            let _ = apply_process_cpu_affinity(child.id(), pinned.logical_cpus());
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
                IsolateEntry {
                    tenant: tenant_id,
                    engine: self.config.engine,
                    listen_addr,
                    work_dir: isolate_dir,
                    child,
                    proxy_handle,
                    pinned_cpus,
                    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                    started_unix_ms,
                    request_count: Arc::new(AtomicU64::new(0)),
                    active_cpu_ms: Arc::new(AtomicU64::new(0)),
                },
            );
        Ok(())
    }

    fn exec(
        &mut self,
        _id: &SandboxId,
        _request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        Err(IsolateRuntimeError::UnsupportedCapability(
            "PosixExec".to_owned(),
        ))
    }

    fn pause(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
        Err(IsolateRuntimeError::UnsupportedCapability(
            "MemoryCheckpoint".to_owned(),
        ))
    }

    fn resume(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
        Err(IsolateRuntimeError::UnsupportedCapability(
            "MemoryCheckpoint".to_owned(),
        ))
    }

    fn snapshot(
        &mut self,
        _id: &SandboxId,
        _checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        Err(IsolateRuntimeError::UnsupportedCapability(
            "MemoryCheckpoint".to_owned(),
        ))
    }

    fn live_disk_snapshot(
        &mut self,
        _id: &SandboxId,
        _checkpoint: &CheckpointRef,
        _metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        Err(IsolateRuntimeError::UnsupportedCapability(
            "LiveDiskSnapshot".to_owned(),
        ))
    }

    fn restore(&mut self, _id: &SandboxId, _checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        Err(IsolateRuntimeError::UnsupportedCapability(
            "MemoryCheckpoint".to_owned(),
        ))
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let mut entry = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id.as_str())
            .ok_or_else(|| IsolateRuntimeError::SandboxNotFound(id.as_str().to_owned()))?;
        entry.lifecycle.mark_destroyed();
        if let Some(handle) = entry.proxy_handle.as_ref() {
            handle.fence();
        }
        let _ = entry.child.kill();
        let _ = entry.child.wait();
        if let Some(mut handle) = entry.proxy_handle.take() {
            handle.shutdown();
        }
        drop(entry.pinned_cpus.take());
        let _ = fs::remove_dir_all(&entry.work_dir);
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let mut guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(id.as_str()) {
            if let Some(handle) = entry.proxy_handle.as_ref() {
                handle.fence();
            }
            let _ = entry.lifecycle.commit_quarantine_fence();
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id.as_str())
            .is_some_and(|entry| {
                entry.lifecycle.is_egress_fenced()
                    || entry
                        .proxy_handle
                        .as_ref()
                        .is_some_and(ProxyServerHandle::is_fenced)
            })
    }
}

fn reserve_loopback_addr() -> Result<SocketAddr, IsolateRuntimeError> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    Ok(listener.local_addr()?)
}

fn apply_isolate_privilege_drop(cmd: &mut Command, config: &IsolateRuntimeConfig) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        if let Some(gid) = config.run_as_gid {
            cmd.gid(gid);
        }
        if let Some(uid) = config.run_as_uid {
            cmd.uid(uid);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cmd, config);
    }
}

fn ensure_world_traversable_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if path.is_dir() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn ensure_world_readable_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if path.is_file() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn wait_for_isolate_ready(
    child: &mut Child,
    listen_addr: SocketAddr,
    timeout: Duration,
) -> Result<(), IsolateRuntimeError> {
    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(5);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(IsolateRuntimeError::Config(format!(
                "isolate exited early before listening on {listen_addr} (status={:?})",
                status.code()
            )));
        }
        if TcpStream::connect_timeout(&listen_addr, Duration::from_millis(50)).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(IsolateRuntimeError::Config(format!(
                "isolate timed out waiting for readiness on {listen_addr} after {}ms",
                timeout.as_millis()
            )));
        }
        thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(40));
    }
}

fn discover_oci_isolate_entry(
    rootfs_dir: &Path,
    engine: IsolateEngineKind,
    explicit_entry: Option<&str>,
) -> Result<PathBuf, IsolateRuntimeError> {
    if let Some(rel) = explicit_entry.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = rel.trim_start_matches('/');
        if clean.contains("..") {
            return Err(IsolateRuntimeError::Config(format!(
                "invalid mabox.isolate_entry path {rel:?}"
            )));
        }
        let candidate = rootfs_dir.join(clean);
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(IsolateRuntimeError::Config(format!(
            "mabox.isolate_entry {rel:?} not found inside OCI artifact"
        )));
    }

    let preferred_exts: &[&str] = match engine {
        IsolateEngineKind::Wasmtime => &["cwasm", "wasm"],
        IsolateEngineKind::Workerd => &["mjs", "js"],
    };
    let mut found = Vec::new();
    collect_files_recursive(rootfs_dir, &mut found);
    found.sort();
    for ext in preferred_exts {
        if let Some(hit) = found
            .iter()
            .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext)))
        {
            return Ok(hit.clone());
        }
    }
    Err(IsolateRuntimeError::Config(format!(
        "no matching {} artifact ({preferred_exts:?}) found inside OCI image at {}",
        engine.as_str(),
        rootfs_dir.display()
    )))
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn unique_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-isolate-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn sample_spec(artifact: &Path) -> SandboxSpec {
        SandboxSpec {
            image_ref: artifact.display().to_string(),
            vcpu_count: 1,
            memory_mib: 64,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        }
    }

    #[test]
    fn builds_wasmtime_serve_args_and_tenant_isolated_workerd_capnp_config() {
        let dir = unique_dir("builders");
        let cfg = IsolateRuntimeConfig::new(&dir, IsolateEngineKind::Wasmtime);
        let addr: SocketAddr = "127.0.0.1:18080".parse().expect("addr");
        let args = build_wasmtime_serve_args(Path::new("/cache/fn.cwasm"), addr, &cfg, true);
        assert_eq!(args[0], "serve");
        assert!(args.contains(&"--addr".to_owned()));
        assert!(args.contains(&"127.0.0.1:18080".to_owned()));
        assert!(args.windows(2).any(|w| w == ["-O", "pooling-allocator=y"]));
        assert!(args.windows(2).any(|w| w == ["-W", "epoch-interruption=y"]));
        assert!(args.contains(&"--allow-precompiled".to_owned()));

        let env = BTreeMap::from([("API_KEY".to_owned(), "placeholder_1".to_owned())]);
        let capnp =
            build_workerd_capnp_config("acme", "edge-fn-1", addr, "worker.mjs", &env, "2025-01-01");
        assert!(capnp.contains("const config :Workerd.Config"));
        assert!(capnp.contains("const tenantWorker :Workerd.Worker"));
        assert!(capnp.contains("address = \"127.0.0.1:18080\""));
        assert!(capnp.contains("(name = \"MABOX_TENANT\", text = \"acme\")"));
        assert!(capnp.contains("(name = \"API_KEY\", text = \"placeholder_1\")"));

        assert_eq!(IsolateRuntime::isolation_class(), IsolationClass::Isolate);
        assert_eq!(
            IsolateRuntime::capabilities(),
            vec![RuntimeCapability::InvokeHttp, RuntimeCapability::SubCoreCpu]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn wasmtime_rejects_posix_exec_tracks_metering_and_workerd_isolates_tenant_processes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = unique_dir("runtime");
        let mock_bin = dir.join("mock-isolate.sh");
        fs::write(&mock_bin, "#!/bin/sh\nsleep 30\n").expect("write mock");
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        // 1. Wasmtime engine: starts isolate, exposes FixedTcp ingress, records metering,
        // and strictly refuses PosixExec (no fake just-bash shell!).
        let wasm_file = dir.join("handler.cwasm");
        fs::write(&wasm_file, b"\0asm").expect("write wasm");
        let wasm_cfg = IsolateRuntimeConfig::new(dir.join("wasm"), IsolateEngineKind::Wasmtime)
            .with_wasmtime_bin(&mock_bin);
        let mut wasm_rt = IsolateRuntime::new(wasm_cfg).expect("wasm rt");
        let id = SandboxId::new("iso-wasm-1").expect("id");
        wasm_rt
            .launch(&id, &sample_spec(&wasm_file))
            .expect("launch wasm");

        let ep = wasm_rt.ingress_endpoint(&id).expect("endpoint");
        assert_eq!(ep.engine, IsolateEngineKind::Wasmtime);
        assert!(ep.pid > 0);
        wasm_rt.record_invocation(&id, 3);
        wasm_rt.record_invocation(&id, 4);
        let meter = wasm_rt.metering_snapshot(&id).expect("meter");
        assert_eq!(meter.request_count, 2);
        assert_eq!(meter.active_cpu_ms, 7);

        let exec_err = wasm_rt.exec(
            &id,
            &ExecRequest {
                request_id: 1,
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), "id".to_owned()],
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: None,
            },
        );
        assert!(matches!(
            exec_err,
            Err(IsolateRuntimeError::UnsupportedCapability(ref c)) if c == "PosixExec"
        ));
        wasm_rt.destroy(&id).expect("destroy wasm");

        // 2. Workerd engine: requires explicit tenant label and guarantees separate OS
        // processes (distinct PIDs and isolated workdirs) for Tenant A vs Tenant B!
        let js_file = dir.join("worker.mjs");
        fs::write(&js_file, "export default { fetch() {} };\n").expect("write js");
        let workerd_cfg =
            IsolateRuntimeConfig::new(dir.join("workerd"), IsolateEngineKind::Workerd)
                .with_workerd_bin(&mock_bin);
        let mut workerd_rt = IsolateRuntime::new(workerd_cfg).expect("workerd rt");

        // Missing tenant label MUST fail closed.
        assert!(matches!(
            workerd_rt.launch(
                &SandboxId::new("iso-notenant").expect("id"),
                &sample_spec(&js_file)
            ),
            Err(IsolateRuntimeError::TenantIsolationViolation(_))
        ));

        let mut pol_a = SandboxPolicy::default();
        pol_a
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let mut pol_b = SandboxPolicy::default();
        pol_b
            .labels
            .insert("mabox.tenant".to_owned(), "beta".to_owned());

        let id_a = SandboxId::new("iso-acme").expect("id a");
        let id_b = SandboxId::new("iso-beta").expect("id b");
        workerd_rt
            .launch_with_policy(&id_a, &sample_spec(&js_file), &pol_a)
            .expect("launch acme");
        workerd_rt
            .launch_with_policy(&id_b, &sample_spec(&js_file), &pol_b)
            .expect("launch beta");

        let ep_a = workerd_rt.ingress_endpoint(&id_a).expect("ep a");
        let ep_b = workerd_rt.ingress_endpoint(&id_b).expect("ep b");
        assert_ne!(
            ep_a.pid, ep_b.pid,
            "distinct tenants must NEVER share a workerd PID"
        );
        assert_ne!(ep_a.listen_addr, ep_b.listen_addr);
        assert_eq!(ep_a.tenant, "acme");
        assert_eq!(ep_b.tenant, "beta");

        workerd_rt.destroy(&id_a).expect("destroy a");
        workerd_rt.destroy(&id_b).expect("destroy b");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn isolate_cas_oci_precompile_proxy_imds_readiness_and_build_template() {
        use std::os::unix::fs::PermissionsExt as _;

        use mabox_control::SecretBinding;
        use serde_json::json;

        let dir = unique_dir("cloud-prod");
        let compile_log = dir.join("compile.log");
        let serve_log = dir.join("serve.log");

        // 1) Verify workerd Cap'n Proto unconditionally blocks cloud IMDS even with allow_private_ips=true.
        let addr: SocketAddr = "127.0.0.1:18081".parse().expect("addr");
        let proxy_addr: SocketAddr = "127.0.0.1:19443".parse().expect("proxy");
        let capnp = build_workerd_capnp_config_with_network(
            "acme",
            "fn-imds",
            addr,
            "worker.mjs",
            &BTreeMap::new(),
            "2025-01-01",
            true,
            Some(proxy_addr),
        );
        assert!(capnp.contains("globalOutbound = \"internet\""));
        assert!(capnp.contains("\"169.254.169.254/32\""));
        assert!(capnp.contains("\"169.254.0.0/16\""));
        assert!(capnp.contains("\"fe80::/10\""));
        assert!(capnp.contains("\"127.0.0.1/32\""));

        // 2) Build a local OCI layout containing a `.wasm` component.
        let layout = dir.join("oci-wasm");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).expect("mkdir blobs");
        fs::write(
            layout.join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .expect("oci-layout");
        let wasm_payload = b"\0asm\x01\x00\x00\x00mabox-wasm-component";
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut header = tar::Header::new_gnu();
            header.set_size(wasm_payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "app/handler.wasm", wasm_payload.as_slice())
                .expect("append wasm");
            builder.finish().expect("finish tar");
        }
        let layer_digest = Digest::from_bytes(&tar_bytes).as_str().to_owned();
        fs::write(blobs.join(&layer_digest), &tar_bytes).expect("write layer");
        let config_bytes = serde_json::to_vec(&json!({
            "architecture": OciPlatform::host_linux().architecture,
            "os": "linux",
            "config": {},
            "rootfs": { "type": "layers", "diff_ids": [format!("sha256:{layer_digest}")] }
        }))
        .expect("encode cfg");
        let config_digest = Digest::from_bytes(&config_bytes).as_str().to_owned();
        fs::write(blobs.join(&config_digest), &config_bytes).expect("write cfg");
        let manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{config_digest}"),
                "size": config_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{layer_digest}"),
                "size": tar_bytes.len()
            }]
        }))
        .expect("encode manifest");
        let manifest_digest = Digest::from_bytes(&manifest_bytes).as_str().to_owned();
        fs::write(blobs.join(&manifest_digest), &manifest_bytes).expect("write manifest");
        fs::write(
            layout.join("index.json"),
            serde_json::to_vec_pretty(&json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [{
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{manifest_digest}"),
                    "size": manifest_bytes.len(),
                    "platform": {
                        "architecture": OciPlatform::host_linux().architecture,
                        "os": "linux"
                    }
                }]
            }))
            .expect("encode index"),
        )
        .expect("write index");

        // Mock wasmtime binary supporting both `compile -o <out> <in>` and `serve --addr <host:port> ...`.
        let mock_wasmtime = dir.join("mock-wasmtime.sh");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"compile\" ]; then\n\
               echo \"$*\" >> {}\n\
               out=\"\"\n\
               while [ \"$#\" -gt 0 ]; do\n\
                 if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; continue; fi\n\
                 shift\n\
               done\n\
               printf 'CWASM-AOT-BINARY' > \"$out\"\n\
               exit 0\n\
             fi\n\
             echo \"$*\" >> {}\n\
             exec sleep 30\n",
            compile_log.display(),
            serve_log.display()
        );
        fs::write(&mock_wasmtime, script).expect("write mock wasmtime");
        fs::set_permissions(&mock_wasmtime, fs::Permissions::from_mode(0o755)).expect("chmod");

        let cfg = IsolateRuntimeConfig::new(dir.join("work"), IsolateEngineKind::Wasmtime)
            .with_wasmtime_bin(&mock_wasmtime)
            .with_precompile_wasm(true)
            .with_secret_override("vault://stripe", "sk_live_never_expose_in_isolate");
        let mut rt = IsolateRuntime::new(cfg).expect("new isolate rt");

        // 3) build_template from `oci-layout://` -> stores in CAS + precompiles `.cwasm`!
        let tmpl_spec = TemplateSpec {
            base_image: format!("oci-layout://{}", layout.display()),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 64,
            disk_size_mib: None,
            arch: OciPlatform::host_linux().architecture,
            pool: "isolate-edge".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let outcome = rt
            .build_template("acme", "edge-wasm", 1, &tmpl_spec)
            .expect("build isolate template");
        let digest = outcome.rootfs_digest.expect("cas wasm digest");
        assert_eq!(
            fs::read_to_string(&compile_log)
                .expect("read compile log")
                .lines()
                .count(),
            1
        );

        // 4) Launch from `cas://<digest>` with built-in mabox-proxy + secret binding.
        //    AOT cache hit skips re-compiling!
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.network.allowed_hosts.push("api.stripe.com".to_owned());
        pol.secrets.push(SecretBinding {
            env_name: "STRIPE_KEY".to_owned(),
            placeholder: "mabox_stripe_placeholder".to_owned(),
            secret_ref: "vault://stripe".to_owned(),
            allowed_hosts: vec!["api.stripe.com".to_owned()],
        });
        let id = SandboxId::new("iso-cas-1").expect("id");
        let cas_spec = SandboxSpec {
            image_ref: format!("cas://{digest}"),
            vcpu_count: 1,
            memory_mib: 64,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        };
        rt.launch_with_policy(&id, &cas_spec, &pol)
            .expect("launch cas wasm");

        // Still only 1 compile invocation (cache hit on launch!).
        assert_eq!(
            fs::read_to_string(&compile_log)
                .expect("read compile log")
                .lines()
                .count(),
            1
        );
        // Wait briefly for the spawned mock-wasmtime script to flush its argv log.
        let mut serve_args = String::new();
        for _ in 0..40 {
            if let Ok(text) = fs::read_to_string(&serve_log)
                && !text.is_empty()
            {
                serve_args = text;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(serve_args.contains("--allow-precompiled"));
        assert!(serve_args.contains("STRIPE_KEY=mabox_stripe_placeholder"));
        assert!(!serve_args.contains("sk_live_never_expose_in_isolate"));
        assert!(serve_args.contains("HTTPS_PROXY=http://127.0.0.1:"));
        assert!(
            dir.join("work/tenants/acme/iso-cas-1/proxy-ca.pem")
                .is_file()
        );

        // 5) Verify TCP readiness probe succeeds cleanly when listener is live and
        //    fails fast on early child exit.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let live_addr = listener.local_addr().expect("local addr");
        let mut sleeper = Command::new("/bin/sh")
            .args(["-c", "exec sleep 10"])
            .spawn()
            .expect("spawn sleeper");
        wait_for_isolate_ready(&mut sleeper, live_addr, Duration::from_millis(500))
            .expect("readiness probe succeeds on open port");
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        drop(listener);

        let closed_addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let mut early_exit = Command::new("/bin/sh")
            .args(["-c", "exit 42"])
            .spawn()
            .expect("spawn exit 42");
        let err = wait_for_isolate_ready(&mut early_exit, closed_addr, Duration::from_millis(500))
            .expect_err("early exit must fail readiness fast");
        assert!(err.to_string().contains("exited early"));

        rt.destroy(&id).expect("destroy cas isolate");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_orphaned_isolates_prunes_stale_tenant_dirs_and_preserves_live_isolates() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = unique_dir("orphan-cleanup");
        let mock_bin = dir.join("mock-wasmtime.sh");
        fs::write(&mock_bin, "#!/bin/sh\nexec sleep 30\n").expect("write mock");
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let wasm_file = dir.join("live.cwasm");
        fs::write(&wasm_file, b"\0asm").expect("write wasm");

        let work_dir = dir.join("work");
        // Seed stale orphaned directories across current `tenants/<tenant>/<id>`
        // and legacy `isolates/<id>` layouts.
        let orphan_acme = work_dir.join("tenants/acme/sb-stale-1");
        let orphan_beta = work_dir.join("tenants/beta/sb-stale-2");
        let orphan_legacy = work_dir.join("isolates/sb-legacy-3");
        fs::create_dir_all(&orphan_acme).expect("mkdir orphan acme");
        fs::create_dir_all(&orphan_beta).expect("mkdir orphan beta");
        fs::create_dir_all(&orphan_legacy).expect("mkdir orphan legacy");
        fs::write(orphan_acme.join("config.capnp"), "stale").expect("write stale");

        let uid_out = Command::new("id").arg("-u").output().expect("id -u");
        let gid_out = Command::new("id").arg("-g").output().expect("id -g");
        let current_user_id: u32 = String::from_utf8_lossy(&uid_out.stdout)
            .trim()
            .parse()
            .expect("uid");
        let current_group_id: u32 = String::from_utf8_lossy(&gid_out.stdout)
            .trim()
            .parse()
            .expect("gid");

        let cfg = IsolateRuntimeConfig::new(&work_dir, IsolateEngineKind::Wasmtime)
            .with_wasmtime_bin(&mock_bin)
            .with_run_as_uid_gid(Some(current_user_id), Some(current_group_id));
        let mut rt = IsolateRuntime::new(cfg).expect("rt");

        let live_id = SandboxId::new("sb-live-1").expect("id");
        let mut policy = SandboxPolicy::default();
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        rt.launch_with_policy(&live_id, &sample_spec(&wasm_file), &policy)
            .expect("launch live isolate with run_as_uid_gid");

        let cleaned = rt.cleanup_orphaned_isolates().expect("cleanup");
        assert_eq!(cleaned, 3);
        assert!(!orphan_acme.exists());
        assert!(!orphan_beta.exists());
        assert!(!work_dir.join("tenants/beta").exists());
        assert!(!orphan_legacy.exists());
        assert!(work_dir.join("tenants/acme/sb-live-1").is_dir());

        rt.destroy(&live_id).expect("destroy live");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_workerd_capnp_config_with_modules_supports_esm_chunks_and_wasm_submodules() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080);
        let modules = vec![
            ("index.js".to_owned(), "index.js".to_owned()),
            ("chunks/util.mjs".to_owned(), "chunks/util.mjs".to_owned()),
            ("core.wasm".to_owned(), "core.wasm".to_owned()),
        ];
        let capnp = build_workerd_capnp_config_with_modules(
            "acme",
            "shop-web",
            addr,
            &modules,
            &BTreeMap::new(),
            "2026-01-01",
            false,
            None,
        );
        assert!(capnp.contains("(name = \"index.js\", esModule = embed \"index.js\")"));
        assert!(
            capnp.contains("(name = \"chunks/util.mjs\", esModule = embed \"chunks/util.mjs\")")
        );
        assert!(capnp.contains("(name = \"core.wasm\", wasm = embed \"core.wasm\")"));
        assert!(capnp.contains("compatibilityDate = \"2026-01-01\""));
        assert!(capnp.contains("169.254.169.254/32"));
    }

    #[test]
    fn start_egress_proxy_injects_mitm_ca_only_when_secrets_configured() {
        use mabox_control::SecretBinding;

        let dir = unique_dir("mitm-ca-gate");
        let cfg = IsolateRuntimeConfig::new(&dir, IsolateEngineKind::Wasmtime)
            .with_secret_override("vault://tok", "real-secret-value");
        let rt = IsolateRuntime::new(cfg).expect("isolate rt");
        let id = SandboxId::new("iso-proxy-ca").expect("id");

        // 1. Domain allowlist only (no secrets): proxy spawns with HTTP_PROXY,
        //    but MUST NOT write proxy-ca.pem or inject SSL_CERT_FILE.
        let sni_dir = dir.join("sni-only");
        fs::create_dir_all(&sni_dir).expect("mkdir sni");
        let mut sni_pol = SandboxPolicy::default();
        sni_pol
            .network
            .allowed_hosts
            .push("api.github.com".to_owned());
        let mut started_sni = rt
            .start_egress_proxy_if_needed(&id, &sni_pol, &sni_dir)
            .expect("start sni proxy");
        assert!(started_sni.handle.is_some());
        assert!(started_sni.env.contains_key("HTTPS_PROXY"));
        assert!(!started_sni.env.contains_key("SSL_CERT_FILE"));
        assert!(!sni_dir.join("proxy-ca.pem").exists());
        if let Some(mut h) = started_sni.handle.take() {
            h.shutdown();
        }

        // 2. Secret binding: proxy MUST write proxy-ca.pem and inject SSL_CERT_FILE.
        let sec_dir = dir.join("with-secret");
        fs::create_dir_all(&sec_dir).expect("mkdir sec");
        let mut sec_pol = sni_pol;
        sec_pol.secrets.push(SecretBinding {
            env_name: "API_TOKEN".to_owned(),
            placeholder: String::new(),
            secret_ref: "vault://tok".to_owned(),
            allowed_hosts: vec!["api.github.com".to_owned()],
        });
        let mut started_sec = rt
            .start_egress_proxy_if_needed(&id, &sec_pol, &sec_dir)
            .expect("start secret proxy");
        assert!(started_sec.handle.is_some());
        assert!(started_sec.env.contains_key("HTTPS_PROXY"));
        assert!(started_sec.env.contains_key("SSL_CERT_FILE"));
        assert!(started_sec.env.contains_key("NODE_EXTRA_CA_CERTS"));
        assert!(sec_dir.join("proxy-ca.pem").is_file());
        if let Some(mut h) = started_sec.handle.take() {
            h.shutdown();
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
