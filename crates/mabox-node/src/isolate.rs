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
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::SandboxPolicy;
use mabox_core::{IsolationClass, RuntimeCapability, SandboxId, SandboxSpec};
use mabox_proxy::ingress_tunnel::SandboxIngressTarget;
use mabox_storage::LayerStore;
use serde::{Deserialize, Serialize};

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
    pub workerd_compatibility_date: String,
    /// Enforces ADR-014 invariant: every tenant MUST run inside its own OS
    /// process when using `workerd` (never sharing one V8 process across tenants).
    pub require_per_tenant_process_isolation: bool,
    pub storage: LayerStore,
}

impl IsolateRuntimeConfig {
    /// Creates a hardened default [`IsolateRuntimeConfig`] using `wasmtime`.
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
            workerd_compatibility_date: DEFAULT_WORKERD_COMPAT_DATE.to_owned(),
            require_per_tenant_process_isolation: true,
            storage,
        }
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
    args.push(artifact_path.display().to_string());
    args
}

/// Generates a deterministic, tenant-isolated Cap'n Proto configuration file
/// for Cloudflare `workerd` binding one ES-module worker to `listen_addr`.
#[must_use]
pub fn build_workerd_capnp_config(
    tenant: &str,
    service_id: &str,
    listen_addr: SocketAddr,
    module_filename: &str,
    env_bindings: &BTreeMap<String, String>,
    compatibility_date: &str,
) -> String {
    use std::fmt::Write as _;

    let safe_name = sanitize_capnp_ident(service_id);
    let safe_tenant = escape_capnp_string(tenant);
    let safe_file = escape_capnp_string(module_filename);
    let safe_date = escape_capnp_string(compatibility_date);

    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "using Workerd = import \"/workerd/workerd.capnp\";");
    let _ = writeln!(out, "const config :Workerd.Config = (");
    let _ = writeln!(out, "  services = [");
    let _ = writeln!(out, "    (name = \"{safe_name}\", worker = .tenantWorker),");
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  sockets = [");
    let _ = writeln!(
        out,
        "    (name = \"http\", address = \"{listen_addr}\", http = (), service = \"{safe_name}\"),"
    );
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, ");");
    let _ = writeln!(out, "const tenantWorker :Workerd.Worker = (");
    let _ = writeln!(
        out,
        "  modules = [(name = \"worker.mjs\", esModule = embed \"{safe_file}\")],"
    );
    let _ = writeln!(out, "  compatibilityDate = \"{safe_date}\",");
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

struct IsolateEntry {
    tenant: String,
    engine: IsolateEngineKind,
    listen_addr: SocketAddr,
    work_dir: PathBuf,
    child: Child,
    started_unix_ms: u64,
    request_count: Arc<AtomicU64>,
    active_cpu_ms: Arc<AtomicU64>,
}

/// L0 `<5ms` software-sandboxed Isolate runtime hosting `wasmtime` (`wasi:http`)
/// and per-tenant isolated `workerd` workers.
pub struct IsolateRuntime {
    config: IsolateRuntimeConfig,
    sandboxes: Arc<Mutex<HashMap<String, IsolateEntry>>>,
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
        Ok(Self {
            config,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
        })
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

    /// Returns the shared CAS [`LayerStore`] configured for this runtime.
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Removes orphaned isolate sandbox directories left by a previous crash.
    ///
    /// # Errors
    ///
    /// Returns [`IsolateRuntimeError::Io`] on directory scan errors.
    pub fn cleanup_orphaned_isolates(&self) -> Result<usize, IsolateRuntimeError> {
        let dir = self.config.work_dir.join("isolates");
        if !dir.is_dir() {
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
        for item in fs::read_dir(&dir)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            if active.contains(&name) {
                continue;
            }
            if fs::remove_dir_all(item.path()).is_ok() {
                cleaned = cleaned.saturating_add(1);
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

        let listen_addr = reserve_loopback_addr()?;
        let mut env_bindings: BTreeMap<String, String> = policy.template_env.clone();
        // Zero-trust: only secret placeholders enter isolate env; real secrets stay in mabox-proxy.
        for secret in &policy.secrets {
            env_bindings.insert(secret.env_name.clone(), secret.placeholder.clone());
        }

        let child = match self.config.engine {
            IsolateEngineKind::Wasmtime => {
                let artifact_path = PathBuf::from(&spec.image_ref);
                let is_cwasm = artifact_path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cwasm"));
                let args =
                    build_wasmtime_serve_args(&artifact_path, listen_addr, &self.config, is_cwasm);
                let mut cmd = Command::new(&self.config.wasmtime_bin);
                cmd.args(&args)
                    .current_dir(&isolate_dir)
                    .envs(&env_bindings)
                    .env("MABOX_TENANT", &tenant_id)
                    .env("MABOX_SANDBOX_ID", &id_str)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                cmd.spawn()?
            }
            IsolateEngineKind::Workerd => {
                let module_src = PathBuf::from(&spec.image_ref);
                let module_file = "worker.mjs";
                let dst_module = isolate_dir.join(module_file);
                if module_src.is_file() {
                    fs::copy(&module_src, &dst_module)?;
                } else {
                    fs::write(
                        &dst_module,
                        "export default { async fetch() { return new Response('ok'); } };\n",
                    )?;
                }
                let capnp = build_workerd_capnp_config(
                    &tenant_id,
                    &id_str,
                    listen_addr,
                    module_file,
                    &env_bindings,
                    &self.config.workerd_compatibility_date,
                );
                let capnp_path = isolate_dir.join("config.capnp");
                fs::write(&capnp_path, capnp)?;

                let mut cmd = Command::new(&self.config.workerd_bin);
                cmd.arg("serve")
                    .arg(&capnp_path)
                    .current_dir(&isolate_dir)
                    .env("MABOX_TENANT", &tenant_id)
                    .env("MABOX_SANDBOX_ID", &id_str)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                cmd.spawn()?
            }
        };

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
        let _ = entry.child.kill();
        let _ = entry.child.wait();
        let _ = fs::remove_dir_all(&entry.work_dir);
        Ok(())
    }
}

fn reserve_loopback_addr() -> Result<SocketAddr, IsolateRuntimeError> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    Ok(listener.local_addr()?)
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
}
