//! Native single-node control daemon.
//!
//! The daemon deliberately exposes a small newline-delimited JSON protocol
//! over stdio or a Unix socket. The protocol carries native control commands,
//! not Kubernetes resources, and can be replaced by gRPC without changing the
//! control or node state machines.

use std::collections::BTreeMap;
use std::env;
use std::fs;
#[cfg(unix)]
use std::io::BufReader;
use std::io::{self, BufRead, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use mabox_control::{
    AuditEvent, ControlError, ControlPlane, ControlState, ControlStore, CreateRequest,
    DesiredState, ExecOperationRef, ExecRecord, ExecRequest as ControlExecRequest, FileStore,
    IdempotencyKey, LsmStore, NodeCommand, NodeCommandKind, NodeEvent, NodeExecResult, NodeId,
    NodeSpec, OperationKind, OperationRef, PersistedExecRequest, PersistedExecResult,
    PersistedOperation, PersistedSandbox, ProfileCatalog, SandboxKey, SandboxPolicy, SandboxRecord,
    SandboxStateWire, SqliteStore, StoreError,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    AppleVzRuntime, AppleVzRuntimeConfig, CloudHypervisorRuntime, CloudHypervisorRuntimeConfig,
    ContainerRuntime, ContainerRuntimeConfig, CrunNetworkMode, CrunRuntime, CrunRuntimeConfig,
    ExecRequest, FirecrackerRuntime, FirecrackerRuntimeConfig, GVisorNetworkMode, GVisorPlatform,
    GVisorRuntime, GVisorRuntimeConfig, InMemoryRuntime, InMemoryRuntimeConfig, IsolateEngineKind,
    IsolateRuntime, IsolateRuntimeConfig, LinuxNamespaceConfig, LinuxNamespaceRuntime,
    LoopbackNode, ManagedRuntime, NodeAgent, RuntimeBackendKind, RuntimeSelection,
    TapNetworkConfig, WslRuntime, WslRuntimeConfig, discover_cloud_hypervisor_bin,
    parse_vfio_pci_allowlist, probe_host_runtime_report, require_firecracker_host,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Health,
    Create {
        tenant: String,
        sandbox: String,
        spec: Box<NodeSpec>,
        #[serde(default)]
        policy: Box<SandboxPolicy>,
        idempotency_key: String,
        now_unix_ms: u64,
    },
    Heartbeat {
        node_id: String,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    },
    Assign {
        tenant: String,
        sandbox: String,
        node_id: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Apply {
        tenant: String,
        sandbox: String,
        spec: Box<NodeSpec>,
        command: NodeCommand,
    },
    Pause {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Resume {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Destroy {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Fork {
        source_tenant: String,
        source_sandbox: String,
        child_tenant: String,
        child_sandbox: String,
        node_id: String,
        idempotency_key: String,
        assign_idempotency_key: String,
        now_unix_ms: u64,
    },
    Get {
        tenant: String,
        sandbox: String,
    },
    Exec {
        tenant: String,
        sandbox: String,
        request_id: u64,
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DaemonStoreKind {
    Sqlite,
    Lsm,
    File,
}

impl DaemonStoreKind {
    fn from_env(raw: Option<&str>, state_dir: &Path) -> Result<Self, String> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value)
                if value.eq_ignore_ascii_case("sqlite")
                    || value.eq_ignore_ascii_case("sqlite3") =>
            {
                Ok(Self::Sqlite)
            }
            Some(value)
                if value.eq_ignore_ascii_case("lsm") || value.eq_ignore_ascii_case("rocksdb") =>
            {
                Ok(Self::Lsm)
            }
            Some(value) if value.eq_ignore_ascii_case("file") => Ok(Self::File),
            Some(value) => Err(format!(
                "unsupported MABOX_DAEMON_STORE={value}; use sqlite, lsm (or rocksdb), or file"
            )),
            None => {
                let legacy_file = state_dir.join("control-state.json");
                let lsm_dir = state_dir.join("control.lsm");
                let sqlite_db = state_dir.join("control.db");
                if legacy_file.exists() && !lsm_dir.exists() && !sqlite_db.exists() {
                    Ok(Self::File)
                } else if lsm_dir.exists() && !sqlite_db.exists() {
                    Ok(Self::Lsm)
                } else {
                    Ok(Self::Sqlite)
                }
            }
        }
    }
}

struct DaemonStore {
    kind: DaemonStoreKind,
    inner: Box<dyn ControlStore>,
}

impl DaemonStore {
    fn open(state_dir: &Path, kind: DaemonStoreKind) -> Result<Self, StoreError> {
        let inner: Box<dyn ControlStore> = match kind {
            DaemonStoreKind::Sqlite => Box::new(SqliteStore::open(state_dir.join("control.db"))?),
            DaemonStoreKind::Lsm => Box::new(LsmStore::open(state_dir.join("control.lsm"))?),
            DaemonStoreKind::File => Box::new(FileStore::new(state_dir.join("control-state.json"))),
        };
        Ok(Self { kind, inner })
    }

    const fn kind(&self) -> DaemonStoreKind {
        self.kind
    }
}

impl ControlStore for DaemonStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        self.inner.load()
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.inner.save(state)
    }

    fn commit(&mut self, before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        self.inner.commit(before, after)
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        self.inner.get_sandbox(key)
    }

    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        self.inner.autopause_due(now_unix_ms)
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        self.inner.audit_events()
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        self.inner.pending_node_commands(node)
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        self.inner.pending_node_execs(node)
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        self.inner.get_operation(operation_id)
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        self.inner.check_ready()
    }

    fn try_record_audit(
        &mut self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        self.inner.try_record_audit(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
    }

    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.inner.try_create_with_policy(request, policy)
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.inner
            .try_heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms)
    }

    fn try_exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ControlExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        self.inner
            .try_exec(key, expected_revision, idempotency_key, request)
    }

    fn try_apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        self.inner.try_apply_node_exec_result(key, result)
    }

    fn try_reconcile_node_restart(&mut self, node: &NodeId) -> Result<Option<u64>, ControlError> {
        self.inner.try_reconcile_node_restart(node)
    }

    fn try_reconcile_node_restart_preserving_at(
        &mut self,
        node: &NodeId,
        preserved_sandboxes: &std::collections::HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<Option<mabox_control::NodeRestartReconcileReport>, ControlError> {
        self.inner
            .try_reconcile_node_restart_preserving_at(node, preserved_sandboxes, at_unix_ms)
    }

    fn try_list_sandboxes_page(
        &self,
        filter: &mabox_control::SandboxListFilter,
    ) -> Result<Option<mabox_control::SandboxListPage>, StoreError> {
        self.inner.try_list_sandboxes_page(filter)
    }

    fn try_list_operations_page(
        &self,
        filter: &mabox_control::OperationListFilter,
    ) -> Result<Option<mabox_control::OperationListPage>, StoreError> {
        self.inner.try_list_operations_page(filter)
    }

    fn try_assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        self.inner
            .try_assign_node(key, node, expected_revision, idempotency_key)
    }

    fn try_apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.inner.try_apply_node_event(key, event)
    }

    fn try_request_node_command(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &NodeCommandKind,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.inner.try_request_node_command(
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
        )
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.inner
            .try_renew_lease(key, expected_revision, extension_ms, now_unix_ms)
    }

    fn try_fork(
        &mut self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.inner
            .try_fork(source, child, idempotency_key, now_unix_ms)
    }
}

struct Daemon {
    control: ControlPlane<DaemonStore>,
    node: LoopbackNode<ManagedRuntime>,
    node_id: NodeId,
}

impl Daemon {
    #[allow(clippy::too_many_lines)]
    fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let cloud_only = env::var("MABOX_CLOUD_ONLY")
            .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
            || env::var("MABOX_PROFILE").is_ok_and(|value| value.eq_ignore_ascii_case("cloud"));
        let requested_runtime = match env::var("MABOX_RUNTIME").ok().as_deref() {
            Some(raw) if !raw.trim().is_empty() => RuntimeSelection::parse(Some(raw))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            _ => RuntimeSelection::Firecracker,
        };
        let host_report = probe_host_runtime_report();
        let backend_kind = requested_runtime
            .resolve(&host_report, cloud_only)
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;
        let state_dir = env::var_os("MABOX_STATE_DIR")
            .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
        fs::create_dir_all(&state_dir)?;
        let node_id =
            NodeId::new(env::var("MABOX_NODE_ID").unwrap_or_else(|_| "single-node".to_owned()))?;
        let store_kind =
            DaemonStoreKind::from_env(env::var("MABOX_DAEMON_STORE").ok().as_deref(), &state_dir)?;
        let store = DaemonStore::open(&state_dir, store_kind)?;
        let profiles = ProfileCatalog::from_env()?;
        let mut runtime = match backend_kind {
            RuntimeBackendKind::Firecracker => {
                let capabilities = require_firecracker_host()?;
                tracing::info!(
                    runtime = "firecracker",
                    kvm = capabilities.kvm,
                    vsock = capabilities.vsock,
                    tun = capabilities.tun,
                    "mabox-daemon ready"
                );
                let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
                let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
                let mut config =
                    FirecrackerRuntimeConfig::new(firecracker_bin, kernel_image, &state_dir);
                if let Ok(boot_args) = env::var("MABOX_BOOT_ARGS") {
                    config.boot_args = boot_args;
                }
                config.storage_config = mabox_node::layer_store_config_from_env();
                config.incremental_snapshots = parse_bool_env_default(
                    env::var("MABOX_INCREMENTAL_SNAPSHOTS").ok().as_deref(),
                    true,
                );
                config.evict_on_pause =
                    parse_bool_env_default(env::var("MABOX_EVICT_ON_PAUSE").ok().as_deref(), false);
                config.uffd_lazy_memory = parse_bool_env_default(
                    env::var("MABOX_UFFD_LAZY_MEMORY").ok().as_deref(),
                    true,
                );
                // Single-node `mabox-daemon` has no remote object store, so skip
                // building remote Range-GET chunk indices by default unless opted in.
                config.chunked_lazy_memory = parse_bool_env_default(
                    env::var("MABOX_CHUNKED_LAZY_MEMORY").ok().as_deref(),
                    false,
                );
                config.tap_network = TapNetworkConfig::from_env()
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                config.pin_physical_cores = parse_bool_env_default(
                    env::var("MABOX_PIN_PHYSICAL_CORES").ok().as_deref(),
                    false,
                );
                config.profiles = profiles;
                ManagedRuntime::Firecracker(Box::new(FirecrackerRuntime::new(config)))
            }
            RuntimeBackendKind::CloudHypervisor => {
                let ch_bin = env::var_os("MABOX_CLOUD_HYPERVISOR_BIN")
                    .map(PathBuf::from)
                    .or_else(|| host_report.cloud_hypervisor.binary.clone())
                    .or_else(discover_cloud_hypervisor_bin)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "cloud-hypervisor binary not found; set MABOX_CLOUD_HYPERVISOR_BIN",
                        )
                    })?;
                let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
                let ch_state_dir = state_dir.join("cloud-hypervisor");
                let mut config =
                    CloudHypervisorRuntimeConfig::new(ch_bin, kernel_image, &ch_state_dir);
                config.storage_config = mabox_node::layer_store_config_from_env();
                config.tap_config = TapNetworkConfig::from_env()
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                config.vfio_pci_allowlist =
                    parse_vfio_pci_allowlist(env::var("MABOX_VFIO_PCI_DEVICES").ok().as_deref())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                let rt = CloudHypervisorRuntime::new(config)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                tracing::info!(
                    runtime = "cloud-hypervisor",
                    vfio_gpus = rt.total_vfio_gpu_count(),
                    "mabox-daemon ready"
                );
                ManagedRuntime::CloudHypervisor(Box::new(rt))
            }
            RuntimeBackendKind::AppleVz => {
                let kernel = host_report.apple_vz.kernel_path.clone().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "apple-vz kernel image missing; run `mabox init`",
                    )
                })?;
                let rootfs = host_report.apple_vz.rootfs_path.clone().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "apple-vz rootfs image missing; run `mabox init`",
                    )
                })?;
                let mut cfg = AppleVzRuntimeConfig::new(state_dir.join("vz"), kernel, rootfs);
                cfg.profiles = profiles.clone();
                tracing::info!(
                    runtime = "apple-vz",
                    save_restore = host_report.apple_vz.save_restore_supported,
                    "mabox-daemon ready"
                );
                ManagedRuntime::AppleVz(Box::new(AppleVzRuntime::new(cfg)))
            }
            RuntimeBackendKind::GVisor => {
                let runsc_bin = host_report
                    .gvisor
                    .binary
                    .clone()
                    .or_else(|| env::var_os("MABOX_RUNSC_BIN").map(PathBuf::from))
                    .unwrap_or_else(|| PathBuf::from("runsc"));
                let default_net = if cfg!(target_os = "linux") {
                    GVisorNetworkMode::Sandbox
                } else {
                    GVisorNetworkMode::None
                };
                let network_mode = match env::var("MABOX_GVISOR_NETWORK") {
                    Ok(raw) if !raw.trim().is_empty() => GVisorNetworkMode::parse(Some(&raw))
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
                    _ => default_net,
                };
                let mut cfg = GVisorRuntimeConfig::new(
                    runsc_bin,
                    state_dir.join("gvisor/bundles"),
                    state_dir.join("gvisor"),
                )
                .with_overlayfs(true)
                .with_pull_remote_oci_images(true)
                .with_network_mode(network_mode);
                cfg.platform =
                    GVisorPlatform::parse(env::var("MABOX_GVISOR_PLATFORM").ok().as_deref())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                cfg.local_dev = true;
                cfg.default_rootfs_dir
                    .clone_from(&host_report.linux_ns.rootfs_dir);
                cfg.profiles = profiles;
                tracing::info!(
                    runtime = "gvisor",
                    platform = cfg.platform.as_str(),
                    network = cfg.network_mode.as_str(),
                    "mabox-daemon ready"
                );
                ManagedRuntime::GVisor(Box::new(GVisorRuntime::new(cfg)))
            }
            RuntimeBackendKind::Crun => {
                let default_rootfs = env::var_os("MABOX_ROOTFS_DIR")
                    .map(PathBuf::from)
                    .or_else(|| host_report.linux_ns.rootfs_dir.clone())
                    .unwrap_or_else(|| state_dir.join("rootfs"));
                let network_mode = resolve_daemon_crun_network_mode(
                    env::var("MABOX_CRUN_NETWORK_MODE").ok().as_deref(),
                )
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                let mut cfg = CrunRuntimeConfig::new(state_dir.join("crun"), default_rootfs)
                    .with_read_only_rootfs(false)
                    .with_allow_tmp_exec(true)
                    .with_pull_remote_oci_images(true)
                    .with_network_mode(network_mode);
                if let Some(bin) = env::var_os("MABOX_CRUN_BIN")
                    .map(PathBuf::from)
                    .or_else(|| host_report.crun.binary.clone())
                {
                    cfg = cfg.with_crun_bin(bin);
                }
                if let Ok(scope) = env::var("MABOX_TRUSTED_TENANT_SCOPE")
                    && !scope.trim().is_empty()
                {
                    cfg = cfg.with_trusted_tenant_scope(scope.trim().to_owned());
                }
                cfg.local_dev = true;
                tracing::info!(
                    runtime = "crun",
                    network = network_mode.as_str(),
                    "mabox-daemon ready"
                );
                ManagedRuntime::Crun(Box::new(CrunRuntime::new(cfg)?))
            }
            RuntimeBackendKind::Isolate => {
                let runtime_sel =
                    RuntimeSelection::parse(env::var("MABOX_RUNTIME").ok().as_deref())
                        .unwrap_or(RuntimeSelection::Isolate);
                let engine = if let Some(preferred) = runtime_sel.preferred_isolate_engine() {
                    preferred
                } else if let Ok(raw) = env::var("MABOX_ISOLATE_ENGINE")
                    && !raw.trim().is_empty()
                {
                    IsolateEngineKind::parse(Some(&raw))
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?
                } else if host_report.isolate.wasmtime_available {
                    IsolateEngineKind::Wasmtime
                } else if host_report.isolate.workerd_available {
                    IsolateEngineKind::Workerd
                } else {
                    IsolateEngineKind::Wasmtime
                };
                let mut cfg = IsolateRuntimeConfig::for_cloud(state_dir.join("isolate"), engine);
                if let Some(bin) = env::var_os("MABOX_WASMTIME_BIN") {
                    cfg = cfg.with_wasmtime_bin(PathBuf::from(bin));
                }
                if let Some(bin) = env::var_os("MABOX_WORKERD_BIN") {
                    cfg = cfg.with_workerd_bin(PathBuf::from(bin));
                }
                tracing::info!(
                    runtime = "isolate",
                    engine = engine.as_str(),
                    "mabox-daemon ready"
                );
                ManagedRuntime::Isolate(Box::new(IsolateRuntime::new(cfg)?))
            }
            RuntimeBackendKind::LinuxNamespace => {
                let rootfs = host_report.linux_ns.rootfs_dir.clone().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "linux-ns rootfs directory missing; run `mabox init`",
                    )
                })?;
                let cfg = LinuxNamespaceConfig::new(state_dir.join("linux-ns"), rootfs);
                tracing::info!(runtime = "linux-ns", "mabox-daemon ready");
                ManagedRuntime::LinuxNamespace(Box::new(LinuxNamespaceRuntime::new(cfg)))
            }
            RuntimeBackendKind::Wsl => {
                let cfg = WslRuntimeConfig::new(state_dir.join("wsl"));
                tracing::info!(runtime = "wsl", "mabox-daemon ready");
                ManagedRuntime::Wsl(Box::new(WslRuntime::new(cfg)))
            }
            RuntimeBackendKind::Container => {
                let engine_bin = host_report
                    .container
                    .binary
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("docker"));
                let mut config = ContainerRuntimeConfig::new(engine_bin, &state_dir)
                    .with_node_id(node_id.to_string());
                config.profiles = profiles;
                tracing::info!(
                    runtime = "container",
                    engine = %config.engine_bin.display(),
                    default_image = %config.default_image,
                    "mabox-daemon ready"
                );
                ManagedRuntime::Container(Box::new(ContainerRuntime::new(config)))
            }
            RuntimeBackendKind::InMemory => {
                tracing::info!(runtime = "in-memory", "mabox-daemon ready");
                ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                    InMemoryRuntimeConfig::default(),
                )))
            }
        };
        tracing::info!(store = ?store.kind(), "mabox-daemon control store opened");
        let reattach_report = runtime
            .reattach_sandboxes()
            .map_err(|err| io::Error::other(err.to_string()))?;
        let preserved = reattach_report.reattached_ids();
        let _ = runtime
            .cleanup_orphans_skipping(&preserved)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let mut control = ControlPlane::new(store);
        let _ = control.reconcile_node_restart_preserving(&node_id, &preserved)?;
        let mut agent = NodeAgent::new(runtime);
        for info in reattach_report.reattached {
            agent.register_reattached_sandbox(info.sandbox_id, info.state, info.last_checkpoint);
        }
        Ok(Self {
            control,
            node: LoopbackNode::new(agent),
            node_id,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::Health => Ok(json!({
                "status": "ok",
                "node_id": self.node_id.to_string(),
                "runtime": self.node.agent().runtime().backend_kind().to_string(),
            })),
            Request::Create {
                tenant,
                sandbox,
                spec,
                policy,
                idempotency_key,
                now_unix_ms,
            } => {
                let key = key(&tenant, &sandbox).map_err(display_error)?;
                let mut effective_policy = if *policy == SandboxPolicy::default() {
                    spec.policy.clone()
                } else {
                    *policy
                };
                effective_policy.ensure_secret_placeholders();
                let result = self
                    .control
                    .create_with_policy(
                        CreateRequest {
                            key,
                            spec: spec.to_spec().map_err(display_error)?,
                            idempotency_key: IdempotencyKey::new(idempotency_key)
                                .map_err(display_error)?,
                            now_unix_ms,
                        },
                        effective_policy,
                    )
                    .map_err(display_error)?;
                Ok(operation_json(&result))
            }
            Request::Heartbeat {
                node_id,
                capacity_cpu,
                capacity_memory_mib,
                now_unix_ms,
            } => {
                self.control
                    .heartbeat(
                        NodeId::new(node_id).map_err(display_error)?,
                        capacity_cpu,
                        capacity_memory_mib,
                        now_unix_ms,
                    )
                    .map_err(display_error)?;
                Ok(json!({ "accepted": true }))
            }
            Request::Assign {
                tenant,
                sandbox,
                node_id,
                expected_revision,
                idempotency_key,
            } => {
                let command = self
                    .control
                    .assign_node(
                        &key(&tenant, &sandbox).map_err(display_error)?,
                        &NodeId::new(node_id).map_err(display_error)?,
                        expected_revision,
                        IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                    )
                    .map_err(display_error)?;
                Ok(json!({ "command": command }))
            }
            Request::Apply {
                tenant,
                sandbox,
                spec,
                command,
            } => {
                let policy = spec.policy.clone();
                let spec = spec.to_spec().map_err(display_error)?;
                self.apply_command(&tenant, &sandbox, &spec, &policy, &command)
            }
            Request::Pause {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
                checkpoint_id,
            } => self.apply_control_command(
                &tenant,
                &sandbox,
                expected_revision,
                IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                |control, key, revision, idem| control.pause(key, revision, idem, checkpoint_id),
            ),
            Request::Resume {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self.apply_control_command(
                &tenant,
                &sandbox,
                expected_revision,
                IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                ControlPlane::resume,
            ),
            Request::Destroy {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self.apply_control_command(
                &tenant,
                &sandbox,
                expected_revision,
                IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                ControlPlane::destroy,
            ),
            Request::Fork {
                source_tenant,
                source_sandbox,
                child_tenant,
                child_sandbox,
                node_id,
                idempotency_key,
                assign_idempotency_key,
                now_unix_ms,
            } => {
                let source = key(&source_tenant, &source_sandbox).map_err(display_error)?;
                let child = key(&child_tenant, &child_sandbox).map_err(display_error)?;
                let forked = self
                    .control
                    .fork(
                        &source,
                        child.clone(),
                        IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                        now_unix_ms,
                    )
                    .map_err(display_error)?;
                let command = self
                    .control
                    .assign_node(
                        &child,
                        &NodeId::new(node_id).map_err(display_error)?,
                        forked.sandbox.revision,
                        IdempotencyKey::new(assign_idempotency_key).map_err(display_error)?,
                    )
                    .map_err(display_error)?;
                self.apply_command(
                    &child_tenant,
                    &child_sandbox,
                    &forked.sandbox.spec,
                    &forked.sandbox.policy,
                    &command,
                )
            }
            Request::Get { tenant, sandbox } => {
                let record = self
                    .control
                    .get(&key(&tenant, &sandbox).map_err(display_error)?)
                    .map_err(display_error)?;
                Ok(record_json(&record))
            }
            Request::Exec {
                tenant,
                sandbox,
                request_id,
                program,
                args,
                cwd,
                env,
                timeout_ms,
            } => {
                let key = key(&tenant, &sandbox).map_err(display_error)?;
                let record = self.control.get(&key).map_err(display_error)?;
                if record.assigned_node.as_ref() != Some(&self.node_id) {
                    return Err("sandbox is not assigned to this node".to_owned());
                }
                let id = SandboxId::new(sandbox).map_err(|error| error.to_string())?;
                let result = self
                    .node
                    .agent_mut()
                    .exec(
                        &id,
                        &ExecRequest {
                            request_id,
                            program,
                            args,
                            cwd,
                            env,
                            timeout_ms,
                        },
                    )
                    .map_err(|error| error.to_string())?;
                Ok(json!({
                    "stdout": String::from_utf8_lossy(&result.stdout),
                    "stderr": String::from_utf8_lossy(&result.stderr),
                    "exit_code": result.exit_code,
                }))
            }
        }
    }

    fn apply_control_command(
        &mut self,
        tenant: &str,
        sandbox: &str,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        request: impl FnOnce(
            &mut ControlPlane<DaemonStore>,
            &SandboxKey,
            u64,
            IdempotencyKey,
        ) -> Result<mabox_control::OperationRef, ControlError>,
    ) -> Result<Value, String> {
        let key = key(tenant, sandbox).map_err(display_error)?;
        let operation = request(&mut self.control, &key, expected_revision, idempotency_key)
            .map_err(display_error)?;
        let command = operation
            .command
            .ok_or_else(|| "operation did not produce a node command".to_owned())?;
        self.apply_command(
            tenant,
            sandbox,
            &operation.sandbox.spec,
            &operation.sandbox.policy,
            &command,
        )
    }

    fn apply_command(
        &mut self,
        tenant: &str,
        sandbox: &str,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        command: &NodeCommand,
    ) -> Result<Value, String> {
        let sandbox_key = key(tenant, sandbox).map_err(display_error)?;
        match self.node.apply_with_policy(command, spec, policy) {
            Ok(event) => {
                let record = self
                    .control
                    .apply_node_event(&sandbox_key, event)
                    .map_err(display_error)?;
                Ok(record_json(&record))
            }
            Err(error) => {
                let error_text = error.to_string();
                let observed = match SandboxId::new(command.sandbox.clone())
                    .ok()
                    .and_then(|id| self.node.agent().sandbox_state(&id))
                    .map(SandboxStateWire::from)
                {
                    Some(SandboxStateWire::Creating | SandboxStateWire::Stopping) | None => {
                        SandboxStateWire::Failed
                    }
                    Some(state) => state,
                };
                let failure_event = NodeEvent {
                    operation_id: command.operation_id.clone(),
                    sandbox: command.sandbox.clone(),
                    generation: command.generation,
                    fence_token: command.fence_token,
                    observed,
                    checkpoint: None,
                    error: Some(error_text.clone()),
                    attestation: None,
                };
                if let Err(apply_err) = self.control.apply_node_event(&sandbox_key, failure_event) {
                    tracing::warn!(
                        tenant = %tenant,
                        sandbox = %sandbox,
                        operation_id = %command.operation_id,
                        error = %apply_err,
                        "failed to record failure node event in control plane"
                    );
                }
                Err(error_text)
            }
        }
    }
}

fn process_line(daemon: &mut Daemon, line: &str) -> String {
    let response = match serde_json::from_str::<Request>(line) {
        Ok(request) => match daemon.handle(request) {
            Ok(result) => Response {
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => Response {
                ok: false,
                result: None,
                error: Some(error),
            },
        },
        Err(error) => Response {
            ok: false,
            result: None,
            error: Some(error.to_string()),
        },
    };
    serde_json::to_string(&response).unwrap_or_else(|error| {
        format!("{{\"ok\":false,\"error\":\"serialization failed: {error}\"}}")
    })
}

fn serve_stdio(mut daemon: Daemon) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let response = process_line(&mut daemon, &line?);
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(unix)]
fn socket_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

#[cfg(unix)]
fn bind_unix_listener(path: &Path) -> io::Result<(UnixListener, fs::File)> {
    let lock_path = socket_lock_path(path);
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "unix socket {} is already locked by another mabox-daemon",
                    path.display()
                ),
            ));
        }
        Err(fs::TryLockError::Error(err)) => return Err(err),
    }

    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "unix socket {} is already served by an active daemon",
                    path.display()
                ),
            ));
        }
        fs::remove_file(path)?;
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok((listener, lock_file))
}

#[cfg(unix)]
fn accept_and_handle_stream(daemon: &mut Daemon, incoming: io::Result<UnixStream>, path: &Path) {
    let stream = match incoming {
        Ok(stream) => stream,
        Err(err) => {
            tracing::warn!(socket = %path.display(), error = %err, "unix accept failed");
            return;
        }
    };
    if let Err(err) = handle_stream(daemon, stream) {
        tracing::warn!(socket = %path.display(), error = %err, "unix client session failed");
    }
}

#[cfg(unix)]
fn serve_unix(
    mut daemon: Daemon,
    path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let (listener, _lock_file) = bind_unix_listener(path)?;
    tracing::info!(socket = %path.display(), "mabox-daemon listening");
    for incoming in listener.incoming() {
        accept_and_handle_stream(&mut daemon, incoming, path);
    }
    Ok(())
}

#[cfg(not(unix))]
fn serve_unix(_daemon: Daemon, _path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    Err("unix socket mode is only supported on Unix platforms; use `mabox dev` or `stdio`".into())
}

#[cfg(unix)]
fn handle_stream(daemon: &mut Daemon, stream: UnixStream) -> io::Result<()> {
    let reader = BufReader::new(stream.try_clone()?);
    let mut writer = io::BufWriter::new(stream);
    for line in reader.lines() {
        let response = process_line(daemon, &line?);
        writeln!(writer, "{response}")?;
        writer.flush()?;
    }
    Ok(())
}

fn key(tenant: &str, sandbox: &str) -> Result<SandboxKey, String> {
    SandboxKey::new(
        tenant.to_owned(),
        SandboxId::new(sandbox.to_owned()).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())
}

fn parse_bool_env_default(raw: Option<&str>, default: bool) -> bool {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value)
            if value.eq_ignore_ascii_case("1")
                || value.eq_ignore_ascii_case("true")
                || value.eq_ignore_ascii_case("yes") =>
        {
            true
        }
        Some(value)
            if value.eq_ignore_ascii_case("0")
                || value.eq_ignore_ascii_case("false")
                || value.eq_ignore_ascii_case("no") =>
        {
            false
        }
        _ => default,
    }
}

fn required_path(name: &str) -> Result<PathBuf, io::Error> {
    env::var_os(name).map(PathBuf::from).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must point to a Firecracker artifact"),
        )
    })
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn operation_json(operation: &mabox_control::OperationRef) -> Value {
    json!({
        "operation_id": operation.operation_id,
        "replayed": operation.replayed,
        "command": operation.command,
        "sandbox": record_json(&operation.sandbox),
    })
}

fn record_json(record: &mabox_control::SandboxRecord) -> Value {
    json!({
        "tenant": record.key.tenant,
        "sandbox": record.key.sandbox.as_str(),
        "image_ref": record.spec.image_ref,
        "desired": format!("{:?}", record.desired),
        "observed": format!("{:?}", record.observed),
        "runtime_generation": record.runtime_generation,
        "fence_token": record.fence_token,
        "assigned_node": record.assigned_node.as_ref().map(ToString::to_string),
        "checkpoint": record.checkpoint,
        "revision": record.revision,
        "lease": record.lease,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    mabox_control::observability::init_tracing("mabox-daemon");
    mabox_node::install_default_crypto_provider();
    let mode = env::args().nth(1).unwrap_or_else(|| "stdio".to_owned());
    match mode.as_str() {
        "stdio" => serve_stdio(Daemon::from_env()?),
        "unix" => {
            let path = env::args()
                .nth(2)
                .map(PathBuf::from)
                .or_else(|| env::var_os("MABOX_SOCKET").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/run/mabox/mabox.sock"));
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            serve_unix(Daemon::from_env()?, &path)
        }
        "-h" | "--help" | "help" => {
            println!(
                "mabox-daemon\n\n  stdio              Run the JSONL native API on stdin/stdout\n  unix [PATH]        Run the same API on a Unix socket\n\nEnvironment\n  MABOX_RUNTIME (default firecracker; local non-cloud mode also accepts auto, apple-vz, linux-ns, wsl, container, in-memory)\n  MABOX_FIRECRACKER_BIN\n  MABOX_KERNEL_IMAGE\n  MABOX_STATE_DIR (default /var/lib/mabox)\n  MABOX_NODE_ID (default single-node)\n  MABOX_DAEMON_STORE (default sqlite, preserving existing control.lsm or legacy control-state.json; accepts sqlite, lsm, rocksdb, file)\n  MABOX_UFFD_LAZY_MEMORY (default true)\n  MABOX_INCREMENTAL_SNAPSHOTS (default true)\n  MABOX_TAP_NETWORKING (default false; enable built-in virtio-net/TAP + nftables L3 networking)\n  MABOX_PIN_PHYSICAL_CORES (default false; pin Firecracker vCPUs onto distinct physical host CPU cores tpc=1)"
            );
            Ok(())
        }
        other => Err(format!("unknown mode {other}").into()),
    }
}

fn resolve_daemon_crun_network_mode(raw_env: Option<&str>) -> Result<CrunNetworkMode, String> {
    if let Some(raw) = raw_env.map(str::trim).filter(|v| !v.is_empty()) {
        return CrunNetworkMode::parse(Some(raw));
    }
    if cfg!(target_os = "linux") {
        Ok(CrunNetworkMode::VethNftables)
    } else {
        Ok(CrunNetworkMode::Airgapped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "mabox-daemon-{prefix}-{}-{seq}-{stamp}",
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
    fn daemon_store_kind_selects_sqlite_by_default_and_preserves_existing_stores() {
        let fresh = TempDir::new("fresh");
        assert_eq!(
            DaemonStoreKind::from_env(None, &fresh.0).expect("default sqlite"),
            DaemonStoreKind::Sqlite
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("sqlite3"), &fresh.0).expect("sqlite3 alias"),
            DaemonStoreKind::Sqlite
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("rocksdb"), &fresh.0).expect("rocksdb alias"),
            DaemonStoreKind::Lsm
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("file"), &fresh.0).expect("explicit file"),
            DaemonStoreKind::File
        );
        assert!(DaemonStoreKind::from_env(Some("mysql"), &fresh.0).is_err());

        // Legacy state directory with control-state.json keeps using FileStore unless overridden.
        let legacy = TempDir::new("legacy");
        fs::write(legacy.0.join("control-state.json"), "{}").expect("write legacy file");
        assert_eq!(
            DaemonStoreKind::from_env(None, &legacy.0).expect("legacy file"),
            DaemonStoreKind::File
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("sqlite"), &legacy.0).expect("explicit sqlite override"),
            DaemonStoreKind::Sqlite
        );

        // Existing control.lsm directory keeps using LsmStore unless overridden.
        let existing_lsm = TempDir::new("existing-lsm");
        fs::create_dir_all(existing_lsm.0.join("control.lsm")).expect("create lsm dir");
        assert_eq!(
            DaemonStoreKind::from_env(None, &existing_lsm.0).expect("existing lsm"),
            DaemonStoreKind::Lsm
        );
    }

    #[test]
    fn daemon_store_round_trips_sqlite_lsm_and_file_backends() {
        for kind in [
            DaemonStoreKind::Sqlite,
            DaemonStoreKind::Lsm,
            DaemonStoreKind::File,
        ] {
            let dir = TempDir::new(&format!("rt-{kind:?}"));
            let store = DaemonStore::open(&dir.0, kind).expect("open store");
            assert_eq!(store.kind(), kind);
            let mut plane = ControlPlane::new(store);
            let sb_key = key("tenant-a", "sb-daemon").expect("key");
            let created = plane
                .create(CreateRequest {
                    key: sb_key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(5),
                    },
                    idempotency_key: IdempotencyKey::new("daemon-create-1").expect("idem"),
                    now_unix_ms: 1_000,
                })
                .expect("create");
            assert!(!created.replayed);
            drop(plane);

            let reopened = ControlPlane::new(DaemonStore::open(&dir.0, kind).expect("reopen"));
            assert_eq!(reopened.get(&sb_key).expect("get").revision, 1);
        }
    }

    fn test_in_memory_daemon(dir: &Path) -> Daemon {
        let store = DaemonStore::open(dir, DaemonStoreKind::File).expect("open test store");
        let control = ControlPlane::new(store);
        let runtime = ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
            InMemoryRuntimeConfig::default(),
        )));
        let node = LoopbackNode::new(NodeAgent::new(runtime));
        Daemon {
            control,
            node,
            node_id: NodeId::new("single-node").expect("node id"),
        }
    }

    #[test]
    fn apply_command_records_failure_node_event_when_runtime_fails() {
        let dir = TempDir::new("apply-failure-event");
        let mut daemon = test_in_memory_daemon(&dir.0);
        let sb_key = key("tenant-a", "sb-fail").expect("key");
        let spec = SandboxSpec {
            image_ref: "/rootfs.ext4".into(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let created = daemon
            .control
            .create(CreateRequest {
                key: sb_key.clone(),
                spec: spec.clone(),
                idempotency_key: IdempotencyKey::new("fail-create-1").expect("idem"),
                now_unix_ms: 1_000,
            })
            .expect("create");
        daemon
            .control
            .heartbeat(daemon.node_id.clone(), 4, 4096, 1_000)
            .expect("heartbeat");
        let start_cmd = daemon
            .control
            .assign_node(
                &sb_key,
                &daemon.node_id,
                created.sandbox.revision,
                IdempotencyKey::new("fail-assign-1").expect("idem"),
            )
            .expect("assign");
        daemon
            .apply_command(
                "tenant-a",
                "sb-fail",
                &spec,
                &SandboxPolicy::default(),
                &start_cmd,
            )
            .expect("start succeeds");

        // Remove the sandbox directly from the runtime so the subsequent Pause fails.
        let id = SandboxId::new("sb-fail").expect("id");
        daemon
            .node
            .agent_mut()
            .destroy(&id)
            .expect("destroy directly in node agent");

        let running_rev = daemon.control.get(&sb_key).expect("get").revision;
        let pause_res = daemon.handle(Request::Pause {
            tenant: "tenant-a".to_owned(),
            sandbox: "sb-fail".to_owned(),
            expected_revision: running_rev,
            idempotency_key: "fail-pause-1".to_owned(),
            checkpoint_id: "cp-fail-1".to_owned(),
        });
        assert!(pause_res.is_err(), "pause should fail when VM is missing");

        // Control plane must have received a failure NodeEvent instead of remaining wedged.
        let after = daemon.control.get(&sb_key).expect("get after failed pause");
        assert_eq!(after.observed, mabox_core::SandboxState::Failed);
    }

    #[cfg(unix)]
    struct ShortSockDir(PathBuf);

    #[cfg(unix)]
    impl ShortSockDir {
        fn new(tag: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Keep Unix socket path well under macOS SUN_LEN (104 bytes) even when TMPDIR is long.
            let dir = PathBuf::from(format!("/tmp/mbx-d-{tag}-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).expect("create short sock dir");
            Self(dir)
        }
    }

    #[cfg(unix)]
    impl Drop for ShortSockDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn bind_unix_listener_rejects_active_socket_and_recovers_stale_socket() {
        let dir = ShortSockDir::new("lk");
        let sock_path = dir.0.join("d.sock");

        let (listener, lock_file) = bind_unix_listener(&sock_path).expect("first bind");
        let second = bind_unix_listener(&sock_path);
        assert!(second.is_err(), "second bind must fail while first is held");
        assert_eq!(second.expect_err("err").kind(), io::ErrorKind::AddrInUse);
        assert!(
            sock_path.exists(),
            "failed second bind must not unlink live socket"
        );

        drop(listener);
        drop(lock_file);

        // Stale socket file left on disk without a holder should be cleaned up and rebound.
        let (rebound, _rebound_lock) =
            bind_unix_listener(&sock_path).expect("rebind over stale socket");
        drop(rebound);
    }

    #[cfg(unix)]
    #[test]
    fn unix_client_error_does_not_terminate_subsequent_requests() {
        let dir = TempDir::new("unix-resilience");
        let sock_dir = ShortSockDir::new("rs");
        let sock_path = sock_dir.0.join("d.sock");
        let mut daemon = test_in_memory_daemon(&dir.0);
        let (listener, _lock_file) = bind_unix_listener(&sock_path).expect("bind");

        // Client 1 writes invalid UTF-8 so `reader.lines()` returns an I/O InvalidData error.
        let mut bad_client = UnixStream::connect(&sock_path).expect("connect bad client");
        bad_client
            .write_all(&[0xff, 0xfe, b'\n'])
            .expect("write invalid utf8");
        drop(bad_client);

        let first = listener.accept().map(|(stream, _)| stream);
        accept_and_handle_stream(&mut daemon, first, &sock_path);

        // Client 2 should still be served cleanly on the same daemon.
        let mut good_client = UnixStream::connect(&sock_path).expect("connect good client");
        good_client
            .write_all(b"{\"op\":\"health\"}\n")
            .expect("write health");
        good_client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");

        let second = listener.accept().map(|(stream, _)| stream);
        accept_and_handle_stream(&mut daemon, second, &sock_path);

        let mut response = String::new();
        io::Read::read_to_string(&mut good_client, &mut response).expect("read health response");
        assert!(response.contains("\"ok\":true"), "got response: {response}");
    }

    #[test]
    fn resolve_daemon_crun_network_mode_defaults_to_veth_on_linux_and_honors_override() {
        let expected_default = if cfg!(target_os = "linux") {
            CrunNetworkMode::VethNftables
        } else {
            CrunNetworkMode::Airgapped
        };
        assert_eq!(
            resolve_daemon_crun_network_mode(None).expect("none"),
            expected_default
        );
        assert_eq!(
            resolve_daemon_crun_network_mode(Some("")).expect("empty"),
            expected_default
        );
        assert_eq!(
            resolve_daemon_crun_network_mode(Some("   ")).expect("blank"),
            expected_default
        );
        assert_eq!(
            resolve_daemon_crun_network_mode(Some("veth")).expect("veth"),
            CrunNetworkMode::VethNftables
        );
        assert_eq!(
            resolve_daemon_crun_network_mode(Some("airgapped")).expect("airgapped"),
            CrunNetworkMode::Airgapped
        );
        assert_eq!(
            resolve_daemon_crun_network_mode(Some("host")).expect("host"),
            CrunNetworkMode::Host
        );
        assert!(resolve_daemon_crun_network_mode(Some("invalid")).is_err());
    }
}
