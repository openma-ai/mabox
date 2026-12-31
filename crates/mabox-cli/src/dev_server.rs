//! Single-process embedded local development server (`mabox dev`).
//!
//! Combines the exact same [`mabox_control::http_server::ControlServer`]
//! (backed by embedded SQLite WAL or LSM via [`mabox_control::ControlRepository`])
//! and the unified consistent-hash sharded parallel [`mabox_node::run_sharded_worker`]
//! engine (shared verbatim with cloud `mabox-node-agent`), connected via a
//! zero-JSON typed in-process [`DirectControlTransport`].
//!
//! Local scaling features:
//! - Zero-JSON in-process poll/event dispatch directly against [`ControlServer`].
//! - Parallel multi-sandbox lifecycle execution across consistent-hash shards
//!   (bounded by `--concurrency`) so burst creates/forks/pauses never serialize.
//! - Lock-free concurrent guest `exec` (`ConcurrentExecHandle`) even when
//!   multiple callers target the exact same running sandbox simultaneously.
//! - Safe high-density local CPU/memory overcommit (`--cpu-overcommit`,
//!   `--memory-overcommit`) guarded by live host RAM pressure (`vm_stat` on
//!   macOS, `/proc/meminfo` on Linux) and automatic `virtio-balloon` reclaim.
//! - Background golden hardware snapshot pre-warming + `evict_on_pause` on
//!   macOS Apple `Virtualization.framework`.

use std::collections::HashSet;
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use mabox_control::http_server::{
    ControlServer, HttpUpgradeInterceptor, TypedNodePoll, TypedNodePollWithInventory,
    serve_on_listener_with_upgrade_interceptor,
};
use mabox_control::{
    CheckpointDeleteEvent, DataRpcResultPayload, ExecSignalEvent, IsolationClass, NodeEvent,
    NodeExecResult, OutputStream, ProfileCatalog, RuntimeCapability, TemplateBuildEvent,
    default_micro_vm_capabilities, normalize_runtime_capabilities,
};
use mabox_node::private_mesh::{MeshAutoWakeCallback, MeshAutoWakeRequest};
use mabox_node::{
    AppleVzRuntime, AppleVzRuntimeConfig, CloudHypervisorRuntime, CloudHypervisorRuntimeConfig,
    ContainerRuntime, ContainerRuntimeConfig, ControlTransport, CrunNetworkMode, CrunRuntime,
    CrunRuntimeConfig, DEFAULT_DRAIN_CONCURRENCY, DEFAULT_WORKER_SHARDS, DormantFsHandler,
    FirecrackerRuntime, FirecrackerRuntimeConfig, GVisorNetworkMode, GVisorPlatform, GVisorRuntime,
    GVisorRuntimeConfig, InMemoryRuntime, InMemoryRuntimeConfig, IsolateEngineKind, IsolateRuntime,
    IsolateRuntimeConfig, LinuxNamespaceConfig, LinuxNamespaceRuntime, LoopbackNode,
    ManagedRuntime, NodeAgent, NodePrivateMeshManager, NodeShard, OvercommitConfig,
    RuntimeBackendKind, RuntimeSelection, SandboxTelemetrySnapshot, ShardedWorkerConfig,
    WorkerPollRequest, WorkerPollResponse, WslRuntime, WslRuntimeConfig,
    compute_worker_advertised_capacity, detect_local_host_memory_info,
    discover_cloud_hypervisor_bin, parse_vfio_pci_allowlist, probe_host_runtime_report,
    run_sharded_worker,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

const LOCAL_LONG_POLL_WAIT_MS: u64 = 1_500;
static METADATA_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default local CPU oversubscription multiplier (maximizes local sandbox density).
pub const DEFAULT_LOCAL_CPU_OVERCOMMIT: f64 = 8.0;
/// Default local memory oversubscription multiplier.
pub const DEFAULT_LOCAL_MEMORY_OVERCOMMIT: f64 = 4.0;
/// Default hard host physical RAM watermark (%) above which new placement soft-cordons.
pub const DEFAULT_LOCAL_MAX_HOST_MEM_PCT: u8 = 90;
/// Default soft host physical RAM watermark (%) that triggers `virtio-balloon` reclaim.
pub const DEFAULT_LOCAL_BALLOON_RECLAIM_PCT: u8 = 75;

/// Embedded metadata store used by `mabox dev`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalStoreKind {
    #[default]
    Sqlite,
    Lsm,
}

impl LocalStoreKind {
    /// Parses a `--store` or `MABOX_LOCAL_STORE` value (`sqlite` or `lsm`).
    ///
    /// # Errors
    ///
    /// Returns an error if the store selector is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Sqlite);
        };
        match value.to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "lsm" | "rocksdb" | "fjall" => Ok(Self::Lsm),
            other => Err(format!(
                "unsupported local store {other:?}; use sqlite or lsm"
            )),
        }
    }
}

impl fmt::Display for LocalStoreKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite => formatter.write_str("sqlite"),
            Self::Lsm => formatter.write_str("lsm"),
        }
    }
}

/// Docker CLI context registration posture for `mabox dev --docker-sock`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DockerContextMode {
    /// Do not touch `$DOCKER_CONFIG` (default for library callers / tests).
    #[default]
    Disabled,
    /// Register the `mabox` Docker CLI context without changing `currentContext`.
    Register,
    /// Register the `mabox` Docker CLI context and set `"currentContext": "mabox"`.
    RegisterAndUse,
}

/// Configuration for `mabox dev`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct DevServerOptions {
    pub addr: String,
    pub state_dir: PathBuf,
    pub state_dir_explicit: bool,
    pub node_id: String,
    pub runtime: RuntimeSelection,
    pub store: LocalStoreKind,
    pub default_image: Option<String>,
    pub capacity_cpu: Option<u32>,
    pub capacity_memory_mib: Option<u64>,
    pub concurrency: Option<usize>,
    pub cpu_overcommit: f64,
    pub memory_overcommit: f64,
    pub max_host_memory_pct: u8,
    pub balloon_reclaim_pct: u8,
    pub golden_snapshots: bool,
    pub evict_on_pause: bool,
    pub quiet: bool,
    pub auto_exit_idle_secs: Option<u64>,
    pub console_dir: Option<PathBuf>,
    /// Optional opt-in Docker Engine API Unix-domain socket path (`~/.mabox/docker.sock`).
    pub docker_sock: Option<PathBuf>,
    /// Docker CLI context registration posture when `docker_sock` is active.
    pub docker_context_mode: DockerContextMode,
}

/// Discovers a pre-built console bundle (`index.html`) from `MABOX_CONSOLE_DIR`,
/// `./console/dist`, or `<exe_dir>/../../console/dist`.
#[must_use]
pub fn detect_local_console_dir() -> Option<PathBuf> {
    if let Some(env_dir) = env::var_os("MABOX_CONSOLE_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.join("index.html").is_file())
    {
        return Some(env_dir);
    }
    if let Ok(cwd) = env::current_dir() {
        let candidate = cwd.join("console").join("dist");
        if candidate.join("index.html").is_file() {
            return Some(candidate);
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(workspace_root) = exe.parent().and_then(Path::parent).and_then(Path::parent)
    {
        let candidate = workspace_root.join("console").join("dist");
        if candidate.join("index.html").is_file() {
            return Some(candidate);
        }
    }
    None
}

impl DevServerOptions {
    /// Returns the default high-scaling local configuration.
    #[must_use]
    pub fn local_defaults(
        addr: String,
        state_dir: PathBuf,
        node_id: String,
        runtime: RuntimeSelection,
        store: LocalStoreKind,
    ) -> Self {
        Self {
            addr,
            state_dir,
            state_dir_explicit: false,
            node_id,
            runtime,
            store,
            default_image: None,
            capacity_cpu: None,
            capacity_memory_mib: None,
            concurrency: None,
            cpu_overcommit: DEFAULT_LOCAL_CPU_OVERCOMMIT,
            memory_overcommit: DEFAULT_LOCAL_MEMORY_OVERCOMMIT,
            max_host_memory_pct: DEFAULT_LOCAL_MAX_HOST_MEM_PCT,
            balloon_reclaim_pct: DEFAULT_LOCAL_BALLOON_RECLAIM_PCT,
            golden_snapshots: true,
            evict_on_pause: true,
            quiet: false,
            auto_exit_idle_secs: None,
            console_dir: detect_local_console_dir(),
            docker_sock: None,
            docker_context_mode: DockerContextMode::Disabled,
        }
    }

    fn overcommit_config(&self) -> OvercommitConfig {
        OvercommitConfig {
            cpu_ratio: self.cpu_overcommit.max(1.0),
            memory_ratio: self.memory_overcommit.max(1.0),
            host_memory_reserve_mib: 512,
            max_host_memory_utilization_pct: self.max_host_memory_pct,
            max_host_cpu_utilization_pct: 0,
            balloon_reclaim_threshold_pct: self.balloon_reclaim_pct,
            max_allocated_cpu: 0,
            max_allocated_memory_mib: 0,
            ..OvercommitConfig::default()
        }
    }
}

/// Metadata written under `<state_dir>/local-node.json` so CLI commands like
/// `mabox shell` can discover local container engine parameters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalNodeMetadata {
    pub endpoint: String,
    pub node_id: String,
    pub runtime: RuntimeBackendKind,
    #[serde(default)]
    pub store: LocalStoreKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_bin: Option<String>,
}

/// Zero-JSON in-process [`ControlTransport`] dispatching typed polls, events,
/// and exec completions directly against an embedded [`ControlServer`].
#[derive(Clone)]
struct DirectControlTransport {
    server: Arc<ControlServer>,
}

impl DirectControlTransport {
    fn new(server: Arc<ControlServer>) -> Self {
        Self { server }
    }
}

impl ControlTransport for DirectControlTransport {
    async fn poll(&self, request: WorkerPollRequest) -> Result<WorkerPollResponse, String> {
        let out = self
            .server
            .poll_node_with_inventory_typed(TypedNodePollWithInventory {
                poll: TypedNodePoll {
                    node_id: request.node_id,
                    capacity_cpu: request.capacity_cpu,
                    capacity_memory_mib: request.capacity_memory_mib,
                    now_unix_ms: request.now_unix_ms,
                    restarted: request.restarted,
                    wait_ms: request.wait_ms,
                    physical_cpu: request.physical_cpu,
                    physical_memory_mib: request.physical_memory_mib,
                    host_memory_used_pct: request.host_memory_used_pct,
                    host_cpu_used_pct: request.host_cpu_used_pct,
                    preempting: request.preempting,
                    pool: request.pool,
                    availability_zone: request.availability_zone,
                    role: request.role,
                    active_ingress_sandboxes: request.active_ingress_sandboxes,
                    recent_activity_sandboxes: request.recent_activity_sandboxes,
                    cached_artifacts: request.cached_artifacts,
                    peer_advertise_addr: request.peer_advertise_addr,
                    mesh_advertise_addr: request.mesh_advertise_addr,
                    release_id: request.release_id,
                    agent_version: request.agent_version,
                    supported_compat_classes: request.supported_compat_classes,
                    reattach_capable: request.reattach_capable,
                    reattach_mode: request.reattach_mode,
                    reattached_sandboxes: request.reattached_sandboxes,
                    preserved_sandboxes: request.preserved_sandboxes,
                    supports_direct_exec: request.supports_direct_exec,
                    isolation_classes: request.isolation_classes,
                    capabilities: request.capabilities,
                    capacity_cpu_millicores: request.capacity_cpu_millicores,
                    capacity_gpus: request.capacity_gpus,
                    gpu_model: request.gpu_model,
                    gpu_vram_mib: request.gpu_vram_mib,
                    cuda_driver_version: request.cuda_driver_version,
                    gpu_arch: request.gpu_arch,
                    cuda_checkpoint_available: request.cuda_checkpoint_available,
                    trusted_tenant_scope: request.trusted_tenant_scope,
                    host_zram: request.host_zram,
                    surplus_telemetry: request.surplus_telemetry,
                    rdma_topology_domain: None,
                    attestation_public_key: request.attestation_public_key,
                    in_flight_operation_ids: request.in_flight_operation_ids,
                },
                live_sandboxes: request.live_sandboxes,
            })
            .await
            .map_err(|error| error.to_string())?;
        Ok(WorkerPollResponse {
            commands: out.poll.commands,
            execs: out.poll.execs,
            edge_tunnel_addrs: Vec::new(),
            template_builds: out.poll.template_builds,
            checkpoint_deletes: out.poll.checkpoint_deletes,
            volume_deletes: out.poll.volume_deletes,
            volume_forks: out.volume_forks,
            exec_signals: out.poll.exec_signals,
            data_rpcs: out.poll.data_rpcs,
            artifact_prewarms: out.poll.artifact_prewarms,
            private_networks: out.poll.private_networks,
            cache_nodes: out.poll.cache_nodes,
            orphan_reaps: out.orphan_reaps,
        })
    }

    async fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
    ) -> Result<(), String> {
        self.post_event_with_durability(tenant, sandbox, event, telemetry, None)
            .await
    }

    async fn post_event_with_durability(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
    ) -> Result<(), String> {
        self.post_event_with_metadata(
            tenant,
            sandbox,
            event,
            telemetry,
            checkpoint_remote_state,
            None,
        )
        .await
    }

    async fn post_event_with_metadata(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
        restore_outcome: Option<mabox_control::RestoreOutcome>,
    ) -> Result<(), String> {
        self.server
            .apply_node_event_typed_with_outcome(
                &tenant,
                &sandbox,
                &event,
                telemetry.proxy_egress_bytes,
                telemetry.paused_storage_bytes,
                checkpoint_remote_state,
                restore_outcome,
            )
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_checkpoint_durability_event(
        &self,
        event: mabox_control::CheckpointDurabilityEvent,
    ) -> Result<(), String> {
        self.server
            .apply_checkpoint_durability_event_typed(&event)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> Result<(), String> {
        self.server
            .apply_exec_result_typed(&tenant, &sandbox, &result)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_template_event(&self, event: TemplateBuildEvent) -> Result<(), String> {
        self.server
            .apply_template_build_event_typed(&event)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_checkpoint_delete_event(
        &self,
        event: CheckpointDeleteEvent,
    ) -> Result<(), String> {
        self.server
            .apply_checkpoint_delete_event_typed(&event)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_emergency_checkpoint(
        &self,
        report: mabox_control::EmergencyCheckpointReport,
    ) -> Result<(), String> {
        self.server
            .apply_emergency_checkpoint_typed(&report)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn post_emergency_checkpoint_returning(
        &self,
        report: mabox_control::EmergencyCheckpointReport,
    ) -> Result<Option<mabox_node::PeerHandoffStatus>, String> {
        let rec = self
            .server
            .apply_emergency_checkpoint_typed(&report)
            .await
            .map_err(|error| error.to_string())?;
        Ok(Some(mabox_node::PeerHandoffStatus {
            observed: rec.observed,
            assigned_node: rec.assigned_node.map(|n| n.as_str().to_owned()),
            runtime_generation: rec.runtime_generation,
        }))
    }

    async fn get_sandbox_handoff_status(
        &self,
        tenant: String,
        sandbox: String,
    ) -> Result<Option<mabox_node::PeerHandoffStatus>, String> {
        match self.server.get_sandbox_typed(&tenant, &sandbox).await {
            Ok(rec) => Ok(Some(mabox_node::PeerHandoffStatus {
                observed: rec.observed,
                assigned_node: rec.assigned_node.map(|n| n.as_str().to_owned()),
                runtime_generation: rec.runtime_generation,
            })),
            Err(mabox_control::ControlError::NotFound(_)) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn post_exec_chunk(
        &self,
        operation_id: String,
        stream: OutputStream,
        data: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        self.server
            .push_exec_chunk_typed(&operation_id, stream, data);
        std::future::ready(Ok(()))
    }

    fn post_exec_signal_event(
        &self,
        event: ExecSignalEvent,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let _ = self.server.apply_exec_signal_event_typed(event);
        std::future::ready(Ok(()))
    }

    fn take_data_rpc_upload_body(
        &self,
        rpc_id: String,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send {
        std::future::ready(
            self.server
                .take_data_rpc_upload_body_typed(&rpc_id)
                .map(|b| b.to_vec())
                .ok_or_else(|| format!("missing upload body for data RPC {rpc_id}")),
        )
    }

    async fn download_template_blob(
        &self,
        sha256: String,
        dest_path: PathBuf,
    ) -> Result<(), String> {
        let Some(src) = self.server.template_blob_path(&sha256) else {
            return Err(format!(
                "template blob {sha256} not found on local control server"
            ));
        };
        tokio::fs::copy(&src, &dest_path)
            .await
            .map(|_| ())
            .map_err(|e| format!("failed staging local template blob {sha256}: {e}"))
    }

    async fn post_data_rpc_chunk(&self, rpc_id: String, chunk: Vec<u8>) -> Result<(), String> {
        if self
            .server
            .push_data_rpc_chunk_typed(&rpc_id, chunk.into())
            .await
        {
            Ok(())
        } else {
            Err(format!("data RPC download stream {rpc_id} closed"))
        }
    }

    fn complete_data_rpc(
        &self,
        rpc_id: String,
        result: DataRpcResultPayload,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let _ = self.server.complete_data_rpc_typed(&rpc_id, result);
        std::future::ready(Ok(()))
    }

    fn node_notifier(&self, node_id: &str) -> Option<Arc<Notify>> {
        Some(self.server.node_notifier(node_id))
    }
}

/// Handle to a running embedded dev server (used by tests and `mabox dev`).
pub struct RunningDevServer {
    pub addr: SocketAddr,
    pub backend: RuntimeBackendKind,
    pub store: LocalStoreKind,
    pub storage_mode: Option<String>,
    pub node_id: String,
    pub concurrency: usize,
    pub advertised_cpu: u32,
    pub advertised_memory_mib: u64,
    pub(crate) control_server: Arc<ControlServer>,
    pub private_mesh: Option<Arc<NodePrivateMeshManager>>,
    pub console_enabled: bool,
    pub docker_sock: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    http_task: Option<tokio::task::JoinHandle<io::Result<()>>>,
    worker_task: Option<tokio::task::JoinHandle<()>>,
    ingress_task: Option<tokio::task::JoinHandle<()>>,
    docker_shim: Option<crate::docker_api::DockerShimHandle>,
}

impl RunningDevServer {
    /// Signals graceful shutdown and waits for both HTTP and worker tasks to drain.
    pub async fn shutdown(mut self) {
        if let Some(mesh) = &self.private_mesh {
            mesh.shutdown();
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(shim) = self.docker_shim.take() {
            shim.shutdown().await;
        }
        if let Some(ingress_task) = self.ingress_task.take() {
            let _ = ingress_task.await;
        }
        if let Some(http_task) = self.http_task.take() {
            let _ = http_task.await;
        }
        if let Some(worker_task) = self.worker_task.take() {
            let _ = worker_task.await;
        }
    }
}

impl Drop for RunningDevServer {
    fn drop(&mut self) {
        if let Some(mesh) = &self.private_mesh {
            mesh.shutdown();
        }
        let _ = self.shutdown_tx.send(true);
        drop(self.docker_shim.take());
        if let Some(ingress_task) = self.ingress_task.take() {
            ingress_task.abort();
        }
        if let Some(http_task) = self.http_task.take() {
            http_task.abort();
        }
        if let Some(worker_task) = self.worker_task.take() {
            worker_task.abort();
        }
    }
}

/// Returns the default per-user state directory (`~/.mabox/state` or temp fallback).
#[must_use]
pub fn default_local_state_dir() -> PathBuf {
    if let Some(dir) = env::var_os("MABOX_STATE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(home) = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(".mabox").join("state");
    }
    env::temp_dir().join("mabox-state")
}

/// Reads the local node metadata written by `mabox dev`, if present.
#[must_use]
pub fn read_local_node_metadata(state_dir: &Path) -> Option<LocalNodeMetadata> {
    let raw = fs::read(state_dir.join("local-node.json")).ok()?;
    serde_json::from_slice(&raw).ok()
}

struct GoldenBaker {
    backend_kind: RuntimeBackendKind,
    host_report: mabox_node::HostRuntimeReport,
    options: DevServerOptions,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    profiles: ProfileCatalog,
    seen_shapes: StdMutex<HashSet<(u8, u32)>>,
}

impl GoldenBaker {
    fn maybe_bake_async(self: &Arc<Self>, vcpu_count: u8, memory_mib: u32) {
        if self.backend_kind != RuntimeBackendKind::AppleVz || !self.options.golden_snapshots {
            return;
        }
        let shape = (vcpu_count.max(1), memory_mib.max(128));
        {
            let Ok(mut seen) = self.seen_shapes.lock() else {
                return;
            };
            if !seen.insert(shape) {
                return;
            }
        }
        let baker = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            if let Ok((mut runtime, _)) = build_managed_runtime(
                baker.backend_kind,
                &baker.host_report,
                &baker.options,
                baker.capacity_cpu,
                baker.capacity_memory_mib,
                baker.profiles.clone(),
            ) && let Ok(true) = runtime.prewarm_golden(shape.0, shape.1)
            {
                eprintln!(
                    "mabox dev pre-baked golden hardware snapshot shape={}vCPU/{}MiB",
                    shape.0, shape.1
                );
            }
        });
    }
}

/// Starts the embedded single-process `mabox dev` server on the configured
/// TCP address and returns a handle once bound and registered.
///
/// # Errors
///
/// Returns an error if no isolated local runtime is available, the embedded
/// control store cannot be opened, or binding the HTTP listener fails.
fn maybe_resolve_dev_state_dir(
    backend_kind: RuntimeBackendKind,
    state_dir: &Path,
    state_dir_explicit: bool,
) -> io::Result<(PathBuf, bool)> {
    if backend_kind != RuntimeBackendKind::Crun {
        return Ok((state_dir.to_path_buf(), false));
    }
    let resolved = mabox_node::resolve_crun_dev_state_dir(state_dir, state_dir_explicit)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let redirected = resolved != state_dir;
    Ok((resolved, redirected))
}

#[allow(clippy::too_many_lines)]
pub async fn start_dev_server(
    mut options: DevServerOptions,
) -> Result<RunningDevServer, Box<dyn std::error::Error>> {
    let host_report = probe_host_runtime_report();
    let backend_kind = options
        .runtime
        .resolve(&host_report, false)
        .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;

    let (resolved_state_dir, redirected) =
        maybe_resolve_dev_state_dir(backend_kind, &options.state_dir, options.state_dir_explicit)?;
    if redirected {
        eprintln!(
            "mabox dev: default state-dir {} is under a non-traversable ancestor for crun user namespaces; using {} instead",
            options.state_dir.display(),
            resolved_state_dir.display()
        );
    }
    options.state_dir = resolved_state_dir;

    // Bind the HTTP listener BEFORE opening state stores or cleaning up orphan
    // runtimes so a second `mabox dev` instance fails fast with `AddrInUse`
    // instead of terminating live sandboxes owned by the first instance.
    let listener = TcpListener::bind(&options.addr).await?;
    let local_addr = listener.local_addr()?;

    fs::create_dir_all(&options.state_dir)?;
    let console_dir = options
        .console_dir
        .clone()
        .filter(|dir| dir.join("index.html").is_file());
    let console_enabled = console_dir.is_some();
    let server = match options.store {
        LocalStoreKind::Sqlite => {
            let db_path = options.state_dir.join("control.db");
            Arc::new(
                ControlServer::open_local_sqlite(&db_path)
                    .map_err(io::Error::other)?
                    .with_console_dir(console_dir),
            )
        }
        LocalStoreKind::Lsm => {
            let lsm_dir = options.state_dir.join("control.lsm");
            Arc::new(
                ControlServer::open_local_lsm(&lsm_dir)
                    .map_err(io::Error::other)?
                    .with_console_dir(console_dir),
            )
        }
    };

    let physical_cpu_usize =
        std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    let physical_cpu = u32::try_from(physical_cpu_usize).unwrap_or(u32::MAX);
    let overcommit = options.overcommit_config();
    let default_concurrency = physical_cpu_usize.saturating_mul(2).clamp(16, 32);
    let concurrency = options.concurrency.unwrap_or(default_concurrency).max(1);
    let shard_count = if backend_kind == RuntimeBackendKind::InMemory {
        1
    } else {
        DEFAULT_WORKER_SHARDS
    };

    let profiles = ProfileCatalog::from_env()?;
    let (local_isolation_classes, local_capabilities) =
        local_dev_advertised_isolation_and_capabilities(backend_kind);
    let wake_server = Arc::clone(&server);
    let auto_wake: MeshAutoWakeCallback = Arc::new(move |req: MeshAutoWakeRequest| {
        let srv = Arc::clone(&wake_server);
        Box::pin(async move {
            let ep = srv
                .wake_private_network_sandbox_typed(
                    &req.tenant,
                    &req.target_sandbox_id,
                    &req.network_id,
                    10_000,
                )
                .await
                .map_err(|e| e.to_string())?;
            mabox_node::private_mesh::convert_endpoint_to_target(&ep).ok_or_else(|| {
                format!(
                    "auto-wake target {} returned invalid private mesh IP",
                    req.target_sandbox_id
                )
            })
        })
    });
    let private_mesh =
        NodePrivateMeshManager::start_local_single_node(&options.node_id, Some(auto_wake))
            .await
            .ok()
            .map(Arc::new);
    let mesh_advertise_addr = private_mesh.as_ref().map(|m| m.advertise_addr().to_owned());

    let mut worker_config = ShardedWorkerConfig {
        node_id: options.node_id.clone(),
        pool: mabox_control::DEFAULT_POOL_ID.to_owned(),
        availability_zone: None,
        role: mabox_control::NodeRole::Compute,
        physical_cpu,
        overcommit,
        explicit_cpu: options.capacity_cpu,
        explicit_memory_mib: options.capacity_memory_mib,
        fallback_memory_mib: None,
        scale_explicit_with_overcommit: false,
        lifecycle_concurrency: concurrency,
        exec_concurrency: concurrency.saturating_mul(4).max(32),
        drain_concurrency: DEFAULT_DRAIN_CONCURRENCY,
        long_poll_ms: Some(LOCAL_LONG_POLL_WAIT_MS),
        active_long_poll_ms: None,
        active_long_poll_grace: Duration::ZERO,
        idle_poll_initial: Duration::from_millis(25),
        idle_poll_max: Duration::from_millis(250),
        local_gc_interval: match std::env::var("MABOX_DEV_GC_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(Duration::from_secs(300)),
        },
        remote_gc_interval: None,
        cloud_only: false,
        cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
        allowed_rootfs_dirs: Vec::new(),
        profiles: profiles.clone(),
        log_prefix: "mabox dev",
        on_sandbox_started: None,
        preemption_checker: None,
        ingress_registry: None,
        on_edge_tunnel_addrs: None,
        release_id: env!("CARGO_PKG_VERSION").to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_compat_classes: Vec::new(),
        reattach_capable: false,
        initial_reattached_sandboxes: Vec::new(),
        preserved_sandboxes: Vec::new(),
        handover_flag: None,
        preserve_on_shutdown: false,
        checkpoint_on_shutdown: true,
        drain_strategy: None,
        drain_handoff_timeout: None,
        peer_advertise_addr: None,
        peer_hints: None,
        metrics: None,
        isolation_classes: local_isolation_classes,
        capabilities: local_capabilities,
        capacity_cpu_millicores: 0,
        capacity_gpus: 0,
        gpu_model: None,
        gpu_vram_mib: 0,
        cuda_driver_version: None,
        gpu_arch: None,
        cuda_checkpoint_available: false,
        trusted_tenant_scope: None,
        dormant_handler: Some(Arc::new(DormantFsHandler::new())),
        mesh_advertise_addr,
        private_mesh: private_mesh.clone(),
        vfs_manager: None,
        peer_client_config: None,
        attestation_signer: None,
        lifecycle_events: None,
        surplus_controller: None,
    };
    let (advertised_cpu, advertised_memory_mib) = compute_worker_advertised_capacity(
        &worker_config,
        detect_local_host_memory_info().as_ref(),
    );

    let (first_runtime, container_engine_name) = build_managed_runtime(
        backend_kind,
        &host_report,
        &options,
        advertised_cpu,
        advertised_memory_mib,
        profiles.clone(),
    )?;
    let storage_mode = managed_runtime_storage_mode(&first_runtime);
    let runtime_bin = managed_runtime_binary(&first_runtime);
    let cleaned = first_runtime.cleanup_orphans()?;
    if cleaned > 0 {
        eprintln!("mabox dev cleaned up {cleaned} orphaned sandbox runtime(s)");
    }

    let mut shard_vec: Vec<NodeShard> = Vec::with_capacity(shard_count);
    shard_vec.push(Arc::new(AsyncMutex::new(LoopbackNode::new(
        NodeAgent::new(first_runtime),
    ))));
    for _ in 1..shard_count {
        let (rt, _) = build_managed_runtime(
            backend_kind,
            &host_report,
            &options,
            advertised_cpu,
            advertised_memory_mib,
            profiles.clone(),
        )?;
        shard_vec.push(Arc::new(AsyncMutex::new(LoopbackNode::new(
            NodeAgent::new(rt),
        ))));
    }
    let shards = Arc::new(shard_vec);

    let meta = LocalNodeMetadata {
        endpoint: format!("http://{local_addr}"),
        node_id: options.node_id.clone(),
        runtime: backend_kind,
        store: options.store,
        container_engine: container_engine_name.clone(),
        runtime_bin,
    };
    let _ = write_local_node_metadata_atomic(&options.state_dir, &meta);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if backend_kind == RuntimeBackendKind::AppleVz && options.golden_snapshots {
        let baker = Arc::new(GoldenBaker {
            backend_kind,
            host_report: host_report.clone(),
            options: options.clone(),
            capacity_cpu: advertised_cpu,
            capacity_memory_mib: advertised_memory_mib,
            profiles: profiles.clone(),
            seen_shapes: StdMutex::new(HashSet::new()),
        });
        // Non-blocking background pre-bake of the default 1 vCPU / 256 MiB
        // hardware golden snapshot so burst scaling skips kernel boot.
        baker.maybe_bake_async(1, 256);
        let baker_hook = Arc::clone(&baker);
        worker_config.on_sandbox_started = Some(Arc::new(move |vcpu, mem| {
            baker_hook.maybe_bake_async(vcpu, mem);
        }));
    }

    // Register the local worker node BEFORE accepting HTTP requests so that
    // the very first `/healthz` 200 OK guarantees a schedulable node exists.
    let transport = DirectControlTransport::new(Arc::clone(&server));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let worker_shutdown = shutdown_rx.clone();
    let worker_shards = Arc::clone(&shards);
    let worker_task = tokio::spawn(async move {
        let _ = run_sharded_worker(
            transport,
            worker_shards,
            worker_config,
            worker_shutdown,
            Some(ready_tx),
        )
        .await;
    });
    let _ = ready_rx.await;

    let ingress_manager = Arc::new(crate::dev_ingress::LocalIngressManager::new(
        Arc::clone(&server),
        Arc::clone(&shards),
    ));
    let ingress_task = crate::dev_ingress::spawn_local_ingress_reconciler(
        Arc::clone(&ingress_manager),
        shutdown_rx.clone(),
    );

    let docker_shim = if let Some(sock_path) = options.docker_sock.clone() {
        let shim_state = Arc::new(crate::docker_api::DockerShimState::new(
            Arc::clone(&server),
            Arc::clone(&shards),
            Arc::clone(&ingress_manager),
            options.node_id.clone(),
        ));
        let handle =
            crate::docker_api::spawn_docker_shim(sock_path, shim_state, shutdown_rx.clone())
                .map_err(io::Error::other)?;
        Some(handle)
    } else {
        None
    };
    let docker_sock = docker_shim.as_ref().map(|h| h.sock_path.clone());
    if let Some(sock_path) = &docker_sock {
        maybe_register_docker_context(sock_path, options.docker_context_mode, options.quiet);
    }

    let http_server = Arc::clone(&server);
    let stdio_server = Arc::clone(&server);
    let stdio_shards = Arc::downgrade(&shards);
    let migration_state = Arc::new(crate::migrate::MigrationServerState::new(
        Arc::clone(&server),
        options.node_id.clone(),
        migration_runtime_kind_for_backend(backend_kind),
    ));
    let upgrade_interceptor: HttpUpgradeInterceptor = Arc::new(move |req| {
        let srv = Arc::clone(&stdio_server);
        let sh = stdio_shards.upgrade();
        let mig = Arc::clone(&migration_state);
        Box::pin(async move {
            let Some(shards) = sh else {
                return mabox_control::http_server::InterceptDecision::PassThrough;
            };
            if req.path.starts_with("/v1/migration/") {
                return crate::migrate::intercept_migration_route(req, mig, shards).await;
            }
            let domain_decision = crate::dev_ingress::intercept_local_domain_ingress(
                req.clone(),
                Arc::clone(&srv),
                Arc::clone(&shards),
            )
            .await;
            if !matches!(
                domain_decision,
                mabox_control::http_server::InterceptDecision::PassThrough
            ) {
                return domain_decision;
            }
            crate::dev_stdio_ws::intercept_local_agent_stdio(req, srv, shards).await
        })
    });
    let http_task = tokio::spawn(async move {
        serve_on_listener_with_upgrade_interceptor(
            http_server,
            listener,
            shutdown_rx,
            upgrade_interceptor,
        )
        .await
    });

    Ok(RunningDevServer {
        addr: local_addr,
        backend: backend_kind,
        store: options.store,
        storage_mode,
        node_id: options.node_id,
        concurrency,
        advertised_cpu,
        advertised_memory_mib,
        control_server: server,
        private_mesh,
        console_enabled,
        docker_sock,
        shutdown_tx,
        http_task: Some(http_task),
        worker_task: Some(worker_task),
        ingress_task: Some(ingress_task),
        docker_shim,
    })
}

#[must_use]
pub(crate) const fn migration_runtime_kind_for_backend(
    backend_kind: RuntimeBackendKind,
) -> mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind {
    use mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind;
    match backend_kind {
        RuntimeBackendKind::Firecracker => MigrationRuntimeKind::Firecracker,
        RuntimeBackendKind::CloudHypervisor => MigrationRuntimeKind::CloudHypervisor,
        RuntimeBackendKind::AppleVz => MigrationRuntimeKind::AppleVz,
        RuntimeBackendKind::LinuxNamespace => MigrationRuntimeKind::LinuxNs,
        RuntimeBackendKind::Wsl => MigrationRuntimeKind::Wsl,
        RuntimeBackendKind::InMemory => MigrationRuntimeKind::InMemory,
        RuntimeBackendKind::GVisor
        | RuntimeBackendKind::Crun
        | RuntimeBackendKind::Isolate
        | RuntimeBackendKind::Container => MigrationRuntimeKind::Container,
    }
}

/// Computes the isolation classes and runtime capabilities advertised by the
/// embedded `mabox dev` worker node so standard CLI defaults (`min_class=micro_vm`)
/// and explicit `--isolation <class>` flags both work seamlessly on `gvisor`,
/// `crun`, `linux-ns`, and `container` local dev runtimes (`#292` #4, `#293` #2).
#[must_use]
pub(crate) fn local_dev_advertised_isolation_and_capabilities(
    backend_kind: RuntimeBackendKind,
) -> (Vec<IsolationClass>, Vec<RuntimeCapability>) {
    let isolation_classes = match backend_kind {
        RuntimeBackendKind::InMemory => vec![
            IsolationClass::Container,
            IsolationClass::UserKernel,
            IsolationClass::MicroVm,
        ],
        RuntimeBackendKind::LinuxNamespace
        | RuntimeBackendKind::Container
        | RuntimeBackendKind::GVisor
        | RuntimeBackendKind::Crun => {
            vec![backend_kind.isolation_class(), IsolationClass::MicroVm]
        }
        RuntimeBackendKind::Firecracker
        | RuntimeBackendKind::CloudHypervisor
        | RuntimeBackendKind::AppleVz
        | RuntimeBackendKind::Wsl
        | RuntimeBackendKind::Isolate => vec![backend_kind.isolation_class()],
    };
    let capabilities = match backend_kind {
        RuntimeBackendKind::InMemory
        | RuntimeBackendKind::LinuxNamespace
        | RuntimeBackendKind::Container
        | RuntimeBackendKind::GVisor
        | RuntimeBackendKind::Crun => {
            let mut caps = default_micro_vm_capabilities();
            caps.extend(backend_kind.default_capabilities(false));
            caps.push(RuntimeCapability::SubCoreCpu);
            normalize_runtime_capabilities(caps)
        }
        RuntimeBackendKind::Firecracker
        | RuntimeBackendKind::CloudHypervisor
        | RuntimeBackendKind::AppleVz
        | RuntimeBackendKind::Wsl
        | RuntimeBackendKind::Isolate => backend_kind.default_capabilities(false),
    };
    (isolation_classes, capabilities)
}

/// Runs `mabox dev` until `Ctrl-C` / `SIGTERM` / `SIGHUP` (or idle auto-exit when
/// `options.auto_exit_idle_secs` is set), printing connection details unless
/// `options.quiet` is enabled.
///
/// # Errors
///
fn gvisor_storage_mode_label(erofs_supported: bool) -> &'static str {
    if erofs_supported {
        "erofs"
    } else {
        "overlayfs"
    }
}

fn managed_runtime_storage_mode(runtime: &ManagedRuntime) -> Option<String> {
    match runtime {
        ManagedRuntime::Crun(rt) => Some(rt.rootfs_storage_mode().as_str().to_owned()),
        ManagedRuntime::GVisor(rt) => {
            Some(gvisor_storage_mode_label(rt.erofs_capabilities().supported).to_owned())
        }
        _ => None,
    }
}

fn managed_runtime_binary(runtime: &ManagedRuntime) -> Option<String> {
    match runtime {
        ManagedRuntime::CloudHypervisor(rt) => Some(rt.binary().display().to_string()),
        ManagedRuntime::Crun(rt) => Some(rt.crun_bin().display().to_string()),
        ManagedRuntime::GVisor(rt) => Some(rt.runsc_bin().display().to_string()),
        ManagedRuntime::Container(rt) => Some(rt.config().engine_bin.display().to_string()),
        _ => None,
    }
}

#[cfg_attr(mutants, mutants::skip)]
fn maybe_register_docker_context(sock_path: &Path, mode: DockerContextMode, quiet: bool) {
    if mode != DockerContextMode::Disabled
        && let Err(err) = crate::docker_api::register_docker_context(
            sock_path,
            mode == DockerContextMode::RegisterAndUse,
        )
        && !quiet
    {
        eprintln!("warning: failed registering Docker context `mabox`: {err}");
    }
}

fn format_dev_banner_docker_line(sock: Option<&Path>) -> String {
    match sock {
        Some(sock) => format!(
            "\n  docker_sock: unix://{}\n  docker_ctx:  docker context use mabox (or docker --context mabox ...)",
            sock.display()
        ),
        None => String::new(),
    }
}

/// Returns an error if startup fails.
#[cfg_attr(mutants, mutants::skip)]
pub async fn run_dev_foreground(
    options: DevServerOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    let state_dir_display = options.state_dir.display().to_string();
    let golden_enabled = options.golden_snapshots;
    let evict_enabled = options.evict_on_pause;
    let quiet = options.quiet;
    let auto_exit_idle_secs = options.auto_exit_idle_secs.filter(|secs| *secs > 0);
    let running = start_dev_server(options).await?;
    if !quiet {
        let console_line = if running.console_enabled {
            format!("\n  console:     http://{}/", running.addr)
        } else {
            String::new()
        };
        let domain_line = format!(
            "\n  domains:     http://<name>.mabox.localhost:{}/",
            running.addr.port()
        );
        let docker_line = format_dev_banner_docker_line(running.docker_sock.as_deref());
        let storage_mode_suffix = running
            .storage_mode
            .as_deref()
            .map_or_else(String::new, |mode| format!(" storage_mode={mode}"));
        eprintln!(
            "mabox dev ready\n  endpoint:    http://{}{}{}{}\n  runtime:     {} (golden={} evict_on_pause={}{})\n  store:       {} + localfs-cow\n  scaling:     concurrency={} capacity={}vCPU/{}MiB\n  node_id:     {}\n  state_dir:   {}\n\nTry:\n  mabox run -- echo \"hello from mabox\"\n  mabox wt init && mabox wt fork demo\n  mabox ps\n  MABOX_ENDPOINT=http://{} node your-agent.ts",
            running.addr,
            console_line,
            domain_line,
            docker_line,
            running.backend,
            golden_enabled,
            evict_enabled,
            storage_mode_suffix,
            running.store,
            running.concurrency,
            running.advertised_cpu,
            running.advertised_memory_mib,
            running.node_id,
            state_dir_display,
            running.addr
        );
    }
    if let Some(idle_secs) = auto_exit_idle_secs {
        let server_ref = Arc::clone(&running.control_server);
        tokio::select! {
            () = wait_for_shutdown_signal() => {}
            () = wait_for_auto_exit_idle(server_ref, Duration::from_secs(idle_secs)) => {
                if !quiet {
                    eprintln!("mabox dev idle for {idle_secs}s with 0 active sandboxes; auto-exiting");
                }
            }
        }
    } else {
        wait_for_shutdown_signal().await;
    }
    if !quiet {
        eprintln!("\nmabox dev shutting down and draining active sandboxes...");
    }
    running.shutdown().await;
    if !quiet {
        eprintln!("mabox dev stopped cleanly");
    }
    Ok(())
}

fn write_local_node_metadata_atomic(state_dir: &Path, meta: &LocalNodeMetadata) -> io::Result<()> {
    let encoded = serde_json::to_vec_pretty(meta).map_err(io::Error::other)?;
    let dest = state_dir.join("local-node.json");
    let seq = METADATA_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = state_dir.join(format!("local-node.json.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, encoded)?;
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn is_sandbox_idle_state(observed: Option<&str>) -> bool {
    matches!(observed, Some("Stopped" | "Failed" | "Paused"))
}

/// Polls embedded control state until zero active sandboxes remain (treating
/// `Stopped`, `Failed`, and `Paused` as idle) and no new control operations
/// arrive for `idle_duration`.
pub async fn wait_for_auto_exit_idle(server: Arc<ControlServer>, idle_duration: Duration) {
    let poll_interval = if idle_duration <= Duration::from_secs(2) {
        Duration::from_millis(50)
    } else {
        Duration::from_secs(1)
    };
    let mut idle_since = tokio::time::Instant::now();
    let mut last_ops_count: usize = 0;

    loop {
        tokio::time::sleep(poll_interval).await;
        let (_status, body) = server.dispatch_json("GET", "/v1/state", None, &[]).await;
        let Ok(state) = serde_json::from_slice::<serde_json::Value>(&body) else {
            continue;
        };
        let active_sandboxes = state["sandboxes"].as_array().map_or(0, |list| {
            list.iter()
                .filter(|sb| !is_sandbox_idle_state(sb["observed"].as_str()))
                .count()
        });
        let ops_count = state["operations"].as_array().map_or(0, Vec::len);

        if active_sandboxes > 0 || ops_count != last_ops_count {
            last_ops_count = ops_count;
            idle_since = tokio::time::Instant::now();
            continue;
        }
        if idle_since.elapsed() >= idle_duration {
            return;
        }
    }
}

fn resolve_crun_dev_network_mode(raw_env: Option<&str>) -> Result<CrunNetworkMode, String> {
    if let Some(raw) = raw_env.map(str::trim).filter(|v| !v.is_empty()) {
        return CrunNetworkMode::parse(Some(raw));
    }
    if cfg!(target_os = "linux") {
        Ok(CrunNetworkMode::VethNftables)
    } else {
        Ok(CrunNetworkMode::Airgapped)
    }
}

#[allow(clippy::too_many_lines)]
fn build_managed_runtime(
    backend_kind: RuntimeBackendKind,
    host_report: &mabox_node::HostRuntimeReport,
    options: &DevServerOptions,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    profiles: ProfileCatalog,
) -> Result<(ManagedRuntime, Option<String>), Box<dyn std::error::Error>> {
    match backend_kind {
        RuntimeBackendKind::Firecracker => {
            let firecracker_bin = env::var_os("MABOX_FIRECRACKER_BIN")
                .map(PathBuf::from)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_FIRECRACKER_BIN is required for Firecracker runtime",
                    )
                })?;
            let kernel_image = env::var_os("MABOX_KERNEL_IMAGE")
                .map(PathBuf::from)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_KERNEL_IMAGE is required for Firecracker runtime",
                    )
                })?;
            let mut cfg =
                FirecrackerRuntimeConfig::new(firecracker_bin, kernel_image, &options.state_dir);
            cfg.incremental_snapshots = true;
            cfg.evict_on_pause = options.evict_on_pause;
            cfg.uffd_lazy_memory = true;
            cfg.chunked_lazy_memory = true;
            cfg.overcommit = options.overcommit_config();
            cfg.profiles = profiles;
            cfg.storage_config = mabox_node::layer_store_config_from_env();
            Ok((
                ManagedRuntime::Firecracker(Box::new(FirecrackerRuntime::new(cfg))),
                None,
            ))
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
            let kernel_image = env::var_os("MABOX_KERNEL_IMAGE")
                .map(PathBuf::from)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "MABOX_KERNEL_IMAGE is required for cloud-hypervisor runtime",
                    )
                })?;
            let ch_state_dir = options.state_dir.join("cloud-hypervisor");
            let mut cfg = CloudHypervisorRuntimeConfig::new(ch_bin, kernel_image, &ch_state_dir);
            cfg.storage_config = mabox_node::layer_store_config_from_env();
            cfg.vfio_pci_allowlist =
                parse_vfio_pci_allowlist(env::var("MABOX_VFIO_PCI_DEVICES").ok().as_deref())
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let rt = CloudHypervisorRuntime::new(cfg)
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok((ManagedRuntime::CloudHypervisor(Box::new(rt)), None))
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
            let mut cfg = AppleVzRuntimeConfig::new(options.state_dir.join("vz"), kernel, rootfs);
            cfg.golden_snapshots = options.golden_snapshots;
            cfg.evict_on_pause = options.evict_on_pause;
            cfg.profiles = profiles;
            Ok((
                ManagedRuntime::AppleVz(Box::new(AppleVzRuntime::new(cfg))),
                None,
            ))
        }
        RuntimeBackendKind::GVisor => {
            let runsc_bin = host_report
                .gvisor
                .binary
                .clone()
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
                options.state_dir.join("gvisor/bundles"),
                options.state_dir.join("gvisor"),
            )
            .with_capacity(capacity_cpu, capacity_memory_mib)
            .with_overlayfs(true)
            .with_pull_remote_oci_images(true)
            .with_network_mode(network_mode);
            cfg.platform = GVisorPlatform::parse(env::var("MABOX_GVISOR_PLATFORM").ok().as_deref())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            cfg.local_dev = true;
            cfg.default_rootfs_dir
                .clone_from(&host_report.linux_ns.rootfs_dir);
            cfg.profiles = profiles;
            Ok((
                ManagedRuntime::GVisor(Box::new(GVisorRuntime::new(cfg))),
                None,
            ))
        }
        RuntimeBackendKind::Crun => {
            let default_rootfs = env::var_os("MABOX_ROOTFS_DIR")
                .map(PathBuf::from)
                .or_else(|| host_report.linux_ns.rootfs_dir.clone())
                .unwrap_or_else(|| options.state_dir.join("rootfs"));
            let network_mode =
                resolve_crun_dev_network_mode(env::var("MABOX_CRUN_NETWORK_MODE").ok().as_deref())
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let mut cfg = CrunRuntimeConfig::new(options.state_dir.join("crun"), default_rootfs)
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
            cfg.local_dev = true;
            let runtime = CrunRuntime::new(cfg)
                .map_err(|err| io::Error::other(format!("failed to initialize crun: {err}")))?;
            Ok((ManagedRuntime::Crun(Box::new(runtime)), None))
        }
        RuntimeBackendKind::Isolate => {
            let engine = if let Some(preferred) = options.runtime.preferred_isolate_engine() {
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
            let mut cfg =
                IsolateRuntimeConfig::for_cloud(options.state_dir.join("isolate"), engine);
            if let Some(bin) = env::var_os("MABOX_WASMTIME_BIN") {
                cfg = cfg.with_wasmtime_bin(PathBuf::from(bin));
            }
            if let Some(bin) = env::var_os("MABOX_WORKERD_BIN") {
                cfg = cfg.with_workerd_bin(PathBuf::from(bin));
            }
            let runtime = IsolateRuntime::new(cfg)
                .map_err(|err| io::Error::other(format!("failed to initialize isolate: {err}")))?;
            Ok((ManagedRuntime::Isolate(Box::new(runtime)), None))
        }
        RuntimeBackendKind::LinuxNamespace => {
            let rootfs = host_report.linux_ns.rootfs_dir.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "linux-ns rootfs directory missing; run `mabox init`",
                )
            })?;
            let cfg = LinuxNamespaceConfig::new(options.state_dir.join("linux-ns"), rootfs);
            Ok((
                ManagedRuntime::LinuxNamespace(Box::new(LinuxNamespaceRuntime::new(cfg))),
                None,
            ))
        }
        RuntimeBackendKind::Wsl => {
            let cfg = WslRuntimeConfig::new(options.state_dir.join("wsl"));
            Ok((ManagedRuntime::Wsl(Box::new(WslRuntime::new(cfg))), None))
        }
        RuntimeBackendKind::Container => {
            let engine_bin = host_report
                .container
                .binary
                .clone()
                .unwrap_or_else(|| PathBuf::from("docker"));
            let engine_label = engine_bin.display().to_string();
            let mut cfg = ContainerRuntimeConfig::new(engine_bin, &options.state_dir)
                .with_node_id(options.node_id.clone())
                .with_capacity(capacity_cpu, capacity_memory_mib);
            if let Some(img) = &options.default_image {
                cfg.default_image.clone_from(img);
            }
            cfg.profiles = profiles;
            Ok((
                ManagedRuntime::Container(Box::new(ContainerRuntime::new(cfg))),
                Some(engine_label),
            ))
        }
        RuntimeBackendKind::InMemory => Ok((
            ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(InMemoryRuntimeConfig {
                capacity_vcpus: capacity_cpu,
                capacity_memory_mib,
                fail_every: None,
            }))),
            None,
        )),
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        let wait_term = async {
            match sigterm.as_mut() {
                Some(term) => {
                    let _ = term.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let wait_hup = async {
            match sighup.as_mut() {
                Some(hup) => {
                    let _ = hup.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = wait_term => {}
            () = wait_hup => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::ApiClient;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unix_now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = env::temp_dir().join(format!(
                "mabox-cli-dev-{prefix}-{}-{seq}-{nanos}",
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn embedded_dev_server_exercises_cloud_identical_http_lifecycle() {
        let dir = TempDir::new("http-parity");
        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "local-test-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        opts.capacity_cpu = Some(32);
        opts.capacity_memory_mib = Some(8192);
        opts.max_host_memory_pct = 0;
        let running = start_dev_server(opts).await.expect("start dev server");
        assert_eq!(running.store, LocalStoreKind::Sqlite);
        assert!(dir.0.join("control.db").is_file());

        let client = ApiClient::new(&format!("http://{}", running.addr), None).expect("client");

        // 1. Verify /v1/nodes advertises our embedded node immediately.
        let nodes: Value = client.get_json("/v1/nodes").await.expect("get nodes");
        assert_eq!(nodes["nodes"][0]["id"], "local-test-node");
        assert_eq!(nodes["nodes"][0]["schedulable"], true);
        assert_eq!(nodes["nodes"][0]["capacity_cpu"], 32);

        // 2. Create + assign sandbox via exact cloud /v1/command API.
        let created: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-dev-1",
                    "spec": {
                        "image_ref": "/rootfs.ext4",
                        "vcpu_count": 1,
                        "memory_mib": 256,
                        "renewal_window_ms": 10000
                    },
                    "idempotency_key": "create-1",
                    "now_unix_ms": unix_now_ms()
                }),
            )
            .await
            .expect("create");
        let rev = created["sandbox"]["revision"].as_u64().expect("rev");

        let assigned: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-dev-1",
                    "node_id": "local-test-node",
                    "expected_revision": rev,
                    "idempotency_key": "assign-1"
                }),
            )
            .await
            .expect("assign");
        let op_id = assigned["operation_id"].as_str().expect("op_id");
        let op_res: Value = client
            .get_json(&format!("/v1/operation/{op_id}?wait_ms=5000"))
            .await
            .expect("wait op");
        assert_eq!(op_res["operation"]["phase"], "Succeeded");

        // 3. Exec via /v1/exec?wait_ms=5000 (1-RTT fast path!).
        let get_sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-dev-1" }),
            )
            .await
            .expect("get");
        assert_eq!(get_sb["observed"], "Running");

        let exec_res: Value = client
            .post_json(
                "/v1/exec",
                &json!({
                    "tenant": "default",
                    "sandbox": "sb-dev-1",
                    "expected_revision": get_sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "exec-1",
                    "request_id": 1,
                    "program": "/bin/echo",
                    "args": ["parity-ok"],
                    "wait_ms": 5000
                }),
            )
            .await
            .expect("exec");
        assert_eq!(exec_res["phase"], "Succeeded");
        assert_eq!(exec_res["result"]["exit_code"], 0);
        let stdout: Vec<u8> = exec_res["result"]["stdout"]
            .as_array()
            .expect("stdout bytes")
            .iter()
            .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
            .collect();
        assert_eq!(String::from_utf8_lossy(&stdout), "parity-ok\n");

        // 4. Pause -> Fork -> Destroy cleanly.
        let paused: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "pause",
                    "tenant": "default",
                    "sandbox": "sb-dev-1",
                    "expected_revision": exec_res["sandbox"]["revision"].as_u64().expect("rev"),
                    "idempotency_key": "pause-1",
                    "checkpoint_id": "cp-1"
                }),
            )
            .await
            .expect("pause");
        let pause_op = paused["operation_id"].as_str().expect("pause op");
        let pause_wait: Value = client
            .get_json(&format!("/v1/operation/{pause_op}?wait_ms=5000"))
            .await
            .expect("wait pause");
        assert_eq!(pause_wait["operation"]["phase"], "Succeeded");

        let forked: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "fork",
                    "source_tenant": "default",
                    "source_sandbox": "sb-dev-1",
                    "child_tenant": "default",
                    "child_sandbox": "sb-dev-fork",
                    "idempotency_key": "fork-1",
                    "now_unix_ms": unix_now_ms()
                }),
            )
            .await
            .expect("fork");
        let fork_assign: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-dev-fork",
                    "node_id": "local-test-node",
                    "expected_revision": forked["sandbox"]["revision"].as_u64().expect("rev"),
                    "idempotency_key": "fork-assign-1"
                }),
            )
            .await
            .expect("fork assign");
        let fa_op = fork_assign["operation_id"].as_str().expect("fa op");
        let fa_wait: Value = client
            .get_json(&format!("/v1/operation/{fa_op}?wait_ms=5000"))
            .await
            .expect("wait fork assign");
        assert_eq!(fa_wait["operation"]["phase"], "Succeeded");

        // 5. Parallel burst create of 16 concurrent sandboxes via JoinSet.
        let mut set = tokio::task::JoinSet::new();
        for idx in 0..16_u32 {
            let endpoint = format!("http://{}", running.addr);
            set.spawn(async move {
                let c = ApiClient::new(&endpoint, None).expect("client");
                let sb_name = format!("sb-burst-{idx}");
                let cr: Value = c
                    .post_json(
                        "/v1/command",
                        &json!({
                            "op": "create",
                            "tenant": "default",
                            "sandbox": sb_name,
                            "spec": {
                                "image_ref": "/rootfs.ext4",
                                "vcpu_count": 1,
                                "memory_mib": 128,
                                "renewal_window_ms": 10000
                            },
                            "idempotency_key": format!("burst-cr-{idx}"),
                            "now_unix_ms": unix_now_ms()
                        }),
                    )
                    .await
                    .expect("burst create");
                let rev = cr["sandbox"]["revision"].as_u64().expect("rev");
                let asg: Value = c
                    .post_json(
                        "/v1/command",
                        &json!({
                            "op": "assign",
                            "tenant": "default",
                            "sandbox": sb_name,
                            "node_id": "local-test-node",
                            "expected_revision": rev,
                            "idempotency_key": format!("burst-asg-{idx}")
                        }),
                    )
                    .await
                    .expect("burst assign");
                let op = asg["operation_id"].as_str().expect("op");
                let done: Value = c
                    .get_json(&format!("/v1/operation/{op}?wait_ms=5000"))
                    .await
                    .expect("wait");
                assert_eq!(done["operation"]["phase"], "Succeeded");
            });
        }
        while let Some(res) = set.join_next().await {
            res.expect("burst task succeeded");
        }

        running.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dev_server_supports_checkpoint_list_rollback_and_delete_end_to_end() {
        let dir = TempDir::new("dev-snapshots");
        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "local-snap-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        opts.capacity_cpu = Some(8);
        opts.capacity_memory_mib = Some(4096);
        opts.max_host_memory_pct = 0;
        let running = start_dev_server(opts).await.expect("start dev server");
        let client = ApiClient::new(&format!("http://{}", running.addr), None).expect("client");

        // 1. Create & start sb-snap.
        let created: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-snap",
                    "spec": {
                        "image_ref": "/rootfs.ext4",
                        "vcpu_count": 1,
                        "memory_mib": 128,
                        "renewal_window_ms": 10000
                    },
                    "idempotency_key": "snap-e2e-create",
                    "now_unix_ms": unix_now_ms()
                }),
            )
            .await
            .expect("create");
        let assign: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-snap",
                    "node_id": "local-snap-node",
                    "expected_revision": created["sandbox"]["revision"].as_u64().expect("rev"),
                    "idempotency_key": "snap-e2e-assign"
                }),
            )
            .await
            .expect("assign");
        let assign_op = assign["operation_id"].as_str().expect("op");
        let assign_done: Value = client
            .get_json(&format!("/v1/operation/{assign_op}?wait_ms=5000"))
            .await
            .expect("wait assign");
        assert_eq!(assign_done["operation"]["phase"], "Succeeded");

        // 2. Pause cp-1 -> Resume -> Pause cp-2.
        let sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-snap" }),
            )
            .await
            .expect("get");
        let p1: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "pause",
                    "tenant": "default",
                    "sandbox": "sb-snap",
                    "expected_revision": sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "snap-e2e-p1",
                    "checkpoint_id": "cp-1"
                }),
            )
            .await
            .expect("p1");
        let p1_done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                p1["operation_id"].as_str().expect("p1 op")
            ))
            .await
            .expect("wait p1");
        assert_eq!(p1_done["operation"]["phase"], "Succeeded");

        let sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-snap" }),
            )
            .await
            .expect("get");
        let res: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "resume",
                    "tenant": "default",
                    "sandbox": "sb-snap",
                    "expected_revision": sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "snap-e2e-res"
                }),
            )
            .await
            .expect("resume");
        let res_done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                res["operation_id"].as_str().expect("res op")
            ))
            .await
            .expect("wait res");
        assert_eq!(res_done["operation"]["phase"], "Succeeded");

        let sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-snap" }),
            )
            .await
            .expect("get");
        let p2: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "pause",
                    "tenant": "default",
                    "sandbox": "sb-snap",
                    "expected_revision": sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "snap-e2e-p2",
                    "checkpoint_id": "cp-2"
                }),
            )
            .await
            .expect("p2");
        let p2_done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                p2["operation_id"].as_str().expect("p2 op")
            ))
            .await
            .expect("wait p2");
        assert_eq!(p2_done["operation"]["phase"], "Succeeded");

        // 3. List checkpoints -> both cp-1 and cp-2 exist.
        let listed: Value = client
            .get_json("/v1/sandboxes/sb-snap/checkpoints?tenant=default")
            .await
            .expect("list checkpoints");
        assert_eq!(listed["checkpoints"].as_array().expect("arr").len(), 2);

        // 4. Roll back sb-snap in-place from paused cp-2 back to cp-1 on the same local worker!
        let sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-snap" }),
            )
            .await
            .expect("get");
        let restored: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "restore",
                    "tenant": "default",
                    "sandbox": "sb-snap",
                    "node_id": "local-snap-node",
                    "checkpoint_id": "cp-1",
                    "expected_revision": sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "snap-e2e-restore-cp1"
                }),
            )
            .await
            .expect("restore cp-1");
        let restore_done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                restored["operation_id"].as_str().expect("restore op")
            ))
            .await
            .expect("wait restore");
        assert_eq!(restore_done["operation"]["phase"], "Succeeded");

        // 5. Pinned cp-1 rejects DELETE (409), while unpinned cp-2 completes deletion end-to-end!
        let pinned_err = client
            .delete_json::<Value>("/v1/sandboxes/sb-snap/checkpoints/cp-1?tenant=default")
            .await
            .expect_err("pinned cp-1 must be rejected");
        assert!(
            pinned_err.to_string().contains("409"),
            "expected 409 conflict, got {pinned_err}"
        );

        let deleted: Value = client
            .delete_json("/v1/sandboxes/sb-snap/checkpoints/cp-2?tenant=default&wait_ms=5000")
            .await
            .expect("delete unpinned cp-2");
        assert_eq!(deleted["deleted"], true);

        let remaining: Value = client
            .get_json("/v1/sandboxes/sb-snap/checkpoints?tenant=default")
            .await
            .expect("list remaining");
        let cps = remaining["checkpoints"].as_array().expect("arr");
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0]["checkpoint_id"], "cp-1");

        running.shutdown().await;
    }

    #[tokio::test]
    async fn embedded_dev_server_manages_sandbox_disk_sizing() {
        let dir = TempDir::new("dev-disk-sizing");
        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "local-disk-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        opts.capacity_cpu = Some(4);
        opts.capacity_memory_mib = Some(4096);
        opts.max_host_memory_pct = 0;
        let running = start_dev_server(opts).await.expect("start dev server");
        let client = ApiClient::new(&format!("http://{}", running.addr), None).expect("client");

        // Wait for local worker registration.
        for _ in 0..50 {
            let state: Value = client.get_json("/v1/state").await.expect("state");
            if state["nodes"]
                .as_array()
                .is_some_and(|nodes| !nodes.is_empty())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Launch sandbox with explicit rootfs `disk_size_mib`.
        let created_sb: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-disk-dev",
                    "spec": {
                        "image_ref": "/rootfs.ext4",
                        "vcpu_count": 1,
                        "memory_mib": 256,
                        "disk_size_mib": 2048,
                        "renewal_window_ms": 30_000
                    },
                    "idempotency_key": "disk-dev-create",
                    "now_unix_ms": unix_now_ms()
                }),
            )
            .await
            .expect("create sb");
        assert_eq!(created_sb["sandbox"]["policy"]["disk_size_mib"], 2048);

        let assign: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-disk-dev",
                    "node_id": "local-disk-node",
                    "expected_revision": 1,
                    "idempotency_key": "disk-dev-assign"
                }),
            )
            .await
            .expect("assign");
        let done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                assign["operation_id"].as_str().expect("op")
            ))
            .await
            .expect("wait assign");
        assert_eq!(done["operation"]["phase"], "Succeeded");

        let sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-disk-dev" }),
            )
            .await
            .expect("get sb");
        let destroy: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "destroy",
                    "tenant": "default",
                    "sandbox": "sb-disk-dev",
                    "expected_revision": sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "disk-dev-destroy"
                }),
            )
            .await
            .expect("destroy");
        let destroy_done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                destroy["operation_id"].as_str().expect("op")
            ))
            .await
            .expect("wait destroy");
        assert_eq!(destroy_done["operation"]["phase"], "Succeeded");

        running.shutdown().await;
    }

    #[tokio::test]
    async fn dev_server_auto_exit_idle_waits_for_active_sandbox_then_exits() {
        let state_dir = TempDir::new("auto-exit");
        let opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            state_dir.0.clone(),
            "local-idle-node".to_owned(),
            RuntimeSelection::parse(Some("in-memory")).expect("parse runtime"),
            LocalStoreKind::Sqlite,
        );
        let running = start_dev_server(opts).await.expect("start dev server");
        let client = ApiClient::new(&format!("http://{}", running.addr), None).expect("client");

        // Create and start an active sandbox; auto-exit watcher must NOT fire while active.
        let created: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-idle",
                    "spec": { "image_ref": "/rootfs.ext4", "vcpu_count": 1, "memory_mib": 128, "renewal_window_ms": 30_000 },
                    "idempotency_key": "idle-create",
                    "now_unix_ms": unix_now_ms(),
                }),
            )
            .await
            .expect("create");
        let assign: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-idle",
                    "node_id": "local-idle-node",
                    "expected_revision": created["sandbox"]["revision"].as_u64().expect("rev"),
                    "idempotency_key": "idle-assign",
                }),
            )
            .await
            .expect("assign");
        let _wait: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                assign["operation_id"].as_str().expect("op")
            ))
            .await
            .expect("wait assign");

        let watcher = tokio::spawn(wait_for_auto_exit_idle(
            Arc::clone(&running.control_server),
            Duration::from_millis(200),
        ));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            !watcher.is_finished(),
            "auto-exit must not trigger while an active sandbox exists"
        );

        // Destroy sandbox -> watcher should cleanly trigger auto-exit after the idle window.
        let latest: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-idle" }),
            )
            .await
            .expect("get");
        let destroyed: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "destroy",
                    "tenant": "default",
                    "sandbox": "sb-idle",
                    "expected_revision": latest["revision"].as_u64().expect("rev"),
                    "idempotency_key": "idle-destroy",
                }),
            )
            .await
            .expect("destroy");
        if let Some(op_id) = destroyed["operation_id"].as_str() {
            let _: Value = client
                .get_json(&format!("/v1/operation/{op_id}?wait_ms=5000"))
                .await
                .expect("wait destroy");
        }

        tokio::time::timeout(Duration::from_secs(3), watcher)
            .await
            .expect("auto-exit watcher should fire promptly once idle")
            .expect("watcher join");
        running.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn embedded_dev_server_streams_exec_delivers_signals_and_transfers_fs_and_tar_archives() {
        use std::io::Read as _;
        use std::time::Instant;

        let dir = TempDir::new("issue10-e2e");
        let opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "dev-issue10".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        let running = start_dev_server(opts).await.expect("start dev server");
        let client = ApiClient::new(&format!("http://{}", running.addr), None).expect("api client");

        // 1. Create and start a running sandbox.
        let created: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-issue10",
                    "spec": {
                        "image_ref": "/rootfs.ext4",
                        "vcpu_count": 1,
                        "memory_mib": 256,
                        "hard_ttl_ms": 600_000,
                        "lease_ttl_ms": 300_000,
                        "renewal_window_ms": 30_000
                    },
                    "idempotency_key": "i10-create",
                    "now_unix_ms": unix_now_ms()
                }),
            )
            .await
            .expect("create");
        let assign: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-issue10",
                    "node_id": "auto",
                    "expected_revision": created["sandbox"]["revision"].as_u64().expect("rev"),
                    "idempotency_key": "i10-assign"
                }),
            )
            .await
            .expect("assign");
        let assigned_done: Value = client
            .get_json(&format!(
                "/v1/operation/{}?wait_ms=5000",
                assign["operation_id"].as_str().expect("op")
            ))
            .await
            .expect("wait assign");
        assert_eq!(assigned_done["operation"]["phase"], "Succeeded");

        // 2. Live streaming exec: `stream-chunks 80 alpha beta` emits chunks incrementally!
        let sb: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-issue10" }),
            )
            .await
            .expect("get sb");
        let exec_live: Value = client
            .post_json(
                "/v1/exec",
                &json!({
                    "tenant": "default",
                    "sandbox": "sb-issue10",
                    "expected_revision": sb["revision"].as_u64().expect("rev"),
                    "idempotency_key": "i10-stream-1",
                    "request_id": 1,
                    "program": "stream-chunks",
                    "args": ["80", "alpha", "beta"],
                    "cwd": null,
                    "wait_ms": 0
                }),
            )
            .await
            .expect("post exec");
        let stream_op = exec_live["operation_id"].as_str().expect("op").to_owned();

        let mut chunk_times = Vec::new();
        let mut streamed_text = String::new();
        let mut exit_code = None;
        client
            .get_ndjson::<Value>(&format!("/v1/exec/{stream_op}/stream?wait_ms=5000"), |ev| {
                if ev["kind"].as_str() == Some("stdout")
                    && let Some(arr) = ev["data"].as_array()
                {
                    chunk_times.push(Instant::now());
                    let bytes: Vec<u8> = arr
                        .iter()
                        .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
                        .collect();
                    streamed_text.push_str(&String::from_utf8_lossy(&bytes));
                } else if ev["kind"].as_str() == Some("finished") {
                    exit_code = ev["exit_code"].as_i64();
                }
            })
            .await
            .expect("stream ndjson");
        assert_eq!(exit_code, Some(0));
        assert_eq!(streamed_text, "alpha\nbeta\n");
        assert!(
            chunk_times.len() >= 2,
            "expected >= 2 live chunks, got {}",
            chunk_times.len()
        );
        assert!(
            chunk_times[1].saturating_duration_since(chunk_times[0]) >= Duration::from_millis(40),
            "expected live incremental delivery separation, got {:?}",
            chunk_times[1].saturating_duration_since(chunk_times[0])
        );

        // 3. Exec cancel/signal API interrupts `sleep 30` promptly with exit code 143 (SIGTERM)!
        let sb2: Value = client
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": "sb-issue10" }),
            )
            .await
            .expect("get sb2");
        let sleep_started = Instant::now();
        let sleep_exec: Value = client
            .post_json(
                "/v1/exec",
                &json!({
                    "tenant": "default",
                    "sandbox": "sb-issue10",
                    "expected_revision": sb2["revision"].as_u64().expect("rev"),
                    "idempotency_key": "i10-sleep-1",
                    "request_id": 2,
                    "program": "sleep",
                    "args": ["30"],
                    "cwd": null,
                    "wait_ms": 0
                }),
            )
            .await
            .expect("start sleep");
        let sleep_op = sleep_exec["operation_id"].as_str().expect("op").to_owned();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let sig_res: Value = client
            .post_json(
                &format!("/v1/exec/{sleep_op}/signal?wait_ms=5000"),
                &json!({ "signal": "SIGTERM" }),
            )
            .await
            .expect("signal sleep");
        assert_eq!(sig_res["delivered"], true);
        assert_eq!(sig_res["signal"], "SIGTERM");

        let sleep_final: Value = client
            .get_json(&format!("/v1/exec/{sleep_op}?wait_ms=5000"))
            .await
            .expect("wait signaled sleep");
        assert_eq!(sleep_final["phase"], "Succeeded");
        assert_eq!(sleep_final["result"]["exit_code"], 143);
        assert!(
            sleep_started.elapsed() < Duration::from_secs(4),
            "signaled sleep must terminate immediately, took {:?}",
            sleep_started.elapsed()
        );

        // 4. Direct control-plane binary FS (`PUT /fs`, `GET /fs`, `GET /fs/stat`, `GET /fs/list`).
        let raw_payload: Vec<u8> = vec![0x00, 0x01, 0x7f, 0xff, b'm', b'a', b'b', b'o', b'x'];
        let written: Value = client
            .put_bytes_json(
                "/v1/sandboxes/sb-issue10/fs?tenant=default&path=%2Fworkspace%2Fsub%2Fbin.dat&create_parents=true&mode=420",
                "application/octet-stream",
                &raw_payload,
            )
            .await
            .expect("put fs");
        assert_eq!(written["bytes"], raw_payload.len());

        let read_back = client
            .get_bytes(
                "/v1/sandboxes/sb-issue10/fs?tenant=default&path=%2Fworkspace%2Fsub%2Fbin.dat",
                "application/octet-stream",
            )
            .await
            .expect("get fs");
        assert_eq!(read_back, raw_payload);

        let stat: Value = client
            .get_json(
                "/v1/sandboxes/sb-issue10/fs/stat?tenant=default&path=%2Fworkspace%2Fsub%2Fbin.dat",
            )
            .await
            .expect("stat fs");
        assert_eq!(stat["exists"], true);
        assert_eq!(stat["is_file"], true);
        assert_eq!(stat["size_bytes"], raw_payload.len());

        let list: Value = client
            .get_json("/v1/sandboxes/sb-issue10/fs/list?tenant=default&path=%2Fworkspace%2Fsub")
            .await
            .expect("list fs");
        assert_eq!(list["entries"][0]["name"], "bin.dat");

        // 5. Streaming tar archive upload & download round-trip!
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(5);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "dir/a.txt", &b"hello"[..])
                .expect("append a.txt");
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(5);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "b.txt", &b"world"[..])
                .expect("append b.txt");
            builder.finish().expect("finish tar");
        }
        let uploaded: Value = client
            .put_bytes_json(
                "/v1/sandboxes/sb-issue10/archive?tenant=default&path=%2Fworkspace%2Fbundle&create_parents=true",
                "application/x-tar",
                &tar_bytes,
            )
            .await
            .expect("put archive");
        assert_eq!(uploaded["entries"], 2);

        let downloaded = client
            .get_bytes(
                "/v1/sandboxes/sb-issue10/archive?tenant=default&path=%2Fworkspace%2Fbundle",
                "application/x-tar",
            )
            .await
            .expect("get archive");
        let mut extracted = std::collections::BTreeMap::new();
        let mut archive = tar::Archive::new(io::Cursor::new(downloaded));
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            if entry.header().entry_type().is_file() {
                let p = entry.path().expect("path").display().to_string();
                let mut content = Vec::new();
                entry.read_to_end(&mut content).expect("read");
                extracted.insert(p, content);
            }
        }
        assert_eq!(
            extracted.get("dir/a.txt").map(Vec::as_slice),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            extracted.get("b.txt").map(Vec::as_slice),
            Some(b"world".as_slice())
        );

        running.shutdown().await;
    }

    #[tokio::test]
    async fn start_dev_server_fails_fast_when_port_is_in_use_without_touching_state_dir() {
        let occupied = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind occupied port");
        let addr = occupied.local_addr().expect("local addr");

        let parent = TempDir::new("port-in-use");
        let missing_state_dir = parent.0.join("must-not-be-created");
        let opts = DevServerOptions::local_defaults(
            addr.to_string(),
            missing_state_dir.clone(),
            "dup-dev-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        let Err(err) = start_dev_server(opts).await else {
            panic!("second server binding occupied port must fail");
        };
        assert!(
            err.downcast_ref::<io::Error>()
                .is_some_and(|io_err| io_err.kind() == io::ErrorKind::AddrInUse),
            "expected AddrInUse, got: {err}"
        );
        assert!(
            !missing_state_dir.exists(),
            "state dir must not be initialized or orphans cleaned when bind fails"
        );
        drop(occupied);
    }

    #[test]
    fn auto_exit_idle_state_classification_and_atomic_metadata_write() {
        assert!(is_sandbox_idle_state(Some("Stopped")));
        assert!(is_sandbox_idle_state(Some("Failed")));
        assert!(is_sandbox_idle_state(Some("Paused")));
        assert!(!is_sandbox_idle_state(Some("Running")));
        assert!(!is_sandbox_idle_state(Some("Creating")));
        assert!(!is_sandbox_idle_state(Some("Stopping")));
        assert!(!is_sandbox_idle_state(None));

        let dir = TempDir::new("atomic-meta");
        let meta = LocalNodeMetadata {
            endpoint: "http://127.0.0.1:8080".to_owned(),
            node_id: "node-atomic".to_owned(),
            runtime: RuntimeBackendKind::InMemory,
            store: LocalStoreKind::Sqlite,
            container_engine: None,
            runtime_bin: None,
        };
        write_local_node_metadata_atomic(&dir.0, &meta).expect("write atomic meta");
        let read_back = read_local_node_metadata(&dir.0).expect("read back meta");
        assert_eq!(read_back.endpoint, meta.endpoint);
        assert_eq!(read_back.node_id, meta.node_id);
        let leftovers: Vec<_> = fs::read_dir(&dir.0)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "no temp files should remain");
    }

    /// Non-mock contract test wiring the real `mabox-git::HttpMaboxPublicApiClient`
    /// directly against an embedded `mabox dev` (`ControlServer` + `run_sharded_worker`
    /// + `DormantFsHandler` + Ed25519 `AttestationSigner`) over real loopback HTTP.
    ///
    /// Covers every protocol surface audited in Issue #150 so schema drift can never
    /// silently slip past mock-only unit tests again.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn real_mabox_git_http_client_matches_embedded_control_server_contract() {
        use mabox_git::{
            CreateSandboxRequest, ExecCommandRequest, HttpMaboxPublicApiClient, IsolationFloor,
            LiveSynthesisLimits, MaboxPublicApiClient, PromoteMode, PromoteSandboxRequest,
            SandboxRuntimePolicy, UpsertServiceRequest, synthesize_live_ref,
        };
        use std::collections::BTreeMap;

        let dir = TempDir::new("forge-contract");
        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "forge-contract-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        opts.capacity_cpu = Some(32);
        opts.capacity_memory_mib = Some(8192);
        opts.max_host_memory_pct = 0;
        let running = start_dev_server(opts).await.expect("start dev server");
        let endpoint = format!("http://{}", running.addr);

        let git_mabox =
            HttpMaboxPublicApiClient::new(&endpoint, "default", None).expect("init client");
        let raw_client = ApiClient::new(&endpoint, None).expect("raw client");

        // 1. GET /v1/attestations/public-keys (base64 -> 64-char hex Ed25519 key).
        let keys = git_mabox
            .get_attestation_public_keys()
            .await
            .expect("get_attestation_public_keys must decode real public_key_base64");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].algorithm, "ed25519");
        assert_eq!(keys[0].public_key_hex.len(), 64);

        // 2. create_sandbox (POST /v1/command create + auto assign + wait Running).
        let runtime_policy = SandboxRuntimePolicy {
            min_isolation: IsolationFloor::MicroVm,
            allow_hosts: vec!["api.example.com".to_owned()],
            hide_paths: vec![".env".to_owned()],
            secrets: BTreeMap::new(),
        };
        let created = git_mabox
            .create_sandbox(CreateSandboxRequest {
                sandbox_id: "sb-forge-contract".to_owned(),
                template_id: "/rootfs.ext4".to_owned(),
                harness: None,
                policy: runtime_policy.clone(),
                labels: BTreeMap::from([("mabox.git/repo".to_owned(), "acme/toy".to_owned())]),
            })
            .await
            .expect("create_sandbox must match ControlServer schema");
        assert_eq!(created.sandbox_id, "sb-forge-contract");
        assert_eq!(created.status, "running");

        // 3. exec_command (POST /v1/exec?wait_ms=... with program/args + nested result & attestation).
        let exec = git_mabox
            .exec_command(ExecCommandRequest {
                sandbox_id: "sb-forge-contract".to_owned(),
                command: vec!["/bin/echo".to_owned(), "forge-parity-ok".to_owned()],
                cwd: Some("/".to_owned()),
                timeout_ms: Some(10_000),
            })
            .await
            .expect("exec_command must match ControlServer /v1/exec contract");
        assert_eq!(exec.exit_code, 0);
        assert_eq!(exec.stdout, "forge-parity-ok\n");
        let att = exec
            .attestation
            .expect("real ControlServer exec response must decode signed attestation");
        assert_eq!(att.key_id, keys[0].key_id);
        assert_eq!(att.signature_hex.len(), 128);
        assert_ne!(att.attestation_id, "");

        // 4. upsert_service (POST /v1/services with PascalCase Deny & matching port).
        let svc = git_mabox
            .upsert_service(UpsertServiceRequest {
                service_id: "mr-contract-preview".to_owned(),
                revision_id: "rev-contract-1".to_owned(),
                template_id: "tmpl-contract".to_owned(),
                checkpoint_id: None,
                domain: "mr-contract.preview.mabox.local".to_owned(),
                port: 3000,
                min_isolation: IsolationFloor::MicroVm,
                min_replicas: 0,
                max_replicas: 4,
                scale_to_zero_mode: "pause".to_owned(),
                policy: runtime_policy,
            })
            .await
            .expect("upsert_service must match ControlServer /v1/services");
        assert_eq!(svc.service_id, "mr-contract-preview");
        assert_eq!(svc.min_replicas, 0);
        assert_eq!(svc.url, "https://mr-contract.preview.mabox.local");

        // 5. promote_sandbox: first 100% release, then 10% canary (must NOT cut over 100%!).
        let promo1 = git_mabox
            .promote_sandbox(
                "sb-forge-contract",
                PromoteSandboxRequest {
                    mode: PromoteMode::Service,
                    service_id: "forge-canary-svc".to_owned(),
                    domain: Some("forge-canary.preview.mabox.local".to_owned()),
                    min_isolation: IsolationFloor::MicroVm,
                    canary_weight_pct: 100,
                    manifest: None,
                    static_assets_only: false,
                },
            )
            .await
            .expect("first promote_sandbox");
        assert_eq!(promo1.traffic_weight_pct, 100);
        assert!(promo1.checkpoint_id.is_some());

        let promo2 = git_mabox
            .promote_sandbox(
                "sb-forge-contract",
                PromoteSandboxRequest {
                    mode: PromoteMode::Service,
                    service_id: "forge-canary-svc".to_owned(),
                    domain: Some("forge-canary.preview.mabox.local".to_owned()),
                    min_isolation: IsolationFloor::MicroVm,
                    canary_weight_pct: 10,
                    manifest: None,
                    static_assets_only: false,
                },
            )
            .await
            .expect("canary promote_sandbox");
        assert_eq!(
            promo2.traffic_weight_pct, 10,
            "canary_percent must preserve 10% split instead of silently cutting over 100%"
        );
        assert_ne!(promo2.revision_id, promo1.revision_id);
        let svc_check: Value = raw_client
            .get_json("/v1/services/forge-canary-svc?tenant=default")
            .await
            .expect("inspect canary service");
        let traffic = svc_check["service"]["traffic"]
            .as_array()
            .expect("traffic array");
        assert_eq!(traffic.len(), 2);
        assert!(
            traffic
                .iter()
                .any(|t| t["revision_id"] == promo1.revision_id && t["weight"] == 90)
        );
        assert!(
            traffic
                .iter()
                .any(|t| t["revision_id"] == promo2.revision_id && t["weight"] == 10)
        );

        // 6. checkpoint_sandbox (POST /v1/command pause with expected_revision + wait Paused).
        let cp = git_mabox
            .checkpoint_sandbox("sb-forge-contract", "verified-attempt")
            .await
            .expect("checkpoint_sandbox must pause cleanly");
        assert!(cp.checkpoint_id.contains("verified-attempt"));

        // 7. Real Dormant 0-VM-boot /fs write, /fs/list, /fs read & virtual refs/live/* synthesis.
        let dormant_create: Value = raw_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "create",
                    "tenant": "default",
                    "sandbox": "sb-dormant-contract",
                    "spec": {
                        "image_ref": "/rootfs.ext4",
                        "vcpu_count": 1,
                        "memory_mib": 256,
                        "renewal_window_ms": 30_000
                    },
                    "policy": { "lazy_compute": true },
                    "idempotency_key": "dormant-create-contract",
                    "now_unix_ms": unix_now_ms()
                }),
            )
            .await
            .expect("create dormant sandbox");
        let dormant_rev = dormant_create["sandbox"]["revision"]
            .as_u64()
            .expect("dormant rev");
        let _: Value = raw_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": "default",
                    "sandbox": "sb-dormant-contract",
                    "node_id": "auto",
                    "expected_revision": dormant_rev,
                    "idempotency_key": "dormant-assign-contract"
                }),
            )
            .await
            .expect("assign dormant sandbox");

        // Wait until observed == Dormant.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let rec: Value = raw_client
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "get",
                        "tenant": "default",
                        "sandbox": "sb-dormant-contract"
                    }),
                )
                .await
                .expect("get dormant");
            if rec["observed"] == "Dormant" {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for Dormant (observed={})",
                rec["observed"]
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // Write a file into the Dormant sandbox's upper layer with 0 VM boot.
        let http = reqwest::Client::new();
        let put_resp = http
            .put(format!(
                "{endpoint}/v1/sandboxes/sb-dormant-contract/fs?tenant=default&path=%2Fworkspace%2Fsrc%2Fcalc.sh&create_parents=true"
            ))
            .header("x-mabox-tenant", "default")
            .body("#!/bin/sh\necho 5\n")
            .send()
            .await
            .expect("put dormant file");
        assert_eq!(put_resp.status().as_u16(), 200);

        // Synthesize refs/live/agent-1 through real HttpMaboxPublicApiClient::list_dormant_upper + read_dormant_file!
        let live = synthesize_live_ref(
            &git_mabox,
            "sb-dormant-contract",
            "agent-1",
            "/workspace",
            None,
            &LiveSynthesisLimits::default(),
        )
        .await
        .expect("synthesize_live_ref must succeed on real Dormant sandbox");
        assert_eq!(live.ref_name, "refs/live/agent-1");
        assert_eq!(live.file_count, 1);

        // Verify 0 VM boot: sandbox must STILL be observed == Dormant!
        let after: Value = raw_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "get",
                    "tenant": "default",
                    "sandbox": "sb-dormant-contract"
                }),
            )
            .await
            .expect("get dormant after fs reads");
        assert_eq!(after["observed"], "Dormant");

        // 8. Verify local /_mabox/agent/{sandbox}/stdio route responds with 426 (not 404!) without Upgrade header.
        let stdio_no_upgrade = http
            .get(format!(
                "{endpoint}/_mabox/agent/sb-forge-contract/stdio?program=sh"
            ))
            .send()
            .await
            .expect("probe stdio route");
        assert_eq!(stdio_no_upgrade.status().as_u16(), 426);

        running.shutdown().await;
    }

    #[tokio::test]
    async fn dropping_running_dev_server_releases_http_and_private_mesh_ports() {
        let dir = TempDir::new("drop-releases-ports");
        let opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "drop-dev-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        let running = start_dev_server(opts).await.expect("start dev server");
        let http_addr = running.addr;
        let mesh_addr: Option<SocketAddr> = running
            .private_mesh
            .as_ref()
            .map(|mesh| mesh.advertise_addr().parse().expect("parse mesh addr"));

        // Drop without calling `.shutdown().await`.
        drop(running);

        let mut released = false;
        for _ in 0..50 {
            let http_free = TcpListener::bind(http_addr).await.is_ok();
            let mesh_free = match mesh_addr {
                Some(addr) => TcpListener::bind(addr).await.is_ok(),
                None => true,
            };
            if http_free && mesh_free {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            released,
            "dropping RunningDevServer must release both HTTP ({http_addr}) and private mesh ({mesh_addr:?}) listeners"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_for_shutdown_signal_handles_sighup_gracefully() {
        // Spawn the shutdown waiter so Tokio installs the SIGHUP handler before
        // we deliver SIGHUP to this process.
        let waiter = tokio::spawn(wait_for_shutdown_signal());
        tokio::time::sleep(Duration::from_millis(50)).await;

        let status = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .expect("invoke kill -HUP");
        assert!(status.success(), "kill -HUP failed: {status}");

        tokio::time::timeout(Duration::from_secs(3), waiter)
            .await
            .expect("wait_for_shutdown_signal must resolve promptly on SIGHUP")
            .expect("waiter task must not panic");
    }

    #[test]
    fn issue_292_293_dev_server_gvisor_and_crun_advertise_micro_vm_compat_and_native_class() {
        for (backend, expected_native) in [
            (RuntimeBackendKind::GVisor, IsolationClass::UserKernel),
            (RuntimeBackendKind::Crun, IsolationClass::Container),
        ] {
            let (classes, caps) = local_dev_advertised_isolation_and_capabilities(backend);
            assert!(
                classes.contains(&expected_native),
                "{backend} must still advertise its native class {expected_native:?}"
            );
            assert!(
                classes.contains(&IsolationClass::MicroVm),
                "{backend} must advertise local-dev MicroVm compatibility so default create/run/wt fork succeed"
            );
            assert!(
                caps.contains(&RuntimeCapability::SubCoreCpu),
                "{backend} must advertise SubCoreCpu"
            );
            for req_cap in default_micro_vm_capabilities() {
                assert!(
                    caps.contains(&req_cap),
                    "{backend} must advertise default local-dev capability {req_cap:?}"
                );
            }
        }
        let (ch_classes, ch_caps) =
            local_dev_advertised_isolation_and_capabilities(RuntimeBackendKind::CloudHypervisor);
        assert_eq!(ch_classes, vec![IsolationClass::MicroVm]);
        assert!(ch_caps.contains(&RuntimeCapability::L3Dax));
        assert!(!ch_caps.contains(&RuntimeCapability::MemoryCheckpoint));

        let ch_dir = env::temp_dir().join(format!("mabox-dev-ch-bin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ch_dir);
        fs::create_dir_all(&ch_dir).expect("mkdir");
        let ch_rt = ManagedRuntime::CloudHypervisor(Box::new(
            CloudHypervisorRuntime::with_vfio_devices(
                CloudHypervisorRuntimeConfig::new(
                    ch_dir.join("cloud-hypervisor"),
                    ch_dir.join("vmlinux"),
                    ch_dir.join("state"),
                ),
                Vec::new(),
            )
            .expect("init ch runtime"),
        ));
        assert_eq!(
            managed_runtime_binary(&ch_rt).as_deref(),
            Some(ch_dir.join("cloud-hypervisor").to_string_lossy().as_ref())
        );
        let _ = fs::remove_dir_all(&ch_dir);
    }

    #[test]
    fn managed_runtime_storage_mode_reports_crun_gvisor_and_none_for_in_memory() {
        assert_eq!(gvisor_storage_mode_label(true), "erofs");
        assert_eq!(gvisor_storage_mode_label(false), "overlayfs");

        let dir = env::temp_dir().join(format!("mabox-dev-storage-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("rootfs")).expect("mkdir rootfs");

        let crun_cfg = CrunRuntimeConfig::new(dir.join("crun"), dir.join("rootfs"));
        let crun_rt = ManagedRuntime::Crun(Box::new(
            CrunRuntime::new(crun_cfg).expect("init crun runtime"),
        ));
        assert!(
            matches!(
                managed_runtime_storage_mode(&crun_rt).as_deref(),
                Some("erofs+fscache" | "erofs-loopback+overlayfs" | "overlayfs")
            ),
            "crun runtime must report a concrete rootfs storage mode"
        );

        let gvisor_cfg = GVisorRuntimeConfig::new(
            PathBuf::from("runsc"),
            dir.join("gvisor/bundles"),
            dir.join("gvisor"),
        );
        let gvisor_rt = ManagedRuntime::GVisor(Box::new(GVisorRuntime::new(gvisor_cfg)));
        assert!(
            matches!(
                managed_runtime_storage_mode(&gvisor_rt).as_deref(),
                Some("erofs" | "overlayfs")
            ),
            "gvisor runtime must report erofs or overlayfs"
        );

        let in_mem = ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
            InMemoryRuntimeConfig::default(),
        )));
        assert_eq!(managed_runtime_storage_mode(&in_mem), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_dev_foreground_propagates_startup_error_on_invalid_bind_addr() {
        let dir = env::temp_dir().join(format!("mabox-dev-fg-err-{}", std::process::id()));
        let opts = DevServerOptions::local_defaults(
            "not-a-valid-bind-address".to_owned(),
            dir.clone(),
            "test-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        let err = run_dev_foreground(opts).await;
        assert!(err.is_err(), "invalid bind address must return Err");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn direct_control_transport_downloads_staged_template_blob_and_errors_when_missing() {
        let dir = TempDir::new("direct-template-blob");
        let opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "dev-blob-node".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        let running = start_dev_server(opts).await.expect("start dev server");
        let client = ApiClient::new(&format!("http://{}", running.addr), None).expect("client");

        let src_path = dir.0.join("src.bin");
        let expected_bytes = b"mabox-direct-transport-template-blob-payload".to_vec();
        fs::write(&src_path, &expected_bytes).expect("write src blob");

        let uploaded = client
            .post_file_stream("/v1/templates/blobs", &src_path)
            .await
            .expect("upload template blob");
        let blob_ref = uploaded["blob_ref"]
            .as_str()
            .expect("blob_ref in upload response");
        let sha256 = blob_ref
            .strip_prefix("blob://")
            .expect("blob:// prefix")
            .to_owned();

        let transport = DirectControlTransport::new(Arc::clone(&running.control_server));
        let dest_path = dir.0.join("staged.bin");
        transport
            .download_template_blob(sha256.clone(), dest_path.clone())
            .await
            .expect("download_template_blob must copy staged blob");
        assert_eq!(
            fs::read(&dest_path).expect("read staged blob"),
            expected_bytes
        );

        let missing_dest = dir.0.join("missing.bin");
        let err = transport
            .download_template_blob("f".repeat(64), missing_dest.clone())
            .await
            .expect_err("missing template blob must return Err");
        assert!(err.contains("not found"), "unexpected error: {err}");
        assert!(!missing_dest.exists());

        let _ = fs::remove_file(running.control_server.template_blobs_dir().join(&sha256));
        running.shutdown().await;
    }

    #[test]
    fn resolve_crun_dev_network_mode_defaults_to_veth_on_linux_and_honors_override() {
        let default_mode = resolve_crun_dev_network_mode(None).expect("default crun net mode");
        if cfg!(target_os = "linux") {
            assert_eq!(default_mode, CrunNetworkMode::VethNftables);
        } else {
            assert_eq!(default_mode, CrunNetworkMode::Airgapped);
        }
        assert_eq!(
            resolve_crun_dev_network_mode(Some("")).expect("empty"),
            default_mode
        );
        assert_eq!(
            resolve_crun_dev_network_mode(Some("   ")).expect("blank"),
            default_mode
        );
        assert_eq!(
            resolve_crun_dev_network_mode(Some("veth")).expect("veth"),
            CrunNetworkMode::VethNftables
        );
        assert_eq!(
            resolve_crun_dev_network_mode(Some("airgapped")).expect("airgapped"),
            CrunNetworkMode::Airgapped
        );
        assert_eq!(
            resolve_crun_dev_network_mode(Some("host")).expect("host"),
            CrunNetworkMode::Host
        );
        assert!(resolve_crun_dev_network_mode(Some("invalid-mode")).is_err());
    }

    #[test]
    fn managed_runtime_binary_reports_resolved_crun_gvisor_and_container_binaries() {
        let dir = TempDir::new("rt-bin");
        let crun_cfg = CrunRuntimeConfig::new(dir.0.join("crun"), dir.0.join("rootfs"))
            .with_crun_bin("/opt/custom/crun");
        let crun_rt = ManagedRuntime::Crun(Box::new(CrunRuntime::new(crun_cfg).expect("crun rt")));
        assert_eq!(
            managed_runtime_binary(&crun_rt).as_deref(),
            Some("/opt/custom/crun")
        );

        let gv_cfg = GVisorRuntimeConfig::new(
            "/opt/custom/runsc",
            dir.0.join("gv/bundles"),
            dir.0.join("gv"),
        );
        let gv_rt = ManagedRuntime::GVisor(Box::new(GVisorRuntime::new(gv_cfg)));
        assert_eq!(
            managed_runtime_binary(&gv_rt).as_deref(),
            Some("/opt/custom/runsc")
        );

        let ctr_rt = ManagedRuntime::Container(Box::new(ContainerRuntime::new(
            ContainerRuntimeConfig::new("/usr/local/bin/docker", &dir.0),
        )));
        assert_eq!(
            managed_runtime_binary(&ctr_rt).as_deref(),
            Some("/usr/local/bin/docker")
        );

        let mem_rt =
            ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(InMemoryRuntimeConfig {
                capacity_vcpus: 1,
                capacity_memory_mib: 256,
                fail_every: None,
            })));
        assert_eq!(managed_runtime_binary(&mem_rt), None);

        let dir2 = TempDir::new("dev-state-preflight");
        assert_eq!(
            maybe_resolve_dev_state_dir(RuntimeBackendKind::InMemory, &dir2.0, true)
                .expect("in-memory passthrough"),
            (dir2.0.clone(), false)
        );
        assert_eq!(
            maybe_resolve_dev_state_dir(RuntimeBackendKind::Crun, &dir2.0, false)
                .expect("crun traversable"),
            (dir2.0.clone(), false)
        );
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir2.0.join("locked-0700");
            let state = locked.join("state");
            fs::create_dir_all(&state).expect("mkdir");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("chmod");
            assert!(
                maybe_resolve_dev_state_dir(RuntimeBackendKind::InMemory, &state, true).is_ok()
            );
            assert!(maybe_resolve_dev_state_dir(RuntimeBackendKind::Crun, &state, true).is_err());
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("restore");
        }
    }

    #[tokio::test]
    async fn dev_server_intercepts_mabox_localhost_domain_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = TempDir::new("dev-server-domain-ingress");
        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.0.clone(),
            "local-domain-test".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Lsm,
        );
        opts.quiet = true;
        let running = start_dev_server(opts).await.expect("start dev server");

        let mut stream = tokio::net::TcpStream::connect(running.addr)
            .await
            .expect("connect");
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: nonexistent.mabox.localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read");
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 404 "), "{text}");
        assert!(text.contains("nonexistent.mabox.localhost"), "{text}");
        let addr = running.addr;
        running.shutdown().await;
        assert!(
            tokio::net::TcpListener::bind(addr).await.is_ok(),
            "shutdown must release HTTP listener"
        );
    }

    #[tokio::test]
    async fn dev_server_starts_docker_shim_and_formats_banner() {
        assert_eq!(format_dev_banner_docker_line(None), "");
        let line = format_dev_banner_docker_line(Some(Path::new("/tmp/mabox.sock")));
        assert!(line.contains("unix:///tmp/mabox.sock"));
        assert!(line.contains("docker context use mabox"));

        #[cfg(unix)]
        {
            let dir = TempDir::new("dkr");
            let sock = PathBuf::from(format!("/tmp/mb-dkr-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock);
            let mut opts = DevServerOptions::local_defaults(
                "127.0.0.1:0".to_owned(),
                dir.0.clone(),
                "local-docker-test".to_owned(),
                RuntimeSelection::InMemory,
                LocalStoreKind::Lsm,
            );
            opts.quiet = true;
            opts.docker_sock = Some(sock.clone());
            let running = start_dev_server(opts)
                .await
                .expect("start with docker sock");
            assert_eq!(running.docker_sock.as_deref(), Some(sock.as_path()));
            assert!(sock.exists(), "docker socket file should exist");

            // Verify /v1/migration/capabilities is wired on the dev server HTTP interceptor.
            let client =
                crate::http_client::ApiClient::new(&format!("http://{}", running.addr), None)
                    .expect("client");
            let caps: crate::migrate::MigrationCapabilities = client
                .get_json("/v1/migration/capabilities")
                .await
                .expect("migration capabilities");
            assert_eq!(caps.runtime, "in-memory");
            assert_eq!(caps.node_id, "local-docker-test");

            assert_eq!(
                migration_runtime_kind_for_backend(RuntimeBackendKind::Firecracker),
                mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::Firecracker
            );
            assert_eq!(
                migration_runtime_kind_for_backend(RuntimeBackendKind::CloudHypervisor),
                mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::CloudHypervisor
            );
            assert_eq!(
                migration_runtime_kind_for_backend(RuntimeBackendKind::AppleVz),
                mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::AppleVz
            );
            assert_eq!(
                migration_runtime_kind_for_backend(RuntimeBackendKind::LinuxNamespace),
                mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::LinuxNs
            );
            assert_eq!(
                migration_runtime_kind_for_backend(RuntimeBackendKind::Wsl),
                mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::Wsl
            );
            assert_eq!(
                migration_runtime_kind_for_backend(RuntimeBackendKind::InMemory),
                mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::InMemory
            );
            for ctr_kind in [
                RuntimeBackendKind::GVisor,
                RuntimeBackendKind::Crun,
                RuntimeBackendKind::Isolate,
                RuntimeBackendKind::Container,
            ] {
                assert_eq!(
                    migration_runtime_kind_for_backend(ctr_kind),
                    mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::Container
                );
            }

            running.shutdown().await;
            assert!(!sock.exists(), "shutdown must remove docker socket file");
        }
    }
}
