//! Unified consistent-hash sharded node worker shared by both cloud
//! `mabox-node-agent` (`HttpControlTransport`) and embedded local `mabox dev`
//! (`DirectControlTransport`).
//!
//! Architectural parity guarantees:
//! - Both cloud and local workers execute the exact same 64-shard parallel
//!   lifecycle dispatcher, bounded concurrency semaphores, `in_flight`
//!   deduplication, lock-free concurrent guest `exec` (`ConcurrentExecHandle`
//!   for both `Firecracker` and `AppleVz`), host RAM pressure + `virtio-balloon`
//!   reclaim, optional local CAS GC, and parallel graceful shutdown drain.
//! - Only the [`ControlTransport`] implementation differs: HTTP/HTTPS keep-alive
//!   for remote cloud workers vs. zero-JSON typed in-process calls for
//!   embedded `mabox dev`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    ATTESTATION_SCHEMA_VERSION, AttestationKind, AttestationPublicKey, AttestationSigner,
    CheckpointDeleteEvent, CheckpointDurabilityEvent, CheckpointRef as ControlCheckpointRef,
    CheckpointRemoteState, DataRpcResultPayload, EmergencyCheckpointReport, ExecSignalEvent,
    ExecutionAttestationPayload, LiveSandboxInventoryEntry, MountKind, NodeApplyRequest,
    NodeCheckpointDeleteDispatch, NodeCommand, NodeCommandKind, NodeDataRpcDispatch, NodeDispatch,
    NodeEvent, NodeExecDispatch, NodeExecRequest, NodeExecResult, NodeExecSignalDispatch,
    NodeOrphanReapDirective, NodeTemplateBuildDispatch, OutputStream, ProfileCatalog,
    ReattachedSandbox, SandboxDataRpcKind, SandboxStateWire, TemplateBuildEvent, TemplateStatus,
    compute_command_digest, normalize_egress_hosts, normalize_pool_id,
};
use mabox_core::fsm::FenceStamp;
use mabox_core::fsm::node::{
    CompletedOpCacheState, IdleReclaimPolicy, IdleReclaimState, IdleReclaimTriggerReason,
    WorkerActiveFenceDecision, WorkerDrainMode, WorkerDrainSandboxAction, WorkerPollActivity,
    WorkerPollUrgency, WorkerSandboxDrainPhase, evaluate_adaptive_poll_wait_ms,
    evaluate_drain_sandbox_action, evaluate_worker_active_fence, evaluate_worker_poll_capacity,
    should_destroy_paused_sandbox_for_local_checkpoint_delete,
    should_prepare_worker_upgrade_on_shutdown,
};
use mabox_core::{IsolationClass, RuntimeCapability, SandboxId, SandboxSpec, SandboxState};
use mabox_proxy::ingress_tunnel::{SandboxIngressTarget, WorkerIngressRegistry};
use mabox_storage::{
    CheckpointUploadManager, CheckpointUploadOutcome, DormantRootfsBacking, DormantRootfsStore,
};
use mabox_vfs::{OutboundEndpointPolicy, SandboxVfsManager};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc, oneshot, watch};

use super::{
    CheckpointRef, ConcurrentExecHandle, DormantFsHandler, DormantLocalState, DormantWakePlan,
    EgressHostsReader, HostMemoryInfo, HostZramStatus, LoopbackNode, ManagedRuntime, NodeMetrics,
    OvercommitConfig, PreparedLoopbackExec, ReattachReport, RuntimeControl,
    SandboxTelemetrySnapshot, UpgradeDrainReport, WakeStrategy, detect_local_host_memory_info,
};

/// Default consistent-hash shard count for OS-backed runtimes (`Firecracker`,
/// `AppleVz`, `LinuxNamespace`, `Wsl`, `Container`) when host parallelism is not
/// explicitly auto-sized.
pub const DEFAULT_WORKER_SHARDS: usize = 64;

/// Auto-derives consistent-hash shard count from host logical CPU count
/// (`(nproc / 2).clamp(4, 64)`), minimizing per-shard lock contention during
/// high-concurrency sandbox bursts while keeping memory overhead bounded.
#[must_use]
pub fn auto_worker_shards(nproc: usize) -> usize {
    (nproc / 2).clamp(4, 64)
}

/// Auto-derives concurrent lifecycle operation budget from host logical CPU
/// count (`nproc.clamp(8, 128)`), saturating host parallelism during burst
/// creation without unbounded thread-pool oversubscription.
#[must_use]
pub fn auto_worker_concurrency(nproc: usize) -> usize {
    nproc.clamp(8, 128)
}

/// Default bounded parallelism for graceful / Spot preemption shard draining.
pub const DEFAULT_DRAIN_CONCURRENCY: usize = 8;

/// Maximum bounded parallelism allowed for shard draining.
pub const MAX_DRAIN_CONCURRENCY: usize = 64;

const PRESSURE_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const ORPHAN_INVENTORY_RECONCILE_INTERVAL: Duration = Duration::from_secs(15);
const AFFINITY_SAFETY_RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
const DRAIN_IN_FLIGHT_WAIT: Duration = Duration::from_secs(5);
const DIRECT_EXEC_CHUNK_COALESCE_DELAY: Duration = Duration::from_millis(40);
const DIRECT_EXEC_CHUNK_COALESCE_MAX_BYTES: usize = 256 * 1024;

/// One consistent-hash shard owning a disjoint subset of sandboxes.
pub type NodeShard = Arc<AsyncMutex<LoopbackNode<ManagedRuntime>>>;

/// Typed poll request emitted by [`run_sharded_worker`] to its [`ControlTransport`].
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct WorkerPollRequest {
    pub node_id: String,
    pub pool: String,
    pub availability_zone: Option<String>,
    pub role: mabox_control::NodeRole,
    pub capacity_cpu: u32,
    pub capacity_memory_mib: u64,
    pub physical_cpu: u32,
    pub physical_memory_mib: u64,
    pub host_memory_used_pct: u8,
    pub host_cpu_used_pct: u8,
    pub preempting: bool,
    pub active_ingress_sandboxes: Vec<String>,
    pub recent_activity_sandboxes: Vec<String>,
    pub cached_artifacts: Vec<String>,
    pub peer_advertise_addr: Option<String>,
    pub mesh_advertise_addr: Option<String>,
    pub now_unix_ms: u64,
    pub restarted: bool,
    pub wait_ms: Option<u64>,
    pub release_id: String,
    pub agent_version: String,
    pub supported_compat_classes: Vec<String>,
    pub reattach_capable: bool,
    pub reattach_mode: Option<String>,
    pub reattached_sandboxes: Vec<ReattachedSandbox>,
    pub preserved_sandboxes: Vec<String>,
    pub supports_direct_exec: bool,
    pub isolation_classes: Vec<IsolationClass>,
    pub capabilities: Vec<RuntimeCapability>,
    pub capacity_cpu_millicores: u64,
    pub capacity_gpus: u32,
    pub gpu_model: Option<String>,
    pub gpu_vram_mib: u32,
    pub cuda_driver_version: Option<String>,
    pub gpu_arch: Option<String>,
    pub cuda_checkpoint_available: bool,
    pub trusted_tenant_scope: Option<String>,
    pub host_zram: Option<HostZramStatus>,
    pub surplus_telemetry: Option<mabox_control::HostSurplusTelemetry>,
    pub attestation_public_key: Option<AttestationPublicKey>,
    /// Lifecycle operation IDs currently executing on this node so the control
    /// plane can omit them from `pending_dispatches` and park in a bounded
    /// server-side long-poll (`IN_FLIGHT_LONG_POLL_CAP_MS`) that wakes in `<1ms`
    /// on newly arriving burst commands instead of forcing a 250ms local sleep.
    pub in_flight_operation_ids: Vec<String>,
    /// Periodic bounded live-sandbox inventory snapshot for post-PITR reverse
    /// orphan-VM reconciliation (`Issue #196`, `INV-S39`). `None` on fast polls.
    pub live_sandboxes: Option<Vec<LiveSandboxInventoryEntry>>,
}

/// Typed poll response returned by a [`ControlTransport`].
#[derive(Clone, Debug, Default)]
pub struct WorkerPollResponse {
    pub commands: Vec<NodeDispatch>,
    pub execs: Vec<NodeExecDispatch>,
    pub edge_tunnel_addrs: Vec<String>,
    pub template_builds: Vec<NodeTemplateBuildDispatch>,
    pub checkpoint_deletes: Vec<NodeCheckpointDeleteDispatch>,
    pub volume_deletes: Vec<mabox_control::NodeVolumeDeleteDispatch>,
    pub volume_forks: Vec<mabox_control::NodeVolumeForkDispatch>,
    pub exec_signals: Vec<NodeExecSignalDispatch>,
    pub data_rpcs: Vec<NodeDataRpcDispatch>,
    pub artifact_prewarms: Vec<mabox_control::NodeArtifactPrewarmDispatch>,
    pub private_networks: Vec<mabox_control::NodePrivateNetworkSync>,
    pub cache_nodes: Vec<mabox_control::CacheNodeInfo>,
    pub orphan_reaps: Vec<NodeOrphanReapDirective>,
}

/// Default timeout waiting for a target peer node to eagerly materialize and
/// confirm `Running` during a `drain_strategy=peer` graceful drain.
pub const DEFAULT_DRAIN_HANDOFF_TIMEOUT: Duration = Duration::from_secs(30);

/// Observed sandbox placement state polled by a draining source worker during a
/// `drain_strategy=peer` handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerHandoffStatus {
    pub observed: SandboxState,
    pub assigned_node: Option<String>,
    pub runtime_generation: u64,
}

/// Summary produced when [`run_sharded_worker`] drains active sandboxes on shutdown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerDrainReport {
    pub checkpointed: usize,
    pub peer_handed_off: usize,
    pub destroyed: usize,
    pub failed: usize,
}

/// Dependency-inverted control-plane transport plugged into [`run_sharded_worker`].
///
/// - Remote cloud workers (`mabox-node-agent`) implement this over HTTP/HTTPS.
/// - Embedded local dev (`mabox dev`) implements this directly against
///   `ControlServer` with zero JSON serialization.
pub trait ControlTransport: Clone + Send + Sync + 'static {
    /// Polls for pending lifecycle commands and guest exec dispatches.
    fn poll(
        &self,
        request: WorkerPollRequest,
    ) -> impl Future<Output = Result<WorkerPollResponse, String>> + Send;

    /// Reports a lifecycle transition event and optional metering telemetry.
    fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// Reports a lifecycle transition event together with optional checkpoint
    /// remote durability metadata (ADR-013 PR C). Defaults to [`Self::post_event`].
    fn post_event_with_durability(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        _checkpoint_remote_state: Option<CheckpointRemoteState>,
    ) -> impl Future<Output = Result<(), String>> + Send {
        self.post_event(tenant, sandbox, event, telemetry)
    }

    /// Reports a lifecycle transition event together with optional checkpoint
    /// durability metadata and [`mabox_control::RestoreOutcome`]. Defaults to
    /// [`Self::post_event_with_durability`].
    fn post_event_with_metadata(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<CheckpointRemoteState>,
        _restore_outcome: Option<mabox_control::RestoreOutcome>,
    ) -> impl Future<Output = Result<(), String>> + Send {
        self.post_event_with_durability(tenant, sandbox, event, telemetry, checkpoint_remote_state)
    }

    /// Reports a lifecycle transition event together with optional checkpoint
    /// durability metadata, [`mabox_control::RestoreOutcome`], and host-accounted
    /// active CPU microseconds (`cgroup v2 cpu.stat usage_usec`). Defaults to
    /// [`Self::post_event_with_metadata`].
    #[allow(clippy::too_many_arguments)]
    fn post_event_with_full_metadata(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
        checkpoint_remote_state: Option<CheckpointRemoteState>,
        restore_outcome: Option<mabox_control::RestoreOutcome>,
        _consumed_cpu_usec: Option<u64>,
    ) -> impl Future<Output = Result<(), String>> + Send {
        self.post_event_with_metadata(
            tenant,
            sandbox,
            event,
            telemetry,
            checkpoint_remote_state,
            restore_outcome,
        )
    }

    /// Reports a background remote checkpoint durability transition (`Durable` or `Failed`).
    fn post_checkpoint_durability_event(
        &self,
        _event: CheckpointDurabilityEvent,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Reports a completed or failed guest `exec` result.
    fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// Reports a template build progress or completion event.
    fn post_template_event(
        &self,
        _event: TemplateBuildEvent,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Reports a checkpoint deletion and GC completion event.
    fn post_checkpoint_delete_event(
        &self,
        _event: CheckpointDeleteEvent,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Reports a fenced emergency preemption checkpoint committed during
    /// unplanned `SIGTERM` / Spot shutdown so the control plane preserves
    /// resumable state instead of orphaning the checkpoint (ADR-012).
    fn post_emergency_checkpoint(
        &self,
        _report: EmergencyCheckpointReport,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Reports a fenced emergency checkpoint and returns the updated sandbox
    /// placement status (used by `drain_strategy=peer` to discover the assigned
    /// target peer node and generation to await before source shutdown).
    fn post_emergency_checkpoint_returning(
        &self,
        report: EmergencyCheckpointReport,
    ) -> impl Future<Output = Result<Option<PeerHandoffStatus>, String>> + Send {
        async move {
            self.post_emergency_checkpoint(report).await?;
            Ok(None)
        }
    }

    /// Polls one sandbox's observed state and assigned node (used by a draining
    /// source node waiting for a peer-migration target to confirm `Running`).
    fn get_sandbox_handoff_status(
        &self,
        _tenant: String,
        _sandbox: String,
    ) -> impl Future<Output = Result<Option<PeerHandoffStatus>, String>> + Send {
        std::future::ready(Ok(None))
    }

    /// Streams one live stdout/stderr chunk for an active guest `exec` operation.
    fn post_exec_chunk(
        &self,
        _operation_id: String,
        _stream: OutputStream,
        _data: Vec<u8>,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Reports the delivery result of a [`NodeExecSignalDispatch`].
    fn post_exec_signal_event(
        &self,
        _event: ExecSignalEvent,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Fetches the raw binary upload payload for an `FsWrite` or `ArchiveUpload` RPC.
    fn take_data_rpc_upload_body(
        &self,
        _rpc_id: String,
    ) -> impl Future<Output = Result<Vec<u8>, String>> + Send {
        std::future::ready(Err("data RPC upload transport unsupported".to_owned()))
    }

    /// Downloads a content-addressed template `--copy` blob (`blob://<sha256>`)
    /// from the control plane directly to `dest_path` on the worker (Issue #288).
    fn download_template_blob(
        &self,
        _sha256: String,
        _dest_path: std::path::PathBuf,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Err(
            "template blob download transport unsupported".to_owned()
        ))
    }

    /// Streams one raw binary chunk for an active `ArchiveDownload` RPC.
    fn post_data_rpc_chunk(
        &self,
        _rpc_id: String,
        _chunk: Vec<u8>,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Reports the terminal outcome of a [`NodeDataRpcDispatch`].
    fn complete_data_rpc(
        &self,
        _rpc_id: String,
        _result: DataRpcResultPayload,
    ) -> impl Future<Output = Result<(), String>> + Send {
        std::future::ready(Ok(()))
    }

    /// Optional lock-free in-process wakeup handle signaled whenever new work
    /// is queued for `node_id`.
    fn node_notifier(&self, _node_id: &str) -> Option<Arc<Notify>> {
        None
    }
}

/// Configuration for [`run_sharded_worker`].
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct ShardedWorkerConfig {
    pub node_id: String,
    pub pool: String,
    /// Optional cloud availability zone advertised on heartbeats for AZ-aware
    /// Peer CAS routing and Tier-2 cache discovery (Issue #85 Phase 0).
    pub availability_zone: Option<String>,
    /// Execution role of this node (`Compute` default, or `CacheOnly` Tier-2
    /// shared cache node that never accepts sandbox placements, Issue #85 Phase 1).
    pub role: mabox_control::NodeRole,
    pub physical_cpu: u32,
    pub overcommit: OvercommitConfig,
    pub explicit_cpu: Option<u32>,
    pub explicit_memory_mib: Option<u64>,
    pub fallback_memory_mib: Option<u64>,
    /// When true (cloud `mabox-node-agent` convention), explicit capacity limits
    /// are still scaled by `overcommit.{cpu,memory}_ratio` if ratio > 1.0.
    /// When false (`mabox dev` CLI flags), explicit flags override advertised
    /// capacity verbatim.
    pub scale_explicit_with_overcommit: bool,
    pub lifecycle_concurrency: usize,
    pub exec_concurrency: usize,
    /// Bounded parallel shard drain concurrency during graceful shutdown or
    /// Spot preemption evacuation (`0` defaults to [`DEFAULT_DRAIN_CONCURRENCY`],
    /// clamped to `1..=MAX_DRAIN_CONCURRENCY`).
    pub drain_concurrency: usize,
    pub long_poll_ms: Option<u64>,
    /// Adaptive long-poll wait used automatically while the worker has at least
    /// one active `Running` sandbox (or is within [`Self::active_long_poll_grace`])
    /// and [`Self::long_poll_ms`] is `None`. Keeps idle Cloud Run scale-to-zero
    /// intact while delivering `< 1 ms` wakeup latency for active sandboxes.
    pub active_long_poll_ms: Option<u64>,
    /// Grace window after the last active sandbox stops or the last dispatched
    /// work item completes before reverting from [`Self::active_long_poll_ms`]
    /// back to short-poll idle backoff.
    pub active_long_poll_grace: Duration,
    pub idle_poll_initial: Duration,
    pub idle_poll_max: Duration,
    pub local_gc_interval: Option<Duration>,
    /// Optional interval for grace-windowed remote object-store GC (`gc_remote_at`).
    pub remote_gc_interval: Option<Duration>,
    pub cloud_only: bool,
    pub cloud_artifact_rootfs: String,
    pub allowed_rootfs_dirs: Vec<PathBuf>,
    pub profiles: ProfileCatalog,
    pub log_prefix: &'static str,
    pub on_sandbox_started: Option<Arc<dyn Fn(u8, u32) + Send + Sync>>,
    pub preemption_checker: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub ingress_registry: Option<Arc<WorkerIngressRegistry>>,
    pub on_edge_tunnel_addrs: Option<Arc<dyn Fn(Vec<String>) + Send + Sync>>,
    /// Immutable release identifier advertised on worker heartbeats (ADR-012).
    pub release_id: String,
    /// Agent semantic version advertised on worker heartbeats.
    pub agent_version: String,
    /// Staged runtime compatibility classes loadable on this worker.
    pub supported_compat_classes: Vec<String>,
    /// Whether this worker supports zero-pause `mabox-vm-shim` reattach.
    pub reattach_capable: bool,
    /// Verified surviving sandboxes discovered via `mabox-vm-shim` on startup
    /// (sent on the first `restarted = true` poll with `reattach_mode = "verified_shims"`).
    pub initial_reattached_sandboxes: Vec<ReattachedSandbox>,
    /// Direct-runtime sandbox IDs successfully reattached on startup, reported
    /// on the initial `restarted: true` poll so the control plane preserves them.
    pub preserved_sandboxes: Vec<String>,
    /// Optional flag set on `SIGUSR2` Track A hot handover: when `true` upon
    /// shutdown, the worker exits polling without pausing/destroying running
    /// shims so `v_new` reattaches with 0 ms VM pause.
    pub handover_flag: Option<Arc<AtomicBool>>,
    /// When `true` and the host is NOT being spot-preempted, graceful SIGTERM
    /// shutdown detaches live non-UFFD Firecracker microVMs via
    /// `prepare_for_upgrade` so a rolling worker restart reattaches them with
    /// zero VM downtime.
    pub preserve_on_shutdown: bool,
    /// When `true` (default), graceful `SIGTERM` / Spot preemption shutdown
    /// checkpoints running sandboxes before destroying them unless an
    /// individual sandbox opts out via [`mabox_control::DisruptionPolicy::DestroyOnShutdown`].
    /// When `false` (e.g., `MABOX_SHUTDOWN_CHECKPOINT=false` on disposable RL
    /// pools), shutdown skips emergency checkpointing and destroys sandboxes
    /// immediately without uploading to remote storage.
    pub checkpoint_on_shutdown: bool,
    /// Optional explicit shutdown/preemption drain strategy (`peer` | `remote` |
    /// `destroy`). When `None`, falls back to [`Self::checkpoint_on_shutdown`]
    /// (`true` => `Remote`, `false` => `Destroy`).
    pub drain_strategy: Option<mabox_control::DrainStrategy>,
    /// Maximum duration to wait for each target peer node to eagerly materialize
    /// and confirm `Running` during `drain_strategy=peer` before falling back to
    /// remote checkpoint (if configured) or exiting. `None` defaults to
    /// [`DEFAULT_DRAIN_HANDOFF_TIMEOUT`].
    pub drain_handoff_timeout: Option<Duration>,
    /// Reachable intra-cluster HTTP/HTTPS base URL (`http(s)://host:port`) of this
    /// worker's read-only Peer CAS server, advertised on heartbeats.
    pub peer_advertise_addr: Option<String>,
    /// Shared per-artifact peer hint directory fed by control-plane `peer_hints`
    /// on dispatched `Start` and `Restore` commands.
    pub peer_hints: Option<mabox_storage::PeerHintDirectory>,
    /// Optional lock-free Prometheus metrics collector shared with the node `/metrics` endpoint.
    pub metrics: Option<Arc<NodeMetrics>>,
    /// Ordered isolation tiers offered by this worker (ADR-014).
    pub isolation_classes: Vec<IsolationClass>,
    /// Orthogonal runtime capabilities offered by this worker (ADR-014).
    pub capabilities: Vec<RuntimeCapability>,
    /// Effective schedulable CPU capacity in millicores (`0` = derive from `capacity_cpu * 1000`).
    pub capacity_cpu_millicores: u64,
    /// Schedulable NVIDIA GPU slots on this worker (`0` = CPU-only).
    pub capacity_gpus: u32,
    /// GPU model advertised by this worker (e.g. `"nvidia-l4"`).
    pub gpu_model: Option<String>,
    /// Per-GPU VRAM in MiB (`0` = unreported).
    pub gpu_vram_mib: u32,
    /// Host NVIDIA driver version (e.g. `"550.54.15"`).
    pub cuda_driver_version: Option<String>,
    /// Host NVIDIA GPU compute architecture (e.g. `"sm_89"`, `"sm_90"`).
    pub gpu_arch: Option<String>,
    /// Whether host `cuda-checkpoint` + driver `>= 550` support GPU VRAM checkpointing.
    pub cuda_checkpoint_available: bool,
    /// Single-tenant ownership lock enabling `IsolationClass::Container` (ADR-014).
    pub trusted_tenant_scope: Option<String>,
    /// Optional node-wide zero-compute `Dormant` rootfs handler wired into
    /// `WorkerIngressRegistry` `MaboxMux (port 0)` and lifecycle transitions (ADR-014 §4).
    pub dormant_handler: Option<Arc<DormantFsHandler>>,
    /// Reachable `host:port` of this worker's encrypted East-West private mesh
    /// transport listener, advertised on heartbeats.
    pub mesh_advertise_addr: Option<String>,
    /// Optional host-side East-West private mesh manager synchronized on every
    /// poll response and updated on sandbox start/pause/destroy transitions.
    pub private_mesh: Option<Arc<crate::NodePrivateMeshManager>>,
    /// Optional pre-wired host [`SandboxVfsManager`] (sharing the host's
    /// [`mabox_storage::SharedNvmeCacheBudget`] and [`crate::PeerServerConfig::vfs_read_cache`]).
    pub vfs_manager: Option<Arc<SandboxVfsManager>>,
    /// Optional outbound Peer CAS client config (auth token / mTLS) for VFS
    /// same-AZ peer chunk read-through.
    pub peer_client_config: Option<mabox_storage::PeerClientConfig>,
    /// Optional host-only Ed25519 [`AttestationSigner`]. When `None`, the worker
    /// loads `MABOX_ATTESTATION_SIGNING_KEY_FILE` (if set) or generates an
    /// ephemeral per-node Ed25519 keypair in host memory on startup.
    pub attestation_signer: Option<Arc<AttestationSigner>>,
    /// Optional domain-agnostic local/cluster lifecycle event bus (Issue #235).
    pub lifecycle_events: Option<Arc<crate::lifecycle_events::NodeLifecycleEventBus>>,
    /// Optional single-host `R + S` surplus oversubscription controller (Issue #235).
    pub surplus_controller: Option<Arc<crate::engine_kit::HostSurplusController>>,
}

#[derive(Clone, Debug, Default)]
struct SandboxAttestationMeta {
    tenant: String,
    isolation_class: String,
    template_digest: Option<String>,
    harness_digest: Option<String>,
    input_checkpoint_id: Option<String>,
}

#[derive(Clone, Debug)]
struct ActiveSandboxFence {
    tenant: String,
    generation: u64,
    fence_token: u64,
    compat_class_id: Option<String>,
    checkpoint_on_shutdown: bool,
}

impl fmt::Debug for ShardedWorkerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShardedWorkerConfig")
            .field("node_id", &self.node_id)
            .field("pool", &self.pool)
            .field("physical_cpu", &self.physical_cpu)
            .field("overcommit", &self.overcommit)
            .field("lifecycle_concurrency", &self.lifecycle_concurrency)
            .field("exec_concurrency", &self.exec_concurrency)
            .field("drain_concurrency", &self.drain_concurrency)
            .field("long_poll_ms", &self.long_poll_ms)
            .field("active_long_poll_ms", &self.active_long_poll_ms)
            .field("active_long_poll_grace", &self.active_long_poll_grace)
            .field("cloud_only", &self.cloud_only)
            .field("log_prefix", &self.log_prefix)
            .finish_non_exhaustive()
    }
}

const MAX_COMPLETED_COMMAND_OPS: usize = 4_096;
const MAX_SANDBOX_TENANT_ENTRIES: usize = 8_192;
const DEFAULT_IDLE_RECLAIM_FALLBACK_MEM_BYTES: u64 = 512 * 1024 * 1024;

fn observe_sandbox_idle_activity(
    states: &StdMutex<HashMap<String, IdleReclaimState>>,
    policy: IdleReclaimPolicy,
    sandbox_name: &str,
    memory_limit_bytes: Option<u64>,
    now_ms: u64,
    host_pressured: bool,
) {
    if !policy.is_enabled() {
        return;
    }
    let Ok(mut guard) = states.lock() else {
        return;
    };
    if let Some(state) = guard.get_mut(sandbox_name) {
        if let Some(limit) = memory_limit_bytes.filter(|&b| b > 0)
            && state.memory_limit_bytes != limit
        {
            *state = IdleReclaimState::new(limit, policy.max_total_pct, now_ms);
            return;
        }
        state.observe_activity_with_pressure(now_ms, host_pressured);
    } else {
        let limit = memory_limit_bytes
            .filter(|&b| b > 0)
            .unwrap_or(DEFAULT_IDLE_RECLAIM_FALLBACK_MEM_BYTES);
        guard.insert(
            sandbox_name.to_owned(),
            IdleReclaimState::new(limit, policy.max_total_pct, now_ms),
        );
    }
}

fn remove_sandbox_idle_state(
    states: &StdMutex<HashMap<String, IdleReclaimState>>,
    sandbox_name: &str,
) {
    if let Ok(mut guard) = states.lock() {
        guard.remove(sandbox_name);
    }
}

/// Evaluates [`IdleReclaimState`] across active sandboxes in **longest-idle-first**
/// order (`last_activity_ms` ascending, tie-broken by sandbox name) without
/// prematurely committing cooldown/budget (`INV-S40`, Issue #145).
///
/// Call [`commit_idle_zram_reclaim_success`] for each sandbox whose kernel
/// `cgroup v2 memory.reclaim` write succeeds.
#[must_use]
pub fn plan_idle_zram_reclaims_staged(
    states: &StdMutex<HashMap<String, IdleReclaimState>>,
    active_sandboxes: &HashSet<String>,
    policy: IdleReclaimPolicy,
    now_ms: u64,
    host_mem_used_pct: u8,
    zram_headroom_bytes: u64,
) -> Vec<(String, u64, IdleReclaimTriggerReason)> {
    if !policy.is_enabled() || zram_headroom_bytes == 0 || active_sandboxes.is_empty() {
        return Vec::new();
    }
    let Ok(mut guard) = states.lock() else {
        return Vec::new();
    };
    guard.retain(|sb, _| active_sandboxes.contains(sb));
    for sb in active_sandboxes {
        guard.entry(sb.clone()).or_insert_with(|| {
            IdleReclaimState::new(
                DEFAULT_IDLE_RECLAIM_FALLBACK_MEM_BYTES,
                policy.max_total_pct,
                now_ms,
            )
        });
    }
    let mut remaining_headroom = zram_headroom_bytes;
    let mut planned = Vec::new();
    // Longest-idle-first ordering (oldest `last_activity_ms` first, tie-break by name).
    let mut ordered: Vec<(u64, String)> = guard
        .iter()
        .map(|(sb, st)| (st.last_activity_ms, sb.clone()))
        .collect();
    ordered.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    for (_, sb) in ordered {
        if remaining_headroom == 0 {
            break;
        }
        if let Some(state) = guard.get(&sb)
            && let Some((bytes, reason)) =
                state.plan_tick(policy, now_ms, host_mem_used_pct, remaining_headroom)
        {
            remaining_headroom = remaining_headroom.saturating_sub(bytes);
            planned.push((sb, bytes, reason));
        }
    }
    planned
}

/// Commits cooldown and cumulative reclaim budget into `states` ONLY after the
/// underlying kernel `cgroup v2 memory.reclaim` write succeeds (`INV-S40`).
pub fn commit_idle_zram_reclaim_success(
    states: &StdMutex<HashMap<String, IdleReclaimState>>,
    sandbox_name: &str,
    now_ms: u64,
    reclaimed_bytes: u64,
) {
    if let Ok(mut guard) = states.lock()
        && let Some(state) = guard.get_mut(sandbox_name)
    {
        state.commit_reclaim(now_ms, reclaimed_bytes);
    }
}

/// Evaluates [`IdleReclaimState`] across active sandboxes in longest-idle-first
/// order and commits planned reclaim steps immediately, returning bounded
/// `(sandbox_id, reclaim_bytes, reason)` candidates within `zram_headroom_bytes`.
#[cfg(test)]
#[must_use]
pub fn plan_idle_zram_reclaims(
    states: &StdMutex<HashMap<String, IdleReclaimState>>,
    active_sandboxes: &HashSet<String>,
    policy: IdleReclaimPolicy,
    now_ms: u64,
    host_mem_used_pct: u8,
    zram_headroom_bytes: u64,
) -> Vec<(String, u64, IdleReclaimTriggerReason)> {
    let planned = plan_idle_zram_reclaims_staged(
        states,
        active_sandboxes,
        policy,
        now_ms,
        host_mem_used_pct,
        zram_headroom_bytes,
    );
    for (sb, bytes, _) in &planned {
        commit_idle_zram_reclaim_success(states, sb, now_ms, *bytes);
    }
    planned
}

#[must_use]
pub(crate) fn classify_memory_pressure_level(
    hard_cordoned: bool,
    soft_reclaim: bool,
    surplus_posture: Option<mabox_control::HostSurplusPosture>,
) -> mabox_protocol::MemoryPressureLevel {
    if hard_cordoned {
        mabox_protocol::MemoryPressureLevel::HardCordon
    } else if surplus_posture
        .is_some_and(mabox_control::HostSurplusPosture::requires_preemptive_shedding)
    {
        mabox_protocol::MemoryPressureLevel::SurplusOverflow
    } else if soft_reclaim {
        mabox_protocol::MemoryPressureLevel::SoftReclaim
    } else {
        mabox_protocol::MemoryPressureLevel::Normal
    }
}

pub(crate) fn maybe_publish_pressure_transition(
    last_level: &mut mabox_protocol::MemoryPressureLevel,
    current_level: mabox_protocol::MemoryPressureLevel,
    bus: Option<&crate::lifecycle_events::NodeLifecycleEventBus>,
    host_memory_used_pct: u8,
    host_cpu_used_pct: u8,
    active_surplus_sandboxes: u32,
) -> bool {
    if current_level == *last_level {
        return false;
    }
    *last_level = current_level;
    if let Some(bus) = bus {
        bus.publish(mabox_protocol::NodeLifecycleEvent::MemoryPressure {
            host_memory_used_pct,
            host_cpu_used_pct,
            level: current_level,
            active_surplus_sandboxes,
        });
    }
    true
}

fn publish_drain_evacuation_events(
    bus: Option<&crate::lifecycle_events::NodeLifecycleEventBus>,
    strategy: mabox_control::DrainStrategy,
    active_fences: &HashMap<String, ActiveSandboxFence>,
    detached_for_reattach: &HashSet<String>,
) {
    let Some(bus) = bus else {
        return;
    };
    let target_tier = match strategy {
        mabox_control::DrainStrategy::Peer => Some(mabox_protocol::EvacuationTier::Tier1Ram),
        mabox_control::DrainStrategy::Remote => Some(mabox_protocol::EvacuationTier::Tier3Oss),
        mabox_control::DrainStrategy::Destroy => None,
    };
    for (sb_id, fence) in active_fences {
        if !detached_for_reattach.contains(sb_id) {
            bus.publish(mabox_protocol::NodeLifecycleEvent::EvacuationTriggered {
                sandbox_id: sb_id.clone(),
                tenant: fence.tenant.clone(),
                reason: "node_preemption_drain".to_owned(),
                target_tier,
            });
        }
    }
}

fn publish_direct_exec_lifecycle_event(
    bus: Option<&crate::lifecycle_events::NodeLifecycleEventBus>,
    result: &DataRpcResultPayload,
    sandbox_name: &str,
    tenant: &str,
    operation_id: &str,
    duration_ms: u64,
) {
    if let Some(bus) = bus
        && let DataRpcResultPayload::Exec {
            exit_code: Some(code),
            error: None,
            ..
        } = result
    {
        bus.publish(mabox_protocol::NodeLifecycleEvent::ExecExited {
            sandbox_id: sandbox_name.to_owned(),
            tenant: tenant.to_owned(),
            operation_id: operation_id.to_owned(),
            exit_code: *code,
            duration_ms,
        });
    }
}

#[must_use]
fn evacuation_reason_for_command(
    command_kind: &NodeCommandKind,
    observed: SandboxStateWire,
) -> Option<&'static str> {
    if observed != SandboxStateWire::Paused {
        return None;
    }
    match command_kind {
        NodeCommandKind::Pause => Some("sandbox_pause_evacuate"),
        NodeCommandKind::Snapshot { checkpoint_id } => {
            if checkpoint_id.starts_with("rebalance-gpu_host_surplus_pressure-") {
                Some("gpu_host_surplus_pressure")
            } else if checkpoint_id.starts_with("preempt-park-") {
                Some("node_preemption_park")
            } else if checkpoint_id.starts_with("rebalance-") {
                Some("rebalance_evacuate")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn publish_command_lifecycle_event(
    bus: Option<&crate::lifecycle_events::NodeLifecycleEventBus>,
    command_kind: &NodeCommandKind,
    event: &NodeEvent,
    sandbox_name: &str,
    tenant: &str,
    isolation_class: &str,
    policy_local_only: bool,
) {
    let Some(bus) = bus else {
        return;
    };
    if event.error.is_some() {
        return;
    }
    if event.observed == SandboxStateWire::Running
        && matches!(
            command_kind,
            NodeCommandKind::Start | NodeCommandKind::Restore { .. }
        )
    {
        bus.publish(mabox_protocol::NodeLifecycleEvent::SandboxStarted {
            sandbox_id: sandbox_name.to_owned(),
            tenant: tenant.to_owned(),
            isolation_class: isolation_class.to_owned(),
            generation: event.generation,
        });
    } else if let Some(reason) = evacuation_reason_for_command(command_kind, event.observed) {
        let target_tier = if policy_local_only {
            Some(mabox_protocol::EvacuationTier::Tier2Nvme)
        } else {
            Some(mabox_protocol::EvacuationTier::Tier3Oss)
        };
        bus.publish(mabox_protocol::NodeLifecycleEvent::EvacuationTriggered {
            sandbox_id: sandbox_name.to_owned(),
            tenant: tenant.to_owned(),
            reason: reason.to_owned(),
            target_tier,
        });
    }
}

#[must_use]
fn compute_effective_poll_capacities(
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    configured_cpu_millicores: u64,
    configured_gpus: u32,
    cordoned: bool,
) -> (u32, u64, u64, u32) {
    let eff = evaluate_worker_poll_capacity(
        capacity_cpu,
        capacity_memory_mib,
        configured_cpu_millicores,
        configured_gpus,
        cordoned,
    );
    (eff.cpu, eff.memory_mib, eff.cpu_millicores, eff.gpus)
}

fn record_sandbox_tenant(
    sandbox_tenants: &StdMutex<HashMap<String, String>>,
    active_fences: &StdMutex<HashMap<String, ActiveSandboxFence>>,
    sandbox_name: &str,
    tenant: &str,
) {
    let needs_evict = {
        let Ok(mut map) = sandbox_tenants.lock() else {
            return;
        };
        if map.len() < MAX_SANDBOX_TENANT_ENTRIES || map.contains_key(sandbox_name) {
            map.insert(sandbox_name.to_owned(), tenant.to_owned());
            return;
        }
        true
    };
    if needs_evict {
        let live: HashSet<String> = active_fences
            .lock()
            .map_or_default(|guard| guard.keys().cloned().collect());
        if let Ok(mut map) = sandbox_tenants.lock() {
            map.retain(|sb, _| live.contains(sb));
            map.insert(sandbox_name.to_owned(), tenant.to_owned());
        }
    }
}

fn update_active_fence(
    fences: &mut HashMap<String, ActiveSandboxFence>,
    sandbox_name: &str,
    event: &NodeEvent,
    tenant: &str,
    compat_class_id: Option<String>,
    checkpoint_on_shutdown: bool,
) {
    let existing = fences
        .get(sandbox_name)
        .map(|entry| FenceStamp::new(entry.generation, entry.fence_token));
    let incoming = FenceStamp::new(event.generation, event.fence_token);
    let observed_running = event.observed == SandboxStateWire::Running;
    match evaluate_worker_active_fence(existing, incoming, observed_running, event.error.is_some())
    {
        WorkerActiveFenceDecision::IgnoreStale | WorkerActiveFenceDecision::PreserveExisting => {}
        WorkerActiveFenceDecision::UpsertActive => {
            fences.insert(
                sandbox_name.to_owned(),
                ActiveSandboxFence {
                    tenant: tenant.to_owned(),
                    generation: event.generation,
                    fence_token: event.fence_token,
                    compat_class_id,
                    checkpoint_on_shutdown,
                },
            );
        }
        WorkerActiveFenceDecision::RemoveActive => {
            fences.remove(sandbox_name);
        }
    }
}

fn extract_persisted_fence_from_policy(
    policy: &mabox_control::SandboxPolicy,
) -> (Option<u64>, Option<u64>) {
    let generation = policy
        .labels
        .get("mabox.generation")
        .and_then(|v| v.parse::<u64>().ok());
    let fence_token = policy
        .labels
        .get("mabox.fence_token")
        .and_then(|v| v.parse::<u64>().ok());
    (generation, fence_token)
}

async fn seed_reattached_fences_and_tenants(
    shards: &[NodeShard],
    initial_reattached: &[ReattachedSandbox],
    preserved: &[String],
) -> (HashMap<String, ActiveSandboxFence>, HashMap<String, String>) {
    let mut initial_fences = HashMap::new();
    let mut initial_tenants = HashMap::new();

    for item in initial_reattached {
        if !shards.is_empty()
            && let Ok(sb_id) = SandboxId::new(item.sandbox.clone())
        {
            let shard_idx = worker_shard_index(&item.sandbox, shards.len());
            let mut node = shards[shard_idx].lock().await;
            node.seed_fence(sb_id, item.generation, item.fence_token);
        }
        if !item.tenant.is_empty() {
            initial_tenants.insert(item.sandbox.clone(), item.tenant.clone());
        }
        if item.observed == SandboxStateWire::Running {
            initial_fences.insert(
                item.sandbox.clone(),
                ActiveSandboxFence {
                    tenant: item.tenant.clone(),
                    generation: item.generation,
                    fence_token: item.fence_token,
                    compat_class_id: None,
                    checkpoint_on_shutdown: true,
                },
            );
        }
    }

    for sandbox_name in preserved {
        let mut tenant = String::new();
        let mut generation = 0_u64;
        let mut fence_token = 0_u64;
        let mut compat_class_id = None;
        let mut checkpoint_on_shutdown = true;
        let mut is_running = true;

        if !shards.is_empty()
            && let Ok(sb_id) = SandboxId::new(sandbox_name.clone())
        {
            let shard_idx = worker_shard_index(sandbox_name, shards.len());
            let mut node = shards[shard_idx].lock().await;
            is_running = node
                .agent()
                .status(&sb_id)
                .is_none_or(|st| st.state == SandboxState::Running);
            let existing_fence = node.fence_for(&sb_id);
            if let Some(policy) = node.agent().runtime().sandbox_policy(&sb_id) {
                if let Some(t) = policy.labels.get("mabox.tenant") {
                    tenant.clone_from(t);
                }
                let (persisted_gen, persisted_fence) = extract_persisted_fence_from_policy(policy);
                generation = persisted_gen.unwrap_or(0);
                fence_token = persisted_fence.unwrap_or(0);
                compat_class_id.clone_from(&policy.required_compat_class);
                checkpoint_on_shutdown = !policy.ephemeral
                    && policy.disruption != mabox_control::DisruptionPolicy::DestroyOnShutdown;
            }
            if let Some((existing_gen, existing_tok)) = existing_fence {
                generation = generation.max(existing_gen);
                fence_token = fence_token.max(existing_tok);
            }
            node.seed_fence(sb_id, generation, fence_token);
        }

        if !tenant.is_empty() {
            initial_tenants
                .entry(sandbox_name.clone())
                .or_insert_with(|| tenant.clone());
        }
        if is_running {
            initial_fences
                .entry(sandbox_name.clone())
                .or_insert(ActiveSandboxFence {
                    tenant,
                    generation,
                    fence_token,
                    compat_class_id,
                    checkpoint_on_shutdown,
                });
        }
    }

    (initial_fences, initial_tenants)
}

/// Bounded FIFO set of recently completed lifecycle `operation_id`s whose
/// terminal event was accepted by the control plane. Prevents a stale
/// in-flight `poll()` response from re-executing an operation immediately
/// after it leaves `in_flight` (e.g., redelivering a `lazy_compute` `Start`
/// right after the sandbox entered `Dormant`).
struct CompletedOpCache {
    state: CompletedOpCacheState<String>,
}

impl Default for CompletedOpCache {
    fn default() -> Self {
        Self {
            state: CompletedOpCacheState::new(MAX_COMPLETED_COMMAND_OPS),
        }
    }
}

impl CompletedOpCache {
    fn contains(&self, op_id: &str) -> bool {
        self.state.contains(op_id)
    }

    fn insert(&mut self, op_id: String) {
        let _ = self.state.insert(op_id);
    }
}

#[derive(Clone, Debug)]
struct FastSandboxHandleEntry {
    handle: ConcurrentExecHandle,
    isolation_class: String,
    egress_hosts: EgressHostsReader,
    hard_deadline_unix_ms: Option<u64>,
}

impl FastSandboxHandleEntry {
    const fn is_hard_expired_at(&self, now_unix_ms: u64) -> bool {
        matches!(self.hard_deadline_unix_ms, Some(deadline) if now_unix_ms >= deadline)
    }
}

/// Returns `true` when the control plane permanently fenced out a late
/// `Start` / `Resume` / `Restore` completion event (for example, when a short
/// `hard_ttl_ms` expired while the sandbox was still `Creating` and the reaper
/// bumped `fence_token`).
fn is_stale_start_event_rejection(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("stale fence") || lower.contains("stale generation")
}

struct WorkerShared<T> {
    node_id: String,
    transport: T,
    shards: Arc<Vec<NodeShard>>,
    fast_handles: Arc<papaya::HashMap<String, FastSandboxHandleEntry>>,
    lifecycle_sem: Arc<Semaphore>,
    exec_sem: Arc<Semaphore>,
    prewarm_sem: Arc<Semaphore>,
    layer_store: Option<mabox_storage::LayerStore>,
    in_flight: Arc<StdMutex<HashSet<String>>>,
    in_flight_sandboxes: Arc<StdMutex<HashMap<String, usize>>>,
    orphan_inventory_dirty: Arc<AtomicBool>,
    completed_ops: Arc<StdMutex<CompletedOpCache>>,
    dormant_start_ops: Arc<StdMutex<HashMap<String, String>>>,
    sandbox_tenants: Arc<StdMutex<HashMap<String, String>>>,
    op_done_notify: Arc<Notify>,
    cache_scan_dirty: Arc<AtomicBool>,
    profiles: ProfileCatalog,
    cloud_only: bool,
    cloud_artifact_rootfs: String,
    allowed_rootfs_dirs: Vec<PathBuf>,
    log_prefix: &'static str,
    on_sandbox_started: Option<Arc<dyn Fn(u8, u32) + Send + Sync>>,
    ingress_registry: Option<Arc<WorkerIngressRegistry>>,
    on_edge_tunnel_addrs: Option<Arc<dyn Fn(Vec<String>) + Send + Sync>>,
    active_fences: Arc<StdMutex<HashMap<String, ActiveSandboxFence>>>,
    idle_reclaim_states: Arc<StdMutex<HashMap<String, IdleReclaimState>>>,
    idle_reclaim_policy: IdleReclaimPolicy,
    host_soft_pressured: Arc<AtomicBool>,
    warmed_affinity_keys: Arc<StdMutex<HashSet<String>>>,
    peer_hints: Option<mabox_storage::PeerHintDirectory>,
    metrics: Option<Arc<NodeMetrics>>,
    dormant_handler: Option<Arc<DormantFsHandler>>,
    vfs_manager: Option<Arc<SandboxVfsManager>>,
    private_mesh: Option<Arc<crate::NodePrivateMeshManager>>,
    attestation_signer: Option<Arc<AttestationSigner>>,
    sandbox_attestation_meta: Arc<StdMutex<HashMap<String, SandboxAttestationMeta>>>,
    lifecycle_events: Option<Arc<crate::lifecycle_events::NodeLifecycleEventBus>>,
}

impl<T> WorkerShared<T> {
    fn lookup_fast_handle(&self, sandbox: &str) -> Option<FastSandboxHandleEntry> {
        self.fast_handles.pin().get(sandbox).cloned()
    }

    fn cache_fast_handle(&self, sandbox: &str, entry: FastSandboxHandleEntry) {
        if entry.handle.is_cacheable() {
            self.fast_handles.pin().insert(sandbox.to_owned(), entry);
        }
    }

    fn evict_fast_handle(&self, sandbox: &str) {
        self.fast_handles.pin().remove(sandbox);
    }

    async fn resolve_concurrent_handle(
        &self,
        sandbox_name: &str,
    ) -> Result<Option<(ConcurrentExecHandle, bool)>, String> {
        if let Some(entry) = self.lookup_fast_handle(sandbox_name) {
            return Ok(Some((entry.handle, true)));
        }
        let sandbox_id = SandboxId::new(sandbox_name.to_owned()).map_err(|e| e.to_string())?;
        let shard = Arc::clone(&self.shards[worker_shard_index(sandbox_name, self.shards.len())]);
        let mut guard = shard.lock().await;
        let _ = guard
            .agent_mut()
            .runtime_mut()
            .ensure_slot_resident(&sandbox_id)
            .map_err(|e| e.to_string())?;
        let handle = guard
            .agent()
            .runtime()
            .concurrent_exec_handle(&sandbox_id)
            .map_err(|e| e.to_string())?;
        if let Some(ref handle) = handle
            && guard.agent().sandbox_state(&sandbox_id) == Some(SandboxState::Running)
            && handle.is_cacheable()
        {
            let isolation_class = guard
                .agent()
                .runtime()
                .backend_kind()
                .isolation_class()
                .as_str()
                .to_owned();
            let egress_hosts = guard.agent().runtime().egress_hosts_reader(&sandbox_id);
            let hard_deadline_unix_ms = guard
                .agent()
                .status(&sandbox_id)
                .and_then(|s| s.lease.hard_deadline_unix_ms);
            self.cache_fast_handle(
                sandbox_name,
                FastSandboxHandleEntry {
                    handle: handle.clone(),
                    isolation_class,
                    egress_hosts,
                    hard_deadline_unix_ms,
                },
            );
        }
        Ok(handle.map(|h| (h, false)))
    }
}

impl<T: Clone> Clone for WorkerShared<T> {
    fn clone(&self) -> Self {
        Self {
            node_id: self.node_id.clone(),
            transport: self.transport.clone(),
            shards: Arc::clone(&self.shards),
            fast_handles: Arc::clone(&self.fast_handles),
            lifecycle_sem: Arc::clone(&self.lifecycle_sem),
            exec_sem: Arc::clone(&self.exec_sem),
            prewarm_sem: Arc::clone(&self.prewarm_sem),
            layer_store: self.layer_store.clone(),
            in_flight: Arc::clone(&self.in_flight),
            in_flight_sandboxes: Arc::clone(&self.in_flight_sandboxes),
            orphan_inventory_dirty: Arc::clone(&self.orphan_inventory_dirty),
            completed_ops: Arc::clone(&self.completed_ops),
            dormant_start_ops: Arc::clone(&self.dormant_start_ops),
            sandbox_tenants: Arc::clone(&self.sandbox_tenants),
            op_done_notify: Arc::clone(&self.op_done_notify),
            cache_scan_dirty: Arc::clone(&self.cache_scan_dirty),
            profiles: self.profiles.clone(),
            cloud_only: self.cloud_only,
            cloud_artifact_rootfs: self.cloud_artifact_rootfs.clone(),
            allowed_rootfs_dirs: self.allowed_rootfs_dirs.clone(),
            log_prefix: self.log_prefix,
            on_sandbox_started: self.on_sandbox_started.clone(),
            ingress_registry: self.ingress_registry.clone(),
            on_edge_tunnel_addrs: self.on_edge_tunnel_addrs.clone(),
            active_fences: Arc::clone(&self.active_fences),
            idle_reclaim_states: Arc::clone(&self.idle_reclaim_states),
            idle_reclaim_policy: self.idle_reclaim_policy,
            host_soft_pressured: Arc::clone(&self.host_soft_pressured),
            warmed_affinity_keys: Arc::clone(&self.warmed_affinity_keys),
            peer_hints: self.peer_hints.clone(),
            metrics: self.metrics.clone(),
            dormant_handler: self.dormant_handler.clone(),
            vfs_manager: self.vfs_manager.clone(),
            private_mesh: self.private_mesh.clone(),
            attestation_signer: self.attestation_signer.clone(),
            sandbox_attestation_meta: Arc::clone(&self.sandbox_attestation_meta),
            lifecycle_events: self.lifecycle_events.clone(),
        }
    }
}

/// Computes advertised `(cpu, memory_mib)` capacity honoring overcommit ratios
/// and hard physical host RAM pressure watermarks.
#[must_use]
pub fn compute_worker_advertised_capacity(
    config: &ShardedWorkerConfig,
    host_mem: Option<&HostMemoryInfo>,
) -> (u32, u64) {
    if let Some(mem) = host_mem
        && config.overcommit.is_under_hard_memory_pressure(mem)
    {
        return (0, 0);
    }

    if config.scale_explicit_with_overcommit {
        let explicit_or_fallback = config.explicit_memory_mib.or(config.fallback_memory_mib);
        let synthetic_mem = explicit_or_fallback.map(|total| HostMemoryInfo {
            total_mib: total,
            available_mib: total,
            zram: None,
        });
        let effective_mem = synthetic_mem.as_ref().or(host_mem);
        let (computed_cpu, computed_mem) = config.overcommit.effective_advertised_capacity(
            config.explicit_cpu.unwrap_or(config.physical_cpu),
            effective_mem,
        );
        let cpu = config.explicit_cpu.map_or(computed_cpu, |v| {
            if (config.overcommit.cpu_ratio - 1.0).abs() < f64::EPSILON {
                v
            } else {
                computed_cpu
            }
        });
        let mem = explicit_or_fallback.map_or(computed_mem, |v| {
            if (config.overcommit.memory_ratio - 1.0).abs() < f64::EPSILON {
                v
            } else {
                computed_mem
            }
        });
        return (cpu, mem);
    }

    let (eff_cpu, eff_mem) = config
        .overcommit
        .effective_advertised_capacity(config.physical_cpu, host_mem);
    let cpu = config
        .explicit_cpu
        .unwrap_or_else(|| eff_cpu.max(config.physical_cpu));
    let mem = config.explicit_memory_mib.unwrap_or_else(|| {
        if eff_mem > 0 {
            eff_mem
        } else {
            config
                .fallback_memory_mib
                .or_else(|| host_mem.map(|info| info.total_mib))
                .unwrap_or(4096)
        }
    });
    (cpu, mem)
}

/// Computes un-overcommitted physical `(cpu, memory_mib)` capacity reported
/// alongside overcommit capacity for host-pressure rebalancing and autoscaling.
#[must_use]
pub fn compute_worker_physical_capacity(
    config: &ShardedWorkerConfig,
    host_mem: Option<&HostMemoryInfo>,
) -> (u32, u64) {
    let base_cpu = config.explicit_cpu.unwrap_or(config.physical_cpu);
    let base_mem = if let Some(explicit) = config.explicit_memory_mib {
        explicit
    } else if let Some(mem) = host_mem {
        mem.total_mib
            .saturating_sub(config.overcommit.host_memory_reserve_mib)
    } else {
        config.fallback_memory_mib.unwrap_or(0)
    };
    (base_cpu, base_mem)
}

/// Deterministic FNV-1a consistent-hash shard index for a sandbox id.
#[must_use]
pub fn worker_shard_index(sandbox_id: &str, shard_count: usize) -> usize {
    if shard_count <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in sandbox_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    usize::try_from(hash % u64::try_from(shard_count).unwrap_or(1)).unwrap_or(0)
}

#[derive(Clone, Debug, Default)]
struct CachedArtifactScanner {
    layer_store: Option<mabox_storage::LayerStore>,
    storage_root: Option<PathBuf>,
    vz_checkpoints_root: Option<PathBuf>,
}

impl CachedArtifactScanner {
    fn is_enabled(&self) -> bool {
        self.layer_store.is_some()
            || self.storage_root.is_some()
            || self.vz_checkpoints_root.is_some()
    }

    fn scan(&self) -> Vec<String> {
        let mut keys = if let Some(store) = self.layer_store.as_ref() {
            store.cached_affinity_keys(mabox_storage::DEFAULT_CACHED_ARTIFACT_LIMIT)
        } else {
            self.storage_root.as_deref().map_or_else(Vec::new, |root| {
                mabox_storage::scan_cached_affinity_keys(
                    root,
                    mabox_storage::DEFAULT_CACHED_ARTIFACT_LIMIT,
                )
            })
        };
        if let Some(vz_root) = self.vz_checkpoints_root.as_deref()
            && let Ok(owners) = fs::read_dir(vz_root)
        {
            for owner_entry in owners.flatten() {
                let owner_dir = owner_entry.path();
                if !owner_dir.is_dir() {
                    continue;
                }
                let Some(owner_name) = owner_entry.file_name().to_str().map(ToOwned::to_owned)
                else {
                    continue;
                };
                let Ok(cps) = fs::read_dir(&owner_dir) else {
                    continue;
                };
                for cp_entry in cps.flatten() {
                    let cp_dir = cp_entry.path();
                    if !cp_dir.join("checkpoint.json").is_file() {
                        continue;
                    }
                    if let Some(cp_name) = cp_entry.file_name().to_str() {
                        keys.push(mabox_control::format_checkpoint_affinity_key(
                            &owner_name,
                            cp_name,
                        ));
                    }
                }
            }
        }
        mabox_control::normalize_cached_artifacts(keys)
    }
}

/// Runs the unified sharded node worker loop until `shutdown_rx` becomes `true`,
/// then gracefully drains all active sandboxes across all shards in parallel.
#[allow(clippy::too_many_lines)]
pub async fn run_sharded_worker<T: ControlTransport>(
    transport: T,
    shards: Arc<Vec<NodeShard>>,
    config: ShardedWorkerConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    mut ready_tx: Option<oneshot::Sender<()>>,
) -> WorkerDrainReport {
    let (artifact_scanner, upload_manager, shared_layer_store) =
        if let Some(first_shard) = shards.first() {
            let guard = first_shard.lock().await;
            let layer_store = guard.agent().runtime().shared_layer_store();
            (
                CachedArtifactScanner {
                    layer_store: layer_store.clone(),
                    storage_root: guard.agent().runtime().storage_root(),
                    vz_checkpoints_root: guard.agent().runtime().vz_checkpoints_root(),
                },
                guard.agent().runtime().shared_upload_manager(),
                layer_store,
            )
        } else {
            (CachedArtifactScanner::default(), None, None)
        };

    let vfs_manager = if let Some(existing) = config.vfs_manager.clone() {
        Some(existing)
    } else {
        let vfs_root = artifact_scanner
            .storage_root
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join(format!("mabox-vfs-{}", config.node_id)))
            .join("vfs");
        let created = if let Some(budget) = shared_layer_store
            .as_ref()
            .and_then(mabox_storage::LayerStore::shared_nvme_budget)
        {
            SandboxVfsManager::new_with_shared_nvme_budget(
                vfs_root,
                OutboundEndpointPolicy::from_env(),
                budget,
            )
        } else {
            SandboxVfsManager::new(vfs_root, OutboundEndpointPolicy::from_env())
        }
        .map(Arc::new)
        .ok();
        if let (Some(vfs), Some(hints)) = (&created, &config.peer_hints) {
            let peer_backend = Arc::new(mabox_storage::PeerFallbackBackend::new(
                None,
                hints.clone(),
                config.peer_client_config.clone().unwrap_or_default(),
            ));
            vfs.set_peer_chunk_fetcher(Some(Arc::new(crate::PeerCasChunkFetcher::new(
                shared_layer_store.clone(),
                peer_backend,
            ))));
        }
        created
    };
    if let (Some(handler), Some(vfs)) = (&config.dormant_handler, &vfs_manager) {
        handler.set_vfs_manager(Arc::clone(vfs));
    }

    let (initial_active_fences, initial_sandbox_tenants) = seed_reattached_fences_and_tenants(
        &shards,
        &config.initial_reattached_sandboxes,
        &config.preserved_sandboxes,
    )
    .await;

    let attestation_signer = if let Some(signer) = config.attestation_signer.clone() {
        Some(signer)
    } else {
        match AttestationSigner::from_env_or_ephemeral(&config.node_id, unix_now_ms()) {
            Ok(signer) => {
                tracing::info!(
                    component = config.log_prefix,
                    node_id = %config.node_id,
                    key_id = %signer.key_id(),
                    "initialized host Ed25519 execution attestation signer"
                );
                Some(Arc::new(signer))
            }
            Err(error) => {
                tracing::error!(
                    component = config.log_prefix,
                    node_id = %config.node_id,
                    error = %error,
                    "failed to initialize host execution attestation signer; signing disabled"
                );
                None
            }
        }
    };

    let shared = WorkerShared {
        node_id: config.node_id.clone(),
        transport: transport.clone(),
        shards: Arc::clone(&shards),
        fast_handles: Arc::new(papaya::HashMap::new()),
        lifecycle_sem: Arc::new(Semaphore::new(config.lifecycle_concurrency.max(1))),
        exec_sem: Arc::new(Semaphore::new(config.exec_concurrency.max(1))),
        prewarm_sem: Arc::new(Semaphore::new(2)),
        layer_store: shared_layer_store,
        in_flight: Arc::new(StdMutex::new(HashSet::new())),
        in_flight_sandboxes: Arc::new(StdMutex::new(HashMap::new())),
        orphan_inventory_dirty: Arc::new(AtomicBool::new(false)),
        completed_ops: Arc::new(StdMutex::new(CompletedOpCache::default())),
        dormant_start_ops: Arc::new(StdMutex::new(HashMap::new())),
        sandbox_tenants: Arc::new(StdMutex::new(initial_sandbox_tenants)),
        op_done_notify: Arc::new(Notify::new()),
        cache_scan_dirty: Arc::new(AtomicBool::new(true)),
        profiles: config.profiles.clone(),
        cloud_only: config.cloud_only,
        cloud_artifact_rootfs: config.cloud_artifact_rootfs.clone(),
        allowed_rootfs_dirs: config.allowed_rootfs_dirs.clone(),
        log_prefix: config.log_prefix,
        on_sandbox_started: config.on_sandbox_started.clone(),
        ingress_registry: config.ingress_registry.clone(),
        on_edge_tunnel_addrs: config.on_edge_tunnel_addrs.clone(),
        active_fences: Arc::new(StdMutex::new(initial_active_fences)),
        idle_reclaim_states: Arc::new(StdMutex::new(HashMap::new())),
        idle_reclaim_policy: config.overcommit.idle_reclaim,
        host_soft_pressured: Arc::new(AtomicBool::new(false)),
        warmed_affinity_keys: Arc::new(StdMutex::new(HashSet::new())),
        peer_hints: config.peer_hints.clone(),
        metrics: config.metrics.clone(),
        dormant_handler: config.dormant_handler.clone(),
        vfs_manager,
        private_mesh: config.private_mesh.clone(),
        attestation_signer,
        sandbox_attestation_meta: Arc::new(StdMutex::new(HashMap::new())),
        lifecycle_events: config.lifecycle_events.clone(),
    };

    let node_pool = normalize_pool_id(&config.pool).to_owned();
    let upload_reporter_handle = if let Some(uploader) = upload_manager.clone() {
        let (upload_tx, mut upload_rx) = mpsc::unbounded_channel::<CheckpointUploadOutcome>();
        uploader.set_callback(move |outcome| {
            let _ = upload_tx.send(outcome);
        });
        let reporter_transport = shared.transport.clone();
        let reporter_tenants = Arc::clone(&shared.sandbox_tenants);
        let reporter_node_id = shared.node_id.clone();
        let reporter_log_prefix = shared.log_prefix;
        let handle = tokio::spawn(async move {
            while let Some(outcome) = upload_rx.recv().await {
                let (source_sandbox, checkpoint_id, remote_state) = match outcome {
                    CheckpointUploadOutcome::Durable {
                        sandbox_id,
                        checkpoint_id,
                    } => (sandbox_id, checkpoint_id, CheckpointRemoteState::Durable),
                    CheckpointUploadOutcome::Failed {
                        sandbox_id,
                        checkpoint_id,
                        reason,
                    } => (
                        sandbox_id,
                        checkpoint_id,
                        CheckpointRemoteState::Failed { reason },
                    ),
                };
                let tenant = reporter_tenants
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&source_sandbox).cloned())
                    .unwrap_or_default();
                let event = CheckpointDurabilityEvent {
                    tenant,
                    source_sandbox: source_sandbox.clone(),
                    checkpoint_id: checkpoint_id.clone(),
                    node_id: reporter_node_id.clone(),
                    remote_state,
                    at_unix_ms: unix_now_ms(),
                };
                for attempt in 0_u64..3 {
                    match reporter_transport
                        .post_checkpoint_durability_event(event.clone())
                        .await
                    {
                        Ok(()) => break,
                        Err(error) => {
                            if attempt == 2 {
                                tracing::warn!(
                                    component = reporter_log_prefix,
                                    sandbox = %source_sandbox,
                                    checkpoint = %checkpoint_id,
                                    error = %error,
                                    "checkpoint durability event delivery failed"
                                );
                            } else {
                                tokio::time::sleep(Duration::from_millis(250 * (attempt + 1)))
                                    .await;
                            }
                        }
                    }
                }
            }
        });
        let recover_uploader = uploader;
        let log_prefix = config.log_prefix;
        match tokio::task::spawn_blocking(move || recover_uploader.recover_pending_uploads()).await
        {
            Ok(Ok(count)) if count > 0 => {
                tracing::info!(
                    component = log_prefix,
                    recovered_uploads = count,
                    "replayed pending remote checkpoint uploads from WAL on startup"
                );
            }
            Ok(Err(error)) => {
                tracing::warn!(
                    component = log_prefix,
                    error = %error,
                    "failed to replay pending remote checkpoint WAL on startup"
                );
            }
            _ => {}
        }
        Some(handle)
    } else {
        None
    };
    let node_notify = transport.node_notifier(&config.node_id);
    let mut restarted = true;
    let mut registered = false;
    // Start pressure window from `Instant::now()` so the first `/proc/stat` delta
    // spans a full `PRESSURE_CHECK_INTERVAL` instead of microseconds (preventing
    // spurious 100% CPU soft-cordon on worker startup).
    let mut last_pressure_check = Instant::now();
    let mut last_orphan_inventory_at = Instant::now();
    let mut last_local_gc = Instant::now();
    let local_gc_running = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut last_remote_gc = Instant::now();
    let remote_gc_running = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut current_idle = config.idle_poll_initial;
    let mut last_active_at: Option<Instant> = None;

    // Background 2s Spot-preemption probe: wakes active long-polls immediately on
    // preemption transition without blocking the Tokio async thread on metadata HTTP.
    let preempting_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let preempt_notify = Arc::new(Notify::new());
    if let Some(checker) = config.preemption_checker.clone() {
        let flag = Arc::clone(&preempting_flag);
        let notify = Arc::clone(&preempt_notify);
        let mut monitor_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(PRESSURE_CHECK_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    changed = monitor_shutdown.changed() => {
                        if changed.is_err() || *monitor_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let chk = Arc::clone(&checker);
                        let now_preempting = tokio::task::spawn_blocking(move || chk())
                            .await
                            .unwrap_or(false);
                        let was = flag.swap(now_preempting, std::sync::atomic::Ordering::AcqRel);
                        if now_preempting && !was {
                            notify.notify_waiters();
                        }
                    }
                }
            }
        });
    }

    let initial_mem = detect_local_host_memory_info();
    let mut host_memory_used_pct = initial_mem.as_ref().map_or(0, HostMemoryInfo::used_pct);
    let mut latest_host_zram: Option<HostZramStatus> =
        initial_mem.as_ref().and_then(|m| m.zram.clone());
    if let Some(metrics) = &shared.metrics {
        metrics.set_host_memory_used_pct(host_memory_used_pct);
        metrics.set_zram_telemetry(initial_mem.as_ref(), config.overcommit.host_preset);
    }
    let mut prev_cpu_sample = crate::detect_host_cpu_sample();
    let mut host_cpu_used_pct: u8 = 0;
    let pressure_thresholds = mabox_core::fsm::node::HostPressureThresholds::from(
        config.overcommit.to_host_pressure_policy(),
    );
    let mut pressure_hysteresis = mabox_core::fsm::node::HostPressureHysteresisState::new();
    let _ = pressure_hysteresis.observe_sample(
        pressure_thresholds,
        initial_mem.as_ref().map(HostMemoryInfo::used_pct),
        Some(host_cpu_used_pct),
    );
    shared.host_soft_pressured.store(
        pressure_hysteresis.is_soft_reclaim_active(),
        Ordering::Release,
    );
    let mut latest_surplus_telemetry: Option<mabox_control::HostSurplusTelemetry> =
        config.surplus_controller.as_ref().map(|ctrl| {
            ctrl.evaluate_telemetry(
                mabox_control::HostSurplusPosture::Open,
                host_cpu_used_pct,
                host_memory_used_pct,
            )
        });
    let mut last_pressure_event_level = classify_memory_pressure_level(
        pressure_hysteresis.is_hard_cordoned(),
        pressure_hysteresis.is_soft_reclaim_active(),
        latest_surplus_telemetry.map(|t| t.posture),
    );
    let mut consecutive_poll_errors: u32 = 0;
    let (mut capacity_cpu, mut capacity_memory_mib) =
        compute_worker_advertised_capacity(&config, initial_mem.as_ref());
    let (mut advertised_physical_cpu, mut advertised_physical_memory_mib) =
        compute_worker_physical_capacity(&config, initial_mem.as_ref());
    let mut cached_artifacts: Vec<String> = Vec::new();
    let mut last_observed_affinity_gen: u64 = 0;
    let mut last_safety_cache_reconcile = Instant::now();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        if last_pressure_check.elapsed() >= PRESSURE_CHECK_INTERVAL {
            last_pressure_check = Instant::now();
            let host_mem = detect_local_host_memory_info();
            host_memory_used_pct = host_mem.as_ref().map_or(0, HostMemoryInfo::used_pct);
            latest_host_zram = host_mem.as_ref().and_then(|m| m.zram.clone());
            if let Some(current_cpu) = crate::detect_host_cpu_sample() {
                if let Some(prev_cpu) = prev_cpu_sample
                    && let Some(used_pct) = current_cpu.used_pct_since(prev_cpu)
                {
                    host_cpu_used_pct = used_pct;
                }
                prev_cpu_sample = Some(current_cpu);
            }
            if let Some(metrics) = &shared.metrics {
                metrics.set_host_memory_used_pct(host_memory_used_pct);
                metrics.set_zram_telemetry(host_mem.as_ref(), config.overcommit.host_preset);
            }
            let pressure_action = pressure_hysteresis.observe_sample(
                pressure_thresholds,
                host_mem.as_ref().map(HostMemoryInfo::used_pct),
                Some(host_cpu_used_pct),
            );
            shared.host_soft_pressured.store(
                pressure_hysteresis.is_soft_reclaim_active(),
                Ordering::Release,
            );
            if let Some(ctrl) = &config.surplus_controller {
                let prev_posture = latest_surplus_telemetry
                    .map_or(mabox_control::HostSurplusPosture::Open, |t| t.posture);
                latest_surplus_telemetry = Some(ctrl.evaluate_telemetry(
                    prev_posture,
                    host_cpu_used_pct,
                    host_memory_used_pct,
                ));
            }
            let current_pressure_level = classify_memory_pressure_level(
                pressure_hysteresis.is_hard_cordoned(),
                pressure_hysteresis.is_soft_reclaim_active(),
                latest_surplus_telemetry.map(|t| t.posture),
            );
            let active_surplus = shared
                .active_fences
                .lock()
                .map_or(0, |f| u32::try_from(f.len()).unwrap_or(u32::MAX));
            let _ = maybe_publish_pressure_transition(
                &mut last_pressure_event_level,
                current_pressure_level,
                shared.lifecycle_events.as_deref(),
                host_memory_used_pct,
                host_cpu_used_pct,
                active_surplus,
            );
            match pressure_action {
                mabox_core::fsm::node::HostPressureAction::ReclaimSoft => {
                    reclaim_across_shards(&shared.shards, config.log_prefix).await;
                }
                mabox_core::fsm::node::HostPressureAction::DeflateBalloon => {
                    let (_, remaining_inflated) =
                        deflate_balloon_across_shards(&shared.shards, config.log_prefix).await;
                    maybe_mark_balloon_deflated(&mut pressure_hysteresis, remaining_inflated);
                }
                mabox_core::fsm::node::HostPressureAction::Hold => {}
            }
            let zram_headroom_bytes = latest_host_zram
                .as_ref()
                .filter(|z| z.is_active())
                .map_or(0, |z| z.headroom_bytes);
            if zram_headroom_bytes > 0 && shared.idle_reclaim_policy.is_enabled() {
                let active_names = snapshot_active_sandbox_names(&shared.active_fences);
                let reclaim_now_ms = unix_now_ms();
                // Eliminate duplicate 75% trigger on the exact same tick as `reclaim_across_shards`:
                // when `ReclaimSoft` already ran, only truly idle (`IdleConnected`) sandboxes run here.
                let idle_eval_mem_pct =
                    idle_reclaim_eval_mem_pct(pressure_action, host_memory_used_pct);
                let planned = plan_idle_zram_reclaims_staged(
                    &shared.idle_reclaim_states,
                    &active_names,
                    shared.idle_reclaim_policy,
                    reclaim_now_ms,
                    idle_eval_mem_pct,
                    zram_headroom_bytes,
                );
                let _ = reclaim_idle_sandboxes_across_shards_committed(
                    &shared.shards,
                    &shared.idle_reclaim_states,
                    reclaim_now_ms,
                    planned,
                    shared.metrics.as_ref(),
                    config.log_prefix,
                )
                .await;
            }
            // Compute uncordoned baseline capacity; hard cordon is governed by
            // `pressure_hysteresis.is_hard_cordoned()` so 84% <-> 85% never flaps.
            let mut baseline_cfg = config.clone();
            if host_mem.is_some() {
                baseline_cfg.overcommit.max_host_memory_utilization_pct = 0;
            }
            (capacity_cpu, capacity_memory_mib) =
                compute_worker_advertised_capacity(&baseline_cfg, host_mem.as_ref());
            (advertised_physical_cpu, advertised_physical_memory_mib) =
                compute_worker_physical_capacity(&config, host_mem.as_ref());
        }

        let is_cache_only = config.role.is_cache_only();
        let preempting = preempting_flag.load(std::sync::atomic::Ordering::Acquire);
        let cordoned = compute_effective_cordon(
            is_cache_only,
            preempting,
            pressure_hysteresis.is_hard_cordoned(),
        );
        let (poll_cpu, poll_mem, capacity_cpu_millicores, capacity_gpus) =
            compute_effective_poll_capacities(
                capacity_cpu,
                capacity_memory_mib,
                config.capacity_cpu_millicores,
                config.capacity_gpus,
                cordoned,
            );

        if let Some(gc_interval) = config.local_gc_interval
            && last_local_gc.elapsed() >= gc_interval
            && let Some(first_shard) = shared.shards.first()
            && local_gc_running
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                )
                .is_ok()
        {
            last_local_gc = Instant::now();
            let shard_clone = Arc::clone(first_shard);
            let all_shards = Arc::clone(&shared.shards);
            let in_flight_ref = Arc::clone(&shared.in_flight);
            let gc_flag = Arc::clone(&local_gc_running);
            let cache_dirty = Arc::clone(&shared.cache_scan_dirty);
            let prefix = config.log_prefix;
            // Spawn local GC asynchronously so it never stalls the worker heartbeat loop.
            tokio::spawn(async move {
                let mut active_ids: HashSet<String> = HashSet::new();
                let mut all_shards_observed = true;
                for shard in all_shards.iter() {
                    if let Ok(guard) = shard.try_lock() {
                        for id in guard.agent().active_sandbox_ids() {
                            active_ids.insert(id.as_str().to_owned());
                        }
                    } else {
                        all_shards_observed = false;
                        break;
                    }
                }
                if let Ok(in_flight) = in_flight_ref.lock() {
                    for sb in in_flight.iter() {
                        active_ids.insert(sb.clone());
                    }
                }
                if let Ok(guard) = shard_clone.try_lock_owned() {
                    let _ = tokio::task::spawn_blocking(move || {
                        let reclaimed_orphans = if all_shards_observed {
                            guard
                                .agent()
                                .runtime()
                                .reclaim_stale_orphan_sandbox_dirs(
                                    &active_ids,
                                    Duration::from_secs(300),
                                )
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        match guard.agent().runtime().run_local_gc(SystemTime::now()) {
                            Ok(Some(report)) => {
                                tracing::info!(
                                    component = prefix,
                                    scanned = report.scanned_blobs,
                                    deleted = report.deleted_blobs,
                                    retained = report.retained_blobs,
                                    reclaimed_orphan_dirs = reclaimed_orphans,
                                    "local gc completed"
                                );
                            }
                            Ok(None) => {
                                if reclaimed_orphans > 0 {
                                    tracing::info!(
                                        component = prefix,
                                        reclaimed_orphan_dirs = reclaimed_orphans,
                                        "reclaimed stale orphan sandbox directories"
                                    );
                                }
                            }
                            Err(error) => {
                                tracing::warn!(
                                    component = prefix,
                                    error = %error,
                                    reclaimed_orphan_dirs = reclaimed_orphans,
                                    "local gc failed"
                                );
                            }
                        }
                    })
                    .await;
                    cache_dirty.store(true, Ordering::Release);
                }
                gc_flag.store(false, std::sync::atomic::Ordering::Release);
            });
        }

        if let Some(remote_gc_interval) = config.remote_gc_interval
            && last_remote_gc.elapsed() >= remote_gc_interval
            && let Some(first_shard) = shared.shards.first()
            && remote_gc_running
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                )
                .is_ok()
        {
            last_remote_gc = Instant::now();
            let shard_clone = Arc::clone(first_shard);
            let gc_flag = Arc::clone(&remote_gc_running);
            let prefix = config.log_prefix;
            // Spawn grace-windowed remote object-store GC asynchronously so it
            // never stalls the worker heartbeat loop.
            tokio::spawn(async move {
                if let Ok(guard) = shard_clone.try_lock_owned() {
                    let _ = tokio::task::spawn_blocking(move || {
                        match guard.agent().runtime().run_remote_gc(SystemTime::now()) {
                            Ok(Some(report)) => {
                                tracing::info!(
                                    component = prefix,
                                    scanned = report.scanned_blobs,
                                    deleted = report.deleted_blobs,
                                    retained = report.retained_blobs,
                                    skipped_within_grace = report.skipped_within_grace,
                                    "remote object-store gc completed"
                                );
                            }
                            Ok(None) => {}
                            Err(error) => {
                                tracing::warn!(
                                    component = prefix,
                                    error = %error,
                                    "remote object-store gc failed"
                                );
                            }
                        }
                    })
                    .await;
                }
                gc_flag.store(false, std::sync::atomic::Ordering::Release);
            });
        }

        let store_gen_changed = shared
            .layer_store
            .as_ref()
            .is_some_and(|store| store.affinity_generation() != last_observed_affinity_gen);
        let safety_reconcile_due =
            last_safety_cache_reconcile.elapsed() >= AFFINITY_SAFETY_RECONCILE_INTERVAL;
        if is_cache_only {
            cached_artifacts.clear();
        } else if shared.cache_scan_dirty.swap(false, Ordering::AcqRel)
            || store_gen_changed
            || safety_reconcile_due
        {
            if safety_reconcile_due {
                last_safety_cache_reconcile = Instant::now();
                if let Some(store) = shared.layer_store.as_ref() {
                    store.invalidate_affinity_cache();
                }
            }
            if let Some(store) = shared.layer_store.as_ref() {
                last_observed_affinity_gen = store.affinity_generation();
            }
            let mut merged = if artifact_scanner.is_enabled() {
                let scanner = artifact_scanner.clone();
                tokio::task::spawn_blocking(move || scanner.scan())
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if let Ok(guard) = shared.warmed_affinity_keys.lock() {
                merged.extend(guard.iter().cloned());
            }
            cached_artifacts = mabox_control::normalize_cached_artifacts(merged);
        }

        // Arm wakeup notifiers BEFORE polling so no wakeup can be missed.
        let done_notified = shared.op_done_notify.notified();
        tokio::pin!(done_notified);
        done_notified.as_mut().enable();
        let preempt_woken = preempt_notify.notified();
        tokio::pin!(preempt_woken);
        preempt_woken.as_mut().enable();

        let (active_ingress_sandboxes, recent_activity_sandboxes) =
            shared.ingress_registry.as_ref().map_or_else(
                || (Vec::new(), Vec::new()),
                |reg| {
                    (
                        reg.active_sandbox_ids(),
                        reg.take_recent_activity_sandbox_ids(),
                    )
                },
            );
        if let Some(metrics) = &shared.metrics {
            metrics.set_active_sandboxes(
                u64::try_from(active_ingress_sandboxes.len()).unwrap_or(u64::MAX),
            );
        }
        let in_flight_operation_ids: Vec<String> = shared
            .in_flight
            .lock()
            .map_or_default(|guard| guard.iter().cloned().collect());
        let has_in_flight = !in_flight_operation_ids.is_empty();
        let has_active_sandboxes = shared
            .active_fences
            .lock()
            .is_ok_and(|guard| !guard.is_empty())
            || !active_ingress_sandboxes.is_empty();
        if has_active_sandboxes {
            last_active_at = Some(Instant::now());
        }
        let wait_ms = resolve_adaptive_poll_wait_ms(
            config.long_poll_ms,
            config.active_long_poll_ms,
            config.active_long_poll_grace,
            restarted,
            has_in_flight,
            preempting,
            has_active_sandboxes,
            last_active_at.map(|ts| ts.elapsed()),
        );
        let sent_recent_activity = recent_activity_sandboxes.clone();
        if !recent_activity_sandboxes.is_empty() {
            let now_ms = unix_now_ms();
            let host_pressured = shared.host_soft_pressured.load(Ordering::Acquire);
            for sb in &recent_activity_sandboxes {
                observe_sandbox_idle_activity(
                    &shared.idle_reclaim_states,
                    shared.idle_reclaim_policy,
                    sb,
                    None,
                    now_ms,
                    host_pressured,
                );
            }
        }
        let poll_req = WorkerPollRequest {
            node_id: config.node_id.clone(),
            pool: node_pool.clone(),
            availability_zone: config.availability_zone.clone(),
            role: config.role,
            capacity_cpu: poll_cpu,
            capacity_memory_mib: poll_mem,
            physical_cpu: advertised_physical_cpu,
            physical_memory_mib: advertised_physical_memory_mib,
            host_memory_used_pct,
            host_cpu_used_pct,
            preempting,
            active_ingress_sandboxes,
            recent_activity_sandboxes,
            cached_artifacts: cached_artifacts.clone(),
            peer_advertise_addr: config.peer_advertise_addr.clone(),
            mesh_advertise_addr: config.mesh_advertise_addr.clone().or_else(|| {
                config
                    .private_mesh
                    .as_ref()
                    .map(|m| m.advertise_addr().to_owned())
            }),
            now_unix_ms: unix_now_ms(),
            restarted,
            wait_ms,
            release_id: config.release_id.clone(),
            agent_version: config.agent_version.clone(),
            supported_compat_classes: config.supported_compat_classes.clone(),
            reattach_capable: config.reattach_capable,
            reattach_mode: if restarted && config.reattach_capable {
                Some("verified_shims".to_owned())
            } else {
                None
            },
            reattached_sandboxes: if restarted && config.reattach_capable {
                config.initial_reattached_sandboxes.clone()
            } else {
                Vec::new()
            },
            preserved_sandboxes: if restarted {
                config.preserved_sandboxes.clone()
            } else {
                Vec::new()
            },
            supports_direct_exec: true,
            isolation_classes: config.isolation_classes.clone(),
            capabilities: config.capabilities.clone(),
            capacity_cpu_millicores,
            capacity_gpus,
            gpu_model: config.gpu_model.clone(),
            gpu_vram_mib: config.gpu_vram_mib,
            cuda_driver_version: config.cuda_driver_version.clone(),
            gpu_arch: config.gpu_arch.clone(),
            cuda_checkpoint_available: config.cuda_checkpoint_available,
            trusted_tenant_scope: config.trusted_tenant_scope.clone(),
            host_zram: latest_host_zram.clone(),
            surplus_telemetry: latest_surplus_telemetry,
            attestation_public_key: shared
                .attestation_signer
                .as_ref()
                .map(|signer| signer.public_key()),
            in_flight_operation_ids,
            live_sandboxes: {
                let dirty = shared.orphan_inventory_dirty.load(Ordering::Acquire);
                if should_attach_live_sandbox_inventory(
                    restarted,
                    last_orphan_inventory_at.elapsed(),
                    dirty,
                ) {
                    shared
                        .orphan_inventory_dirty
                        .store(false, Ordering::Release);
                    last_orphan_inventory_at = Instant::now();
                    Some(snapshot_live_sandbox_inventory(
                        &shared.active_fences,
                        &shared.in_flight_sandboxes,
                    ))
                } else {
                    None
                }
            },
        };

        let poll_result = if let Some(notify) = &node_notify {
            let node_notified = notify.notified();
            tokio::pin!(node_notified);
            node_notified.as_mut().enable();
            let poll_started = Instant::now();
            let poll_out = tokio::select! {
                res = transport.poll(poll_req) => Some(res),
                () = &mut preempt_woken => {
                    if !sent_recent_activity.is_empty()
                        && let Some(reg) = &shared.ingress_registry
                    {
                        reg.restore_recent_activity_sandbox_ids(&sent_recent_activity);
                    }
                    None
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    None
                }
            };
            let Some(poll_outcome) = poll_out else {
                continue;
            };
            match poll_outcome {
                Ok(mut resp) => {
                    let _ = dispatch_orphan_reaps(&shared, std::mem::take(&mut resp.orphan_reaps));
                    dispatch_volume_forks(&shared, std::mem::take(&mut resp.volume_forks));
                    if let Some(metrics) = &shared.metrics {
                        metrics.inc_poll();
                    }
                    if !registered {
                        registered = true;
                    }
                    restarted = false;
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                    let dispatched = dispatch_batch(&shared, resp);
                    let still_in_flight =
                        shared.in_flight.lock().is_ok_and(|guard| !guard.is_empty());
                    if dispatched == 0
                        && (still_in_flight || poll_started.elapsed() < Duration::from_millis(5))
                    {
                        let pause_cap = if still_in_flight {
                            Duration::from_millis(250)
                        } else {
                            config.idle_poll_initial.max(Duration::from_millis(25))
                        };
                        tokio::select! {
                            () = &mut node_notified => {}
                            () = &mut done_notified => {}
                            () = tokio::time::sleep(pause_cap) => {}
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(dispatched)
                }
                Err(error) => Err(error),
            }
        } else {
            let poll_started = Instant::now();
            let poll_out = tokio::select! {
                res = transport.poll(poll_req) => Some(res),
                () = &mut preempt_woken => {
                    if !sent_recent_activity.is_empty()
                        && let Some(reg) = &shared.ingress_registry
                    {
                        reg.restore_recent_activity_sandbox_ids(&sent_recent_activity);
                    }
                    None
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    None
                }
            };
            let Some(poll_outcome) = poll_out else {
                continue;
            };
            match poll_outcome {
                Ok(mut resp) => {
                    let _ = dispatch_orphan_reaps(&shared, std::mem::take(&mut resp.orphan_reaps));
                    dispatch_volume_forks(&shared, std::mem::take(&mut resp.volume_forks));
                    if let Some(metrics) = &shared.metrics {
                        metrics.inc_poll();
                    }
                    if !registered {
                        tracing::info!(
                            component = config.log_prefix,
                            node_id = %config.node_id,
                            "registered with control plane"
                        );
                        registered = true;
                    }
                    restarted = false;
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                    let received_work = !resp.commands.is_empty()
                        || !resp.execs.is_empty()
                        || !resp.template_builds.is_empty()
                        || !resp.checkpoint_deletes.is_empty()
                        || !resp.volume_deletes.is_empty()
                        || !resp.exec_signals.is_empty()
                        || !resp.data_rpcs.is_empty()
                        || !resp.artifact_prewarms.is_empty();
                    let dispatched = dispatch_batch(&shared, resp);
                    if dispatched > 0 {
                        last_active_at = Some(Instant::now());
                        current_idle = config.idle_poll_initial;
                    } else {
                        let still_in_flight =
                            shared.in_flight.lock().is_ok_and(|guard| !guard.is_empty());
                        let poll_elapsed = poll_started.elapsed();
                        let sleep_dur = if still_in_flight {
                            if wait_ms.is_none_or(|ms| ms == 0)
                                || (received_work && poll_elapsed < Duration::from_millis(50))
                            {
                                // Long-poll disabled or legacy control plane that ignored
                                // `in_flight_operation_ids` and echoed in-flight commands immediately:
                                // keep the 250ms anti-spin guard (interruptible by `done_notified`).
                                Duration::from_millis(250)
                            } else if poll_elapsed < Duration::from_millis(10) {
                                // Guard against a server/mock returning empty immediately without
                                // honoring `wait_ms` so we never spin CPU/HTTP.
                                Duration::from_millis(25)
                            } else {
                                // Control plane filtered out in-flight ops and parked server-side
                                // (`wait_ms <= IN_FLIGHT_LONG_POLL_CAP_MS`); immediately re-enter
                                // server long-poll so new burst commands wake in <1ms.
                                Duration::ZERO
                            }
                        } else if wait_ms.is_some_and(|ms| ms > 0) {
                            Duration::ZERO
                        } else {
                            let next = current_idle;
                            current_idle = current_idle.saturating_mul(2).min(config.idle_poll_max);
                            next
                        };
                        if !sleep_dur.is_zero() {
                            tokio::select! {
                                () = &mut done_notified => {}
                                () = tokio::time::sleep(sleep_dur) => {}
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Ok(dispatched)
                }
                Err(error) => Err(error),
            }
        };

        if let Err(error) = poll_result {
            // Re-mark drained data-plane activity IDs so a transient poll error or
            // timeout never silently drops Wave 9 activity and triggers premature autopause.
            if !sent_recent_activity.is_empty()
                && let Some(reg) = &shared.ingress_registry
            {
                reg.restore_recent_activity_sandbox_ids(&sent_recent_activity);
            }
            if let Some(metrics) = &shared.metrics {
                metrics.inc_poll_error();
            }
            if registered {
                tracing::warn!(
                    component = config.log_prefix,
                    node_id = %config.node_id,
                    error = %error,
                    "lost control registration"
                );
                registered = false;
            } else {
                tracing::warn!(
                    component = config.log_prefix,
                    error = %error,
                    "control poll unavailable"
                );
            }
            let err_backoff_ms = mabox_core::fsm::node::compute_jittered_backoff_ms(
                consecutive_poll_errors,
                250,
                10_000,
                unix_now_ms(),
            );
            consecutive_poll_errors = consecutive_poll_errors.saturating_add(1);
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(err_backoff_ms)) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        } else {
            consecutive_poll_errors = 0;
        }
    }

    // Wait briefly for in-flight operations to finish before draining shards.
    let drain_deadline = Instant::now() + DRAIN_IN_FLIGHT_WAIT;
    while Instant::now() < drain_deadline {
        let empty = shared.in_flight.lock().is_ok_and(|guard| guard.is_empty());
        if empty {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    if config
        .handover_flag
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        tracing::info!(
            component = config.log_prefix,
            live_shims = shared.active_fences.lock().map_or(0, |guard| guard.len()),
            "Track A hot handover requested: leaving live shims untouched for v_new reattach"
        );
        if let Some(uploader) = &upload_manager {
            uploader.clear_callback();
        }
        if let Some(handle) = upload_reporter_handle {
            let _ = handle.await;
        }
        return WorkerDrainReport::default();
    }

    let effective_drain_strategy =
        config
            .drain_strategy
            .unwrap_or(if config.checkpoint_on_shutdown {
                mabox_control::DrainStrategy::Remote
            } else {
                mabox_control::DrainStrategy::Destroy
            });
    let host_preempting = config
        .preemption_checker
        .as_ref()
        .is_some_and(|check| check());
    let preserving_for_reattach = should_prepare_for_upgrade_on_shutdown(
        config.preserve_on_shutdown,
        host_preempting,
        effective_drain_strategy,
    );
    let mut detached_for_reattach = HashSet::new();
    if preserving_for_reattach {
        let upgrade_report = prepare_for_upgrade_all_shards(&shared.shards).await;
        if !upgrade_report.detached_for_reattach.is_empty()
            || !upgrade_report.marked_fail_closed.is_empty()
        {
            tracing::info!(
                component = config.log_prefix,
                detached = upgrade_report.detached_for_reattach.len(),
                fail_closed = upgrade_report.marked_fail_closed.len(),
                "prepared rolling upgrade"
            );
        }
        detached_for_reattach.extend(upgrade_report.detached_for_reattach);
        detached_for_reattach.extend(upgrade_report.marked_fail_closed);
    }

    shared.fast_handles.pin().clear();

    // When every live sandbox has been detached for in-place reattach, skip the
    // evacuation loop completely so SIGTERM completes well under 5s instead of
    // blocking on shard drain or 90s remote upload waits.
    let mut has_non_detached = !preserving_for_reattach;
    if preserving_for_reattach {
        for shard in shared.shards.iter() {
            if let Ok(guard) = shard.try_lock()
                && guard
                    .agent()
                    .active_sandbox_ids()
                    .iter()
                    .any(|id| !detached_for_reattach.contains(id.as_str()))
            {
                has_non_detached = true;
                break;
            }
        }
    }

    let shutdown_plan = mabox_core::fsm::node::worker::evaluate_worker_shutdown_reattach_plan(
        preserving_for_reattach,
        has_non_detached,
    );
    let drain_report = if shutdown_plan.run_evacuation_drain {
        if let Ok(fences) = shared.active_fences.lock() {
            publish_drain_evacuation_events(
                shared.lifecycle_events.as_deref(),
                effective_drain_strategy,
                &fences,
                &detached_for_reattach,
            );
        }
        drain_all_shards_with_reporting(
            &shared.shards,
            &shared.transport,
            &shared.node_id,
            &shared.active_fences,
            upload_manager.as_ref(),
            shared.layer_store.as_ref(),
            shared.private_mesh.as_ref(),
            effective_drain_strategy,
            config
                .drain_handoff_timeout
                .unwrap_or(DEFAULT_DRAIN_HANDOFF_TIMEOUT),
            effective_drain_concurrency(config.drain_concurrency),
            &detached_for_reattach,
            config.log_prefix,
        )
        .await
    } else {
        WorkerDrainReport::default()
    };
    if let Some(uploader) = &upload_manager {
        let pending_before = uploader.pending_count();
        let upload_wait = Duration::from_secs(shutdown_plan.upload_flush_timeout_secs);
        if pending_before > 0 {
            tracing::info!(
                component = config.log_prefix,
                pending_uploads = pending_before,
                timeout_secs = upload_wait.as_secs(),
                "flushing pending background remote checkpoint uploads before shutdown"
            );
        }
        let drain_uploader = uploader.clone();
        match tokio::task::spawn_blocking(move || drain_uploader.wait_for_all_drained(upload_wait))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(
                    component = config.log_prefix,
                    error = %error,
                    "graceful shutdown timed out waiting for pending remote checkpoint uploads"
                );
            }
            Err(error) => {
                tracing::warn!(
                    component = config.log_prefix,
                    error = %error,
                    "remote checkpoint upload drain task failed"
                );
            }
        }
        uploader.clear_callback();
    }
    if let (Some(handler), Some(store)) = (&shared.dormant_handler, &shared.layer_store) {
        let flushed = handler.flush_all_uppers_to_cas(store);
        for (sandbox_id, outcome) in flushed {
            if let Err(err) = outcome {
                tracing::warn!(
                    component = config.log_prefix,
                    sandbox_id = %sandbox_id,
                    error = %err,
                    "failed to flush dormant_upper to CAS during worker drain"
                );
            }
        }
    }
    if let Some(handle) = upload_reporter_handle {
        let _ = handle.await;
    }
    drain_report
}

/// Cleans up orphaned sandbox runtimes and host TAP slots while preserving
/// every active TAP slot across all worker shards plus `skip_ids`.
///
/// # Errors
///
/// Returns an error string if orphan cleanup fails.
#[allow(clippy::implicit_hasher)]
pub fn cleanup_sharded_orphans(
    shards: &[NodeShard],
    skip_ids: &HashSet<String>,
) -> Result<usize, String> {
    let mut preserve_slots = BTreeSet::new();
    for shard in shards {
        let node = shard.blocking_lock();
        preserve_slots.extend(node.agent().runtime().active_tap_slots());
    }
    if let Some(first) = shards.first() {
        let node = first.blocking_lock();
        node.agent()
            .runtime()
            .cleanup_orphans_skipping_with_slots(skip_ids, &preserve_slots)
            .map_err(|err| err.to_string())
    } else {
        Ok(0)
    }
}

/// Reattaches live Firecracker sandboxes across consistent-hash `shards`,
/// registers them in each shard's `NodeAgent` and optional
/// `WorkerIngressRegistry`, seeds each shard's [`LoopbackNode`] fences from
/// persisted manifest metadata, and cleans up only non-reattached orphan runtimes.
///
/// # Errors
///
/// Returns an error if scanning or orphan cleanup fails.
pub fn reattach_sharded_sandboxes(
    shards: &[NodeShard],
    ingress_registry: Option<&WorkerIngressRegistry>,
) -> Result<ReattachReport, String> {
    let shard_count = shards.len();
    if shard_count == 0 {
        return Ok(ReattachReport::default());
    }
    let mut combined = ReattachReport::default();
    for (idx, shard) in shards.iter().enumerate() {
        let mut node = shard.blocking_lock();
        let report = node
            .agent_mut()
            .runtime_mut()
            .reattach_sandboxes_matching(|sb_id| worker_shard_index(sb_id, shard_count) == idx)
            .map_err(|err| err.to_string())?;
        for info in &report.reattached {
            node.agent_mut().register_reattached_sandbox(
                info.sandbox_id.clone(),
                info.state,
                info.last_checkpoint.clone(),
            );
            if let Some(policy) = node.agent().runtime().sandbox_policy(&info.sandbox_id) {
                let (gen_opt, fence_opt) = extract_persisted_fence_from_policy(policy);
                if gen_opt.is_some() || fence_opt.is_some() {
                    node.seed_fence(
                        info.sandbox_id.clone(),
                        gen_opt.unwrap_or(0),
                        fence_opt.unwrap_or(0),
                    );
                }
            }
            if let Some(reg) = ingress_registry {
                reg.register(
                    info.sandbox_id.as_str().to_owned(),
                    SandboxIngressTarget::firecracker_vsock(info.vsock_path.clone()),
                );
            }
        }
        combined.reattached.extend(report.reattached);
        combined.failed.extend(report.failed);
    }
    let skip_ids = combined.reattached_ids();
    let _ = cleanup_sharded_orphans(shards, &skip_ids)?;
    Ok(combined)
}

/// Decides whether graceful shutdown should detach live VMs for an in-place
/// rolling worker restart (`prepare_for_upgrade_all_shards`).
///
/// Detach is skipped when the host is being preempted OR when the operator
/// explicitly selected `DrainStrategy::Peer`, because peer handoff needs the
/// live runtime handles intact in order to pause, hand off via Peer CAS, and
/// tear down the departing node cleanly.
#[must_use]
const fn should_prepare_for_upgrade_on_shutdown(
    preserve_on_shutdown: bool,
    host_preempting: bool,
    drain_strategy: mabox_control::DrainStrategy,
) -> bool {
    let drain_mode = match drain_strategy {
        mabox_control::DrainStrategy::Remote => WorkerDrainMode::Remote,
        mabox_control::DrainStrategy::Peer => WorkerDrainMode::Peer,
        mabox_control::DrainStrategy::Destroy => WorkerDrainMode::Destroy,
    };
    should_prepare_worker_upgrade_on_shutdown(preserve_on_shutdown, host_preempting, drain_mode)
}

/// Detaches reattachable live microVMs across all worker shards during a
/// graceful rolling worker restart.
pub async fn prepare_for_upgrade_all_shards(shards: &[NodeShard]) -> UpgradeDrainReport {
    let mut handles = Vec::with_capacity(shards.len());
    for shard in shards {
        let shard = Arc::clone(shard);
        handles.push(tokio::spawn(async move {
            let Ok(mut node) = tokio::time::timeout(DRAIN_IN_FLIGHT_WAIT, shard.lock()).await
            else {
                tracing::warn!(
                    timeout_secs = DRAIN_IN_FLIGHT_WAIT.as_secs(),
                    "timed out acquiring shard lock during rolling upgrade detach"
                );
                return UpgradeDrainReport::default();
            };
            node.agent_mut().runtime_mut().prepare_for_upgrade()
        }));
    }
    let mut combined = UpgradeDrainReport::default();
    for handle in handles {
        if let Ok(report) = handle.await {
            combined
                .detached_for_reattach
                .extend(report.detached_for_reattach);
            combined
                .marked_fail_closed
                .extend(report.marked_fail_closed);
        }
    }
    combined
}

#[allow(clippy::too_many_lines)]
fn dispatch_batch<T: ControlTransport>(
    shared: &WorkerShared<T>,
    response: WorkerPollResponse,
) -> usize {
    if let Some(hook) = &shared.on_edge_tunnel_addrs {
        hook(response.edge_tunnel_addrs);
    }
    if let Some(mesh) = &shared.private_mesh {
        mesh.apply_control_sync(&response.private_networks);
    }
    if let Some(hints) = &shared.peer_hints {
        let endpoints: Vec<mabox_storage::CacheNodeEndpoint> = response
            .cache_nodes
            .iter()
            .map(|node| mabox_storage::CacheNodeEndpoint {
                node_id: node.node_id.clone(),
                peer_url: node.peer_advertise_addr.clone(),
            })
            .collect();
        hints.set_cache_nodes(&endpoints);
    }
    let mut dispatched_new = 0_usize;

    for dispatch in response.commands {
        let op_id = dispatch.request.command.operation_id.clone();
        if shared
            .completed_ops
            .lock()
            .is_ok_and(|cache| cache.contains(&op_id))
        {
            continue;
        }
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_command_dispatch(ctx, dispatch, op_id).await;
        });
    }

    for dispatch in response.execs {
        let op_id = dispatch.request.operation_id.clone();
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_exec_dispatch(ctx, dispatch, op_id).await;
        });
    }

    for build in response.template_builds {
        let op_id = format!(
            "template-build:{}:{}:v{}",
            build.tenant, build.template_id, build.version
        );
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_template_build_dispatch(ctx, build, op_id).await;
        });
    }

    for delete in response.checkpoint_deletes {
        let op_id = format!(
            "checkpoint-delete:{}:{}:{}",
            delete.tenant, delete.source_sandbox, delete.checkpoint_id
        );
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_checkpoint_delete_dispatch(ctx, delete, op_id).await;
        });
    }

    for vol_del in response.volume_deletes {
        dispatched_new += 1;
        let runtime_slot = Arc::clone(&shared.shards[0]);
        let node_id = shared.node_id.clone();
        tokio::spawn(async move {
            let tenant = vol_del.tenant;
            let volume_id = vol_del.volume_id;
            let res = tokio::task::spawn_blocking(move || {
                let guard = runtime_slot.blocking_lock();
                guard.agent.runtime().remove_volume(&tenant, &volume_id)
            })
            .await;
            match res {
                Ok(Ok(removed)) => {
                    tracing::info!(
                        component = "mabox-node-agent",
                        node_id = %node_id,
                        removed,
                        "processed host volume delete dispatch"
                    );
                }
                Ok(Err(error)) => {
                    tracing::warn!(
                        component = "mabox-node-agent",
                        node_id = %node_id,
                        error = %error,
                        "host volume delete dispatch failed"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        component = "mabox-node-agent",
                        node_id = %node_id,
                        error = %error,
                        "host volume delete task panicked"
                    );
                }
            }
        });
    }

    // Dispatch exec signals immediately without acquiring `exec_sem` so signals
    // can always interrupt saturated workers.
    for signal in response.exec_signals {
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_exec_signal_dispatch(ctx, signal).await;
        });
    }

    // Dispatch direct binary fs & streaming archive RPCs without blocking lifecycle slots.
    for rpc in response.data_rpcs {
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_data_rpc_dispatch(ctx, rpc).await;
        });
    }

    // Dispatch low-priority background template artifact pre-warms (bounded
    // concurrency = 2, completely lock-free against online VM shards).
    for prewarm in response.artifact_prewarms {
        let golden_key = prewarm
            .golden_snapshot
            .as_ref()
            .map_or_else(String::new, |g| {
                format!("{}/{}", g.source_sandbox, g.checkpoint_id)
            });
        let op_id = format!(
            "artifact-prewarm:{}:{}:{}:{}:{}:{}:{}",
            prewarm.tenant,
            prewarm.template_id,
            prewarm.rootfs_digest.as_deref().unwrap_or(""),
            prewarm.rootfs_path.as_deref().unwrap_or(""),
            prewarm.oci_image_ref.as_deref().unwrap_or(""),
            prewarm.affinity_key.as_deref().unwrap_or(""),
            golden_key
        );
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_artifact_prewarm_dispatch(ctx, prewarm, op_id).await;
        });
    }

    dispatched_new
}

fn dispatch_orphan_reaps<T: ControlTransport>(
    shared: &WorkerShared<T>,
    directives: Vec<NodeOrphanReapDirective>,
) -> usize {
    let mut dispatched_new = 0_usize;
    for directive in directives {
        let op_id = format!(
            "orphan-reap:{}:{}:{}",
            directive.sandbox, directive.generation, directive.fence_token
        );
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new = dispatched_new.saturating_add(1);
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_orphan_reap_directive(ctx, directive, op_id).await;
        });
    }
    dispatched_new
}

fn dispatch_volume_forks<T: ControlTransport>(
    shared: &WorkerShared<T>,
    volume_forks: Vec<mabox_control::NodeVolumeForkDispatch>,
) {
    for vol_fork in volume_forks {
        let runtime_slot = Arc::clone(&shared.shards[0]);
        let node_id = shared.node_id.clone();
        tokio::spawn(async move {
            let tenant = vol_fork.tenant;
            let source_volume_id = vol_fork.source_volume_id;
            let target_volume_id = vol_fork.target_volume_id;
            let size_mib = vol_fork.size_mib;
            let res = tokio::task::spawn_blocking(move || {
                let guard = runtime_slot.blocking_lock();
                guard.agent.runtime().fork_volume(
                    &tenant,
                    &source_volume_id,
                    &target_volume_id,
                    size_mib,
                )
            })
            .await;
            match res {
                Ok(Ok(Some(report))) => {
                    tracing::info!(
                        component = "mabox-node-agent",
                        node_id = %node_id,
                        source = %report.source_volume_id,
                        target = %report.target_volume_id,
                        backend = ?report.backend_kind,
                        "processed live shared_posix volume fork dispatch"
                    );
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    tracing::warn!(
                        component = "mabox-node-agent",
                        node_id = %node_id,
                        error = %error,
                        "host shared_posix volume fork dispatch failed"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        component = "mabox-node-agent",
                        node_id = %node_id,
                        error = %error,
                        "host shared_posix volume fork task panicked"
                    );
                }
            }
        });
    }
}

struct InFlightSandboxGuard {
    map: Arc<StdMutex<HashMap<String, usize>>>,
    sandbox: String,
}

impl InFlightSandboxGuard {
    fn enter(map: Arc<StdMutex<HashMap<String, usize>>>, sandbox: String) -> Self {
        increment_in_flight_sandbox(&map, &sandbox);
        Self { map, sandbox }
    }
}

impl Drop for InFlightSandboxGuard {
    fn drop(&mut self) {
        decrement_in_flight_sandbox(&self.map, &self.sandbox);
    }
}

fn increment_in_flight_sandbox(map: &StdMutex<HashMap<String, usize>>, sandbox: &str) {
    if let Ok(mut guard) = map.lock() {
        *guard.entry(sandbox.to_owned()).or_insert(0) += 1;
    }
}

fn decrement_in_flight_sandbox(map: &StdMutex<HashMap<String, usize>>, sandbox: &str) {
    if let Ok(mut guard) = map.lock()
        && let Some(count) = guard.get_mut(sandbox)
    {
        if *count <= 1 {
            guard.remove(sandbox);
        } else {
            *count -= 1;
        }
    }
}

fn is_sandbox_in_flight(map: &StdMutex<HashMap<String, usize>>, sandbox: &str) -> bool {
    map.lock()
        .is_ok_and(|guard| guard.get(sandbox).copied().unwrap_or(0) > 0)
}

fn should_attach_live_sandbox_inventory(restarted: bool, elapsed: Duration, dirty: bool) -> bool {
    !restarted && (elapsed >= ORPHAN_INVENTORY_RECONCILE_INTERVAL || dirty)
}

fn snapshot_live_sandbox_inventory(
    active_fences: &StdMutex<HashMap<String, ActiveSandboxFence>>,
    in_flight_sandboxes: &StdMutex<HashMap<String, usize>>,
) -> Vec<LiveSandboxInventoryEntry> {
    let mut entries: Vec<LiveSandboxInventoryEntry> =
        active_fences.lock().map_or_default(|fences| {
            fences
                .iter()
                .map(|(sandbox, fence)| LiveSandboxInventoryEntry {
                    sandbox: sandbox.clone(),
                    generation: fence.generation,
                    fence_token: fence.fence_token,
                    in_flight: is_sandbox_in_flight(in_flight_sandboxes, sandbox),
                })
                .collect()
        });
    entries.sort_by(|a, b| a.sandbox.cmp(&b.sandbox));
    entries.truncate(mabox_core::fsm::node::MAX_LIVE_SANDBOX_INVENTORY_PER_POLL);
    entries
}

async fn reap_fenced_orphan_sandbox_local<T: ControlTransport>(
    ctx: &WorkerShared<T>,
    sb_name: String,
    expected_generation: u64,
    expected_fence_token: u64,
    respect_in_flight: bool,
) -> bool {
    let orphan_shard = Arc::clone(&ctx.shards[worker_shard_index(&sb_name, ctx.shards.len())]);
    let owned_guard = orphan_shard.lock_owned().await;
    let active_fences = Arc::clone(&ctx.active_fences);
    let in_flight_sandboxes = Arc::clone(&ctx.in_flight_sandboxes);
    let fast_handles = Arc::clone(&ctx.fast_handles);
    let idle_reclaim_states = Arc::clone(&ctx.idle_reclaim_states);
    let ingress_registry = ctx.ingress_registry.clone();
    let private_mesh = ctx.private_mesh.clone();
    let vfs_manager = ctx.vfs_manager.clone();
    let dormant_handler = ctx.dormant_handler.clone();
    let dormant_start_ops = Arc::clone(&ctx.dormant_start_ops);
    let sandbox_attestation_meta = Arc::clone(&ctx.sandbox_attestation_meta);
    tokio::task::spawn_blocking(move || {
        let mut node = owned_guard;
        let in_flight = respect_in_flight && is_sandbox_in_flight(&in_flight_sandboxes, &sb_name);
        let current_fence = active_fences
            .lock()
            .ok()
            .and_then(|fences| fences.get(&sb_name).map(|e| (e.generation, e.fence_token)));
        if !mabox_core::fsm::node::should_execute_worker_orphan_reap(
            in_flight,
            current_fence,
            expected_generation,
            expected_fence_token,
        ) {
            return false;
        }
        fast_handles.pin().remove(&sb_name);
        if let Ok(mut fences) = active_fences.lock() {
            fences.remove(&sb_name);
        }
        if let Ok(mut meta_map) = sandbox_attestation_meta.lock() {
            meta_map.remove(&sb_name);
        }
        remove_sandbox_idle_state(&idle_reclaim_states, &sb_name);
        if let Some(reg) = &ingress_registry {
            reg.unregister(&sb_name);
        }
        if let Some(mesh) = &private_mesh {
            mesh.on_sandbox_stopped_immediate(&sb_name);
        }
        if let Some(vfs) = &vfs_manager {
            vfs.teardown_sandbox(&sb_name, Some(expected_fence_token));
        }
        if let Some(handler) = &dormant_handler {
            handler.unregister(&sb_name);
            if let Ok(mut map) = dormant_start_ops.lock() {
                map.remove(&sb_name);
            }
        }
        if let Ok(sb_id) = SandboxId::new(sb_name) {
            let _ = node.agent_mut().destroy(&sb_id);
        }
        true
    })
    .await
    .unwrap_or(false)
}

async fn execute_orphan_reap_directive<T: ControlTransport>(
    ctx: WorkerShared<T>,
    directive: NodeOrphanReapDirective,
    op_id: String,
) {
    let reaped = reap_fenced_orphan_sandbox_local(
        &ctx,
        directive.sandbox.clone(),
        directive.generation,
        directive.fence_token,
        true,
    )
    .await;
    if reaped {
        tracing::warn!(
            component = ctx.log_prefix,
            node_id = %ctx.node_id,
            sandbox_id = %directive.sandbox,
            generation = directive.generation,
            fence_token = directive.fence_token,
            reason = %directive.reason,
            "reaped post-PITR orphan VM cleanly with full resource teardown"
        );
        ctx.orphan_inventory_dirty.store(true, Ordering::Release);
    }
    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.op_done_notify.notify_one();
}

#[allow(clippy::too_many_lines)]
async fn execute_artifact_prewarm_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    prewarm: mabox_control::NodeArtifactPrewarmDispatch,
    op_id: String,
) {
    let Ok(_permit) = ctx.prewarm_sem.clone().acquire_owned().await else {
        if let Ok(mut guard) = ctx.in_flight.lock() {
            guard.remove(&op_id);
        }
        return;
    };
    let rootfs_digest = prewarm
        .rootfs_digest
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|raw| mabox_storage::Digest::parse(raw.to_owned()).ok());
    let golden = prewarm
        .golden_snapshot
        .as_ref()
        .map(|g| (g.source_sandbox.clone(), g.checkpoint_id.clone()));
    if !prewarm.peer_hints.is_empty()
        && let Some(hints) = &ctx.peer_hints
    {
        if let Some(digest) = &rootfs_digest {
            hints.register_blob_peers(digest, &prewarm.peer_hints);
        }
        if let Some((src, ckpt)) = &golden {
            hints.register_checkpoint_peers(src, ckpt, &prewarm.peer_hints);
        }
    }

    let rootfs_path = prewarm
        .rootfs_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let oci_image_ref = prewarm
        .oci_image_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let oci_prewarm_target: Option<(PathBuf, &'static str)> = if oci_image_ref.is_some()
        && let Some(shard) = ctx.shards.first()
    {
        shard.lock().await.agent().runtime().oci_prewarm_target()
    } else {
        None
    };
    let affinity_key = prewarm
        .affinity_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let include_memory = prewarm.include_memory;
    let template_id = prewarm.template_id.clone();
    let reason = prewarm.reason.clone();
    let node_id = ctx.node_id.clone();
    let log_prefix = ctx.log_prefix;
    let storage_opt = ctx.layer_store.clone();
    let cloud_only = ctx.cloud_only;
    let cloud_artifact_rootfs = ctx.cloud_artifact_rootfs.clone();
    let allowed_rootfs_dirs = ctx.allowed_rootfs_dirs.clone();

    let res = tokio::task::spawn_blocking(move || -> Result<Vec<String>, String> {
        let mut warmed_keys: Vec<String> = Vec::new();
        if let Some(path_str) = &rootfs_path {
            let p = std::path::Path::new(path_str);
            let has_traversal = path_str == "/"
                || !(p.is_absolute() || path_str.starts_with('/'))
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir));
            if has_traversal {
                return Err(format!("rejected invalid prewarm rootfs_path {path_str:?}"));
            }
            let allowed_exact = path_str == &cloud_artifact_rootfs;
            let allowed_dir =
                mabox_control::is_path_in_allowed_rootfs_dirs(path_str, &allowed_rootfs_dirs);
            if (cloud_only || !allowed_rootfs_dirs.is_empty()) && !allowed_exact && !allowed_dir {
                return Err(format!(
                    "rejected prewarm rootfs_path {path_str:?} outside MABOX_ALLOWED_ROOTFS_DIRS"
                ));
            }
            // Read-only prefix warm (up to 256 KiB metadata/superblock) into OS page cache;
            // NEVER opens the shared POSIX base file for writing.
            let mut file = std::fs::File::open(p)
                .map_err(|e| format!("open prewarm rootfs_path {path_str:?}: {e}"))?;
            let mut scratch = vec![0_u8; 256 * 1024];
            let _ = std::io::Read::read(&mut file, &mut scratch);
            if let Some(storage) = &storage_opt {
                let writable_root = storage.root().join("writable");
                if mabox_storage::select_writable_clone_strategy(
                    p,
                    &writable_root,
                    mabox_ublk::is_ublk_supported(),
                ) == mabox_storage::WritableCloneStrategy::CachedCopyThenReflink
                {
                    let _ = storage.ensure_cross_fs_cached_copy(p);
                }
            }
            if let Some(path_key) = mabox_control::format_rootfs_path_affinity_key(path_str) {
                warmed_keys.push(path_key);
            }
        }
        if let Some(oci_ref) = &oci_image_ref {
            if cloud_only && !mabox_control::is_valid_cloud_remote_oci_image_ref(oci_ref) {
                return Err(format!(
                    "rejected unsafe cloud prewarm oci_image_ref {oci_ref:?}"
                ));
            }
            if let Some((cache_work_dir, cache_ns)) = &oci_prewarm_target {
                let cache_key = mabox_oci::compute_step_cache_key(cache_ns, oci_ref.as_bytes());
                let cache_entry = cache_work_dir
                    .join("oci-cache")
                    .join(format!("oci-{}", &cache_key[..24.min(cache_key.len())]));
                let cached_rootfs = cache_entry.join("rootfs");
                let meta_path = cache_entry.join("oci-metadata.json");
                let marker = cache_entry.join(".complete");
                if !(marker.is_file() && cached_rootfs.is_dir()) {
                    let staging = cache_entry.join("staging");
                    let _ = std::fs::remove_dir_all(&staging);
                    std::fs::create_dir_all(&staging)
                        .map_err(|e| format!("create OCI prewarm staging dir: {e}"))?;
                    let req = mabox_oci::OciBuildRequest {
                        image_ref: oci_ref.clone(),
                        platform: mabox_oci::OciPlatform::host_linux(),
                        auth: mabox_oci::RegistryAuth::Anonymous,
                        cache_dir: Some(cache_work_dir.join("oci-blobs")),
                        output_dir: staging.clone(),
                        guest_agent_bin: None,
                        pack_ext4: false,
                        ext4_options: mabox_oci::Ext4PackOptions::default(),
                        pack_erofs: false,
                        erofs_options: mabox_oci::ErofsPackOptions::default(),
                    };
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| format!("tokio runtime for OCI prewarm: {e}"))?;
                    let built = rt
                        .block_on(mabox_oci::build_rootfs_from_oci(&req))
                        .map_err(|e| format!("OCI prewarm {oci_ref:?} failed: {e}"))?;
                    let oci_metadata =
                        crate::template_builder::oci_config_to_metadata(&built.config);
                    let _ = std::fs::remove_dir_all(&cached_rootfs);
                    std::fs::rename(&built.rootfs_dir, &cached_rootfs)
                        .map_err(|e| format!("finalize prewarmed OCI rootfs: {e}"))?;
                    let _ = std::fs::remove_dir_all(&staging);
                    if let Ok(encoded) = serde_json::to_vec_pretty(&oci_metadata) {
                        let _ = std::fs::write(&meta_path, encoded);
                    }
                    std::fs::write(&marker, built.resolved_manifest_digest.as_bytes())
                        .map_err(|e| format!("write OCI prewarm marker: {e}"))?;
                }
                if let Some(oci_key) = mabox_control::format_oci_image_affinity_key(oci_ref) {
                    warmed_keys.push(oci_key);
                }
            }
        }
        if (rootfs_digest.is_some() || golden.is_some())
            && let Some(storage) = &storage_opt
        {
            let report = storage
                .prewarm_template_artifacts(
                    rootfs_digest.as_ref(),
                    golden
                        .as_ref()
                        .map(|(sb, ckpt)| (sb.as_str(), ckpt.as_str())),
                    include_memory,
                )
                .map_err(|e| e.to_string())?;
            tracing::info!(
                component = log_prefix,
                node_id = %node_id,
                template_id = %template_id,
                reason = %reason,
                already_warm = report.already_warm,
                blobs_fetched = report.blobs_fetched,
                bytes_fetched = report.bytes_fetched,
                memory_warmed = report.memory_warmed,
                "completed background template artifact prewarm"
            );
            if let Some(d) = &rootfs_digest {
                warmed_keys.push(format!("cas:{}", d.as_str()));
            }
            if let Some((sb, ckpt)) = &golden {
                warmed_keys.push(mabox_control::format_checkpoint_affinity_key(sb, ckpt));
            }
        }
        if let Some(key) = affinity_key {
            warmed_keys.push(key);
        }
        Ok(warmed_keys)
    })
    .await;

    match res {
        Ok(Ok(warmed_keys)) => {
            if !warmed_keys.is_empty()
                && let Ok(mut guard) = ctx.warmed_affinity_keys.lock()
            {
                if guard.len() > mabox_control::MAX_NODE_CACHED_ARTIFACTS {
                    guard.clear();
                }
                for key in warmed_keys {
                    guard.insert(key);
                }
            }
            ctx.cache_scan_dirty.store(true, Ordering::Release);
            ctx.op_done_notify.notify_one();
        }
        Ok(Err(error)) => {
            tracing::warn!(
                component = log_prefix,
                node_id = %ctx.node_id,
                template_id = %prewarm.template_id,
                reason = %prewarm.reason,
                error = %error,
                "background artifact prewarm failed"
            );
        }
        Err(join_error) => {
            tracing::warn!(
                component = log_prefix,
                node_id = %ctx.node_id,
                template_id = %prewarm.template_id,
                error = %join_error,
                "background artifact prewarm task panicked"
            );
        }
    }

    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
}

fn is_stale_fast_handle_error(error: &crate::ManagedRuntimeError) -> bool {
    matches!(
        error,
        crate::ManagedRuntimeError::InMemory(
            crate::InMemoryRuntimeError::NotFound(_)
                | crate::InMemoryRuntimeError::InvalidTransition { .. }
        ) | crate::ManagedRuntimeError::Firecracker(crate::FirecrackerRuntimeError::NotFound(_))
            | crate::ManagedRuntimeError::AppleVz(crate::AppleVzRuntimeError::NotFound(_))
            | crate::ManagedRuntimeError::GVisor(crate::GVisorRuntimeError::NotFound(_))
            | crate::ManagedRuntimeError::Crun(crate::CrunRuntimeError::SandboxNotFound(_))
            | crate::ManagedRuntimeError::Container(crate::ContainerRuntimeError::NotFound(_))
            | crate::ManagedRuntimeError::LinuxNamespace(crate::LinuxNamespaceError::NotFound(_))
    )
}

async fn execute_exec_signal_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    dispatch: NodeExecSignalDispatch,
) {
    let sandbox_name = dispatch.sandbox.clone();
    let op_id = dispatch.operation_id.clone();
    let req_id = (dispatch.request_id != 0).then_some(dispatch.request_id);
    let signal = dispatch.signal;

    let handle_res = ctx.resolve_concurrent_handle(&sandbox_name).await;

    let event = match handle_res {
        Ok(Some((handle, from_cache))) => {
            let op_id_for_task = op_id.clone();
            match tokio::task::spawn_blocking(move || {
                handle.signal_exec(req_id, Some(&op_id_for_task), signal)
            })
            .await
            {
                Ok(Ok(outcome)) => ExecSignalEvent {
                    signal_id: dispatch.signal_id,
                    operation_id: op_id,
                    delivered: outcome.delivered,
                    pid: outcome.pid,
                    error: None,
                },
                Ok(Err(error)) => {
                    if from_cache && is_stale_fast_handle_error(&error) {
                        ctx.evict_fast_handle(&sandbox_name);
                    }
                    ExecSignalEvent {
                        signal_id: dispatch.signal_id,
                        operation_id: op_id,
                        delivered: false,
                        pid: None,
                        error: Some(error.to_string()),
                    }
                }
                Err(error) => ExecSignalEvent {
                    signal_id: dispatch.signal_id,
                    operation_id: op_id,
                    delivered: false,
                    pid: None,
                    error: Some(format!("signal task failed: {error}")),
                },
            }
        }
        Ok(None) => ExecSignalEvent {
            signal_id: dispatch.signal_id,
            operation_id: op_id,
            delivered: false,
            pid: None,
            error: Some(
                "active runtime backend does not support guest process signaling".to_owned(),
            ),
        },
        Err(error) => ExecSignalEvent {
            signal_id: dispatch.signal_id,
            operation_id: op_id,
            delivered: false,
            pid: None,
            error: Some(error),
        },
    };

    if let Err(error) = ctx.transport.post_exec_signal_event(event).await {
        tracing::warn!(
            component = ctx.log_prefix,
            error = %error,
            "worker exec signal event delivery failed"
        );
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn resolve_adaptive_poll_wait_ms(
    long_poll_ms: Option<u64>,
    active_long_poll_ms: Option<u64>,
    active_long_poll_grace: Duration,
    restarted: bool,
    has_in_flight: bool,
    preempting: bool,
    has_active_sandboxes: bool,
    last_active_elapsed: Option<Duration>,
) -> Option<u64> {
    let urgency = if restarted || preempting {
        WorkerPollUrgency::ImmediateWake
    } else if has_in_flight {
        WorkerPollUrgency::InFlightWork
    } else {
        WorkerPollUrgency::Normal
    };
    let activity = if has_active_sandboxes {
        WorkerPollActivity::ActiveSandboxes
    } else if let Some(elapsed) = last_active_elapsed {
        WorkerPollActivity::RecentActivity {
            elapsed_ns: elapsed.as_nanos(),
        }
    } else {
        WorkerPollActivity::Idle
    };
    evaluate_adaptive_poll_wait_ms(
        urgency,
        long_poll_ms,
        active_long_poll_ms,
        active_long_poll_grace.as_nanos(),
        activity,
    )
}

/// Buffers live `stdout`/`stderr` chunks for a brief `coalesce_delay` before
/// posting `POST /v1/exec/chunk` to the control plane.
///
/// Fast synchronous commands (`< 40 ms`) complete before the coalesce timer
/// fires, eliminating an extra HTTP RTT (`POST /v1/exec/chunk`) because
/// `complete_data_rpc` already carries the full `stdout`/`stderr` payload.
/// Long-running commands flush coalesced chunks once `coalesce_delay` or
/// [`DIRECT_EXEC_CHUNK_COALESCE_MAX_BYTES`] is reached and stream live thereafter.
async fn forward_direct_exec_chunks<T: ControlTransport>(
    transport: T,
    operation_id: String,
    mut chunk_rx: mpsc::Receiver<(OutputStream, Vec<u8>)>,
    mut done_rx: oneshot::Receiver<()>,
    coalesce_delay: Duration,
) {
    let mut buffered: Vec<(OutputStream, Vec<u8>)> = Vec::new();
    let mut buffered_bytes: usize = 0;

    let first = tokio::select! {
        biased;
        _ = &mut done_rx => return,
        item = chunk_rx.recv() => item,
    };
    let Some((stream, data)) = first else {
        return;
    };
    buffered_bytes = buffered_bytes.saturating_add(data.len());
    buffered.push((stream, data));

    if !coalesce_delay.is_zero() && buffered_bytes < DIRECT_EXEC_CHUNK_COALESCE_MAX_BYTES {
        let deadline = tokio::time::Instant::now() + coalesce_delay;
        loop {
            tokio::select! {
                biased;
                _ = &mut done_rx => return,
                item = chunk_rx.recv() => match item {
                    Some((s, d)) => {
                        buffered_bytes = buffered_bytes.saturating_add(d.len());
                        if let Some((last_stream, last_buf)) = buffered.last_mut()
                            && *last_stream == s
                        {
                            last_buf.extend_from_slice(&d);
                        } else {
                            buffered.push((s, d));
                        }
                        if buffered_bytes >= DIRECT_EXEC_CHUNK_COALESCE_MAX_BYTES {
                            break;
                        }
                    }
                    None => return,
                },
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
    }

    for (s, d) in buffered {
        if transport
            .post_exec_chunk(operation_id.clone(), s, d)
            .await
            .is_err()
        {
            return;
        }
    }
    while let Some((s, d)) = chunk_rx.recv().await {
        if transport
            .post_exec_chunk(operation_id.clone(), s, d)
            .await
            .is_err()
        {
            return;
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn execute_direct_exec_rpc<T: ControlTransport>(
    ctx: WorkerShared<T>,
    rpc_id: String,
    sandbox_name: String,
    operation_id: String,
    guest_request: crate::ExecRequest,
) {
    let exec_started = Instant::now();
    let started_at_unix_ms = unix_now_ms();
    let command_digest = compute_command_digest(
        &guest_request.program,
        &guest_request.args,
        guest_request.cwd.as_deref(),
    );
    let shard = Arc::clone(&ctx.shards[worker_shard_index(&sandbox_name, ctx.shards.len())]);
    let permit = ctx.exec_sem.clone().acquire_owned().await.ok();

    let (mut result, isolation_class, mut observed_egress_hosts) =
        match SandboxId::new(sandbox_name.clone()) {
            Err(error) => (
                DataRpcResultPayload::Error {
                    status: 400,
                    message: error.to_string(),
                },
                String::new(),
                Vec::new(),
            ),
            Ok(sandbox_id) => {
                enum DirectExecTarget {
                    Concurrent {
                        handle: ConcurrentExecHandle,
                        iso_class: String,
                        egress_hosts: EgressHostsReader,
                        pre_hosts: Vec<String>,
                        from_cache: bool,
                    },
                    SerialFallback {
                        owned_guard: tokio::sync::OwnedMutexGuard<LoopbackNode<ManagedRuntime>>,
                        iso_class: String,
                        pre_hosts: Vec<String>,
                    },
                    Failed {
                        payload: DataRpcResultPayload,
                        iso_class: String,
                        pre_hosts: Vec<String>,
                    },
                }

                let target = if let Some(entry) = ctx.lookup_fast_handle(&sandbox_name) {
                    let pre_hosts = entry.egress_hosts.observed_egress_hosts();
                    if entry.is_hard_expired_at(started_at_unix_ms) {
                        ctx.evict_fast_handle(&sandbox_name);
                        DirectExecTarget::Failed {
                            payload: DataRpcResultPayload::Error {
                                status: 409,
                                message: format!("sandbox {sandbox_name} lease has expired"),
                            },
                            iso_class: entry.isolation_class,
                            pre_hosts,
                        }
                    } else {
                        DirectExecTarget::Concurrent {
                            handle: entry.handle,
                            iso_class: entry.isolation_class,
                            egress_hosts: entry.egress_hosts,
                            pre_hosts,
                            from_cache: true,
                        }
                    }
                } else {
                    let mut owned_guard = shard.clone().lock_owned().await;
                    let iso_class = owned_guard
                        .agent()
                        .runtime()
                        .backend_kind()
                        .isolation_class()
                        .as_str()
                        .to_owned();
                    let egress_hosts = owned_guard
                        .agent()
                        .runtime()
                        .egress_hosts_reader(&sandbox_id);
                    let pre_hosts = owned_guard
                        .agent()
                        .runtime()
                        .observed_egress_hosts(&sandbox_id);
                    match owned_guard.agent().validate_exec_ready(&sandbox_id) {
                        Ok(()) => {
                            let hard_deadline_unix_ms = owned_guard
                                .agent()
                                .status(&sandbox_id)
                                .and_then(|s| s.lease.hard_deadline_unix_ms);
                            match owned_guard
                                .agent_mut()
                                .runtime_mut()
                                .ensure_slot_resident(&sandbox_id)
                                .and_then(|_| {
                                    owned_guard
                                        .agent()
                                        .runtime()
                                        .concurrent_exec_handle(&sandbox_id)
                                }) {
                                Ok(Some(handle)) => {
                                    if handle.is_cacheable() {
                                        ctx.cache_fast_handle(
                                            &sandbox_name,
                                            FastSandboxHandleEntry {
                                                handle: handle.clone(),
                                                isolation_class: iso_class.clone(),
                                                egress_hosts: egress_hosts.clone(),
                                                hard_deadline_unix_ms,
                                            },
                                        );
                                    }
                                    drop(owned_guard);
                                    DirectExecTarget::Concurrent {
                                        handle,
                                        iso_class,
                                        egress_hosts,
                                        pre_hosts,
                                        from_cache: false,
                                    }
                                }
                                Ok(None) => DirectExecTarget::SerialFallback {
                                    owned_guard,
                                    iso_class,
                                    pre_hosts,
                                },
                                Err(error) => DirectExecTarget::Failed {
                                    payload: DataRpcResultPayload::Error {
                                        status: 404,
                                        message: error.to_string(),
                                    },
                                    iso_class,
                                    pre_hosts,
                                },
                            }
                        }
                        Err(crate::NodeError::LeaseExpired(_)) => DirectExecTarget::Failed {
                            payload: DataRpcResultPayload::Error {
                                status: 409,
                                message: format!("sandbox {sandbox_name} lease has expired"),
                            },
                            iso_class,
                            pre_hosts,
                        },
                        Err(_) => DirectExecTarget::Failed {
                            payload: DataRpcResultPayload::Error {
                                status: 404,
                                message: format!(
                                    "sandbox {sandbox_name} is not running on this worker"
                                ),
                            },
                            iso_class,
                            pre_hosts,
                        },
                    }
                };

                match target {
                    DirectExecTarget::Concurrent {
                        handle,
                        iso_class,
                        egress_hosts,
                        pre_hosts,
                        from_cache,
                    } => {
                        let (chunk_tx, chunk_rx) = mpsc::channel::<(OutputStream, Vec<u8>)>(64);
                        let (done_tx, done_rx) = oneshot::channel::<()>();
                        let fwd_transport = ctx.transport.clone();
                        let fwd_op_id = operation_id.clone();
                        let chunk_forwarder = tokio::spawn(forward_direct_exec_chunks(
                            fwd_transport,
                            fwd_op_id,
                            chunk_rx,
                            done_rx,
                            DIRECT_EXEC_CHUNK_COALESCE_DELAY,
                        ));
                        let exec_op_id = operation_id.clone();
                        let exec_res = tokio::task::spawn_blocking(move || {
                            let mut on_chunk = |stream: OutputStream, bytes: &[u8]| {
                                let _ = chunk_tx.blocking_send((stream, bytes.to_vec()));
                            };
                            let out = handle.exec_streaming(
                                &guest_request,
                                Some(&exec_op_id),
                                &mut on_chunk,
                            );
                            let _ = done_tx.send(());
                            out
                        })
                        .await;
                        let _ = chunk_forwarder.await;
                        let mut hosts = pre_hosts;
                        hosts.extend(egress_hosts.observed_egress_hosts());
                        let payload = match exec_res {
                            Ok(Ok(output)) => DataRpcResultPayload::Exec {
                                stdout: output.stdout,
                                stderr: output.stderr,
                                exit_code: Some(output.exit_code),
                                error: None,
                                attestation: None,
                            },
                            Ok(Err(error)) => {
                                if from_cache && is_stale_fast_handle_error(&error) {
                                    ctx.evict_fast_handle(&sandbox_name);
                                }
                                DataRpcResultPayload::Exec {
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    exit_code: None,
                                    error: Some(error.to_string()),
                                    attestation: None,
                                }
                            }
                            Err(error) => DataRpcResultPayload::Exec {
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                exit_code: None,
                                error: Some(format!("direct exec task panicked: {error}")),
                                attestation: None,
                            },
                        };
                        (payload, iso_class, hosts)
                    }
                    DirectExecTarget::SerialFallback {
                        mut owned_guard,
                        iso_class,
                        pre_hosts,
                    } => {
                        let sb_id_for_hosts = sandbox_id.clone();
                        let (exec_res, post_hosts) = tokio::task::spawn_blocking(move || {
                            let res = owned_guard
                                .agent_mut()
                                .runtime_mut()
                                .exec(&sandbox_id, &guest_request);
                            let hosts = owned_guard
                                .agent()
                                .runtime()
                                .observed_egress_hosts(&sb_id_for_hosts);
                            (res, hosts)
                        })
                        .await
                        .map_or_else(
                            |error| {
                                (
                                    Err(format!("direct exec task panicked: {error}")),
                                    Vec::new(),
                                )
                            },
                            |(res, hosts)| (res.map_err(|e| e.to_string()), hosts),
                        );
                        let mut hosts = pre_hosts;
                        hosts.extend(post_hosts);
                        let payload = match exec_res {
                            Ok(output) => DataRpcResultPayload::Exec {
                                stdout: output.stdout,
                                stderr: output.stderr,
                                exit_code: Some(output.exit_code),
                                error: None,
                                attestation: None,
                            },
                            Err(error) => DataRpcResultPayload::Exec {
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                exit_code: None,
                                error: Some(error),
                                attestation: None,
                            },
                        };
                        (payload, iso_class, hosts)
                    }
                    DirectExecTarget::Failed {
                        payload,
                        iso_class,
                        pre_hosts,
                    } => (payload, iso_class, pre_hosts),
                }
            }
        };
    drop(permit);
    observed_egress_hosts = normalize_egress_hosts(observed_egress_hosts);
    if let DataRpcResultPayload::Exec {
        exit_code,
        error,
        attestation,
        ..
    } = &mut result
        && let Some(signer) = &ctx.attestation_signer
    {
        let meta = snapshot_sandbox_attestation_meta(&ctx, &sandbox_name, None, &isolation_class);
        let oom_killed =
            *exit_code == Some(137) || error.as_deref().is_some_and(is_oom_error_message);
        let payload = ExecutionAttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            kind: AttestationKind::Exec,
            tenant: meta.tenant,
            sandbox_id: sandbox_name.clone(),
            node_id: ctx.node_id.clone(),
            isolation_class: meta.isolation_class,
            template_digest: meta.template_digest,
            harness_digest: meta.harness_digest,
            input_checkpoint_id: meta.input_checkpoint_id,
            output_checkpoint_id: None,
            command_digest: Some(command_digest),
            exit_code: *exit_code,
            oom_killed,
            egress_hosts_observed: observed_egress_hosts,
            started_at_unix_ms,
            finished_at_unix_ms: unix_now_ms(),
        };
        if let Ok(signed) = signer.sign_payload(payload) {
            *attestation = Some(Box::new(signed));
        }
    }

    if let Some(metrics) = &ctx.metrics {
        let succeeded = matches!(&result, DataRpcResultPayload::Exec { error: None, .. });
        metrics.record_exec(succeeded, exec_started.elapsed());
    }
    let tenant_id = ctx
        .sandbox_tenants
        .lock()
        .ok()
        .and_then(|map| map.get(&sandbox_name).cloned())
        .unwrap_or_default();
    publish_direct_exec_lifecycle_event(
        ctx.lifecycle_events.as_deref(),
        &result,
        &sandbox_name,
        &tenant_id,
        &operation_id,
        u64::try_from(exec_started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );

    if let Err(error) = ctx.transport.complete_data_rpc(rpc_id, result).await {
        tracing::warn!(
            component = ctx.log_prefix,
            error = %error,
            "worker direct exec completion delivery failed"
        );
    }
}

fn check_data_rpc_fence_not_stale(
    active_fences: &StdMutex<HashMap<String, ActiveSandboxFence>>,
    sandbox: &str,
    incoming_fence: u64,
) -> Result<(), String> {
    if incoming_fence == 0 {
        return Ok(());
    }
    let guard = active_fences
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(active) = guard.get(sandbox)
        && active.fence_token > incoming_fence
    {
        return Err(format!(
            "stale fence_token {incoming_fence} for sandbox {sandbox} (active fence_token is {})",
            active.fence_token
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn execute_data_rpc_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    dispatch: NodeDataRpcDispatch,
) {
    observe_sandbox_idle_activity(
        &ctx.idle_reclaim_states,
        ctx.idle_reclaim_policy,
        &dispatch.sandbox,
        None,
        unix_now_ms(),
        ctx.host_soft_pressured.load(Ordering::Acquire),
    );
    let rpc_id = dispatch.rpc_id.clone();
    if let SandboxDataRpcKind::Exec {
        operation_id,
        request_id,
        program,
        args,
        cwd,
        env,
        timeout_ms,
    } = dispatch.kind
    {
        let guest_request = crate::ExecRequest {
            request_id,
            program,
            args,
            cwd,
            env,
            timeout_ms,
        };
        execute_direct_exec_rpc(ctx, rpc_id, dispatch.sandbox, operation_id, guest_request).await;
        return;
    }

    // ADR-015: Host-managed VFS mount lifecycle RPCs run directly against the
    // node-wide `SandboxVfsManager` for both `Running` and `Dormant` sandboxes.
    match dispatch.kind {
        SandboxDataRpcKind::MountFlush {
            mount_name,
            fence_token,
        } => {
            let result = match ctx.vfs_manager.clone() {
                Some(mgr) => {
                    let sb = dispatch.sandbox.clone();
                    match tokio::task::spawn_blocking(move || {
                        mgr.flush_mount(&sb, &mount_name, fence_token)
                    })
                    .await
                    {
                        Ok(Ok(report)) => DataRpcResultPayload::MountFlush(report),
                        Ok(Err(err)) => DataRpcResultPayload::Error {
                            status: err.http_status(),
                            message: err.to_string(),
                        },
                        Err(err) => DataRpcResultPayload::Error {
                            status: 500,
                            message: format!("mount flush task panicked: {err}"),
                        },
                    }
                }
                None => DataRpcResultPayload::Error {
                    status: 501,
                    message: "host VFS manager is not initialized on this node".to_owned(),
                },
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::MountDiff { mount_name } => {
            let result = match ctx.vfs_manager.clone() {
                Some(mgr) => {
                    let sb = dispatch.sandbox.clone();
                    match tokio::task::spawn_blocking(move || mgr.diff_mount(&sb, &mount_name))
                        .await
                    {
                        Ok(Ok(report)) => DataRpcResultPayload::MountDiff(report),
                        Ok(Err(err)) => DataRpcResultPayload::Error {
                            status: err.http_status(),
                            message: err.to_string(),
                        },
                        Err(err) => DataRpcResultPayload::Error {
                            status: 500,
                            message: format!("mount diff task panicked: {err}"),
                        },
                    }
                }
                None => DataRpcResultPayload::Error {
                    status: 501,
                    message: "host VFS manager is not initialized on this node".to_owned(),
                },
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::MountRollback { mount_name } => {
            let result = match ctx.vfs_manager.clone() {
                Some(mgr) => {
                    let sb = dispatch.sandbox.clone();
                    match tokio::task::spawn_blocking(move || mgr.rollback_mount(&sb, &mount_name))
                        .await
                    {
                        Ok(Ok(report)) => DataRpcResultPayload::MountRollback(report),
                        Ok(Err(err)) => DataRpcResultPayload::Error {
                            status: err.http_status(),
                            message: err.to_string(),
                        },
                        Err(err) => DataRpcResultPayload::Error {
                            status: 500,
                            message: format!("mount rollback task panicked: {err}"),
                        },
                    }
                }
                None => DataRpcResultPayload::Error {
                    status: 501,
                    message: "host VFS manager is not initialized on this node".to_owned(),
                },
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::MountInvalidate { mount_name, prefix } => {
            let result = match ctx.vfs_manager.clone() {
                Some(mgr) => {
                    let sb = dispatch.sandbox.clone();
                    match tokio::task::spawn_blocking(move || {
                        mgr.invalidate_mount(&sb, &mount_name, prefix.as_deref())
                    })
                    .await
                    {
                        Ok(Ok(report)) => DataRpcResultPayload::MountInvalidate(report),
                        Ok(Err(err)) => DataRpcResultPayload::Error {
                            status: err.http_status(),
                            message: err.to_string(),
                        },
                        Err(err) => DataRpcResultPayload::Error {
                            status: 500,
                            message: format!("mount invalidate task panicked: {err}"),
                        },
                    }
                }
                None => DataRpcResultPayload::Error {
                    status: 501,
                    message: "host VFS manager is not initialized on this node".to_owned(),
                },
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::MountAttach { mount, fence_token } => {
            let result = match ctx.vfs_manager.clone() {
                Some(mgr) => {
                    let sb = dispatch.sandbox.clone();
                    let tenant = dispatch.tenant.clone();
                    let mount_name = mount.name.clone();
                    let mount_path = mount.mount_path.clone();
                    match tokio::task::spawn_blocking(move || {
                        mgr.attach_mount_spec(
                            &sb,
                            &tenant,
                            fence_token,
                            &mount,
                            &HashMap::new(),
                            false,
                        )
                    })
                    .await
                    {
                        Ok(Ok(_)) => DataRpcResultPayload::MountAttach {
                            mount_name,
                            mount_path,
                        },
                        Ok(Err(err)) => DataRpcResultPayload::Error {
                            status: err.http_status(),
                            message: err.to_string(),
                        },
                        Err(err) => DataRpcResultPayload::Error {
                            status: 500,
                            message: format!("mount attach task panicked: {err}"),
                        },
                    }
                }
                None => DataRpcResultPayload::Error {
                    status: 501,
                    message: "host VFS manager is not initialized on this node".to_owned(),
                },
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::MountDetach {
            mount_name,
            fence_token,
        } => {
            let result = match ctx.vfs_manager.clone() {
                Some(mgr) => {
                    let sb = dispatch.sandbox.clone();
                    let name_out = mount_name.clone();
                    match tokio::task::spawn_blocking(move || {
                        mgr.detach_mount(&sb, &mount_name, fence_token)
                    })
                    .await
                    {
                        Ok(Ok(())) => DataRpcResultPayload::MountDetach {
                            mount_name: name_out,
                        },
                        Ok(Err(err)) => DataRpcResultPayload::Error {
                            status: err.http_status(),
                            message: err.to_string(),
                        },
                        Err(err) => DataRpcResultPayload::Error {
                            status: 500,
                            message: format!("mount detach task panicked: {err}"),
                        },
                    }
                }
                None => DataRpcResultPayload::Error {
                    status: 501,
                    message: "host VFS manager is not initialized on this node".to_owned(),
                },
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::UpdateEgressProxy {
            network,
            drain_active,
            fence_token,
        } => {
            let result = if let Err(message) =
                check_data_rpc_fence_not_stale(&ctx.active_fences, &dispatch.sandbox, fence_token)
            {
                DataRpcResultPayload::Error {
                    status: 409,
                    message,
                }
            } else {
                let shard = Arc::clone(
                    &ctx.shards[worker_shard_index(&dispatch.sandbox, ctx.shards.len())],
                );
                let update_res = {
                    let mut guard = shard.lock().await;
                    SandboxId::new(dispatch.sandbox.clone())
                        .map_err(|e| (400_u16, e.to_string()))
                        .and_then(|id| {
                            guard
                                .agent_mut()
                                .runtime_mut()
                                .update_egress_proxy_policy(&id, &network, drain_active)
                                .map_err(|e| {
                                    let msg = e.to_string();
                                    let status = if msg.contains("not found") {
                                        404
                                    } else if msg.contains("no active host-side egress proxy") {
                                        409
                                    } else {
                                        400
                                    };
                                    (status, msg)
                                })
                        })
                };
                match update_res {
                    Ok((upstream_route_id, upstream_proxy_host)) => {
                        DataRpcResultPayload::EgressProxyUpdated {
                            upstream_route_id,
                            upstream_proxy_host,
                            drained_active: drain_active,
                        }
                    }
                    Err((status, message)) => DataRpcResultPayload::Error { status, message },
                }
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        SandboxDataRpcKind::DistillIsolate {
            workdir,
            manifest_path,
            smoke_timeout_ms,
            require_live_smoke,
            max_bundle_bytes,
            max_assets_bytes,
            fence_token,
        } => {
            let result = if let Err(message) =
                check_data_rpc_fence_not_stale(&ctx.active_fences, &dispatch.sandbox, fence_token)
            {
                DataRpcResultPayload::Error {
                    status: 409,
                    message,
                }
            } else {
                let prep = if let (Some(entry), Some(storage)) = (
                    ctx.lookup_fast_handle(&dispatch.sandbox),
                    ctx.layer_store.clone(),
                ) {
                    Ok((entry.handle, storage))
                } else {
                    let shard = Arc::clone(
                        &ctx.shards[worker_shard_index(&dispatch.sandbox, ctx.shards.len())],
                    );
                    let mut guard = shard.lock().await;
                    let storage = ctx
                        .layer_store
                        .clone()
                        .or_else(|| guard.agent().runtime().shared_storage());
                    SandboxId::new(dispatch.sandbox.clone())
                        .map_err(|e| (400_u16, e.to_string()))
                        .and_then(|id| {
                            let _ = guard
                                .agent_mut()
                                .runtime_mut()
                                .ensure_slot_resident(&id)
                                .map_err(|e| (404_u16, e.to_string()))?;
                            let handle = guard
                                .agent()
                                .runtime()
                                .concurrent_exec_handle(&id)
                                .map_err(|e| (404_u16, e.to_string()))?
                                .ok_or_else(|| {
                                    (
                                        501_u16,
                                        "active runtime backend does not support direct sandbox distillation RPCs"
                                            .to_owned(),
                                    )
                                })?;
                            if guard.agent().sandbox_state(&id) == Some(SandboxState::Running)
                                && handle.is_cacheable()
                            {
                                let isolation_class = guard
                                    .agent()
                                    .runtime()
                                    .backend_kind()
                                    .isolation_class()
                                    .as_str()
                                    .to_owned();
                                let egress_hosts =
                                    guard.agent().runtime().egress_hosts_reader(&id);
                                let hard_deadline_unix_ms = guard
                                    .agent()
                                    .status(&id)
                                    .and_then(|s| s.lease.hard_deadline_unix_ms);
                                ctx.cache_fast_handle(
                                    &dispatch.sandbox,
                                    FastSandboxHandleEntry {
                                        handle: handle.clone(),
                                        isolation_class,
                                        egress_hosts,
                                        hard_deadline_unix_ms,
                                    },
                                );
                            }
                            let storage = storage.ok_or_else(|| {
                                (
                                    501_u16,
                                    "node CAS LayerStore is not initialized for sandbox distillation"
                                        .to_owned(),
                                )
                            })?;
                            Ok((handle, storage))
                        })
                };
                match prep {
                    Ok((handle, storage)) => {
                        let req = crate::promote::DistillIsolateRequest {
                            workdir,
                            manifest_path,
                            smoke_timeout_ms,
                            require_live_smoke,
                            max_bundle_bytes,
                            max_assets_bytes,
                        };
                        match tokio::task::spawn_blocking(move || {
                            crate::promote::distill_isolate_from_handle(&handle, &storage, &req)
                        })
                        .await
                        {
                            Ok(Ok(artifact)) => {
                                DataRpcResultPayload::DistilledIsolate(Box::new(artifact))
                            }
                            Ok(Err((status, message))) => {
                                DataRpcResultPayload::Error { status, message }
                            }
                            Err(err) => DataRpcResultPayload::Error {
                                status: 500,
                                message: format!("distill isolate task panicked: {err}"),
                            },
                        }
                    }
                    Err((status, message)) => DataRpcResultPayload::Error { status, message },
                }
            };
            let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
            return;
        }
        _ => {}
    }
    // Serve direct FS RPCs (`FsRead`, `FsWrite`, `FsStat`, `FsList`) with 0 VM boot
    // when the target sandbox is currently registered in `Dormant` state (ADR-014 / RFC-0003).
    if matches!(
        dispatch.kind,
        SandboxDataRpcKind::FsRead { .. }
            | SandboxDataRpcKind::FsWrite { .. }
            | SandboxDataRpcKind::FsStat { .. }
            | SandboxDataRpcKind::FsList { .. }
    ) && let Some(dormant_handler) = ctx.dormant_handler.as_ref()
        && let Ok(snap) = dormant_handler.status(&dispatch.sandbox)
        && snap.state == DormantLocalState::Dormant
    {
        let handler = Arc::clone(dormant_handler);
        let sandbox_id = dispatch.sandbox.clone();
        let fence_token = snap.fence_token;
        let map_dormant_err = |err: crate::DormantHandlerError| {
            let status = match &err {
                crate::DormantHandlerError::NotFound(_) => 404,
                crate::DormantHandlerError::StaleFence { .. }
                | crate::DormantHandlerError::WakingInProgress(_)
                | crate::DormantHandlerError::NotDormant { .. }
                | crate::DormantHandlerError::WakeRequired { .. }
                | crate::DormantHandlerError::CasConflict { .. }
                | crate::DormantHandlerError::BackgroundProcessesActive(_)
                | crate::DormantHandlerError::PausedCannotDirectlyDormant(_)
                | crate::DormantHandlerError::InvalidTransition { .. } => 409,
                crate::DormantHandlerError::Fs(_) | crate::DormantHandlerError::Storage(_) => 400,
            };
            DataRpcResultPayload::Error {
                status,
                message: err.to_string(),
            }
        };
        let result = match dispatch.kind {
            SandboxDataRpcKind::FsRead { path, max_bytes } => {
                match tokio::task::spawn_blocking(move || {
                    handler.read_file(&sandbox_id, fence_token, &path, max_bytes)
                })
                .await
                {
                    Ok(Ok(file)) => DataRpcResultPayload::FsRead {
                        data: file.data,
                        truncated: file.truncated,
                    },
                    Ok(Err(error)) => map_dormant_err(error),
                    Err(error) => DataRpcResultPayload::Error {
                        status: 500,
                        message: format!("dormant fs read task panicked: {error}"),
                    },
                }
            }
            SandboxDataRpcKind::FsWrite {
                path,
                mode,
                create_parents,
            } => match ctx
                .transport
                .take_data_rpc_upload_body(rpc_id.clone())
                .await
            {
                Ok(data) => match tokio::task::spawn_blocking(move || {
                    handler.write_file(&sandbox_id, fence_token, &path, &data, mode, create_parents)
                })
                .await
                {
                    Ok(Ok(bytes)) => DataRpcResultPayload::FsWritten { bytes },
                    Ok(Err(error)) => map_dormant_err(error),
                    Err(error) => DataRpcResultPayload::Error {
                        status: 500,
                        message: format!("dormant fs write task panicked: {error}"),
                    },
                },
                Err(error) => DataRpcResultPayload::Error {
                    status: 400,
                    message: format!("failed to fetch dormant fs write body: {error}"),
                },
            },
            SandboxDataRpcKind::FsStat { path } => match tokio::task::spawn_blocking(move || {
                handler.stat_path(&sandbox_id, fence_token, &path)
            })
            .await
            {
                Ok(Ok(stat)) => DataRpcResultPayload::FsStat {
                    exists: stat.exists,
                    is_dir: stat.is_dir,
                    is_file: stat.is_file,
                    size_bytes: stat.size_bytes,
                    mode: stat.mode,
                },
                Ok(Err(error)) => map_dormant_err(error),
                Err(error) => DataRpcResultPayload::Error {
                    status: 500,
                    message: format!("dormant fs stat task panicked: {error}"),
                },
            },
            SandboxDataRpcKind::FsList { path } => match tokio::task::spawn_blocking(move || {
                handler.list_dir(&sandbox_id, fence_token, &path)
            })
            .await
            {
                Ok(Ok(entries)) => DataRpcResultPayload::FsList { entries },
                Ok(Err(error)) => map_dormant_err(error),
                Err(error) => DataRpcResultPayload::Error {
                    status: 500,
                    message: format!("dormant fs list task panicked: {error}"),
                },
            },
            _ => unreachable!("guarded by matches! above"),
        };
        let _ = ctx.transport.complete_data_rpc(rpc_id, result).await;
        return;
    }

    let handle_res = ctx.resolve_concurrent_handle(&dispatch.sandbox).await;

    let (handle, from_cache) = match handle_res {
        Ok(Some(resolved)) => resolved,
        Ok(None) => {
            let _ = ctx
                .transport
                .complete_data_rpc(
                    rpc_id,
                    DataRpcResultPayload::Error {
                        status: 501,
                        message:
                            "active runtime backend does not support direct binary fs/archive RPCs"
                                .to_owned(),
                    },
                )
                .await;
            return;
        }
        Err(error) => {
            let _ = ctx
                .transport
                .complete_data_rpc(
                    rpc_id,
                    DataRpcResultPayload::Error {
                        status: 404,
                        message: error,
                    },
                )
                .await;
            return;
        }
    };

    let map_data_err = |error: crate::ManagedRuntimeError| {
        if from_cache && is_stale_fast_handle_error(&error) {
            ctx.evict_fast_handle(&dispatch.sandbox);
        }
        DataRpcResultPayload::Error {
            status: 400,
            message: error.to_string(),
        }
    };

    let result = match dispatch.kind {
        SandboxDataRpcKind::FsRead { path, max_bytes } => {
            match tokio::task::spawn_blocking(move || handle.read_file(&path, max_bytes)).await {
                Ok(Ok(file)) => DataRpcResultPayload::FsRead {
                    data: file.data,
                    truncated: file.truncated,
                },
                Ok(Err(error)) => map_data_err(error),
                Err(error) => DataRpcResultPayload::Error {
                    status: 500,
                    message: format!("fs read task panicked: {error}"),
                },
            }
        }
        SandboxDataRpcKind::FsWrite {
            path,
            mode,
            create_parents,
        } => match ctx
            .transport
            .take_data_rpc_upload_body(rpc_id.clone())
            .await
        {
            Ok(data) => {
                match tokio::task::spawn_blocking(move || {
                    handle.write_file(&path, data, mode, create_parents)
                })
                .await
                {
                    Ok(Ok(bytes)) => DataRpcResultPayload::FsWritten { bytes },
                    Ok(Err(error)) => map_data_err(error),
                    Err(error) => DataRpcResultPayload::Error {
                        status: 500,
                        message: format!("fs write task panicked: {error}"),
                    },
                }
            }
            Err(error) => DataRpcResultPayload::Error {
                status: 400,
                message: format!("failed to fetch fs write body: {error}"),
            },
        },
        SandboxDataRpcKind::FsStat { path } => {
            match tokio::task::spawn_blocking(move || handle.stat_path(&path)).await {
                Ok(Ok(stat)) => DataRpcResultPayload::FsStat {
                    exists: stat.exists,
                    is_dir: stat.is_dir,
                    is_file: stat.is_file,
                    size_bytes: stat.size_bytes,
                    mode: stat.mode,
                },
                Ok(Err(error)) => map_data_err(error),
                Err(error) => DataRpcResultPayload::Error {
                    status: 500,
                    message: format!("fs stat task panicked: {error}"),
                },
            }
        }
        SandboxDataRpcKind::FsList { path } => {
            match tokio::task::spawn_blocking(move || handle.list_dir(&path)).await {
                Ok(Ok(entries)) => DataRpcResultPayload::FsList { entries },
                Ok(Err(error)) => map_data_err(error),
                Err(error) => DataRpcResultPayload::Error {
                    status: 500,
                    message: format!("fs list task panicked: {error}"),
                },
            }
        }
        SandboxDataRpcKind::ArchiveDownload { path, max_bytes } => {
            let (chunk_tx, mut chunk_rx) = mpsc::channel::<Vec<u8>>(32);
            let fwd_transport = ctx.transport.clone();
            let fwd_rpc_id = rpc_id.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(chunk) = chunk_rx.recv().await {
                    if fwd_transport
                        .post_data_rpc_chunk(fwd_rpc_id.clone(), chunk)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let dl_res = tokio::task::spawn_blocking(move || {
                let mut cb = |chunk: &[u8]| -> io::Result<()> {
                    chunk_tx.blocking_send(chunk.to_vec()).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "archive receiver closed")
                    })
                };
                handle.archive_download(&path, max_bytes, &mut cb)
            })
            .await;
            let _ = forwarder.await;
            match dl_res {
                Ok(Ok(stats)) => DataRpcResultPayload::ArchiveFinished {
                    total_bytes: stats.total_bytes,
                    entries: stats.entries,
                },
                Ok(Err(error)) => map_data_err(error),
                Err(error) => DataRpcResultPayload::Error {
                    status: 500,
                    message: format!("archive download task panicked: {error}"),
                },
            }
        }
        SandboxDataRpcKind::ArchiveUpload {
            dest_dir,
            create_parents,
            max_bytes,
        } => match ctx
            .transport
            .take_data_rpc_upload_body(rpc_id.clone())
            .await
        {
            Ok(body) => {
                match tokio::task::spawn_blocking(move || {
                    let mut cursor = io::Cursor::new(body);
                    handle.archive_upload(&dest_dir, create_parents, max_bytes, &mut cursor)
                })
                .await
                {
                    Ok(Ok(stats)) => DataRpcResultPayload::ArchiveFinished {
                        total_bytes: stats.total_bytes,
                        entries: stats.entries,
                    },
                    Ok(Err(error)) => map_data_err(error),
                    Err(error) => DataRpcResultPayload::Error {
                        status: 500,
                        message: format!("archive upload task panicked: {error}"),
                    },
                }
            }
            Err(error) => DataRpcResultPayload::Error {
                status: 400,
                message: format!("failed to fetch archive upload body: {error}"),
            },
        },
        SandboxDataRpcKind::Exec { .. }
        | SandboxDataRpcKind::MountFlush { .. }
        | SandboxDataRpcKind::MountDiff { .. }
        | SandboxDataRpcKind::MountRollback { .. }
        | SandboxDataRpcKind::MountInvalidate { .. }
        | SandboxDataRpcKind::MountAttach { .. }
        | SandboxDataRpcKind::MountDetach { .. }
        | SandboxDataRpcKind::UpdateEgressProxy { .. }
        | SandboxDataRpcKind::DistillIsolate { .. } => unreachable!("handled above"),
    };

    if let Err(error) = ctx.transport.complete_data_rpc(rpc_id, result).await {
        tracing::warn!(
            component = ctx.log_prefix,
            error = %error,
            "worker data RPC completion delivery failed"
        );
    }
}

async fn execute_checkpoint_delete_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    delete: NodeCheckpointDeleteDispatch,
    op_id: String,
) {
    if delete
        .target_node_id
        .as_deref()
        .is_some_and(|target| target != ctx.node_id)
    {
        if let Ok(mut guard) = ctx.in_flight.lock() {
            guard.remove(&op_id);
        }
        ctx.op_done_notify.notify_one();
        return;
    }
    let shard_idx = worker_shard_index(&delete.source_sandbox, ctx.shards.len());
    let shard = Arc::clone(&ctx.shards[shard_idx]);
    let source_sandbox = delete.source_sandbox.clone();
    let checkpoint_id = delete.checkpoint_id.clone();
    let local_only = delete.local_only;
    let node_id = ctx.node_id.clone();

    let delete_res = match ctx.lifecycle_sem.clone().acquire_owned().await {
        Ok(_permit) => tokio::task::spawn_blocking(move || {
            let mut guard = shard.blocking_lock();
            if local_only {
                // Destroy the matching paused sandbox BEFORE removing the local
                // checkpoint so `NodeAgent::destroy` succeeds on runtimes whose
                // `remove_checkpoint_local_only` also drops paused sandbox state.
                if let Ok(sb_id) = SandboxId::new(source_sandbox.clone())
                    && guard.agent().status(&sb_id).is_some_and(|st| {
                        should_destroy_paused_sandbox_for_local_checkpoint_delete(
                            local_only,
                            st.state == SandboxState::Paused,
                            st.checkpoint.as_ref().map(|cp| cp.id.as_str()),
                            &checkpoint_id,
                        )
                    })
                {
                    let _ = guard.agent_mut().destroy(&sb_id);
                }
                guard
                    .agent
                    .runtime_mut()
                    .remove_checkpoint_local_only(&source_sandbox, &checkpoint_id)
            } else {
                guard
                    .agent
                    .runtime_mut()
                    .remove_checkpoint(&source_sandbox, &checkpoint_id)
            }
        })
        .await
        .map_err(|e| format!("checkpoint delete task panicked: {e}"))
        .and_then(|res| res.map_err(|e| e.to_string())),
        Err(_) => Err("worker shutdown while awaiting checkpoint delete permit".to_owned()),
    };

    if !local_only {
        let at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let event = match delete_res {
            Ok(report) => CheckpointDeleteEvent {
                tenant: delete.tenant,
                source_sandbox: delete.source_sandbox,
                checkpoint_id: delete.checkpoint_id,
                node_id,
                deleted: true,
                gc_deleted_blobs: report.map(|r| r.deleted_blobs),
                error: None,
                at_unix_ms,
            },
            Err(error) => CheckpointDeleteEvent {
                tenant: delete.tenant,
                source_sandbox: delete.source_sandbox,
                checkpoint_id: delete.checkpoint_id,
                node_id,
                deleted: false,
                gc_deleted_blobs: None,
                error: Some(error),
                at_unix_ms,
            },
        };
        if let Err(err) = ctx.transport.post_checkpoint_delete_event(event).await {
            tracing::warn!(
                component = ctx.log_prefix,
                op_id = %op_id,
                error = %err,
                "failed to report checkpoint delete event"
            );
        }
    } else if let Err(err) = delete_res {
        tracing::warn!(
            component = ctx.log_prefix,
            op_id = %op_id,
            error = %err,
            "local-only peer migration pin cleanup failed"
        );
    }
    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.cache_scan_dirty.store(true, Ordering::Release);
    ctx.op_done_notify.notify_one();
}

#[allow(clippy::too_many_lines)]
async fn execute_template_build_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    build: NodeTemplateBuildDispatch,
    op_id: String,
) {
    let shard_idx = worker_shard_index(&build.template_id, ctx.shards.len());
    let shard = Arc::clone(&ctx.shards[shard_idx]);
    let tenant = build.tenant.clone();
    let template_id = build.template_id.clone();
    let version = build.version;
    let build_id = build.build_id.clone();
    let build_epoch = (build.build_epoch > 0).then_some(build.build_epoch);
    let spec = build.spec.clone();
    let parent = build.parent.clone();
    let node_id = ctx.node_id.clone();

    let started_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let _ = ctx
        .transport
        .post_template_event(TemplateBuildEvent {
            tenant: tenant.clone(),
            template_id: template_id.clone(),
            version,
            build_id: build_id.clone(),
            build_epoch,
            phase: None,
            node_id: node_id.clone(),
            status: TemplateStatus::Building,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: std::collections::BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: vec![format!("worker {node_id} started template build")],
            error: None,
            at_unix_ms: started_ms,
        })
        .await;

    // Issue #288: Download any uploaded `blob://<sha256>` `--copy` files from
    // the control plane to a temporary worker directory before starting the build.
    let mut needed_blobs: Vec<String> = Vec::new();
    for step in &spec.steps {
        if let mabox_control::TemplateBuildStep::Copy {
            content_blob_ref: Some(blob_ref),
            ..
        } = step
            && let Some(sha) = blob_ref.strip_prefix("blob://")
            && !needed_blobs.iter().any(|s| s == sha)
        {
            needed_blobs.push(sha.to_owned());
        }
    }
    let staged_blob_guard: Result<
        Option<crate::template_builder::StagedTemplateBlobGuard>,
        String,
    > = if needed_blobs.is_empty() {
        Ok(None)
    } else {
        let blob_stage_dir = std::env::temp_dir().join(format!(
            "mabox-worker-blobs-{}-{}",
            std::process::id(),
            crate::template_builder::sanitize_template_path_segment(&op_id)
        ));
        if let Err(err) = tokio::fs::create_dir_all(&blob_stage_dir).await {
            Err(format!("failed creating worker blob stage dir: {err}"))
        } else {
            let mut entries = Vec::with_capacity(needed_blobs.len());
            let mut dl_err = None;
            for sha in needed_blobs {
                let dest = blob_stage_dir.join(&sha);
                if let Err(err) = ctx
                    .transport
                    .download_template_blob(sha.clone(), dest.clone())
                    .await
                {
                    dl_err = Some(format!("failed downloading template blob {sha}: {err}"));
                    break;
                }
                entries.push((sha, dest));
            }
            if let Some(err) = dl_err {
                let _ = tokio::fs::remove_dir_all(&blob_stage_dir).await;
                Err(err)
            } else {
                Ok(Some(crate::template_builder::StagedTemplateBlobGuard::new(
                    entries,
                    Some(blob_stage_dir),
                )))
            }
        }
    };

    let build_res = match staged_blob_guard {
        Err(err) => Err(err),
        Ok(_blob_guard) => match ctx.lifecycle_sem.clone().acquire_owned().await {
            Ok(_permit) => tokio::task::spawn_blocking(move || {
                let mut guard = shard.blocking_lock();
                guard.agent.runtime_mut().build_template_with_parent(
                    &tenant,
                    &template_id,
                    version,
                    &spec,
                    parent.as_ref(),
                )
            })
            .await
            .map_err(|e| format!("template build task panicked: {e}"))
            .and_then(|res| res.map_err(|e| e.to_string())),
            Err(_) => Err("worker shutdown while awaiting template build permit".to_owned()),
        },
    };

    let at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let event = match build_res {
        Ok(outcome) => TemplateBuildEvent {
            tenant: build.tenant,
            template_id: build.template_id,
            version,
            build_id,
            build_epoch,
            phase: None,
            node_id,
            status: TemplateStatus::Ready,
            resolved_oci_digest: outcome.resolved_oci_digest,
            rootfs_digest: outcome.rootfs_digest,
            erofs_digest: outcome.erofs_digest,
            erofs_chunk_index_digest: outcome.erofs_chunk_index_digest,
            artifacts_by_format: outcome.artifacts_by_format,
            golden_snapshot: outcome.golden_snapshot,
            compat_class_id: outcome.compat_class_id,
            golden_vcpu_count: outcome.golden_vcpu_count,
            golden_memory_mib: outcome.golden_memory_mib,
            golden_tap_enabled: outcome.golden_tap_enabled,
            golden_gpu_compat: outcome.golden_gpu_compat,
            init_path: outcome.init_path,
            oci_metadata: Some(outcome.oci_metadata),
            cache_key: outcome.cache_key,
            logs: outcome.logs,
            error: None,
            at_unix_ms,
        },
        Err(error) => TemplateBuildEvent {
            tenant: build.tenant,
            template_id: build.template_id,
            version,
            build_id,
            build_epoch,
            phase: None,
            node_id,
            status: TemplateStatus::Failed,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: std::collections::BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: Some(error),
            at_unix_ms,
        },
    };
    if let Err(err) = ctx.transport.post_template_event(event).await {
        tracing::warn!(
            component = ctx.log_prefix,
            op_id = %op_id,
            error = %err,
            "failed to report template build event"
        );
    }
    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.cache_scan_dirty.store(true, Ordering::Release);
    ctx.op_done_notify.notify_one();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CloudRemoteOciMode {
    Disabled,
    ExplicitOciSchemeOnly,
    AnyRegistryRef,
}

fn cloud_remote_oci_mode(backend: crate::RuntimeBackendKind) -> CloudRemoteOciMode {
    match backend {
        crate::RuntimeBackendKind::Crun
        | crate::RuntimeBackendKind::GVisor
        | crate::RuntimeBackendKind::Isolate => CloudRemoteOciMode::AnyRegistryRef,
        crate::RuntimeBackendKind::Firecracker | crate::RuntimeBackendKind::CloudHypervisor => {
            CloudRemoteOciMode::ExplicitOciSchemeOnly
        }
        _ => CloudRemoteOciMode::Disabled,
    }
}

fn validate_apply_spec(
    request: &NodeApplyRequest,
    profiles: &ProfileCatalog,
    cloud_only: bool,
    cloud_artifact_rootfs: &str,
    allowed_rootfs_dirs: &[PathBuf],
    remote_oci_mode: CloudRemoteOciMode,
) -> Result<SandboxSpec, String> {
    let spec = request.spec.to_spec().map_err(|error| error.to_string())?;
    if !cloud_only {
        return Ok(spec);
    }
    let profile_rootfs = request
        .spec
        .policy
        .profile
        .as_deref()
        .and_then(|name| profiles.get(name))
        .and_then(|profile| profile.rootfs_ref.as_deref());
    let allowed_template_cas = request.spec.policy.template.is_some()
        && mabox_storage::parse_cas_ref(&spec.image_ref).is_some_and(|r| r.is_ok());
    let allowed_controlled_macos = matches!(
        spec.image_ref.trim().to_ascii_lowercase().as_str(),
        "macos" | "macos://default"
    );
    let allowed_rootfs_dir =
        mabox_control::is_path_in_allowed_rootfs_dirs(&spec.image_ref, allowed_rootfs_dirs);
    // For cloud OCI-capable nodes (`crun`, `gVisor`, `Isolate`), admit public
    // remote OCI registry references (`python:3.12-slim`, `ghcr.io/org/app:v1`);
    // for Firecracker microVM nodes, admit explicit `oci://<public-remote-ref>`
    // references (`oci://ubuntu:24.04`) while continuing to reject bare strings,
    // local host paths (`oci-layout:///...`, `/...`), plaintext `http://`, and
    // loopback/private/IMDS SSRF targets.
    let remote_oci_scheme_allowed = match remote_oci_mode {
        CloudRemoteOciMode::Disabled => false,
        CloudRemoteOciMode::ExplicitOciSchemeOnly => spec.image_ref.starts_with("oci://"),
        CloudRemoteOciMode::AnyRegistryRef => true,
    };
    let allowed_remote_oci = remote_oci_scheme_allowed
        && mabox_control::is_valid_cloud_remote_oci_image_ref(&spec.image_ref)
        && matches!(
            mabox_oci::OciSource::parse(&spec.image_ref),
            Ok(mabox_oci::OciSource::Registry(_))
        );
    if spec.image_ref == cloud_artifact_rootfs
        || profile_rootfs.is_some_and(|allowed| spec.image_ref == allowed)
        || allowed_template_cas
        || allowed_controlled_macos
        || allowed_rootfs_dir
        || allowed_remote_oci
    {
        return Ok(spec);
    }
    Err(format!(
        "cloud-only worker accepts only controlled artifact rootfs {cloud_artifact_rootfs}, an allowlisted profile/directory rootfs, or a Ready template CAS rootfs"
    ))
}

fn register_dispatch_peer_hints(
    hints: &mabox_storage::PeerHintDirectory,
    request: &NodeApplyRequest,
    profiles: &ProfileCatalog,
) {
    if request.peer_hints.is_empty() {
        return;
    }
    if let NodeCommandKind::Restore { checkpoint } = &request.command.kind {
        hints.register_checkpoint_peers(
            &checkpoint.source_sandbox,
            &checkpoint.checkpoint_id,
            &request.peer_hints,
        );
    }
    if let Some(golden) = &request.spec.policy.template_snapshot {
        hints.register_checkpoint_peers(
            &golden.source_sandbox,
            &golden.checkpoint_id,
            &request.peer_hints,
        );
    } else if let Some(profile_name) = request.spec.policy.profile.as_deref() {
        if let Some(golden) = profiles
            .get(profile_name)
            .and_then(|profile| profile.golden_snapshot.as_ref())
        {
            hints.register_checkpoint_peers(
                &golden.source_sandbox,
                &golden.checkpoint_id,
                &request.peer_hints,
            );
        }
    } else if request.spec.policy.template.is_none()
        && let Some(default_profile) = profiles.get("default")
        && let Some(golden) = &default_profile.golden_snapshot
        && request.spec.vcpu_count == default_profile.default_vcpu_count
        && request.spec.memory_mib == default_profile.default_memory_mib
    {
        hints.register_checkpoint_peers(
            &golden.source_sandbox,
            &golden.checkpoint_id,
            &request.peer_hints,
        );
    }
    if let Some(Ok(digest)) = mabox_storage::parse_cas_ref(&request.spec.image_ref) {
        hints.register_blob_peers(&digest, &request.peer_hints);
    }
    for cache in &request.spec.policy.resolved_package_caches {
        if let Some(Ok(digest)) = mabox_storage::parse_cas_ref(&cache.artifact_ref) {
            hints.register_blob_peers(&digest, &request.peer_hints);
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn execute_command_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    dispatch: NodeDispatch,
    op_id: String,
) {
    let _in_flight_sandbox_guard = InFlightSandboxGuard::enter(
        Arc::clone(&ctx.in_flight_sandboxes),
        dispatch.request.command.sandbox.clone(),
    );
    let started_at_unix_ms = unix_now_ms();
    let command = dispatch.request.command.clone();
    let spec_template_digest = extract_template_digest_from_apply(&dispatch.request);
    let spec_harness_digest = dispatch
        .request
        .spec
        .policy
        .resolved_harness
        .as_ref()
        .map(|h| h.artifact_ref.clone());
    let command_input_checkpoint_id = match &command.kind {
        NodeCommandKind::Restore { checkpoint } => Some(checkpoint.checkpoint_id.clone()),
        _ => None,
    };
    if let Some(hints) = &ctx.peer_hints {
        register_dispatch_peer_hints(hints, &dispatch.request, &ctx.profiles);
    }
    let tenant = dispatch.tenant.clone();
    let sandbox_name = command.sandbox.clone();
    record_sandbox_tenant(
        &ctx.sandbox_tenants,
        &ctx.active_fences,
        &sandbox_name,
        &tenant,
    );
    let is_start = matches!(command.kind, NodeCommandKind::Start);
    let is_live_disk_snapshot = matches!(command.kind, NodeCommandKind::LiveDiskSnapshot { .. });
    let required_compat_class = dispatch.request.spec.policy.required_compat_class.clone();
    let profile_ephemeral = dispatch
        .request
        .spec
        .policy
        .profile
        .as_deref()
        .and_then(|name| ctx.profiles.get(name))
        .is_some_and(|profile| profile.default_ephemeral);
    let policy_local_only = dispatch.request.local_only_checkpoint
        || dispatch.request.spec.policy.is_local_only_checkpoints()
        || profile_ephemeral;
    let sandbox_checkpoint_on_shutdown = !dispatch.request.spec.policy.ephemeral
        && !profile_ephemeral
        && dispatch.request.spec.policy.disruption
            != mabox_control::DisruptionPolicy::DestroyOnShutdown;
    let shape = (
        dispatch.request.spec.vcpu_count,
        dispatch.request.spec.memory_mib,
    );

    let shard = Arc::clone(&ctx.shards[worker_shard_index(&sandbox_name, ctx.shards.len())]);
    let permit = ctx.lifecycle_sem.clone().acquire_owned().await.ok();
    if !is_live_disk_snapshot {
        ctx.evict_fast_handle(&sandbox_name);
    }
    let owned_guard = shard.lock_owned().await;
    let profiles = ctx.profiles.clone();
    let cloud_only = ctx.cloud_only;
    let cloud_rootfs = ctx.cloud_artifact_rootfs.clone();
    let allowed_rootfs_dirs = ctx.allowed_rootfs_dirs.clone();
    let ingress_registry = ctx.ingress_registry.clone();
    let dormant_handler = ctx.dormant_handler.clone();
    let layer_store_for_dormant = ctx.layer_store.clone();
    let vfs_manager = ctx.vfs_manager.clone();
    let private_mesh = ctx.private_mesh.clone();
    let dormant_start_ops = Arc::clone(&ctx.dormant_start_ops);
    let active_fences_for_task = Arc::clone(&ctx.active_fences);
    let fast_handles_for_task = Arc::clone(&ctx.fast_handles);
    let tenant_for_dormant = tenant.clone();
    let tenant_for_fence = tenant.clone();
    let compat_for_fence = required_compat_class;

    let lifecycle_out =
        tokio::task::spawn_blocking(move || {
            let mut node = owned_guard;
            let sandbox_key = dispatch.request.command.sandbox.clone();
            if !is_live_disk_snapshot {
                fast_handles_for_task.pin().remove(&sandbox_key);
            }
            let fence_token = dispatch.request.command.fence_token;
            let backend_isolation_class = node
                .agent()
                .runtime()
                .backend_kind()
                .isolation_class()
                .as_str()
                .to_owned();
            let pre_egress_hosts = SandboxId::new(sandbox_key.clone())
                .ok()
                .map_or_else(Vec::new, |id| {
                    node.agent().runtime().observed_egress_hosts(&id)
                });

        let result = (|| {
            // ADR-014 §4: Lazy-compute `Start` materializes zero-compute `Dormant`
            // rootfs storage without booting a VM/container and registers
            // `DormantLocal` on `MaboxMux (port 0)`.
            let dormant_snap = dormant_handler
                .as_ref()
                .and_then(|h| h.status(&sandbox_key).ok());
            let currently_dormant = dormant_snap
                .as_ref()
                .is_some_and(|snap| snap.state == DormantLocalState::Dormant);
            let currently_waking = dormant_snap
                .as_ref()
                .is_some_and(|snap| snap.state == DormantLocalState::Waking);
            let is_replayed_dormant_start = currently_dormant
                && matches!(dispatch.request.command.kind, NodeCommandKind::Start)
                && dormant_start_ops.lock().is_ok_and(|map| {
                    map.get(&sandbox_key)
                        .is_some_and(|id| id == &dispatch.request.command.operation_id)
                });
            if is_replayed_dormant_start {
                return (
                    NodeEvent {
                        operation_id: dispatch.request.command.operation_id.clone(),
                        sandbox: sandbox_key.clone(),
                        observed: SandboxStateWire::Dormant,
                        generation: dispatch.request.command.generation,
                        fence_token,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    SandboxTelemetrySnapshot::default(),
                    false,
                    false,
                    None,
                );
            }
            if currently_dormant
                && matches!(dispatch.request.command.kind, NodeCommandKind::Destroy)
            {
                if let Some(handler) = &dormant_handler {
                    handler.unregister(&sandbox_key);
                }
                if let Some(vfs) = &vfs_manager {
                    vfs.teardown_sandbox(&sandbox_key, Some(fence_token));
                }
                if let Ok(mut map) = dormant_start_ops.lock() {
                    map.remove(&sandbox_key);
                }
                if let Some(registry) = &ingress_registry {
                    registry.unregister(&sandbox_key);
                }
                if let Some(mesh) = &private_mesh {
                    mesh.on_sandbox_stopped_immediate(&sandbox_key);
                }
                let dormant_dir = node
                    .agent()
                    .runtime()
                    .storage_root()
                    .unwrap_or_else(std::env::temp_dir)
                    .join("dormant")
                    .join(&sandbox_key);
                let _ = fs::remove_dir_all(&dormant_dir);
                return (
                    NodeEvent {
                        operation_id: dispatch.request.command.operation_id.clone(),
                        sandbox: sandbox_key.clone(),
                        observed: SandboxStateWire::Stopped,
                        generation: dispatch.request.command.generation,
                        fence_token,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    SandboxTelemetrySnapshot::default(),
                    false,
                    false,
                    None,
                );
            }
            if currently_waking
                && matches!(
                    dispatch.request.command.kind,
                    NodeCommandKind::Start | NodeCommandKind::Resume
                )
            {
                return (
                    failed_event_with_state(
                        &dispatch.request.command,
                        SandboxStateWire::Dormant,
                        "dormant sandbox wake already in progress".to_owned(),
                    ),
                    SandboxTelemetrySnapshot::default(),
                    false,
                    false,
                    None,
                );
            }
            if matches!(dispatch.request.command.kind, NodeCommandKind::Start)
                && dispatch.request.spec.policy.lazy_compute
                && !currently_dormant
                && let Some(handler) = &dormant_handler
            {
                let remote_oci_mode = cloud_remote_oci_mode(node.agent().runtime().backend_kind());
                let event = match validate_apply_spec(
                    &dispatch.request,
                    &profiles,
                    cloud_only,
                    &cloud_rootfs,
                    &allowed_rootfs_dirs,
                    remote_oci_mode,
                ) {
                    Ok(spec) => {
                        let base_dir = node
                            .agent()
                            .runtime()
                            .storage_root()
                            .unwrap_or_else(std::env::temp_dir)
                            .join("dormant")
                            .join(&sandbox_key);
                        let upper_dir = base_dir.join("upper");
                        let fork_source = dispatch
                            .request
                            .spec
                            .policy
                            .labels
                            .get(mabox_control::DORMANT_FORK_SOURCE_LABEL)
                            .map(String::as_str);
                        let fork_source_fence = dispatch
                            .request
                            .spec
                            .policy
                            .labels
                            .get(mabox_control::DORMANT_FORK_SOURCE_FENCE_LABEL)
                            .and_then(|v| v.parse::<u64>().ok());
                        let fork_upper_digest = dispatch
                            .request
                            .spec
                            .policy
                            .labels
                            .get(mabox_control::DORMANT_FORK_UPPER_DIGEST_LABEL)
                            .map(String::as_str);

                        let setup_res: Result<(), mabox_storage::DormantFsError> =
                            if let Some(src_sb) = fork_source {
                                match handler.fork_dormant(
                                    src_sb,
                                    fork_source_fence,
                                    sandbox_key.clone(),
                                    tenant_for_dormant.clone(),
                                    fence_token,
                                    &upper_dir,
                                ) {
                                    Ok(_) => Ok(()),
                                    Err(crate::DormantHandlerError::NotFound(_))
                                        if fork_upper_digest.is_some() =>
                                    {
                                        // Cross-node fallback when source dormant upper was flushed to CAS.
                                        let image_path = PathBuf::from(&spec.image_ref);
                                        let backing = if image_path.is_file() {
                                            DormantRootfsBacking::Ext4Image(image_path)
                                        } else if image_path.is_dir() {
                                            DormantRootfsBacking::Directory(image_path)
                                        } else {
                                            let lower_dir = base_dir.join("lower");
                                            let _ = fs::create_dir_all(&lower_dir);
                                            DormantRootfsBacking::Directory(lower_dir)
                                        };
                                        DormantRootfsStore::open(backing, &upper_dir)
                                            .and_then(|store| {
                                                handler
                                                    .register_dormant(
                                                        sandbox_key.clone(),
                                                        tenant_for_dormant.clone(),
                                                        fence_token,
                                                        store,
                                                    )
                                                    .map_err(|err| {
                                                        mabox_storage::DormantFsError::Io(
                                                            io::Error::other(err.to_string()),
                                                        )
                                                    })?;
                                                if let (Some(digest_str), Some(ls)) = (
                                                    fork_upper_digest,
                                                    layer_store_for_dormant.as_ref(),
                                                ) {
                                                    let digest = mabox_storage::Digest::parse(
                                                        digest_str,
                                                    )
                                                    .map_err(|err| {
                                                        mabox_storage::DormantFsError::InvalidPath(
                                                            err.to_string(),
                                                        )
                                                    })?;
                                                    handler
                                                        .hydrate_upper_from_cas(
                                                            &sandbox_key,
                                                            ls,
                                                            &digest,
                                                        )
                                                        .map_err(|err| {
                                                            mabox_storage::DormantFsError::Io(
                                                                io::Error::other(err.to_string()),
                                                            )
                                                        })?;
                                                }
                                                Ok(())
                                            })
                                    }
                                    Err(err) => Err(mabox_storage::DormantFsError::Io(
                                        io::Error::other(err.to_string()),
                                    )),
                                }
                            } else {
                                let image_path = PathBuf::from(&spec.image_ref);
                                let backing = if image_path.is_file() {
                                    DormantRootfsBacking::Ext4Image(image_path)
                                } else if image_path.is_dir() {
                                    DormantRootfsBacking::Directory(image_path)
                                } else {
                                    let lower_dir = base_dir.join("lower");
                                    let _ = fs::create_dir_all(&lower_dir);
                                    DormantRootfsBacking::Directory(lower_dir)
                                };
                                DormantRootfsStore::open(backing, &upper_dir).and_then(|store| {
                                    handler
                                        .register_dormant(
                                            sandbox_key.clone(),
                                            tenant_for_dormant.clone(),
                                            fence_token,
                                            store,
                                        )
                                        .map_err(|err| {
                                            mabox_storage::DormantFsError::Io(io::Error::other(
                                                err.to_string(),
                                            ))
                                        })
                                })
                            };
                        match setup_res {
                            Ok(()) => {
                                if let Some(vfs) = &vfs_manager {
                                    let empty_secrets = HashMap::new();
                                    for mount in &dispatch.request.spec.policy.mounts {
                                        if matches!(
                                            mount.kind,
                                            MountKind::ObjectStore
                                                | MountKind::OciImage
                                                | MountKind::VirtualFs
                                        ) && let Err(err) = vfs.attach_mount_spec(
                                            &sandbox_key,
                                            &tenant_for_dormant,
                                            fence_token,
                                            mount,
                                            &empty_secrets,
                                            false,
                                        ) {
                                            vfs.teardown_sandbox(&sandbox_key, None);
                                            handler.unregister(&sandbox_key);
                                            return (
                                                failed_event(
                                                    &dispatch.request.command,
                                                    format!(
                                                        "dormant VFS mount {:?} failed: {err}",
                                                        mount.name
                                                    ),
                                                ),
                                                SandboxTelemetrySnapshot::default(),
                                                false,
                                                false,
                                                None,
                                            );
                                        }
                                    }
                                }
                                if let Ok(mut map) = dormant_start_ops.lock() {
                                    map.insert(
                                        sandbox_key.clone(),
                                        dispatch.request.command.operation_id.clone(),
                                    );
                                }
                                if let Some(registry) = &ingress_registry {
                                    registry.register(
                                        sandbox_key.clone(),
                                        SandboxIngressTarget::DormantLocal { fence_token },
                                    );
                                }
                                NodeEvent {
                                    operation_id: dispatch.request.command.operation_id.clone(),
                                    sandbox: sandbox_key.clone(),
                                    observed: SandboxStateWire::Dormant,
                                    generation: dispatch.request.command.generation,
                                    fence_token,
                                    checkpoint: None,
                                    error: None,
                                    attestation: None,
                                }
                            }
                            Err(err) => failed_event(
                                &dispatch.request.command,
                                format!("dormant rootfs setup failed: {err}"),
                            ),
                        }
                    }
                    Err(error) => failed_event(&dispatch.request.command, error),
                };
                return (
                    event,
                    SandboxTelemetrySnapshot::default(),
                    false,
                    false,
                    None,
                );
            }

            // ADR-014 §4: Acquire exclusive `Waking` barrier and capture the
            // `DormantWakePlan` when promoting a `Dormant` sandbox to `Running`
            // so pending `dormant_upper/` writes are flushed before `finish_wake`
            // clears them. Fail closed if `begin_wake` errors.
            let mut wake_plan: Option<DormantWakePlan> = None;
            if currently_dormant
                && matches!(
                    dispatch.request.command.kind,
                    NodeCommandKind::Start | NodeCommandKind::Resume
                )
                && let Some(handler) = &dormant_handler
            {
                let Some(snap) = dormant_snap.as_ref() else {
                    return (
                        failed_event_with_state(
                            &dispatch.request.command,
                            SandboxStateWire::Dormant,
                            "dormant sandbox disappeared before begin_wake".to_owned(),
                        ),
                        SandboxTelemetrySnapshot::default(),
                        false,
                        false,
                        None,
                    );
                };
                if fence_token < snap.fence_token {
                    return (
                        failed_event_with_state(
                            &dispatch.request.command,
                            SandboxStateWire::Dormant,
                            format!(
                                "stale fence for dormant wake: expected >= {}, got {fence_token}",
                                snap.fence_token
                            ),
                        ),
                        SandboxTelemetrySnapshot::default(),
                        false,
                        false,
                        None,
                    );
                }
                match handler.begin_wake(&sandbox_key, snap.fence_token) {
                    Ok(plan) => {
                        wake_plan = Some(plan);
                    }
                    Err(err) => {
                        return (
                            failed_event_with_state(
                                &dispatch.request.command,
                                SandboxStateWire::Dormant,
                                format!("dormant begin_wake failed: {err}"),
                            ),
                            SandboxTelemetrySnapshot::default(),
                                false,
                            false,
                            None,
                        );
                    }
                }
            }

            let remote_oci_mode = cloud_remote_oci_mode(node.agent().runtime().backend_kind());
            let mut event = match validate_apply_spec(
                &dispatch.request,
                &profiles,
                cloud_only,
                &cloud_rootfs,
                &allowed_rootfs_dirs,
                remote_oci_mode,
            ) {
                Ok(spec) => {
                    let mut effective_policy = dispatch.request.spec.policy.clone();
                    if !dispatch.tenant.trim().is_empty() {
                        // Authoritatively stamp the control-plane authenticated tenant onto the
                        // runtime policy so L1 `CrunRuntime` single-tenant scope enforcement and
                        // L0 `Workerd` per-tenant OS process isolation cannot be spoofed or left
                        // unset by caller labels.
                        effective_policy
                            .labels
                            .insert("mabox.tenant".to_owned(), dispatch.tenant.clone());
                    }
                    effective_policy.labels.insert(
                        "mabox.generation".to_owned(),
                        dispatch.request.command.generation.to_string(),
                    );
                    effective_policy
                        .labels
                        .insert("mabox.fence_token".to_owned(), fence_token.to_string());
                    if wake_plan
                        .as_ref()
                        .is_some_and(|p| p.strategy == WakeStrategy::CleanColdBootPlusFlush)
                    {
                        effective_policy.template_snapshot = None;
                    }
                    // When promoting a zero-compute `Dormant` sandbox via `Resume`,
                    // the underlying runtime has not booted a guest/container yet, so
                    // execute `Start` to launch compute cleanly.
                    let mut effective_request = dispatch.request.clone();
                    if currently_dormant
                        && matches!(effective_request.command.kind, NodeCommandKind::Resume)
                    {
                        effective_request.command.kind = NodeCommandKind::Start;
                    }
                    // Flush BarrierSync VFS mounts BEFORE Pause/Snapshot and propagate
                    // any failure instead of silently discarding uncommitted writes.
                    let barrier_flush_err = if matches!(
                        dispatch.request.command.kind,
                        NodeCommandKind::Pause | NodeCommandKind::Snapshot { .. }
                    ) && let Some(vfs) = &vfs_manager
                    {
                        vfs.flush_all_barrier_mounts(&sandbox_key, fence_token)
                            .err()
                    } else {
                        None
                    };
                    if let Some(err) = barrier_flush_err {
                        tracing::warn!(
                            sandbox = %sandbox_key,
                            error = %err,
                            "auto-flush of BarrierSync VFS mounts failed before Pause"
                        );
                        let actual_observed = SandboxId::new(sandbox_key.clone())
                            .ok()
                            .and_then(|id| node.agent().sandbox_state(&id))
                            .map_or(SandboxStateWire::Failed, SandboxStateWire::from);
                        failed_event_with_state(
                            &dispatch.request.command,
                            actual_observed,
                            format!("failed to flush BarrierSync VFS mounts before Pause: {err}"),
                        )
                    } else {
                        match node.apply_request_with_policy(
                            &effective_request,
                            &spec,
                            &effective_policy,
                        ) {
                            Ok(event) => {
                                if let Ok(sb_id) = SandboxId::new(sandbox_key.clone()) {
                                    node.agent_mut()
                                        .runtime_mut()
                                        .update_sandbox_fence_metadata(
                                            &sb_id,
                                            event.generation,
                                            event.fence_token,
                                        );
                                }
                                event
                            }
                            Err(error) => {
                                // Preserve actual live runtime state when a transition fails
                                // recoverably (e.g., Pause snapshot failed & runtime resumed to
                                // Running, or Resume failed transiently while still Paused) so
                                // live VMs keep ingress registered and never leak as `Failed`.
                                let actual_observed = if wake_plan.is_some() {
                                    SandboxStateWire::Dormant
                                } else {
                                    SandboxId::new(dispatch.request.command.sandbox.clone())
                                        .ok()
                                        .and_then(|id| node.agent().sandbox_state(&id))
                                        .map_or(SandboxStateWire::Failed, SandboxStateWire::from)
                                };
                                failed_event_with_state(
                                    &dispatch.request.command,
                                    actual_observed,
                                    error.to_string(),
                                )
                            }
                        }
                    }
                }
                Err(error) => {
                    let actual_observed = if wake_plan.is_some() {
                        SandboxStateWire::Dormant
                    } else {
                        SandboxId::new(dispatch.request.command.sandbox.clone())
                            .ok()
                            .and_then(|id| node.agent().sandbox_state(&id))
                            .map_or(SandboxStateWire::Failed, SandboxStateWire::from)
                    };
                    failed_event_with_state(&dispatch.request.command, actual_observed, error)
                }
            };

            if let (Some(plan), Some(handler)) = (wake_plan, &dormant_handler) {
                if event.observed == SandboxStateWire::Running && event.error.is_none() {
                    let flush_result: Result<(), String> =
                        if plan.has_pending_changes || plan.pending_upper_tar.is_some() {
                            match SandboxId::new(sandbox_key.clone()) {
                                Ok(sb_id) => {
                                    if let Some(rootfs_dir) =
                                        node.agent().runtime().sandbox_rootfs_dir(&sb_id)
                                    {
                                        handler
                                            .flush_to_directory_during_wake(
                                                &sandbox_key,
                                                &rootfs_dir,
                                            )
                                            .map(|_| ())
                                            .map_err(|err| err.to_string())
                                    } else if let Some(tar_bytes) = plan.pending_upper_tar {
                                        node.agent()
                                            .runtime()
                                            .apply_dormant_upper_tar(&sb_id, tar_bytes)
                                            .map_err(|err| err.to_string())
                                    } else {
                                        Err(
                                            "dormant wake reported pending changes with empty upper tar"
                                                .to_owned(),
                                        )
                                    }
                                }
                                Err(err) => Err(err.to_string()),
                            }
                        } else {
                            Ok(())
                        };
                    match flush_result.and_then(|()| {
                        handler
                            .finish_wake(&sandbox_key, fence_token)
                            .map_err(|err| err.to_string())
                    }) {
                        Ok(()) => {
                            if let Ok(mut map) = dormant_start_ops.lock() {
                                map.remove(&sandbox_key);
                            }
                        }
                        Err(err) => {
                            if let Ok(sb_id) = SandboxId::new(sandbox_key.clone()) {
                                let _ = node.agent_mut().destroy(&sb_id);
                            }
                            node.invalidate_completed_op(&dispatch.request.command.operation_id);
                            let _ = handler.abort_wake(&sandbox_key);
                            event = failed_event_with_state(
                                &dispatch.request.command,
                                SandboxStateWire::Dormant,
                                format!("dormant upper flush failed during wake: {err}"),
                            );
                        }
                    }
                } else {
                    let _ = handler.abort_wake(&sandbox_key);
                    event.observed = SandboxStateWire::Dormant;
                }
            }

            // Advance VFS mount fences ONLY AFTER `NodeAgent` validated the fence
            // and transitioned the sandbox cleanly to `Running`.
            if matches!(
                dispatch.request.command.kind,
                NodeCommandKind::Start | NodeCommandKind::Resume | NodeCommandKind::Restore { .. }
            ) && event.error.is_none()
                && event.observed == SandboxStateWire::Running
                && let Some(vfs) = &vfs_manager
            {
                vfs.update_sandbox_fence(&sandbox_key, fence_token);
            }

            if matches!(dispatch.request.command.kind, NodeCommandKind::Destroy)
                && event.observed != SandboxStateWire::Running
            {
                if let Some(handler) = &dormant_handler {
                    handler.unregister(&sandbox_key);
                    if let Ok(mut map) = dormant_start_ops.lock() {
                        map.remove(&sandbox_key);
                    }
                }
                if let Some(vfs) = &vfs_manager {
                    vfs.teardown_sandbox(&sandbox_key, Some(fence_token));
                }
            }
            if let Some(registry) = &ingress_registry
                && let Ok(sandbox_id) = SandboxId::new(dispatch.request.command.sandbox.clone())
            {
                if event.observed == SandboxStateWire::Running {
                    if let Some(target) = node.agent().runtime().sandbox_ingress_target(&sandbox_id)
                    {
                        registry.register(dispatch.request.command.sandbox.clone(), target);
                    }
                } else if event.observed != SandboxStateWire::Dormant {
                    registry.unregister(&dispatch.request.command.sandbox);
                }
            }
            if let Some(mesh) = &private_mesh {
                if event.observed == SandboxStateWire::Running && event.error.is_none() {
                    if let Some(net_id) = dispatch
                        .request
                        .spec
                        .policy
                        .network
                        .private_network_id
                        .as_deref()
                    {
                        let dns_label = dispatch
                            .request
                            .spec
                            .policy
                            .network
                            .private_dns_name
                            .as_deref()
                            .unwrap_or(&sandbox_key);
                        let ingress_target = SandboxId::new(sandbox_key.clone())
                            .ok()
                            .and_then(|id| node.agent().runtime().sandbox_ingress_target(&id));
                        mesh.on_sandbox_running(
                            &tenant_for_fence,
                            net_id,
                            &sandbox_key,
                            dns_label,
                            event.generation,
                            event.fence_token,
                            ingress_target,
                        );
                    }
                } else if event.observed == SandboxStateWire::Paused && event.error.is_none() {
                    mesh.on_sandbox_paused_immediate(&sandbox_key);
                } else if event.observed == SandboxStateWire::Stopped && event.error.is_none() {
                    mesh.on_sandbox_stopped_immediate(&sandbox_key);
                }
            }
            let sandbox_id = SandboxId::new(dispatch.request.command.sandbox.clone()).ok();
            let telemetry = sandbox_id
                .as_ref()
                .and_then(|id| node.agent_mut().runtime_mut().take_last_telemetry(id))
                .unwrap_or_default();
            let checkpoint_upload_pending = sandbox_id.as_ref().is_some_and(|id| {
                node.agent_mut()
                    .runtime_mut()
                    .take_last_checkpoint_upload_pending(id)
            });
            let checkpoint_local_only = sandbox_id.as_ref().is_some_and(|id| {
                node.agent_mut()
                    .runtime_mut()
                    .take_last_checkpoint_local_only(id)
            });
            let restore_outcome = sandbox_id
                .as_ref()
                .and_then(|id| node.agent_mut().runtime_mut().take_last_restore_outcome(id));
            (
                event,
                telemetry,
                checkpoint_upload_pending,
                checkpoint_local_only,
                restore_outcome,
            )
        })();

        // Update `active_fences` BEFORE releasing the shard lock (`node`) so
        // concurrent lifecycle commands on the same sandbox can never reorder
        // fence updates, drop a live VM, or resurrect a stale fence.
        let consumed_cpu_usec = SandboxId::new(sandbox_key.clone())
            .ok()
            .and_then(|sb_id| node.agent_mut().runtime_mut().take_last_consumed_cpu_usec(&sb_id));
        let sandbox_mem_bytes = SandboxId::new(sandbox_key.clone())
            .ok()
            .and_then(|sb_id| node.agent().runtime().sandbox_memory_limit_bytes(&sb_id));
        let mut observed_egress_hosts = pre_egress_hosts;
        if let Ok(sb_id) = SandboxId::new(sandbox_key.clone()) {
            observed_egress_hosts.extend(node.agent().runtime().observed_egress_hosts(&sb_id));
        }
        observed_egress_hosts = normalize_egress_hosts(observed_egress_hosts);
        if let Ok(mut fences) = active_fences_for_task.lock() {
            update_active_fence(
                &mut fences,
                &sandbox_key,
                &result.0,
                &tenant_for_fence,
                compat_for_fence,
                sandbox_checkpoint_on_shutdown,
            );
        }
        if result.0.observed == SandboxStateWire::Running
            && result.0.error.is_none()
            && let Ok(sb_id) = SandboxId::new(sandbox_key.clone())
            && node.agent().sandbox_state(&sb_id) == Some(SandboxState::Running)
            && let Ok(Some(handle)) = node.agent().runtime().concurrent_exec_handle(&sb_id)
            && handle.is_cacheable()
        {
            let egress_hosts = node.agent().runtime().egress_hosts_reader(&sb_id);
            let hard_deadline_unix_ms = node
                .agent()
                .status(&sb_id)
                .and_then(|s| s.lease.hard_deadline_unix_ms);
            fast_handles_for_task.pin().insert(
                sandbox_key,
                FastSandboxHandleEntry {
                    handle,
                    isolation_class: backend_isolation_class.clone(),
                    egress_hosts,
                    hard_deadline_unix_ms,
                },
            );
        } else {
            fast_handles_for_task.pin().remove(&sandbox_key);
        }
        drop(node);
        (
            result,
            consumed_cpu_usec,
            sandbox_mem_bytes,
            observed_egress_hosts,
            backend_isolation_class,
        )
    })
    .await
    .unwrap_or_else(|err| {
        (
            (
                failed_event(&command, format!("worker task failed: {err}")),
                SandboxTelemetrySnapshot::default(),
                false,
                false,
                None,
            ),
            None,
            None,
            Vec::new(),
            String::new(),
        )
    });
    let (
        (mut event, telemetry, checkpoint_upload_pending, checkpoint_local_only, restore_outcome),
        consumed_cpu_usec,
        sandbox_mem_bytes,
        observed_egress_hosts,
        backend_isolation_class,
    ) = lifecycle_out;
    if matches!(command.kind, NodeCommandKind::Destroy) && event.error.is_none() {
        if let Ok(mut meta_map) = ctx.sandbox_attestation_meta.lock() {
            meta_map.remove(&sandbox_name);
        }
    } else {
        update_sandbox_attestation_meta(
            &ctx.sandbox_attestation_meta,
            &sandbox_name,
            &tenant,
            &backend_isolation_class,
            spec_template_digest.as_deref(),
            spec_harness_digest.as_deref(),
            command_input_checkpoint_id.as_deref(),
        );
    }
    publish_command_lifecycle_event(
        ctx.lifecycle_events.as_deref(),
        &command.kind,
        &event,
        &sandbox_name,
        &tenant,
        &backend_isolation_class,
        policy_local_only,
    );
    if event.error.is_none()
        && let Some(cp) = event.checkpoint.as_ref()
        && let Some(signer) = &ctx.attestation_signer
    {
        let meta = snapshot_sandbox_attestation_meta(
            &ctx,
            &sandbox_name,
            Some(&tenant),
            &backend_isolation_class,
        );
        let payload = ExecutionAttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            kind: AttestationKind::Checkpoint,
            tenant: meta.tenant,
            sandbox_id: sandbox_name.clone(),
            node_id: ctx.node_id.clone(),
            isolation_class: meta.isolation_class,
            template_digest: meta.template_digest,
            harness_digest: meta.harness_digest,
            input_checkpoint_id: meta.input_checkpoint_id,
            output_checkpoint_id: Some(cp.checkpoint_id.clone()),
            command_digest: None,
            exit_code: None,
            oom_killed: false,
            egress_hosts_observed: observed_egress_hosts,
            started_at_unix_ms,
            finished_at_unix_ms: unix_now_ms(),
        };
        if let Ok(signed) = signer.sign_payload(payload) {
            event.attestation = Some(signed);
        }
        update_sandbox_attestation_meta(
            &ctx.sandbox_attestation_meta,
            &sandbox_name,
            &tenant,
            &backend_isolation_class,
            None,
            None,
            Some(&cp.checkpoint_id),
        );
    }
    if event.observed == SandboxStateWire::Running {
        observe_sandbox_idle_activity(
            &ctx.idle_reclaim_states,
            ctx.idle_reclaim_policy,
            &command.sandbox,
            sandbox_mem_bytes,
            unix_now_ms(),
            ctx.host_soft_pressured.load(Ordering::Acquire),
        );
    } else {
        remove_sandbox_idle_state(&ctx.idle_reclaim_states, &command.sandbox);
    }
    drop(permit);

    if let Some(metrics) = &ctx.metrics {
        metrics.record_command(event.error.is_none());
    }
    if is_start
        && event.observed == SandboxStateWire::Running
        && let Some(hook) = &ctx.on_sandbox_started
    {
        hook(shape.0, shape.1);
    }

    let checkpoint_remote_state = if (event.observed == SandboxStateWire::Paused
        || (is_live_disk_snapshot && event.observed == SandboxStateWire::Running))
        && event.error.is_none()
        && event.checkpoint.is_some()
    {
        if checkpoint_local_only || policy_local_only {
            Some(CheckpointRemoteState::LocalOnly {
                owner_node_id: ctx.node_id.clone(),
            })
        } else if checkpoint_upload_pending {
            Some(CheckpointRemoteState::Uploading {
                owner_node_id: ctx.node_id.clone(),
            })
        } else {
            None
        }
    } else {
        None
    };
    let is_start_like = matches!(
        command.kind,
        NodeCommandKind::Start | NodeCommandKind::Resume | NodeCommandKind::Restore { .. }
    );
    let event_observed_running =
        event.observed == SandboxStateWire::Running && event.error.is_none();
    let event_generation = event.generation;
    let event_fence_token = event.fence_token;
    let sandbox_name_for_orphan = sandbox_name.clone();
    let posted_ok = match ctx
        .transport
        .post_event_with_full_metadata(
            tenant,
            sandbox_name,
            event,
            telemetry,
            checkpoint_remote_state,
            restore_outcome,
            consumed_cpu_usec,
        )
        .await
    {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                component = ctx.log_prefix,
                error = %error,
                "worker event delivery failed"
            );
            if is_start_like && event_observed_running && is_stale_start_event_rejection(&error) {
                // Control plane already fenced this (generation, fence_token) — e.g.,
                // a short `hard_ttl_ms` expired while the VM was still `Creating`.
                // Immediately tear down the local VM/TAP slot if no newer fence took over.
                let _ = reap_fenced_orphan_sandbox_local(
                    &ctx,
                    sandbox_name_for_orphan,
                    event_generation,
                    event_fence_token,
                    false,
                )
                .await;
                true
            } else {
                false
            }
        }
    };

    if posted_ok && let Ok(mut cache) = ctx.completed_ops.lock() {
        cache.insert(op_id.clone());
    }
    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.cache_scan_dirty.store(true, Ordering::Release);
    ctx.op_done_notify.notify_one();
}

#[allow(clippy::too_many_lines)]
async fn execute_exec_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    dispatch: NodeExecDispatch,
    op_id: String,
) {
    let exec_started = Instant::now();
    let started_at_unix_ms = unix_now_ms();
    let tenant = dispatch.tenant.clone();
    let sandbox_name = dispatch.request.sandbox.clone();
    let command_digest = compute_command_digest(
        &dispatch.request.request.program,
        &dispatch.request.request.args,
        dispatch.request.request.cwd.as_deref(),
    );
    observe_sandbox_idle_activity(
        &ctx.idle_reclaim_states,
        ctx.idle_reclaim_policy,
        &sandbox_name,
        None,
        started_at_unix_ms,
        ctx.host_soft_pressured.load(Ordering::Acquire),
    );
    let shard = Arc::clone(&ctx.shards[worker_shard_index(&sandbox_name, ctx.shards.len())]);
    let permit = ctx.exec_sem.clone().acquire_owned().await.ok();

    let result = {
        let mut owned_guard = shard.clone().lock_owned().await;
        let isolation_class = owned_guard
            .agent()
            .runtime()
            .backend_kind()
            .isolation_class()
            .as_str()
            .to_owned();
        let pre_egress_hosts = SandboxId::new(sandbox_name.clone())
            .ok()
            .map_or_else(Vec::new, |id| {
                owned_guard.agent().runtime().observed_egress_hosts(&id)
            });
        match owned_guard.prepare_exec(&dispatch.request) {
            Ok(PreparedLoopbackExec::Replayed(cached)) => *cached,
            Ok(PreparedLoopbackExec::Ready {
                sandbox_id,
                guest_request,
            }) => match owned_guard
                .agent_mut()
                .runtime_mut()
                .ensure_slot_resident(&sandbox_id)
                .and_then(|_| {
                    owned_guard
                        .agent()
                        .runtime()
                        .concurrent_exec_handle(&sandbox_id)
                }) {
                Ok(Some(handle)) => {
                    // Release shard mutex BEFORE guest VSOCK I/O so concurrent
                    // execs against the exact same sandbox run in parallel, and
                    // stream live stdout/stderr chunks to the control plane as
                    // they arrive from `mabox-guest-agent`.
                    let egress_hosts = owned_guard
                        .agent()
                        .runtime()
                        .egress_hosts_reader(&sandbox_id);
                    drop(owned_guard);
                    let req_meta = dispatch.request.clone();
                    let exec_op_id = req_meta.operation_id.clone();
                    let (chunk_tx, mut chunk_rx) = mpsc::channel::<(OutputStream, Vec<u8>)>(64);
                    let fwd_transport = ctx.transport.clone();
                    let fwd_op_id = exec_op_id.clone();
                    let chunk_forwarder = tokio::spawn(async move {
                        while let Some((stream, data)) = chunk_rx.recv().await {
                            let _ = fwd_transport
                                .post_exec_chunk(fwd_op_id.clone(), stream, data)
                                .await;
                        }
                    });
                    let exec_res = tokio::task::spawn_blocking(move || {
                        let mut on_chunk = |stream: OutputStream, bytes: &[u8]| {
                            let _ = chunk_tx.blocking_send((stream, bytes.to_vec()));
                        };
                        handle.exec_streaming(&guest_request, Some(&exec_op_id), &mut on_chunk)
                    })
                    .await
                    .map_or_else(
                        |err| Err(format!("exec worker task failed: {err}")),
                        |inner| inner.map_err(|error| error.to_string()),
                    );
                    let _ = chunk_forwarder.await;
                    let mut hosts = pre_egress_hosts;
                    hosts.extend(egress_hosts.observed_egress_hosts());
                    let hosts = normalize_egress_hosts(hosts);
                    match exec_res {
                        Ok(output) => {
                            let attestation = sign_exec_attestation(
                                &ctx,
                                &tenant,
                                &sandbox_name,
                                &isolation_class,
                                &command_digest,
                                Some(output.exit_code),
                                None,
                                hosts,
                                started_at_unix_ms,
                            );
                            let res = NodeExecResult {
                                operation_id: req_meta.operation_id.clone(),
                                sandbox: req_meta.sandbox,
                                generation: req_meta.generation,
                                fence_token: req_meta.fence_token,
                                request_id: req_meta.request.request_id,
                                stdout: output.stdout,
                                stderr: output.stderr,
                                exit_code: output.exit_code,
                                error: None,
                                attestation,
                            };
                            let mut rec_guard = shard.lock().await;
                            rec_guard.record_exec_result(req_meta.operation_id, res.clone());
                            res
                        }
                        Err(error) => {
                            let mut failed = failed_exec_result(&req_meta, error.clone());
                            failed.attestation = sign_exec_attestation(
                                &ctx,
                                &tenant,
                                &sandbox_name,
                                &isolation_class,
                                &command_digest,
                                None,
                                Some(error.as_str()),
                                hosts,
                                started_at_unix_ms,
                            );
                            failed
                        }
                    }
                }
                Ok(None) => {
                    let request = dispatch.request.clone();
                    let sb_id_hosts = sandbox_id.clone();
                    let (mut res, post_hosts) = tokio::task::spawn_blocking(move || {
                        let out = match owned_guard.exec(&request) {
                            Ok(res) => res,
                            Err(error) => failed_exec_result(&request, error.to_string()),
                        };
                        let hosts = owned_guard
                            .agent()
                            .runtime()
                            .observed_egress_hosts(&sb_id_hosts);
                        (out, hosts)
                    })
                    .await
                    .unwrap_or_else(|err| {
                        (
                            failed_exec_result(
                                &dispatch.request,
                                format!("exec task failed: {err}"),
                            ),
                            Vec::new(),
                        )
                    });
                    if res.attestation.is_none() {
                        let mut hosts = pre_egress_hosts;
                        hosts.extend(post_hosts);
                        let hosts = normalize_egress_hosts(hosts);
                        let exit_opt = res.error.is_none().then_some(res.exit_code);
                        res.attestation = sign_exec_attestation(
                            &ctx,
                            &tenant,
                            &sandbox_name,
                            &isolation_class,
                            &command_digest,
                            exit_opt,
                            res.error.as_deref(),
                            hosts,
                            started_at_unix_ms,
                        );
                        if res.error.is_none() {
                            let mut rec_guard = shard.lock().await;
                            rec_guard.record_exec_result(res.operation_id.clone(), res.clone());
                        }
                    }
                    res
                }
                Err(error) => failed_exec_result(&dispatch.request, error.to_string()),
            },
            Err(error) => failed_exec_result(&dispatch.request, error.to_string()),
        }
    };
    drop(permit);
    if let Some(metrics) = &ctx.metrics {
        metrics.record_exec(result.error.is_none(), exec_started.elapsed());
    }
    if let Some(bus) = &ctx.lifecycle_events
        && result.error.is_none()
    {
        bus.publish(mabox_protocol::NodeLifecycleEvent::ExecExited {
            sandbox_id: sandbox_name.clone(),
            tenant: tenant.clone(),
            operation_id: result.operation_id.clone(),
            exit_code: result.exit_code,
            duration_ms: u64::try_from(exec_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }

    if let Err(error) = ctx
        .transport
        .post_exec_event(tenant, sandbox_name, result)
        .await
    {
        tracing::warn!(
            component = ctx.log_prefix,
            error = %error,
            "worker exec event delivery failed"
        );
    }

    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.op_done_notify.notify_one();
}

/// Inflates `virtio-balloon` progressively across non-busy shards under host
/// RAM pressure.
pub async fn reclaim_across_shards(shards: &Arc<Vec<NodeShard>>, log_prefix: &str) -> usize {
    let mut total_reclaimed = 0_usize;
    for shard in shards.iter() {
        if let Ok(mut guard) = shard.clone().try_lock_owned() {
            let reclaimed = tokio::task::spawn_blocking(move || {
                guard
                    .agent_mut()
                    .runtime_mut()
                    .reclaim_memory_under_pressure()
            })
            .await
            .unwrap_or(0);
            total_reclaimed += reclaimed;
        }
    }
    if total_reclaimed > 0 {
        tracing::info!(
            component = log_prefix,
            reclaimed_vms = total_reclaimed,
            "proactive memory pressure reclaim completed"
        );
    }
    total_reclaimed
}

fn maybe_mark_balloon_deflated(
    hysteresis: &mut mabox_core::fsm::node::HostPressureHysteresisState,
    remaining_inflated: usize,
) {
    if remaining_inflated == 0 {
        hysteresis.mark_balloon_deflated();
    }
}

const fn idle_reclaim_eval_mem_pct(
    pressure_action: mabox_core::fsm::node::HostPressureAction,
    host_memory_used_pct: u8,
) -> u8 {
    if matches!(
        pressure_action,
        mabox_core::fsm::node::HostPressureAction::ReclaimSoft
    ) {
        0
    } else {
        host_memory_used_pct
    }
}

const fn compute_effective_cordon(
    is_cache_only: bool,
    preempting: bool,
    hard_cordoned: bool,
) -> bool {
    is_cache_only || preempting || hard_cordoned
}

/// Progressively deflates `virtio-balloon` across non-busy shards once host
/// physical RAM drops below `balloon_deflate_mem_pct` (Issue #145).
///
/// Returns `(deflated_vms, remaining_inflated_vms)`.
pub async fn deflate_balloon_across_shards(
    shards: &Arc<Vec<NodeShard>>,
    log_prefix: &str,
) -> (usize, usize) {
    let mut total_deflated = 0_usize;
    let mut total_remaining = 0_usize;
    for shard in shards.iter() {
        if let Ok(mut guard) = shard.clone().try_lock_owned() {
            let (deflated, remaining) = tokio::task::spawn_blocking(move || {
                guard
                    .agent_mut()
                    .runtime_mut()
                    .deflate_balloon_under_relief()
            })
            .await
            .unwrap_or((0, 0));
            total_deflated += deflated;
            total_remaining += remaining;
        }
    }
    tracing::debug!(
        component = log_prefix,
        deflated_vms = total_deflated,
        remaining_inflated_vms = total_remaining,
        "hysteresis-guarded balloon deflation pass finished"
    );
    (total_deflated, total_remaining)
}

fn snapshot_active_sandbox_names(
    active_fences: &StdMutex<HashMap<String, ActiveSandboxFence>>,
) -> HashSet<String> {
    active_fences
        .lock()
        .map_or_default(|guard| guard.keys().cloned().collect())
}

/// Triggers gentle bounded `cgroup v2` `memory.reclaim` toward `zram` on
/// idle-but-connected sandboxes across non-busy shards without pausing them
/// or dropping active TCP connections, committing cooldown & budget into
/// `idle_reclaim_states` strictly AFTER each kernel reclaim succeeds (`INV-S40`).
pub async fn reclaim_idle_sandboxes_across_shards_committed(
    shards: &Arc<Vec<NodeShard>>,
    idle_reclaim_states: &StdMutex<HashMap<String, IdleReclaimState>>,
    now_ms: u64,
    candidates: Vec<(String, u64, IdleReclaimTriggerReason)>,
    metrics: Option<&Arc<NodeMetrics>>,
    log_prefix: &str,
) -> usize {
    if shards.is_empty() || candidates.is_empty() {
        return 0;
    }
    let mut total_reclaimed = 0_usize;
    for (sandbox_name, requested_bytes, reason) in candidates {
        let Ok(sb_id) = SandboxId::new(sandbox_name.clone()) else {
            continue;
        };
        let shard = Arc::clone(&shards[worker_shard_index(&sandbox_name, shards.len())]);
        if let Ok(mut guard) = shard.try_lock_owned() {
            let applied_bytes = tokio::task::spawn_blocking(move || {
                let capped = guard
                    .agent()
                    .runtime()
                    .sandbox_memory_limit_bytes(&sb_id)
                    .map_or(requested_bytes, |limit| requested_bytes.min(limit / 2));
                if capped == 0 {
                    return 0_u64;
                }
                if guard
                    .agent_mut()
                    .runtime_mut()
                    .reclaim_sandbox_memory(&sb_id, capped)
                {
                    capped
                } else {
                    0_u64
                }
            })
            .await
            .unwrap_or(0);
            if applied_bytes > 0 {
                commit_idle_zram_reclaim_success(
                    idle_reclaim_states,
                    &sandbox_name,
                    now_ms,
                    applied_bytes,
                );
                total_reclaimed += 1;
                tracing::debug!(
                    component = log_prefix,
                    sandbox = %sandbox_name,
                    reclaim_bytes = applied_bytes,
                    reason = ?reason,
                    "triggered idle-aware proactive zram memory reclaim"
                );
            }
        }
    }
    if total_reclaimed > 0 {
        if let Some(m) = metrics {
            m.inc_zram_idle_reclaims(u64::try_from(total_reclaimed).unwrap_or(0));
        }
        tracing::info!(
            component = log_prefix,
            reclaimed_sandboxes = total_reclaimed,
            "idle-aware proactive zram reclaim completed"
        );
    }
    total_reclaimed
}

const fn effective_drain_concurrency(requested: usize) -> usize {
    if requested == 0 {
        DEFAULT_DRAIN_CONCURRENCY
    } else if requested > MAX_DRAIN_CONCURRENCY {
        MAX_DRAIN_CONCURRENCY
    } else {
        requested
    }
}

async fn fence_all_shards_egress(
    shards: &Arc<Vec<NodeShard>>,
    skip_detached_ids: Option<&Arc<HashSet<String>>>,
) {
    fence_all_shards_egress_with_mesh(shards, skip_detached_ids, None).await;
}

async fn fence_all_shards_egress_with_mesh(
    shards: &Arc<Vec<NodeShard>>,
    skip_detached_ids: Option<&Arc<HashSet<String>>>,
    private_mesh: Option<&Arc<crate::NodePrivateMeshManager>>,
) {
    let mut fence_handles = Vec::with_capacity(shards.len());
    for shard in shards.iter() {
        let shard = Arc::clone(shard);
        let skip = skip_detached_ids.cloned();
        let mesh = private_mesh.cloned();
        fence_handles.push(tokio::spawn(async move {
            let mut owned = shard.lock_owned().await;
            let ids = owned.agent().active_sandbox_ids();
            for id in ids {
                if !skip.as_ref().is_some_and(|s| s.contains(id.as_str())) {
                    let _ = owned.agent_mut().fence_egress(&id);
                    if let Some(m) = &mesh {
                        m.on_sandbox_paused_immediate(id.as_str());
                    }
                }
            }
        }));
    }
    for handle in fence_handles {
        let _ = handle.await;
    }
}

/// Checkpoints running sandboxes, streams committed emergency checkpoints to
/// `transport` immediately as each sandbox finishes (so already-uploaded
/// checkpoints survive hard Spot termination cutoffs, ADR-012), and destroys
/// all active sandboxes across shards with bounded concurrency.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn drain_all_shards_with_reporting<T: ControlTransport>(
    shards: &Arc<Vec<NodeShard>>,
    transport: &T,
    node_id: &str,
    active_fences: &Arc<StdMutex<HashMap<String, ActiveSandboxFence>>>,
    upload_manager: Option<&CheckpointUploadManager>,
    layer_store: Option<&mabox_storage::LayerStore>,
    private_mesh: Option<&Arc<crate::NodePrivateMeshManager>>,
    drain_strategy: mabox_control::DrainStrategy,
    drain_handoff_timeout: Duration,
    drain_concurrency: usize,
    detached_for_reattach: &HashSet<String>,
    log_prefix: &'static str,
) -> WorkerDrainReport {
    let fence_snapshot: HashMap<String, ActiveSandboxFence> =
        active_fences.lock().map_or_default(|g| g.clone());
    let skip_checkpoint_ids: Arc<HashSet<String>> = Arc::new(
        fence_snapshot
            .iter()
            .filter(|(_, fence)| !fence.checkpoint_on_shutdown)
            .map(|(sandbox_id, _)| sandbox_id.clone())
            .collect(),
    );
    let detached_ids: Arc<HashSet<String>> = Arc::new(detached_for_reattach.clone());
    // Phase 0: Immediately fence outbound network egress and active East-West
    // private mesh flows for ALL non-detached active sandboxes across every
    // shard in parallel BEFORE snapshotting or transferring any sandbox,
    // preventing split-brain external or East-West side effects while sandboxes
    // queue for evacuation.
    fence_all_shards_egress_with_mesh(shards, Some(&detached_ids), private_mesh).await;
    let concurrency = effective_drain_concurrency(drain_concurrency);
    let semaphore = Arc::new(Semaphore::new(concurrency));

    if drain_strategy == mabox_control::DrainStrategy::Peer {
        return drain_all_shards_peer_handoff(
            shards,
            transport,
            node_id,
            &fence_snapshot,
            &skip_checkpoint_ids,
            layer_store,
            drain_handoff_timeout,
            &semaphore,
            log_prefix,
        )
        .await;
    }

    let checkpoint_on_shutdown = drain_strategy == mabox_control::DrainStrategy::Remote;
    let (checkpoint_tx, mut checkpoint_rx) = mpsc::unbounded_channel::<(String, String, u64)>();

    let drain_fut = async move {
        let mut handles = Vec::with_capacity(shards.len());
        for shard in shards.iter() {
            let shard = Arc::clone(shard);
            let sem = Arc::clone(&semaphore);
            let tx = checkpoint_tx.clone();
            let skip_ids = Arc::clone(&skip_checkpoint_ids);
            let skip_detached = Arc::clone(&detached_ids);
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return WorkerDrainReport::default();
                };
                let owned = shard.lock_owned().await;
                if owned.agent().active_sandbox_ids().is_empty() {
                    return WorkerDrainReport::default();
                }
                tokio::task::spawn_blocking(move || {
                    let mut node = owned;
                    drain_single_node_with_checkpoints(
                        &mut node,
                        log_prefix,
                        checkpoint_on_shutdown,
                        Some(&skip_ids),
                        Some(&skip_detached),
                        Some(&tx),
                    )
                })
                .await
                .unwrap_or_default()
            }));
        }
        // Drop the local sender so `checkpoint_rx` closes once every bounded
        // shard drain task finishes.
        drop(checkpoint_tx);

        let mut total = WorkerDrainReport::default();
        for handle in handles {
            if let Ok(part) = handle.await {
                total.checkpointed += part.checkpointed;
                total.peer_handed_off += part.peer_handed_off;
                total.destroyed += part.destroyed;
                total.failed += part.failed;
            }
        }
        total
    };

    let report_uploader = upload_manager.cloned();
    let report_fut = async move {
        let mut report_handles = Vec::new();
        while let Some((sandbox_id, checkpoint_id, at_unix_ms)) = checkpoint_rx.recv().await {
            if let Some(fence) = fence_snapshot.get(&sandbox_id).cloned() {
                let transport = transport.clone();
                let node_id = node_id.to_owned();
                let uploader = report_uploader.clone();
                report_handles.push(tokio::spawn(async move {
                    if let Some(uploader) = uploader {
                        let sb = sandbox_id.clone();
                        let cp = checkpoint_id.clone();
                        match tokio::task::spawn_blocking(move || {
                            uploader.wait_for_checkpoint(&sb, &cp, Duration::from_secs(90))
                        })
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                eprintln!(
                                    "{log_prefix} emergency checkpoint remote upload failed sandbox_id={sandbox_id} checkpoint_id={checkpoint_id} error={error}"
                                );
                                return;
                            }
                            Err(error) => {
                                eprintln!(
                                    "{log_prefix} emergency checkpoint wait task failed sandbox_id={sandbox_id} error={error}"
                                );
                                return;
                            }
                        }
                    }
                    let report = EmergencyCheckpointReport {
                        tenant: fence.tenant,
                        sandbox: sandbox_id.clone(),
                        node_id,
                        generation: fence.generation,
                        fence_token: fence.fence_token,
                        checkpoint: ControlCheckpointRef {
                            source_sandbox: sandbox_id.clone(),
                            checkpoint_id,
                        },
                        compat_class_id: fence.compat_class_id,
                        local_only_peer_handoff: false,
                        at_unix_ms,
                    };
                    if let Err(error) = transport.post_emergency_checkpoint(report).await {
                        eprintln!(
                            "{log_prefix} failed to report emergency checkpoint sandbox_id={sandbox_id} error={error}"
                        );
                    }
                }));
            }
        }
        for handle in report_handles {
            let _ = handle.await;
        }
    };

    let (total, ()) = tokio::join!(drain_fut, report_fut);
    total
}

/// Evacuates active durable sandboxes on graceful shutdown / Spot preemption
/// directly to healthy same-pool peers (`drain_strategy=peer`), keeping local
/// checkpoints pinned and the Peer CAS server live until each target peer
/// confirms `Running` (falling back to remote checkpoint if configured and no
/// peer accepts within `drain_handoff_timeout`).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn drain_all_shards_peer_handoff<T: ControlTransport>(
    shards: &Arc<Vec<NodeShard>>,
    transport: &T,
    node_id: &str,
    fence_snapshot: &HashMap<String, ActiveSandboxFence>,
    skip_checkpoint_ids: &Arc<HashSet<String>>,
    layer_store: Option<&mabox_storage::LayerStore>,
    drain_handoff_timeout: Duration,
    semaphore: &Arc<Semaphore>,
    log_prefix: &'static str,
) -> WorkerDrainReport {
    let mut total = WorkerDrainReport::default();
    let mut paused_for_handoff: Vec<(usize, String, String, u64)> = Vec::new();

    // Phase 1: Pause each durable running sandbox with a `LocalOnly` checkpoint
    // (zero OSS PUTs) while keeping local blobs pinned for the Peer CAS server.
    let mut pause_handles = Vec::with_capacity(shards.len());
    for (shard_idx, shard) in shards.iter().enumerate() {
        let shard = Arc::clone(shard);
        let sem = Arc::clone(semaphore);
        let skip_ids = Arc::clone(skip_checkpoint_ids);
        pause_handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (WorkerDrainReport::default(), Vec::new());
            };
            let owned = shard.lock_owned().await;
            if owned.agent().active_sandbox_ids().is_empty() {
                return (WorkerDrainReport::default(), Vec::new());
            }
            tokio::task::spawn_blocking(move || {
                let mut node = owned;
                let mut part = WorkerDrainReport::default();
                let mut paused = Vec::new();
                let timestamp = unix_now_ms();
                for (index, id) in node.agent().active_sandbox_ids().into_iter().enumerate() {
                    let Some(status) = node.agent().status(&id) else {
                        continue;
                    };
                    if status.state == SandboxState::Running && !skip_ids.contains(id.as_str()) {
                        let cp_id = format!("peer-drain-{timestamp}-{shard_idx}-{index}");
                        let cp = CheckpointRef::new(cp_id.clone()).with_local_only(true);
                        match node.agent_mut().pause(&id, cp) {
                            Ok(_) => {
                                part.checkpointed += 1;
                                paused.push((shard_idx, id.as_str().to_owned(), cp_id, timestamp));
                            }
                            Err(error) => {
                                tracing::warn!(
                                    component = log_prefix,
                                    sandbox_id = %id.as_str(),
                                    error = %error,
                                    "peer drain local-only pause failed"
                                );
                                part.failed += 1;
                            }
                        }
                    } else if node.agent_mut().destroy(&id).is_ok() {
                        part.destroyed += 1;
                    }
                }
                (part, paused)
            })
            .await
            .unwrap_or_default()
        }));
    }
    for handle in pause_handles {
        if let Ok((part, paused)) = handle.await {
            total.checkpointed += part.checkpointed;
            total.destroyed += part.destroyed;
            total.failed += part.failed;
            paused_for_handoff.extend(paused);
        }
    }

    // Phase 2: Report each `LocalOnly` emergency checkpoint to control plane and
    // wait for the assigned target peer node to materialize & confirm `Running`
    // BEFORE tearing down this node's local checkpoints or Peer CAS server!
    let mut handoff_handles = Vec::with_capacity(paused_for_handoff.len());
    for (shard_idx, sandbox_id, checkpoint_id, at_unix_ms) in paused_for_handoff {
        let Some(fence) = fence_snapshot.get(&sandbox_id).cloned() else {
            continue;
        };
        let transport = transport.clone();
        let source_node = node_id.to_owned();
        let store = layer_store.cloned();
        let shard = Arc::clone(&shards[shard_idx]);
        handoff_handles.push(tokio::spawn(async move {
            let report = EmergencyCheckpointReport {
                tenant: fence.tenant.clone(),
                sandbox: sandbox_id.clone(),
                node_id: source_node.clone(),
                generation: fence.generation,
                fence_token: fence.fence_token,
                checkpoint: ControlCheckpointRef {
                    source_sandbox: sandbox_id.clone(),
                    checkpoint_id: checkpoint_id.clone(),
                },
                compat_class_id: fence.compat_class_id.clone(),
                local_only_peer_handoff: true,
                at_unix_ms,
            };
            let initial_status = transport
                .post_emergency_checkpoint_returning(report)
                .await
                .ok()
                .flatten();
            let initial_recorded = initial_status.is_some();

            let mut handed_off = false;
            if let Some(status) = initial_status
                && status
                    .assigned_node
                    .as_deref()
                    .is_some_and(|n| n != source_node.as_str())
            {
                let min_gen = status.runtime_generation;
                if status.observed == SandboxState::Running {
                    handed_off = true;
                } else {
                    let deadline = Instant::now() + drain_handoff_timeout;
                    while Instant::now() < deadline {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if let Ok(Some(cur)) = transport
                            .get_sandbox_handoff_status(fence.tenant.clone(), sandbox_id.clone())
                            .await
                        {
                            if cur.observed == SandboxState::Running
                                && cur.runtime_generation >= min_gen
                                && cur
                                    .assigned_node
                                    .as_deref()
                                    .is_some_and(|n| n != source_node.as_str())
                            {
                                handed_off = true;
                                break;
                            }
                            if cur.observed == SandboxState::Failed {
                                break;
                            }
                        }
                    }
                }
            }

            // Fallback to remote object storage if configured and peer handoff did not complete.
            let mut remote_fallback_ok = false;
            if !handed_off
                && let Some(ls) = store
                && ls.has_remote()
            {
                let sb_clone = sandbox_id.clone();
                let cp_clone = checkpoint_id.clone();
                if let Ok(Ok(true)) = tokio::task::spawn_blocking(move || {
                    ls.publish_local_checkpoint_to_remote(&sb_clone, &cp_clone)
                })
                .await
                {
                    remote_fallback_ok = if initial_recorded {
                        let durability_event = CheckpointDurabilityEvent {
                            tenant: fence.tenant,
                            source_sandbox: sandbox_id.clone(),
                            checkpoint_id: checkpoint_id.clone(),
                            node_id: source_node,
                            remote_state: CheckpointRemoteState::Durable,
                            at_unix_ms: unix_now_ms(),
                        };
                        transport
                            .post_checkpoint_durability_event(durability_event)
                            .await
                            .is_ok()
                    } else {
                        let durable_report = EmergencyCheckpointReport {
                            tenant: fence.tenant,
                            sandbox: sandbox_id.clone(),
                            node_id: source_node,
                            generation: fence.generation,
                            fence_token: fence.fence_token,
                            checkpoint: ControlCheckpointRef {
                                source_sandbox: sandbox_id.clone(),
                                checkpoint_id: checkpoint_id.clone(),
                            },
                            compat_class_id: fence.compat_class_id,
                            local_only_peer_handoff: false,
                            at_unix_ms: unix_now_ms(),
                        };
                        transport
                            .post_emergency_checkpoint(durable_report)
                            .await
                            .is_ok()
                    };
                }
            }

            // Clean up local migration checkpoint & paused runtime on the departing source node.
            let sb_cleanup = sandbox_id.clone();
            let cp_cleanup = checkpoint_id.clone();
            let destroyed = tokio::task::spawn_blocking(move || {
                let mut guard = shard.blocking_lock();
                let _ = guard
                    .agent
                    .runtime_mut()
                    .remove_checkpoint_local_only(&sb_cleanup, &cp_cleanup);
                if let Ok(id) = SandboxId::new(sb_cleanup)
                    && guard.agent().status(&id).is_some()
                {
                    return guard.agent_mut().destroy(&id).is_ok();
                }
                true
            })
            .await
            .unwrap_or(false);

            (handed_off, remote_fallback_ok, destroyed)
        }));
    }

    for handle in handoff_handles {
        if let Ok((handed_off, remote_fallback_ok, destroyed)) = handle.await {
            if handed_off {
                total.peer_handed_off += 1;
            } else if !remote_fallback_ok {
                total.failed += 1;
            }
            if destroyed {
                total.destroyed += 1;
            }
        }
    }
    total
}

/// Checkpoints running sandboxes and destroys all active sandboxes across all
/// shards in parallel during graceful shutdown using [`DEFAULT_DRAIN_CONCURRENCY`].
pub async fn drain_all_shards(
    shards: &Arc<Vec<NodeShard>>,
    log_prefix: &'static str,
) -> WorkerDrainReport {
    drain_all_shards_bounded(shards, DEFAULT_DRAIN_CONCURRENCY, log_prefix).await
}

/// Checkpoints running sandboxes and destroys all active sandboxes across all
/// shards with bounded parallelism (`drain_concurrency` clamped to
/// `1..=MAX_DRAIN_CONCURRENCY`).
pub async fn drain_all_shards_bounded(
    shards: &Arc<Vec<NodeShard>>,
    drain_concurrency: usize,
    log_prefix: &'static str,
) -> WorkerDrainReport {
    fence_all_shards_egress(shards, None).await;
    let concurrency = effective_drain_concurrency(drain_concurrency);
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut handles = Vec::with_capacity(shards.len());
    for shard in shards.iter() {
        let shard = Arc::clone(shard);
        let sem = Arc::clone(&semaphore);
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return WorkerDrainReport::default();
            };
            let owned = shard.lock_owned().await;
            if owned.agent().active_sandbox_ids().is_empty() {
                return WorkerDrainReport::default();
            }
            tokio::task::spawn_blocking(move || {
                let mut node = owned;
                drain_single_node_with_checkpoints(&mut node, log_prefix, true, None, None, None)
            })
            .await
            .unwrap_or_default()
        }));
    }
    let mut total = WorkerDrainReport::default();
    for handle in handles {
        if let Ok(part) = handle.await {
            total.checkpointed += part.checkpointed;
            total.destroyed += part.destroyed;
            total.failed += part.failed;
        }
    }
    total
}

fn drain_single_node_with_checkpoints<R>(
    node: &mut LoopbackNode<R>,
    log_prefix: &str,
    checkpoint_on_shutdown: bool,
    skip_checkpoint_ids: Option<&HashSet<String>>,
    skip_detached_ids: Option<&HashSet<String>>,
    checkpoint_tx: Option<&mpsc::UnboundedSender<(String, String, u64)>>,
) -> WorkerDrainReport
where
    R: RuntimeControl,
    R::Error: fmt::Display,
{
    let mut report = WorkerDrainReport::default();
    let mut active_ids = node.agent().active_sandbox_ids();
    // Checkpoint live `Running` sandboxes strictly ahead of already-`Paused`
    // ones so dirty guest state lands in remote object storage first.
    active_ids.sort_by_key(|id| {
        let is_running = node
            .agent()
            .status(id)
            .is_some_and(|status| status.state == SandboxState::Running);
        (!is_running, id.as_str().to_owned())
    });

    // Phase 0: Immediately fence outbound egress for all non-detached active
    // sandboxes in this shard BEFORE checkpointing or destroying them one by
    // one, preventing external side effects while sandboxes wait in the drain queue.
    for id in &active_ids {
        if !skip_detached_ids.is_some_and(|detached| detached.contains(id.as_str())) {
            let _ = node.agent_mut().fence_egress(id);
        }
    }

    let timestamp = unix_now_ms();
    for (index, id) in active_ids.into_iter().enumerate() {
        let phase = if skip_detached_ids.is_some_and(|detached| detached.contains(id.as_str())) {
            WorkerSandboxDrainPhase::DetachedForReattach
        } else {
            let Some(status) = node.agent().status(&id) else {
                continue;
            };
            match status.state {
                SandboxState::Running => WorkerSandboxDrainPhase::Running,
                SandboxState::Paused => WorkerSandboxDrainPhase::Paused,
                _ => WorkerSandboxDrainPhase::Other,
            }
        };
        let skip_checkpoint = skip_checkpoint_ids.is_some_and(|skip| skip.contains(id.as_str()));
        let action = evaluate_drain_sandbox_action(phase, checkpoint_on_shutdown, skip_checkpoint);
        match action {
            WorkerDrainSandboxAction::SkipDetached | WorkerDrainSandboxAction::Noop => continue,
            WorkerDrainSandboxAction::CheckpointThenDestroy => {
                let cp_id = format!("preempt-{timestamp}-{index}");
                let checkpoint = CheckpointRef::new(cp_id.clone());
                match node.agent_mut().pause(&id, checkpoint) {
                    Ok(_) => {
                        report.checkpointed += 1;
                        if let Some(tx) = checkpoint_tx {
                            let _ = tx.send((id.as_str().to_owned(), cp_id, timestamp));
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            component = log_prefix,
                            sandbox_id = %id.as_str(),
                            error = %error,
                            "shutdown checkpoint failed"
                        );
                        report.failed += 1;
                    }
                }
            }
            WorkerDrainSandboxAction::DestroyOnly => {}
        }
        if node
            .agent()
            .status(&id)
            .is_some_and(|s| matches!(s.state, SandboxState::Running | SandboxState::Paused))
        {
            match node.agent_mut().destroy(&id) {
                Ok(_) => report.destroyed += 1,
                Err(error) => {
                    tracing::warn!(
                        component = log_prefix,
                        sandbox_id = %id.as_str(),
                        error = %error,
                        "shutdown destroy failed"
                    );
                    report.failed += 1;
                }
            }
        }
    }
    report
}

fn failed_event(command: &NodeCommand, message: String) -> NodeEvent {
    failed_event_with_state(command, SandboxStateWire::Failed, message)
}

fn failed_event_with_state(
    command: &NodeCommand,
    observed: SandboxStateWire,
    message: String,
) -> NodeEvent {
    NodeEvent {
        operation_id: command.operation_id.clone(),
        sandbox: command.sandbox.clone(),
        observed,
        generation: command.generation,
        fence_token: command.fence_token,
        checkpoint: None,
        error: Some(message),
        attestation: None,
    }
}

fn failed_exec_result(request: &NodeExecRequest, message: String) -> NodeExecResult {
    NodeExecResult {
        operation_id: request.operation_id.clone(),
        sandbox: request.sandbox.clone(),
        generation: request.generation,
        fence_token: request.fence_token,
        request_id: request.request.request_id,
        stdout: Vec::new(),
        stderr: Vec::new(),
        exit_code: -1,
        error: Some(message),
        attestation: None,
    }
}

fn extract_template_digest_from_apply(request: &NodeApplyRequest) -> Option<String> {
    if let Some(explicit) = request
        .spec
        .policy
        .labels
        .get("mabox.template_digest")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_owned());
    }
    let image = request.spec.image_ref.trim();
    if image.is_empty() {
        None
    } else {
        Some(image.to_owned())
    }
}

fn update_sandbox_attestation_meta(
    store: &StdMutex<HashMap<String, SandboxAttestationMeta>>,
    sandbox_name: &str,
    tenant: &str,
    isolation_class: &str,
    template_digest: Option<&str>,
    harness_digest: Option<&str>,
    input_checkpoint_id: Option<&str>,
) {
    let Ok(mut map) = store.lock() else {
        return;
    };
    let entry = map.entry(sandbox_name.to_owned()).or_default();
    if !tenant.is_empty() {
        tenant.clone_into(&mut entry.tenant);
    }
    if !isolation_class.is_empty() {
        isolation_class.clone_into(&mut entry.isolation_class);
    }
    if let Some(tmpl) = template_digest.filter(|s| !s.is_empty()) {
        entry.template_digest = Some(tmpl.to_owned());
    }
    if let Some(harness) = harness_digest.filter(|s| !s.is_empty()) {
        entry.harness_digest = Some(harness.to_owned());
    }
    if let Some(cp) = input_checkpoint_id.filter(|s| !s.is_empty()) {
        entry.input_checkpoint_id = Some(cp.to_owned());
    }
}

fn snapshot_sandbox_attestation_meta<T>(
    ctx: &WorkerShared<T>,
    sandbox_name: &str,
    fallback_tenant: Option<&str>,
    fallback_isolation_class: &str,
) -> SandboxAttestationMeta {
    let mut meta = ctx
        .sandbox_attestation_meta
        .lock()
        .ok()
        .and_then(|map| map.get(sandbox_name).cloned())
        .unwrap_or_default();
    if meta.tenant.is_empty() {
        meta.tenant = fallback_tenant
            .map(ToOwned::to_owned)
            .or_else(|| {
                ctx.sandbox_tenants
                    .lock()
                    .ok()
                    .and_then(|map| map.get(sandbox_name).cloned())
            })
            .unwrap_or_else(|| mabox_control::DEFAULT_TENANT.to_owned());
    }
    if meta.isolation_class.is_empty() {
        meta.isolation_class = if fallback_isolation_class.is_empty() {
            "unknown".to_owned()
        } else {
            fallback_isolation_class.to_owned()
        };
    }
    meta
}

fn is_oom_error_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("oom") || lower.contains("out of memory")
}

#[allow(clippy::too_many_arguments)]
fn sign_exec_attestation<T>(
    ctx: &WorkerShared<T>,
    tenant: &str,
    sandbox_name: &str,
    isolation_class: &str,
    command_digest: &str,
    exit_code: Option<i32>,
    error: Option<&str>,
    egress_hosts_observed: Vec<String>,
    started_at_unix_ms: u64,
) -> Option<mabox_control::SignedExecutionAttestation> {
    let signer = ctx.attestation_signer.as_ref()?;
    let meta = snapshot_sandbox_attestation_meta(ctx, sandbox_name, Some(tenant), isolation_class);
    let oom_killed = exit_code == Some(137) || error.is_some_and(is_oom_error_message);
    let payload = ExecutionAttestationPayload {
        schema_version: ATTESTATION_SCHEMA_VERSION,
        kind: AttestationKind::Exec,
        tenant: meta.tenant,
        sandbox_id: sandbox_name.to_owned(),
        node_id: ctx.node_id.clone(),
        isolation_class: meta.isolation_class,
        template_digest: meta.template_digest,
        harness_digest: meta.harness_digest,
        input_checkpoint_id: meta.input_checkpoint_id,
        output_checkpoint_id: None,
        command_digest: Some(command_digest.to_owned()),
        exit_code,
        oom_killed,
        egress_hosts_observed,
        started_at_unix_ms,
        finished_at_unix_ms: unix_now_ms(),
    };
    signer.sign_payload(payload).ok()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use mabox_control::{
        CheckpointDeleteEvent, DEFAULT_POOL_ID, DataRpcResultPayload, EmergencyCheckpointReport,
        ExecRequest as ControlExecRequest, NodeApplyRequest, NodeCheckpointDeleteDispatch,
        NodeCommand, NodeCommandKind, NodeDataRpcDispatch, NodeDispatch, NodeEvent,
        NodeExecDispatch, NodeExecRequest, NodeExecResult, NodeSpec, NodeTemplateBuildDispatch,
        ProfileCatalog, SandboxDataRpcKind, SandboxPolicy, SandboxStateWire, TemplateBuildEvent,
        TemplateSpec, TemplateStatus,
    };
    use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

    use super::{
        ControlTransport, NodeShard, ShardedWorkerConfig, WorkerPollRequest, WorkerPollResponse,
        run_sharded_worker, worker_shard_index,
    };
    use crate::{
        InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, ManagedRuntime, NodeAgent,
        OvercommitConfig, SandboxTelemetrySnapshot,
    };

    type RecordedExecChunk = (String, mabox_control::OutputStream, Vec<u8>);
    type RecordedRemoteState = (String, Option<mabox_control::CheckpointRemoteState>);

    #[derive(Clone, Default)]
    struct MockTransport {
        pending: Arc<StdMutex<WorkerPollResponse>>,
        polls: Arc<StdMutex<Vec<WorkerPollRequest>>>,
        events: Arc<StdMutex<Vec<NodeEvent>>>,
        event_remote_states: Arc<StdMutex<Vec<RecordedRemoteState>>>,
        exec_results: Arc<StdMutex<Vec<NodeExecResult>>>,
        template_events: Arc<StdMutex<Vec<TemplateBuildEvent>>>,
        checkpoint_delete_events: Arc<StdMutex<Vec<CheckpointDeleteEvent>>>,
        emergency_checkpoints: Arc<StdMutex<Vec<EmergencyCheckpointReport>>>,
        data_rpc_results: Arc<StdMutex<Vec<(String, DataRpcResultPayload)>>>,
        exec_chunks: Arc<StdMutex<Vec<RecordedExecChunk>>>,
        downloaded_template_blobs: Arc<StdMutex<Vec<String>>>,
        fail_template_blob_error: Arc<StdMutex<Option<String>>>,
        last_poll_supports_direct_exec: Arc<StdMutex<bool>>,
        notify: Arc<Notify>,
        done_notify: Arc<Notify>,
    }

    impl ControlTransport for MockTransport {
        fn poll(
            &self,
            request: WorkerPollRequest,
        ) -> impl std::future::Future<Output = Result<WorkerPollResponse, String>> + Send {
            if let Ok(mut flag) = self.last_poll_supports_direct_exec.lock() {
                *flag = request.supports_direct_exec;
            }
            self.polls.lock().expect("lock polls").push(request);
            let mut guard = self.pending.lock().expect("lock pending");
            std::future::ready(Ok(std::mem::take(&mut *guard)))
        }

        fn post_event(
            &self,
            _tenant: String,
            _sandbox: String,
            event: NodeEvent,
            _telemetry: SandboxTelemetrySnapshot,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.events.lock().expect("lock events").push(event);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_event_with_durability(
            &self,
            _tenant: String,
            sandbox: String,
            event: NodeEvent,
            _telemetry: SandboxTelemetrySnapshot,
            checkpoint_remote_state: Option<mabox_control::CheckpointRemoteState>,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.event_remote_states
                .lock()
                .expect("lock remote states")
                .push((sandbox, checkpoint_remote_state));
            self.events.lock().expect("lock events").push(event);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_exec_event(
            &self,
            _tenant: String,
            _sandbox: String,
            result: NodeExecResult,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.exec_results
                .lock()
                .expect("lock exec results")
                .push(result);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_template_event(
            &self,
            event: TemplateBuildEvent,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.template_events
                .lock()
                .expect("lock template events")
                .push(event);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_checkpoint_delete_event(
            &self,
            event: CheckpointDeleteEvent,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.checkpoint_delete_events
                .lock()
                .expect("lock checkpoint delete events")
                .push(event);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_emergency_checkpoint(
            &self,
            report: EmergencyCheckpointReport,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.emergency_checkpoints
                .lock()
                .expect("lock emergency checkpoints")
                .push(report);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_exec_chunk(
            &self,
            operation_id: String,
            stream: mabox_control::OutputStream,
            data: Vec<u8>,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.exec_chunks
                .lock()
                .expect("lock exec chunks")
                .push((operation_id, stream, data));
            std::future::ready(Ok(()))
        }

        fn complete_data_rpc(
            &self,
            rpc_id: String,
            result: DataRpcResultPayload,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.data_rpc_results
                .lock()
                .expect("lock data rpc results")
                .push((rpc_id, result));
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn download_template_blob(
            &self,
            sha256: String,
            dest_path: std::path::PathBuf,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.downloaded_template_blobs
                .lock()
                .expect("lock downloaded_template_blobs")
                .push(sha256.clone());
            let fail = self
                .fail_template_blob_error
                .lock()
                .expect("lock fail_template_blob_error")
                .clone();
            let res = if let Some(err) = fail {
                Err(err)
            } else {
                std::fs::write(&dest_path, format!("blob:{sha256}").as_bytes())
                    .map_err(|e| e.to_string())
            };
            std::future::ready(res)
        }

        fn node_notifier(&self, _node_id: &str) -> Option<Arc<Notify>> {
            Some(Arc::clone(&self.notify))
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_executes_lifecycle_exec_and_drains_cleanly() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..4)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig {
                                capacity_vcpus: 16,
                                capacity_memory_mib: 8192,
                                fail_every: None,
                            },
                        ))),
                    ))))
                })
                .collect(),
        );

        let config = ShardedWorkerConfig {
            node_id: "test-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(16),
            explicit_memory_mib: Some(8192),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 4,
            exec_concurrency: 8,
            drain_concurrency: 4,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-worker",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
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
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // Enqueue a Start command and wake the worker.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "tenant-a".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-1".to_owned(),
                        sandbox: "sb-worker-1".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 0,
                        fence_token: 1,
                    },
                    spec: NodeSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 30_000,
                        policy: SandboxPolicy::default(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport.events.lock().expect("events").len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("start event delivered");
        assert_eq!(
            transport.events.lock().expect("events")[0].observed,
            SandboxStateWire::Running
        );

        // Enqueue an Exec dispatch on the running sandbox.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.execs.push(NodeExecDispatch {
                tenant: "tenant-a".to_owned(),
                request: NodeExecRequest {
                    operation_id: "op-exec-1".to_owned(),
                    sandbox: "sb-worker-1".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    request: ControlExecRequest {
                        request_id: 7,
                        program: "/bin/echo".to_owned(),
                        args: vec!["hi".to_owned()],
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: None,
                    },
                },
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport.exec_results.lock().expect("execs").len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("exec result delivered");
        assert_eq!(
            transport.exec_results.lock().expect("execs")[0].exit_code,
            0
        );

        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker stopped cleanly");
        assert_eq!(drain.checkpointed, 1);
        assert_eq!(drain.destroyed, 1);
        assert_eq!(drain.failed, 0);
        {
            let reports = transport
                .emergency_checkpoints
                .lock()
                .expect("emergency checkpoints");
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].tenant, "tenant-a");
            assert_eq!(reports[0].sandbox, "sb-worker-1");
            assert_eq!(reports[0].node_id, "test-node");
            assert_eq!(reports[0].generation, 0);
            assert_eq!(reports[0].fence_token, 1);
            assert_eq!(reports[0].checkpoint.source_sandbox, "sb-worker-1");
            assert!(reports[0].checkpoint.checkpoint_id.starts_with("preempt-"));
        }
        assert!(worker_shard_index("sb-worker-1", 64) < 64);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_executes_template_build_and_reports_ready() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..2)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig {
                                capacity_vcpus: 8,
                                capacity_memory_mib: 4096,
                                fail_every: None,
                            },
                        ))),
                    ))))
                })
                .collect(),
        );
        let config = ShardedWorkerConfig {
            node_id: "builder-node-1".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 4,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-builder",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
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
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("builder worker registered");

        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.template_builds.push(NodeTemplateBuildDispatch {
                tenant: "acme".to_owned(),
                template_id: "py-inmem".to_owned(),
                version: 1,
                build_id: None,
                build_epoch: 0,
                spec: TemplateSpec {
                    base_image: "python:3.12-slim".to_owned(),
                    base_template_id: None,
                    isolation_class: None,
                    steps: Vec::new(),
                    vcpu_count: 1,
                    memory_mib: 512,
                    gpu_count: 0,
                    dockerfile: None,
                    disk_size_mib: None,
                    arch: "amd64".to_owned(),
                    pool: DEFAULT_POOL_ID.to_owned(),
                    build_network_allowed_hosts: vec!["pypi.org".to_owned()],
                    registry_auth_ref: None,
                    bake_snapshot: true,
                    profile: None,
                    harness: None,
                    auto_prewarm: false,
                    prewarm_replicas: None,
                },
                parent: None,
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .template_events
                    .lock()
                    .expect("template_events")
                    .iter()
                    .any(|e| e.status == TemplateStatus::Ready)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("template Ready event delivered");

        {
            let events = transport.template_events.lock().expect("template_events");
            assert!(events.iter().any(|e| e.status == TemplateStatus::Building));
            let ready = events
                .iter()
                .find(|e| e.status == TemplateStatus::Ready)
                .expect("ready event");
            assert_eq!(ready.template_id, "py-inmem");
            assert!(ready.rootfs_digest.is_some());
            assert_eq!(ready.init_path.as_deref(), Some("/sbin/mabox-init"));
            assert!(ready.cache_key.is_some());
        }

        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker stopped cleanly");
        assert_eq!(drain.failed, 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_executes_incremental_template_build_with_parent_lineage() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..2)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig {
                                capacity_vcpus: 8,
                                capacity_memory_mib: 4096,
                                fail_every: None,
                            },
                        ))),
                    ))))
                })
                .collect(),
        );
        let config = ShardedWorkerConfig {
            node_id: "builder-inc-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 4,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-builder-inc",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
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
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("builder worker registered");

        let parent_digest = "b".repeat(64);
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.template_builds.push(NodeTemplateBuildDispatch {
                tenant: "acme".to_owned(),
                template_id: "py-inc-v2".to_owned(),
                version: 1,
                build_id: None,
                build_epoch: 0,
                spec: TemplateSpec {
                    base_image: format!("cas://{parent_digest}"),
                    base_template_id: Some("py-base".to_owned()),
                    isolation_class: None,
                    steps: vec![mabox_control::TemplateBuildStep::Env {
                        vars: BTreeMap::from([("INC_STEP".to_owned(), "2".to_owned())]),
                    }],
                    vcpu_count: 1,
                    memory_mib: 512,
                    gpu_count: 0,
                    dockerfile: None,
                    disk_size_mib: None,
                    arch: "amd64".to_owned(),
                    pool: DEFAULT_POOL_ID.to_owned(),
                    build_network_allowed_hosts: Vec::new(),
                    registry_auth_ref: None,
                    bake_snapshot: true,
                    profile: None,
                    harness: None,
                    auto_prewarm: false,
                    prewarm_replicas: None,
                },
                parent: Some(mabox_control::ResolvedParentTemplate {
                    template_id: "py-base".to_owned(),
                    version: 1,
                    resolved_oci_digest: Some("sha256:parent-oci".to_owned()),
                    rootfs_digest: Some(parent_digest.clone()),
                    erofs_digest: None,
                    artifacts_by_format: BTreeMap::new(),
                    golden_snapshot: Some(mabox_control::GoldenSnapshotRef {
                        source_sandbox: "tmpl-acme-py-base-v1".to_owned(),
                        checkpoint_id: "golden-v1".to_owned(),
                        working_set: None,
                    }),
                    golden_snapshots_by_compat: BTreeMap::new(),
                    init_path: Some("/sbin/mabox-init".to_owned()),
                    oci_metadata: mabox_control::TemplateOciMetadata {
                        env: BTreeMap::from([("BASE_ENV".to_owned(), "1".to_owned())]),
                        working_dir: Some("/app".to_owned()),
                        ..mabox_control::TemplateOciMetadata::default()
                    },
                    cache_key: Some("parent-key".to_owned()),
                }),
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .template_events
                    .lock()
                    .expect("template_events")
                    .iter()
                    .any(|e| e.status == TemplateStatus::Ready)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("incremental template Ready event delivered");

        {
            let events = transport.template_events.lock().expect("template_events");
            let ready = events
                .iter()
                .find(|e| e.status == TemplateStatus::Ready)
                .expect("ready event");
            assert_eq!(ready.template_id, "py-inc-v2");
            assert_eq!(ready.rootfs_digest.as_deref(), Some(parent_digest.as_str()));
            assert!(ready.golden_snapshot.is_some());
            let meta = ready.oci_metadata.as_ref().expect("oci metadata");
            assert_eq!(meta.env.get("BASE_ENV").map(String::as_str), Some("1"));
            assert_eq!(meta.env.get("INC_STEP").map(String::as_str), Some("2"));
            assert_eq!(meta.working_dir.as_deref(), Some("/app"));
            assert!(
                ready
                    .logs
                    .iter()
                    .any(|l| l.contains("incremental template build from parent py-base"))
            );
        }

        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker stopped cleanly");
        assert_eq!(drain.failed, 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_executes_checkpoint_delete_and_reports_completion() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..2)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig::default(),
                        ))),
                    ))))
                })
                .collect(),
        );
        let config = ShardedWorkerConfig {
            node_id: "gc-node-1".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 4,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-gc",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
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
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        {
            let mut pending = transport.pending.lock().expect("pending");
            pending
                .checkpoint_deletes
                .push(NodeCheckpointDeleteDispatch {
                    tenant: "acme".to_owned(),
                    source_sandbox: "sb-del-1".to_owned(),
                    checkpoint_id: "cp-old".to_owned(),
                    pool: DEFAULT_POOL_ID.to_owned(),
                    target_node_id: None,
                    local_only: false,
                });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !transport
                    .checkpoint_delete_events
                    .lock()
                    .expect("events")
                    .is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("checkpoint delete event delivered");

        {
            let events = transport.checkpoint_delete_events.lock().expect("events");
            assert_eq!(events.len(), 1);
            assert!(events[0].deleted);
            assert_eq!(events[0].source_sandbox, "sb-del-1");
            assert_eq!(events[0].checkpoint_id, "cp-old");
            assert_eq!(events[0].node_id, "gc-node-1");
        }

        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker stopped cleanly");
        assert_eq!(drain.failed, 0);
    }

    #[test]
    fn cached_artifact_scanner_combines_layer_store_and_vz_checkpoints() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "mabox-worker-scanner-{}-{stamp}",
            std::process::id()
        ));
        let storage_root = root.join("storage");
        let vz_root = root.join("checkpoints");
        std::fs::create_dir_all(&root).expect("mkdir root");

        let store = mabox_storage::LayerStore::new(&storage_root);
        let base_file = root.join("rootfs.ext4");
        std::fs::write(&base_file, vec![0x42u8; 32 * 1024]).expect("write rootfs");
        let blob = store.put_file(&base_file).expect("put base");

        let vz_cp_dir = vz_root.join("tmpl-vz-v1").join("golden-v1");
        std::fs::create_dir_all(&vz_cp_dir).expect("mkdir vz cp");
        std::fs::write(vz_cp_dir.join("checkpoint.json"), b"{}").expect("write checkpoint.json");

        let scanner = super::CachedArtifactScanner {
            layer_store: Some(store),
            storage_root: Some(storage_root),
            vz_checkpoints_root: Some(vz_root),
        };
        let keys = scanner.scan();
        assert!(keys.contains(&format!("cas:{}", blob.digest.as_str())));
        assert!(keys.contains(&"cp:tmpl-vz-v1/golden-v1".to_owned()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn track_a_hot_handover_skips_vm_destruction_and_advertises_verified_reattach() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..2)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig::default(),
                        ))),
                    ))))
                })
                .collect(),
        );
        let handover_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let config = ShardedWorkerConfig {
            node_id: "track-a-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 4,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-track-a",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: "rel-v2".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            reattach_capable: true,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: Some(Arc::clone(&handover_flag)),
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: true,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // Start a sandbox on the worker.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "tenant-a".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-track-a-1".to_owned(),
                        sandbox: "sb-zero-pause".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 1,
                        fence_token: 2,
                    },
                    spec: NodeSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 30_000,
                        policy: SandboxPolicy::default(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !transport.events.lock().expect("events").is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("start event delivered");

        // Trigger Track A SIGUSR2 hot handover: worker MUST NOT pause or destroy the VM!
        handover_flag.store(true, std::sync::atomic::Ordering::Release);
        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker stopped cleanly");
        assert_eq!(drain.checkpointed, 0);
        assert_eq!(drain.destroyed, 0);
        assert_eq!(drain.failed, 0);
        assert!(
            transport
                .emergency_checkpoints
                .lock()
                .expect("emergency")
                .is_empty(),
            "Track A handover must not checkpoint or destroy live VMs"
        );
        // Verify the sandbox is STILL running untouched in its shard!
        let shard_idx = worker_shard_index("sb-zero-pause", shards.len());
        let active_ids = shards[shard_idx].lock().await.agent().active_sandbox_ids();
        assert_eq!(active_ids.len(), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn adaptive_long_poll_switches_between_active_grace_and_idle_backoff() {
        let grace = Duration::from_secs(60);
        // Immediate poll on restart, in-flight DB op, or Spot preemption.
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None,
                Some(25_000),
                grace,
                true,
                false,
                false,
                true,
                None,
            ),
            Some(0)
        );
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None,
                Some(25_000),
                grace,
                false,
                true,
                false,
                true,
                None,
            ),
            Some(mabox_core::fsm::node::IN_FLIGHT_LONG_POLL_CAP_MS)
        );
        // In-flight work with long-poll disabled falls back to immediate poll (Some(0)).
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                Some(0),
                None,
                grace,
                false,
                true,
                false,
                true,
                None,
            ),
            Some(0)
        );
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None,
                Some(25_000),
                grace,
                false,
                false,
                true,
                true,
                None,
            ),
            Some(0)
        );
        // Explicit long_poll_ms always takes precedence when not restarting/in-flight/preempting.
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                Some(12_000),
                Some(25_000),
                grace,
                false,
                false,
                false,
                false,
                None,
            ),
            Some(12_000)
        );
        // Active sandbox -> adaptive 25s long-poll for <1ms wakeup.
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None,
                Some(25_000),
                grace,
                false,
                false,
                false,
                true,
                None,
            ),
            Some(25_000)
        );
        // Zero sandboxes but still inside grace window -> keep 25s long-poll.
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None,
                Some(25_000),
                grace,
                false,
                false,
                false,
                false,
                Some(Duration::from_secs(10)),
            ),
            Some(25_000)
        );
        // Zero sandboxes past grace window -> None (reverts to idle exponential backoff for scale-to-zero).
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None,
                Some(25_000),
                grace,
                false,
                false,
                false,
                false,
                Some(Duration::from_secs(65)),
            ),
            None
        );
        // Disabled adaptive long-poll -> None even with active sandboxes.
        assert_eq!(
            super::resolve_adaptive_poll_wait_ms(
                None, None, grace, false, false, false, true, None,
            ),
            None
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_executes_zero_db_direct_exec_data_rpc() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..2)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig {
                                capacity_vcpus: 8,
                                capacity_memory_mib: 4096,
                                fail_every: None,
                            },
                        ))),
                    ))))
                })
                .collect(),
        );
        let config = ShardedWorkerConfig {
            node_id: "direct-exec-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 8,
            drain_concurrency: super::DEFAULT_DRAIN_CONCURRENCY,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-direct-exec",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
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
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");
        assert!(
            *transport
                .last_poll_supports_direct_exec
                .lock()
                .expect("flag"),
            "worker poll must advertise supports_direct_exec=true"
        );

        // Start a sandbox first.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "t1".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-direct".to_owned(),
                        sandbox: "sb-direct-1".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 0,
                        fence_token: 1,
                    },
                    spec: NodeSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 30_000,
                        policy: SandboxPolicy::default(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !transport.events.lock().expect("events").is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("start delivered");

        // Dispatch a zero-DB direct exec via `data_rpcs` AND one for a missing sandbox (404).
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.data_rpcs.push(NodeDataRpcDispatch {
                rpc_id: "rpc-exec-1".to_owned(),
                tenant: "t1".to_owned(),
                sandbox: "sb-direct-1".to_owned(),
                kind: SandboxDataRpcKind::Exec {
                    operation_id: "dexec-1".to_owned(),
                    request_id: 99,
                    program: "/bin/echo".to_owned(),
                    args: vec!["zero-db-ok".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            });
            pending.data_rpcs.push(NodeDataRpcDispatch {
                rpc_id: "rpc-exec-missing".to_owned(),
                tenant: "t1".to_owned(),
                sandbox: "sb-nonexistent".to_owned(),
                kind: SandboxDataRpcKind::Exec {
                    operation_id: "dexec-missing".to_owned(),
                    request_id: 100,
                    program: "/bin/echo".to_owned(),
                    args: vec!["nope".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport.data_rpc_results.lock().expect("results").len() >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("direct exec results delivered");

        let results = transport.data_rpc_results.lock().expect("results").clone();
        let ok_res = results
            .iter()
            .find(|(id, _)| id == "rpc-exec-1")
            .expect("rpc-exec-1");
        match &ok_res.1 {
            DataRpcResultPayload::Exec {
                stdout,
                exit_code,
                error,
                ..
            } => {
                assert_eq!(*exit_code, Some(0));
                assert!(error.is_none());
                assert!(String::from_utf8_lossy(stdout).contains("zero-db-ok"));
            }
            other => panic!("expected DataRpcResultPayload::Exec, got {other:?}"),
        }

        let missing_res = results
            .iter()
            .find(|(id, _)| id == "rpc-exec-missing")
            .expect("rpc-exec-missing");
        match &missing_res.1 {
            DataRpcResultPayload::Error { status, .. } => assert_eq!(*status, 404),
            other => panic!("expected 404 error for missing sandbox, got {other:?}"),
        }

        let _ = shutdown_tx.send(true);
        let _ = worker_handle.await.expect("worker stopped");
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn preemption_triggers_cordon_and_bounded_parallel_streaming_drain() {
        use crate::preemption::{FilePreemptionProbe, PreemptionProbeChain};

        let flag_path = std::env::temp_dir().join(format!(
            "mabox-worker-preempt-{}-{}.flag",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_file(&flag_path);

        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..8)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig::default(),
                        ))),
                    ))))
                })
                .collect(),
        );
        let probe_chain = Arc::new(StdMutex::new(PreemptionProbeChain::new(
            vec![Box::new(FilePreemptionProbe::new(&flag_path))],
            Duration::from_millis(50),
        )));
        let preemption_checker: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            probe_chain
                .lock()
                .is_ok_and(|mut chain| chain.is_preempting())
        });

        let config = ShardedWorkerConfig {
            node_id: "spot-drain-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 16,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(32),
            explicit_memory_mib: Some(32_768),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 8,
            exec_concurrency: 16,
            drain_concurrency: 3,
            long_poll_ms: Some(200),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-spot-drain",
            on_sandbox_started: None,
            preemption_checker: Some(preemption_checker),
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: "rel-spot".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: true,
            checkpoint_on_shutdown: true,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // Launch 12 sandboxes distributed across all 8 shards.
        let total_sandboxes = 12_u64;
        {
            let mut pending = transport.pending.lock().expect("pending");
            for idx in 1..=total_sandboxes {
                pending.commands.push(NodeDispatch {
                    tenant: "tenant-spot".to_owned(),
                    request: NodeApplyRequest {
                        command: NodeCommand {
                            operation_id: format!("op-spot-start-{idx}"),
                            sandbox: format!("sb-spot-{idx:02}"),
                            kind: NodeCommandKind::Start,
                            generation: 1,
                            fence_token: idx * 10,
                        },
                        spec: NodeSpec {
                            image_ref: "alpine:latest".to_owned(),
                            vcpu_count: 1,
                            memory_mib: 256,
                            disk_size_mib: None,
                            hard_ttl_ms: None,
                            lease_ttl_ms: None,
                            renewal_window_ms: 30_000,
                            policy: SandboxPolicy::default(),
                        },
                        peer_hints: Vec::new(),
                        local_only_checkpoint: false,
                        eager_peer_handoff: false,
                    },
                });
            }
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if transport.events.lock().expect("events").len()
                    >= usize::try_from(total_sandboxes).unwrap_or(0)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("all 12 start events delivered");

        // Trigger Spot preemption notice via file probe -> worker must advertise
        // `preempting=true` and soft-cordon capacity to `(0, 0)`.
        std::fs::write(&flag_path, "imminent\n").expect("write preemption flag");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let observed = transport
                    .polls
                    .lock()
                    .expect("polls")
                    .iter()
                    .any(|p| p.preempting && p.capacity_cpu == 0 && p.capacity_memory_mib == 0);
                if observed {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("worker observed preemption notice and cordoned capacity");

        // Shutdown must evacuate ALL 12 sandboxes (even with preserve_on_shutdown=true)
        // using bounded parallel streaming drain and report every fenced checkpoint.
        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker drained cleanly");
        assert_eq!(drain.checkpointed, 12);
        assert_eq!(drain.destroyed, 12);
        assert_eq!(drain.failed, 0);

        let reports = transport
            .emergency_checkpoints
            .lock()
            .expect("emergency checkpoints")
            .clone();
        assert_eq!(reports.len(), 12);
        for idx in 1..=total_sandboxes {
            let expected_id = format!("sb-spot-{idx:02}");
            let found = reports
                .iter()
                .find(|r| r.sandbox == expected_id)
                .unwrap_or_else(|| panic!("missing emergency checkpoint for {expected_id}"));
            assert_eq!(found.tenant, "tenant-spot");
            assert_eq!(found.generation, 1);
            assert_eq!(found.fence_token, idx * 10);
            assert!(found.checkpoint.checkpoint_id.starts_with("preempt-"));
        }

        let _ = std::fs::remove_file(&flag_path);
    }

    #[tokio::test]
    async fn direct_exec_chunk_forwarder_skips_http_for_fast_commands_and_streams_long_ones() {
        let transport = MockTransport::default();

        // 1. Fast command (< 40ms): finishes inside coalesce window -> ZERO chunk POSTs!
        let (tx_fast, rx_fast) = tokio::sync::mpsc::channel(8);
        let (finish_fast, fast_done) = oneshot::channel();
        let fast_task = tokio::spawn(super::forward_direct_exec_chunks(
            transport.clone(),
            "dexec-fast".to_owned(),
            rx_fast,
            fast_done,
            Duration::from_millis(60),
        ));
        tx_fast
            .send((mabox_control::OutputStream::Stdout, b"fast-out\n".to_vec()))
            .await
            .expect("send chunk");
        let _ = finish_fast.send(());
        drop(tx_fast);
        fast_task.await.expect("fast forwarder");
        assert_eq!(
            transport.exec_chunks.lock().expect("chunks").len(),
            0,
            "fast direct exec must skip redundant POST /v1/exec/chunk HTTP round-trip"
        );

        // 2. Long-running command (> 40ms): coalesces initial burst, then streams live chunks!
        let (tx_slow, rx_slow) = tokio::sync::mpsc::channel(8);
        let (finish_slow, slow_done) = oneshot::channel();
        let slow_task = tokio::spawn(super::forward_direct_exec_chunks(
            transport.clone(),
            "dexec-slow".to_owned(),
            rx_slow,
            slow_done,
            Duration::from_millis(30),
        ));
        tx_slow
            .send((mabox_control::OutputStream::Stdout, b"part1-".to_vec()))
            .await
            .expect("send 1");
        tx_slow
            .send((mabox_control::OutputStream::Stdout, b"part2\n".to_vec()))
            .await
            .expect("send 2");
        tokio::time::sleep(Duration::from_millis(55)).await;
        // Initial same-stream burst should already be flushed as 1 coalesced chunk!
        assert_eq!(transport.exec_chunks.lock().expect("chunks").len(), 1);
        assert_eq!(
            transport.exec_chunks.lock().expect("chunks")[0].2,
            b"part1-part2\n"
        );
        // Subsequent chunk streams live immediately.
        tx_slow
            .send((mabox_control::OutputStream::Stderr, b"live-err\n".to_vec()))
            .await
            .expect("send 3");
        let _ = finish_slow.send(());
        drop(tx_slow);
        slow_task.await.expect("slow forwarder");

        let chunks = transport.exec_chunks.lock().expect("chunks");
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[1].1, mabox_control::OutputStream::Stderr);
        assert_eq!(chunks[1].2, b"live-err\n");
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn shutdown_drain_skips_checkpoints_when_worker_disabled_or_sandbox_destroy_on_shutdown()
    {
        let make_dispatch =
            |tenant: &str, sandbox: &str, idx: u64, disruption: mabox_control::DisruptionPolicy| {
                NodeDispatch {
                    tenant: tenant.to_owned(),
                    request: NodeApplyRequest {
                        command: NodeCommand {
                            operation_id: format!("op-start-{sandbox}-{idx}"),
                            sandbox: sandbox.to_owned(),
                            kind: NodeCommandKind::Start,
                            generation: 1,
                            fence_token: idx * 10,
                        },
                        spec: NodeSpec {
                            image_ref: "alpine:latest".to_owned(),
                            vcpu_count: 1,
                            memory_mib: 256,
                            disk_size_mib: None,
                            hard_ttl_ms: None,
                            lease_ttl_ms: None,
                            renewal_window_ms: 30_000,
                            policy: SandboxPolicy {
                                disruption,
                                ..SandboxPolicy::default()
                            },
                        },
                        peer_hints: Vec::new(),
                        local_only_checkpoint: false,
                        eager_peer_handoff: false,
                    },
                }
            };

        // Case 1: Worker-wide `checkpoint_on_shutdown = false` destroys all running sandboxes with 0 checkpoints.
        {
            let transport = MockTransport::default();
            {
                let mut pending = transport.pending.lock().expect("pending");
                for idx in 1..=3_u64 {
                    pending.commands.push(make_dispatch(
                        "tenant-rl",
                        &format!("sb-no-cp-{idx}"),
                        idx,
                        mabox_control::DisruptionPolicy::MigrateWhenIdle,
                    ));
                }
            }
            let shards: Arc<Vec<NodeShard>> = Arc::new(
                (0..2)
                    .map(|_| {
                        Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                            ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                                InMemoryRuntimeConfig::default(),
                            ))),
                        ))))
                    })
                    .collect(),
            );
            let config = ShardedWorkerConfig {
                node_id: "node-no-cp".to_owned(),
                pool: DEFAULT_POOL_ID.to_owned(),
                availability_zone: None,
                role: mabox_control::NodeRole::Compute,
                physical_cpu: 8,
                overcommit: OvercommitConfig::default(),
                explicit_cpu: Some(8),
                explicit_memory_mib: Some(4096),
                fallback_memory_mib: None,
                scale_explicit_with_overcommit: false,
                lifecycle_concurrency: 4,
                exec_concurrency: 8,
                drain_concurrency: 4,
                long_poll_ms: None,
                active_long_poll_ms: None,
                active_long_poll_grace: Duration::from_secs(1),
                idle_poll_initial: Duration::from_millis(10),
                idle_poll_max: Duration::from_millis(50),
                local_gc_interval: None,
                remote_gc_interval: None,
                cloud_only: false,
                cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
                allowed_rootfs_dirs: Vec::new(),
                profiles: ProfileCatalog::builtin(),
                log_prefix: "test-no-cp",
                on_sandbox_started: None,
                preemption_checker: None,
                ingress_registry: None,
                on_edge_tunnel_addrs: None,
                release_id: "rel-1".to_owned(),
                agent_version: "0.1.0".to_owned(),
                supported_compat_classes: Vec::new(),
                reattach_capable: false,
                initial_reattached_sandboxes: Vec::new(),
                preserved_sandboxes: Vec::new(),
                handover_flag: None,
                preserve_on_shutdown: false,
                checkpoint_on_shutdown: false,
                drain_strategy: None,
                drain_handoff_timeout: None,
                peer_advertise_addr: None,
                peer_hints: None,
                metrics: None,
                isolation_classes: Vec::new(),
                capabilities: Vec::new(),
                capacity_cpu_millicores: 0,
                capacity_gpus: 0,
                gpu_model: None,
                gpu_vram_mib: 0,
                cuda_driver_version: None,
                gpu_arch: None,
                cuda_checkpoint_available: false,
                trusted_tenant_scope: None,
                dormant_handler: None,
                mesh_advertise_addr: None,
                private_mesh: None,
                vfs_manager: None,
                peer_client_config: None,
                attestation_signer: None,
                lifecycle_events: None,
                surplus_controller: None,
            };
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (ready_tx, ready_rx) = oneshot::channel();
            let handle = tokio::spawn(run_sharded_worker(
                transport.clone(),
                Arc::clone(&shards),
                config,
                shutdown_rx,
                Some(ready_tx),
            ));
            ready_rx.await.expect("worker ready");
            transport.notify.notify_waiters();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if transport.events.lock().expect("events").len() >= 3 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("all 3 sandboxes started");

            let _ = shutdown_tx.send(true);
            let drain = handle.await.expect("drain completed");
            assert_eq!(drain.checkpointed, 0);
            assert_eq!(drain.destroyed, 3);
            assert_eq!(drain.failed, 0);
            assert!(
                transport
                    .emergency_checkpoints
                    .lock()
                    .expect("emergency")
                    .is_empty(),
                "worker with checkpoint_on_shutdown=false must not report emergency checkpoints"
            );
        }

        // Case 2: Worker has `checkpoint_on_shutdown = true`, mixed durable + `DestroyOnShutdown` sandboxes.
        {
            let transport = MockTransport::default();
            {
                let mut pending = transport.pending.lock().expect("pending");
                pending.commands.push(make_dispatch(
                    "tenant-mix",
                    "sb-durable",
                    1,
                    mabox_control::DisruptionPolicy::MigrateWhenIdle,
                ));
                pending.commands.push(make_dispatch(
                    "tenant-mix",
                    "sb-disposable",
                    2,
                    mabox_control::DisruptionPolicy::DestroyOnShutdown,
                ));
            }
            let shards: Arc<Vec<NodeShard>> = Arc::new(
                (0..2)
                    .map(|_| {
                        Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                            ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                                InMemoryRuntimeConfig::default(),
                            ))),
                        ))))
                    })
                    .collect(),
            );
            let config = ShardedWorkerConfig {
                node_id: "node-mixed-cp".to_owned(),
                pool: DEFAULT_POOL_ID.to_owned(),
                availability_zone: None,
                role: mabox_control::NodeRole::Compute,
                physical_cpu: 8,
                overcommit: OvercommitConfig::default(),
                explicit_cpu: Some(8),
                explicit_memory_mib: Some(4096),
                fallback_memory_mib: None,
                scale_explicit_with_overcommit: false,
                lifecycle_concurrency: 4,
                exec_concurrency: 8,
                drain_concurrency: 4,
                long_poll_ms: None,
                active_long_poll_ms: None,
                active_long_poll_grace: Duration::from_secs(1),
                idle_poll_initial: Duration::from_millis(10),
                idle_poll_max: Duration::from_millis(50),
                local_gc_interval: None,
                remote_gc_interval: None,
                cloud_only: false,
                cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
                allowed_rootfs_dirs: Vec::new(),
                profiles: ProfileCatalog::builtin(),
                log_prefix: "test-mixed-cp",
                on_sandbox_started: None,
                preemption_checker: None,
                ingress_registry: None,
                on_edge_tunnel_addrs: None,
                release_id: "rel-1".to_owned(),
                agent_version: "0.1.0".to_owned(),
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
                isolation_classes: Vec::new(),
                capabilities: Vec::new(),
                capacity_cpu_millicores: 0,
                capacity_gpus: 0,
                gpu_model: None,
                gpu_vram_mib: 0,
                cuda_driver_version: None,
                gpu_arch: None,
                cuda_checkpoint_available: false,
                trusted_tenant_scope: None,
                dormant_handler: None,
                mesh_advertise_addr: None,
                private_mesh: None,
                vfs_manager: None,
                peer_client_config: None,
                attestation_signer: None,
                lifecycle_events: None,
                surplus_controller: None,
            };
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (ready_tx, ready_rx) = oneshot::channel();
            let handle = tokio::spawn(run_sharded_worker(
                transport.clone(),
                Arc::clone(&shards),
                config,
                shutdown_rx,
                Some(ready_tx),
            ));
            ready_rx.await.expect("worker ready");
            transport.notify.notify_waiters();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if transport.events.lock().expect("events").len() >= 2 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("both sandboxes started");

            let _ = shutdown_tx.send(true);
            let drain = handle.await.expect("drain completed");
            assert_eq!(drain.checkpointed, 1);
            assert_eq!(drain.destroyed, 2);
            assert_eq!(drain.failed, 0);
            let reports = transport
                .emergency_checkpoints
                .lock()
                .expect("emergency")
                .clone();
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].sandbox, "sb-durable");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ephemeral_rl_worker_reports_local_only_checkpoint_and_skips_shutdown_checkpoint() {
        let transport = MockTransport::default();
        let rl_policy = mabox_control::SandboxPolicy {
            profile: Some("rl".to_owned()),
            ..mabox_control::SandboxPolicy::default()
        };
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "rl".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-rl-start".to_owned(),
                        sandbox: "sb-rl-1".to_owned(),
                        generation: 1,
                        fence_token: 1,
                        kind: NodeCommandKind::Start,
                    },
                    spec: NodeSpec {
                        image_ref: "/rootfs.ext4".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 5_000,
                        policy: rl_policy.clone(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
            pending.commands.push(NodeDispatch {
                tenant: "rl".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-rl-running-start".to_owned(),
                        sandbox: "sb-rl-running".to_owned(),
                        generation: 1,
                        fence_token: 1,
                        kind: NodeCommandKind::Start,
                    },
                    spec: NodeSpec {
                        image_ref: "/rootfs.ext4".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 5_000,
                        policy: rl_policy.clone(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..2)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig::default(),
                        ))),
                    ))))
                })
                .collect(),
        );
        let config = ShardedWorkerConfig {
            node_id: "node-rl-1".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 8,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 4,
            exec_concurrency: 8,
            drain_concurrency: 4,
            long_poll_ms: None,
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::from_secs(1),
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-rl-local-only",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: "rel-1".to_owned(),
            agent_version: "0.1.0".to_owned(),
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
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker ready");
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if transport.events.lock().expect("events").len() >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("both rl sandboxes started");

        // Snapshot `sb-rl-1` and verify worker reports `CheckpointRemoteState::LocalOnly`.
        transport
            .pending
            .lock()
            .expect("pending")
            .commands
            .push(NodeDispatch {
                tenant: "rl".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-rl-snap".to_owned(),
                        sandbox: "sb-rl-1".to_owned(),
                        generation: 2,
                        fence_token: 2,
                        kind: NodeCommandKind::Snapshot {
                            checkpoint_id: "cp-rl-1".to_owned(),
                        },
                    },
                    spec: NodeSpec {
                        image_ref: "/rootfs.ext4".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 5_000,
                        policy: rl_policy,
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if transport.events.lock().expect("events").len() >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("rl snapshot completed");

        let states = transport
            .event_remote_states
            .lock()
            .expect("states")
            .clone();
        assert!(
            states.iter().any(|(sb, st)| {
                sb == "sb-rl-1"
                    && matches!(
                        st,
                        Some(mabox_control::CheckpointRemoteState::LocalOnly { owner_node_id })
                            if owner_node_id == "node-rl-1"
                    )
            }),
            "rl profile snapshot must report CheckpointRemoteState::LocalOnly; got: {states:?}"
        );

        // Shut down worker with `checkpoint_on_shutdown = true`: running `sb-rl-running` MUST NOT be emergency-checkpointed.
        let _ = shutdown_tx.send(true);
        let drain = handle.await.expect("drain completed");
        assert_eq!(drain.checkpointed, 0);
        assert!(
            transport
                .emergency_checkpoints
                .lock()
                .expect("emergency")
                .is_empty(),
            "rl/ephemeral sandbox must skip emergency shutdown checkpointing"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn worker_advertises_peer_addr_and_registers_dispatch_peer_hints() {
        let transport = MockTransport::default();
        let digest = mabox_storage::Digest::parse("b".repeat(64)).expect("digest");
        let peer_hints = mabox_storage::PeerHintDirectory::default();
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "t-peer".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-peer-start".to_owned(),
                        sandbox: "sb-peer-1".to_owned(),
                        generation: 1,
                        fence_token: 1,
                        kind: NodeCommandKind::Start,
                    },
                    spec: NodeSpec {
                        image_ref: format!("cas://{}", digest.as_str()),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 5_000,
                        policy: SandboxPolicy::default(),
                    },
                    peer_hints: vec!["http://10.0.0.9:9201".to_owned()],
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
            )))),
        ))]);
        let config = ShardedWorkerConfig {
            node_id: "node-peer-1".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 2,
            long_poll_ms: None,
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::from_secs(1),
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-peer-hints",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: "rel-1".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: Some("http://10.0.0.5:9201".to_owned()),
            peer_hints: Some(peer_hints.clone()),
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker ready");
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !transport.events.lock().expect("events").is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("start event observed");

        let polls = transport.polls.lock().expect("polls").clone();
        assert!(
            polls
                .iter()
                .any(|p| p.peer_advertise_addr.as_deref() == Some("http://10.0.0.5:9201")),
            "worker poll must advertise peer_advertise_addr"
        );
        assert_eq!(
            peer_hints.peers_for_blob(&digest),
            vec!["http://10.0.0.9:9201".to_owned()],
            "dispatch peer_hints must be registered into PeerHintDirectory before runtime execution"
        );

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[test]
    fn should_prepare_for_upgrade_skips_peer_drain_and_preemption() {
        assert!(!super::should_prepare_for_upgrade_on_shutdown(
            false,
            false,
            mabox_control::DrainStrategy::Destroy
        ));
        assert!(super::should_prepare_for_upgrade_on_shutdown(
            true,
            false,
            mabox_control::DrainStrategy::Destroy
        ));
        assert!(super::should_prepare_for_upgrade_on_shutdown(
            true,
            false,
            mabox_control::DrainStrategy::Remote
        ));
        // Spot preemption must evacuate rather than detach in-place.
        assert!(!super::should_prepare_for_upgrade_on_shutdown(
            true,
            true,
            mabox_control::DrainStrategy::Remote
        ));
        // Explicit `MABOX_DRAIN_STRATEGY=peer` must keep live runtimes attached
        // so peer handoff can pause & migrate them before exiting.
        assert!(!super::should_prepare_for_upgrade_on_shutdown(
            true,
            false,
            mabox_control::DrainStrategy::Peer
        ));
        assert!(!super::should_prepare_for_upgrade_on_shutdown(
            true,
            true,
            mabox_control::DrainStrategy::Peer
        ));
    }

    #[test]
    fn drain_single_node_skips_detached_reattach_sandboxes() {
        let mut node = LoopbackNode::new(NodeAgent::new(InMemoryRuntime::new(
            InMemoryRuntimeConfig::default(),
        )));
        let kept = mabox_core::SandboxId::new("sb-detached").expect("id");
        let drained = mabox_core::SandboxId::new("sb-drained").expect("id");
        let spec = mabox_core::SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        node.agent_mut().create(&kept, &spec).expect("create kept");
        node.agent_mut()
            .create(&drained, &spec)
            .expect("create drained");

        let detached: std::collections::HashSet<String> =
            [kept.as_str().to_owned()].into_iter().collect();
        let report = super::drain_single_node_with_checkpoints(
            &mut node,
            "test-detached-skip",
            false,
            None,
            Some(&detached),
            None,
        );
        assert_eq!(report.destroyed, 1);
        assert_eq!(report.failed, 0);
        assert_eq!(
            node.agent().status(&kept).map(|s| s.state),
            Some(mabox_core::SandboxState::Running),
            "detached sandbox must be left untouched during rolling-restart drain"
        );
        assert!(
            matches!(
                node.agent().status(&drained).map(|s| s.state),
                None | Some(mabox_core::SandboxState::Stopped)
            ),
            "non-detached sandbox must be destroyed"
        );
    }

    #[tokio::test]
    async fn fence_all_shards_egress_cuts_non_detached_sandboxes_before_evacuation() {
        let spec = mabox_core::SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let sb_a = mabox_core::SandboxId::new("sb-evac-a").expect("id");
        let sb_b = mabox_core::SandboxId::new("sb-evac-b").expect("id");
        let sb_keep = mabox_core::SandboxId::new("sb-detached-keep").expect("id");

        let mut node0 = LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
            InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
        ))));
        node0.agent_mut().create(&sb_a, &spec).expect("create a");
        node0
            .agent_mut()
            .create(&sb_keep, &spec)
            .expect("create keep");

        let mut node1 = LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
            InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
        ))));
        node1.agent_mut().create(&sb_b, &spec).expect("create b");

        let shards = Arc::new(vec![
            Arc::new(tokio::sync::Mutex::new(node0)),
            Arc::new(tokio::sync::Mutex::new(node1)),
        ]);
        let detached: Arc<std::collections::HashSet<String>> =
            Arc::new([sb_keep.as_str().to_owned()].into_iter().collect());

        super::fence_all_shards_egress(&shards, Some(&detached)).await;

        let guard0 = shards[0].lock().await;
        let guard1 = shards[1].lock().await;
        assert!(
            guard0.agent().is_egress_fenced(&sb_a),
            "evacuating sandbox on shard 0 must be fenced in Phase 0"
        );
        assert!(
            !guard0.agent().is_egress_fenced(&sb_keep),
            "detached rolling-upgrade sandbox must NOT be fenced"
        );
        assert!(
            guard1.agent().is_egress_fenced(&sb_b),
            "evacuating sandbox on shard 1 must be fenced in Phase 0"
        );
    }

    #[test]
    fn update_active_fence_enforces_monotonicity_and_preserves_running_on_error() {
        let mut fences = std::collections::HashMap::new();
        let start_ev = NodeEvent {
            operation_id: "op-start".to_owned(),
            sandbox: "sb-f".to_owned(),
            observed: SandboxStateWire::Running,
            generation: 2,
            fence_token: 5,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        super::update_active_fence(&mut fences, "sb-f", &start_ev, "acme", None, true);
        assert_eq!(
            fences.get("sb-f").map(|f| (f.generation, f.fence_token)),
            Some((2, 5))
        );

        // Stale Destroy with lower `(gen, fence)` must NOT drop the live VM!
        let stale_destroy = NodeEvent {
            operation_id: "op-stale".to_owned(),
            sandbox: "sb-f".to_owned(),
            observed: SandboxStateWire::Stopped,
            generation: 2,
            fence_token: 4,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        super::update_active_fence(&mut fences, "sb-f", &stale_destroy, "acme", None, true);
        assert_eq!(
            fences.get("sb-f").map(|f| (f.generation, f.fence_token)),
            Some((2, 5)),
            "stale event must never evict a newer live fence"
        );

        // Failed command where VM remained Running must keep committed `(2, 5)`.
        let failed_pause = NodeEvent {
            operation_id: "op-fail-pause".to_owned(),
            sandbox: "sb-f".to_owned(),
            observed: SandboxStateWire::Running,
            generation: 2,
            fence_token: 6,
            checkpoint: None,
            error: Some("transient snapshot failure".to_owned()),
            attestation: None,
        };
        super::update_active_fence(&mut fences, "sb-f", &failed_pause, "acme", None, true);
        assert_eq!(
            fences.get("sb-f").map(|f| (f.generation, f.fence_token)),
            Some((2, 5)),
            "failed transition keeping VM Running must not advance committed fence"
        );

        // Newer Destroy removes cleanly.
        let newer_destroy = NodeEvent {
            operation_id: "op-destroy".to_owned(),
            sandbox: "sb-f".to_owned(),
            observed: SandboxStateWire::Stopped,
            generation: 2,
            fence_token: 6,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        super::update_active_fence(&mut fences, "sb-f", &newer_destroy, "acme", None, true);
        assert!(!fences.contains_key("sb-f"));
    }

    #[test]
    fn record_sandbox_tenant_evicts_only_inactive_and_preserves_live_fences() {
        let tenants = StdMutex::new(std::collections::HashMap::new());
        let active_fences = StdMutex::new(std::collections::HashMap::new());
        active_fences.lock().expect("lock").insert(
            "sb-live".to_owned(),
            super::ActiveSandboxFence {
                tenant: "tenant-live".to_owned(),
                generation: 1,
                fence_token: 1,
                compat_class_id: None,
                checkpoint_on_shutdown: true,
            },
        );
        super::record_sandbox_tenant(&tenants, &active_fences, "sb-live", "tenant-live");
        for idx in 0..super::MAX_SANDBOX_TENANT_ENTRIES {
            super::record_sandbox_tenant(
                &tenants,
                &active_fences,
                &format!("sb-dead-{idx}"),
                "tenant-dead",
            );
        }
        let guard = tenants.lock().expect("tenants");
        assert_eq!(
            guard.get("sb-live").map(String::as_str),
            Some("tenant-live"),
            "live sandbox tenant must never be wiped on capacity eviction"
        );
        assert!(
            guard.len() < super::MAX_SANDBOX_TENANT_ENTRIES,
            "inactive sandboxes must be selectively evicted"
        );
    }

    #[test]
    fn compute_effective_poll_capacities_zeros_millicores_and_gpus_when_cordoned() {
        assert_eq!(
            super::compute_effective_poll_capacities(8, 16_384, 7_500, 2, false),
            (8, 16_384, 7_500, 2)
        );
        assert_eq!(
            super::compute_effective_poll_capacities(8, 16_384, 0, 2, false),
            (8, 16_384, 8_000, 2)
        );
        assert_eq!(
            super::compute_effective_poll_capacities(8, 16_384, 7_500, 2, true),
            (0, 0, 0, 0),
            "preempting / hard-pressured nodes must zero millicores and GPUs"
        );
        assert_eq!(
            super::compute_effective_poll_capacities(0, 16_384, 7_500, 2, false),
            (0, 0, 0, 0),
            "zero-CPU capacity (hard memory pressure) must zero millicores and GPUs"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_reattached_preserved_sandboxes_seed_active_fences_and_loopback_fences() {
        let transport = MockTransport::default();
        let sb_id = mabox_core::SandboxId::new("sb-direct-reattach").expect("id");
        let spec = mabox_core::SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let mut policy = SandboxPolicy::default();
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        policy
            .labels
            .insert("mabox.generation".to_owned(), "4".to_owned());
        policy
            .labels
            .insert("mabox.fence_token".to_owned(), "9".to_owned());

        let mut node = LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
            InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
        ))));
        node.agent_mut()
            .create_at_with_policy(&sb_id, &spec, &policy, 1_000)
            .expect("create reattached sandbox");

        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(node))]);
        let config = ShardedWorkerConfig {
            node_id: "node-reattach-1".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 2,
            long_poll_ms: None,
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::from_secs(1),
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-direct-reattach",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: "rel-1".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: vec![sb_id.as_str().to_owned()],
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: true,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker ready");

        // LoopbackNode fence must be seeded from persisted metadata so stale commands are rejected.
        assert_eq!(
            shards[0].lock().await.fence_for(&sb_id),
            Some((4, 9)),
            "LoopbackNode::fences must be seeded from direct-reattached preserved_sandboxes"
        );

        let _ = shutdown_tx.send(true);
        let drain = handle.await.expect("worker join");
        assert_eq!(drain.checkpointed, 1);

        let reports = transport.emergency_checkpoints.lock().expect("reports");
        assert_eq!(
            reports.len(),
            1,
            "direct-reattached sandbox emergency checkpoint must NOT be silently dropped"
        );
        assert_eq!(reports[0].tenant, "acme");
        assert_eq!(reports[0].sandbox, "sb-direct-reattach");
        assert_eq!(reports[0].generation, 4);
        assert_eq!(reports[0].fence_token, 9);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stale_local_only_checkpoint_delete_preserves_sandbox_paused_at_newer_checkpoint() {
        let transport = MockTransport::default();
        let sb_id = mabox_core::SandboxId::new("sb-cp-gc").expect("id");
        let spec = mabox_core::SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let mut node = LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
            InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
        ))));
        node.agent_mut().create(&sb_id, &spec).expect("create");
        node.agent_mut()
            .pause(
                &sb_id,
                crate::CheckpointRef::new("cp-1").with_local_only(true),
            )
            .expect("pause cp-1");
        node.agent_mut().resume(&sb_id).expect("resume");
        node.agent_mut()
            .pause(
                &sb_id,
                crate::CheckpointRef::new("cp-2").with_local_only(true),
            )
            .expect("pause cp-2");

        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(node))]);
        let config = ShardedWorkerConfig {
            node_id: "node-gc-1".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 2,
            long_poll_ms: None,
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::from_secs(1),
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-stale-cp-del",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: "rel-1".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker ready");

        // Deleting stale `cp-1` local_only must NOT destroy sandbox paused at `cp-2`!
        transport
            .pending
            .lock()
            .expect("pending")
            .checkpoint_deletes
            .push(NodeCheckpointDeleteDispatch {
                tenant: "acme".to_owned(),
                source_sandbox: "sb-cp-gc".to_owned(),
                checkpoint_id: "cp-1".to_owned(),
                pool: DEFAULT_POOL_ID.to_owned(),
                target_node_id: None,
                local_only: true,
            });
        transport.notify.notify_waiters();
        tokio::time::sleep(Duration::from_millis(120)).await;
        {
            let guard = shards[0].lock().await;
            let status = guard
                .agent()
                .status(&sb_id)
                .expect("sandbox paused at cp-2 must remain intact");
            assert_eq!(status.state, mabox_core::SandboxState::Paused);
            assert_eq!(
                status.checkpoint.as_ref().map(|cp| cp.id.as_str()),
                Some("cp-2")
            );
        }

        // Deleting current `cp-2` local_only SHOULD destroy the paused sandbox.
        transport
            .pending
            .lock()
            .expect("pending")
            .checkpoint_deletes
            .push(NodeCheckpointDeleteDispatch {
                tenant: "acme".to_owned(),
                source_sandbox: "sb-cp-gc".to_owned(),
                checkpoint_id: "cp-2".to_owned(),
                pool: DEFAULT_POOL_ID.to_owned(),
                target_node_id: None,
                local_only: true,
            });
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if shards[0]
                    .lock()
                    .await
                    .agent()
                    .status(&sb_id)
                    .is_none_or(|st| st.state == mabox_core::SandboxState::Stopped)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("matching checkpoint local_only delete should destroy paused sandbox");

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dormant_wake_flushes_upper_tar_before_finish_and_rolls_back_on_flush_failure() {
        let transport = MockTransport::default();
        let dormant_handler = Arc::new(crate::DormantFsHandler::new());
        let ingress_registry = Arc::new(mabox_proxy::ingress_tunnel::WorkerIngressRegistry::new());
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
            )))),
        ))]);
        let config = ShardedWorkerConfig {
            node_id: "node-dorm-wake".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 2,
            long_poll_ms: None,
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::from_secs(1),
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-dorm-wake",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: Some(Arc::clone(&ingress_registry)),
            on_edge_tunnel_addrs: None,
            release_id: "rel-1".to_owned(),
            agent_version: "0.1.0".to_owned(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: Some(Arc::clone(&dormant_handler)),
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker ready");

        let make_policy = || SandboxPolicy {
            lazy_compute: true,
            ..SandboxPolicy::default()
        };
        let make_dispatch =
            |op_id: &str, sb: &str, fence: u64, kind: NodeCommandKind| NodeDispatch {
                tenant: "acme".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: op_id.to_owned(),
                        sandbox: sb.to_owned(),
                        generation: 1,
                        fence_token: fence,
                        kind,
                    },
                    spec: NodeSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 5_000,
                        policy: make_policy(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            };

        // 1. Start lazy_compute sandbox -> enters Dormant with DormantLocal ingress.
        let sb_name = format!("sb-dorm-wake-{}", std::process::id());
        let dormant_tmp_dir = std::env::temp_dir().join("dormant").join(&sb_name);
        let _ = std::fs::remove_dir_all(&dormant_tmp_dir);
        transport
            .pending
            .lock()
            .expect("pending")
            .commands
            .push(make_dispatch(
                "op-dorm-start",
                &sb_name,
                1,
                NodeCommandKind::Start,
            ));
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .events
                    .lock()
                    .expect("events")
                    .iter()
                    .any(|e| e.operation_id == "op-dorm-start")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("dormant start event");

        // Write a file while Dormant.
        dormant_handler
            .write_file(
                &sb_name,
                1,
                "/workspace/note.txt",
                b"hello-dormant",
                None,
                true,
            )
            .expect("write while dormant");

        // 2. Inject flush failure during wake -> must roll back to Dormant, keep
        //    dormant_upper/ intact, and keep DormantLocal ingress registered!
        if let ManagedRuntime::InMemory(rt) = shards[0].lock().await.agent_mut().runtime_mut() {
            rt.set_fail_dormant_flush(true);
        }
        transport
            .pending
            .lock()
            .expect("pending")
            .commands
            .push(make_dispatch(
                "op-dorm-wake-fail",
                &sb_name,
                2,
                NodeCommandKind::Resume,
            ));
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .events
                    .lock()
                    .expect("events")
                    .iter()
                    .any(|e| e.operation_id == "op-dorm-wake-fail")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("failed wake event");
        {
            let evs = transport.events.lock().expect("events");
            let fail_ev = evs
                .iter()
                .find(|e| e.operation_id == "op-dorm-wake-fail")
                .expect("fail ev");
            assert!(fail_ev.error.is_some());
            assert_eq!(fail_ev.observed, SandboxStateWire::Dormant);
        }
        assert_eq!(
            dormant_handler.status(&sb_name).expect("status").state,
            crate::DormantLocalState::Dormant
        );
        assert_eq!(
            dormant_handler
                .read_file(&sb_name, 1, "/workspace/note.txt", None)
                .expect("upper preserved after failed wake")
                .data,
            b"hello-dormant"
        );
        assert!(
            matches!(
                ingress_registry.lookup(&sb_name),
                Some(
                    mabox_proxy::ingress_tunnel::SandboxIngressTarget::DormantLocal {
                        fence_token: 1
                    }
                )
            ),
            "DormantLocal ingress must remain registered after wake rollback"
        );

        // 3. Clear injected failure and wake again -> file must be flushed into live guest!
        if let ManagedRuntime::InMemory(rt) = shards[0].lock().await.agent_mut().runtime_mut() {
            rt.set_fail_dormant_flush(false);
        }
        transport
            .pending
            .lock()
            .expect("pending")
            .commands
            .push(make_dispatch(
                "op-dorm-wake-ok",
                &sb_name,
                2,
                NodeCommandKind::Resume,
            ));
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .events
                    .lock()
                    .expect("events")
                    .iter()
                    .any(|e| e.operation_id == "op-dorm-wake-ok")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("successful wake event");
        {
            let evs = transport.events.lock().expect("events");
            let ok_ev = evs
                .iter()
                .find(|e| e.operation_id == "op-dorm-wake-ok")
                .expect("ok ev");
            assert!(ok_ev.error.is_none(), "wake should succeed: {ok_ev:?}");
            assert_eq!(ok_ev.observed, SandboxStateWire::Running);
        }
        let sb_id = mabox_core::SandboxId::new(sb_name.clone()).expect("id");
        let exec_handle = shards[0]
            .lock()
            .await
            .agent()
            .runtime()
            .concurrent_exec_handle(&sb_id)
            .expect("exec handle")
            .expect("some handle");
        let flushed_data = exec_handle
            .read_file("/workspace/note.txt", None)
            .expect("flushed file must exist in live guest");
        assert_eq!(flushed_data.data, b"hello-dormant");
        let final_snap = dormant_handler.status(&sb_name).expect("final snap");
        assert_eq!(final_snap.state, crate::DormantLocalState::Running);
        assert!(!final_snap.has_pending_upper_changes);

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&dormant_tmp_dir);
    }

    #[test]
    fn idle_aware_zram_reclaim_plans_bounded_steps_respects_activity_and_caps_by_headroom() {
        use mabox_core::fsm::node::zram::{
            IdleReclaimPhase, IdleReclaimPolicy, IdleReclaimState, IdleReclaimTriggerReason,
        };
        use std::collections::{HashMap, HashSet};

        let mib = 1024_u64 * 1024;
        let policy = IdleReclaimPolicy::default(); // 10s idle, 30s cooldown, 75% watermark, 25% step, 50% max
        let states = StdMutex::new(HashMap::new());
        {
            let mut guard = states.lock().expect("lock states");
            guard.insert(
                "sb-a".to_owned(),
                IdleReclaimState::new(512 * mib, policy.max_total_pct, 1_000),
            );
            guard.insert(
                "sb-b".to_owned(),
                IdleReclaimState::new(512 * mib, policy.max_total_pct, 1_000),
            );
            guard.insert(
                "sb-active".to_owned(),
                IdleReclaimState::new(512 * mib, policy.max_total_pct, 1_000),
            );
        }
        let active: HashSet<String> = ["sb-a", "sb-b", "sb-active"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // 1. Before 10s idle threshold & below 75% host RAM watermark -> no reclaim.
        assert_eq!(
            super::plan_idle_zram_reclaims(&states, &active, policy, 6_000, 50, 2 * 1024 * mib),
            Vec::new()
        );

        // 2. Refresh activity on sb-active at t=9_000; at t=11_500 sb-a & sb-b are idle >10s,
        //    while sb-active is only 2.5s idle and must NOT be reclaimed!
        {
            let mut guard = states.lock().expect("lock states");
            guard
                .get_mut("sb-active")
                .expect("sb-active")
                .observe_activity(9_000);
        }
        // Cap aggregate zram headroom to 180 MiB: step for 512 MiB is 25% = 128 MiB,
        // so sb-a gets 128 MiB and sb-b is bounded by remaining headroom (52 MiB).
        let headroom = 180 * mib;
        let plan = super::plan_idle_zram_reclaims(&states, &active, policy, 11_500, 50, headroom);
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].0, "sb-a");
        assert_eq!(plan[0].1, 128 * mib);
        assert_eq!(plan[0].2, IdleReclaimTriggerReason::IdleConnected);
        assert_eq!(plan[1].0, "sb-b");
        assert_eq!(plan[1].1, 52 * mib);
        assert_eq!(plan[1].2, IdleReclaimTriggerReason::IdleConnected);
        let total_planned: u64 = plan.iter().map(|(_, bytes, _)| *bytes).sum();
        assert!(
            total_planned <= headroom,
            "aggregate reclaim {total_planned} must not exceed zram headroom {headroom}"
        );
        assert_eq!(total_planned, headroom);
        assert!(
            !plan.iter().any(|(sb, _, _)| sb == "sb-active"),
            "recently active sandbox must not be reclaimed"
        );

        // 3. Cooldown prevents immediate repeat reclaim on sb-a and sb-b at t=12_000.
        assert_eq!(
            super::plan_idle_zram_reclaims(&states, &active, policy, 12_000, 50, 2 * 1024 * mib),
            Vec::new()
        );

        // 4. Crossing host RAM soft watermark (82% >= 75%) reclaims sb-active even before 10s idle.
        let wm_plan =
            super::plan_idle_zram_reclaims(&states, &active, policy, 12_500, 82, 2 * 1024 * mib);
        assert_eq!(wm_plan.len(), 1);
        assert_eq!(wm_plan[0].0, "sb-active");
        assert_eq!(wm_plan[0].2, IdleReclaimTriggerReason::HostSoftWatermark);

        // 5. New activity on sb-a resets phase back to Active and clears reclaimed total.
        {
            let mut guard = states.lock().expect("lock states");
            let sb_a = guard.get_mut("sb-a").expect("sb-a");
            assert_eq!(sb_a.phase, IdleReclaimPhase::Reclaimed);
            sb_a.observe_activity(13_000);
            assert_eq!(sb_a.phase, IdleReclaimPhase::Active);
            assert_eq!(sb_a.cumulative_reclaimed_bytes, 0);
        }

        // 6. Zero zram headroom -> no proactive reclaim.
        assert_eq!(
            super::plan_idle_zram_reclaims(&states, &active, policy, 40_000, 90, 0),
            Vec::new()
        );
    }

    #[tokio::test]
    async fn worker_update_egress_proxy_rpc_enforces_fence_and_updates_runtime_policy() {
        use std::collections::HashMap;

        use super::{ActiveSandboxFence, check_data_rpc_fence_not_stale};

        let mut active_fences: HashMap<String, ActiveSandboxFence> = HashMap::new();
        active_fences.insert(
            "sb-rpc-1".to_owned(),
            ActiveSandboxFence {
                tenant: "acme".to_owned(),
                generation: 2,
                fence_token: 5,
                compat_class_id: None,
                checkpoint_on_shutdown: false,
            },
        );
        let fence_lock = StdMutex::new(active_fences);
        assert!(check_data_rpc_fence_not_stale(&fence_lock, "sb-rpc-1", 4).is_err());
        assert!(check_data_rpc_fence_not_stale(&fence_lock, "sb-rpc-1", 5).is_ok());
        assert!(check_data_rpc_fence_not_stale(&fence_lock, "sb-rpc-1", 6).is_ok());

        let mut rt = ManagedRuntime::InMemory(Box::new(crate::InMemoryRuntime::new(
            crate::InMemoryRuntimeConfig::default(),
        )));
        let sb_id = mabox_core::SandboxId::new("sb-rpc-1").unwrap();
        let spec = mabox_core::SandboxSpec {
            image_ref: "oci://example/browser:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(Duration::from_secs(600)),
            lease_ttl: Some(Duration::from_secs(300)),
            renewal_window: Duration::from_secs(30),
        };
        crate::RuntimeControl::launch_with_policy(
            &mut rt,
            &sb_id,
            &spec,
            &SandboxPolicy::default(),
        )
        .expect("launch in-memory");

        let net = mabox_control::NetworkPolicy {
            upstream_proxy: Some(mabox_control::UpstreamProxyPolicy {
                endpoint: "socks5h://pool2.vendor.example:1080".to_owned(),
                route_id: Some("pool-2".to_owned()),
                session_key: Some("sticky-2".to_owned()),
                ..mabox_control::UpstreamProxyPolicy::default()
            }),
            ..mabox_control::NetworkPolicy::default()
        };
        let (route_id, proxy_host) = rt
            .update_egress_proxy_policy(&sb_id, &net, true)
            .expect("hot reload in-memory");
        assert_eq!(route_id.as_deref(), Some("pool-2"));
        assert_eq!(
            proxy_host.as_deref(),
            Some("socks5h://pool2.vendor.example:1080")
        );
        assert_eq!(
            rt.sandbox_policy(&sb_id)
                .unwrap()
                .network
                .upstream_proxy
                .as_ref()
                .unwrap()
                .session_key
                .as_deref(),
            Some("sticky-2")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn fast_handle_bypasses_held_shard_lock_and_evicts_on_pause() {
        let transport = MockTransport::default();
        // Single shard so holding `shards[0]` simulates a sibling sandbox
        // running a slow lifecycle command on the exact same shard.
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig {
                    capacity_vcpus: 8,
                    capacity_memory_mib: 4096,
                    fail_every: None,
                }),
            )))),
        ))]);
        let config = ShardedWorkerConfig {
            node_id: "fast-handle-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(8),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 8,
            drain_concurrency: super::DEFAULT_DRAIN_CONCURRENCY,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-fast-handle",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // 1. Start `sb-fast` -> populates `fast_handles`.
        let start_spec = NodeSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            hard_ttl_ms: None,
            lease_ttl_ms: None,
            renewal_window_ms: 30_000,
            policy: SandboxPolicy::default(),
        };
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "t1".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-fast".to_owned(),
                        sandbox: "sb-fast".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 0,
                        fence_token: 1,
                    },
                    spec: start_spec.clone(),
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !transport.events.lock().expect("events").is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("start delivered");

        // 2. Record an observed egress host, then HOLD `shards[0]` continuously
        //    to simulate a slow sibling lifecycle op on the exact same shard!
        let held_shard_guard = {
            let mut guard = shards[0].lock().await;
            let sb_id = mabox_core::SandboxId::new("sb-fast").expect("id");
            if let ManagedRuntime::InMemory(rt) = guard.agent_mut().runtime_mut() {
                rt.record_observed_egress_host(&sb_id, "api.github.com");
            }
            guard
        };

        // 3. While `held_shard_guard` is STILL HELD, fire direct Exec AND FsStat RPCs!
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.data_rpcs.push(NodeDataRpcDispatch {
                rpc_id: "rpc-fast-exec".to_owned(),
                tenant: "t1".to_owned(),
                sandbox: "sb-fast".to_owned(),
                kind: SandboxDataRpcKind::Exec {
                    operation_id: "dexec-fast-1".to_owned(),
                    request_id: 1,
                    program: "/bin/echo".to_owned(),
                    args: vec!["lock-free-ok".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            });
            pending.data_rpcs.push(NodeDataRpcDispatch {
                rpc_id: "rpc-fast-stat".to_owned(),
                tenant: "t1".to_owned(),
                sandbox: "sb-fast".to_owned(),
                kind: SandboxDataRpcKind::FsStat {
                    path: "/".to_owned(),
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                if transport
                    .data_rpc_results
                    .lock()
                    .expect("rpc results")
                    .len()
                    >= 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("direct exec and fs stat must complete without waiting on held shard lock");

        // Verify both completed with accurate output & lock-free egress attestation.
        {
            let results = transport.data_rpc_results.lock().expect("rpc results");
            let exec_res = results
                .iter()
                .find(|(id, _)| id == "rpc-fast-exec")
                .map(|(_, payload)| payload)
                .expect("exec result");
            match exec_res {
                DataRpcResultPayload::Exec {
                    stdout,
                    exit_code,
                    error,
                    attestation,
                    ..
                } => {
                    assert_eq!(*exit_code, Some(0));
                    assert!(error.is_none(), "unexpected exec error: {error:?}");
                    assert_eq!(String::from_utf8_lossy(stdout).trim(), "lock-free-ok");
                    let att = attestation.as_ref().expect("attestation signed");
                    assert_eq!(
                        att.payload.egress_hosts_observed,
                        vec!["api.github.com".to_owned()]
                    );
                }
                other => panic!("expected Exec payload, got {other:?}"),
            }
            let stat_res = results
                .iter()
                .find(|(id, _)| id == "rpc-fast-stat")
                .map(|(_, payload)| payload)
                .expect("stat result");
            assert!(
                matches!(stat_res, DataRpcResultPayload::FsStat { exists: true, .. }),
                "expected FsStat exists=true, got {stat_res:?}"
            );
        }

        // 4. Release shard lock, Pause `sb-fast`, and verify fail-closed eviction.
        drop(held_shard_guard);
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "t1".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-pause-fast".to_owned(),
                        sandbox: "sb-fast".to_owned(),
                        kind: NodeCommandKind::Pause,
                        generation: 1,
                        fence_token: 2,
                    },
                    spec: start_spec,
                    peer_hints: Vec::new(),
                    local_only_checkpoint: true,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport.events.lock().expect("events").len() >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pause delivered");

        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.data_rpcs.push(NodeDataRpcDispatch {
                rpc_id: "rpc-after-pause".to_owned(),
                tenant: "t1".to_owned(),
                sandbox: "sb-fast".to_owned(),
                kind: SandboxDataRpcKind::Exec {
                    operation_id: "dexec-after-pause".to_owned(),
                    request_id: 2,
                    program: "/bin/echo".to_owned(),
                    args: vec!["must-not-run".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .data_rpc_results
                    .lock()
                    .expect("rpc results")
                    .len()
                    >= 3
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("post-pause rpc completed");

        {
            let results = transport.data_rpc_results.lock().expect("rpc results");
            let after_pause = results
                .iter()
                .find(|(id, _)| id == "rpc-after-pause")
                .map(|(_, payload)| payload)
                .expect("after-pause result");
            assert!(
                matches!(after_pause, DataRpcResultPayload::Error { status: 404, .. }),
                "paused sandbox must fail closed with 404 after fast-handle eviction, got {after_pause:?}"
            );
        }

        let _ = shutdown_tx.send(true);
        transport.notify.notify_waiters();
        let _ = worker_handle.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_exec_fast_handle_enforces_short_hard_ttl_and_evicts() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig {
                    capacity_vcpus: 4,
                    capacity_memory_mib: 2048,
                    fail_every: None,
                }),
            )))),
        ))]);
        let config = ShardedWorkerConfig {
            node_id: "ttl-fast-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(2048),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: super::DEFAULT_DRAIN_CONCURRENCY,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-ttl-fast",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // Start a sandbox with a short 120ms hard_ttl_ms -> populates fast_handles with hard_deadline.
        let start_spec = NodeSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            hard_ttl_ms: Some(120),
            lease_ttl_ms: None,
            renewal_window_ms: 20,
            policy: SandboxPolicy::default(),
        };
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "t1".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-ttl".to_owned(),
                        sandbox: "sb-ttl".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 0,
                        fence_token: 1,
                    },
                    spec: start_spec,
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !transport.events.lock().expect("events").is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("start delivered");

        // Wait past the 120ms hard_ttl_ms without sending Destroy yet.
        tokio::time::sleep(Duration::from_millis(180)).await;

        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.data_rpcs.push(NodeDataRpcDispatch {
                rpc_id: "rpc-expired-exec".to_owned(),
                tenant: "t1".to_owned(),
                sandbox: "sb-ttl".to_owned(),
                kind: SandboxDataRpcKind::Exec {
                    operation_id: "dexec-expired-1".to_owned(),
                    request_id: 1,
                    program: "/bin/echo".to_owned(),
                    args: vec!["must-not-run".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            });
        }
        transport.notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if !transport
                    .data_rpc_results
                    .lock()
                    .expect("rpc results")
                    .is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("expired exec rpc completed");

        {
            let results = transport.data_rpc_results.lock().expect("rpc results");
            let (_, payload) = results.first().expect("result");
            match payload {
                DataRpcResultPayload::Error { status, message } => {
                    assert_eq!(*status, 409);
                    assert!(
                        message.contains("lease has expired"),
                        "expected lease expired error, got: {message}"
                    );
                }
                other => panic!("expected 409 LeaseExpired error, got {other:?}"),
            }
        }

        let _ = shutdown_tx.send(true);
        transport.notify.notify_waiters();
        let _ = worker_handle.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stale_fence_start_rejection_tears_down_orphaned_sandbox_with_zero_leaks() {
        #[derive(Clone, Default)]
        struct StaleRejectTransport {
            pending: Arc<StdMutex<WorkerPollResponse>>,
            rejected_events: Arc<StdMutex<Vec<NodeEvent>>>,
            notify: Arc<Notify>,
        }

        impl ControlTransport for StaleRejectTransport {
            fn poll(
                &self,
                _request: WorkerPollRequest,
            ) -> impl std::future::Future<Output = Result<WorkerPollResponse, String>> + Send
            {
                let mut guard = self.pending.lock().expect("pending");
                std::future::ready(Ok(std::mem::take(&mut *guard)))
            }

            fn post_event(
                &self,
                _tenant: String,
                sandbox: String,
                event: NodeEvent,
                _telemetry: SandboxTelemetrySnapshot,
            ) -> impl std::future::Future<Output = Result<(), String>> + Send {
                self.rejected_events.lock().expect("events").push(event);
                std::future::ready(Err(format!(
                    "HTTP 409 Conflict: stale fence token for sandbox {sandbox}"
                )))
            }

            fn post_exec_event(
                &self,
                _tenant: String,
                _sandbox: String,
                _result: NodeExecResult,
            ) -> impl std::future::Future<Output = Result<(), String>> + Send {
                std::future::ready(Ok(()))
            }

            fn node_notifier(&self, _node_id: &str) -> Option<Arc<Notify>> {
                Some(Arc::clone(&self.notify))
            }
        }

        assert!(super::is_stale_start_event_rejection(
            "HTTP 409: stale fence token"
        ));
        assert!(super::is_stale_start_event_rejection(
            "stale generation for sb-1"
        ));
        assert!(!super::is_stale_start_event_rejection(
            "connection timed out"
        ));

        let transport = StaleRejectTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig {
                    capacity_vcpus: 4,
                    capacity_memory_mib: 2048,
                    fail_every: None,
                }),
            )))),
        ))]);
        let config = ShardedWorkerConfig {
            node_id: "orphan-cleanup-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(2048),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 2,
            drain_concurrency: super::DEFAULT_DRAIN_CONCURRENCY,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-orphan-cleanup",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "t1".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-orphan".to_owned(),
                        sandbox: "sb-orphan".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 0,
                        fence_token: 1,
                    },
                    spec: NodeSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        disk_size_mib: None,
                        hard_ttl_ms: Some(100),
                        lease_ttl_ms: None,
                        renewal_window_ms: 20,
                        policy: SandboxPolicy::default(),
                    },
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        }
        transport.notify.notify_waiters();

        // Wait for the rejected Start event AND automatic local orphan destroy.
        let sb_id = mabox_core::SandboxId::new("sb-orphan").expect("id");
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let event_seen = !transport.rejected_events.lock().expect("events").is_empty();
                let cleaned = shards[0]
                    .lock()
                    .await
                    .agent()
                    .sandbox_state(&sb_id)
                    .is_none();
                if event_seen && cleaned {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker must automatically tear down stale-fenced sandbox with zero leaks");

        let _ = shutdown_tx.send(true);
        transport.notify.notify_waiters();
        let _ = worker_handle.await;
    }
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn issue_222_worker_periodic_remote_gc_sweeps_deleted_wave_orphans() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-issue-222-worker-remote-gc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let remote: Arc<dyn mabox_storage::ArtifactBackend> =
            Arc::new(mabox_storage::ObjectArtifactBackend::new(
                mabox_storage::FilesystemObjectStore::new(dir.join("remote")),
            ));
        let store = mabox_storage::LayerStore::with_backend(
            dir.join("local"),
            mabox_storage::LayerStoreConfig {
                hot_cache_capacity_bytes: 32 * 1024 * 1024,
                warm_cache_capacity_bytes: 32 * 1024 * 1024,
                gc_grace: Duration::ZERO,
            },
            Arc::clone(&remote),
        );
        let base = store.put_bytes(&vec![0x11; 16 * 1024]).expect("put base");
        let r = dir.join("rootfs.ext4");
        let v = dir.join("vmstate.bin");
        let m = dir.join("mem.bin");
        std::fs::write(&r, vec![0x22; 16 * 1024]).expect("write r");
        std::fs::write(&v, vec![0x33; 4 * 1024]).expect("write v");
        std::fs::write(&m, vec![0x44; 32 * 1024]).expect("write m");
        let cp = store
            .commit_checkpoint("wave-sb", "wave-cp", &base.digest, &r, &v, &m)
            .expect("commit cp");
        let orphan_mem_digest = cp.memory.as_ref().expect("mem").digest.clone();
        assert!(
            remote
                .list_blobs()
                .expect("list_blobs")
                .iter()
                .any(|b| b.digest == orphan_mem_digest),
            "remote blob should exist before wave delete"
        );
        // Simulate wave snapshot deletion (removes manifest + local blobs, leaving remote orphan blob).
        store
            .remove_checkpoint_and_reclaim_local("wave-sb", "wave-cp", false)
            .expect("remove cp");

        let transport = MockTransport::default();
        let shards = Arc::new(vec![Arc::new(AsyncMutex::new(LoopbackNode::new(
            NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig {
                    capacity_vcpus: 4,
                    capacity_memory_mib: 2048,
                    fail_every: None,
                })
                .with_layer_store(store),
            ))),
        )))]);
        let config = ShardedWorkerConfig {
            node_id: "remote-gc-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(2048),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 2,
            drain_concurrency: super::DEFAULT_DRAIN_CONCURRENCY,
            long_poll_ms: Some(50),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(25),
            local_gc_interval: None,
            remote_gc_interval: Some(Duration::from_millis(20)),
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-remote-gc",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // Worker periodic remote GC must sweep the unreferenced remote orphan blob automatically.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let still_present = remote
                    .list_blobs()
                    .expect("list_blobs")
                    .iter()
                    .any(|b| b.digest == orphan_mem_digest);
                if !still_present {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("periodic worker remote GC must reclaim deleted wave orphan blobs");

        let _ = shutdown_tx.send(true);
        let _ = worker_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_stale_fast_handle_error_classifies_not_found_and_non_stale_errors() {
        let id = mabox_core::SandboxId::new("sb-stale-check").expect("id");
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::InMemory(crate::InMemoryRuntimeError::NotFound(
                id.clone()
            ))
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::InMemory(crate::InMemoryRuntimeError::InvalidTransition {
                id: id.clone(),
                operation: "exec",
            })
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::Firecracker(crate::FirecrackerRuntimeError::NotFound(
                id.clone()
            ))
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::AppleVz(crate::AppleVzRuntimeError::NotFound(id.clone()))
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::GVisor(crate::GVisorRuntimeError::NotFound(id.clone()))
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::Crun(crate::CrunRuntimeError::SandboxNotFound(
                id.as_str().to_owned()
            ))
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::Container(crate::ContainerRuntimeError::NotFound(
                id.clone()
            ))
        ));
        assert!(super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::LinuxNamespace(crate::LinuxNamespaceError::NotFound(
                id.clone()
            ))
        ));

        assert!(!super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::InMemory(crate::InMemoryRuntimeError::AlreadyExists(
                id.clone()
            ))
        ));
        assert!(!super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::Container(crate::ContainerRuntimeError::AlreadyExists(id))
        ));
        assert!(!super::is_stale_fast_handle_error(
            &crate::ManagedRuntimeError::LinuxNamespace(crate::LinuxNamespaceError::Unsupported(
                "nope".to_owned()
            ))
        ));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_deduplicates_template_copy_blobs_and_handles_download_failure()
    {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig {
                    capacity_vcpus: 4,
                    capacity_memory_mib: 2048,
                    fail_every: None,
                }),
            )))),
        ))]);
        let config = ShardedWorkerConfig {
            node_id: "builder-blob-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(2048),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 2,
            drain_concurrency: 2,
            long_poll_ms: Some(100),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(50),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-builder-blobs",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker ready");

        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);

        // 1. Dispatch build with duplicate `blob://sha_a`, distinct `blob://sha_b`,
        //    non-blob ref, and inline copy: must download `[sha_a, sha_b]` once each.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.template_builds.push(NodeTemplateBuildDispatch {
                tenant: "acme".to_owned(),
                template_id: "blob-dedup-tmpl".to_owned(),
                version: 1,
                build_id: Some("bld-dedup-1".to_owned()),
                build_epoch: 1,
                spec: TemplateSpec {
                    base_image: "alpine:3.20".to_owned(),
                    base_template_id: None,
                    isolation_class: None,
                    steps: vec![
                        mabox_control::TemplateBuildStep::Copy {
                            dest: "/opt/a1.bin".to_owned(),
                            content_base64: String::new(),
                            content_blob_ref: Some(format!("blob://{sha_a}")),
                            mode: Some(0o644),
                        },
                        mabox_control::TemplateBuildStep::Copy {
                            dest: "/opt/a2.bin".to_owned(),
                            content_base64: String::new(),
                            content_blob_ref: Some(format!("blob://{sha_a}")),
                            mode: Some(0o644),
                        },
                        mabox_control::TemplateBuildStep::Copy {
                            dest: "/opt/b.bin".to_owned(),
                            content_base64: String::new(),
                            content_blob_ref: Some(format!("blob://{sha_b}")),
                            mode: Some(0o644),
                        },
                        mabox_control::TemplateBuildStep::Copy {
                            dest: "/opt/ignored.bin".to_owned(),
                            content_base64: String::new(),
                            content_blob_ref: Some("https://not-a-blob".to_owned()),
                            mode: Some(0o644),
                        },
                        mabox_control::TemplateBuildStep::Copy {
                            dest: "/opt/inline.txt".to_owned(),
                            content_base64: "aGk=".to_owned(),
                            content_blob_ref: None,
                            mode: Some(0o644),
                        },
                    ],
                    vcpu_count: 1,
                    memory_mib: 256,
                    gpu_count: 0,
                    dockerfile: None,
                    disk_size_mib: None,
                    arch: "amd64".to_owned(),
                    pool: DEFAULT_POOL_ID.to_owned(),
                    build_network_allowed_hosts: Vec::new(),
                    registry_auth_ref: None,
                    bake_snapshot: false,
                    profile: None,
                    harness: None,
                    auto_prewarm: false,
                    prewarm_replicas: None,
                },
                parent: None,
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .template_events
                    .lock()
                    .expect("events")
                    .iter()
                    .any(|e| {
                        e.template_id == "blob-dedup-tmpl" && e.status == TemplateStatus::Ready
                    })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dedup blob build Ready");

        assert_eq!(
            *transport
                .downloaded_template_blobs
                .lock()
                .expect("downloaded"),
            vec![sha_a, sha_b],
            "worker must deduplicate duplicate blob refs and download each distinct blob once"
        );

        // 2. Download failure must fail the build cleanly without launching a build task.
        *transport.fail_template_blob_error.lock().expect("fail err") =
            Some("simulated 502".to_owned());
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.template_builds.push(NodeTemplateBuildDispatch {
                tenant: "acme".to_owned(),
                template_id: "blob-fail-tmpl".to_owned(),
                version: 1,
                build_id: Some("bld-fail-1".to_owned()),
                build_epoch: 1,
                spec: TemplateSpec {
                    base_image: "alpine:3.20".to_owned(),
                    base_template_id: None,
                    isolation_class: None,
                    steps: vec![mabox_control::TemplateBuildStep::Copy {
                        dest: "/opt/c.bin".to_owned(),
                        content_base64: String::new(),
                        content_blob_ref: Some(format!("blob://{sha_c}")),
                        mode: Some(0o644),
                    }],
                    vcpu_count: 1,
                    memory_mib: 256,
                    gpu_count: 0,
                    dockerfile: None,
                    disk_size_mib: None,
                    arch: "amd64".to_owned(),
                    pool: DEFAULT_POOL_ID.to_owned(),
                    build_network_allowed_hosts: Vec::new(),
                    registry_auth_ref: None,
                    bake_snapshot: false,
                    profile: None,
                    harness: None,
                    auto_prewarm: false,
                    prewarm_replicas: None,
                },
                parent: None,
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport
                    .template_events
                    .lock()
                    .expect("events")
                    .iter()
                    .any(|e| {
                        e.template_id == "blob-fail-tmpl" && e.status == TemplateStatus::Failed
                    })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("failed blob download must emit Failed event");

        let failed_event = transport
            .template_events
            .lock()
            .expect("events")
            .iter()
            .find(|e| e.template_id == "blob-fail-tmpl" && e.status == TemplateStatus::Failed)
            .cloned()
            .expect("failed event");
        assert!(
            failed_event
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("failed downloading template blob"))
        );

        let _ = shutdown_tx.send(true);
        let _ = worker_handle.await;
    }

    #[test]
    fn cloud_remote_oci_mode_maps_runtime_backends() {
        use super::{CloudRemoteOciMode, cloud_remote_oci_mode};

        assert_eq!(
            cloud_remote_oci_mode(crate::RuntimeBackendKind::Crun),
            CloudRemoteOciMode::AnyRegistryRef
        );
        assert_eq!(
            cloud_remote_oci_mode(crate::RuntimeBackendKind::GVisor),
            CloudRemoteOciMode::AnyRegistryRef
        );
        assert_eq!(
            cloud_remote_oci_mode(crate::RuntimeBackendKind::Isolate),
            CloudRemoteOciMode::AnyRegistryRef
        );
        assert_eq!(
            cloud_remote_oci_mode(crate::RuntimeBackendKind::Firecracker),
            CloudRemoteOciMode::ExplicitOciSchemeOnly
        );
        assert_eq!(
            cloud_remote_oci_mode(crate::RuntimeBackendKind::CloudHypervisor),
            CloudRemoteOciMode::ExplicitOciSchemeOnly
        );
        assert_eq!(
            cloud_remote_oci_mode(crate::RuntimeBackendKind::InMemory),
            CloudRemoteOciMode::Disabled
        );
    }

    #[test]
    fn cloud_only_validate_apply_spec_admits_explicit_oci_for_firecracker_and_blocks_ssrf() {
        use super::{CloudRemoteOciMode, validate_apply_spec};

        let make_req = |image_ref: &str| NodeApplyRequest {
            command: NodeCommand {
                operation_id: "op-1".to_owned(),
                sandbox: "sb-1".to_owned(),
                generation: 1,
                kind: NodeCommandKind::Start,
                fence_token: 1,
            },
            spec: NodeSpec {
                image_ref: image_ref.to_owned(),
                vcpu_count: 1,
                memory_mib: 512,
                disk_size_mib: None,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 5_000,
                policy: SandboxPolicy::default(),
            },
            peer_hints: Vec::new(),
            local_only_checkpoint: false,
            eager_peer_handoff: false,
        };
        let profiles = ProfileCatalog::default();

        // Firecracker (`ExplicitOciSchemeOnly`): admits explicit `oci://` public ref, rejects bare & SSRF.
        assert!(
            validate_apply_spec(
                &make_req("oci://ubuntu:24.04"),
                &profiles,
                true,
                "/rootfs.ext4",
                &[],
                CloudRemoteOciMode::ExplicitOciSchemeOnly,
            )
            .is_ok()
        );
        assert!(
            validate_apply_spec(
                &make_req("python:3.12-slim"),
                &profiles,
                true,
                "/rootfs.ext4",
                &[],
                CloudRemoteOciMode::ExplicitOciSchemeOnly,
            )
            .is_err()
        );
        assert!(
            validate_apply_spec(
                &make_req("oci://169.254.169.254/computeMetadata/v1:latest"),
                &profiles,
                true,
                "/rootfs.ext4",
                &[],
                CloudRemoteOciMode::ExplicitOciSchemeOnly,
            )
            .is_err()
        );
        assert!(
            validate_apply_spec(
                &make_req("oci-layout:///tmp/evil"),
                &profiles,
                true,
                "/rootfs.ext4",
                &[],
                CloudRemoteOciMode::ExplicitOciSchemeOnly,
            )
            .is_err()
        );

        // Container/UserKernel (`AnyRegistryRef`): admits bare public ref.
        assert!(
            validate_apply_spec(
                &make_req("python:3.12-slim"),
                &profiles,
                true,
                "/rootfs.ext4",
                &[],
                CloudRemoteOciMode::AnyRegistryRef,
            )
            .is_ok()
        );

        // `Disabled`: rejects even explicit `oci://`.
        assert!(
            validate_apply_spec(
                &make_req("oci://ubuntu:24.04"),
                &profiles,
                true,
                "/rootfs.ext4",
                &[],
                CloudRemoteOciMode::Disabled,
            )
            .is_err()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn worker_orphan_inventory_and_double_fenced_reap_issue_196() {
        use super::*;
        use crate::{InMemoryRuntime, LoopbackNode, ManagedRuntime, NodeAgent};

        #[derive(Clone)]
        struct NoopTransport;
        impl ControlTransport for NoopTransport {
            fn poll(
                &self,
                _: WorkerPollRequest,
            ) -> impl Future<Output = Result<WorkerPollResponse, String>> + Send {
                std::future::ready(Ok(WorkerPollResponse::default()))
            }
            fn post_event(
                &self,
                _: String,
                _: String,
                _: NodeEvent,
                _: SandboxTelemetrySnapshot,
            ) -> impl Future<Output = Result<(), String>> + Send {
                std::future::ready(Ok(()))
            }
            fn post_exec_event(
                &self,
                _: String,
                _: String,
                _: NodeExecResult,
            ) -> impl Future<Output = Result<(), String>> + Send {
                std::future::ready(Ok(()))
            }
        }

        // 1. Verify inventory attach cadence helper + refcounted in-flight tracking + sorted snapshot.
        assert!(!should_attach_live_sandbox_inventory(
            true,
            ORPHAN_INVENTORY_RECONCILE_INTERVAL,
            true
        ));
        assert!(!should_attach_live_sandbox_inventory(
            false,
            ORPHAN_INVENTORY_RECONCILE_INTERVAL.saturating_sub(Duration::from_millis(1)),
            false
        ));
        assert!(should_attach_live_sandbox_inventory(
            false,
            ORPHAN_INVENTORY_RECONCILE_INTERVAL,
            false
        ));
        assert!(should_attach_live_sandbox_inventory(
            false,
            Duration::ZERO,
            true
        ));

        let in_flight_map = StdMutex::new(HashMap::new());
        assert!(!is_sandbox_in_flight(&in_flight_map, "sb-b"));
        increment_in_flight_sandbox(&in_flight_map, "sb-b");
        increment_in_flight_sandbox(&in_flight_map, "sb-b");
        assert!(is_sandbox_in_flight(&in_flight_map, "sb-b"));
        decrement_in_flight_sandbox(&in_flight_map, "sb-b");
        assert!(is_sandbox_in_flight(&in_flight_map, "sb-b"));

        let active_fences = StdMutex::new(HashMap::from([
            (
                "sb-b".to_owned(),
                ActiveSandboxFence {
                    tenant: "acme".to_owned(),
                    generation: 2,
                    fence_token: 20,
                    compat_class_id: None,
                    checkpoint_on_shutdown: false,
                },
            ),
            (
                "sb-a".to_owned(),
                ActiveSandboxFence {
                    tenant: "acme".to_owned(),
                    generation: 1,
                    fence_token: 10,
                    compat_class_id: None,
                    checkpoint_on_shutdown: false,
                },
            ),
        ]));
        let inv = snapshot_live_sandbox_inventory(&active_fences, &in_flight_map);
        assert_eq!(
            inv,
            vec![
                LiveSandboxInventoryEntry {
                    sandbox: "sb-a".to_owned(),
                    generation: 1,
                    fence_token: 10,
                    in_flight: false,
                },
                LiveSandboxInventoryEntry {
                    sandbox: "sb-b".to_owned(),
                    generation: 2,
                    fence_token: 20,
                    in_flight: true,
                },
            ]
        );
        decrement_in_flight_sandbox(&in_flight_map, "sb-b");
        assert!(!is_sandbox_in_flight(&in_flight_map, "sb-b"));

        // 2. Verify double-fenced local orphan teardown destroys matching orphan VM
        //    on a real LoopbackNode shard while refusing stale fences & in-flight creates.
        let mut node = LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
            InMemoryRuntime::new(crate::InMemoryRuntimeConfig::default()),
        ))));
        let sb_orphan = SandboxId::new("sb-orphan-196").expect("id");
        let sb_creating = SandboxId::new("sb-creating-196").expect("id");
        let test_spec = SandboxSpec {
            image_ref: "rootfs.ext4".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        node.agent_mut()
            .create(&sb_orphan, &test_spec)
            .expect("create orphan");
        node.agent_mut()
            .create(&sb_creating, &test_spec)
            .expect("create in-flight");
        assert_eq!(
            node.agent().sandbox_state(&sb_orphan),
            Some(SandboxState::Running)
        );
        assert_eq!(
            node.agent().sandbox_state(&sb_creating),
            Some(SandboxState::Running)
        );

        let node_slot = Arc::new(AsyncMutex::new(node));
        let shared = WorkerShared {
            node_id: "node-196".to_owned(),
            transport: NoopTransport,
            shards: Arc::new(vec![Arc::clone(&node_slot)]),
            fast_handles: Arc::new(papaya::HashMap::new()),
            lifecycle_sem: Arc::new(Semaphore::new(4)),
            exec_sem: Arc::new(Semaphore::new(4)),
            prewarm_sem: Arc::new(Semaphore::new(2)),
            layer_store: None,
            in_flight: Arc::new(StdMutex::new(HashSet::new())),
            in_flight_sandboxes: Arc::new(StdMutex::new(HashMap::from([(
                "sb-creating-196".to_owned(),
                1,
            )]))),
            orphan_inventory_dirty: Arc::new(AtomicBool::new(false)),
            completed_ops: Arc::new(StdMutex::new(CompletedOpCache::default())),
            dormant_start_ops: Arc::new(StdMutex::new(HashMap::new())),
            sandbox_tenants: Arc::new(StdMutex::new(HashMap::new())),
            op_done_notify: Arc::new(Notify::new()),
            cache_scan_dirty: Arc::new(AtomicBool::new(false)),
            profiles: ProfileCatalog::builtin(),
            cloud_only: false,
            cloud_artifact_rootfs: String::new(),
            allowed_rootfs_dirs: Vec::new(),
            log_prefix: "test-196",
            on_sandbox_started: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            active_fences: Arc::new(StdMutex::new(HashMap::from([
                (
                    "sb-orphan-196".to_owned(),
                    ActiveSandboxFence {
                        tenant: "acme".to_owned(),
                        generation: 3,
                        fence_token: 33,
                        compat_class_id: None,
                        checkpoint_on_shutdown: false,
                    },
                ),
                (
                    "sb-creating-196".to_owned(),
                    ActiveSandboxFence {
                        tenant: "acme".to_owned(),
                        generation: 1,
                        fence_token: 11,
                        compat_class_id: None,
                        checkpoint_on_shutdown: false,
                    },
                ),
            ]))),
            idle_reclaim_states: Arc::new(StdMutex::new(HashMap::new())),
            idle_reclaim_policy: IdleReclaimPolicy::default(),
            host_soft_pressured: Arc::new(AtomicBool::new(false)),
            warmed_affinity_keys: Arc::new(StdMutex::new(HashSet::new())),
            peer_hints: None,
            metrics: None,
            dormant_handler: None,
            vfs_manager: None,
            private_mesh: None,
            attestation_signer: None,
            lifecycle_events: None,
            sandbox_attestation_meta: Arc::new(StdMutex::new(HashMap::new())),
        };

        // In-flight sandbox MUST be refused even with exact matching fence!
        assert!(
            !super::reap_fenced_orphan_sandbox_local(
                &shared,
                "sb-creating-196".to_owned(),
                1,
                11,
                true
            )
            .await
        );
        assert_eq!(
            node_slot.lock().await.agent().sandbox_state(&sb_creating),
            Some(SandboxState::Running)
        );

        // Stale generation/fence on orphan MUST be refused!
        assert!(
            !super::reap_fenced_orphan_sandbox_local(
                &shared,
                "sb-orphan-196".to_owned(),
                2,
                33,
                true
            )
            .await
        );
        assert_eq!(
            node_slot.lock().await.agent().sandbox_state(&sb_orphan),
            Some(SandboxState::Running)
        );

        // Empty directives batch must return 0 (kills -> 1 mutant).
        assert_eq!(super::dispatch_orphan_reaps(&shared, Vec::new()), 0);

        // Exact matching directive via `dispatch_orphan_reaps` MUST destroy the orphan,
        // deduplicate repeated directives while in-flight, clear its fence, and mark
        // `orphan_inventory_dirty` so the next poll confirms the reap cleanly!
        let directive = NodeOrphanReapDirective {
            sandbox: "sb-orphan-196".to_owned(),
            generation: 3,
            fence_token: 33,
            reason: "missing_from_db_pitr_rollback".to_owned(),
        };
        assert_eq!(
            super::dispatch_orphan_reaps(&shared, vec![directive.clone()]),
            1
        );
        // Immediate duplicate while in-flight must be skipped (kills `!inserted` mutant).
        assert_eq!(super::dispatch_orphan_reaps(&shared, vec![directive]), 0);

        // Wait briefly for the spawned reap task to finish.
        for _ in 0..50 {
            if shared.orphan_inventory_dirty.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(shared.orphan_inventory_dirty.load(Ordering::Acquire));
        assert_eq!(
            node_slot.lock().await.agent().sandbox_state(&sb_orphan),
            None
        );
        assert!(
            !shared
                .active_fences
                .lock()
                .expect("fences")
                .contains_key("sb-orphan-196")
        );
        // `sb-creating-196` remains completely unharmed!
        assert_eq!(
            node_slot.lock().await.agent().sandbox_state(&sb_creating),
            Some(SandboxState::Running)
        );

        // Verify RAII `InFlightSandboxGuard::enter` + `Drop` increments and clears cleanly.
        {
            let _guard = super::InFlightSandboxGuard::enter(
                Arc::clone(&shared.in_flight_sandboxes),
                "sb-guard-drop-196".to_owned(),
            );
            assert_eq!(
                shared
                    .in_flight_sandboxes
                    .lock()
                    .expect("in_flight")
                    .get("sb-guard-drop-196")
                    .copied(),
                Some(1)
            );
        }
        assert!(
            !shared
                .in_flight_sandboxes
                .lock()
                .expect("in_flight")
                .contains_key("sb-guard-drop-196"),
            "InFlightSandboxGuard::drop must decrement and remove the sandbox entry"
        );
    }

    #[test]
    fn idle_reclaim_longest_idle_first_staged_commit_and_pressure_cooldown_issue_145() {
        use std::collections::{HashMap, HashSet};
        use std::sync::Mutex as StdMutex;

        use crate::engine_kit::{IdleReclaimPolicy, IdleReclaimState, IdleReclaimTriggerReason};

        const MIB: u64 = 1024 * 1024;
        let policy = IdleReclaimPolicy {
            idle_threshold_ms: 10_000,
            reclaim_cooldown_ms: 30_000,
            step_pct: 25,
            max_total_pct: 50,
            soft_host_mem_watermark_pct: 75,
            min_step_bytes: 4 * MIB,
        };
        let states = StdMutex::new(HashMap::new());
        {
            let mut guard = states.lock().expect("lock");
            // `sb-z` has OLDER `last_activity_ms` (1_000) than `sb-a` (5_000),
            // so longest-idle-first MUST pick `sb-z` BEFORE `sb-a` despite name order!
            guard.insert(
                "sb-a".to_owned(),
                IdleReclaimState::new(512 * MIB, policy.max_total_pct, 5_000),
            );
            guard.insert(
                "sb-z".to_owned(),
                IdleReclaimState::new(512 * MIB, policy.max_total_pct, 1_000),
            );
        }
        let active: HashSet<String> = ["sb-a", "sb-z"].into_iter().map(str::to_owned).collect();

        // Staged plan with 128 MiB headroom picks ONLY `sb-z` (longest idle) and
        // does NOT commit cooldown/budget until `commit_idle_zram_reclaim_success`!
        let staged =
            super::plan_idle_zram_reclaims_staged(&states, &active, policy, 20_000, 50, 128 * MIB);
        assert_eq!(
            staged,
            vec![(
                "sb-z".to_owned(),
                128 * MIB,
                IdleReclaimTriggerReason::IdleConnected
            )]
        );
        // Uncommitted: state still has zero cumulative reclaim and no cooldown timestamp!
        {
            let guard = states.lock().expect("lock");
            assert_eq!(guard["sb-z"].cumulative_reclaimed_bytes, 0);
            assert_eq!(guard["sb-z"].last_reclaim_ms, None);
        }

        // Now commit success for `sb-z`, then observe activity while `host_pressured = true`:
        // cooldown & cumulative budget MUST be preserved (anti-thrash INV-S40)!
        super::commit_idle_zram_reclaim_success(&states, "sb-z", 20_000, 128 * MIB);
        super::observe_sandbox_idle_activity(&states, policy, "sb-z", None, 22_000, true);
        {
            let guard = states.lock().expect("lock");
            assert_eq!(guard["sb-z"].cumulative_reclaimed_bytes, 128 * MIB);
            assert_eq!(guard["sb-z"].last_reclaim_ms, Some(20_000));
        }
        // Within 30s cooldown, `sb-z` is NOT re-planned even under 85% host pressure.
        let under_cd =
            super::plan_idle_zram_reclaims_staged(&states, &active, policy, 25_000, 85, 512 * MIB);
        assert!(!under_cd.iter().any(|(sb, _, _)| sb == "sb-z"));

        // Verify worker pressure-tick helper boundaries.
        assert_eq!(
            super::idle_reclaim_eval_mem_pct(
                mabox_core::fsm::node::HostPressureAction::ReclaimSoft,
                82
            ),
            0
        );
        assert_eq!(
            super::idle_reclaim_eval_mem_pct(mabox_core::fsm::node::HostPressureAction::Hold, 82),
            82
        );
        assert!(!super::compute_effective_cordon(false, false, false));
        assert!(super::compute_effective_cordon(true, false, false));
        assert!(super::compute_effective_cordon(false, true, false));
        assert!(super::compute_effective_cordon(false, false, true));

        let mut hyst = mabox_core::fsm::node::HostPressureHysteresisState::new();
        let thresholds = mabox_core::fsm::node::HostPressureThresholds::from(
            mabox_core::fsm::node::HostPressurePolicy {
                balloon_deflate_mem_pct: 60,
                soft_reclaim_mem_pct: 75,
                hard_cordon_mem_pct: 85,
                ..mabox_core::fsm::node::HostPressurePolicy::default()
            },
        );
        assert_eq!(
            hyst.observe_sample(thresholds, Some(80), Some(10)),
            mabox_core::fsm::node::HostPressureAction::ReclaimSoft
        );
        // Drop memory below deflate threshold so FSM transitions into holding/deflate mode.
        assert_eq!(
            hyst.observe_sample(thresholds, Some(40), Some(10)),
            mabox_core::fsm::node::HostPressureAction::DeflateBalloon
        );
        super::maybe_mark_balloon_deflated(&mut hyst, 2);
        assert!(hyst.is_balloon_inflated());
        super::maybe_mark_balloon_deflated(&mut hyst, 0);
        assert!(!hyst.is_balloon_inflated());
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn worker_deflate_and_committed_idle_reclaim_across_shards_issue_145() {
        use std::collections::HashMap;

        use mabox_core::fsm::node::{IdleReclaimPolicy, IdleReclaimTriggerReason};

        let shards = Arc::new(vec![Arc::new(tokio::sync::Mutex::new(LoopbackNode::new(
            NodeAgent::new(ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                crate::InMemoryRuntimeConfig::default(),
            )))),
        )))]);

        // InMemory runtime has no inflated balloons -> returns (0, 0).
        let (deflated, rem) = super::deflate_balloon_across_shards(&shards, "test-worker").await;
        assert_eq!((deflated, rem), (0, 0));

        // Failed kernel reclaim on InMemory MUST NOT commit into `idle_reclaim_states`.
        let states = StdMutex::new(HashMap::new());
        let policy = IdleReclaimPolicy::default();
        super::observe_sandbox_idle_activity(&states, policy, "sb-inmem", None, 1_000, false);
        let candidates = vec![(
            "sb-inmem".to_owned(),
            64 * 1024 * 1024,
            IdleReclaimTriggerReason::IdleConnected,
        )];
        let metrics = Arc::new(crate::NodeMetrics::new());
        let reclaimed = super::reclaim_idle_sandboxes_across_shards_committed(
            &shards,
            &states,
            20_000,
            candidates,
            Some(&metrics),
            "test-worker",
        )
        .await;
        assert_eq!(reclaimed, 0);
        let st = states.lock().expect("lock")["sb-inmem"];
        assert_eq!(st.cumulative_reclaimed_bytes, 0);
        assert_eq!(st.last_reclaim_ms, None);

        // Empty candidates short-circuits cleanly.
        assert_eq!(
            super::reclaim_idle_sandboxes_across_shards_committed(
                &shards,
                &states,
                21_000,
                Vec::new(),
                None,
                "test-worker",
            )
            .await,
            0
        );

        // Real CrunRuntime shard with a cached cgroup dir containing writable `memory.reclaim`
        // exercises the success path (`applied_bytes > 0`, `reclaimed == 1`, committed state)
        // AND the `capped == 0` guard (`requested_bytes == 0`).
        let dir = std::env::temp_dir().join(format!(
            "mabox-worker-committed-reclaim-145-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cg_dir = dir.join("cg-sb-ok");
        std::fs::create_dir_all(&cg_dir).expect("mkdir cg");
        std::fs::write(cg_dir.join("memory.reclaim"), b"").expect("write memory.reclaim");

        let mut crun_cfg =
            crate::CrunRuntimeConfig::new(&dir, dir.join("crun-state")).with_overlayfs(false);
        crun_cfg.crun_bin = dir.join("missing-crun");
        crun_cfg.network_backend = crate::CrunNetworkBackend::DryRun;
        let crun_rt = crate::CrunRuntime::new(crun_cfg).expect("crun rt");
        crun_rt.cache_cgroup_dir("sb-ok", cg_dir.clone());
        let crun_shards = Arc::new(vec![Arc::new(tokio::sync::Mutex::new(LoopbackNode::new(
            NodeAgent::new(ManagedRuntime::Crun(Box::new(crun_rt))),
        )))]);
        let states_ok = StdMutex::new(HashMap::new());
        super::observe_sandbox_idle_activity(
            &states_ok,
            policy,
            "sb-ok",
            Some(256 * 1024 * 1024),
            1_000,
            false,
        );
        // Zero requested bytes -> capped == 0 -> skipped without commit.
        let zero_reclaimed = super::reclaim_idle_sandboxes_across_shards_committed(
            &crun_shards,
            &states_ok,
            22_000,
            vec![(
                "sb-ok".to_owned(),
                0,
                IdleReclaimTriggerReason::IdleConnected,
            )],
            Some(&metrics),
            "test-worker",
        )
        .await;
        assert_eq!(zero_reclaimed, 0);
        // Positive requested bytes -> kernel write succeeds -> committed & returns 1.
        let ok_reclaimed = super::reclaim_idle_sandboxes_across_shards_committed(
            &crun_shards,
            &states_ok,
            25_000,
            vec![(
                "sb-ok".to_owned(),
                16 * 1024 * 1024,
                IdleReclaimTriggerReason::IdleConnected,
            )],
            Some(&metrics),
            "test-worker",
        )
        .await;
        assert_eq!(ok_reclaimed, 1);
        let st_ok = states_ok.lock().expect("lock")["sb-ok"];
        assert_eq!(st_ok.cumulative_reclaimed_bytes, 16 * 1024 * 1024);
        assert_eq!(st_ok.last_reclaim_ms, Some(25_000));

        // Multi-shard balloon deflation accumulates `(total_deflated, total_remaining)` across shards.
        #[cfg(unix)]
        {
            use std::io::{Read as _, Write as _};
            use std::os::unix::net::UnixListener;

            let sock_path =
                std::path::PathBuf::from(format!("/tmp/mbx-w145-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).expect("bind unix");
            let srv = std::thread::spawn(move || {
                for _ in 0..2 {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut req = Vec::new();
                    let mut tmp = [0_u8; 512];
                    let mut content_len = 0_usize;
                    let mut header_end = None;
                    while let Ok(n) = stream.read(&mut tmp) {
                        if n == 0 {
                            break;
                        }
                        req.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&req[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(end) = header_end
                            && req.len() >= end + content_len
                        {
                            break;
                        }
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let _ = stream.read(&mut [0_u8; 1]);
                }
            });
            let fc_bin = dir.join("fake-fc");
            std::fs::write(&fc_bin, b"#!/bin/sh\n").expect("write bin");
            let kernel = dir.join("vmlinux");
            std::fs::write(&kernel, b"k").expect("write kernel");
            let make_fc_shard =
                |tag: &str, balloon_mib: u32| {
                    let mut rt = crate::FirecrackerRuntime::new(
                        crate::FirecrackerRuntimeConfig::new(&fc_bin, &kernel, dir.join(tag)),
                    );
                    rt.insert_test_balloon_sandbox(tag, &sock_path, 512, balloon_mib);
                    Arc::new(tokio::sync::Mutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::Firecracker(Box::new(rt)),
                    ))))
                };
            // Shard 1: 128 MiB -> deflates by 64 -> (1, 1); Shard 2: 64 MiB -> deflates by 64 -> (1, 0).
            // Sum across shards MUST be (2, 1), killing `(0, 0)`, `+=` -> `-=`/`*=`.
            let fc_shards = Arc::new(vec![
                make_fc_shard("fc-sh1", 128),
                make_fc_shard("fc-sh2", 64),
            ]);
            let (d, rem) = super::deflate_balloon_across_shards(&fc_shards, "test-worker").await;
            assert_eq!((d, rem), (2, 1));
            let _ = srv.join();
            let _ = std::fs::remove_file(&sock_path);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_memory_pressure_level_prioritizes_hard_cordon_surplus_soft_and_normal() {
        use mabox_control::HostSurplusPosture;
        use mabox_protocol::MemoryPressureLevel;

        assert_eq!(
            super::classify_memory_pressure_level(
                true,
                true,
                Some(HostSurplusPosture::Overflowing)
            ),
            MemoryPressureLevel::HardCordon
        );
        assert_eq!(
            super::classify_memory_pressure_level(
                false,
                true,
                Some(HostSurplusPosture::Overflowing)
            ),
            MemoryPressureLevel::SurplusOverflow
        );
        assert_eq!(
            super::classify_memory_pressure_level(
                false,
                false,
                Some(HostSurplusPosture::CpuOffloadBlocked)
            ),
            MemoryPressureLevel::SurplusOverflow
        );
        assert_eq!(
            super::classify_memory_pressure_level(false, true, Some(HostSurplusPosture::Open)),
            MemoryPressureLevel::SoftReclaim
        );
        assert_eq!(
            super::classify_memory_pressure_level(false, false, Some(HostSurplusPosture::Open)),
            MemoryPressureLevel::Normal
        );
        assert_eq!(
            super::classify_memory_pressure_level(false, false, None),
            MemoryPressureLevel::Normal
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sharded_worker_emits_sandbox_started_exec_exited_and_evacuation_events_under_5ms() {
        use mabox_protocol::NodeLifecycleEvent;

        let bus = crate::lifecycle_events::NodeLifecycleEventBus::with_default_capacity("node-ev");
        let mut sub = bus.subscribe();
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::InMemory(Box::new(
                InMemoryRuntime::new(InMemoryRuntimeConfig::default()),
            )))),
        ))]);
        let partition = mabox_core::fsm::node::derive_host_resource_partition(
            8, 16_384, 4_096, 512, None, None, None,
        )
        .expect("partition");
        let cfg = ShardedWorkerConfig {
            node_id: "node-ev".to_owned(),
            pool: "default".to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: Some(4096),
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 4,
            drain_concurrency: 2,
            long_poll_ms: Some(20),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(20),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-ev",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: Some(Arc::clone(&bus)),
            surplus_controller: Some(crate::engine_kit::HostSurplusController::new(partition)),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_task = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            cfg,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        let mk_node_spec = || NodeSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            hard_ttl_ms: None,
            lease_ttl_ms: None,
            renewal_window_ms: 30_000,
            policy: SandboxPolicy::default(),
        };

        // 1. Start sandbox -> SandboxStarted emitted.
        transport
            .pending
            .lock()
            .unwrap()
            .commands
            .push(NodeDispatch {
                tenant: "acme".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-ev".to_owned(),
                        sandbox: "sb-ev-1".to_owned(),
                        generation: 1,
                        fence_token: 1,
                        kind: NodeCommandKind::Start,
                    },
                    spec: mk_node_spec(),
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        let ev1 = tokio::time::timeout(Duration::from_secs(3), sub.recv())
            .await
            .expect("ev1 timeout")
            .expect("ev1");
        assert!(matches!(
            ev1.event,
            NodeLifecycleEvent::SandboxStarted { ref sandbox_id, ref tenant, generation: 1, .. }
                if sandbox_id == "sb-ev-1" && tenant == "acme"
        ));

        // 2. Exec -> ExecExited emitted deterministically (< 5 ms after guest exit).
        transport
            .pending
            .lock()
            .unwrap()
            .execs
            .push(NodeExecDispatch {
                tenant: "acme".to_owned(),
                request: NodeExecRequest {
                    operation_id: "op-exec-ev".to_owned(),
                    sandbox: "sb-ev-1".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    request: ControlExecRequest {
                        request_id: 7,
                        program: "echo".to_owned(),
                        args: vec!["hi".to_owned()],
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: Some(1_000),
                    },
                },
            });
        let ev2 = tokio::time::timeout(Duration::from_secs(3), sub.recv())
            .await
            .expect("ev2 timeout")
            .expect("ev2");
        assert!(matches!(
            ev2.event,
            NodeLifecycleEvent::ExecExited { ref sandbox_id, ref operation_id, exit_code: 0, .. }
                if sandbox_id == "sb-ev-1" && operation_id == "op-exec-ev"
        ));

        // 3. Pause / Evacuate -> EvacuationTriggered emitted.
        transport
            .pending
            .lock()
            .unwrap()
            .commands
            .push(NodeDispatch {
                tenant: "acme".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-pause-ev".to_owned(),
                        sandbox: "sb-ev-1".to_owned(),
                        generation: 1,
                        fence_token: 1,
                        kind: NodeCommandKind::Pause,
                    },
                    spec: mk_node_spec(),
                    peer_hints: Vec::new(),
                    local_only_checkpoint: false,
                    eager_peer_handoff: false,
                },
            });
        let ev3 = tokio::time::timeout(Duration::from_secs(3), sub.recv())
            .await
            .expect("ev3 timeout")
            .expect("ev3");
        assert!(matches!(
            ev3.event,
            NodeLifecycleEvent::EvacuationTriggered { ref sandbox_id, ref reason, .. }
                if sandbox_id == "sb-ev-1" && reason == "sandbox_pause_evacuate"
        ));

        // Verify surplus_telemetry was reported on worker heartbeats.
        let saw_surplus = transport
            .polls
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.surplus_telemetry.is_some());
        assert!(saw_surplus);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), worker_task).await;
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn worker_lifecycle_event_helpers_cover_pressure_drain_direct_exec_and_pause_tiers() {
        use mabox_protocol::{EvacuationTier, MemoryPressureLevel, NodeLifecycleEvent};

        let bus = crate::lifecycle_events::NodeLifecycleEventBus::with_default_capacity("node-h");
        let mut sub = bus.subscribe();

        // 1. Pressure transitions emit only on level change.
        let mut last = MemoryPressureLevel::Normal;
        assert!(!super::maybe_publish_pressure_transition(
            &mut last,
            MemoryPressureLevel::Normal,
            Some(&bus),
            40,
            20,
            2
        ));
        assert!(sub.try_recv().unwrap().is_none());
        assert!(super::maybe_publish_pressure_transition(
            &mut last,
            MemoryPressureLevel::SurplusOverflow,
            Some(&bus),
            85,
            60,
            3
        ));
        assert_eq!(last, MemoryPressureLevel::SurplusOverflow);
        assert_eq!(
            sub.try_recv().unwrap().unwrap().event,
            NodeLifecycleEvent::MemoryPressure {
                host_memory_used_pct: 85,
                host_cpu_used_pct: 60,
                level: MemoryPressureLevel::SurplusOverflow,
                active_surplus_sandboxes: 3,
            }
        );
        assert!(!super::maybe_publish_pressure_transition(
            &mut last,
            MemoryPressureLevel::SurplusOverflow,
            Some(&bus),
            86,
            61,
            3
        ));
        assert!(sub.try_recv().unwrap().is_none());

        // 2. Drain evacuation skips detached sandboxes and maps all 3 DrainStrategy tiers.
        let mut fences = std::collections::HashMap::new();
        fences.insert(
            "sb-evac".to_owned(),
            super::ActiveSandboxFence {
                tenant: "acme".to_owned(),
                generation: 1,
                fence_token: 1,
                compat_class_id: None,
                checkpoint_on_shutdown: true,
            },
        );
        fences.insert(
            "sb-detached".to_owned(),
            super::ActiveSandboxFence {
                tenant: "acme".to_owned(),
                generation: 1,
                fence_token: 1,
                compat_class_id: None,
                checkpoint_on_shutdown: false,
            },
        );
        let detached: std::collections::HashSet<String> =
            std::collections::HashSet::from(["sb-detached".to_owned()]);
        for (strategy, expected_tier) in [
            (
                mabox_control::DrainStrategy::Peer,
                Some(EvacuationTier::Tier1Ram),
            ),
            (
                mabox_control::DrainStrategy::Remote,
                Some(EvacuationTier::Tier3Oss),
            ),
            (mabox_control::DrainStrategy::Destroy, None),
        ] {
            super::publish_drain_evacuation_events(Some(&bus), strategy, &fences, &detached);
            let env = sub.try_recv().unwrap().expect("drain event");
            assert_eq!(
                env.event,
                NodeLifecycleEvent::EvacuationTriggered {
                    sandbox_id: "sb-evac".to_owned(),
                    tenant: "acme".to_owned(),
                    reason: "node_preemption_drain".to_owned(),
                    target_tier: expected_tier,
                }
            );
            assert!(sub.try_recv().unwrap().is_none());
        }

        // 3. DirectExec RPC helper emits only on error: None with exit_code: Some(_).
        super::publish_direct_exec_lifecycle_event(
            Some(&bus),
            &DataRpcResultPayload::Exec {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: Some(7),
                error: None,
                attestation: None,
            },
            "sb-1",
            "acme",
            "op-dir-1",
            12,
        );
        assert_eq!(
            sub.try_recv().unwrap().unwrap().event,
            NodeLifecycleEvent::ExecExited {
                sandbox_id: "sb-1".to_owned(),
                tenant: "acme".to_owned(),
                operation_id: "op-dir-1".to_owned(),
                exit_code: 7,
                duration_ms: 12,
            }
        );
        super::publish_direct_exec_lifecycle_event(
            Some(&bus),
            &DataRpcResultPayload::Exec {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: Some(1),
                error: Some("failed".to_owned()),
                attestation: None,
            },
            "sb-1",
            "acme",
            "op-dir-2",
            5,
        );
        assert!(sub.try_recv().unwrap().is_none());

        // 4. Command lifecycle helper covers Start/Restore, Pause local vs remote tier, and error skip.
        let ok_running = NodeEvent {
            operation_id: "op-1".to_owned(),
            sandbox: "sb-1".to_owned(),
            generation: 2,
            fence_token: 1,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        super::publish_command_lifecycle_event(
            Some(&bus),
            &NodeCommandKind::Start,
            &ok_running,
            "sb-1",
            "acme",
            "micro_vm",
            false,
        );
        assert!(matches!(
            sub.try_recv().unwrap().unwrap().event,
            NodeLifecycleEvent::SandboxStarted { generation: 2, .. }
        ));
        super::publish_command_lifecycle_event(
            Some(&bus),
            &NodeCommandKind::Pause,
            &NodeEvent {
                observed: SandboxStateWire::Paused,
                ..ok_running.clone()
            },
            "sb-1",
            "acme",
            "micro_vm",
            true,
        );
        assert!(matches!(
            sub.try_recv().unwrap().unwrap().event,
            NodeLifecycleEvent::EvacuationTriggered {
                target_tier: Some(EvacuationTier::Tier2Nvme),
                ..
            }
        ));
        super::publish_command_lifecycle_event(
            Some(&bus),
            &NodeCommandKind::Pause,
            &NodeEvent {
                observed: SandboxStateWire::Paused,
                ..ok_running.clone()
            },
            "sb-1",
            "acme",
            "micro_vm",
            false,
        );
        assert!(matches!(
            sub.try_recv().unwrap().unwrap().event,
            NodeLifecycleEvent::EvacuationTriggered {
                target_tier: Some(EvacuationTier::Tier3Oss),
                ..
            }
        ));
        super::publish_command_lifecycle_event(
            Some(&bus),
            &NodeCommandKind::Start,
            &NodeEvent {
                error: Some("boom".to_owned()),
                ..ok_running.clone()
            },
            "sb-1",
            "acme",
            "micro_vm",
            false,
        );
        assert!(sub.try_recv().unwrap().is_none());

        // Rebalance / surplus-shedding / preemption-park Snapshot pauses emit EvacuationTriggered,
        // while ordinary user snapshots and non-Paused observations do not.
        assert_eq!(
            super::evacuation_reason_for_command(
                &NodeCommandKind::Pause,
                SandboxStateWire::Running
            ),
            None
        );
        assert_eq!(
            super::evacuation_reason_for_command(
                &NodeCommandKind::Destroy,
                SandboxStateWire::Paused
            ),
            None
        );
        for (cp_id, expected_reason) in [
            (
                "rebalance-gpu_host_surplus_pressure-g1-cpu-1",
                Some("gpu_host_surplus_pressure"),
            ),
            ("preempt-park-g1-r3", Some("node_preemption_park")),
            ("rebalance-draining-g1-cpu-1", Some("rebalance_evacuate")),
            ("user-checkpoint-1", None),
        ] {
            let cmd = NodeCommandKind::Snapshot {
                checkpoint_id: cp_id.to_owned(),
            };
            assert_eq!(
                super::evacuation_reason_for_command(&cmd, SandboxStateWire::Paused),
                expected_reason
            );
            super::publish_command_lifecycle_event(
                Some(&bus),
                &cmd,
                &NodeEvent {
                    observed: SandboxStateWire::Paused,
                    ..ok_running.clone()
                },
                "sb-1",
                "acme",
                "micro_vm",
                false,
            );
            if let Some(reason) = expected_reason {
                assert_eq!(
                    sub.try_recv().unwrap().unwrap().event,
                    NodeLifecycleEvent::EvacuationTriggered {
                        sandbox_id: "sb-1".to_owned(),
                        tenant: "acme".to_owned(),
                        reason: reason.to_owned(),
                        target_tier: Some(EvacuationTier::Tier3Oss),
                    }
                );
            } else {
                assert!(sub.try_recv().unwrap().is_none());
            }
        }
    }

    #[test]
    fn register_dispatch_peer_hints_indexes_package_cache_cas_blobs() {
        use mabox_control::{PackageCacheEcosystem, PackageCacheScope, ResolvedPackageCacheLayer};
        use mabox_storage::{Digest, PeerHintDirectory, format_cas_ref};

        let hints = PeerHintDirectory::default();
        let digest = Digest::from_bytes(b"package-cache-tarball");
        let mut policy = SandboxPolicy::default();
        policy
            .resolved_package_caches
            .push(ResolvedPackageCacheLayer {
                cache_ref: "python-uv@1.0.0".to_owned(),
                ecosystem: PackageCacheEcosystem::Uv,
                scope: PackageCacheScope::PublicImmutable,
                artifact_ref: format_cas_ref(&digest),
                sha256: Some(digest.as_str().to_owned()),
                mount_path: "/.mabox/pkg-cache/uv".to_owned(),
                env_defaults: std::collections::BTreeMap::new(),
            });
        let request = NodeApplyRequest {
            command: NodeCommand {
                operation_id: "op-pkg-hint".to_owned(),
                sandbox: "sb-pkg-hint".to_owned(),
                generation: 1,
                fence_token: 1,
                kind: NodeCommandKind::Start,
            },
            spec: NodeSpec {
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                disk_size_mib: None,
                lease_ttl_ms: None,
                hard_ttl_ms: None,
                renewal_window_ms: 10_000,
                policy,
            },
            peer_hints: vec!["http://10.0.0.9:9090".to_owned()],
            local_only_checkpoint: false,
            eager_peer_handoff: false,
        };
        super::register_dispatch_peer_hints(&hints, &request, &ProfileCatalog::default());
        assert_eq!(
            hints.peers_for_blob(&digest),
            vec!["http://10.0.0.9:9090".to_owned()]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn worker_dispatches_shared_posix_volume_fork_end_to_end() {
        let dir =
            std::env::temp_dir().join(format!("mabox-worker-vol-fork-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(&rootfs).expect("mkdir rootfs");
        let sp_mgr = Arc::new(
            crate::shared_posix::SharedPosixVolumeManager::new(
                dir.join("shared-posix"),
                "node-fork",
            )
            .with_kernel_mounts_enabled(false),
        );
        let src = sp_mgr
            .acquire_mount("acme", "ws-w-src", "sb-w-1", 64, 1, None, None)
            .expect("seed src");
        std::fs::write(src.host_path.join("hello.txt"), b"FORKED_BY_WORKER").expect("seed file");

        let crun = crate::CrunRuntime::new(
            crate::CrunRuntimeConfig::new(dir.join("work"), &rootfs).with_overlayfs(false),
        )
        .expect("crun")
        .with_shared_posix_volumes(Arc::clone(&sp_mgr));
        let shards: Arc<Vec<NodeShard>> = Arc::new(vec![Arc::new(AsyncMutex::new(
            LoopbackNode::new(NodeAgent::new(ManagedRuntime::Crun(Box::new(crun)))),
        ))]);
        let transport = MockTransport::default();
        let cfg = ShardedWorkerConfig {
            node_id: "node-fork".to_owned(),
            pool: "default".to_owned(),
            availability_zone: None,
            role: mabox_control::NodeRole::Compute,
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(4),
            explicit_memory_mib: Some(4096),
            fallback_memory_mib: Some(4096),
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 2,
            exec_concurrency: 2,
            drain_concurrency: 2,
            long_poll_ms: Some(15),
            active_long_poll_ms: None,
            active_long_poll_grace: Duration::ZERO,
            idle_poll_initial: Duration::from_millis(10),
            idle_poll_max: Duration::from_millis(20),
            local_gc_interval: None,
            remote_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            allowed_rootfs_dirs: Vec::new(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-fork",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
            initial_reattached_sandboxes: Vec::new(),
            preserved_sandboxes: Vec::new(),
            handover_flag: None,
            preserve_on_shutdown: false,
            checkpoint_on_shutdown: false,
            drain_strategy: None,
            drain_handoff_timeout: None,
            peer_advertise_addr: None,
            peer_hints: None,
            metrics: None,
            isolation_classes: Vec::new(),
            capabilities: Vec::new(),
            capacity_cpu_millicores: 0,
            capacity_gpus: 0,
            gpu_model: None,
            gpu_vram_mib: 0,
            cuda_driver_version: None,
            gpu_arch: None,
            cuda_checkpoint_available: false,
            trusted_tenant_scope: None,
            dormant_handler: None,
            mesh_advertise_addr: None,
            private_mesh: None,
            vfs_manager: None,
            peer_client_config: None,
            attestation_signer: None,
            lifecycle_events: None,
            surplus_controller: None,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_task = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            cfg,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        transport.pending.lock().unwrap().volume_forks.push(
            mabox_control::NodeVolumeForkDispatch {
                tenant: "acme".to_owned(),
                source_volume_id: "ws-w-src".to_owned(),
                target_volume_id: "ws-w-dst".to_owned(),
                size_mib: 64,
            },
        );

        let expected_file = sp_mgr.volume_dir("acme", "ws-w-dst").join("mnt/hello.txt");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !expected_file.is_file() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            std::fs::read(&expected_file).expect("forked file"),
            b"FORKED_BY_WORKER"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await;
        sp_mgr.release_sandbox("sb-w-1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
