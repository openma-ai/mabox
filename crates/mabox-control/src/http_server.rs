//! Lock-free native control-only HTTP server.
//!
//! This binary owns durable control metadata and node fencing. It does not
//! start Firecracker or execute workload commands itself. Guest execution is
//! durably queued here and carried out by a fenced node agent.
//!
//! Concurrency architecture (zero `Mutex`/`RwLock`/`Condvar`):
//! - Asynchronous HTTP/1.1 keep-alive server built on `tokio` + `hyper` 1.x.
//! - `NormalizedPostgresStore` (`MABOX_DATABASE_SCHEMA=normalized`) runs
//!   directly on Tokio tasks via `deadpool-postgres` prepared statements and
//!   optimistic MVCC SQL CAS.
//! - `LsmStore` (`MABOX_DATABASE_SCHEMA=lsm|rocksdb`) runs directly on Tokio
//!   tasks via `papaya` lock-free concurrent maps + `fjall` LSM-tree batches.
//! - Legacy `FileStore` and JSONB `PostgresStore` run behind a lock-free
//!   bounded `tokio::sync::mpsc` actor channel without mutexes.

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::autoscaler::{
    AutoscalerPolicy, AutoscalerReconcileReport, AutoscalerState, CloudWorkerDriver,
    CloudWorkerInstance, ScaleUpRole, worker_driver_from_env,
};
use crate::live_relay::{
    ChannelBody, ControlResponseBody, DataRpcHub, DataRpcResultPayload, DirectExecHub,
    DirectExecSnapshot, ExecSignalEvent, ExecSignalHub, LiveExecStreamHub, NodeDataRpcDispatch,
    NodeExecSignalDispatch, SandboxDataRpcKind, SandboxRouteCache,
};
use crate::observability::{
    ControlMetrics, ControlStateMetricsSnapshot, PROMETHEUS_CONTENT_TYPE, generate_trace_id,
    normalize_http_route, parse_traceparent,
};
use crate::{
    API_KEY_TOKEN_PREFIX, ApiKeyPublicView, ApiKeyRecord, AuditEvent, AuditStore, AuditStoreMode,
    AuthError, AuthPrincipal, CheckpointDeleteEvent, CheckpointDurability,
    CheckpointDurabilityEvent, CheckpointKind, CheckpointRecord, CheckpointRemoteState,
    CheckpointStatus, CommitBarrierRequest, ControlError, ControlRepoAuditAdapter,
    ControlRepoTenantAdapter, ControlRepository, ControlStoreRepository, CreateExchangeRequest,
    CreateRequest, CreatedApiKey, DEFAULT_EGRESS_QUOTA_WINDOW_MS, DefragConfig,
    DefragExecutionReport, DesiredState, DirEntry, DisabledAuditStore, DisabledTenantStore,
    ExchangeDurabilityMode, ExchangePackItem, ExchangePackPartition, ExchangePartitionScheme,
    ExchangeRangeQuery, ExchangeRangesResponse, ExchangeRecord, ExecRequest, ExecSignal, FileStore,
    GoldenSnapshotRef, HarnessCatalog, HarnessManifest, IdempotencyKey, JwtConfig, LsmStore,
    METERING_TELEMETRY_ACTION, NetworkPolicy, NodeCheckpointDeleteDispatch, NodeCommandKind,
    NodeEvent, NodeExecResult, NodeHeartbeatMetrics, NodeId, NodeSpec, NodeTemplateBuildDispatch,
    NormalizedPostgresStore, OperationKind, OperationListFilter, OperationLookup, OperationPhase,
    OutputStream, PeerTlsIdentity, PersistedEdge, PostgresAuditStore, PostgresStore,
    PostgresTenantStore, ProfileCatalog, RebalanceConfig, RebalanceExecutionReport, Role,
    RuntimeProfile, SandboxKey, SandboxListFilter, SandboxPolicy, SandboxStateWire,
    SchedulerStrategy, SealPackRequest, SqliteAuditStore, SqliteStore, SqliteTenantStore,
    TemplateBuildEvent, TemplateOciMetadata, TemplateRecord, TemplateSpec, TemplateStatus,
    TenantQuotaLimits, TenantQuotaView, TenantRateLimiter, TenantStore, TenantStoreMode,
    TlsServerOptions, authorize_route, build_rustls_server_config, compute_tenant_quota_usage,
    constant_time_eq, default_harness_arch, extract_peer_identity, generate_api_key,
    generate_sandbox_id, is_default_pool_id, normalize_pool_id, parse_bootstrap_api_keys,
    parse_operation_kind, parse_operation_phase, parse_sandbox_state_wire,
    resolve_checkpoint_remote_state, resolve_checkpoint_snapshot_kind, tenant_allocated_disk_mib,
    validate_checkpoint_id, validate_checkpoint_metadata, validate_disk_size_mib,
    validate_exchange_id, validate_template_id, verify_api_key_against_records, verify_jwt_hs256,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, RETRY_AFTER};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use mabox_core::{SandboxId, SandboxState};
use papaya::HashMap as LockFreeMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::Instrument;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_ARCHIVE_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_LONG_POLL_WAIT_MS: u64 = 30_000;
const DEFAULT_DATA_RPC_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_SIGNAL_WAIT_MS: u64 = 5_000;
const DEFAULT_HEARTBEAT_WRITE_INTERVAL_MS: u64 = 15_000;
const DEFAULT_REAPER_INTERVAL_MS: u64 = 5_000;
const DEFAULT_PRUNE_BATCH_ROWS: u64 = 1_000;
const EDGE_HEARTBEAT_TTL_MS: u64 = 45_000;
const DEFAULT_DRAIN_PRE_STOP_MS: u64 = 5_000;
const DEFAULT_DRAIN_TIMEOUT_MS: u64 = 25_000;
const DEFAULT_ROUTE_CACHE_TTL_MS: u64 = 10_000;
const DEFAULT_NODE_DB_POLL_INTERVAL_MS: u64 = 5_000;
const LOCAL_NODE_POLL_FRESHNESS_MS: u64 = 35_000;

/// Minimum control<->node HTTP protocol version supported by this server (ADR-012).
pub const CONTROL_PROTOCOL_MIN: u16 = 1;
/// Maximum control<->node HTTP protocol version supported by this server (ADR-012).
pub const CONTROL_PROTOCOL_MAX: u16 = 1;

const HEALTHZ_OK_JSON: &[u8] = br#"{"status":"ok"}"#;
const READYZ_OK_JSON: &[u8] = br#"{"status":"ready"}"#;
const READYZ_DRAINING_JSON: &[u8] = br#"{"status":"draining","ready":false,"draining":true}"#;
const ACCEPTED_JSON: &[u8] = br#"{"accepted":true}"#;

/// Version, schema, and protocol compatibility metadata returned by `GET /v1/version`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ControlVersionView {
    pub release_id: String,
    pub version: String,
    pub schema_version: u32,
    pub min_schema_version: u32,
    pub max_schema_version: u32,
    pub control_protocol_min: u16,
    pub control_protocol_max: u16,
    pub guest_protocol_min: u16,
    pub guest_protocol_max: u16,
    pub draining: bool,
    #[serde(default)]
    pub tenant_store: String,
    #[serde(default = "default_true")]
    pub tenant_store_enabled: bool,
    #[serde(default)]
    pub audit_store: String,
    #[serde(default = "default_true")]
    pub audit_store_enabled: bool,
    #[serde(default)]
    pub require_generated_sandbox_id: bool,
}

#[derive(Serialize)]
struct ErrorView<'a> {
    error: &'a str,
}

#[derive(Serialize)]
struct AuditEventsView<'a> {
    events: &'a [crate::AuditEvent],
}

#[derive(Serialize)]
struct PollView<'a> {
    commands: &'a [crate::NodeDispatch],
    execs: &'a [crate::NodeExecDispatch],
    edge_tunnel_addrs: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    template_builds: Vec<NodeTemplateBuildDispatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checkpoint_deletes: Vec<NodeCheckpointDeleteDispatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exec_signals: Vec<NodeExecSignalDispatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    data_rpcs: Vec<NodeDataRpcDispatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    artifact_prewarms: Vec<crate::NodeArtifactPrewarmDispatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    private_networks: Vec<crate::NodePrivateNetworkSync>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cache_nodes: Vec<crate::CacheNodeInfo>,
}

/// Typed result of an in-process node poll (`ControlServer::poll_node_all_typed`).
#[derive(Clone, Debug, Default)]
pub struct TypedPollOutcome {
    pub commands: Vec<crate::NodeDispatch>,
    pub execs: Vec<crate::NodeExecDispatch>,
    pub template_builds: Vec<NodeTemplateBuildDispatch>,
    pub checkpoint_deletes: Vec<NodeCheckpointDeleteDispatch>,
    pub exec_signals: Vec<NodeExecSignalDispatch>,
    pub data_rpcs: Vec<NodeDataRpcDispatch>,
    pub artifact_prewarms: Vec<crate::NodeArtifactPrewarmDispatch>,
    pub private_networks: Vec<crate::NodePrivateNetworkSync>,
    pub cache_nodes: Vec<crate::CacheNodeInfo>,
}

#[derive(Debug, Deserialize)]
struct ExecChunkRequest {
    operation_id: String,
    stream: OutputStream,
    data: Vec<u8>,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ExecSignalRequest {
    #[serde(default)]
    signal: Option<String>,
    #[serde(default)]
    wait_ms: Option<u64>,
}

#[derive(Serialize)]
struct ExecSignalResponse<'a> {
    operation_id: &'a str,
    signal: &'static str,
    delivered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    already_finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecSignalEventRequest {
    event: ExecSignalEvent,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DataRpcCompleteRequest {
    result: DataRpcResultPayload,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Serialize)]
struct FsWriteResponse {
    bytes: u64,
}

#[derive(Serialize)]
struct FsStatResponse {
    exists: bool,
    is_dir: bool,
    is_file: bool,
    size_bytes: u64,
    mode: u32,
}

#[derive(Serialize)]
struct FsListResponse {
    entries: Vec<DirEntry>,
}

#[derive(Serialize)]
struct ArchiveTransferResponse {
    total_bytes: u64,
    entries: u64,
}

#[derive(Debug, Deserialize)]
struct CreateApiKeyRequest {
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    role: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    expires_in_secs: Option<u64>,
    #[serde(default)]
    expires_at_unix_ms: Option<u64>,
}

#[derive(Serialize)]
struct ApiKeysView {
    keys: Vec<ApiKeyPublicView>,
}

#[derive(Serialize)]
struct RevokeApiKeyResponse {
    revoked: bool,
    key: ApiKeyPublicView,
}

#[derive(Serialize)]
struct CheckpointsView {
    checkpoints: Vec<CheckpointRecord>,
}

#[derive(Serialize)]
struct CheckpointDeleteResponse {
    deleted: bool,
    status: &'static str,
    checkpoint: CheckpointRecord,
}

#[derive(Debug, Deserialize)]
struct CheckpointDeleteEventEnvelope {
    #[serde(flatten)]
    event: CheckpointDeleteEvent,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckpointDurabilityEventEnvelope {
    #[serde(flatten)]
    event: CheckpointDurabilityEvent,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Serialize)]
struct TemplatesView {
    templates: Vec<TemplateRecord>,
}

#[derive(Debug, Deserialize)]
struct CreateTemplateRequest {
    #[serde(default)]
    tenant: Option<String>,
    template_id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    base_template_id: Option<String>,
    spec: TemplateSpec,
    /// When `true` (default), queues an OCI/VM build on a worker node (`Pending`).
    /// When `false`, registers a pre-built `Ready` template directly (requires
    /// `rootfs_digest` or `golden_snapshot`).
    #[serde(default = "default_true")]
    build: bool,
    #[serde(default)]
    resolved_oci_digest: Option<String>,
    #[serde(default)]
    rootfs_digest: Option<String>,
    #[serde(default)]
    erofs_digest: Option<String>,
    #[serde(default)]
    erofs_chunk_index_digest: Option<String>,
    #[serde(default)]
    golden_snapshot: Option<GoldenSnapshotRef>,
    #[serde(default)]
    golden_vcpu_count: Option<u8>,
    #[serde(default)]
    golden_memory_mib: Option<u32>,
    #[serde(default)]
    golden_tap_enabled: Option<bool>,
    #[serde(default)]
    golden_gpu_compat: Option<mabox_core::fsm::node::GpuCheckpointCompatSpec>,
    #[serde(default)]
    init_path: Option<String>,
    #[serde(default)]
    oci_metadata: Option<TemplateOciMetadata>,
    #[serde(default)]
    cache_key: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct TemplateEventEnvelope {
    #[serde(flatten)]
    event: TemplateBuildEvent,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Serialize)]
struct EdgesView {
    edges: Vec<PersistedEdge>,
}

#[derive(Debug, Deserialize)]
struct EdgeHeartbeatRequest {
    edge_id: String,
    #[serde(default)]
    pool: String,
    tunnel_addr: String,
    #[serde(default)]
    public_addr: String,
    #[serde(default)]
    connected_workers: u64,
    #[serde(default)]
    now_unix_ms: u64,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct EdgeDeregisterRequest {
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgentTokenRequest {
    #[serde(default)]
    tenant: Option<String>,
    sandbox: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Serialize)]
struct AgentTokenResponse {
    token: String,
    sandbox: String,
    pool: String,
    scope: &'static str,
    expires_at_unix_s: u64,
    edges: Vec<PersistedEdge>,
}

#[derive(Serialize)]
struct ExecStatusView<'a> {
    operation_id: &'a str,
    phase: crate::OperationPhase,
    error: Option<&'a str>,
    result: Option<&'a crate::PersistedExecResult>,
}

#[derive(Serialize)]
struct OperationStatusView<'a> {
    operation: &'a crate::PersistedOperation,
    result: Option<&'a crate::PersistedExecResult>,
}

#[derive(Serialize)]
struct SandboxesView<'a> {
    sandboxes: Vec<RecordView<'a>>,
}

#[derive(Serialize)]
struct OperationsView<'a> {
    operations: Vec<OperationView<'a>>,
}

#[derive(Serialize)]
struct RecordView<'a> {
    tenant: &'a str,
    sandbox: &'a str,
    image_ref: &'a str,
    desired: &'static str,
    observed: &'static str,
    runtime_generation: u64,
    fence_token: u64,
    assigned_node: Option<&'a str>,
    checkpoint: Option<&'a crate::CheckpointRef>,
    revision: u64,
    last_activity_unix_ms: u64,
    lease: &'a crate::LeaseRecord,
    policy: &'a crate::SandboxPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore_outcome: Option<crate::RestoreOutcome>,
}

impl<'a> RecordView<'a> {
    fn from_record(record: &'a crate::SandboxRecord) -> Self {
        Self {
            tenant: &record.key.tenant,
            sandbox: record.key.sandbox.as_str(),
            image_ref: &record.spec.image_ref,
            desired: desired_state_str(record.desired),
            observed: sandbox_state_str(record.observed),
            runtime_generation: record.runtime_generation,
            fence_token: record.fence_token,
            assigned_node: record.assigned_node.as_ref().map(NodeId::as_str),
            checkpoint: record.checkpoint.as_ref(),
            revision: record.revision,
            last_activity_unix_ms: record.last_activity_unix_ms,
            lease: &record.lease,
            policy: &record.policy,
            restore_outcome: None,
        }
    }

    fn from_record_with_runtime(record: &'a crate::SandboxRecord, runtime: &ServerRuntime) -> Self {
        let mut view = Self::from_record(record);
        view.restore_outcome =
            runtime.restore_outcome_for(&record.key.tenant, record.key.sandbox.as_str());
        view
    }
}

#[derive(Serialize)]
struct NodesView {
    nodes: Vec<crate::NodeCapacityView>,
}

#[derive(Serialize)]
struct OperationView<'a> {
    operation_id: &'a str,
    replayed: bool,
    command: Option<&'a crate::NodeCommand>,
    sandbox: RecordView<'a>,
}

impl<'a> OperationView<'a> {
    fn from_operation(operation: &'a crate::OperationRef) -> Self {
        Self {
            operation_id: &operation.operation_id,
            replayed: operation.replayed,
            command: operation.command.as_ref(),
            sandbox: RecordView::from_record(&operation.sandbox),
        }
    }
}

#[derive(Serialize)]
struct ExecOperationView<'a> {
    operation_id: &'a str,
    replayed: bool,
    sandbox: RecordView<'a>,
    request: &'a crate::NodeExecRequest,
    #[serde(skip_serializing_if = "Option::is_none")]
    phase: Option<OperationPhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'a crate::PersistedExecResult>,
}

impl<'a> ExecOperationView<'a> {
    fn from_operation(operation: &'a crate::ExecOperationRef) -> Self {
        Self {
            operation_id: &operation.operation_id,
            replayed: operation.replayed,
            sandbox: RecordView::from_record(&operation.sandbox),
            request: &operation.request,
            phase: None,
            error: None,
            result: None,
        }
    }

    fn with_status(
        operation: &'a crate::ExecOperationRef,
        persisted_op: &'a crate::PersistedOperation,
        persisted_result: Option<&'a crate::PersistedExecResult>,
    ) -> Self {
        Self {
            operation_id: &operation.operation_id,
            replayed: operation.replayed,
            sandbox: RecordView::from_record(&operation.sandbox),
            request: &operation.request,
            phase: Some(persisted_op.phase),
            error: persisted_op.error.as_deref(),
            result: persisted_result,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ExecStreamEvent<'a> {
    Accepted { operation_id: &'a str },
    Stdout { data: &'a [u8] },
    Stderr { data: &'a [u8] },
    Finished { exit_code: i32 },
    Error { error: &'a str },
}

const fn desired_state_str(state: DesiredState) -> &'static str {
    match state {
        DesiredState::Running => "Running",
        DesiredState::Paused => "Paused",
        DesiredState::Stopped => "Stopped",
    }
}

const fn sandbox_state_str(state: SandboxState) -> &'static str {
    match state {
        SandboxState::Creating => "Creating",
        SandboxState::Dormant => "Dormant",
        SandboxState::Running => "Running",
        SandboxState::Paused => "Paused",
        SandboxState::Stopping => "Stopping",
        SandboxState::Stopped => "Stopped",
        SandboxState::Failed => "Failed",
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum CommandRequest {
    Create {
        #[serde(default)]
        tenant: Option<String>,
        #[serde(default)]
        sandbox: Option<String>,
        spec: Box<NodeSpec>,
        #[serde(default)]
        policy: Box<SandboxPolicy>,
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        harness: Option<String>,
        #[serde(default)]
        template: Option<String>,
        #[serde(default)]
        pool: Option<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
        idempotency_key: String,
        now_unix_ms: u64,
    },
    Heartbeat {
        node_id: String,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
        #[serde(default)]
        physical_cpu: u32,
        #[serde(default)]
        physical_memory_mib: u64,
        #[serde(default)]
        host_memory_used_pct: u8,
        #[serde(default)]
        host_cpu_used_pct: u8,
        #[serde(default)]
        preempting: bool,
        #[serde(default)]
        pool: String,
        #[serde(default)]
        active_ingress_sandboxes: Vec<String>,
        #[serde(default)]
        recent_activity_sandboxes: Vec<String>,
        #[serde(default)]
        cached_artifacts: Vec<String>,
        #[serde(default)]
        peer_advertise_addr: Option<String>,
    },
    Assign {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        node_id: String,
        expected_revision: u64,
        idempotency_key: String,
        #[serde(default)]
        queue_if_unavailable: bool,
    },
    Pause {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Snapshot {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    LiveDiskSnapshot {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
    },
    Restore {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        node_id: String,
        expected_revision: u64,
        idempotency_key: String,
        #[serde(default)]
        checkpoint_id: Option<String>,
        #[serde(default)]
        restore_mode: Option<crate::RestoreMode>,
        #[serde(default)]
        vcpu_count: Option<u8>,
        #[serde(default)]
        memory_mib: Option<u32>,
        #[serde(default)]
        disk_size_mib: Option<u32>,
        #[serde(default)]
        policy_override: Option<Box<SandboxPolicy>>,
    },
    Resume {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Destroy {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    RenewLease {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    },
    Fork {
        #[serde(default)]
        source_tenant: Option<String>,
        source_sandbox: String,
        #[serde(default)]
        child_tenant: Option<String>,
        #[serde(default)]
        child_sandbox: Option<String>,
        idempotency_key: String,
        now_unix_ms: u64,
        #[serde(default)]
        policy_override: Option<Box<SandboxPolicy>>,
        #[serde(default)]
        checkpoint_id: Option<String>,
        #[serde(default)]
        restore_mode: Option<crate::RestoreMode>,
        #[serde(default)]
        vcpu_count: Option<u8>,
        #[serde(default)]
        memory_mib: Option<u32>,
        #[serde(default)]
        disk_size_mib: Option<u32>,
    },
    Get {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
    },
    Exec {
        #[serde(default)]
        tenant: Option<String>,
        sandbox: String,
        #[serde(default)]
        expected_revision: Option<u64>,
        idempotency_key: String,
        request_id: u64,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
}

#[derive(Debug, Deserialize)]
struct ExecRequestBody {
    #[serde(default)]
    tenant: Option<String>,
    sandbox: String,
    #[serde(default)]
    expected_revision: Option<u64>,
    idempotency_key: String,
    request_id: u64,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    direct: bool,
}

#[derive(Debug, Deserialize)]
struct EventRequest {
    tenant: String,
    sandbox: String,
    event: NodeEvent,
    registration_token: Option<String>,
    #[serde(default)]
    proxy_egress_bytes: Option<u64>,
    #[serde(default)]
    paused_storage_bytes: Option<u64>,
    #[serde(default)]
    checkpoint_remote_state: Option<CheckpointRemoteState>,
    #[serde(default)]
    restore_outcome: Option<crate::RestoreOutcome>,
}

#[derive(Debug, Deserialize)]
struct ScheduleRequest {
    vcpu_count: u32,
    memory_mib: u64,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    cpu_millicores: Option<u32>,
    #[serde(default)]
    gpu_count: u32,
    #[serde(default)]
    gpu_model: Option<String>,
    #[serde(default)]
    min_cuda_driver: Option<String>,
    #[serde(default)]
    isolation: crate::IsolationRequirement,
    #[serde(default)]
    strategy: Option<String>,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    preferred_artifacts: Vec<String>,
    #[serde(default)]
    affinity_key: Option<String>,
    #[serde(default)]
    anti_affinity: Option<crate::AntiAffinityPolicy>,
    #[serde(default)]
    image_ref: Option<String>,
    #[serde(default)]
    max_heartbeat_age_ms: Option<u64>,
    #[serde(default)]
    now_unix_ms: Option<u64>,
    #[serde(default)]
    required_compat_class: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct NodeCordonRequest {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    now_unix_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct NodeDrainRequest {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    deadline_ms: Option<u64>,
    #[serde(default)]
    deadline_unix_ms: Option<u64>,
    #[serde(default)]
    max_migrations: Option<usize>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    now_unix_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct RolloutPromoteRequest {
    #[serde(default)]
    force: bool,
    #[serde(default)]
    now_unix_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct RolloutRollbackRequest {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    now_unix_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct EmergencyCheckpointHttpRequest {
    #[serde(flatten)]
    report: crate::EmergencyCheckpointReport,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NodeHandoffStatusHttpRequest {
    tenant: String,
    sandbox: String,
    #[serde(default)]
    registration_token: Option<String>,
}

#[derive(Serialize)]
struct ScheduleResponse {
    strategy: SchedulerStrategy,
    node: Option<crate::NodeCapacityView>,
}

#[derive(Debug, Default, Deserialize)]
struct DefragRequest {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    max_source_utilization_pct: Option<u8>,
    #[serde(default)]
    max_migrations: Option<usize>,
    #[serde(default)]
    max_heartbeat_age_ms: Option<u64>,
    #[serde(default)]
    now_unix_ms: Option<u64>,
    #[serde(default)]
    protect_busy_sandboxes: Option<bool>,
    #[serde(default)]
    migration_transport: Option<crate::MigrationTransport>,
}

#[derive(Debug, Default, Deserialize)]
struct RebalanceRequest {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    max_host_memory_used_pct: Option<u8>,
    #[serde(default)]
    max_host_cpu_used_pct: Option<u8>,
    #[serde(default)]
    max_migrations: Option<usize>,
    #[serde(default)]
    max_heartbeat_age_ms: Option<u64>,
    #[serde(default)]
    now_unix_ms: Option<u64>,
    #[serde(default)]
    protect_busy_sandboxes: Option<bool>,
    #[serde(default)]
    allow_busy_on_preempting: Option<bool>,
    #[serde(default)]
    evacuate_overcommitted: Option<bool>,
    #[serde(default)]
    park_idle_on_preempting: Option<bool>,
    #[serde(default)]
    migration_transport: Option<crate::MigrationTransport>,
}

#[derive(Serialize)]
struct QueuedAssignResponse {
    queued: bool,
    tenant: String,
    sandbox: String,
    revision: u64,
    reason: &'static str,
}

#[derive(Serialize)]
struct ClaimPendingResponse {
    assigned: Vec<crate::NodeCommand>,
}

#[derive(Debug, Default, Deserialize)]
struct AutoscalerReconcileRequest {
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    now_unix_ms: Option<u64>,
    #[serde(default)]
    lease_ttl_ms: Option<u64>,
    #[serde(default)]
    holder: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecEventRequest {
    tenant: String,
    sandbox: String,
    result: NodeExecResult,
    registration_token: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ReattachedSandboxWire {
    Verified(crate::ReattachedSandbox),
    SandboxId(String),
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct NodePollRequest {
    node_id: String,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    now_unix_ms: u64,
    registration_token: Option<String>,
    #[serde(default)]
    restarted: bool,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    physical_cpu: u32,
    #[serde(default)]
    physical_memory_mib: u64,
    #[serde(default)]
    host_memory_used_pct: u8,
    #[serde(default)]
    host_cpu_used_pct: u8,
    #[serde(default)]
    preempting: bool,
    #[serde(default)]
    pool: String,
    #[serde(default)]
    availability_zone: Option<String>,
    #[serde(default)]
    role: crate::NodeRole,
    #[serde(default)]
    active_ingress_sandboxes: Vec<String>,
    #[serde(default)]
    recent_activity_sandboxes: Vec<String>,
    #[serde(default)]
    cached_artifacts: Vec<String>,
    #[serde(default)]
    peer_advertise_addr: Option<String>,
    #[serde(default)]
    mesh_advertise_addr: Option<String>,
    #[serde(default)]
    release_id: String,
    #[serde(default)]
    agent_version: String,
    #[serde(default)]
    supported_compat_classes: Vec<String>,
    #[serde(default)]
    reattach_capable: bool,
    #[serde(default)]
    isolation_classes: Vec<crate::IsolationClass>,
    #[serde(default)]
    capabilities: Vec<crate::RuntimeCapability>,
    #[serde(default)]
    capacity_cpu_millicores: u64,
    #[serde(default)]
    capacity_gpus: u32,
    #[serde(default)]
    gpu_model: Option<String>,
    #[serde(default)]
    gpu_vram_mib: u32,
    #[serde(default)]
    cuda_driver_version: Option<String>,
    #[serde(default)]
    gpu_arch: Option<String>,
    #[serde(default)]
    cuda_checkpoint_available: bool,
    #[serde(default)]
    trusted_tenant_scope: Option<String>,
    #[serde(default)]
    host_zram: Option<crate::HostZramStatus>,
    #[serde(default)]
    reattach_mode: Option<String>,
    #[serde(default)]
    reattached_sandboxes: Vec<ReattachedSandboxWire>,
    #[serde(default)]
    preserved_sandboxes: Vec<String>,
    #[serde(default)]
    supports_direct_exec: bool,
}

impl NodePollRequest {
    fn metrics(&self) -> NodeHeartbeatMetrics {
        let is_cache_only = self.role.is_cache_only();
        NodeHeartbeatMetrics {
            capacity_cpu: if is_cache_only { 0 } else { self.capacity_cpu },
            capacity_memory_mib: self.capacity_memory_mib,
            physical_cpu: self.physical_cpu,
            physical_memory_mib: self.physical_memory_mib,
            host_memory_used_pct: self.host_memory_used_pct,
            host_cpu_used_pct: self.host_cpu_used_pct,
            preempting: self.preempting,
            pool: crate::normalize_pool_id(&self.pool).to_owned(),
            availability_zone: crate::normalize_availability_zone(self.availability_zone.clone()),
            role: self.role,
            active_ingress_sandboxes: self.active_ingress_sandboxes.clone(),
            recent_activity_sandboxes: self.recent_activity_sandboxes.clone(),
            cached_artifacts: if is_cache_only {
                Vec::new()
            } else {
                crate::normalize_cached_artifacts(self.cached_artifacts.clone())
            },
            peer_advertise_addr: crate::normalize_peer_advertise_addr(
                self.peer_advertise_addr.clone(),
            ),
            mesh_advertise_addr: crate::normalize_mesh_advertise_addr(
                self.mesh_advertise_addr.clone(),
            ),
            release_id: self.release_id.clone(),
            agent_version: self.agent_version.clone(),
            supported_compat_classes: self.supported_compat_classes.clone(),
            reattach_capable: self.reattach_capable,
            isolation_classes: self.isolation_classes.clone(),
            capabilities: self.capabilities.clone(),
            capacity_cpu_millicores: if is_cache_only {
                0
            } else {
                self.capacity_cpu_millicores
            },
            capacity_gpus: if is_cache_only { 0 } else { self.capacity_gpus },
            gpu_model: self.gpu_model.clone(),
            gpu_vram_mib: self.gpu_vram_mib,
            cuda_driver_version: self.cuda_driver_version.clone(),
            gpu_arch: self.gpu_arch.clone(),
            cuda_checkpoint_available: self.cuda_checkpoint_available,
            trusted_tenant_scope: self.trusted_tenant_scope.clone(),
            host_zram: self.host_zram.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct IngressRouteResponse {
    tenant: String,
    sandbox: String,
    pool: String,
    desired: &'static str,
    observed: &'static str,
    assigned_node: Option<String>,
    revision: u64,
    runtime_generation: u64,
    fence_token: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::ConnectionParkingConfig::is_default"
    )]
    connection_parking: crate::ConnectionParkingConfig,
}

impl IngressRouteResponse {
    const fn desired_label(state: crate::DesiredState) -> &'static str {
        match state {
            crate::DesiredState::Running => "running",
            crate::DesiredState::Paused => "paused",
            crate::DesiredState::Stopped => "stopped",
        }
    }

    const fn observed_label(state: SandboxStateWire) -> &'static str {
        match state {
            SandboxStateWire::Creating => "creating",
            SandboxStateWire::Dormant => "dormant",
            SandboxStateWire::Running => "running",
            SandboxStateWire::Paused => "paused",
            SandboxStateWire::Stopping => "stopping",
            SandboxStateWire::Stopped => "stopped",
            SandboxStateWire::Failed => "failed",
        }
    }

    fn from_persisted(sb: &crate::PersistedSandbox) -> Self {
        Self {
            tenant: sb.tenant.clone(),
            sandbox: sb.sandbox.clone(),
            pool: sb.pool_id().to_owned(),
            desired: Self::desired_label(sb.desired),
            observed: Self::observed_label(sb.observed),
            assigned_node: sb.assigned_node.clone(),
            revision: sb.revision,
            runtime_generation: sb.runtime_generation,
            fence_token: sb.fence_token,
            connection_parking: sb.policy.connection_parking.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct PreviewUrlRequest {
    #[serde(default)]
    tenant: Option<String>,
    sandbox: String,
    port: u16,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Serialize)]
struct PreviewUrlResponse {
    url: String,
    host: String,
    pool: String,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    expires_at_unix_s: u64,
}

#[derive(Serialize)]
struct WirePreviewClaims<'a> {
    tenant: &'a str,
    sandbox: &'a str,
    port: u16,
    pool: &'a str,
    scope: &'a str,
    exp_unix_s: u64,
}

fn sign_wire_preview_token(secret: &str, claims: &WirePreviewClaims<'_>) -> Result<String, String> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let json = serde_json::to_vec(claims).map_err(|err| err.to_string())?;
    let mut b64 = String::with_capacity(json.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < json.len() {
        let b0 = json[i];
        let b1 = json.get(i + 1).copied().unwrap_or(0);
        let b2 = json.get(i + 2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        b64.push(char::from(B64[((triple >> 18) & 0x3F) as usize]));
        b64.push(char::from(B64[((triple >> 12) & 0x3F) as usize]));
        if i + 1 < json.len() {
            b64.push(char::from(B64[((triple >> 6) & 0x3F) as usize]));
        }
        if i + 2 < json.len() {
            b64.push(char::from(B64[(triple & 0x3F) as usize]));
        }
        i += 3;
    }
    let signing_input = format!("v1.{b64}");
    let key = openssl::pkey::PKey::hmac(secret.as_bytes()).map_err(|err| err.to_string())?;
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &key)
        .map_err(|err| err.to_string())?;
    signer
        .update(signing_input.as_bytes())
        .map_err(|err| err.to_string())?;
    let mac = signer.sign_to_vec().map_err(|err| err.to_string())?;
    let mut sig = String::with_capacity(mac.len() * 2);
    for byte in mac {
        sig.push(char::from(HEX[(byte >> 4) as usize]));
        sig.push(char::from(HEX[(byte & 0x0F) as usize]));
    }
    Ok(format!("{signing_input}.{sig}"))
}

fn build_preview_url_response(
    config: &ServerConfig,
    sandbox: &crate::PersistedSandbox,
    req: &PreviewUrlRequest,
) -> HttpResponse {
    if req.port == 0 {
        return HttpResponse::error(400, "preview port must be > 0");
    }
    let pool = sandbox.pool_id();
    let domain = config.preview_domain.trim().trim_start_matches('.');
    let host = if pool == crate::DEFAULT_POOL_ID {
        format!("{}-{}.{domain}", req.port, sandbox.sandbox)
    } else {
        format!("{}-{}.{pool}.{domain}", req.port, sandbox.sandbox)
    };
    let scheme = req
        .scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| matches!(*s, "http" | "https" | "ws" | "wss"))
        .unwrap_or("https");
    let raw_path = req
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let norm_path = if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("/{raw_path}")
    };
    let ttl_secs = req.ttl_secs.unwrap_or(3600).clamp(10, 86_400);
    let expires_at_unix_s = (unix_now_ms() / 1_000).saturating_add(ttl_secs);

    let token = match config.preview_signing_secret.as_deref() {
        Some(secret) => match sign_wire_preview_token(
            secret,
            &WirePreviewClaims {
                tenant: &sandbox.tenant,
                sandbox: &sandbox.sandbox,
                port: req.port,
                pool,
                scope: "preview",
                exp_unix_s: expires_at_unix_s,
            },
        ) {
            Ok(tok) => Some(tok),
            Err(err) => {
                return HttpResponse::error(500, format!("failed to sign preview token: {err}"));
            }
        },
        None => None,
    };
    let url = match token.as_deref() {
        Some(tok) => {
            let sep = if norm_path.contains('?') { '&' } else { '?' };
            format!("{scheme}://{host}{norm_path}{sep}mabox_token={tok}")
        }
        None => format!("{scheme}://{host}{norm_path}"),
    };
    HttpResponse::json(
        200,
        PreviewUrlResponse {
            url,
            host,
            pool: pool.to_owned(),
            port: req.port,
            token,
            expires_at_unix_s,
        },
    )
}

#[derive(Debug, Deserialize)]
struct AutopauseDueRequest {
    now_unix_ms: u64,
}

#[derive(Debug, Deserialize)]
struct PruneRequest {
    #[serde(default)]
    audit_before_unix_ms: Option<u64>,
    #[serde(default)]
    ops_before_unix_ms: Option<u64>,
    #[serde(default)]
    max_rows: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct AuditEventRequest {
    #[serde(default)]
    tenant: Option<String>,
    sandbox: String,
    action: String,
    actor: String,
    at_unix_ms: u64,
    operation_id: Option<String>,
    #[serde(default)]
    details: Value,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum DatabaseSchema {
    #[default]
    Jsonb,
    Normalized,
    Lsm,
    Sqlite,
}

impl DatabaseSchema {
    fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Jsonb);
        };
        if value.eq_ignore_ascii_case("jsonb") {
            Ok(Self::Jsonb)
        } else if value.eq_ignore_ascii_case("normalized") {
            Ok(Self::Normalized)
        } else if value.eq_ignore_ascii_case("lsm") || value.eq_ignore_ascii_case("rocksdb") {
            Ok(Self::Lsm)
        } else if value.eq_ignore_ascii_case("sqlite") || value.eq_ignore_ascii_case("sqlite3") {
            Ok(Self::Sqlite)
        } else {
            Err(format!(
                "unsupported MABOX_DATABASE_SCHEMA={value}; use jsonb, normalized, sqlite, or lsm"
            ))
        }
    }
}

type OperationLookupResult = Result<OperationLookup, ControlError>;

#[derive(Default)]
struct LocalCheckpointCleanupHub {
    queues: LockFreeMap<String, Arc<std::sync::Mutex<Vec<crate::NodeCheckpointDeleteDispatch>>>>,
}

impl LocalCheckpointCleanupHub {
    fn enqueue(&self, node_id: &str, dispatch: crate::NodeCheckpointDeleteDispatch) {
        let guard = self.queues.pin();
        let queue = guard
            .get_or_insert_with(node_id.to_owned(), || {
                Arc::new(std::sync::Mutex::new(Vec::new()))
            })
            .clone();
        if let Ok(mut items) = queue.lock()
            && !items.iter().any(|existing| {
                existing.tenant == dispatch.tenant
                    && existing.source_sandbox == dispatch.source_sandbox
                    && existing.checkpoint_id == dispatch.checkpoint_id
            })
        {
            items.push(dispatch);
        }
    }

    fn drain_for_node(&self, node_id: &str) -> Vec<crate::NodeCheckpointDeleteDispatch> {
        let guard = self.queues.pin();
        let Some(queue) = guard.get(node_id) else {
            return Vec::new();
        };
        queue
            .lock()
            .map_or_else(|_| Vec::new(), |mut items| std::mem::take(&mut *items))
    }
}

struct ServerRuntime {
    heartbeat_cache: LockFreeMap<String, (u64, NodeHeartbeatMetrics)>,
    node_notifiers: LockFreeMap<String, Arc<Notify>>,
    op_notifiers: LockFreeMap<String, Arc<Notify>>,
    template_notifiers: LockFreeMap<(String, String), Arc<Notify>>,
    checkpoint_notifiers: LockFreeMap<(String, String, String), Arc<Notify>>,
    edges: LockFreeMap<String, PersistedEdge>,
    autoscaler_inflight: tokio::sync::Mutex<()>,
    services_reconcile_lock: tokio::sync::Mutex<()>,
    rate_limiter: TenantRateLimiter,
    /// Authoritative packed lock-free graceful-drain barrier
    /// (`mabox_core::fsm::tunnel::DrainBarrierFsm`).
    drain_barrier: AtomicU64,
    in_flight_zero: Notify,
    exec_streams: LiveExecStreamHub,
    exec_signals: ExecSignalHub,
    data_rpcs: DataRpcHub,
    in_flight_affinity: crate::InFlightAffinityHub,
    template_heat: crate::TemplateHeatTracker,
    artifact_prewarms: crate::ArtifactPrewarmHub,
    local_checkpoint_cleanups: LocalCheckpointCleanupHub,
    prewarm_notify: Arc<Notify>,
    route_cache: SandboxRouteCache,
    direct_execs: DirectExecHub,
    direct_exec_rpc_to_op: LockFreeMap<String, String>,
    local_nodes: LockFreeMap<String, (Instant, bool)>,
    db_work_dirty: LockFreeMap<String, Arc<AtomicBool>>,
    global_db_work_epoch: AtomicU64,
    node_db_work_epoch: LockFreeMap<String, Arc<AtomicU64>>,
    last_db_poll_at: LockFreeMap<String, Instant>,
    direct_activity: LockFreeMap<String, Arc<std::sync::Mutex<HashSet<String>>>>,
    services: crate::ServiceRegistryHub,
    restore_outcomes: LockFreeMap<(String, String), crate::RestoreOutcome>,
    cache_nodes_cache: LockFreeMap<(String, Option<String>), Vec<crate::CacheNodeInfo>>,
    metrics: Arc<ControlMetrics>,
}

impl Default for ServerRuntime {
    fn default() -> Self {
        Self {
            heartbeat_cache: LockFreeMap::new(),
            node_notifiers: LockFreeMap::new(),
            op_notifiers: LockFreeMap::new(),
            template_notifiers: LockFreeMap::new(),
            checkpoint_notifiers: LockFreeMap::new(),
            edges: LockFreeMap::new(),
            autoscaler_inflight: tokio::sync::Mutex::new(()),
            services_reconcile_lock: tokio::sync::Mutex::new(()),
            rate_limiter: TenantRateLimiter::new(0, None),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            in_flight_zero: Notify::new(),
            exec_streams: LiveExecStreamHub::default(),
            exec_signals: ExecSignalHub::default(),
            data_rpcs: DataRpcHub::default(),
            in_flight_affinity: crate::InFlightAffinityHub::default(),
            template_heat: crate::TemplateHeatTracker::default(),
            artifact_prewarms: crate::ArtifactPrewarmHub::default(),
            local_checkpoint_cleanups: LocalCheckpointCleanupHub::default(),
            prewarm_notify: Arc::new(Notify::new()),
            route_cache: SandboxRouteCache::new(Duration::from_millis(DEFAULT_ROUTE_CACHE_TTL_MS)),
            direct_execs: DirectExecHub::default(),
            direct_exec_rpc_to_op: LockFreeMap::new(),
            local_nodes: LockFreeMap::new(),
            db_work_dirty: LockFreeMap::new(),
            global_db_work_epoch: AtomicU64::new(0),
            node_db_work_epoch: LockFreeMap::new(),
            last_db_poll_at: LockFreeMap::new(),
            direct_activity: LockFreeMap::new(),
            services: crate::ServiceRegistryHub::new(),
            restore_outcomes: LockFreeMap::new(),
            cache_nodes_cache: LockFreeMap::new(),
            metrics: Arc::new(ControlMetrics::new()),
        }
    }
}

struct InFlightGuard {
    runtime: Arc<ServerRuntime>,
}

impl InFlightGuard {
    fn enter(runtime: &Arc<ServerRuntime>) -> Self {
        let _ = runtime.step_drain_barrier(mabox_core::fsm::tunnel::DrainBarrierEvent::Enter);
        Self {
            runtime: Arc::clone(runtime),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let _ = self
            .runtime
            .step_drain_barrier(mabox_core::fsm::tunnel::DrainBarrierEvent::Leave);
    }
}

impl ServerRuntime {
    fn from_config(config: &ServerConfig) -> Self {
        Self {
            rate_limiter: TenantRateLimiter::new(
                config.tenant_rate_limit_rps.unwrap_or(0),
                config.tenant_rate_limit_burst,
            ),
            route_cache: SandboxRouteCache::new(Duration::from_millis(config.route_cache_ttl_ms)),
            ..Self::default()
        }
    }
    fn record_restore_outcome(&self, tenant: &str, sandbox: &str, outcome: crate::RestoreOutcome) {
        self.restore_outcomes
            .pin()
            .insert((tenant.to_owned(), sandbox.to_owned()), outcome);
    }

    fn clear_restore_outcome(&self, tenant: &str, sandbox: &str) {
        self.restore_outcomes
            .pin()
            .remove(&(tenant.to_owned(), sandbox.to_owned()));
    }

    fn restore_outcome_for(&self, tenant: &str, sandbox: &str) -> Option<crate::RestoreOutcome> {
        self.restore_outcomes
            .pin()
            .get(&(tenant.to_owned(), sandbox.to_owned()))
            .cloned()
    }

    fn upsert_edge(&self, edge: PersistedEdge) -> bool {
        let guard = self.edges.pin();
        let topology_changed = guard
            .get(&edge.edge_id)
            .is_none_or(|prev| prev.tunnel_addr != edge.tunnel_addr || prev.pool != edge.pool);
        guard.insert(edge.edge_id.clone(), edge);
        topology_changed
    }

    fn delete_edge(&self, edge_id: &str) -> bool {
        self.edges.pin().remove(edge_id).is_some()
    }

    fn list_healthy_edges(
        &self,
        pool: Option<&str>,
        min_heartbeat_unix_ms: u64,
    ) -> Vec<PersistedEdge> {
        let pool_filter = pool.map(str::trim).filter(|p| !p.is_empty());
        let guard = self.edges.pin();
        let mut out: Vec<PersistedEdge> = guard
            .values()
            .filter(|edge| {
                edge.last_heartbeat_unix_ms >= min_heartbeat_unix_ms
                    && pool_filter.is_none_or(|target| edge.pool == target)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
        out
    }

    fn healthy_edge_tunnel_addrs(&self, pool: &str, now_unix_ms: u64) -> Vec<String> {
        let cutoff = now_unix_ms.saturating_sub(EDGE_HEARTBEAT_TTL_MS);
        collect_unique_tunnel_addrs(&self.list_healthy_edges(Some(pool), cutoff))
    }

    fn notify_all_nodes(&self) {
        self.global_db_work_epoch.fetch_add(1, Ordering::Release);
        let guard = self.node_notifiers.pin();
        for notify in guard.values() {
            notify.notify_waiters();
        }
    }

    fn template_notifier(&self, tenant: &str, template_id: &str) -> Arc<Notify> {
        let key = (tenant.to_owned(), template_id.to_owned());
        let guard = self.template_notifiers.pin();
        if let Some(existing) = guard.get(&key) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(Notify::new());
        match guard.try_insert(key, Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    fn notify_template(&self, tenant: &str, template_id: &str) {
        if let Some(notify) = self
            .template_notifiers
            .pin()
            .get(&(tenant.to_owned(), template_id.to_owned()))
        {
            notify.notify_waiters();
        }
    }

    fn checkpoint_notifier(&self, tenant: &str, sandbox: &str, checkpoint_id: &str) -> Arc<Notify> {
        let key = (
            tenant.to_owned(),
            sandbox.to_owned(),
            checkpoint_id.to_owned(),
        );
        let guard = self.checkpoint_notifiers.pin();
        if let Some(existing) = guard.get(&key) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(Notify::new());
        match guard.try_insert(key, Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    fn notify_checkpoint(&self, tenant: &str, sandbox: &str, checkpoint_id: &str) {
        let key = (
            tenant.to_owned(),
            sandbox.to_owned(),
            checkpoint_id.to_owned(),
        );
        if let Some(notify) = self.checkpoint_notifiers.pin().remove(&key) {
            notify.notify_waiters();
        }
    }

    fn should_persist_heartbeat(
        &self,
        node_id: &str,
        metrics: &NodeHeartbeatMetrics,
        now_unix_ms: u64,
        restarted: bool,
        min_interval_ms: u64,
    ) -> bool {
        // Never suppress a heartbeat carrying fresh Wave 9 data-plane activity
        // updates (either worker-reported or control-plane direct exec activity),
        // because workers atomically drain `dirty_activity` per poll and direct
        // exec activity must be flushed promptly to keep autopause clocks fresh.
        if !metrics.recent_activity_sandboxes.is_empty() || self.has_direct_activity(node_id) {
            return true;
        }
        let guard = self.heartbeat_cache.pin();
        if !restarted
            && min_interval_ms > 0
            && let Some((last_ms, last_metrics)) = guard.get(node_id)
            && last_metrics == metrics
            && now_unix_ms.saturating_sub(*last_ms) < min_interval_ms
        {
            return false;
        }
        true
    }

    fn record_persisted_heartbeat(
        &self,
        node_id: &str,
        metrics: &NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) {
        self.heartbeat_cache
            .pin()
            .insert(node_id.to_owned(), (now_unix_ms, metrics.clone()));
    }

    fn cached_availability_zone(&self, node_id: &str) -> Option<String> {
        self.heartbeat_cache
            .pin()
            .get(node_id)
            .and_then(|(_, metrics)| metrics.availability_zone.clone())
    }

    fn cache_healthy_cache_nodes(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        nodes: &[crate::CacheNodeInfo],
    ) {
        self.cache_nodes_cache.pin().insert(
            (pool.to_owned(), requester_az.map(ToOwned::to_owned)),
            nodes.to_vec(),
        );
    }

    fn cached_cache_nodes(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        exclude_node_id: &str,
    ) -> Vec<crate::CacheNodeInfo> {
        self.cache_nodes_cache
            .pin()
            .get(&(pool.to_owned(), requester_az.map(ToOwned::to_owned)))
            .map_or_default(|nodes| {
                nodes
                    .iter()
                    .filter(|n| n.node_id != exclude_node_id)
                    .cloned()
                    .collect()
            })
    }

    fn invalidate_cache_nodes_cache(&self) {
        self.cache_nodes_cache.pin().clear();
    }

    fn node_notifier(&self, node_id: &str) -> Arc<Notify> {
        let guard = self.node_notifiers.pin();
        if let Some(existing) = guard.get(node_id) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(Notify::new());
        match guard.try_insert(node_id.to_owned(), Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    fn node_db_dirty_flag(&self, node_id: &str) -> Arc<AtomicBool> {
        let guard = self.db_work_dirty.pin();
        if let Some(existing) = guard.get(node_id) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(AtomicBool::new(false));
        match guard.try_insert(node_id.to_owned(), Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    fn node_epoch_slot(&self, node_id: &str) -> Arc<AtomicU64> {
        let guard = self.node_db_work_epoch.pin();
        if let Some(existing) = guard.get(node_id) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(AtomicU64::new(0));
        match guard.try_insert(node_id.to_owned(), Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    fn mark_node_db_work_dirty(&self, node_id: &str) {
        self.node_db_dirty_flag(node_id)
            .store(true, Ordering::Release);
    }

    fn has_db_work_dirty(&self, node_id: &str) -> bool {
        if self.node_db_dirty_flag(node_id).load(Ordering::Acquire) {
            return true;
        }
        let global = self.global_db_work_epoch.load(Ordering::Acquire);
        self.node_epoch_slot(node_id).load(Ordering::Acquire) < global
    }

    fn take_db_work_dirty(&self, node_id: &str) -> bool {
        let was_dirty = self
            .node_db_dirty_flag(node_id)
            .swap(false, Ordering::AcqRel);
        let global = self.global_db_work_epoch.load(Ordering::Acquire);
        let prev_epoch = self.node_epoch_slot(node_id).swap(global, Ordering::AcqRel);
        was_dirty || prev_epoch < global
    }

    fn record_db_poll_completed(&self, node_id: &str) {
        self.last_db_poll_at
            .pin()
            .insert(node_id.to_owned(), Instant::now());
    }

    fn can_skip_pre_sleep_db_poll(&self, node_id: &str, min_interval_ms: u64) -> bool {
        if min_interval_ms == 0 {
            return false;
        }
        let guard = self.last_db_poll_at.pin();
        guard
            .get(node_id)
            .is_some_and(|ts| ts.elapsed() < Duration::from_millis(min_interval_ms))
    }

    fn record_local_node_poll(&self, node_id: &str, supports_direct_exec: bool) {
        self.local_nodes
            .pin()
            .insert(node_id.to_owned(), (Instant::now(), supports_direct_exec));
    }

    fn is_direct_exec_ready(&self, node_id: &str) -> bool {
        let guard = self.local_nodes.pin();
        guard.get(node_id).is_some_and(|(last_poll, supported)| {
            *supported && last_poll.elapsed() <= Duration::from_millis(LOCAL_NODE_POLL_FRESHNESS_MS)
        })
    }

    fn record_direct_activity(&self, node_id: &str, sandbox_id: &str) {
        let slot = {
            let guard = self.direct_activity.pin();
            if let Some(existing) = guard.get(node_id) {
                Arc::clone(existing)
            } else {
                let fresh = Arc::new(std::sync::Mutex::new(HashSet::new()));
                match guard.try_insert(node_id.to_owned(), Arc::clone(&fresh)) {
                    Ok(_) => fresh,
                    Err(occupied) => Arc::clone(occupied.current),
                }
            }
        };
        let mut set = slot.lock().unwrap_or_else(PoisonError::into_inner);
        set.insert(sandbox_id.to_owned());
    }

    fn has_direct_activity(&self, node_id: &str) -> bool {
        let Some(slot) = self.direct_activity.pin().get(node_id).cloned() else {
            return false;
        };
        let set = slot.lock().unwrap_or_else(PoisonError::into_inner);
        !set.is_empty()
    }

    fn peek_direct_activity(&self, node_id: &str) -> Vec<String> {
        let Some(slot) = self.direct_activity.pin().get(node_id).cloned() else {
            return Vec::new();
        };
        let set = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if set.is_empty() {
            return Vec::new();
        }
        set.iter().cloned().collect()
    }

    fn clear_direct_activity(&self, node_id: &str, flushed: &[String]) {
        if flushed.is_empty() {
            return;
        }
        let Some(slot) = self.direct_activity.pin().get(node_id).cloned() else {
            return;
        };
        let mut set = slot.lock().unwrap_or_else(PoisonError::into_inner);
        for sb in flushed {
            set.remove(sb);
        }
    }

    fn notify_node(&self, node_id: &str) {
        self.mark_node_db_work_dirty(node_id);
        if let Some(notify) = self.node_notifiers.pin().get(node_id) {
            notify.notify_waiters();
        }
    }

    /// Wakes a long-polling worker solely for in-memory `data_rpcs` or `exec_signals`
    /// without marking DB dispatches dirty (enabling zero-DB poll wakeups).
    fn notify_node_data_rpc(&self, node_id: &str) {
        if let Some(notify) = self.node_notifiers.pin().get(node_id) {
            notify.notify_waiters();
        }
    }

    /// Completes a queued data RPC and, when it corresponds to a zero-DB direct
    /// exec, updates [`DirectExecHub`] and [`LiveExecStreamHub`] atomically so
    /// long-running follow-ups (`GET /v1/exec/{id}`, `/stream`) stay consistent.
    fn complete_data_rpc(&self, rpc_id: &str, result: DataRpcResultPayload) -> bool {
        if let Some(op_id) = self.direct_exec_rpc_to_op.pin().remove(rpc_id).cloned() {
            match &result {
                DataRpcResultPayload::Exec {
                    stdout,
                    stderr,
                    exit_code,
                    error,
                } => {
                    self.direct_execs.complete(
                        &op_id,
                        stdout.clone(),
                        stderr.clone(),
                        *exit_code,
                        error.clone(),
                    );
                    self.exec_streams.mark_finished(
                        &op_id,
                        stdout,
                        stderr,
                        *exit_code,
                        error.clone(),
                    );
                }
                DataRpcResultPayload::Error { message, .. } => {
                    self.direct_execs.fail(&op_id, message.clone());
                    self.exec_streams
                        .mark_finished(&op_id, &[], &[], None, Some(message.clone()));
                }
                _ => {
                    let msg = "unexpected data RPC result for direct exec".to_owned();
                    self.direct_execs.fail(&op_id, msg.clone());
                    self.exec_streams
                        .mark_finished(&op_id, &[], &[], None, Some(msg));
                }
            }
            self.notify_operation(&op_id);
        }
        self.data_rpcs.complete(rpc_id, result)
    }

    fn op_notifier(&self, operation_id: &str) -> Arc<Notify> {
        let guard = self.op_notifiers.pin();
        if let Some(existing) = guard.get(operation_id) {
            return Arc::clone(existing);
        }
        let fresh = Arc::new(Notify::new());
        match guard.try_insert(operation_id.to_owned(), Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    fn notify_operation(&self, operation_id: &str) {
        let guard = self.op_notifiers.pin();
        if let Some(notify) = guard.remove(operation_id) {
            notify.notify_waiters();
        }
    }

    fn notify_all_operations(&self) {
        let guard = self.op_notifiers.pin();
        let keys: Vec<String> = guard.keys().cloned().collect();
        for key in keys {
            if let Some(notify) = guard.remove(&key) {
                notify.notify_waiters();
            }
        }
    }

    fn drain_snapshot(&self) -> mabox_core::fsm::tunnel::DrainBarrierState {
        mabox_core::fsm::tunnel::DrainBarrierState::from_packed(
            self.drain_barrier.load(Ordering::Acquire),
        )
    }

    fn step_drain_barrier(
        &self,
        event: mabox_core::fsm::tunnel::DrainBarrierEvent,
    ) -> mabox_core::fsm::tunnel::DrainBarrierState {
        let mut raw = self.drain_barrier.load(Ordering::Acquire);
        loop {
            let current = mabox_core::fsm::tunnel::DrainBarrierState::from_packed(raw);
            let (next, effect) =
                mabox_core::fsm::tunnel::DrainBarrierFsm::transition(current, event);
            match self.drain_barrier.compare_exchange_weak(
                raw,
                next.to_packed(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if effect == Some(mabox_core::fsm::tunnel::DrainBarrierEffect::NotifyActiveZero)
                    {
                        self.in_flight_zero.notify_waiters();
                    }
                    return next;
                }
                Err(observed) => raw = observed,
            }
        }
    }

    fn is_draining(&self) -> bool {
        self.drain_snapshot().draining
    }

    fn begin_drain(&self) {
        let _ = self.step_drain_barrier(mabox_core::fsm::tunnel::DrainBarrierEvent::BeginDrain);
        self.notify_all_nodes();
        self.notify_all_operations();
        for notify in self.template_notifiers.pin().values() {
            notify.notify_waiters();
        }
        for notify in self.checkpoint_notifiers.pin().values() {
            notify.notify_waiters();
        }
    }

    fn in_flight(&self) -> u64 {
        self.drain_snapshot().active
    }
}

fn collect_unique_tunnel_addrs(edges: &[PersistedEdge]) -> Vec<String> {
    let mut out = Vec::with_capacity(edges.len());
    for edge in edges {
        let addr = edge.tunnel_addr.trim();
        if !addr.is_empty() && !out.iter().any(|existing| existing == addr) {
            out.push(addr.to_owned());
        }
    }
    out
}

fn env_u64(name: &str) -> Option<u64> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
}

fn env_u32(name: &str) -> Option<u32> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
}

fn env_u8(name: &str) -> Option<u8> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u8>().ok())
}

fn env_bool(name: &str) -> bool {
    env::var(name).is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn env_bool_default(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

const DEFAULT_AUTOSCALER_LEASE_TTL_MS: u64 = 45_000;

#[derive(Clone)]
struct EmbeddedAutoscalerConfig {
    enabled: bool,
    policy: AutoscalerPolicy,
    instance_prefix: String,
    lease_holder: String,
    lease_ttl_ms: u64,
    default_dry_run: bool,
    driver: Option<Arc<dyn CloudWorkerDriver>>,
}

#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
struct ServerConfig {
    api_token: Option<String>,
    require_api_token: bool,
    jwt: Option<JwtConfig>,
    bootstrap_api_keys: Vec<ApiKeyRecord>,
    node_registration_token: Option<String>,
    require_node_registration_token: bool,
    tls: Option<TlsServerOptions>,
    node_require_mtls: bool,
    node_bind_cert_cn: bool,
    cloud_only: bool,
    artifact_rootfs: PathBuf,
    allowed_rootfs_dirs: Vec<PathBuf>,
    max_vcpu: Option<u8>,
    max_memory_mib: Option<u32>,
    max_disk_size_mib: Option<u32>,
    default_disk_size_mib: Option<u32>,
    max_tenant_disk_mib: Option<u64>,
    max_concurrent_builds_per_tenant: Option<u64>,
    max_storage_bytes_per_tenant: Option<u64>,
    max_egress_bytes_per_tenant: Option<u64>,
    egress_quota_window_ms: u64,
    tenant_rate_limit_rps: Option<u32>,
    tenant_rate_limit_burst: Option<u32>,
    max_hard_ttl_ms: Option<u64>,
    default_hard_ttl_ms: Option<u64>,
    default_autopause_idle_ttl_ms: Option<u64>,
    max_sandboxes_per_tenant: Option<u64>,
    heartbeat_write_interval_ms: u64,
    reaper_interval_ms: u64,
    retention_audit_ms: Option<u64>,
    retention_ops_ms: Option<u64>,
    scheduler_strategy: SchedulerStrategy,
    migration_transport: crate::MigrationTransport,
    profiles: ProfileCatalog,
    harnesses: LockFreeHarnessRegistry,
    autoscaler: Option<EmbeddedAutoscalerConfig>,
    preview_domain: String,
    preview_signing_secret: Option<String>,
    release_id: String,
    drain_pre_stop_ms: u64,
    drain_timeout_ms: u64,
    metrics_require_auth: bool,
    console_dir: Option<PathBuf>,
    require_generated_sandbox_id: bool,
    direct_exec_enabled: bool,
    route_cache_ttl_ms: u64,
    node_db_poll_interval_ms: u64,
    cloud_isolation_policy: Option<crate::CloudIsolationPolicy>,
}

#[derive(Serialize)]
struct ProfilesView<'a> {
    profiles: Vec<&'a RuntimeProfile>,
}

#[derive(Clone, Default)]
struct LockFreeHarnessRegistry {
    manifests: Arc<LockFreeMap<String, HarnessManifest>>,
}

impl LockFreeHarnessRegistry {
    fn from_catalog(catalog: &HarnessCatalog) -> Self {
        let registry = Self::default();
        {
            let guard = registry.manifests.pin();
            for manifest in catalog.list() {
                guard.insert(manifest.canonical_ref(), manifest);
            }
        }
        registry
    }

    fn snapshot(&self) -> HarnessCatalog {
        let mut catalog = HarnessCatalog::new();
        let guard = self.manifests.pin();
        for (_, manifest) in &guard {
            let _ = catalog.upsert(manifest.clone());
        }
        catalog
    }

    fn upsert(&self, manifest: HarnessManifest) -> Result<HarnessManifest, ControlError> {
        manifest.validate()?;
        let guard = self.manifests.pin();
        guard.insert(manifest.canonical_ref(), manifest.clone());
        Ok(manifest)
    }

    fn remove(&self, id_or_ref: &str) -> usize {
        let trimmed = id_or_ref.trim();
        let guard = self.manifests.pin();
        if trimmed.contains('@') {
            return usize::from(guard.remove(trimmed).is_some());
        }
        let matching: Vec<String> = guard
            .iter()
            .filter(|(_, manifest)| manifest.id == trimmed)
            .map(|(key, _)| key.clone())
            .collect();
        let mut removed = 0;
        for key in matching {
            if guard.remove(&key).is_some() {
                removed += 1;
            }
        }
        removed
    }

    fn get(&self, id_or_ref: &str) -> Option<HarnessManifest> {
        self.snapshot().get(id_or_ref).cloned()
    }

    fn list(&self) -> Vec<HarnessManifest> {
        self.snapshot().list()
    }

    fn resolve(
        &self,
        harness_ref: &str,
        target_arch: &str,
    ) -> Result<crate::ResolvedHarnessSpec, ControlError> {
        self.snapshot().resolve(harness_ref, target_arch)
    }
}

#[derive(Serialize)]
struct HarnessesView {
    harnesses: Vec<HarnessManifest>,
}

#[derive(Serialize)]
struct HarnessView {
    harness: HarnessManifest,
}

#[derive(Serialize)]
struct HarnessDeleteView {
    removed: usize,
}

fn merge_create_harness(
    top_level: Option<&str>,
    policy: &mut SandboxPolicy,
) -> Result<(), ControlError> {
    let top_norm = top_level.map(str::trim).filter(|s| !s.is_empty());
    let policy_norm = policy
        .harness
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (top_norm, policy_norm) {
        (Some(top), Some(in_policy)) if top != in_policy => Err(ControlError::InvalidSpec(
            format!("conflicting harness reference: {top:?} vs policy.harness {in_policy:?}"),
        )),
        (Some(top), None) => {
            policy.harness = Some(top.to_owned());
            Ok(())
        }
        _ => Ok(()),
    }
}

fn merge_create_pool(
    top_level: Option<String>,
    policy: &mut SandboxPolicy,
) -> Result<(), ControlError> {
    if let Some(pool) = top_level {
        let trimmed = pool.trim();
        if !trimmed.is_empty() {
            let existing = crate::normalize_pool_id(&policy.pool);
            if existing != crate::DEFAULT_POOL_ID && existing != trimmed {
                return Err(ControlError::InvalidSpec(format!(
                    "conflicting worker pool: {trimmed:?} vs policy.pool {existing:?}"
                )));
            }
            trimmed.clone_into(&mut policy.pool);
        }
    }
    Ok(())
}

fn merge_create_profile(
    top_level: Option<String>,
    policy: &mut SandboxPolicy,
) -> Result<(), ControlError> {
    match (top_level, policy.profile.as_deref()) {
        (Some(top), Some(in_policy)) if top != in_policy => Err(ControlError::InvalidSpec(
            format!("conflicting runtime profile: {top:?} vs policy.profile {in_policy:?}"),
        )),
        (Some(top), None) => {
            policy.profile = Some(top);
            Ok(())
        }
        _ => Ok(()),
    }
}

impl ServerConfig {
    fn from_mode(cloud_only: bool, artifact_rootfs: Option<PathBuf>) -> Self {
        Self {
            api_token: env::var("MABOX_CONTROL_API_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            require_api_token: false,
            jwt: None,
            bootstrap_api_keys: Vec::new(),
            node_registration_token: env::var("MABOX_NODE_REGISTRATION_TOKEN")
                .ok()
                .filter(|value| !value.is_empty()),
            require_node_registration_token: false,
            tls: None,
            node_require_mtls: false,
            node_bind_cert_cn: false,
            cloud_only,
            artifact_rootfs: artifact_rootfs
                .or_else(|| env::var_os("MABOX_ARTIFACT_ROOTFS").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/rootfs.ext4")),
            allowed_rootfs_dirs: Vec::new(),
            max_vcpu: None,
            max_memory_mib: None,
            max_disk_size_mib: None,
            default_disk_size_mib: None,
            max_tenant_disk_mib: None,
            max_concurrent_builds_per_tenant: None,
            max_storage_bytes_per_tenant: None,
            max_egress_bytes_per_tenant: None,
            egress_quota_window_ms: DEFAULT_EGRESS_QUOTA_WINDOW_MS,
            tenant_rate_limit_rps: None,
            tenant_rate_limit_burst: None,
            max_hard_ttl_ms: None,
            default_hard_ttl_ms: None,
            default_autopause_idle_ttl_ms: None,
            max_sandboxes_per_tenant: None,
            heartbeat_write_interval_ms: 0,
            reaper_interval_ms: 0,
            retention_audit_ms: None,
            retention_ops_ms: None,
            scheduler_strategy: SchedulerStrategy::LeastLoaded,
            migration_transport: crate::MigrationTransport::from_env(),
            profiles: ProfileCatalog::builtin(),
            harnesses: LockFreeHarnessRegistry::default(),
            autoscaler: None,
            preview_domain: env::var("MABOX_PREVIEW_DOMAIN")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "preview.mabox.local".to_owned()),
            preview_signing_secret: env::var("MABOX_PREVIEW_SIGNING_SECRET")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
            release_id: env::var("MABOX_RELEASE_ID")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned()),
            drain_pre_stop_ms: env_u64("MABOX_CONTROL_DRAIN_PRE_STOP_MS").unwrap_or(0),
            drain_timeout_ms: env_u64("MABOX_CONTROL_DRAIN_TIMEOUT_MS")
                .unwrap_or(DEFAULT_DRAIN_TIMEOUT_MS),
            metrics_require_auth: false,
            console_dir: env::var_os("MABOX_CONSOLE_DIR")
                .map(PathBuf::from)
                .filter(|dir| !dir.as_os_str().is_empty()),
            require_generated_sandbox_id: env_bool("MABOX_REQUIRE_GENERATED_SANDBOX_ID"),
            direct_exec_enabled: env_bool_default("MABOX_CONTROL_DIRECT_EXEC", true),
            route_cache_ttl_ms: env_u64("MABOX_ROUTE_CACHE_TTL_MS")
                .unwrap_or(DEFAULT_ROUTE_CACHE_TTL_MS),
            node_db_poll_interval_ms: env_u64("MABOX_NODE_DB_POLL_INTERVAL_MS")
                .unwrap_or(DEFAULT_NODE_DB_POLL_INTERVAL_MS),
            cloud_isolation_policy: cloud_only.then(crate::CloudIsolationPolicy::default),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_env_cost_controls(&mut self) -> Result<(), ControlError> {
        if self.cloud_only
            || env::var("MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES").is_ok_and(|v| !v.trim().is_empty())
        {
            self.cloud_isolation_policy =
                Some(crate::CloudIsolationPolicy::from_env().map_err(ControlError::InvalidSpec)?);
        }
        self.allowed_rootfs_dirs = crate::parse_allowed_rootfs_dirs(
            env::var("MABOX_ALLOWED_ROOTFS_DIRS").ok().as_deref(),
        )?;
        self.max_vcpu = env_u8("MABOX_MAX_VCPU").filter(|&v| v > 0);
        self.max_memory_mib = env_u32("MABOX_MAX_MEMORY_MIB").filter(|&v| v > 0);
        self.max_disk_size_mib = env_u32("MABOX_MAX_DISK_SIZE_MIB").filter(|&v| v > 0);
        self.default_disk_size_mib = env_u32("MABOX_DEFAULT_DISK_SIZE_MIB").filter(|&v| v > 0);
        self.max_tenant_disk_mib = env_u64("MABOX_MAX_TENANT_DISK_MIB").filter(|&v| v > 0);
        self.max_concurrent_builds_per_tenant =
            env_u64("MABOX_MAX_CONCURRENT_BUILDS_PER_TENANT").filter(|&v| v > 0);
        self.max_storage_bytes_per_tenant =
            env_u64("MABOX_MAX_STORAGE_BYTES_PER_TENANT").filter(|&v| v > 0);
        self.max_egress_bytes_per_tenant =
            env_u64("MABOX_MAX_EGRESS_BYTES_PER_TENANT").filter(|&v| v > 0);
        self.egress_quota_window_ms = env_u64("MABOX_EGRESS_QUOTA_WINDOW_MS")
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_EGRESS_QUOTA_WINDOW_MS);
        self.tenant_rate_limit_rps = env_u32("MABOX_TENANT_RATE_LIMIT_RPS").filter(|&v| v > 0);
        self.tenant_rate_limit_burst = env_u32("MABOX_TENANT_RATE_LIMIT_BURST").filter(|&v| v > 0);
        self.max_hard_ttl_ms = env_u64("MABOX_MAX_HARD_TTL_MS").filter(|&v| v > 0);
        self.default_hard_ttl_ms = env_u64("MABOX_DEFAULT_HARD_TTL_MS").filter(|&v| v > 0);
        self.default_autopause_idle_ttl_ms =
            env_u64("MABOX_DEFAULT_AUTOPAUSE_IDLE_TTL_MS").filter(|&v| v > 0);
        self.max_sandboxes_per_tenant =
            env_u64("MABOX_MAX_SANDBOXES_PER_TENANT").filter(|&v| v > 0);
        if env_bool("MABOX_REQUIRE_AUTH") {
            self.require_api_token = true;
        }
        self.metrics_require_auth = env_bool("MABOX_METRICS_REQUIRE_AUTH");
        self.jwt = env::var("MABOX_JWT_SECRET")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(|secret| JwtConfig {
                secret,
                issuer: env::var("MABOX_JWT_ISSUER")
                    .ok()
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty()),
                audience: env::var("MABOX_JWT_AUDIENCE")
                    .ok()
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty()),
            });
        if let Some(raw_keys) = env::var("MABOX_API_KEYS_JSON")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            self.bootstrap_api_keys = parse_bootstrap_api_keys(&raw_keys)?;
        }
        self.tls = TlsServerOptions::from_env().map_err(ControlError::InvalidSpec)?;
        self.node_require_mtls = env_bool("MABOX_NODE_REQUIRE_MTLS");
        self.node_bind_cert_cn = env_bool("MABOX_NODE_BIND_CERT_CN");
        if self.node_require_mtls
            && self
                .tls
                .as_ref()
                .and_then(|t| t.client_ca_file.as_ref())
                .is_none()
        {
            return Err(ControlError::InvalidSpec(
                "MABOX_NODE_REQUIRE_MTLS requires MABOX_TLS_CLIENT_CA_FILE".to_owned(),
            ));
        }
        self.heartbeat_write_interval_ms = env_u64("MABOX_HEARTBEAT_WRITE_INTERVAL_MS")
            .unwrap_or(DEFAULT_HEARTBEAT_WRITE_INTERVAL_MS);
        self.reaper_interval_ms =
            env_u64("MABOX_REAPER_INTERVAL_MS").unwrap_or(DEFAULT_REAPER_INTERVAL_MS);
        self.retention_audit_ms = env_u64("MABOX_RETENTION_AUDIT_MS").filter(|&v| v > 0);
        self.retention_ops_ms = env_u64("MABOX_RETENTION_OPS_MS").filter(|&v| v > 0);
        self.drain_pre_stop_ms =
            env_u64("MABOX_CONTROL_DRAIN_PRE_STOP_MS").unwrap_or(DEFAULT_DRAIN_PRE_STOP_MS);
        self.drain_timeout_ms =
            env_u64("MABOX_CONTROL_DRAIN_TIMEOUT_MS").unwrap_or(DEFAULT_DRAIN_TIMEOUT_MS);
        if env_bool("MABOX_REQUIRE_GENERATED_SANDBOX_ID") {
            self.require_generated_sandbox_id = true;
        }
        self.direct_exec_enabled = env_bool_default("MABOX_CONTROL_DIRECT_EXEC", true);
        self.route_cache_ttl_ms =
            env_u64("MABOX_ROUTE_CACHE_TTL_MS").unwrap_or(DEFAULT_ROUTE_CACHE_TTL_MS);
        self.node_db_poll_interval_ms =
            env_u64("MABOX_NODE_DB_POLL_INTERVAL_MS").unwrap_or(DEFAULT_NODE_DB_POLL_INTERVAL_MS);
        let strategy_raw = env::var("MABOX_SCHEDULER_STRATEGY").ok();
        self.scheduler_strategy =
            SchedulerStrategy::parse(strategy_raw.as_deref()).map_err(ControlError::InvalidSpec)?;
        self.migration_transport = crate::MigrationTransport::from_env();
        self.profiles = ProfileCatalog::from_env()?;
        self.harnesses = LockFreeHarnessRegistry::from_catalog(&HarnessCatalog::from_env()?);
        let autoscaler_enabled = env::var("MABOX_AUTOSCALER_ENABLED").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        if autoscaler_enabled {
            let resolved = worker_driver_from_env(None).map_err(ControlError::InvalidSpec)?;
            let policy = AutoscalerPolicy::from_env(&resolved.hint_machine_type);
            let default_dry_run = env::var("MABOX_AUTOSCALER_DRY_RUN").is_ok_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            });
            let lease_ttl_ms =
                env_u64("MABOX_AUTOSCALER_LEASE_TTL_MS").unwrap_or(DEFAULT_AUTOSCALER_LEASE_TTL_MS);
            let host = env::var("K_REVISION")
                .or_else(|_| env::var("HOSTNAME"))
                .unwrap_or_else(|_| "control".to_owned());
            let lease_holder = format!("{host}-pid{}", std::process::id());
            self.autoscaler = Some(EmbeddedAutoscalerConfig {
                enabled: true,
                policy,
                instance_prefix: resolved.instance_prefix,
                lease_holder,
                lease_ttl_ms,
                default_dry_run,
                driver: resolved.driver,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn apply_defaults_and_validate_create(
        &self,
        spec: &mut NodeSpec,
        policy: &mut SandboxPolicy,
        autopause_explicitly_disabled: bool,
    ) -> Result<(), ControlError> {
        let active_profile = if let Some(profile_name) = policy.profile.as_deref() {
            let profile = self.profiles.get(profile_name).ok_or_else(|| {
                ControlError::InvalidSpec(format!("unknown runtime profile: {profile_name}"))
            })?;
            Some(profile)
        } else {
            None
        };
        if let Some(profile) = active_profile {
            if spec.image_ref.trim().is_empty()
                && let Some(rootfs) = &profile.rootfs_ref
            {
                spec.image_ref.clone_from(rootfs);
            }
            if spec.hard_ttl_ms.is_none()
                && let Some(default_hard_ttl_ms) = profile.default_hard_ttl_ms
            {
                spec.hard_ttl_ms = Some(default_hard_ttl_ms);
            }
            if !policy.ephemeral && profile.default_ephemeral {
                policy.ephemeral = true;
            }
            if !policy.autopause.enabled
                && !autopause_explicitly_disabled
                && let Some(default_idle_ms) = profile.default_autopause_idle_ttl_ms
            {
                policy.autopause.enabled = true;
                policy.autopause.idle_ttl_ms = default_idle_ms;
            }
            if policy.network == NetworkPolicy::default()
                && let Some(default_egress) = profile.default_network_egress
            {
                policy.network.default_egress = default_egress;
            }
        }
        if policy.ephemeral {
            policy.checkpoint_durability = CheckpointDurability::LocalOnly;
            if policy.disruption == crate::DisruptionPolicy::default() {
                policy.disruption = crate::DisruptionPolicy::DestroyOnShutdown;
            }
        }
        if self.cloud_only {
            let default_rootfs = self.artifact_rootfs.to_string_lossy();
            let profile_rootfs = active_profile.and_then(|p| p.rootfs_ref.as_deref());
            let allowed_template_cas = policy.template.is_some()
                && spec.image_ref.strip_prefix("cas://").is_some_and(|hex| {
                    let hex = hex.strip_prefix("sha256:").unwrap_or(hex);
                    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                });
            let allowed_rootfs_dir =
                crate::is_path_in_allowed_rootfs_dirs(&spec.image_ref, &self.allowed_rootfs_dirs);
            let effective_isolation = policy.effective_isolation_requirement();
            let oci_class_requested = matches!(
                effective_isolation.min_class,
                mabox_core::IsolationClass::Isolate
                    | mabox_core::IsolationClass::Container
                    | mabox_core::IsolationClass::UserKernel
            );
            let oci_class_permitted = self.cloud_isolation_policy.as_ref().is_none_or(|cp| {
                cp.allowed_classes.iter().any(|&cls| {
                    matches!(
                        cls,
                        mabox_core::IsolationClass::Isolate
                            | mabox_core::IsolationClass::Container
                            | mabox_core::IsolationClass::UserKernel
                    ) && cls >= effective_isolation.min_class
                        && effective_isolation.max_class.is_none_or(|max| cls <= max)
                })
            });
            let allowed_remote_oci = oci_class_requested
                && oci_class_permitted
                && crate::is_valid_cloud_remote_oci_image_ref(&spec.image_ref);
            let allowed = spec.image_ref == default_rootfs
                || profile_rootfs.is_some_and(|allowed_rootfs| spec.image_ref == allowed_rootfs)
                || allowed_template_cas
                || allowed_rootfs_dir
                || allowed_remote_oci;
            if !allowed {
                return Err(ControlError::InvalidSpec(format!(
                    "cloud profile only accepts the controlled artifact rootfs {default_rootfs}, an allowlisted rootfs directory, a Ready template CAS rootfs, or a public remote OCI image ref for Isolate/Container/UserKernel workloads"
                )));
            }
        }
        if spec.hard_ttl_ms.is_none()
            && let Some(default_hard_ttl_ms) = self.default_hard_ttl_ms
        {
            spec.hard_ttl_ms = Some(default_hard_ttl_ms);
        }
        if !policy.autopause.enabled
            && !autopause_explicitly_disabled
            && !policy.ephemeral
            && let Some(default_idle_ms) = self.default_autopause_idle_ttl_ms
        {
            policy.autopause.enabled = true;
            policy.autopause.idle_ttl_ms = default_idle_ms;
        }
        if let Some(profile) = active_profile {
            if let Some(max_vcpu) = profile.max_vcpu_count
                && spec.vcpu_count > max_vcpu
            {
                return Err(ControlError::InvalidSpec(format!(
                    "requested vcpu_count {} exceeds profile {} ceiling {max_vcpu}",
                    spec.vcpu_count, profile.name
                )));
            }
            if let Some(max_mem) = profile.max_memory_mib
                && spec.memory_mib > max_mem
            {
                return Err(ControlError::InvalidSpec(format!(
                    "requested memory_mib {} exceeds profile {} ceiling {max_mem}",
                    spec.memory_mib, profile.name
                )));
            }
        }
        if let Some(max_vcpu) = self.max_vcpu
            && spec.vcpu_count > max_vcpu
        {
            return Err(ControlError::InvalidSpec(format!(
                "requested vcpu_count {} exceeds configured ceiling {max_vcpu}",
                spec.vcpu_count
            )));
        }
        if let Some(max_mem) = self.max_memory_mib
            && spec.memory_mib > max_mem
        {
            return Err(ControlError::InvalidSpec(format!(
                "requested memory_mib {} exceeds configured ceiling {max_mem}",
                spec.memory_mib
            )));
        }
        if let Some(max_ttl) = self.max_hard_ttl_ms {
            match spec.hard_ttl_ms {
                Some(ttl) if ttl > max_ttl => {
                    return Err(ControlError::InvalidSpec(format!(
                        "requested hard_ttl_ms {ttl} exceeds configured ceiling {max_ttl}"
                    )));
                }
                None => {
                    return Err(ControlError::InvalidSpec(format!(
                        "hard_ttl_ms is required when MABOX_MAX_HARD_TTL_MS ({max_ttl}) is configured"
                    )));
                }
                Some(_) => {}
            }
        }
        let mut effective_disk_mib = match (spec.disk_size_mib, policy.disk_size_mib) {
            (Some(a), Some(b)) if a != b => {
                return Err(ControlError::InvalidSpec(format!(
                    "conflicting disk_size_mib: spec={a} vs policy={b}"
                )));
            }
            (Some(v), _) | (_, Some(v)) => Some(v),
            (None, None) => None,
        };
        if effective_disk_mib.is_none()
            && let Some(profile) = active_profile
            && let Some(default_disk) = profile.default_disk_size_mib
        {
            effective_disk_mib = Some(default_disk);
        }
        if effective_disk_mib.is_none()
            && let Some(default_disk) = self.default_disk_size_mib
        {
            effective_disk_mib = Some(default_disk);
        }
        if let Some(disk_mib) = effective_disk_mib {
            validate_disk_size_mib(disk_mib)?;
            if let Some(profile) = active_profile
                && let Some(max_disk) = profile.max_disk_size_mib
                && disk_mib > max_disk
            {
                return Err(ControlError::InvalidSpec(format!(
                    "requested disk_size_mib {disk_mib} exceeds profile {} ceiling {max_disk}",
                    profile.name
                )));
            }
            if let Some(max_disk) = self.max_disk_size_mib
                && disk_mib > max_disk
            {
                return Err(ControlError::InvalidSpec(format!(
                    "requested disk_size_mib {disk_mib} exceeds configured ceiling {max_disk}"
                )));
            }
        }
        spec.disk_size_mib = effective_disk_mib;
        policy.disk_size_mib = effective_disk_mib;
        self.resolve_policy_harness(policy)?;
        policy.ensure_secret_placeholders();
        Ok(())
    }

    fn resolve_policy_harness(&self, policy: &mut SandboxPolicy) -> Result<(), ControlError> {
        let Some(raw_ref) = policy
            .harness
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            if let Some(resolved) = &policy.resolved_harness {
                resolved.validate()?;
                resolved.apply_env_defaults(&mut policy.template_env);
            }
            return Ok(());
        };
        let resolved = match policy.resolved_harness.as_ref() {
            Some(existing) if existing.harness_ref == raw_ref => {
                existing.validate()?;
                existing.clone()
            }
            _ => self.harnesses.resolve(&raw_ref, default_harness_arch())?,
        };
        policy.harness = Some(resolved.harness_ref.clone());
        resolved.apply_env_defaults(&mut policy.template_env);
        policy.resolved_harness = Some(resolved);
        Ok(())
    }

    fn check_tenant_quota(&self, tenant: &str, active_count: u64) -> Result<(), ControlError> {
        if let Some(limit) = self.max_sandboxes_per_tenant
            && active_count >= limit
        {
            return Err(ControlError::InvalidSpec(format!(
                "tenant {tenant} reached active sandbox quota ({limit})"
            )));
        }
        Ok(())
    }

    fn check_tenant_disk_quota(
        &self,
        tenant: &str,
        allocated_mib: u64,
        requested_mib: u64,
    ) -> Result<(), ControlError> {
        if let Some(limit) = self.max_tenant_disk_mib {
            let projected = allocated_mib.saturating_add(requested_mib);
            if projected > limit {
                return Err(ControlError::InvalidSpec(format!(
                    "tenant {tenant} disk quota exceeded: allocated {allocated_mib} MiB + requested {requested_mib} MiB exceeds limit {limit} MiB"
                )));
            }
        }
        Ok(())
    }

    fn node_token_valid(&self, token: Option<&str>) -> bool {
        if self.require_node_registration_token {
            return self
                .node_registration_token
                .as_deref()
                .is_some_and(|expected| {
                    token.is_some_and(|provided| {
                        constant_time_eq(provided.as_bytes(), expected.as_bytes())
                    })
                });
        }
        match self.node_registration_token.as_deref() {
            Some(expected) => token
                .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes())),
            None => true,
        }
    }

    fn node_auth_valid(
        &self,
        token: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
        claimed_node_id: Option<&str>,
    ) -> Result<(), (u16, String)> {
        if self.node_require_mtls && peer_tls.is_none() {
            return Err((
                401,
                "mutual TLS client certificate is required for worker endpoints".to_owned(),
            ));
        }
        if let Some(peer) = peer_tls {
            if self.node_bind_cert_cn
                && let Some(node_id) = claimed_node_id
                && !peer.matches_node_id(node_id)
            {
                return Err((
                    403,
                    format!(
                        "mTLS client certificate ({}) is not authorized to act as node {node_id:?}",
                        peer.subject_label()
                    ),
                ));
            }
            if let Some(provided) = token
                && let Some(expected) = self.node_registration_token.as_deref()
                && !constant_time_eq(provided.as_bytes(), expected.as_bytes())
            {
                return Err((401, "invalid node registration token".to_owned()));
            }
            return Ok(());
        }
        if self.node_token_valid(token) {
            Ok(())
        } else {
            Err((401, "invalid node registration token".to_owned()))
        }
    }

    fn api_token_valid(&self, authorization: Option<&str>) -> bool {
        let Some(expected) = self.api_token.as_deref() else {
            return false;
        };
        authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()))
    }

    const fn quota_limits(&self) -> TenantQuotaLimits {
        TenantQuotaLimits {
            max_sandboxes: self.max_sandboxes_per_tenant,
            max_disk_mib: self.max_tenant_disk_mib,
            max_concurrent_builds: self.max_concurrent_builds_per_tenant,
            max_storage_bytes: self.max_storage_bytes_per_tenant,
            max_egress_bytes: self.max_egress_bytes_per_tenant,
            egress_window_ms: self.egress_quota_window_ms,
            rate_limit_rps: self.tenant_rate_limit_rps,
            rate_limit_burst: self.tenant_rate_limit_burst,
        }
    }
}

/// Zero-JSON typed poll request used by embedded in-process workers
/// (`DirectControlTransport` in `mabox dev`).
#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct TypedNodePoll {
    pub node_id: String,
    pub capacity_cpu: u32,
    pub capacity_memory_mib: u64,
    pub now_unix_ms: u64,
    pub restarted: bool,
    pub wait_ms: Option<u64>,
    pub physical_cpu: u32,
    pub physical_memory_mib: u64,
    pub host_memory_used_pct: u8,
    pub host_cpu_used_pct: u8,
    pub preempting: bool,
    pub pool: String,
    pub availability_zone: Option<String>,
    pub role: crate::NodeRole,
    pub active_ingress_sandboxes: Vec<String>,
    pub recent_activity_sandboxes: Vec<String>,
    pub cached_artifacts: Vec<String>,
    pub peer_advertise_addr: Option<String>,
    pub mesh_advertise_addr: Option<String>,
    pub release_id: String,
    pub agent_version: String,
    pub supported_compat_classes: Vec<String>,
    pub reattach_capable: bool,
    pub isolation_classes: Vec<crate::IsolationClass>,
    pub capabilities: Vec<crate::RuntimeCapability>,
    pub capacity_cpu_millicores: u64,
    pub capacity_gpus: u32,
    pub gpu_model: Option<String>,
    pub gpu_vram_mib: u32,
    pub cuda_driver_version: Option<String>,
    pub gpu_arch: Option<String>,
    pub cuda_checkpoint_available: bool,
    pub trusted_tenant_scope: Option<String>,
    pub host_zram: Option<crate::HostZramStatus>,
    pub reattach_mode: Option<String>,
    pub reattached_sandboxes: Vec<crate::ReattachedSandbox>,
    pub preserved_sandboxes: Vec<String>,
    pub supports_direct_exec: bool,
}

/// Shared lock-free native HTTP control-plane server.
///
/// Uses dependency inversion ([`ControlRepository`]) so external HTTP routes,
/// schemas, background reapers, long-polling notifiers, and [`crate::ControlPlane`]
/// state-machine semantics remain 100% identical regardless of whether the
/// backing database is cloud PostgreSQL, embedded SQLite, embedded LSM, or a
/// custom store.
#[derive(Clone)]
pub struct ControlServer {
    repo: Arc<dyn ControlRepository>,
    tenant_store: Arc<dyn TenantStore>,
    audit_store: Arc<dyn AuditStore>,
    config: ServerConfig,
    runtime: Arc<ServerRuntime>,
}

impl fmt::Debug for ControlServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlServer")
            .field("backend", &self.repo)
            .field("tenant_store", &self.tenant_store)
            .field("audit_store", &self.audit_store)
            .field(
                "api_token",
                &self.config.api_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("require_api_token", &self.config.require_api_token)
            .field(
                "node_registration_token",
                &self
                    .config
                    .node_registration_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "require_node_registration_token",
                &self.config.require_node_registration_token,
            )
            .field("cloud_only", &self.config.cloud_only)
            .field("artifact_rootfs", &self.config.artifact_rootfs)
            .finish_non_exhaustive()
    }
}

impl ControlServer {
    /// Builds a [`ControlServer`] directly over any [`ControlRepository`]
    /// implementation (SQLite, PostgreSQL, LSM, in-memory, or custom).
    ///
    /// # Errors
    ///
    /// Returns an error if environment cost-control settings are invalid.
    pub fn from_repository(repo: Arc<dyn ControlRepository>) -> Result<Self, String> {
        let mut config = ServerConfig::from_mode(false, None);
        config.api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        config.node_registration_token = env::var("MABOX_NODE_REGISTRATION_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        config
            .apply_env_cost_controls()
            .map_err(|error| error.to_string())?;
        let runtime = Arc::new(ServerRuntime::from_config(&config));
        let tenant_store: Arc<dyn TenantStore> =
            Arc::new(ControlRepoTenantAdapter::new(Arc::clone(&repo)));
        let audit_store: Arc<dyn AuditStore> =
            Arc::new(ControlRepoAuditAdapter::new(Arc::clone(&repo)));
        Ok(Self {
            repo,
            tenant_store,
            audit_store,
            config,
            runtime,
        })
    }

    /// Injects an isolated [`TenantStore`] (e.g. [`PostgresTenantStore`],
    /// [`SqliteTenantStore`], [`DisabledTenantStore`], or a custom external
    /// tenant/identity store), decoupling tenant credentials from the
    /// control-plane orchestration store.
    #[must_use]
    pub fn with_tenant_store(mut self, tenant_store: Arc<dyn TenantStore>) -> Self {
        self.tenant_store = tenant_store;
        self
    }

    /// Injects an isolated [`AuditStore`] (e.g. [`PostgresAuditStore`],
    /// [`SqliteAuditStore`], [`DisabledAuditStore`], or a custom external
    /// audit/metering sink), keeping the control-plane database free of
    /// unbounded audit rows.
    #[must_use]
    pub fn with_audit_store(mut self, audit_store: Arc<dyn AuditStore>) -> Self {
        if audit_store.is_external() {
            self.repo.set_audit_sink(Some(Arc::clone(&audit_store)));
        } else {
            self.repo.set_audit_sink(None);
        }
        self.audit_store = audit_store;
        self
    }

    /// Returns the backend identifier of the configured [`TenantStore`].
    #[must_use]
    pub fn tenant_store_backend_name(&self) -> &'static str {
        self.tenant_store.backend_name()
    }

    /// Returns `true` when the built-in tenant API key store is enabled.
    #[must_use]
    pub fn tenant_store_enabled(&self) -> bool {
        self.tenant_store.is_enabled()
    }

    /// Returns the backend identifier of the configured [`AuditStore`].
    #[must_use]
    pub fn audit_store_backend_name(&self) -> &'static str {
        self.audit_store.backend_name()
    }

    /// Returns `true` when audit/metering event persistence is enabled.
    #[must_use]
    pub fn audit_store_enabled(&self) -> bool {
        self.audit_store.is_enabled()
    }

    /// Returns the name of the injected persistence repository backend
    /// (e.g. `"sqlite"`, `"postgres-normalized"`, `"lsm"`).
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        self.repo.backend_name()
    }

    #[allow(dead_code)]
    fn new(state_path: impl Into<PathBuf>) -> Self {
        let config = ServerConfig::from_mode(false, None);
        let runtime = Arc::new(ServerRuntime::from_config(&config));
        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("file", FileStore::new(state_path))
                .expect("legacy file repository"),
        );
        let tenant_store: Arc<dyn TenantStore> =
            Arc::new(ControlRepoTenantAdapter::new(Arc::clone(&repo)));
        let audit_store: Arc<dyn AuditStore> =
            Arc::new(ControlRepoAuditAdapter::new(Arc::clone(&repo)));
        Self {
            repo,
            tenant_store,
            audit_store,
            config,
            runtime,
        }
    }

    /// Opens an embedded single-node local-dev server backed by [`SqliteStore`]
    /// (WAL + normalized 8-table schema + lock-free `papaya` read tables +
    /// group-commit batching).
    ///
    /// Uses the identical HTTP API, background reaper, long-polling notifiers,
    /// and [`crate::ControlPlane`] state machine as cloud deployments without
    /// requiring PostgreSQL or Kubernetes.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQLite database file cannot be opened or if
    /// environment cost-control settings are invalid.
    pub fn open_local_sqlite(sqlite_path: impl Into<PathBuf>) -> Result<Self, String> {
        let sqlite_path = sqlite_path.into();
        let mut config = ServerConfig::from_mode(false, None);
        config.api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        config.node_registration_token = env::var("MABOX_NODE_REGISTRATION_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        config
            .apply_env_cost_controls()
            .map_err(|error| error.to_string())?;
        Self::build_with_config(
            sqlite_path.clone(),
            Some(sqlite_path),
            None,
            DatabaseSchema::Sqlite,
            false,
            config,
        )
    }

    /// Opens an embedded single-node local-dev server backed by [`LsmStore`].
    ///
    /// Uses the identical HTTP API, background reaper, long-polling notifiers,
    /// and [`crate::ControlPlane`] state machine as cloud deployments without
    /// requiring PostgreSQL or Kubernetes.
    ///
    /// # Errors
    ///
    /// Returns an error if the LSM directory cannot be created/opened or if
    /// environment cost-control settings are invalid.
    pub fn open_local_lsm(lsm_dir: impl Into<PathBuf>) -> Result<Self, String> {
        let lsm_dir = lsm_dir.into();
        let mut config = ServerConfig::from_mode(false, None);
        config.api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        config.node_registration_token = env::var("MABOX_NODE_REGISTRATION_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        config
            .apply_env_cost_controls()
            .map_err(|error| error.to_string())?;
        let state_path = lsm_dir.join("control-state.json");
        Self::build_with_config(
            state_path,
            Some(lsm_dir),
            None,
            DatabaseSchema::Lsm,
            false,
            config,
        )
    }

    /// Dispatches one HTTP request directly against the control server without
    /// network serialization overhead, returning `(status_code, body_bytes)`.
    pub async fn dispatch_json(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let response = self.dispatch_async(method, path, authorization, body).await;
        (response.status, response.body.to_vec())
    }

    /// Returns the lock-free [`Notify`] handle woken whenever new commands or
    /// exec requests are queued for `node_id`.
    #[must_use]
    pub fn node_notifier(&self, node_id: &str) -> Arc<Notify> {
        self.runtime.node_notifier(node_id)
    }

    /// Executes a typed in-process node poll with zero JSON serialization or
    /// HTTP routing overhead, running the exact same repository & long-poll
    /// logic as `POST /v1/node/poll`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the node id is invalid or persistence fails.
    pub async fn poll_node_typed(
        &self,
        req: TypedNodePoll,
    ) -> Result<(Vec<crate::NodeDispatch>, Vec<crate::NodeExecDispatch>), ControlError> {
        let (commands, execs, _builds) = self.poll_node_with_templates_typed(req).await?;
        Ok((commands, execs))
    }

    /// Executes a typed in-process node poll returning pending lifecycle
    /// commands, guest exec dispatches, and claimed template builds.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the node id is invalid or persistence fails.
    pub async fn poll_node_with_templates_typed(
        &self,
        req: TypedNodePoll,
    ) -> Result<
        (
            Vec<crate::NodeDispatch>,
            Vec<crate::NodeExecDispatch>,
            Vec<NodeTemplateBuildDispatch>,
        ),
        ControlError,
    > {
        let out = self.poll_node_all_typed(req).await?;
        Ok((out.commands, out.execs, out.template_builds))
    }

    /// Executes a typed in-process node poll returning pending lifecycle
    /// commands, guest exec dispatches, claimed template builds, and checkpoint
    /// deletions for GC reclaim.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the node id is invalid or persistence fails.
    pub async fn poll_node_all_typed(
        &self,
        req: TypedNodePoll,
    ) -> Result<TypedPollOutcome, ControlError> {
        let poll = NodePollRequest {
            node_id: req.node_id,
            capacity_cpu: req.capacity_cpu,
            capacity_memory_mib: req.capacity_memory_mib,
            now_unix_ms: req.now_unix_ms,
            registration_token: self.config.node_registration_token.clone(),
            restarted: req.restarted,
            wait_ms: req.wait_ms,
            physical_cpu: req.physical_cpu,
            physical_memory_mib: req.physical_memory_mib,
            host_memory_used_pct: req.host_memory_used_pct,
            host_cpu_used_pct: req.host_cpu_used_pct,
            preempting: req.preempting,
            pool: req.pool,
            availability_zone: req.availability_zone,
            role: req.role,
            active_ingress_sandboxes: req.active_ingress_sandboxes,
            recent_activity_sandboxes: req.recent_activity_sandboxes,
            cached_artifacts: req.cached_artifacts,
            peer_advertise_addr: req.peer_advertise_addr,
            mesh_advertise_addr: req.mesh_advertise_addr,
            release_id: req.release_id,
            agent_version: req.agent_version,
            supported_compat_classes: req.supported_compat_classes,
            reattach_capable: req.reattach_capable,
            isolation_classes: req.isolation_classes,
            capabilities: req.capabilities,
            capacity_cpu_millicores: req.capacity_cpu_millicores,
            capacity_gpus: req.capacity_gpus,
            gpu_model: req.gpu_model,
            gpu_vram_mib: req.gpu_vram_mib,
            cuda_driver_version: req.cuda_driver_version,
            gpu_arch: req.gpu_arch,
            cuda_checkpoint_available: req.cuda_checkpoint_available,
            trusted_tenant_scope: req.trusted_tenant_scope,
            host_zram: req.host_zram,
            reattach_mode: req.reattach_mode,
            reattached_sandboxes: req
                .reattached_sandboxes
                .into_iter()
                .map(ReattachedSandboxWire::Verified)
                .collect(),
            preserved_sandboxes: req.preserved_sandboxes,
            supports_direct_exec: req.supports_direct_exec,
        };
        poll_repository_async(self.repo.as_ref(), &self.config, &self.runtime, poll).await
    }

    /// Commits a fenced emergency preemption checkpoint directly in-process
    /// (for embedded `mabox dev` and worker transport parity) (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on unknown sandbox, stale fence, or store error.
    pub async fn apply_emergency_checkpoint_typed(
        &self,
        report: &crate::EmergencyCheckpointReport,
    ) -> Result<crate::SandboxRecord, ControlError> {
        apply_emergency_checkpoint_with_peer_handoff(
            self.repo.as_ref(),
            self.audit_store.as_ref(),
            &self.runtime,
            report,
        )
        .await
    }

    /// Reads one sandbox record directly in-process (used by embedded workers
    /// waiting for a `drain_strategy=peer` target handoff to confirm `Running`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid key or store failure.
    pub async fn get_sandbox_typed(
        &self,
        tenant: &str,
        sandbox: &str,
    ) -> Result<crate::SandboxRecord, ControlError> {
        let key = make_key(tenant, sandbox)?;
        self.repo.get_public_sandbox(&key).await
    }

    /// Transparently resumes a `Paused` sandbox attached to `network_id` (for
    /// East-West private mesh auto-wake in embedded `mabox dev` and in-process
    /// multi-node clusters), waits up to `wait_ms` for the wake operation to
    /// settle, and returns the live [`crate::PrivateNetworkEndpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the sandbox or network does not exist,
    /// belongs to another network, or fails to resume.
    pub async fn wake_private_network_sandbox_typed(
        &self,
        tenant: &str,
        sandbox: &str,
        network_id: &str,
        wait_ms: u64,
    ) -> Result<crate::PrivateNetworkEndpoint, ControlError> {
        let key = make_key(tenant, sandbox)?;
        let rec = self.repo.get_public_sandbox(&key).await?;
        if matches!(
            rec.observed,
            mabox_core::SandboxState::Paused | mabox_core::SandboxState::Dormant
        ) {
            let idem =
                IdempotencyKey::new(format!("mesh-wake-{tenant}-{sandbox}-rev{}", rec.revision))?;
            let op = self
                .repo
                .request_node_command(
                    &key,
                    rec.revision,
                    &idem,
                    OperationKind::Resume,
                    DesiredState::Running,
                    &NodeCommandKind::Resume,
                )
                .await?;
            if let Some(node) = &op.sandbox.assigned_node {
                self.runtime.notify_node(node.as_str());
            }
            let _ = self
                .wait_for_operation_async(&op.operation_id, wait_ms)
                .await?;
        }
        let endpoints = self
            .repo
            .list_private_network_endpoints(tenant, network_id)
            .await?;
        endpoints
            .into_iter()
            .find(|ep| ep.sandbox_id == sandbox && ep.service_id.is_none())
            .ok_or(ControlError::NotFound(key))
    }

    /// Commits a worker [`CheckpointDeleteEvent`] directly in-process and wakes
    /// any `?wait_ms=` waiters on `/v1/sandboxes/{sandbox}/checkpoints/{id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if persistence fails.
    pub async fn apply_checkpoint_delete_event_typed(
        &self,
        event: &CheckpointDeleteEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let updated = self.repo.apply_checkpoint_delete_event(event).await?;
        self.runtime
            .notify_checkpoint(&event.tenant, &event.source_sandbox, &event.checkpoint_id);
        Ok(updated)
    }

    /// Commits a worker [`CheckpointDurabilityEvent`] directly in-process and
    /// wakes any waiters waiting for checkpoint durability.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if persistence fails.
    pub async fn apply_checkpoint_durability_event_typed(
        &self,
        event: &CheckpointDurabilityEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let updated = self.repo.apply_checkpoint_durability_event(event).await?;
        let notify_tenant = updated
            .as_ref()
            .map_or(event.tenant.as_str(), |cp| cp.tenant.as_str());
        self.runtime
            .notify_checkpoint(notify_tenant, &event.source_sandbox, &event.checkpoint_id);
        Ok(updated)
    }

    /// Commits a worker [`TemplateBuildEvent`] directly in-process and wakes
    /// any `?wait_ms=` waiters on `/v1/templates`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the template is missing or persistence fails.
    pub async fn apply_template_build_event_typed(
        &self,
        event: &TemplateBuildEvent,
    ) -> Result<TemplateRecord, ControlError> {
        let updated = self.repo.apply_template_build_event(event).await?;
        record_builder_template_affinity_async(self.repo.as_ref(), &self.runtime, &updated).await;
        self.runtime
            .notify_template(&updated.tenant, &updated.template_id);
        Ok(updated)
    }

    /// Commits a node lifecycle event directly in-process with zero JSON
    /// serialization, running the exact same repository, telemetry audit, and
    /// long-poll operation notification logic as `POST /v1/event`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the key is invalid or the event is rejected.
    pub async fn apply_node_event_typed(
        &self,
        tenant: &str,
        sandbox: &str,
        event: &NodeEvent,
        proxy_egress_bytes: Option<u64>,
        paused_storage_bytes: Option<u64>,
    ) -> Result<crate::SandboxRecord, ControlError> {
        self.apply_node_event_typed_with_durability(
            tenant,
            sandbox,
            event,
            proxy_egress_bytes,
            paused_storage_bytes,
            None,
        )
        .await
    }

    /// Commits a node lifecycle event directly in-process with optional
    /// checkpoint remote durability metadata (ADR-013 PR C).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the key is invalid or the event is rejected.
    pub async fn apply_node_event_typed_with_durability(
        &self,
        tenant: &str,
        sandbox: &str,
        event: &NodeEvent,
        proxy_egress_bytes: Option<u64>,
        paused_storage_bytes: Option<u64>,
        checkpoint_remote_state: Option<CheckpointRemoteState>,
    ) -> Result<crate::SandboxRecord, ControlError> {
        self.apply_node_event_typed_with_outcome(
            tenant,
            sandbox,
            event,
            proxy_egress_bytes,
            paused_storage_bytes,
            checkpoint_remote_state,
            None,
        )
        .await
    }

    /// Commits a node lifecycle event directly in-process with optional
    /// checkpoint remote durability metadata and [`crate::RestoreOutcome`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the key is invalid or the event is rejected.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_node_event_typed_with_outcome(
        &self,
        tenant: &str,
        sandbox: &str,
        event: &NodeEvent,
        proxy_egress_bytes: Option<u64>,
        paused_storage_bytes: Option<u64>,
        checkpoint_remote_state: Option<CheckpointRemoteState>,
        restore_outcome: Option<crate::RestoreOutcome>,
    ) -> Result<crate::SandboxRecord, ControlError> {
        apply_node_event_inner(
            self.repo.as_ref(),
            self.audit_store.as_ref(),
            &self.runtime,
            tenant,
            sandbox,
            event,
            proxy_egress_bytes,
            paused_storage_bytes,
            checkpoint_remote_state,
            restore_outcome,
        )
        .await
    }

    /// Creates (or idempotently replays) a tenant-scoped artifact exchange directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, conflict, or persistence error.
    pub async fn create_exchange_typed(
        &self,
        request: &CreateExchangeRequest,
    ) -> Result<ExchangeRecord, ControlError> {
        self.repo.create_exchange(request).await
    }

    /// Fetches one tenant-scoped artifact exchange directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence error.
    pub async fn get_exchange_typed(
        &self,
        tenant: &str,
        exchange_id: &str,
    ) -> Result<Option<ExchangeRecord>, ControlError> {
        self.repo.get_exchange(tenant, exchange_id).await
    }

    /// Lists tenant-scoped artifact exchanges directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence error.
    pub async fn list_exchanges_typed(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<ExchangeRecord>, ControlError> {
        self.repo.list_exchanges(tenant).await
    }

    /// Registers a sealed CAS Pack Blob on an exchange directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, or conflict.
    pub async fn seal_exchange_pack_typed(
        &self,
        request: &SealPackRequest,
    ) -> Result<ExchangeRecord, ControlError> {
        self.repo.seal_exchange_pack(request).await
    }

    /// Commits a fenced exchange barrier directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, or conflict.
    pub async fn commit_exchange_barrier_typed(
        &self,
        request: &CommitBarrierRequest,
    ) -> Result<ExchangeRecord, ControlError> {
        self.repo.commit_exchange_barrier(request).await
    }

    /// Queries item and partition ranges for an exchange with live `peer_hints`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] if missing or expired.
    pub async fn list_exchange_ranges_typed(
        &self,
        query: &ExchangeRangeQuery,
    ) -> Result<ExchangeRangesResponse, ControlError> {
        self.repo.list_exchange_ranges(query).await
    }

    /// Drops an exchange by `(tenant, exchange_id)` directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence error.
    pub async fn drop_exchange_typed(
        &self,
        tenant: &str,
        exchange_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<ExchangeRecord>, ControlError> {
        self.repo
            .drop_exchange(tenant, exchange_id, now_unix_ms)
            .await
    }

    /// Creates (or idempotently replays) a tenant-scoped `PrivateNetwork` directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, overlapping CIDR, or persistence error.
    pub async fn create_private_network_typed(
        &self,
        request: &crate::CreatePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        self.repo.create_private_network(request).await
    }

    /// Fetches one tenant-scoped `PrivateNetwork` directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence error.
    pub async fn get_private_network_typed(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<crate::PrivateNetworkRecord>, ControlError> {
        self.repo.get_private_network(tenant, network_id).await
    }

    /// Lists tenant-scoped `PrivateNetwork`s directly in-process.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence error.
    pub async fn list_private_networks_typed(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<crate::PrivateNetworkRecord>, ControlError> {
        self.repo.list_private_networks(tenant).await
    }

    /// Deletes a tenant-scoped `PrivateNetwork` directly in-process when no active
    /// sandboxes or services remain attached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on attached active resources or persistence error.
    pub async fn delete_private_network_typed(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<crate::PrivateNetworkRecord>, ControlError> {
        let svc_state = self.runtime.services.export_state();
        crate::ensure_private_network_deletable(tenant, network_id, &[], &svc_state.services)?;
        self.repo.delete_private_network(tenant, network_id).await
    }

    /// Clones a tenant-scoped `PrivateNetwork` into a fresh isolated preview network.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source, conflict, or persistence error.
    pub async fn clone_private_network_typed(
        &self,
        request: &crate::ClonePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        self.repo.clone_private_network(request).await
    }

    /// Lists live internal DNS and private IP endpoint bindings (combining
    /// persisted sandboxes and live `ADR-014` Services) for `(tenant, network_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`] when missing.
    pub async fn list_private_network_endpoints_typed(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Vec<crate::PrivateNetworkEndpoint>, ControlError> {
        let Some(network) = self.repo.get_private_network(tenant, network_id).await? else {
            return Err(ControlError::PrivateNetworkNotFound {
                tenant: tenant.to_owned(),
                network_id: network_id.to_owned(),
            });
        };
        let state = self.repo.load_state().await?;
        let svc_state = self.runtime.services.export_state();
        let mut services = state.services;
        services.extend(svc_state.services);
        let mut revisions = state.service_revisions;
        revisions.extend(svc_state.revisions);
        let mut replicas = state.service_replicas;
        replicas.extend(svc_state.replicas);
        Ok(crate::build_private_network_endpoints(
            &network,
            &state.sandboxes,
            &services,
            &revisions,
            &replicas,
            &state.nodes,
        ))
    }

    /// Commits a node guest-exec result directly in-process with zero JSON
    /// serialization, running the exact same repository and operation
    /// notification logic as `POST /v1/exec/event`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the key is invalid or the result is rejected.
    pub async fn apply_exec_result_typed(
        &self,
        tenant: &str,
        sandbox: &str,
        result: &NodeExecResult,
    ) -> Result<crate::ExecRecord, ControlError> {
        apply_exec_result_inner(self.repo.as_ref(), &self.runtime, tenant, sandbox, result).await
    }

    /// Appends one live stdout/stderr chunk for an active exec operation and
    /// immediately wakes all `GET /v1/exec/{id}/stream` subscribers.
    pub fn push_exec_chunk_typed(&self, operation_id: &str, stream: OutputStream, data: Vec<u8>) {
        self.runtime
            .exec_streams
            .push_chunk(operation_id, stream, data);
    }

    /// Completes an in-flight exec signal dispatch directly in-process.
    #[must_use]
    pub fn apply_exec_signal_event_typed(&self, event: ExecSignalEvent) -> bool {
        self.runtime.exec_signals.complete(event)
    }

    /// Retrieves and removes the raw binary upload payload for a queued data RPC.
    #[must_use]
    pub fn take_data_rpc_upload_body_typed(&self, rpc_id: &str) -> Option<Bytes> {
        self.runtime.data_rpcs.take_upload_body(rpc_id)
    }

    /// Streams one raw binary chunk into a pending `ArchiveDownload` HTTP response.
    pub async fn push_data_rpc_chunk_typed(&self, rpc_id: &str, chunk: Bytes) -> bool {
        self.runtime
            .data_rpcs
            .push_download_chunk(rpc_id, chunk)
            .await
    }

    /// Completes a queued direct binary `fs`, `exec`, or streaming `archive` data RPC.
    #[must_use]
    pub fn complete_data_rpc_typed(&self, rpc_id: &str, result: DataRpcResultPayload) -> bool {
        self.runtime.complete_data_rpc(rpc_id, result)
    }

    /// Builds a control server from standard `MABOX_*` environment variables.
    ///
    /// # Errors
    ///
    /// Returns an error when required cloud settings, database configuration,
    /// or cost-control environment variables are missing or invalid.
    pub fn from_environment(state_path: impl Into<PathBuf>) -> Result<Self, String> {
        let state_path = state_path.into();
        let database_dsn = env::var("MABOX_DATABASE_DSN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let database_schema_raw = env::var("MABOX_DATABASE_SCHEMA").ok();
        let database_schema = DatabaseSchema::parse(database_schema_raw.as_deref())?;
        let profile = env::var("MABOX_PROFILE").unwrap_or_default();
        let require_database = env::var("MABOX_REQUIRE_DATABASE").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        }) || profile.eq_ignore_ascii_case("cloud");
        let node_registration_token = env::var("MABOX_NODE_REGISTRATION_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let cloud_only = profile.eq_ignore_ascii_case("cloud")
            || env::var("MABOX_CLOUD_ONLY").is_ok_and(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
        let mut config = ServerConfig::from_mode(
            cloud_only,
            env::var_os("MABOX_ARTIFACT_ROOTFS").map(PathBuf::from),
        );
        config.api_token = api_token;
        config.require_api_token = require_database;
        config.node_registration_token = node_registration_token;
        config.require_node_registration_token = require_database;
        config
            .apply_env_cost_controls()
            .map_err(|error| error.to_string())?;
        let has_api_auth = config.api_token.is_some()
            || config.jwt.is_some()
            || !config.bootstrap_api_keys.is_empty();
        if require_database && !has_api_auth {
            return Err(
                "MABOX_CONTROL_API_TOKEN, MABOX_JWT_SECRET, or MABOX_API_KEYS_JSON is required for the cloud control server"
                    .to_owned(),
            );
        }
        let has_node_mtls = config
            .tls
            .as_ref()
            .is_some_and(|tls| tls.client_ca_file.is_some());
        if require_database && config.node_registration_token.is_none() && !has_node_mtls {
            return Err(
                "MABOX_NODE_REGISTRATION_TOKEN or MABOX_TLS_CLIENT_CA_FILE (mTLS) is required for the cloud control server"
                    .to_owned(),
            );
        }

        let lsm_dir = env::var_os("MABOX_LSM_DIR")
            .or_else(|| env::var_os("MABOX_SQLITE_PATH"))
            .map(PathBuf::from);
        let mut server = Self::build_with_config(
            state_path.clone(),
            lsm_dir,
            database_dsn,
            database_schema,
            require_database,
            config,
        )?;
        server.tenant_store =
            build_tenant_store_from_env(&server.repo, &state_path, require_database)?;
        let audit_store = build_audit_store_from_env(&server.repo, &state_path, require_database)?;
        if audit_store.is_external() {
            server.repo.set_audit_sink(Some(Arc::clone(&audit_store)));
        }
        server.audit_store = audit_store;
        Ok(server)
    }

    #[allow(dead_code)]
    fn from_configuration(
        state_path: PathBuf,
        database_dsn: Option<String>,
        require_database: bool,
    ) -> Result<Self, String> {
        Self::from_configuration_with_mode(state_path, database_dsn, require_database, false, None)
    }

    #[allow(dead_code)]
    fn from_configuration_with_mode(
        state_path: PathBuf,
        database_dsn: Option<String>,
        require_database: bool,
        cloud_only: bool,
        artifact_rootfs: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::from_configuration_with_schema(
            state_path,
            database_dsn,
            DatabaseSchema::Jsonb,
            require_database,
            cloud_only,
            artifact_rootfs,
        )
    }

    fn from_configuration_with_schema(
        state_path: PathBuf,
        database_dsn: Option<String>,
        database_schema: DatabaseSchema,
        require_database: bool,
        cloud_only: bool,
        artifact_rootfs: Option<PathBuf>,
    ) -> Result<Self, String> {
        let config = ServerConfig::from_mode(cloud_only, artifact_rootfs);
        Self::build_with_config(
            state_path,
            None,
            database_dsn,
            database_schema,
            require_database,
            config,
        )
    }

    fn build_with_config(
        state_path: PathBuf,
        lsm_dir: Option<PathBuf>,
        database_dsn: Option<String>,
        database_schema: DatabaseSchema,
        require_database: bool,
        config: ServerConfig,
    ) -> Result<Self, String> {
        let runtime = Arc::new(ServerRuntime::from_config(&config));
        let repo: Arc<dyn ControlRepository> = match (database_schema, database_dsn) {
            (DatabaseSchema::Lsm, Some(_)) => {
                return Err(
                    "MABOX_DATABASE_SCHEMA=lsm is an embedded local database and cannot be combined with MABOX_DATABASE_DSN"
                        .to_owned(),
                );
            }
            (DatabaseSchema::Lsm, None) if require_database => {
                return Err(
                    "MABOX_DATABASE_SCHEMA=lsm cannot be used when MABOX_REQUIRE_DATABASE / MABOX_PROFILE=cloud requires PostgreSQL"
                        .to_owned(),
                );
            }
            (DatabaseSchema::Lsm, None) => {
                let dir = lsm_dir.unwrap_or_else(|| derive_lsm_dir(&state_path));
                fs::create_dir_all(&dir).map_err(|error| {
                    format!("failed to create LSM directory {}: {error}", dir.display())
                })?;
                let store = LsmStore::open(&dir).map_err(|error| {
                    format!("failed to open LSM store at {}: {error}", dir.display())
                })?;
                Arc::new(store)
            }
            (DatabaseSchema::Sqlite, Some(_)) => {
                return Err(
                    "MABOX_DATABASE_SCHEMA=sqlite is an embedded local database and cannot be combined with MABOX_DATABASE_DSN"
                        .to_owned(),
                );
            }
            (DatabaseSchema::Sqlite, None) if require_database => {
                return Err(
                    "MABOX_DATABASE_SCHEMA=sqlite cannot be used when MABOX_REQUIRE_DATABASE / MABOX_PROFILE=cloud requires PostgreSQL"
                        .to_owned(),
                );
            }
            (DatabaseSchema::Sqlite, None) => {
                let db_path = lsm_dir.unwrap_or_else(|| {
                    let mut p = state_path.clone();
                    p.set_extension("db");
                    p
                });
                let store = SqliteStore::open(&db_path).map_err(|error| {
                    format!(
                        "failed to open SQLite store at {}: {error}",
                        db_path.display()
                    )
                })?;
                Arc::new(store)
            }
            (DatabaseSchema::Normalized, Some(dsn)) => {
                validate_database_dsn(&dsn, require_database)?;
                Arc::new(NormalizedPostgresStore::new(dsn))
            }
            (DatabaseSchema::Jsonb, Some(dsn)) => {
                validate_database_dsn(&dsn, require_database)?;
                Arc::new(ControlStoreRepository::spawn(
                    "postgres-jsonb",
                    PostgresStore::new(dsn),
                )?)
            }
            (_, None) if require_database => {
                return Err(
                    "MABOX_DATABASE_DSN is required for the cloud control server".to_owned(),
                );
            }
            (DatabaseSchema::Normalized, None) => {
                return Err(
                    "MABOX_DATABASE_SCHEMA=normalized requires MABOX_DATABASE_DSN".to_owned(),
                );
            }
            (DatabaseSchema::Jsonb, None) => {
                if let Some(parent) = state_path
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                {
                    fs::create_dir_all(parent).map_err(|error| {
                        format!(
                            "failed to create control state directory {}: {error}",
                            parent.display()
                        )
                    })?;
                }
                Arc::new(ControlStoreRepository::spawn(
                    "file",
                    FileStore::new(state_path),
                )?)
            }
        };
        let tenant_store: Arc<dyn TenantStore> =
            Arc::new(ControlRepoTenantAdapter::new(Arc::clone(&repo)));
        let audit_store: Arc<dyn AuditStore> =
            Arc::new(ControlRepoAuditAdapter::new(Arc::clone(&repo)));
        Ok(Self {
            repo,
            tenant_store,
            audit_store,
            config,
            runtime,
        })
    }

    async fn run_reaper_tick(&self, now_unix_ms: u64) {
        let audit_cutoff = self
            .config
            .retention_audit_ms
            .map(|window| now_unix_ms.saturating_sub(window));
        let ops_cutoff = self
            .config
            .retention_ops_ms
            .map(|window| now_unix_ms.saturating_sub(window));
        match self.repo.reconcile_autopause(now_unix_ms).await {
            Ok(ops) => notify_operations(&self.runtime, &ops),
            Err(error) => {
                tracing::error!(error = %error, "autopause reaper failed");
            }
        }
        match self.repo.reconcile_expired_leases(now_unix_ms).await {
            Ok(ops) => notify_operations(&self.runtime, &ops),
            Err(error) => {
                tracing::error!(error = %error, "lease reaper failed");
            }
        }
        if (audit_cutoff.is_some() || ops_cutoff.is_some())
            && let Err(error) = self
                .repo
                .prune_history(audit_cutoff, ops_cutoff, DEFAULT_PRUNE_BATCH_ROWS)
                .await
        {
            tracing::error!(error = %error, "retention pruner failed");
        }
        if self.audit_store.is_external()
            && self.audit_store.is_enabled()
            && let Some(cutoff) = audit_cutoff
            && let Err(error) = self
                .audit_store
                .prune_before(
                    cutoff,
                    usize::try_from(DEFAULT_PRUNE_BATCH_ROWS).unwrap_or(1_000),
                )
                .await
        {
            eprintln!("mabox-control-server external audit pruner error: {error}");
        }
        let _ = self.reconcile_services_tick(now_unix_ms).await;
    }

    /// Runs one Serverless `ServiceReconciler` pass: promotes `Starting`
    /// replicas whose underlying sandboxes reached `Running`, marks failed or
    /// missing sandboxes `Unhealthy`, provisions/assigns new sandboxes for
    /// scale-up demand, marks excess replicas `Draining`, and destroys expired
    /// draining/unhealthy sandboxes (ADR-014 §3.3).
    #[allow(clippy::too_many_lines)]
    pub async fn reconcile_services_tick(&self, now_unix_ms: u64) -> crate::ServiceReconcileReport {
        self.reconcile_services_tick_with_grace(
            now_unix_ms,
            crate::DEFAULT_REPLICA_DRAIN_GRACE_MS,
            crate::DEFAULT_UNHEALTHY_REPLICA_GC_MS,
        )
        .await
    }

    fn validate_and_apply_service_revision_defaults(
        &self,
        rev: &mut crate::ServiceRevision,
        pool: &str,
    ) -> Result<(), ControlError> {
        let mut node_spec = NodeSpec {
            image_ref: rev.spec.image_ref.clone(),
            vcpu_count: rev.spec.vcpu_count,
            memory_mib: rev.spec.memory_mib,
            disk_size_mib: rev.policy.disk_size_mib,
            hard_ttl_ms: rev.spec.hard_ttl_ms,
            lease_ttl_ms: rev.spec.lease_ttl_ms,
            renewal_window_ms: rev.spec.renewal_window_ms,
            policy: rev.policy.clone(),
        };
        let mut policy = rev.policy.clone();
        if is_default_pool_id(&policy.pool) && !is_default_pool_id(pool) {
            pool.clone_into(&mut policy.pool);
        }
        if policy.template.is_none() && !rev.template_id.trim().is_empty() {
            policy.template = Some(rev.template_id.clone());
        }
        self.config
            .apply_defaults_and_validate_create(&mut node_spec, &mut policy, true)?;
        let _ = node_spec.to_spec()?;
        rev.spec.image_ref = node_spec.image_ref;
        rev.spec.vcpu_count = node_spec.vcpu_count;
        rev.spec.memory_mib = node_spec.memory_mib;
        rev.spec.hard_ttl_ms = node_spec.hard_ttl_ms;
        rev.spec.lease_ttl_ms = node_spec.lease_ttl_ms;
        rev.spec.renewal_window_ms = node_spec.renewal_window_ms;
        rev.policy = policy;
        Ok(())
    }

    async fn destroy_service_replica_sandbox(
        &self,
        tenant: &str,
        sandbox_id: &str,
        now_unix_ms: u64,
    ) -> bool {
        let Ok(key) = make_key(tenant, sandbox_id) else {
            return true;
        };
        let sb = match self.repo.get_public_sandbox(&key).await {
            Ok(sb) => sb,
            Err(ControlError::NotFound(_)) => return true,
            Err(_) => return false,
        };
        if matches!(sb.observed, SandboxState::Stopped | SandboxState::Failed)
            || sb.desired == DesiredState::Stopped
        {
            return true;
        }
        // A sandbox still in `Creating` cannot accept `Destroy` directly via
        // `request_node_command` until it leaves `Creating`; fail-close any
        // in-flight Start operation first so a follow-up `Destroy` can proceed.
        let mut current_sb = sb;
        if current_sb.observed == SandboxState::Creating
            && let Ok(state) = self.repo.load_state().await
            && let Some(op) = state.operations.iter().rev().find(|o| {
                o.tenant == tenant
                    && o.sandbox == sandbox_id
                    && o.generation == current_sb.runtime_generation
                    && o.fence_token == current_sb.fence_token
                    && !matches!(o.phase, OperationPhase::Succeeded | OperationPhase::Failed)
            })
            && let Ok(failed_sb) = self
                .repo
                .apply_node_event(
                    &key,
                    &NodeEvent {
                        operation_id: op.id.clone(),
                        sandbox: sandbox_id.to_owned(),
                        observed: SandboxStateWire::Failed,
                        generation: current_sb.runtime_generation,
                        fence_token: current_sb.fence_token,
                        checkpoint: None,
                        error: Some("service replica destroyed".to_owned()),
                    },
                )
                .await
        {
            current_sb = failed_sb;
        }
        let Ok(idem) =
            IdempotencyKey::new(format!("svc-reconcile-destroy-{sandbox_id}-{now_unix_ms}"))
        else {
            return false;
        };
        match self
            .repo
            .request_node_command(
                &key,
                current_sb.revision,
                &idem,
                OperationKind::Destroy,
                DesiredState::Stopped,
                &NodeCommandKind::Destroy,
            )
            .await
        {
            Ok(op) => {
                self.runtime.route_cache.invalidate(sandbox_id);
                notify_operations(&self.runtime, &[op]);
                true
            }
            Err(ControlError::NotFound(_)) => true,
            Err(_) => matches!(
                current_sb.observed,
                SandboxState::Stopped | SandboxState::Failed
            ),
        }
    }

    async fn handle_delete_service(&self, tenant: &str, service_id: &str) -> HttpResponse {
        let _reconcile_guard = self.runtime.services_reconcile_lock.lock().await;
        if self
            .runtime
            .services
            .get_service(tenant, service_id)
            .is_none()
        {
            return HttpResponse::error(404, "service not found");
        }
        let now_unix_ms = unix_now_ms();
        let replicas = self.runtime.services.list_replicas(tenant, service_id);
        for replica in &replicas {
            let _ = self
                .destroy_service_replica_sandbox(&replica.tenant, &replica.sandbox_id, now_unix_ms)
                .await;
        }
        match self.runtime.services.delete_service(tenant, service_id) {
            Some(deleted) => HttpResponse::json(200, &deleted),
            None => HttpResponse::error(404, "service not found"),
        }
    }

    /// Runs one Serverless `ServiceReconciler` pass with explicit drain and
    /// unhealthy GC grace windows.
    #[allow(clippy::too_many_lines)]
    pub async fn reconcile_services_tick_with_grace(
        &self,
        now_unix_ms: u64,
        drain_grace_ms: u64,
        unhealthy_gc_ms: u64,
    ) -> crate::ServiceReconcileReport {
        let _reconcile_guard = self.runtime.services_reconcile_lock.lock().await;
        let mut report = crate::ServiceReconcileReport::default();
        if !self.runtime.services.has_any_services() {
            return report;
        }
        let Ok(state) = self.repo.load_state().await else {
            return report;
        };

        // Pass 1: synchronize tracked replica health against live SandboxRecords
        // via the pure FVDD `mabox_core::fsm::service::evaluate_replica_health_sync` kernel.
        for replica in self.runtime.services.all_replicas() {
            let sb = state
                .sandboxes
                .iter()
                .find(|s| s.tenant == replica.tenant && s.sandbox == replica.sandbox_id);
            let observed = match sb.map(|p| p.observed) {
                Some(SandboxStateWire::Running) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Running
                }
                Some(SandboxStateWire::Creating) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Creating
                }
                Some(SandboxStateWire::Paused) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Paused
                }
                Some(SandboxStateWire::Dormant) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Dormant
                }
                Some(SandboxStateWire::Stopping) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Stopping
                }
                Some(SandboxStateWire::Stopped) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Stopped
                }
                Some(SandboxStateWire::Failed) => {
                    mabox_core::fsm::service::ObservedReplicaSandbox::Failed
                }
                None => mabox_core::fsm::service::ObservedReplicaSandbox::Missing,
            };
            let node_id = sb.and_then(|p| p.assigned_node.clone());
            let node_changed = replica.node_id != node_id;
            match mabox_core::fsm::service::evaluate_replica_health_sync(
                replica.health_state.as_fsm_health(),
                observed,
                node_changed,
                now_unix_ms.saturating_sub(replica.created_unix_ms),
                unhealthy_gc_ms,
            ) {
                mabox_core::fsm::service::ReplicaHealthSyncDecision::PromoteReady {
                    newly_ready,
                } => {
                    let iso = node_id
                        .as_deref()
                        .and_then(|nid| state.nodes.iter().find(|n| n.id == nid))
                        .and_then(|n| n.isolation_classes.iter().max().copied())
                        .or(Some(replica.isolation_class));
                    self.runtime.services.update_replica_health(
                        &replica.tenant,
                        &replica.sandbox_id,
                        crate::ReplicaHealthState::Ready,
                        node_id,
                        iso,
                        now_unix_ms,
                    );
                    if newly_ready {
                        report.replicas_promoted_ready =
                            report.replicas_promoted_ready.saturating_add(1);
                    }
                }
                mabox_core::fsm::service::ReplicaHealthSyncDecision::MarkUnhealthy => {
                    self.runtime.services.update_replica_health(
                        &replica.tenant,
                        &replica.sandbox_id,
                        crate::ReplicaHealthState::Unhealthy,
                        None,
                        None,
                        now_unix_ms,
                    );
                    report.replicas_marked_unhealthy =
                        report.replicas_marked_unhealthy.saturating_add(1);
                }
                mabox_core::fsm::service::ReplicaHealthSyncDecision::NoChange => {}
            }
        }

        // Pass 2: evaluate target-state scaling plan.
        let plan = self.runtime.services.compute_reconcile_plan(
            now_unix_ms,
            drain_grace_ms,
            unhealthy_gc_ms,
        );

        for action in plan.provision {
            let Ok(key) = make_key(&action.tenant, &action.sandbox_id) else {
                continue;
            };
            let mut policy = action.policy.clone();
            policy.pool = action.pool.clone();
            policy.isolation = action.isolation.clone();
            if !action.connection_parking.is_disabled() {
                policy.connection_parking = action.connection_parking.clone();
            }
            policy
                .labels
                .insert("mabox.service_id".to_owned(), action.service_id.clone());
            policy
                .labels
                .insert("mabox.revision_id".to_owned(), action.revision_id.clone());
            policy
                .labels
                .insert("mabox.service_port".to_owned(), action.port.to_string());
            policy
                .labels
                .insert("mabox.tenant".to_owned(), action.tenant.clone());
            if policy.template.is_none() {
                policy.template = Some(action.template_id.clone());
            }
            let mut node_spec = NodeSpec {
                image_ref: action.spec.image_ref.clone(),
                vcpu_count: action.spec.vcpu_count,
                memory_mib: action.spec.memory_mib,
                disk_size_mib: policy.disk_size_mib,
                hard_ttl_ms: action.spec.hard_ttl_ms,
                lease_ttl_ms: action.spec.lease_ttl_ms,
                renewal_window_ms: action.spec.renewal_window_ms,
                policy: policy.clone(),
            };
            if self
                .config
                .apply_defaults_and_validate_create(&mut node_spec, &mut policy, true)
                .is_err()
            {
                continue;
            }
            let Ok(spec) = node_spec.to_spec() else {
                continue;
            };
            if check_egress_quota(
                self.repo.as_ref(),
                self.audit_store.as_ref(),
                &self.config,
                &action.tenant,
            )
            .await
            .is_err()
            {
                continue;
            }
            if self.config.max_sandboxes_per_tenant.is_some() {
                let Ok(active) = self.repo.active_sandbox_count(&action.tenant).await else {
                    continue;
                };
                if self
                    .config
                    .check_tenant_quota(&action.tenant, active)
                    .is_err()
                {
                    continue;
                }
            }
            if let Some(requested_disk_mib) = policy.disk_size_mib {
                if self.config.max_tenant_disk_mib.is_some() {
                    let Ok(quota_state) = self.repo.load_state().await else {
                        continue;
                    };
                    let allocated = tenant_allocated_disk_mib(&quota_state, &action.tenant);
                    if self
                        .config
                        .check_tenant_disk_quota(
                            &action.tenant,
                            allocated,
                            u64::from(requested_disk_mib),
                        )
                        .is_err()
                    {
                        continue;
                    }
                }
                if self.config.max_storage_bytes_per_tenant.is_some()
                    && check_storage_quota(
                        self.repo.as_ref(),
                        self.audit_store.as_ref(),
                        &self.config,
                        &action.tenant,
                        u64::from(requested_disk_mib).saturating_mul(1024 * 1024),
                    )
                    .await
                    .is_err()
                {
                    continue;
                }
            }
            let Ok(idem_create) = IdempotencyKey::new(format!(
                "svc-reconcile-create-{}-{now_unix_ms}",
                action.sandbox_id
            )) else {
                continue;
            };
            let create_req = CreateRequest {
                key: key.clone(),
                spec,
                idempotency_key: idem_create,
                now_unix_ms,
            };
            let Ok(op) = self.repo.create_with_policy(&create_req, &policy).await else {
                continue;
            };

            let mut assigned_node: Option<String> = None;
            let mut assigned_iso = action.isolation.min_class;
            if let Ok(fresh_state) = self.repo.load_state().await
                && let Some(sb) = fresh_state
                    .sandboxes
                    .iter()
                    .find(|s| s.tenant == action.tenant && s.sandbox == action.sandbox_id)
            {
                let preferred =
                    crate::sandbox_preferred_artifacts(sb, None, Some(&self.config.profiles));
                if let Ok(Some(node)) = fresh_state.select_node_for_sandbox_with_policy(
                    sb,
                    None,
                    now_unix_ms,
                    60_000,
                    self.config.scheduler_strategy,
                    &preferred,
                    self.config.cloud_isolation_policy.as_ref(),
                ) && let Ok(node_id) = NodeId::new(node.id.clone())
                    && let Ok(assign_idem) = IdempotencyKey::new(format!(
                        "svc-reconcile-assign-{}-{now_unix_ms}",
                        action.sandbox_id
                    ))
                    && self
                        .repo
                        .assign_node(&key, &node_id, op.sandbox.revision, &assign_idem)
                        .await
                        .is_ok()
                {
                    self.runtime.notify_node(node_id.as_str());
                    assigned_node = Some(node.id.clone());
                    if let Some(node_iso) = node.isolation_classes.iter().max().copied() {
                        assigned_iso = node_iso;
                    }
                    report.replicas_assigned = report.replicas_assigned.saturating_add(1);
                } else if self
                    .repo
                    .queue_pending_assignment(&key, op.sandbox.revision)
                    .await
                    .is_ok()
                {
                    report.replicas_queued = report.replicas_queued.saturating_add(1);
                }
            }

            let replica_tenant = action.tenant;
            let replica_sandbox_id = action.sandbox_id;
            if self
                .runtime
                .services
                .upsert_replica(
                    crate::ServiceReplica {
                        tenant: replica_tenant.clone(),
                        service_id: action.service_id,
                        revision_id: action.revision_id,
                        sandbox_id: replica_sandbox_id.clone(),
                        node_id: assigned_node,
                        isolation_class: assigned_iso,
                        health_state: crate::ReplicaHealthState::Starting,
                        created_unix_ms: now_unix_ms,
                        last_active_unix_ms: now_unix_ms,
                    },
                    now_unix_ms,
                )
                .is_err()
            {
                // Service or revision disappeared mid-provision: tear down the
                // orphaned sandbox instead of leaking compute/quota.
                let _ = self
                    .destroy_service_replica_sandbox(
                        &replica_tenant,
                        &replica_sandbox_id,
                        now_unix_ms,
                    )
                    .await;
            } else {
                report.replicas_provisioned = report.replicas_provisioned.saturating_add(1);
            }
        }

        for action in plan.drain {
            if self
                .runtime
                .services
                .update_replica_health(
                    &action.tenant,
                    &action.sandbox_id,
                    crate::ReplicaHealthState::Draining,
                    None,
                    None,
                    now_unix_ms,
                )
                .is_some()
            {
                report.replicas_drained = report.replicas_drained.saturating_add(1);
            }
        }

        for action in plan.destroy {
            if self
                .destroy_service_replica_sandbox(&action.tenant, &action.sandbox_id, now_unix_ms)
                .await
                && self
                    .runtime
                    .services
                    .remove_replica(&action.tenant, &action.sandbox_id, now_unix_ms)
                    .is_some()
            {
                report.replicas_destroyed = report.replicas_destroyed.saturating_add(1);
            }
        }

        report
    }

    async fn get_operation_async(&self, op_id: &str) -> OperationLookupResult {
        self.repo.get_operation(op_id).await
    }

    async fn wait_for_operation_async(&self, op_id: &str, wait_ms: u64) -> OperationLookupResult {
        let wait_ms = wait_ms.min(MAX_LONG_POLL_WAIT_MS);
        let initial = self.get_operation_async(op_id).await?;
        if wait_ms == 0 {
            return Ok(initial);
        }
        let Some((op, res)) = initial else {
            return Ok(None);
        };
        if is_terminal_phase(op.phase) {
            return Ok(Some((op, res)));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let notify = self.runtime.op_notifier(op_id);
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let current = self.get_operation_async(op_id).await?;
            match &current {
                None => {
                    self.runtime.notify_operation(op_id);
                    return Ok(None);
                }
                Some((cur_op, _)) if is_terminal_phase(cur_op.phase) => {
                    self.runtime.notify_operation(op_id);
                    return Ok(current);
                }
                Some(_) => {}
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(current);
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep(remaining) => {
                    let final_state = self.get_operation_async(op_id).await?;
                    if final_state
                        .as_ref()
                        .is_some_and(|(cur_op, _)| is_terminal_phase(cur_op.phase))
                    {
                        self.runtime.notify_operation(op_id);
                    }
                    return Ok(final_state);
                }
            }
        }
    }

    async fn submit_exec_async(
        &self,
        req: ExecRequestBody,
    ) -> Result<crate::ExecOperationRef, ControlError> {
        let tenant = req.tenant.as_deref().unwrap_or(crate::DEFAULT_TENANT);
        let key = make_key(tenant, &req.sandbox)?;
        let idem = IdempotencyKey::new(req.idempotency_key)?;
        let exec_req = ExecRequest {
            request_id: req.request_id,
            program: req.program,
            args: req.args,
            cwd: req.cwd,
            env: req.env,
            timeout_ms: req.timeout_ms,
        };
        let expected_revision = match req.expected_revision {
            Some(rev) => rev,
            None => self.repo.get_public_sandbox(&key).await?.revision,
        };
        let op = self
            .repo
            .exec(&key, expected_revision, &idem, &exec_req)
            .await?;
        if let Some(node) = &op.sandbox.assigned_node {
            if op.sandbox.observed == SandboxState::Running {
                self.runtime.route_cache.put(
                    op.sandbox.key.sandbox.as_str(),
                    &op.sandbox,
                    node.as_str(),
                );
            }
            self.runtime.notify_node(node.as_str());
        }
        Ok(op)
    }

    /// Attempts to execute `POST /v1/exec` entirely in memory via `DataRpcHub`
    /// and `DirectExecHub` with zero database reads or writes. Returns `None` to
    /// transparently fall back to the durable DB queue when ineligible (e.g.
    /// `--detach`, legacy worker, cross-replica worker, stale revision, or
    /// non-running sandbox).
    #[allow(clippy::too_many_lines)]
    async fn try_handle_direct_exec_async(
        &self,
        req: &ExecRequestBody,
        tenant: &str,
        wait_ms: u64,
    ) -> Option<HttpResponse> {
        if !self.config.direct_exec_enabled
            || (wait_ms == 0 && !req.direct)
            || req.program.trim().is_empty()
        {
            return None;
        }

        // Fast idempotency replay for repeated direct exec requests.
        if let Some(existing_op_id) = self
            .runtime
            .direct_execs
            .lookup_idempotency(tenant, &req.idempotency_key)
            && let Some(snap) = self
                .runtime
                .direct_execs
                .wait(&existing_op_id, wait_ms)
                .await
            && snap.tenant == tenant
            && snap.sandbox == req.sandbox
            && let Ok((record, _, _)) = self
                .resolve_running_sandbox_route(tenant, &req.sandbox)
                .await
        {
            let node_req = crate::NodeExecRequest {
                operation_id: snap.operation_id.clone(),
                sandbox: req.sandbox.clone(),
                generation: snap.generation,
                fence_token: snap.fence_token,
                request: ExecRequest {
                    request_id: req.request_id,
                    program: req.program.clone(),
                    args: req.args.clone(),
                    cwd: req.cwd.clone(),
                    env: req.env.clone(),
                    timeout_ms: req.timeout_ms,
                },
            };
            return Some(HttpResponse::json(
                200,
                ExecOperationView {
                    operation_id: &snap.operation_id,
                    replayed: true,
                    sandbox: RecordView::from_record(&record),
                    request: &node_req,
                    phase: Some(snap.phase),
                    error: snap.error.as_deref(),
                    result: snap.result.as_ref(),
                },
            ));
        }

        let Ok((mut record, mut node_id, mut from_cache)) = self
            .resolve_running_sandbox_route(tenant, &req.sandbox)
            .await
        else {
            return None;
        };

        if let Some(expected) = req.expected_revision
            && expected != record.revision
        {
            if from_cache {
                self.runtime.route_cache.invalidate(&req.sandbox);
                let Ok((fresh_record, fresh_node)) = self
                    .resolve_running_sandbox_route_uncached(tenant, &req.sandbox)
                    .await
                else {
                    return None;
                };
                if expected != fresh_record.revision {
                    return None;
                }
                record = fresh_record;
                node_id = fresh_node;
                from_cache = false;
            } else {
                return None;
            }
        }

        if !self.runtime.is_direct_exec_ready(&node_id) {
            return None;
        }

        let (op_id, replayed) = self.runtime.direct_execs.lookup_or_register(
            tenant.to_owned(),
            req.sandbox.clone(),
            node_id.clone(),
            req.request_id,
            record.runtime_generation,
            record.fence_token,
            Some(req.idempotency_key.clone()),
        );
        if replayed {
            if let Some(snap) = self.runtime.direct_execs.wait(&op_id, wait_ms).await
                && snap.tenant == tenant
                && snap.sandbox == req.sandbox
            {
                let node_req = crate::NodeExecRequest {
                    operation_id: snap.operation_id.clone(),
                    sandbox: req.sandbox.clone(),
                    generation: snap.generation,
                    fence_token: snap.fence_token,
                    request: ExecRequest {
                        request_id: req.request_id,
                        program: req.program.clone(),
                        args: req.args.clone(),
                        cwd: req.cwd.clone(),
                        env: req.env.clone(),
                        timeout_ms: req.timeout_ms,
                    },
                };
                return Some(HttpResponse::json(
                    200,
                    ExecOperationView {
                        operation_id: &snap.operation_id,
                        replayed: true,
                        sandbox: RecordView::from_record(&record),
                        request: &node_req,
                        phase: Some(snap.phase),
                        error: snap.error.as_deref(),
                        result: snap.result.as_ref(),
                    },
                ));
            }
            return None;
        }
        let exec_kind = SandboxDataRpcKind::Exec {
            operation_id: op_id.clone(),
            request_id: req.request_id,
            program: req.program.clone(),
            args: req.args.clone(),
            cwd: req.cwd.clone(),
            env: req.env.clone(),
            timeout_ms: req.timeout_ms,
        };
        // Register `rpc_id -> op_id` BEFORE enqueuing the RPC so a fast worker
        // completion can never race ahead of the mapping and leave `DirectExecHub`
        // stuck in `Running` forever.
        let rpc_id = DataRpcHub::next_rpc_id();
        self.runtime
            .direct_exec_rpc_to_op
            .pin()
            .insert(rpc_id.clone(), op_id.clone());
        let pending = self.runtime.data_rpcs.enqueue_with_rpc_id(
            rpc_id,
            &node_id,
            tenant.to_owned(),
            req.sandbox.clone(),
            exec_kind,
            None,
        );
        self.runtime.metrics.inc_direct_exec();
        self.runtime.record_direct_activity(&node_id, &req.sandbox);
        self.runtime.notify_node_data_rpc(&node_id);

        let node_req = crate::NodeExecRequest {
            operation_id: op_id.clone(),
            sandbox: req.sandbox.clone(),
            generation: record.runtime_generation,
            fence_token: record.fence_token,
            request: ExecRequest {
                request_id: req.request_id,
                program: req.program.clone(),
                args: req.args.clone(),
                cwd: req.cwd.clone(),
                env: req.env.clone(),
                timeout_ms: req.timeout_ms,
            },
        };

        if wait_ms == 0 {
            return Some(HttpResponse::json(
                200,
                ExecOperationView {
                    operation_id: &op_id,
                    replayed: false,
                    sandbox: RecordView::from_record(&record),
                    request: &node_req,
                    phase: Some(OperationPhase::Running),
                    error: None,
                    result: None,
                },
            ));
        }

        match tokio::time::timeout(Duration::from_millis(wait_ms), pending.result_rx).await {
            Ok(Ok(DataRpcResultPayload::Exec {
                stdout,
                stderr,
                exit_code,
                error,
            })) => {
                let phase = if error.is_some() {
                    OperationPhase::Failed
                } else {
                    OperationPhase::Succeeded
                };
                let persisted_result = crate::PersistedExecResult {
                    operation_id: op_id.clone(),
                    request_id: req.request_id,
                    stdout,
                    stderr,
                    exit_code,
                    error: error.clone(),
                };
                Some(HttpResponse::json(
                    200,
                    ExecOperationView {
                        operation_id: &op_id,
                        replayed: false,
                        sandbox: RecordView::from_record(&record),
                        request: &node_req,
                        phase: Some(phase),
                        error: error.as_deref(),
                        result: Some(&persisted_result),
                    },
                ))
            }
            Ok(Ok(DataRpcResultPayload::Error { status, message })) => {
                if status == 404 && from_cache {
                    self.runtime.route_cache.invalidate(&req.sandbox);
                    self.runtime
                        .direct_exec_rpc_to_op
                        .pin()
                        .remove(&pending.rpc_id);
                    self.runtime.direct_execs.remove(&op_id);
                    return None;
                }
                Some(HttpResponse::json(
                    200,
                    ExecOperationView {
                        operation_id: &op_id,
                        replayed: false,
                        sandbox: RecordView::from_record(&record),
                        request: &node_req,
                        phase: Some(OperationPhase::Failed),
                        error: Some(&message),
                        result: None,
                    },
                ))
            }
            Ok(Ok(_)) => Some(HttpResponse::error(
                502,
                "unexpected worker data RPC payload for direct exec",
            )),
            Ok(Err(_)) | Err(_) => {
                // Command is still running on the worker; keep `direct_exec_rpc_to_op`
                // and `direct_execs` alive so subsequent `GET /v1/exec/{id}`, `/stream`,
                // and `/signal` receive live chunks and the final result with zero DB I/O.
                Some(HttpResponse::json(
                    200,
                    ExecOperationView {
                        operation_id: &op_id,
                        replayed: false,
                        sandbox: RecordView::from_record(&record),
                        request: &node_req,
                        phase: Some(OperationPhase::Running),
                        error: None,
                        result: None,
                    },
                ))
            }
        }
    }

    async fn handle_post_exec_async(
        &self,
        mut req: ExecRequestBody,
        query_wait_ms: Option<u64>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(tenant) => tenant,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        if let Err(resp) =
            check_egress_quota(&*self.repo, &*self.audit_store, &self.config, &tenant).await
        {
            return resp;
        }
        let wait_ms = req
            .wait_ms
            .or(query_wait_ms)
            .unwrap_or(0)
            .min(MAX_LONG_POLL_WAIT_MS);
        if let Some(resp) = self
            .try_handle_direct_exec_async(&req, &tenant, wait_ms)
            .await
        {
            return resp;
        }
        req.tenant = Some(tenant);
        let op = match self.submit_exec_async(req).await {
            Ok(op) => op,
            Err(error) => return error_response(error),
        };
        if wait_ms == 0 {
            return HttpResponse::json(200, ExecOperationView::from_operation(&op));
        }
        match self
            .wait_for_operation_async(&op.operation_id, wait_ms)
            .await
        {
            Ok(Some((persisted_op, persisted_result))) => HttpResponse::json(
                200,
                ExecOperationView::with_status(&op, &persisted_op, persisted_result.as_ref()),
            ),
            Ok(None) => HttpResponse::json(200, ExecOperationView::from_operation(&op)),
            Err(error) => error_response(error),
        }
    }

    async fn handle_get_exec_async(
        &self,
        op_id: &str,
        wait_ms: u64,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        if let Some(snap) = self.runtime.direct_execs.get(op_id) {
            if let Err(err) = principal.check_tenant_access(&snap.tenant) {
                return HttpResponse::error(err.status_code(), err.message());
            }
            let latest = if wait_ms == 0 || is_terminal_phase(snap.phase) {
                snap
            } else {
                self.runtime
                    .direct_execs
                    .wait(op_id, wait_ms)
                    .await
                    .unwrap_or(snap)
            };
            return exec_status_response_direct(&latest);
        }
        match self.get_operation_async(op_id).await {
            Ok(Some((op, _))) if op.kind != OperationKind::Exec => {
                return HttpResponse::error(404, "exec operation not found");
            }
            Ok(None) => return HttpResponse::error(404, "exec operation not found"),
            Ok(Some((op, res))) => {
                if let Err(err) = principal.check_tenant_access(&op.tenant) {
                    return HttpResponse::error(err.status_code(), err.message());
                }
                if wait_ms == 0 || is_terminal_phase(op.phase) {
                    return exec_status_response_ctrl(Ok(Some((op, res))));
                }
            }
            Err(error) => return error_response(error),
        }
        exec_status_response_ctrl(self.wait_for_operation_async(op_id, wait_ms).await)
    }

    async fn handle_get_exec_stream_async(
        &self,
        op_id: &str,
        wait_ms: u64,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        if let Some(snap) = self.runtime.direct_execs.get(op_id) {
            if let Err(err) = principal.check_tenant_access(&snap.tenant) {
                return HttpResponse::error(err.status_code(), err.message());
            }
            let latest = if wait_ms == 0 || is_terminal_phase(snap.phase) {
                snap
            } else {
                self.runtime
                    .direct_execs
                    .wait(op_id, wait_ms)
                    .await
                    .unwrap_or(snap)
            };
            return build_direct_exec_stream_response(&latest);
        }
        let state = match self.get_operation_async(op_id).await {
            Ok(Some((op, _))) if op.kind != OperationKind::Exec => {
                return HttpResponse::error(404, "exec operation not found");
            }
            Ok(None) => return HttpResponse::error(404, "exec operation not found"),
            Ok(Some((op, res))) => {
                if let Err(err) = principal.check_tenant_access(&op.tenant) {
                    return HttpResponse::error(err.status_code(), err.message());
                }
                if wait_ms == 0 || is_terminal_phase(op.phase) {
                    Some((op, res))
                } else {
                    match self.wait_for_operation_async(op_id, wait_ms).await {
                        Ok(found) => found,
                        Err(error) => return error_response(error),
                    }
                }
            }
            Err(error) => return error_response(error),
        };
        match state {
            Some((op, res)) if op.kind == OperationKind::Exec => {
                build_exec_stream_response(&op, res.as_ref())
            }
            _ => HttpResponse::error(404, "exec operation not found"),
        }
    }

    fn handle_post_exec_chunk(
        &self,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let req: ExecChunkRequest = match serde_json::from_slice(body) {
            Ok(req) => req,
            Err(error) => {
                return HttpResponse::error(400, format!("invalid exec chunk request: {error}"));
            }
        };
        if let Err((status, msg)) =
            self.config
                .node_auth_valid(req.registration_token.as_deref(), peer_tls, None)
        {
            return HttpResponse::error(status, msg);
        }
        if req.operation_id.trim().is_empty() {
            return HttpResponse::error(400, "operation_id must not be empty");
        }
        self.runtime.metrics.inc_exec_stream_chunk();
        self.runtime
            .exec_streams
            .push_chunk(&req.operation_id, req.stream, req.data);
        HttpResponse::static_json(200, ACCEPTED_JSON)
    }

    fn handle_post_exec_signal_event(
        &self,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let req: ExecSignalEventRequest = match serde_json::from_slice(body) {
            Ok(req) => req,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid exec signal event request: {error}"),
                );
            }
        };
        if let Err((status, msg)) =
            self.config
                .node_auth_valid(req.registration_token.as_deref(), peer_tls, None)
        {
            return HttpResponse::error(status, msg);
        }
        self.runtime.exec_signals.complete(req.event);
        HttpResponse::static_json(200, ACCEPTED_JSON)
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_post_exec_signal_async(
        &self,
        op_id: &str,
        default_signal: ExecSignal,
        body: &[u8],
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let parsed: ExecSignalRequest = if body.iter().all(u8::is_ascii_whitespace) {
            ExecSignalRequest::default()
        } else {
            match serde_json::from_slice(body) {
                Ok(req) => req,
                Err(error) => {
                    return HttpResponse::error(
                        400,
                        format!("invalid exec signal request: {error}"),
                    );
                }
            }
        };
        let signal = match parsed.signal.as_deref() {
            Some(raw) => match ExecSignal::parse_name(raw) {
                Ok(sig) => sig,
                Err(err) => return HttpResponse::error(400, err),
            },
            None => default_signal,
        };
        let wait_ms = parsed
            .wait_ms
            .or_else(|| parse_wait_ms_opt(query))
            .unwrap_or(DEFAULT_SIGNAL_WAIT_MS)
            .min(MAX_LONG_POLL_WAIT_MS);

        let (op_tenant, op_sandbox, op_node_id, op_request_id) =
            if let Some(snap) = self.runtime.direct_execs.get(op_id) {
                if let Err(err) = principal.check_tenant_access(&snap.tenant) {
                    return HttpResponse::error(err.status_code(), err.message());
                }
                if is_terminal_phase(snap.phase) {
                    return HttpResponse::json(
                        200,
                        ExecSignalResponse {
                            operation_id: op_id,
                            signal: signal.posix_name(),
                            delivered: false,
                            pid: None,
                            already_finished: true,
                            error: None,
                        },
                    );
                }
                (snap.tenant, snap.sandbox, snap.node_id, snap.request_id)
            } else {
                let op = match self.get_operation_async(op_id).await {
                    Ok(Some((op, _))) if op.kind == OperationKind::Exec => op,
                    Ok(Some(_) | None) => {
                        return HttpResponse::error(404, "exec operation not found");
                    }
                    Err(error) => return error_response(error),
                };
                if let Err(err) = principal.check_tenant_access(&op.tenant) {
                    return HttpResponse::error(err.status_code(), err.message());
                }
                if is_terminal_phase(op.phase) {
                    return HttpResponse::json(
                        200,
                        ExecSignalResponse {
                            operation_id: op_id,
                            signal: signal.posix_name(),
                            delivered: false,
                            pid: None,
                            already_finished: true,
                            error: None,
                        },
                    );
                }
                let node_id = match self
                    .resolve_running_sandbox_node(&op.tenant, &op.sandbox)
                    .await
                {
                    Ok(node) => node,
                    Err(resp) => return resp,
                };
                (op.tenant, op.sandbox, node_id, 0)
            };

        self.runtime.metrics.inc_exec_signal();
        let (signal_id, rx) = self.runtime.exec_signals.enqueue(
            &op_node_id,
            op_tenant,
            op_sandbox,
            op_id.to_owned(),
            op_request_id,
            signal,
        );
        self.runtime.notify_node_data_rpc(&op_node_id);
        let node_id = op_node_id;

        if wait_ms == 0 {
            return HttpResponse::json(
                202,
                ExecSignalResponse {
                    operation_id: op_id,
                    signal: signal.posix_name(),
                    delivered: false,
                    pid: None,
                    already_finished: false,
                    error: None,
                },
            );
        }

        if let Ok(Ok(event)) = tokio::time::timeout(Duration::from_millis(wait_ms), rx).await {
            HttpResponse::json(
                200,
                ExecSignalResponse {
                    operation_id: op_id,
                    signal: signal.posix_name(),
                    delivered: event.delivered,
                    pid: event.pid,
                    already_finished: false,
                    error: event.error,
                },
            )
        } else {
            self.runtime.exec_signals.drop_waiter(&signal_id);
            HttpResponse::json(
                202,
                ExecSignalResponse {
                    operation_id: op_id,
                    signal: signal.posix_name(),
                    delivered: false,
                    pid: None,
                    already_finished: false,
                    error: Some(format!(
                        "signal {} queued for worker {node_id}; timed out waiting {wait_ms}ms for delivery confirmation",
                        signal.posix_name()
                    )),
                },
            )
        }
    }

    async fn resolve_running_sandbox_route_uncached(
        &self,
        tenant: &str,
        sandbox_id: &str,
    ) -> Result<(crate::SandboxRecord, String), HttpResponse> {
        let sandbox = match self.repo.find_sandbox_by_id(sandbox_id).await {
            Ok(Some(sb)) if sb.tenant == tenant => sb,
            Ok(_) => return Err(HttpResponse::error(404, "sandbox not found")),
            Err(error) => return Err(error_response(ControlError::Store(error))),
        };
        if sandbox.observed != SandboxStateWire::Running {
            self.runtime.route_cache.invalidate(sandbox_id);
            return Err(HttpResponse::error(
                409,
                format!(
                    "sandbox {sandbox_id} must be Running for direct fs/archive RPCs (observed={:?})",
                    sandbox.observed
                ),
            ));
        }
        let Some(node_id) = sandbox.assigned_node.clone() else {
            self.runtime.route_cache.invalidate(sandbox_id);
            return Err(HttpResponse::error(
                409,
                format!("sandbox {sandbox_id} has no assigned node"),
            ));
        };
        let record = sandbox.to_public().map_err(error_response)?;
        self.runtime.route_cache.put(sandbox_id, &record, &node_id);
        Ok((record, node_id))
    }

    async fn resolve_running_sandbox_route(
        &self,
        tenant: &str,
        sandbox_id: &str,
    ) -> Result<(crate::SandboxRecord, String, bool), HttpResponse> {
        if let Some(cached) = self.runtime.route_cache.get(sandbox_id, tenant) {
            self.runtime.metrics.inc_route_cache_hit();
            return Ok((cached.record, cached.node_id, true));
        }
        if self.runtime.route_cache.is_enabled() {
            self.runtime.metrics.inc_route_cache_miss();
        }
        let (record, node_id) = self
            .resolve_running_sandbox_route_uncached(tenant, sandbox_id)
            .await?;
        Ok((record, node_id, false))
    }

    async fn resolve_running_sandbox_node(
        &self,
        tenant: &str,
        sandbox_id: &str,
    ) -> Result<String, HttpResponse> {
        let (_, node_id, _) = self
            .resolve_running_sandbox_route(tenant, sandbox_id)
            .await?;
        Ok(node_id)
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_sandbox_data_rpc_async(
        &self,
        method: &str,
        sandbox_id: &str,
        subpath: &str,
        query: Option<&str>,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let Some(raw_path) = parse_query_string(query, "path") else {
            return HttpResponse::error(400, "missing required query parameter `path`");
        };
        let path = percent_decode_query_value(&raw_path);
        if !path.starts_with('/') || path.as_bytes().contains(&0) {
            return HttpResponse::error(
                400,
                format!("path must be a clean absolute path: {path:?}"),
            );
        }

        let (_, mut node_id, mut from_cache) = match self
            .resolve_running_sandbox_route(&tenant, sandbox_id)
            .await
        {
            Ok(resolved) => resolved,
            Err(resp) => return resp,
        };
        let wait_ms = parse_wait_ms_opt(query)
            .unwrap_or(DEFAULT_DATA_RPC_TIMEOUT_MS)
            .clamp(1_000, 120_000);

        let (kind, upload_body) = match (method, subpath) {
            ("GET", "/fs") => (
                SandboxDataRpcKind::FsRead {
                    path,
                    max_bytes: parse_query_u64(query, "max_bytes"),
                },
                None,
            ),
            ("PUT", "/fs") => {
                let create_parents = parse_query_bool(query, "create_parents").unwrap_or(false);
                let mode = parse_query_u32(query, "mode");
                (
                    SandboxDataRpcKind::FsWrite {
                        path,
                        mode,
                        create_parents,
                    },
                    Some(Bytes::copy_from_slice(body)),
                )
            }
            ("GET", "/fs/stat") => (SandboxDataRpcKind::FsStat { path }, None),
            ("GET", "/fs/list") => (SandboxDataRpcKind::FsList { path }, None),
            ("PUT", "/archive") => {
                let create_parents = parse_query_bool(query, "create_parents").unwrap_or(false);
                let max_bytes = parse_query_u64(query, "max_bytes");
                (
                    SandboxDataRpcKind::ArchiveUpload {
                        dest_dir: path,
                        create_parents,
                        max_bytes,
                    },
                    Some(Bytes::copy_from_slice(body)),
                )
            }
            _ => {
                return HttpResponse::error(405, "method not allowed for sandbox fs/archive route");
            }
        };

        loop {
            self.runtime.metrics.inc_data_rpc();
            let pending = self.runtime.data_rpcs.enqueue(
                &node_id,
                tenant.clone(),
                sandbox_id.to_owned(),
                kind.clone(),
                upload_body.clone(),
            );
            self.runtime.record_direct_activity(&node_id, sandbox_id);
            self.runtime.notify_node_data_rpc(&node_id);

            match tokio::time::timeout(Duration::from_millis(wait_ms), pending.result_rx).await {
                Ok(Ok(DataRpcResultPayload::FsRead { data, truncated })) => {
                    return HttpResponse::binary(
                        200,
                        "application/octet-stream",
                        data,
                        Some(truncated),
                    );
                }
                Ok(Ok(DataRpcResultPayload::FsWritten { bytes })) => {
                    return HttpResponse::json(200, FsWriteResponse { bytes });
                }
                Ok(Ok(DataRpcResultPayload::FsStat {
                    exists,
                    is_dir,
                    is_file,
                    size_bytes,
                    mode,
                })) => {
                    return HttpResponse::json(
                        200,
                        FsStatResponse {
                            exists,
                            is_dir,
                            is_file,
                            size_bytes,
                            mode,
                        },
                    );
                }
                Ok(Ok(DataRpcResultPayload::FsList { entries })) => {
                    return HttpResponse::json(200, FsListResponse { entries });
                }
                Ok(Ok(DataRpcResultPayload::ArchiveFinished {
                    total_bytes,
                    entries,
                })) => {
                    return HttpResponse::json(
                        200,
                        ArchiveTransferResponse {
                            total_bytes,
                            entries,
                        },
                    );
                }
                Ok(Ok(DataRpcResultPayload::Error { status, message })) => {
                    if status == 404 && from_cache {
                        self.runtime.route_cache.invalidate(sandbox_id);
                        from_cache = false;
                        match self
                            .resolve_running_sandbox_route_uncached(&tenant, sandbox_id)
                            .await
                        {
                            Ok((_, fresh_node)) if fresh_node != node_id => {
                                node_id = fresh_node;
                                continue;
                            }
                            Err(resp) => return resp,
                            Ok(_) => {}
                        }
                    }
                    return HttpResponse::error(if status == 0 { 400 } else { status }, message);
                }
                Ok(Ok(
                    DataRpcResultPayload::Exec { .. }
                    | DataRpcResultPayload::MountFlush(_)
                    | DataRpcResultPayload::MountDiff(_)
                    | DataRpcResultPayload::MountRollback(_)
                    | DataRpcResultPayload::MountInvalidate(_)
                    | DataRpcResultPayload::MountAttach { .. }
                    | DataRpcResultPayload::MountDetach { .. }
                    | DataRpcResultPayload::EgressProxyUpdated { .. },
                )) => {
                    return HttpResponse::error(
                        502,
                        "unexpected payload returned for fs/archive data RPC",
                    );
                }
                Ok(Err(_)) | Err(_) => {
                    self.runtime.data_rpcs.cleanup(&pending.rpc_id);
                    return HttpResponse::error(
                        504,
                        format!("timed out waiting for worker {node_id} to complete data RPC"),
                    );
                }
            }
        }
    }

    async fn resolve_vfs_sandbox_route_uncached(
        &self,
        tenant: &str,
        sandbox_id: &str,
    ) -> Result<(crate::SandboxRecord, String), HttpResponse> {
        let sandbox = match self.repo.find_sandbox_by_id(sandbox_id).await {
            Ok(Some(sb)) if sb.tenant == tenant => sb,
            Ok(_) => return Err(HttpResponse::error(404, "sandbox not found")),
            Err(error) => return Err(error_response(ControlError::Store(error))),
        };
        if !matches!(
            sandbox.observed,
            SandboxStateWire::Running | SandboxStateWire::Dormant
        ) {
            return Err(HttpResponse::error(
                409,
                format!(
                    "sandbox {sandbox_id} must be Running or Dormant for VFS mount RPCs (observed={:?})",
                    sandbox.observed
                ),
            ));
        }
        let Some(node_id) = sandbox.assigned_node.clone() else {
            return Err(HttpResponse::error(
                409,
                format!("sandbox {sandbox_id} has no assigned node"),
            ));
        };
        let record = sandbox.to_public().map_err(error_response)?;
        Ok((record, node_id))
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_sandbox_mount_rpc_async(
        &self,
        method: &str,
        sandbox_id: &str,
        tail: &str,
        query: Option<&str>,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct FlushBody {
            #[serde(default)]
            fence_token: Option<u64>,
        }
        #[derive(Deserialize)]
        struct InvalidateBody {
            #[serde(default)]
            prefix: Option<String>,
        }
        #[derive(Serialize)]
        struct MountAttachResponse {
            mount_name: String,
            mount_path: String,
            attached: bool,
        }
        #[derive(Serialize)]
        struct MountDetachResponse {
            mount_name: String,
            detached: bool,
        }

        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };

        let (record, node_id) = match self
            .resolve_vfs_sandbox_route_uncached(&tenant, sandbox_id)
            .await
        {
            Ok(resolved) => resolved,
            Err(resp) => return resp,
        };
        let wait_ms = parse_wait_ms_opt(query)
            .unwrap_or(DEFAULT_DATA_RPC_TIMEOUT_MS)
            .clamp(1_000, 120_000);

        let kind = if tail.is_empty() {
            if method != "POST" {
                return HttpResponse::error(405, "use POST /v1/sandboxes/{id}/mounts to attach");
            }
            let mount: crate::MountSpec = match serde_json::from_slice(body) {
                Ok(spec) => spec,
                Err(error) => {
                    return HttpResponse::error(400, format!("invalid mount spec: {error}"));
                }
            };
            if let Err(err) = crate::validate_mount_specs(std::slice::from_ref(&mount)) {
                return error_response(err);
            }
            let fence_token = parse_query_u64(query, "fence_token").unwrap_or(record.fence_token);
            SandboxDataRpcKind::MountAttach {
                mount: Box::new(mount),
                fence_token,
            }
        } else if let Some(rest) = tail.strip_prefix('/') {
            let parts: Vec<&str> = rest.split('/').collect();
            match (method, parts.as_slice()) {
                ("DELETE", [mount_name]) if !mount_name.is_empty() => {
                    let fence_token =
                        parse_query_u64(query, "fence_token").unwrap_or(record.fence_token);
                    SandboxDataRpcKind::MountDetach {
                        mount_name: percent_decode_query_value(mount_name),
                        fence_token,
                    }
                }
                ("POST", [mount_name, "flush"]) if !mount_name.is_empty() => {
                    let body_fence = if body.is_empty() {
                        None
                    } else {
                        match serde_json::from_slice::<FlushBody>(body) {
                            Ok(parsed) => parsed.fence_token,
                            Err(error) => {
                                return HttpResponse::error(
                                    400,
                                    format!("invalid flush request body: {error}"),
                                );
                            }
                        }
                    };
                    let fence_token = body_fence
                        .or_else(|| parse_query_u64(query, "fence_token"))
                        .unwrap_or(record.fence_token);
                    SandboxDataRpcKind::MountFlush {
                        mount_name: percent_decode_query_value(mount_name),
                        fence_token,
                    }
                }
                ("GET", [mount_name, "diff"]) if !mount_name.is_empty() => {
                    SandboxDataRpcKind::MountDiff {
                        mount_name: percent_decode_query_value(mount_name),
                    }
                }
                ("POST", [mount_name, "rollback"]) if !mount_name.is_empty() => {
                    SandboxDataRpcKind::MountRollback {
                        mount_name: percent_decode_query_value(mount_name),
                    }
                }
                ("POST", [mount_name, "invalidate"]) if !mount_name.is_empty() => {
                    let body_prefix = if body.is_empty() {
                        None
                    } else {
                        match serde_json::from_slice::<InvalidateBody>(body) {
                            Ok(parsed) => parsed.prefix,
                            Err(error) => {
                                return HttpResponse::error(
                                    400,
                                    format!("invalid invalidate request body: {error}"),
                                );
                            }
                        }
                    };
                    let prefix = body_prefix.or_else(|| {
                        parse_query_string(query, "prefix")
                            .map(|raw| percent_decode_query_value(&raw))
                    });
                    SandboxDataRpcKind::MountInvalidate {
                        mount_name: percent_decode_query_value(mount_name),
                        prefix,
                    }
                }
                _ => {
                    return HttpResponse::error(404, "unknown sandbox mount route");
                }
            }
        } else {
            return HttpResponse::error(404, "unknown sandbox mount route");
        };

        self.runtime.metrics.inc_data_rpc();
        let pending =
            self.runtime
                .data_rpcs
                .enqueue(&node_id, tenant, sandbox_id.to_owned(), kind, None);
        self.runtime.record_direct_activity(&node_id, sandbox_id);
        self.runtime.notify_node_data_rpc(&node_id);

        match tokio::time::timeout(Duration::from_millis(wait_ms), pending.result_rx).await {
            Ok(Ok(DataRpcResultPayload::MountFlush(report))) => HttpResponse::json(200, report),
            Ok(Ok(DataRpcResultPayload::MountDiff(report))) => HttpResponse::json(200, report),
            Ok(Ok(DataRpcResultPayload::MountRollback(report))) => HttpResponse::json(200, report),
            Ok(Ok(DataRpcResultPayload::MountInvalidate(report))) => {
                HttpResponse::json(200, report)
            }
            Ok(Ok(DataRpcResultPayload::MountAttach {
                mount_name,
                mount_path,
            })) => HttpResponse::json(
                200,
                MountAttachResponse {
                    mount_name,
                    mount_path,
                    attached: true,
                },
            ),
            Ok(Ok(DataRpcResultPayload::MountDetach { mount_name })) => HttpResponse::json(
                200,
                MountDetachResponse {
                    mount_name,
                    detached: true,
                },
            ),
            Ok(Ok(DataRpcResultPayload::Error { status, message })) => {
                HttpResponse::error(if status == 0 { 400 } else { status }, message)
            }
            Ok(Ok(_)) => HttpResponse::error(
                502,
                "unexpected payload returned for sandbox mount data RPC",
            ),
            Ok(Err(_)) | Err(_) => {
                self.runtime.data_rpcs.cleanup(&pending.rpc_id);
                HttpResponse::error(
                    504,
                    format!("timed out waiting for worker {node_id} to complete mount RPC"),
                )
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_sandbox_network_update_async(
        &self,
        method: &str,
        sandbox_id: &str,
        tail: &str,
        query: Option<&str>,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct NetworkPatchBody {
            #[serde(default)]
            network: Option<NetworkPolicy>,
            #[serde(default, deserialize_with = "deserialize_nullable_patch")]
            upstream_proxy: NullablePatch<crate::UpstreamProxyPolicy>,
            #[serde(default)]
            drain_active: bool,
        }

        #[derive(Deserialize)]
        struct UpstreamProxyPutBody {
            #[serde(default)]
            upstream_proxy: Option<crate::UpstreamProxyPolicy>,
            #[serde(default)]
            drain_active: bool,
        }

        #[derive(Serialize)]
        struct NetworkPolicyUpdateResponse<'a> {
            sandbox: RecordView<'a>,
            live_reloaded: bool,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            upstream_route_id: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            upstream_proxy_host: Option<String>,
            drained_active: bool,
        }

        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let sb_id = match SandboxId::new(sandbox_id.to_owned()) {
            Ok(id) => id,
            Err(err) => return HttpResponse::error(400, format!("invalid sandbox id: {err}")),
        };
        let key = match SandboxKey::new(tenant.clone(), sb_id) {
            Ok(k) => k,
            Err(err) => return error_response(err),
        };

        let existing = match self.repo.get_public_sandbox(&key).await {
            Ok(record) => record,
            Err(err) => return error_response(err),
        };

        let (updated_network, drain_active) = match (method, tail) {
            ("PATCH" | "PUT", "") => {
                let patch: NetworkPatchBody = match serde_json::from_slice(body) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid network policy update body: {err}"),
                        );
                    }
                };
                if patch.network.is_none()
                    && matches!(patch.upstream_proxy, NullablePatch::Unchanged)
                {
                    return HttpResponse::error(
                        400,
                        "request body must specify `network` and/or `upstream_proxy`",
                    );
                }
                let mut next = patch
                    .network
                    .unwrap_or_else(|| existing.policy.network.clone());
                match patch.upstream_proxy {
                    NullablePatch::Unchanged => {}
                    NullablePatch::Clear => next.upstream_proxy = None,
                    NullablePatch::Set(value) => next.upstream_proxy = Some(value),
                }
                (next, patch.drain_active)
            }
            ("PUT" | "PATCH", "/upstream-proxy") => {
                let put: UpstreamProxyPutBody = match serde_json::from_slice(body) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid upstream_proxy update body: {err}"),
                        );
                    }
                };
                let mut next = existing.policy.network.clone();
                next.upstream_proxy = put.upstream_proxy;
                (next, put.drain_active)
            }
            ("DELETE", "/upstream-proxy") => {
                let drain = parse_query_bool(query, "drain_active").unwrap_or(false);
                let mut next = existing.policy.network.clone();
                next.upstream_proxy = None;
                (next, drain)
            }
            _ => {
                return HttpResponse::error(
                    405,
                    "use PATCH /v1/sandboxes/{id}/network or PUT/DELETE /v1/sandboxes/{id}/network/upstream-proxy",
                );
            }
        };

        if let Err(err) = crate::validate_network_policy(&updated_network) {
            return error_response(err);
        }

        let now_ms = unix_now_ms();
        let updated_sandbox = match self
            .repo
            .update_sandbox_network_policy(&key, &updated_network, now_ms)
            .await
        {
            Ok(record) => record,
            Err(err) => return error_response(err),
        };

        let expected_route_id = updated_network
            .upstream_proxy
            .as_ref()
            .and_then(|u| u.route_id.clone());
        let expected_proxy_host = updated_network
            .upstream_proxy
            .as_ref()
            .and_then(crate::UpstreamProxyPolicy::anonymized_endpoint);

        // Audit only anonymized route metadata — NEVER credentials or raw session keys.
        let audit_details = serde_json::json!({
            "drain_active": drain_active,
            "upstream_route_id": expected_route_id,
            "upstream_proxy_host": expected_proxy_host,
        });
        let _ = self
            .repo
            .record_audit(
                &tenant,
                sandbox_id,
                "sandbox.network_policy.updated",
                &principal.subject,
                now_ms,
                None,
                &audit_details,
            )
            .await;

        let mut live_reloaded = false;
        let mut upstream_route_id = expected_route_id;
        let mut upstream_proxy_host = expected_proxy_host;
        let mut drained_active = false;

        if updated_sandbox.observed == mabox_core::SandboxState::Running
            && let Some(node_id) = updated_sandbox.assigned_node.as_ref()
        {
            let wait_ms = parse_wait_ms_opt(query)
                .unwrap_or(DEFAULT_DATA_RPC_TIMEOUT_MS)
                .clamp(1_000, 120_000);
            let kind = SandboxDataRpcKind::UpdateEgressProxy {
                network: Box::new(updated_network),
                drain_active,
                fence_token: updated_sandbox.fence_token,
            };
            self.runtime.metrics.inc_data_rpc();
            let pending = self.runtime.data_rpcs.enqueue(
                node_id.as_str(),
                tenant,
                sandbox_id.to_owned(),
                kind,
                None,
            );
            self.runtime
                .record_direct_activity(node_id.as_str(), sandbox_id);
            self.runtime.notify_node_data_rpc(node_id.as_str());

            match tokio::time::timeout(Duration::from_millis(wait_ms), pending.result_rx).await {
                Ok(Ok(DataRpcResultPayload::EgressProxyUpdated {
                    upstream_route_id: r_id,
                    upstream_proxy_host: r_host,
                    drained_active: r_drained,
                })) => {
                    live_reloaded = true;
                    upstream_route_id = r_id;
                    upstream_proxy_host = r_host;
                    drained_active = r_drained;
                }
                Ok(Ok(DataRpcResultPayload::Error { status, message })) => {
                    return HttpResponse::error(if status == 0 { 400 } else { status }, message);
                }
                Ok(Ok(_)) => {
                    return HttpResponse::error(
                        502,
                        "unexpected payload returned for egress proxy hot-reload RPC",
                    );
                }
                Ok(Err(_)) | Err(_) => {
                    self.runtime.data_rpcs.cleanup(&pending.rpc_id);
                    return HttpResponse::error(
                        504,
                        format!(
                            "timed out waiting for worker {} to hot-reload egress proxy policy",
                            node_id.as_str()
                        ),
                    );
                }
            }
        }

        HttpResponse::json(
            200,
            NetworkPolicyUpdateResponse {
                sandbox: RecordView::from_record(&updated_sandbox),
                live_reloaded,
                upstream_route_id,
                upstream_proxy_host,
                drained_active,
            },
        )
    }

    async fn handle_worker_data_rpc_route_async(
        &self,
        method: &str,
        rest: &str,
        query: Option<&str>,
        node_token_header: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
        body: &[u8],
    ) -> HttpResponse {
        let Some((rpc_id, tail)) = rest.split_once('/') else {
            return HttpResponse::error(404, "unknown worker data-rpc route");
        };
        if rpc_id.is_empty() {
            return HttpResponse::error(400, "rpc_id must not be empty");
        }
        let query_token = parse_query_string(query, "registration_token");
        let header_or_query_token = node_token_header.or(query_token.as_deref());

        match (method, tail) {
            ("GET", "body") => {
                if let Err((status, msg)) =
                    self.config
                        .node_auth_valid(header_or_query_token, peer_tls, None)
                {
                    return HttpResponse::error(status, msg);
                }
                match self.runtime.data_rpcs.take_upload_body(rpc_id) {
                    Some(bytes) => {
                        HttpResponse::binary(200, "application/octet-stream", bytes.to_vec(), None)
                    }
                    None => HttpResponse::error(404, "data RPC upload body not found"),
                }
            }
            ("POST", "chunk") => {
                if let Err((status, msg)) =
                    self.config
                        .node_auth_valid(header_or_query_token, peer_tls, None)
                {
                    return HttpResponse::error(status, msg);
                }
                let ok = self
                    .runtime
                    .data_rpcs
                    .push_download_chunk(rpc_id, Bytes::copy_from_slice(body))
                    .await;
                if ok {
                    HttpResponse::static_json(200, ACCEPTED_JSON)
                } else {
                    HttpResponse::error(404, "data RPC download stream not found or closed")
                }
            }
            ("POST", "complete") => {
                let req: DataRpcCompleteRequest = match serde_json::from_slice(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid data RPC complete payload: {error}"),
                        );
                    }
                };
                let token = req.registration_token.as_deref().or(header_or_query_token);
                if let Err((status, msg)) = self.config.node_auth_valid(token, peer_tls, None) {
                    return HttpResponse::error(status, msg);
                }
                self.runtime.complete_data_rpc(rpc_id, req.result);
                HttpResponse::static_json(200, ACCEPTED_JSON)
            }
            _ => HttpResponse::error(404, "unknown worker data-rpc route"),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_live_exec_stream_hyper(
        self: Arc<Self>,
        op_id: &str,
        wait_ms: u64,
        authorization: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> Response<ControlResponseBody> {
        let route_path = format!("/v1/exec/{op_id}/stream");
        let release_id = self.config.release_id.as_str();
        let draining = self.runtime.is_draining();
        let principal = match self
            .authenticate_request("GET", &route_path, authorization, peer_tls)
            .await
        {
            Ok(p) => p,
            Err(err) => {
                return HttpResponse::error(err.status_code(), err.message())
                    .into_hyper(release_id, draining);
            }
        };
        if let Err(err) = authorize_route(&principal, "GET", &route_path, None) {
            return HttpResponse::error(err.status_code(), err.message())
                .into_hyper(release_id, draining);
        }

        let (op_id_owned, is_direct) = if let Some(snap) = self.runtime.direct_execs.get(op_id) {
            if let Err(err) = principal.check_tenant_access(&snap.tenant) {
                return HttpResponse::error(err.status_code(), err.message())
                    .into_hyper(release_id, draining);
            }
            if is_terminal_phase(snap.phase) {
                return build_direct_exec_stream_response(&snap).into_hyper(release_id, draining);
            }
            (snap.operation_id, true)
        } else {
            let (op, res) = match self.get_operation_async(op_id).await {
                Ok(Some((op, res))) if op.kind == OperationKind::Exec => (op, res),
                Ok(Some(_) | None) => {
                    return HttpResponse::error(404, "exec operation not found")
                        .into_hyper(release_id, draining);
                }
                Err(error) => return error_response(error).into_hyper(release_id, draining),
            };
            if let Err(err) = principal.check_tenant_access(&op.tenant) {
                return HttpResponse::error(err.status_code(), err.message())
                    .into_hyper(release_id, draining);
            }
            if is_terminal_phase(op.phase) {
                return build_exec_stream_response(&op, res.as_ref())
                    .into_hyper(release_id, draining);
            }
            (op.id, false)
        };

        let state = self.runtime.exec_streams.get_or_create(&op_id_owned);
        let op_notify = self.runtime.op_notifier(&op_id_owned);
        let (tx, rx) = mpsc::channel::<Bytes>(64);
        let server = Arc::clone(&self);

        tokio::spawn(async move {
            let accepted = encode_exec_stream_event(ExecStreamEvent::Accepted {
                operation_id: &op_id_owned,
            });
            if tx.send(accepted).await.is_err() {
                return;
            }
            let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
            let mut cursor = 0_usize;
            loop {
                let notify = {
                    let guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                    Arc::clone(&guard.notify)
                };
                // Arm both notifiers BEFORE inspecting state to avoid missed wakeups.
                let chunk_notified = notify.notified();
                tokio::pin!(chunk_notified);
                chunk_notified.as_mut().enable();
                let op_woken = op_notify.notified();
                tokio::pin!(op_woken);
                op_woken.as_mut().enable();

                let (batch, completed, exit_code, error) = {
                    let guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                    let batch = guard.chunks[cursor..].to_vec();
                    cursor = guard.chunks.len();
                    (batch, guard.completed, guard.exit_code, guard.error.clone())
                };

                for chunk in batch {
                    let line = match chunk.stream {
                        OutputStream::Stdout => {
                            encode_exec_stream_event(ExecStreamEvent::Stdout { data: &chunk.data })
                        }
                        OutputStream::Stderr => {
                            encode_exec_stream_event(ExecStreamEvent::Stderr { data: &chunk.data })
                        }
                    };
                    if tx.send(line).await.is_err() {
                        return;
                    }
                }

                if completed {
                    if let Some(err_msg) = error.as_deref() {
                        let _ = tx
                            .send(encode_exec_stream_event(ExecStreamEvent::Error {
                                error: err_msg,
                            }))
                            .await;
                    } else if let Some(code) = exit_code {
                        let _ = tx
                            .send(encode_exec_stream_event(ExecStreamEvent::Finished {
                                exit_code: code,
                            }))
                            .await;
                    }
                    return;
                }

                // Fallback check against in-memory direct exec or durable repo.
                if is_direct {
                    if let Some(latest) = server.runtime.direct_execs.get(&op_id_owned)
                        && is_terminal_phase(latest.phase)
                    {
                        if let Some(exec_res) = latest.result {
                            if cursor == 0 {
                                if !exec_res.stdout.is_empty() {
                                    let _ = tx
                                        .send(encode_exec_stream_event(ExecStreamEvent::Stdout {
                                            data: &exec_res.stdout,
                                        }))
                                        .await;
                                }
                                if !exec_res.stderr.is_empty() {
                                    let _ = tx
                                        .send(encode_exec_stream_event(ExecStreamEvent::Stderr {
                                            data: &exec_res.stderr,
                                        }))
                                        .await;
                                }
                            }
                            if let Some(err_msg) = exec_res.error.as_deref() {
                                let _ = tx
                                    .send(encode_exec_stream_event(ExecStreamEvent::Error {
                                        error: err_msg,
                                    }))
                                    .await;
                            } else if let Some(code) = exec_res.exit_code {
                                let _ = tx
                                    .send(encode_exec_stream_event(ExecStreamEvent::Finished {
                                        exit_code: code,
                                    }))
                                    .await;
                            }
                        } else if latest.phase == OperationPhase::Failed {
                            let _ = tx
                                .send(encode_exec_stream_event(ExecStreamEvent::Error {
                                    error: latest.error.as_deref().unwrap_or("exec failed"),
                                }))
                                .await;
                        }
                        return;
                    }
                } else if let Ok(Some((latest_op, latest_res))) =
                    server.get_operation_async(&op_id_owned).await
                    && is_terminal_phase(latest_op.phase)
                    && (latest_res.is_some() || latest_op.phase == OperationPhase::Failed)
                {
                    if let Some(exec_res) = latest_res {
                        if cursor == 0 {
                            if !exec_res.stdout.is_empty() {
                                let _ = tx
                                    .send(encode_exec_stream_event(ExecStreamEvent::Stdout {
                                        data: &exec_res.stdout,
                                    }))
                                    .await;
                            }
                            if !exec_res.stderr.is_empty() {
                                let _ = tx
                                    .send(encode_exec_stream_event(ExecStreamEvent::Stderr {
                                        data: &exec_res.stderr,
                                    }))
                                    .await;
                            }
                        }
                        if let Some(err_msg) = exec_res.error.as_deref() {
                            let _ = tx
                                .send(encode_exec_stream_event(ExecStreamEvent::Error {
                                    error: err_msg,
                                }))
                                .await;
                        } else if let Some(code) = exec_res.exit_code {
                            let _ = tx
                                .send(encode_exec_stream_event(ExecStreamEvent::Finished {
                                    exit_code: code,
                                }))
                                .await;
                        }
                    } else if latest_op.phase == OperationPhase::Failed {
                        let _ = tx
                            .send(encode_exec_stream_event(ExecStreamEvent::Error {
                                error: latest_op.error.as_deref().unwrap_or("exec failed"),
                            }))
                            .await;
                    }
                    return;
                }

                if wait_ms == 0 || tokio::time::Instant::now() >= deadline {
                    return;
                }

                tokio::select! {
                    () = chunk_notified => {}
                    () = op_woken => {}
                    () = tokio::time::sleep_until(deadline) => return,
                }
            }
        });

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/x-ndjson")
            .header(CACHE_CONTROL, "no-cache")
            .header("X-Accel-Buffering", "no")
            .body(ChannelBody::new(rx).boxed())
            .expect("valid streaming exec response")
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_live_archive_download_hyper(
        self: Arc<Self>,
        sandbox_id: &str,
        query: Option<&str>,
        authorization: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> Response<ControlResponseBody> {
        let route_path = format!("/v1/sandboxes/{sandbox_id}/archive");
        let release_id = self.config.release_id.as_str();
        let draining = self.runtime.is_draining();
        let principal = match self
            .authenticate_request("GET", &route_path, authorization, peer_tls)
            .await
        {
            Ok(p) => p,
            Err(err) => {
                return HttpResponse::error(err.status_code(), err.message())
                    .into_hyper(release_id, draining);
            }
        };
        if let Err(err) = authorize_route(&principal, "GET", &route_path, None) {
            return HttpResponse::error(err.status_code(), err.message())
                .into_hyper(release_id, draining);
        }
        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => {
                return HttpResponse::error(err.status_code(), err.message())
                    .into_hyper(release_id, draining);
            }
        };
        let Some(raw_path) = parse_query_string(query, "path") else {
            return HttpResponse::error(400, "missing required query parameter `path`")
                .into_hyper(release_id, draining);
        };
        let path = percent_decode_query_value(&raw_path);
        if !path.starts_with('/') || path.as_bytes().contains(&0) {
            return HttpResponse::error(
                400,
                format!("path must be a clean absolute path: {path:?}"),
            )
            .into_hyper(release_id, draining);
        }
        let (_, mut node_id, mut from_cache) = match self
            .resolve_running_sandbox_route(&tenant, sandbox_id)
            .await
        {
            Ok(resolved) => resolved,
            Err(resp) => return resp.into_hyper(release_id, draining),
        };
        let wait_ms = parse_wait_ms_opt(query)
            .unwrap_or(DEFAULT_DATA_RPC_TIMEOUT_MS)
            .clamp(1_000, 120_000);
        let max_bytes = parse_query_u64(query, "max_bytes");

        let (rpc_id, mut download_rx, mut result_rx, first_chunk) = loop {
            self.runtime.metrics.inc_data_rpc();
            let mut pending = self.runtime.data_rpcs.enqueue(
                &node_id,
                tenant.clone(),
                sandbox_id.to_owned(),
                SandboxDataRpcKind::ArchiveDownload {
                    path: path.clone(),
                    max_bytes,
                },
                None,
            );
            self.runtime.record_direct_activity(&node_id, sandbox_id);
            self.runtime.notify_node_data_rpc(&node_id);

            let Some(mut download_rx) = pending.download_rx.take() else {
                self.runtime.data_rpcs.cleanup(&pending.rpc_id);
                return HttpResponse::error(500, "archive download stream channel missing")
                    .into_hyper(release_id, draining);
            };
            let mut result_rx = pending.result_rx;

            // Wait for either the first tar chunk OR an immediate worker error so
            // missing paths return HTTP 400/404 instead of an empty HTTP 200 stream.
            let initial = tokio::select! {
                chunk = download_rx.recv() => match chunk {
                    Some(bytes) => Ok(Some(bytes)),
                    None => match (&mut result_rx).await {
                        Ok(DataRpcResultPayload::Error { status, message }) => Err((status, message)),
                        Ok(DataRpcResultPayload::ArchiveFinished { .. }) => Ok(None),
                        _ => {
                            return HttpResponse::error(502, "archive download terminated unexpectedly")
                                .into_hyper(release_id, draining);
                        }
                    },
                },
                res = &mut result_rx => match res {
                    Ok(DataRpcResultPayload::Error { status, message }) => Err((status, message)),
                    Ok(DataRpcResultPayload::ArchiveFinished { .. }) => {
                        // Worker finished quickly; drain any chunk buffered in download_rx.
                        Ok(download_rx.try_recv().ok())
                    }
                    _ => {
                        return HttpResponse::error(502, "archive download failed")
                            .into_hyper(release_id, draining);
                    }
                },
                () = tokio::time::sleep(Duration::from_millis(wait_ms)) => {
                    self.runtime.data_rpcs.cleanup(&pending.rpc_id);
                    return HttpResponse::error(
                        504,
                        format!("timed out waiting for worker {node_id} to start archive stream"),
                    )
                    .into_hyper(release_id, draining);
                }
            };

            match initial {
                Ok(first_chunk) => break (pending.rpc_id, download_rx, result_rx, first_chunk),
                Err((status, message)) => {
                    if status == 404 && from_cache {
                        self.runtime.route_cache.invalidate(sandbox_id);
                        from_cache = false;
                        match self
                            .resolve_running_sandbox_route_uncached(&tenant, sandbox_id)
                            .await
                        {
                            Ok((_, fresh_node)) if fresh_node != node_id => {
                                node_id = fresh_node;
                                continue;
                            }
                            Err(resp) => return resp.into_hyper(release_id, draining),
                            Ok(_) => {}
                        }
                    }
                    return HttpResponse::error(if status == 0 { 400 } else { status }, message)
                        .into_hyper(release_id, draining);
                }
            }
        };

        let (tx, rx) = mpsc::channel::<Bytes>(32);
        let server = Arc::clone(&self);
        tokio::spawn(async move {
            if let Some(first) = first_chunk
                && tx.send(first).await.is_err()
            {
                server.runtime.data_rpcs.cleanup(&rpc_id);
                return;
            }
            while let Some(chunk) = download_rx.recv().await {
                if tx.send(chunk).await.is_err() {
                    server.runtime.data_rpcs.cleanup(&rpc_id);
                    return;
                }
            }
            let _ = result_rx.try_recv();
            server.runtime.data_rpcs.cleanup(&rpc_id);
        });

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/x-tar")
            .header(CACHE_CONTROL, "no-cache")
            .body(ChannelBody::new(rx).boxed())
            .expect("valid streaming archive response")
    }

    async fn handle_get_operation_async(
        &self,
        op_id: &str,
        wait_ms: u64,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        match self.get_operation_async(op_id).await {
            Ok(Some((op, res))) => {
                if let Err(err) = principal.check_tenant_access(&op.tenant) {
                    return HttpResponse::error(err.status_code(), err.message());
                }
                if wait_ms == 0 || is_terminal_phase(op.phase) {
                    return operation_status_response_ctrl(Ok(Some((op, res))));
                }
            }
            Ok(None) => return HttpResponse::error(404, "operation not found"),
            Err(error) => return error_response(error),
        }
        operation_status_response_ctrl(self.wait_for_operation_async(op_id, wait_ms).await)
    }

    async fn authenticate_request(
        &self,
        method: &str,
        route_path: &str,
        authorization: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> Result<AuthPrincipal, AuthError> {
        if let Some(auth_header) = authorization {
            let Some(bearer) = auth_header.strip_prefix("Bearer ").map(str::trim) else {
                return Err(AuthError::Unauthorized(
                    "malformed Authorization header; expected Bearer token".to_owned(),
                ));
            };
            if bearer.is_empty() {
                return Err(AuthError::Unauthorized(
                    "empty Authorization Bearer token".to_owned(),
                ));
            }
            if self.config.api_token_valid(Some(auth_header)) {
                return Ok(AuthPrincipal::admin("static-admin-token", "static_token"));
            }
            if let Some(jwt_cfg) = &self.config.jwt
                && !bearer.starts_with(API_KEY_TOKEN_PREFIX)
                && bearer.matches('.').count() == 2
            {
                return verify_jwt_hs256(bearer, jwt_cfg, unix_now_ms() / 1_000);
            }
            let now_ms = unix_now_ms();
            if let Some(principal) =
                verify_api_key_against_records(bearer, &self.config.bootstrap_api_keys, now_ms)
            {
                return Ok(principal);
            }
            if self.tenant_store.is_enabled() {
                if let Some(rest) = bearer.strip_prefix(API_KEY_TOKEN_PREFIX)
                    && let Some((key_id, _)) = rest.rsplit_once('.')
                {
                    return match self.tenant_store.get_api_key(key_id).await {
                        Ok(Some(record)) => {
                            verify_api_key_against_records(bearer, &[record], now_ms).ok_or_else(
                                || AuthError::Unauthorized("invalid control API token".to_owned()),
                            )
                        }
                        Ok(None) | Err(_) => Err(AuthError::Unauthorized(
                            "invalid control API token".to_owned(),
                        )),
                    };
                }
                if let Ok(records) = self.tenant_store.list_api_keys(None).await
                    && let Some(principal) =
                        verify_api_key_against_records(bearer, &records, now_ms)
                {
                    return Ok(principal);
                }
            }
            return Err(AuthError::Unauthorized(
                "invalid control API token".to_owned(),
            ));
        }

        if is_worker_route(method, route_path)
            && let Some(peer) = peer_tls
        {
            return Ok(AuthPrincipal::admin(peer.subject_label(), "mtls_worker"));
        }
        if self.config.require_api_token {
            return Err(AuthError::Unauthorized(
                "invalid control API token".to_owned(),
            ));
        }
        Ok(AuthPrincipal::admin("anonymous", "none"))
    }

    async fn dispatch_async(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
    ) -> HttpResponse {
        self.dispatch_async_with_peer(method, path, authorization, None, body)
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_get_metrics_async(&self) -> HttpResponse {
        let state_snapshot = self
            .repo
            .load_state()
            .await
            .ok()
            .map(|state| ControlStateMetricsSnapshot::from_control_state(&state));
        let body = self
            .runtime
            .metrics
            .render_prometheus(state_snapshot.as_ref());
        HttpResponse::text(200, PROMETHEUS_CONTENT_TYPE, body)
    }

    async fn dispatch_async_with_peer(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
        body: &[u8],
    ) -> HttpResponse {
        let started = Instant::now();
        let response = self
            .dispatch_async_with_peer_inner(method, path, authorization, peer_tls, body)
            .await;
        self.runtime
            .metrics
            .record_http_request(method, path, response.status, started.elapsed());
        response
    }

    #[allow(clippy::too_many_lines)]
    async fn dispatch_async_with_peer_inner(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        peer_tls: Option<&PeerTlsIdentity>,
        body: &[u8],
    ) -> HttpResponse {
        let (route_path, query) = split_path_and_query(path);
        // Liveness must never wait for any durable store operation.
        if method == "GET" && route_path == "/healthz" {
            return HttpResponse::static_json(200, HEALTHZ_OK_JSON);
        }
        if method == "GET" && route_path == "/readyz" {
            if self.runtime.is_draining() {
                return HttpResponse::static_json(503, READYZ_DRAINING_JSON);
            }
            if let Err(error) = self.repo.check_ready().await {
                return HttpResponse::error(503, error.to_string());
            }
            if let Err(error) = self.tenant_store.check_ready().await {
                return HttpResponse::error(503, error.to_string());
            }
            if let Err(error) = self.audit_store.check_ready().await {
                return HttpResponse::error(503, error.to_string());
            }
            return HttpResponse::static_json(200, READYZ_OK_JSON);
        }
        if method == "GET" && route_path == "/v1/version" {
            return HttpResponse::json(200, self.version_view());
        }
        if method == "GET" && route_path == "/metrics" && !self.config.metrics_require_auth {
            return self.handle_get_metrics_async().await;
        }
        let principal = match self
            .authenticate_request(method, route_path, authorization, peer_tls)
            .await
        {
            Ok(p) => p,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let command_op = if method == "POST" && route_path == "/v1/command" {
            serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_owned))
        } else {
            None
        };
        if let Err(err) = authorize_route(&principal, method, route_path, command_op.as_deref()) {
            return HttpResponse::error(err.status_code(), err.message());
        }
        if method == "GET" && route_path == "/metrics" {
            return self.handle_get_metrics_async().await;
        }
        if self.runtime.rate_limiter.is_enabled() && is_rate_limited_route(method, route_path) {
            let rl_tenant = extract_rate_limit_tenant(&principal, query, body);
            if let Err(exceeded) = self.runtime.rate_limiter.check_and_consume(&rl_tenant) {
                return HttpResponse::rate_limited(exceeded.to_string(), exceeded.retry_after_ms);
            }
        }
        if method == "GET" && route_path == "/v1/keys" {
            let tenant = parse_query_string(query, "tenant");
            return self.handle_list_api_keys_async(tenant.as_deref()).await;
        }
        if method == "POST" && route_path == "/v1/keys" {
            return self.handle_create_api_key_async(body).await;
        }
        if method == "DELETE"
            && let Some(key_id) = route_path.strip_prefix("/v1/keys/")
            && !key_id.is_empty()
            && !key_id.contains('/')
        {
            return self.handle_revoke_api_key_async(key_id).await;
        }
        if method == "GET" && route_path == "/v1/quotas" {
            let tenant =
                match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref()) {
                    Ok(t) => t,
                    Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                };
            return self.handle_get_quotas_async(&tenant).await;
        }
        if method == "GET" && route_path == "/v1/profiles" {
            return HttpResponse::json(
                200,
                ProfilesView {
                    profiles: self.config.profiles.list(),
                },
            );
        }
        if method == "GET" && route_path == "/v1/harnesses" {
            return HttpResponse::json(
                200,
                HarnessesView {
                    harnesses: self.config.harnesses.list(),
                },
            );
        }
        if method == "POST" && route_path == "/v1/harnesses" {
            let manifest: HarnessManifest = match serde_json::from_slice(body) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return HttpResponse::error(400, format!("invalid harness manifest: {error}"));
                }
            };
            return match self.config.harnesses.upsert(manifest) {
                Ok(harness) => HttpResponse::json(200, HarnessView { harness }),
                Err(error) => error_response(error),
            };
        }
        if let Some(raw_ref) = route_path.strip_prefix("/v1/harnesses/")
            && !raw_ref.is_empty()
            && !raw_ref.contains('/')
        {
            let decoded_ref = percent_decode_path_segment(raw_ref);
            if method == "GET" {
                return match self.config.harnesses.get(&decoded_ref) {
                    Some(harness) => HttpResponse::json(200, HarnessView { harness }),
                    None => HttpResponse::error(404, format!("unknown harness: {decoded_ref}")),
                };
            }
            if method == "DELETE" {
                let removed = self.config.harnesses.remove(&decoded_ref);
                return if removed == 0 {
                    HttpResponse::error(404, format!("unknown harness: {decoded_ref}"))
                } else {
                    HttpResponse::json(200, HarnessDeleteView { removed })
                };
            }
        }
        if method == "GET" && route_path == "/v1/sandboxes" {
            return self
                .handle_list_sandboxes_page_async(query, &principal)
                .await;
        }
        if method == "GET" && route_path == "/v1/operations" {
            return self
                .handle_list_operations_page_async(query, &principal)
                .await;
        }
        if method == "GET" && route_path == "/v1/templates" {
            let tenant = match principal
                .resolve_list_tenant(parse_query_string(query, "tenant").as_deref())
            {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            return match self.repo.list_templates(tenant.as_deref()).await {
                Ok(templates) => HttpResponse::json(200, TemplatesView { templates }),
                Err(error) => error_response(error),
            };
        }
        if method == "POST" && route_path == "/v1/templates" {
            return self
                .handle_post_template_async(body, parse_wait_ms(query), &principal)
                .await;
        }
        if method == "POST" && route_path == "/v1/templates/event" {
            return self.handle_template_event_async(body, peer_tls).await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/templates/")
            && let Some(template_id) = rest.strip_suffix("/prewarm")
            && !template_id.is_empty()
            && !template_id.contains('/')
        {
            if method == "POST" {
                return self
                    .handle_post_template_prewarm_async(
                        template_id,
                        query,
                        body,
                        parse_wait_ms(query),
                        &principal,
                    )
                    .await;
            }
            if method == "GET" {
                return self
                    .handle_get_template_prewarm_async(template_id, query, &principal)
                    .await;
            }
        }
        if let Some(template_id) = route_path.strip_prefix("/v1/templates/")
            && !template_id.is_empty()
            && !template_id.contains('/')
        {
            let tenant =
                match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref()) {
                    Ok(t) => t,
                    Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                };
            if method == "GET" {
                return self
                    .handle_get_template_async(&tenant, template_id, parse_wait_ms(query))
                    .await;
            }
            if method == "DELETE" {
                return match self.repo.delete_template(&tenant, template_id).await {
                    Ok(Some(deleted)) => HttpResponse::json(200, &deleted),
                    Ok(None) => HttpResponse::error(404, "template not found"),
                    Err(error) => error_response(error),
                };
            }
        }
        if method == "GET" && route_path == "/v1/ingress/service-route" {
            return self.handle_get_service_route(query, &principal);
        }
        if method == "POST"
            && let Some(sandbox_id) = route_path
                .strip_prefix("/v1/ingress/route/")
                .and_then(|rest| rest.strip_suffix("/activity"))
            && !sandbox_id.is_empty()
            && !sandbox_id.contains('/')
        {
            return self
                .handle_ingress_wake_activity(sandbox_id, &principal)
                .await;
        }
        if method == "GET" && route_path == "/v1/services" {
            let tenant = match principal
                .resolve_list_tenant(parse_query_string(query, "tenant").as_deref())
            {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            let services = self.runtime.services.list_services(tenant.as_deref());
            return HttpResponse::json(200, serde_json::json!({ "services": services }));
        }
        if method == "POST" && route_path == "/v1/services" {
            return self.handle_upsert_service(body, &principal).await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/services/") {
            if let Some(service_id) = rest.strip_suffix("/revisions")
                && !service_id.is_empty()
                && !service_id.contains('/')
                && method == "POST"
            {
                return self.handle_publish_service_revision(service_id, body, &principal);
            }
            if let Some(service_id) = rest.strip_suffix("/traffic")
                && !service_id.is_empty()
                && !service_id.contains('/')
                && method == "POST"
            {
                return self.handle_set_service_traffic(service_id, body, &principal);
            }
            if let Some(service_id) = rest.strip_suffix("/replicas")
                && !service_id.is_empty()
                && !service_id.contains('/')
            {
                if method == "GET" {
                    return self.handle_list_service_replicas(service_id, query, &principal);
                }
                if method == "POST" {
                    return self
                        .handle_upsert_service_replica(service_id, body, &principal)
                        .await;
                }
            }
            if let Some(service_id) = rest.strip_suffix("/scale-demand")
                && !service_id.is_empty()
                && !service_id.contains('/')
                && method == "POST"
            {
                return self
                    .handle_service_scale_demand(service_id, body, &principal)
                    .await;
            }
            if !rest.is_empty() && !rest.contains('/') {
                let tenant = match principal
                    .resolve_tenant(parse_query_string(query, "tenant").as_deref())
                {
                    Ok(t) => t,
                    Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                };
                if method == "GET" {
                    return self.handle_get_service(&tenant, rest);
                }
                if method == "DELETE" {
                    return self.handle_delete_service(&tenant, rest).await;
                }
            }
        }
        if method == "GET" && route_path == "/v1/checkpoints" {
            let tenant = match principal
                .resolve_list_tenant(parse_query_string(query, "tenant").as_deref())
            {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            let sandbox = parse_query_string(query, "sandbox");
            return match self
                .repo
                .list_checkpoints(tenant.as_deref(), sandbox.as_deref())
                .await
            {
                Ok(checkpoints) => HttpResponse::json(200, CheckpointsView { checkpoints }),
                Err(error) => error_response(error),
            };
        }
        if method == "GET" && route_path == "/v1/exchanges" {
            let tenant = match principal
                .resolve_list_tenant(parse_query_string(query, "tenant").as_deref())
            {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            return match self.repo.list_exchanges(tenant.as_deref()).await {
                Ok(exchanges) => {
                    HttpResponse::json(200, serde_json::json!({ "exchanges": exchanges }))
                }
                Err(error) => error_response(error),
            };
        }
        if method == "POST" && route_path == "/v1/exchanges" {
            return self.handle_create_exchange_async(body, &principal).await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/exchanges/") {
            if let Some(exchange_id) = rest.strip_suffix("/packs")
                && !exchange_id.is_empty()
                && !exchange_id.contains('/')
                && method == "POST"
            {
                return self
                    .handle_seal_exchange_pack_async(exchange_id, body, &principal)
                    .await;
            }
            if let Some(exchange_id) = rest
                .strip_suffix("/commit-barrier")
                .or_else(|| rest.strip_suffix("/barrier"))
                && !exchange_id.is_empty()
                && !exchange_id.contains('/')
                && method == "POST"
            {
                return self
                    .handle_commit_exchange_barrier_async(exchange_id, body, &principal)
                    .await;
            }
            if let Some(exchange_id) = rest.strip_suffix("/ranges")
                && !exchange_id.is_empty()
                && !exchange_id.contains('/')
                && method == "GET"
            {
                return self
                    .handle_list_exchange_ranges_async(exchange_id, query, &principal)
                    .await;
            }
            if !rest.is_empty() && !rest.contains('/') {
                let tenant = match principal
                    .resolve_tenant(parse_query_string(query, "tenant").as_deref())
                {
                    Ok(t) => t,
                    Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                };
                if method == "GET" {
                    return self.handle_get_exchange_async(&tenant, rest).await;
                }
                if method == "DELETE" {
                    return self.handle_drop_exchange_async(&tenant, rest).await;
                }
            }
        }
        if method == "GET" && route_path == "/v1/networks" {
            let tenant = match principal
                .resolve_list_tenant(parse_query_string(query, "tenant").as_deref())
            {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            return match self.repo.list_private_networks(tenant.as_deref()).await {
                Ok(networks) => {
                    HttpResponse::json(200, serde_json::json!({ "networks": networks }))
                }
                Err(error) => error_response(error),
            };
        }
        if method == "POST" && route_path == "/v1/networks" {
            return self
                .handle_create_private_network_async(body, &principal)
                .await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/networks/") {
            if let Some(network_id) = rest.strip_suffix("/endpoints")
                && !network_id.is_empty()
                && !network_id.contains('/')
                && method == "GET"
            {
                return self
                    .handle_list_private_network_endpoints_async(network_id, query, &principal)
                    .await;
            }
            if let Some(network_id) = rest.strip_suffix("/clone")
                && !network_id.is_empty()
                && !network_id.contains('/')
                && method == "POST"
            {
                return self
                    .handle_clone_private_network_async(network_id, body, &principal)
                    .await;
            }
            if !rest.is_empty() && !rest.contains('/') {
                let tenant = match principal
                    .resolve_tenant(parse_query_string(query, "tenant").as_deref())
                {
                    Ok(t) => t,
                    Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                };
                if method == "GET" {
                    return self.handle_get_private_network_async(&tenant, rest).await;
                }
                if method == "DELETE" {
                    return self
                        .handle_delete_private_network_async(&tenant, rest)
                        .await;
                }
            }
        }
        if method == "POST" && route_path == "/v1/checkpoints/event" {
            return self
                .handle_checkpoint_delete_event_async(body, peer_tls)
                .await;
        }
        if method == "POST" && route_path == "/v1/checkpoints/durability" {
            return self
                .handle_checkpoint_durability_event_async(body, peer_tls)
                .await;
        }
        if method == "POST"
            && let Some(rest) = route_path.strip_prefix("/v1/sandboxes/")
            && let Some(sandbox_id) = rest.strip_suffix("/live-disk-snapshots")
            && !sandbox_id.is_empty()
            && !sandbox_id.contains('/')
        {
            return self
                .handle_live_disk_snapshot_rest_async(sandbox_id, query, body, &principal)
                .await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/sandboxes/")
            && let Some((sandbox_id, tail)) = rest.split_once("/checkpoints")
            && !sandbox_id.is_empty()
            && !sandbox_id.contains('/')
        {
            let tenant =
                match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref()) {
                    Ok(t) => t,
                    Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                };
            if tail.is_empty() && method == "GET" {
                return self
                    .handle_list_sandbox_checkpoints_async(&tenant, sandbox_id)
                    .await;
            }
            if let Some(checkpoint_id) = tail.strip_prefix('/')
                && !checkpoint_id.is_empty()
                && !checkpoint_id.contains('/')
            {
                if method == "GET" {
                    return self
                        .handle_get_checkpoint_async(
                            &tenant,
                            sandbox_id,
                            checkpoint_id,
                            parse_wait_ms(query),
                        )
                        .await;
                }
                if method == "DELETE" {
                    return self
                        .handle_delete_checkpoint_async(
                            &tenant,
                            sandbox_id,
                            checkpoint_id,
                            parse_wait_ms(query),
                        )
                        .await;
                }
            }
        }
        if let Some(rest) = route_path.strip_prefix("/v1/sandboxes/")
            && let Some((sandbox_id, tail)) = rest.split_once("/mounts")
            && !sandbox_id.is_empty()
            && !sandbox_id.contains('/')
            && (tail.is_empty() || tail.starts_with('/'))
        {
            return self
                .handle_sandbox_mount_rpc_async(method, sandbox_id, tail, query, body, &principal)
                .await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/sandboxes/")
            && let Some((sandbox_id, tail)) = rest.split_once("/network")
            && !sandbox_id.is_empty()
            && !sandbox_id.contains('/')
            && (tail.is_empty() || tail == "/upstream-proxy")
        {
            return self
                .handle_sandbox_network_update_async(
                    method, sandbox_id, tail, query, body, &principal,
                )
                .await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/sandboxes/")
            && let Some((sandbox_id, tail)) = rest.split_once('/')
            && !sandbox_id.is_empty()
            && matches!(tail, "fs" | "fs/stat" | "fs/list" | "archive")
        {
            let subpath = format!("/{tail}");
            return self
                .handle_sandbox_data_rpc_async(
                    method, sandbox_id, &subpath, query, body, &principal,
                )
                .await;
        }
        if let Some(rest) = route_path.strip_prefix("/v1/node/data-rpc/") {
            return self
                .handle_worker_data_rpc_route_async(method, rest, query, None, peer_tls, body)
                .await;
        }
        if method == "POST" && route_path == "/v1/exec" {
            return match serde_json::from_slice::<ExecRequestBody>(body) {
                Ok(req) => {
                    self.handle_post_exec_async(req, parse_wait_ms_opt(query), &principal)
                        .await
                }
                Err(error) => HttpResponse::error(400, format!("invalid exec request: {error}")),
            };
        }
        if method == "POST" && route_path == "/v1/exec/chunk" {
            return self.handle_post_exec_chunk(body, peer_tls);
        }
        if method == "POST" && route_path == "/v1/exec/signal/event" {
            return self.handle_post_exec_signal_event(body, peer_tls);
        }
        if method == "POST"
            && let Some(rest) = route_path.strip_prefix("/v1/exec/")
        {
            if let Some(op_id) = rest.strip_suffix("/signal")
                && !op_id.is_empty()
                && !op_id.contains('/')
            {
                return self
                    .handle_post_exec_signal_async(
                        op_id,
                        ExecSignal::Terminate,
                        body,
                        query,
                        &principal,
                    )
                    .await;
            }
            if let Some(op_id) = rest.strip_suffix("/cancel")
                && !op_id.is_empty()
                && !op_id.contains('/')
            {
                return self
                    .handle_post_exec_signal_async(
                        op_id,
                        ExecSignal::Terminate,
                        body,
                        query,
                        &principal,
                    )
                    .await;
            }
            if let Some(op_id) = rest.strip_suffix("/kill")
                && !op_id.is_empty()
                && !op_id.contains('/')
            {
                return self
                    .handle_post_exec_signal_async(op_id, ExecSignal::Kill, body, query, &principal)
                    .await;
            }
        }
        if method == "GET"
            && let Some(rest) = route_path.strip_prefix("/v1/exec/")
        {
            let wait_ms = parse_wait_ms(query);
            if let Some(op_id) = rest.strip_suffix("/stream") {
                if op_id.is_empty() || op_id.contains('/') {
                    return HttpResponse::error(400, "exec operation id must not be empty");
                }
                return self
                    .handle_get_exec_stream_async(op_id, wait_ms, &principal)
                    .await;
            }
            if rest.is_empty() || rest.contains('/') {
                return HttpResponse::error(400, "exec operation id must not be empty");
            }
            return self.handle_get_exec_async(rest, wait_ms, &principal).await;
        }
        if method == "GET"
            && let Some(op_id) = route_path.strip_prefix("/v1/operation/")
        {
            if op_id.is_empty() || op_id.contains('/') {
                return HttpResponse::error(400, "operation id must not be empty");
            }
            return self
                .handle_get_operation_async(op_id, parse_wait_ms(query), &principal)
                .await;
        }
        if method == "POST" && route_path == "/v1/autoscaler/reconcile" {
            let req = if body.iter().all(u8::is_ascii_whitespace) {
                AutoscalerReconcileRequest::default()
            } else {
                match serde_json::from_slice::<AutoscalerReconcileRequest>(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid autoscaler reconcile request: {error}"),
                        );
                    }
                }
            };
            return self.handle_autoscaler_reconcile_async(req).await;
        }
        if method == "POST" && route_path == "/v1/edge/heartbeat" {
            return self.handle_edge_heartbeat_async(body, peer_tls).await;
        }
        if method == "DELETE"
            && let Some(edge_id) = route_path.strip_prefix("/v1/edge/")
        {
            if edge_id.is_empty() || edge_id.contains('/') {
                return HttpResponse::error(400, "edge_id must not be empty");
            }
            return self
                .handle_edge_deregister_async(edge_id, body, peer_tls)
                .await;
        }
        if method == "GET" && route_path == "/v1/edges" {
            let pool = parse_query_string(query, "pool");
            let now_ms = parse_query_u64(query, "now_unix_ms").unwrap_or_else(unix_now_ms);
            return self.handle_list_edges_async(pool.as_deref(), now_ms).await;
        }
        if method == "POST" && route_path == "/v1/sandboxes/agent-token" {
            return self.handle_agent_token_async(body, &principal).await;
        }
        let response = dispatch_repository_async(
            &*self.repo,
            &*self.audit_store,
            &self.config,
            &self.runtime,
            method,
            route_path,
            query,
            body,
            &principal,
            peer_tls,
        )
        .await;
        // Event-driven fast wake: when a sandbox is queued awaiting node capacity (202)
        // or a node reports Spot preemption, immediately trigger an async lease-gated
        // reconcile without waiting for the Cloud Scheduler periodic tick.
        if self.should_fast_wake_autoscaler(method, route_path, response.status, body) {
            let server = self.clone();
            tokio::spawn(async move {
                let _ = server
                    .handle_autoscaler_reconcile_async(AutoscalerReconcileRequest::default())
                    .await;
            });
        }
        response
    }

    async fn handle_create_api_key_async(&self, body: &[u8]) -> HttpResponse {
        if !self.tenant_store.is_enabled() {
            return HttpResponse::error(
                501,
                "tenant key store is disabled (MABOX_TENANT_STORE=disabled); use static token, external JWT/OIDC, or configure MABOX_TENANT_DATABASE_DSN / MABOX_TENANT_SQLITE_PATH",
            );
        }
        let req = match serde_json::from_slice::<CreateApiKeyRequest>(body) {
            Ok(req) => req,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid create API key request: {error}"),
                );
            }
        };
        let role = match Role::parse(&req.role) {
            Ok(role) => role,
            Err(error) => return error_response(error),
        };
        let now_unix_ms = unix_now_ms();
        let expires_at_unix_ms = req.expires_at_unix_ms.or_else(|| {
            req.expires_in_secs
                .map(|secs| now_unix_ms.saturating_add(secs.saturating_mul(1_000)))
        });
        let effective_tenant = match req.tenant.as_deref() {
            Some(t) => t,
            None if role == Role::Admin => "*",
            None => crate::DEFAULT_TENANT,
        };
        let (record, plaintext_token) = match generate_api_key(
            req.key_id.as_deref().unwrap_or_default(),
            effective_tenant,
            role,
            req.description,
            now_unix_ms,
            expires_at_unix_ms,
        ) {
            Ok(pair) => pair,
            Err(error) => return error_response(error),
        };
        match self.tenant_store.create_api_key(&record).await {
            Ok(saved) => {
                if self.tenant_store.backend_name() != "embedded" && self.audit_store.is_enabled() {
                    self.audit_store.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: saved.created_unix_ms,
                        tenant: saved.tenant.clone(),
                        sandbox: saved.key_id.clone(),
                        action: "api_key.created".to_owned(),
                        actor: "control-plane".to_owned(),
                        operation_id: None,
                        details: serde_json::json!({
                            "key_id": saved.key_id,
                            "role": saved.role.as_str(),
                            "tenant": saved.tenant,
                        }),
                    });
                }
                HttpResponse::json(
                    201,
                    CreatedApiKey {
                        key: saved.to_public_view(),
                        plaintext_token,
                    },
                )
            }
            Err(error) => error_response(error),
        }
    }

    async fn handle_list_api_keys_async(&self, tenant: Option<&str>) -> HttpResponse {
        if !self.tenant_store.is_enabled() {
            return HttpResponse::error(
                501,
                "tenant key store is disabled (MABOX_TENANT_STORE=disabled); use static token, external JWT/OIDC, or configure MABOX_TENANT_DATABASE_DSN / MABOX_TENANT_SQLITE_PATH",
            );
        }
        let mut keys = match self.tenant_store.list_api_keys(tenant).await {
            Ok(records) => records,
            Err(error) => return error_response(error),
        };
        for boot in &self.config.bootstrap_api_keys {
            if tenant.is_none_or(|t| boot.tenant == t)
                && !keys.iter().any(|existing| existing.key_id == boot.key_id)
            {
                keys.push(boot.clone());
            }
        }
        keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        HttpResponse::json(
            200,
            ApiKeysView {
                keys: keys.iter().map(ApiKeyRecord::to_public_view).collect(),
            },
        )
    }

    async fn handle_revoke_api_key_async(&self, key_id: &str) -> HttpResponse {
        if !self.tenant_store.is_enabled() {
            return HttpResponse::error(
                501,
                "tenant key store is disabled (MABOX_TENANT_STORE=disabled); use static token, external JWT/OIDC, or configure MABOX_TENANT_DATABASE_DSN / MABOX_TENANT_SQLITE_PATH",
            );
        }
        let revoked_at = unix_now_ms();
        match self.tenant_store.revoke_api_key(key_id, revoked_at).await {
            Ok(Some(revoked)) => {
                if self.tenant_store.backend_name() != "embedded" && self.audit_store.is_enabled() {
                    self.audit_store.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: revoked_at,
                        tenant: revoked.tenant.clone(),
                        sandbox: revoked.key_id.clone(),
                        action: "api_key.revoked".to_owned(),
                        actor: "control-plane".to_owned(),
                        operation_id: None,
                        details: serde_json::json!({
                            "key_id": revoked.key_id,
                            "role": revoked.role.as_str(),
                            "tenant": revoked.tenant,
                        }),
                    });
                }
                HttpResponse::json(
                    200,
                    RevokeApiKeyResponse {
                        revoked: true,
                        key: revoked.to_public_view(),
                    },
                )
            }
            Ok(None) => HttpResponse::error(404, "API key not found"),
            Err(error) => error_response(error),
        }
    }

    async fn handle_list_sandboxes_page_async(
        &self,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let tenant =
            match principal.resolve_list_tenant(parse_query_string(query, "tenant").as_deref()) {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
        let mut statuses = Vec::new();
        for raw_status in parse_query_strings(query, "status") {
            for part in raw_status.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match parse_sandbox_state_wire(trimmed) {
                    Ok(state) => statuses.push(state),
                    Err(msg) => return HttpResponse::error(400, msg),
                }
            }
        }
        let mut labels = BTreeMap::new();
        for raw_label in parse_query_strings(query, "label") {
            let decoded = crate::live_relay::percent_decode_query_value(&raw_label);
            let Some((k, v)) = decoded.split_once('=') else {
                return HttpResponse::error(
                    400,
                    format!("invalid `label` query parameter {decoded:?}; expected key=value"),
                );
            };
            if k.is_empty() {
                return HttpResponse::error(400, "label filter key must not be empty");
            }
            labels.insert(k.to_owned(), v.to_owned());
        }
        let node_id = parse_query_string(query, "node")
            .or_else(|| parse_query_string(query, "node_id"))
            .map(|v| crate::live_relay::percent_decode_query_value(&v));
        let cursor = parse_query_string(query, "cursor")
            .map(|v| crate::live_relay::percent_decode_query_value(&v));
        let limit = match parse_query_string(query, "limit") {
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return HttpResponse::error(400, format!("invalid `limit` parameter: {raw:?}"));
                }
            },
            None => 0,
        };
        let filter = SandboxListFilter {
            tenant,
            statuses,
            node_id,
            labels,
            cursor,
            limit,
        };
        match self.repo.list_sandboxes_page(&filter).await {
            Ok(mut page) => {
                for sb in &mut page.sandboxes {
                    sb.restore_outcome = self
                        .runtime
                        .restore_outcome_for(&sb.tenant, sb.sandbox.as_str());
                }
                HttpResponse::json(200, page)
            }
            Err(error) => error_response(error),
        }
    }

    async fn handle_list_operations_page_async(
        &self,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let tenant =
            match principal.resolve_list_tenant(parse_query_string(query, "tenant").as_deref()) {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
        let sandbox = parse_query_string(query, "sandbox")
            .map(|v| crate::live_relay::percent_decode_query_value(&v));
        let kind = match parse_query_string(query, "kind") {
            Some(raw) => match parse_operation_kind(&raw) {
                Ok(k) => Some(k),
                Err(msg) => return HttpResponse::error(400, msg),
            },
            None => None,
        };
        let phase = match parse_query_string(query, "phase") {
            Some(raw) => match parse_operation_phase(&raw) {
                Ok(p) => Some(p),
                Err(msg) => return HttpResponse::error(400, msg),
            },
            None => None,
        };
        let cursor = parse_query_string(query, "cursor")
            .map(|v| crate::live_relay::percent_decode_query_value(&v));
        let limit = match parse_query_string(query, "limit") {
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return HttpResponse::error(400, format!("invalid `limit` parameter: {raw:?}"));
                }
            },
            None => 0,
        };
        let filter = OperationListFilter {
            tenant,
            sandbox,
            kind,
            phase,
            cursor,
            limit,
        };
        match self.repo.list_operations_page(&filter).await {
            Ok(page) => HttpResponse::json(200, page),
            Err(error) => error_response(error),
        }
    }

    async fn handle_get_quotas_async(&self, tenant: &str) -> HttpResponse {
        let state = match load_state_with_audit(&*self.repo, &*self.audit_store, Some(tenant)).await
        {
            Ok(state) => state,
            Err(error) => return error_response(ControlError::Store(error)),
        };
        let usage = compute_tenant_quota_usage(
            &state,
            tenant,
            unix_now_ms(),
            self.config.egress_quota_window_ms,
        );
        HttpResponse::json(
            200,
            TenantQuotaView {
                tenant: tenant.to_owned(),
                limits: self.config.quota_limits(),
                usage,
            },
        )
    }

    async fn handle_edge_heartbeat_async(
        &self,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let req = match serde_json::from_slice::<EdgeHeartbeatRequest>(body) {
            Ok(req) => req,
            Err(error) => {
                return HttpResponse::error(400, format!("invalid edge heartbeat: {error}"));
            }
        };
        if let Err((status, msg)) = self.config.node_auth_valid(
            req.registration_token.as_deref(),
            peer_tls,
            Some(req.edge_id.trim()),
        ) {
            return HttpResponse::error(status, msg);
        }
        let edge_id = req.edge_id.trim();
        let tunnel_addr = req.tunnel_addr.trim();
        if edge_id.is_empty() || tunnel_addr.is_empty() {
            return HttpResponse::error(400, "edge_id and tunnel_addr must not be empty");
        }
        let edge = PersistedEdge {
            edge_id: edge_id.to_owned(),
            pool: normalize_pool_id(&req.pool).to_owned(),
            tunnel_addr: tunnel_addr.to_owned(),
            public_addr: req.public_addr.trim().to_owned(),
            connected_workers: req.connected_workers,
            last_heartbeat_unix_ms: if req.now_unix_ms == 0 {
                unix_now_ms()
            } else {
                req.now_unix_ms
            },
        };
        let topology_changed = self.runtime.upsert_edge(edge.clone());
        if let Err(error) = self.repo.upsert_edge(&edge).await {
            return error_response(ControlError::Store(error));
        }
        if topology_changed {
            self.runtime.notify_all_nodes();
        }
        HttpResponse::json(200, &edge)
    }

    async fn handle_edge_deregister_async(
        &self,
        edge_id: &str,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let req = if body.iter().all(u8::is_ascii_whitespace) {
            EdgeDeregisterRequest::default()
        } else {
            match serde_json::from_slice::<EdgeDeregisterRequest>(body) {
                Ok(req) => req,
                Err(error) => {
                    return HttpResponse::error(400, format!("invalid edge deregister: {error}"));
                }
            }
        };
        if let Err((status, msg)) =
            self.config
                .node_auth_valid(req.registration_token.as_deref(), peer_tls, Some(edge_id))
        {
            return HttpResponse::error(status, msg);
        }
        let mut removed = self.runtime.delete_edge(edge_id);
        match self.repo.delete_edge(edge_id).await {
            Ok(durable_removed) => removed |= durable_removed,
            Err(error) => return error_response(ControlError::Store(error)),
        }
        if removed {
            self.runtime.notify_all_nodes();
        }
        HttpResponse::json(
            200,
            serde_json::json!({ "deleted": removed, "edge_id": edge_id }),
        )
    }

    async fn handle_list_edges_async(&self, pool: Option<&str>, now_unix_ms: u64) -> HttpResponse {
        let cutoff = now_unix_ms.saturating_sub(EDGE_HEARTBEAT_TTL_MS);
        let edges = match self.repo.list_healthy_edges(pool, cutoff).await {
            Ok(Some(edges)) => edges,
            Ok(None) => self.runtime.list_healthy_edges(pool, cutoff),
            Err(error) => return error_response(ControlError::Store(error)),
        };
        HttpResponse::json(200, EdgesView { edges })
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_post_template_async(
        &self,
        body: &[u8],
        wait_ms: u64,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let mut req = match serde_json::from_slice::<CreateTemplateRequest>(body) {
            Ok(req) => req,
            Err(error) => {
                return HttpResponse::error(400, format!("invalid template request: {error}"));
            }
        };
        if let Some(top_base) = req.base_template_id.take() {
            match req.spec.base_template_id.as_deref() {
                Some(spec_base) if spec_base != top_base => {
                    return HttpResponse::error(
                        400,
                        "conflicting base_template_id in request and spec",
                    );
                }
                None => req.spec.base_template_id = Some(top_base),
                _ => {}
            }
        }
        if req.tenant.as_deref().is_some_and(|t| t.trim().is_empty()) {
            return HttpResponse::error(400, "template tenant must not be empty");
        }
        let tenant = match principal.resolve_tenant(req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        if let Err(error) = validate_template_id(&req.template_id) {
            return error_response(error);
        }
        if let Some(alias) = &req.alias
            && let Err(error) = validate_template_id(alias)
        {
            return error_response(error);
        }
        if let Err(error) = req.spec.validate() {
            return error_response(error);
        }
        let now = unix_now_ms();
        let mut resolved_parent_id: Option<String> = None;
        if req.spec.base_template_id.is_some() {
            let tenant_templates = match self.repo.list_templates(Some(&tenant)).await {
                Ok(list) => list,
                Err(error) => return error_response(error),
            };
            let probe = TemplateRecord {
                tenant: tenant.clone(),
                template_id: req.template_id.clone(),
                alias: req.alias.clone(),
                version: 1,
                status: TemplateStatus::Pending,
                base_template_id: req.spec.base_template_id.clone(),
                spec: req.spec.clone(),
                resolved_oci_digest: None,
                rootfs_digest: None,
                erofs_digest: None,
                erofs_chunk_index_digest: None,
                canonical_rootfs_digest: None,
                artifacts_by_format: BTreeMap::new(),
                golden_snapshot: None,
                golden_snapshots_by_compat: BTreeMap::new(),
                golden_vcpu_count: None,
                golden_memory_mib: None,
                golden_tap_enabled: None,
                golden_gpu_compat: None,
                init_path: None,
                oci_metadata: TemplateOciMetadata::default(),
                cache_key: None,
                assigned_builder_node: None,
                build_logs: Vec::new(),
                error: None,
                created_unix_ms: now,
                updated_unix_ms: now,
            };
            let parent = match crate::resolve_and_validate_incremental_parent(
                &probe,
                &tenant_templates,
                true,
            ) {
                Ok(Some(parent)) => parent,
                Ok(None) => unreachable!("base_template_id was checked Some"),
                Err(ControlError::InvalidNodeState(msg)) => {
                    return HttpResponse::error(409, msg);
                }
                Err(ControlError::InvalidSpec(msg)) if msg.contains("not found in tenant") => {
                    return HttpResponse::error(404, msg);
                }
                Err(error) => return error_response(error),
            };
            resolved_parent_id = Some(parent.template_id.clone());
            req.spec.base_template_id = Some(parent.template_id.clone());
            if req.spec.isolation_class.is_none() {
                req.spec.isolation_class = parent.spec.isolation_class;
            }
            if req.spec.base_image.trim().is_empty() {
                req.spec.base_image = parent
                    .cas_rootfs_ref()
                    .unwrap_or_else(|| parent.spec.base_image.clone());
            }
            // If target pool already has registered nodes, fail closed when none
            // of those nodes support the target IsolationClass.
            if let Ok(state) = self.repo.load_state().await {
                let target_pool = normalize_pool_id(&req.spec.pool);
                let target_iso = req.spec.effective_isolation_class();
                let pool_nodes: Vec<_> = state
                    .nodes
                    .iter()
                    .filter(|n| normalize_pool_id(&n.pool) == target_pool)
                    .collect();
                if !pool_nodes.is_empty()
                    && !pool_nodes.iter().any(|n| {
                        let classes = if n.isolation_classes.is_empty() {
                            vec![mabox_core::IsolationClass::MicroVm]
                        } else {
                            n.isolation_classes.clone()
                        };
                        classes.contains(&target_iso)
                    })
                {
                    return HttpResponse::error(
                        400,
                        format!(
                            "pool {target_pool} has no nodes supporting required isolation_class {}",
                            target_iso.as_str()
                        ),
                    );
                }
            }
        }
        if req.build
            && let Some(limit) = self.config.max_concurrent_builds_per_tenant
        {
            let state = match self.repo.load_state().await {
                Ok(state) => state,
                Err(error) => return error_response(ControlError::Store(error)),
            };
            let usage = compute_tenant_quota_usage(
                &state,
                &tenant,
                now,
                self.config.egress_quota_window_ms,
            );
            if usage.concurrent_builds >= limit {
                return HttpResponse::error(
                    429,
                    format!(
                        "tenant {tenant} concurrent template build quota exceeded ({}/{limit})",
                        usage.concurrent_builds
                    ),
                );
            }
        }
        let existing = match self.repo.get_template(&tenant, &req.template_id).await {
            Ok(found) => found,
            Err(error) => return error_response(error),
        };
        let next_version = existing.as_ref().map_or(1, |t| t.version.saturating_add(1));
        let created_at = existing.as_ref().map_or(now, |t| t.created_unix_ms);
        let status = if req.build {
            TemplateStatus::Pending
        } else {
            if req.rootfs_digest.is_none()
                && req.erofs_digest.is_none()
                && req.golden_snapshot.is_none()
                && !req.spec.base_image.starts_with('/')
                && !req.spec.base_image.starts_with("cas://")
            {
                return HttpResponse::error(
                    400,
                    "registering a Ready template without build=true requires rootfs_digest, erofs_digest, golden_snapshot, or a cas:///local rootfs base_image",
                );
            }
            TemplateStatus::Ready
        };
        let mut artifacts_by_format = BTreeMap::new();
        if let Some(erofs) = &req.erofs_digest {
            artifacts_by_format.insert("erofs".to_owned(), erofs.clone());
        }
        if let Some(erofs_idx) = &req.erofs_chunk_index_digest {
            artifacts_by_format.insert("erofs_chunk_index".to_owned(), erofs_idx.clone());
        }
        let record = TemplateRecord {
            tenant,
            template_id: req.template_id.clone(),
            alias: req.alias,
            version: next_version,
            status,
            base_template_id: resolved_parent_id,
            spec: req.spec,
            resolved_oci_digest: req.resolved_oci_digest,
            rootfs_digest: req.rootfs_digest,
            erofs_digest: req.erofs_digest,
            erofs_chunk_index_digest: req.erofs_chunk_index_digest,
            canonical_rootfs_digest: None,
            artifacts_by_format,
            golden_snapshot: req.golden_snapshot,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: req.golden_vcpu_count,
            golden_memory_mib: req.golden_memory_mib,
            golden_tap_enabled: req.golden_tap_enabled,
            golden_gpu_compat: req.golden_gpu_compat,
            init_path: req.init_path,
            oci_metadata: req.oci_metadata.unwrap_or_default(),
            cache_key: req.cache_key,
            assigned_builder_node: None,
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: created_at,
            updated_unix_ms: now,
        };
        let saved = match self.repo.upsert_template(&record).await {
            Ok(saved) => saved,
            Err(error) => return error_response(error),
        };
        if status == TemplateStatus::Pending {
            self.runtime.notify_all_nodes();
            if wait_ms > 0 {
                return self
                    .handle_get_template_async(&saved.tenant, &saved.template_id, wait_ms)
                    .await;
            }
            return HttpResponse::json(202, &saved);
        }
        self.runtime
            .notify_template(&saved.tenant, &saved.template_id);
        HttpResponse::json(200, &saved)
    }

    async fn handle_get_template_async(
        &self,
        tenant: &str,
        id_or_alias: &str,
        wait_ms: u64,
    ) -> HttpResponse {
        let initial = match self.repo.get_template(tenant, id_or_alias).await {
            Ok(Some(tmpl)) => tmpl,
            Ok(None) => return HttpResponse::error(404, "template not found"),
            Err(error) => return error_response(error),
        };
        if wait_ms == 0 || initial.status.is_terminal_build() {
            return HttpResponse::json(200, &initial);
        }
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(MAX_LONG_POLL_WAIT_MS));
        let notify = self
            .runtime
            .template_notifier(&initial.tenant, &initial.template_id);
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self
                .repo
                .get_template(&initial.tenant, &initial.template_id)
                .await
            {
                Ok(Some(current)) if current.status.is_terminal_build() => {
                    return HttpResponse::json(200, &current);
                }
                Ok(Some(current)) => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return HttpResponse::json(200, &current);
                    }
                    tokio::select! {
                        () = notified => {}
                        () = tokio::time::sleep_until(deadline) => {
                            return match self.repo.get_template(&initial.tenant, &initial.template_id).await {
                                Ok(Some(final_tmpl)) => HttpResponse::json(200, &final_tmpl),
                                Ok(None) => HttpResponse::error(404, "template not found"),
                                Err(error) => error_response(error),
                            };
                        }
                    }
                }
                Ok(None) => return HttpResponse::error(404, "template not found"),
                Err(error) => return error_response(error),
            }
        }
    }

    async fn handle_template_event_async(
        &self,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let envelope = match serde_json::from_slice::<TemplateEventEnvelope>(body) {
            Ok(env) => env,
            Err(error) => {
                return HttpResponse::error(400, format!("invalid template build event: {error}"));
            }
        };
        if let Err((status, msg)) = self.config.node_auth_valid(
            envelope.registration_token.as_deref(),
            peer_tls,
            Some(envelope.event.node_id.as_str()),
        ) {
            return HttpResponse::error(status, msg);
        }
        match self.repo.apply_template_build_event(&envelope.event).await {
            Ok(updated) => {
                record_builder_template_affinity_async(self.repo.as_ref(), &self.runtime, &updated)
                    .await;
                if updated.status == TemplateStatus::Ready {
                    maybe_auto_prewarm_template_async(
                        self.repo.as_ref(),
                        &self.runtime,
                        &updated,
                        unix_now_ms(),
                        "auto_prewarm",
                    )
                    .await;
                }
                self.runtime
                    .notify_template(&updated.tenant, &updated.template_id);
                HttpResponse::json(200, &updated)
            }
            Err(error) => error_response(error),
        }
    }

    async fn handle_get_template_prewarm_async(
        &self,
        id_or_alias: &str,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let pool_override = parse_query_string(query, "pool");
        let tmpl = match self.repo.get_template(&tenant, id_or_alias).await {
            Ok(Some(t)) => t,
            Ok(None) => return HttpResponse::error(404, "template not found"),
            Err(error) => return error_response(error),
        };
        let state = match self.repo.load_state().await {
            Ok(s) => s,
            Err(error) => return error_response(error),
        };
        let now_ms = unix_now_ms();
        let heat = self
            .runtime
            .template_heat
            .heat(&tmpl.tenant, &tmpl.template_id, now_ms);
        let plan = crate::plan_template_prewarm(
            &tmpl,
            pool_override.as_deref(),
            &state.node_capacities(),
            now_ms,
            60_000,
            heat,
            None,
            false,
        );
        let pending_nodes = plan.cold_target_nodes.clone();
        let ready = pending_nodes.is_empty();
        HttpResponse::json(
            200,
            crate::TemplatePrewarmResponse {
                tenant: tmpl.tenant,
                template_id: tmpl.template_id,
                pool: plan.pool,
                primary_affinity_key: plan.primary_affinity_key,
                target_nodes: plan.target_nodes,
                desired_auto_replicas: plan.desired_auto_replicas,
                heat_launches_15m: heat,
                total_pool_nodes: plan.chbl_home_order.len(),
                chbl_home_order: plan.chbl_home_order,
                already_warm_nodes: plan.already_warm_nodes,
                dispatched_nodes: Vec::new(),
                warm_nodes: plan.all_warm_nodes,
                pending_nodes,
                ready,
            },
        )
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_post_template_prewarm_async(
        &self,
        id_or_alias: &str,
        query: Option<&str>,
        body: &[u8],
        wait_ms: u64,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let req = if body.is_empty() {
            crate::TemplatePrewarmRequest::default()
        } else {
            match serde_json::from_slice::<crate::TemplatePrewarmRequest>(body) {
                Ok(r) => r,
                Err(error) => {
                    return HttpResponse::error(
                        400,
                        format!("invalid template prewarm request: {error}"),
                    );
                }
            }
        };
        let tenant = match principal.resolve_tenant(
            req.tenant
                .as_deref()
                .or(parse_query_string(query, "tenant").as_deref()),
        ) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let tmpl = match self.repo.get_template(&tenant, id_or_alias).await {
            Ok(Some(t)) => t,
            Ok(None) => return HttpResponse::error(404, "template not found"),
            Err(error) => return error_response(error),
        };
        if tmpl.status != TemplateStatus::Ready {
            return HttpResponse::error(
                409,
                format!(
                    "template {} is not ready for prewarm (status={})",
                    tmpl.template_id,
                    tmpl.status.as_str()
                ),
            );
        }
        let include_memory = req.include_memory.unwrap_or(true);
        let pool_override = req.pool.or_else(|| parse_query_string(query, "pool"));
        let state = match self.repo.load_state().await {
            Ok(s) => s,
            Err(error) => return error_response(error),
        };
        let now_ms = unix_now_ms();
        let heat = self
            .runtime
            .template_heat
            .heat(&tmpl.tenant, &tmpl.template_id, now_ms);
        let explicit_target = if req.all_nodes {
            None
        } else {
            Some(req.target_nodes.unwrap_or_else(|| {
                tmpl.spec
                    .prewarm_replicas
                    .map_or(2, |r| usize::try_from(r).unwrap_or(2))
            }))
        };
        let initial_plan = crate::plan_template_prewarm(
            &tmpl,
            pool_override.as_deref(),
            &state.node_capacities(),
            now_ms,
            60_000,
            heat,
            explicit_target,
            req.all_nodes,
        );
        let affinity_keys = tmpl.affinity_keys(None);
        let mut dispatched_nodes = Vec::new();
        for node_id in &initial_plan.cold_target_nodes {
            let dispatch = crate::NodeArtifactPrewarmDispatch {
                tenant: tmpl.tenant.clone(),
                template_id: tmpl.template_id.clone(),
                rootfs_digest: tmpl.rootfs_digest.clone(),
                rootfs_path: None,
                oci_image_ref: None,
                affinity_key: initial_plan.primary_affinity_key.clone(),
                golden_snapshot: tmpl.golden_snapshot.clone(),
                peer_hints: Vec::new(),
                include_memory,
                reason: "explicit_api".to_owned(),
            };
            if self
                .runtime
                .artifact_prewarms
                .enqueue(node_id, dispatch, now_ms, true)
            {
                self.runtime
                    .in_flight_affinity
                    .record(node_id, &affinity_keys, now_ms);
                self.runtime.notify_node(node_id);
            }
            dispatched_nodes.push(node_id.clone());
        }

        let mut final_plan = initial_plan.clone();
        if wait_ms > 0 && !final_plan.cold_target_nodes.is_empty() {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(wait_ms.min(MAX_LONG_POLL_WAIT_MS));
            loop {
                let notified = self.runtime.prewarm_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Ok(cur_state) = self.repo.load_state().await {
                    let cur_now = unix_now_ms();
                    final_plan = crate::plan_template_prewarm(
                        &tmpl,
                        pool_override.as_deref(),
                        &cur_state.node_capacities(),
                        cur_now,
                        60_000,
                        heat,
                        explicit_target,
                        req.all_nodes,
                    );
                    if final_plan.cold_target_nodes.is_empty()
                        || tokio::time::Instant::now() >= deadline
                    {
                        break;
                    }
                }
                tokio::select! {
                    () = notified => {}
                    () = tokio::time::sleep_until(deadline) => {
                        if let Ok(cur_state) = self.repo.load_state().await {
                            final_plan = crate::plan_template_prewarm(
                                &tmpl,
                                pool_override.as_deref(),
                                &cur_state.node_capacities(),
                                unix_now_ms(),
                                60_000,
                                heat,
                                explicit_target,
                                req.all_nodes,
                            );
                        }
                        break;
                    }
                }
            }
        }

        let ready = final_plan.cold_target_nodes.is_empty();
        let status = if ready || dispatched_nodes.is_empty() {
            200
        } else {
            202
        };
        HttpResponse::json(
            status,
            crate::TemplatePrewarmResponse {
                tenant: tmpl.tenant,
                template_id: tmpl.template_id,
                pool: final_plan.pool,
                primary_affinity_key: final_plan.primary_affinity_key,
                target_nodes: final_plan.target_nodes,
                desired_auto_replicas: final_plan.desired_auto_replicas,
                heat_launches_15m: heat,
                total_pool_nodes: final_plan.chbl_home_order.len(),
                chbl_home_order: final_plan.chbl_home_order,
                already_warm_nodes: initial_plan.already_warm_nodes,
                dispatched_nodes,
                warm_nodes: final_plan.all_warm_nodes,
                pending_nodes: final_plan.cold_target_nodes,
                ready,
            },
        )
    }

    async fn handle_list_sandbox_checkpoints_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
    ) -> HttpResponse {
        match self
            .repo
            .list_checkpoints(Some(tenant), Some(sandbox_id))
            .await
        {
            Ok(checkpoints) => HttpResponse::json(200, CheckpointsView { checkpoints }),
            Err(error) => error_response(error),
        }
    }

    async fn handle_live_disk_snapshot_rest_async(
        &self,
        sandbox_id: &str,
        query: Option<&str>,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct LiveDiskSnapshotRestBody {
            #[serde(default)]
            tenant: Option<String>,
            checkpoint_id: String,
            #[serde(default)]
            expected_revision: Option<u64>,
            #[serde(default)]
            idempotency_key: Option<String>,
            #[serde(default)]
            metadata: BTreeMap<String, String>,
        }
        let parsed: LiveDiskSnapshotRestBody = match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid live disk snapshot payload: {error}"),
                );
            }
        };
        let requested_tenant = parsed
            .tenant
            .or_else(|| parse_query_string(query, "tenant"));
        let tenant = match resolve_request_tenant(principal, requested_tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        if let Err(err) = validate_checkpoint_id(&parsed.checkpoint_id) {
            return error_response(err);
        }
        if let Err(err) = validate_checkpoint_metadata(&parsed.metadata) {
            return error_response(err);
        }
        let key = match make_key(&tenant, sandbox_id) {
            Ok(k) => k,
            Err(err) => return error_response(err),
        };
        if let Err(resp) = check_storage_quota(
            self.repo.as_ref(),
            self.audit_store.as_ref(),
            &self.config,
            &tenant,
            0,
        )
        .await
        {
            return resp;
        }
        let expected_revision = match parsed.expected_revision {
            Some(rev) => rev,
            None => match self.repo.get_public_sandbox(&key).await {
                Ok(sb) => sb.revision,
                Err(err) => return error_response(err),
            },
        };
        let idem_raw = parsed
            .idempotency_key
            .unwrap_or_else(|| format!("live-disk-snapshot-{sandbox_id}-{}", parsed.checkpoint_id));
        let idem_key = match IdempotencyKey::new(idem_raw) {
            Ok(k) => k,
            Err(err) => return error_response(err),
        };
        match self
            .repo
            .request_node_command(
                &key,
                expected_revision,
                &idem_key,
                OperationKind::LiveDiskSnapshot,
                DesiredState::Running,
                &NodeCommandKind::LiveDiskSnapshot {
                    checkpoint_id: parsed.checkpoint_id,
                    metadata: parsed.metadata,
                },
            )
            .await
        {
            Ok(op) => {
                // Zero-intrusion invariant: never invalidate route_cache or drop
                // active TCP/UDP connections during LiveDiskSnapshot.
                if let Some(node) = &op.sandbox.assigned_node {
                    self.runtime.notify_node(node.as_str());
                }
                HttpResponse::json(200, OperationView::from_operation(&op))
            }
            Err(err) => error_response(err),
        }
    }

    async fn handle_create_exchange_async(
        &self,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct CreateExchangeHttpBody {
            #[serde(default)]
            tenant: Option<String>,
            exchange_id: String,
            #[serde(default)]
            pool: Option<String>,
            #[serde(default)]
            durability: ExchangeDurabilityMode,
            #[serde(default)]
            ttl_ms: Option<u64>,
            #[serde(default)]
            partition_scheme: Option<ExchangePartitionScheme>,
            #[serde(default)]
            initial_writer_fence: u64,
            #[serde(default)]
            idempotency_key: Option<String>,
            #[serde(default)]
            now_unix_ms: Option<u64>,
        }
        let parsed: CreateExchangeHttpBody = match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid create exchange payload: {error}"),
                );
            }
        };
        let tenant = match resolve_request_tenant(principal, parsed.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let req = CreateExchangeRequest {
            tenant,
            exchange_id: parsed.exchange_id,
            pool: parsed.pool,
            durability: parsed.durability,
            ttl_ms: parsed.ttl_ms,
            partition_scheme: parsed.partition_scheme,
            initial_writer_fence: parsed.initial_writer_fence,
            idempotency_key: parsed.idempotency_key,
            now_unix_ms: parsed.now_unix_ms.unwrap_or_else(unix_now_ms),
        };
        match self.repo.create_exchange(&req).await {
            Ok(exchange) => HttpResponse::json(200, &exchange),
            Err(error) => error_response(error),
        }
    }

    async fn handle_get_exchange_async(&self, tenant: &str, exchange_id: &str) -> HttpResponse {
        if let Err(error) = validate_exchange_id(exchange_id) {
            return error_response(error);
        }
        let now_ms = unix_now_ms();
        match self.repo.get_exchange(tenant, exchange_id).await {
            Ok(Some(ex)) if !ex.is_expired_at(now_ms) => HttpResponse::json(200, &ex),
            Ok(Some(_) | None) => HttpResponse::error(404, "exchange not found"),
            Err(error) => error_response(error),
        }
    }

    async fn handle_drop_exchange_async(&self, tenant: &str, exchange_id: &str) -> HttpResponse {
        if let Err(error) = validate_exchange_id(exchange_id) {
            return error_response(error);
        }
        match self
            .repo
            .drop_exchange(tenant, exchange_id, unix_now_ms())
            .await
        {
            Ok(Some(dropped)) => HttpResponse::json(200, &dropped),
            Ok(None) => HttpResponse::error(404, "exchange not found"),
            Err(error) => error_response(error),
        }
    }

    async fn handle_seal_exchange_pack_async(
        &self,
        exchange_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct SealPackHttpBody {
            #[serde(default)]
            tenant: Option<String>,
            pack_id: String,
            pack_digest: String,
            total_bytes: u64,
            #[serde(default)]
            writer_fence: u64,
            #[serde(default)]
            barrier_id: Option<String>,
            #[serde(default)]
            idempotency_key: Option<String>,
            #[serde(default)]
            host_node_id: Option<String>,
            #[serde(default)]
            partitions: Vec<ExchangePackPartition>,
            #[serde(default)]
            items: Vec<ExchangePackItem>,
            #[serde(default)]
            now_unix_ms: Option<u64>,
        }
        if let Err(error) = validate_exchange_id(exchange_id) {
            return error_response(error);
        }
        let parsed: SealPackHttpBody = match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(error) => {
                return HttpResponse::error(400, format!("invalid seal pack payload: {error}"));
            }
        };
        let tenant = match resolve_request_tenant(principal, parsed.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let req = SealPackRequest {
            tenant,
            exchange_id: exchange_id.to_owned(),
            pack_id: parsed.pack_id,
            pack_digest: parsed.pack_digest,
            total_bytes: parsed.total_bytes,
            writer_fence: parsed.writer_fence,
            barrier_id: parsed.barrier_id,
            idempotency_key: parsed.idempotency_key,
            host_node_id: parsed.host_node_id,
            partitions: parsed.partitions,
            items: parsed.items,
            now_unix_ms: parsed.now_unix_ms.unwrap_or_else(unix_now_ms),
        };
        match self.repo.seal_exchange_pack(&req).await {
            Ok(exchange) => HttpResponse::json(200, &exchange),
            Err(error) => error_response(error),
        }
    }

    async fn handle_commit_exchange_barrier_async(
        &self,
        exchange_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct CommitBarrierHttpBody {
            #[serde(default)]
            tenant: Option<String>,
            barrier_id: String,
            #[serde(default)]
            writer_fence: u64,
            #[serde(default)]
            idempotency_key: Option<String>,
            #[serde(default)]
            final_pack: Option<SealPackRequest>,
            #[serde(default)]
            now_unix_ms: Option<u64>,
        }
        if let Err(error) = validate_exchange_id(exchange_id) {
            return error_response(error);
        }
        let parsed: CommitBarrierHttpBody = match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid commit barrier payload: {error}"),
                );
            }
        };
        let tenant = match resolve_request_tenant(principal, parsed.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let now_ms = parsed.now_unix_ms.unwrap_or_else(unix_now_ms);
        let final_pack = parsed.final_pack.map(|mut pack| {
            pack.tenant.clone_from(&tenant);
            exchange_id.clone_into(&mut pack.exchange_id);
            if pack.now_unix_ms == 0 {
                pack.now_unix_ms = now_ms;
            }
            pack
        });
        let req = CommitBarrierRequest {
            tenant,
            exchange_id: exchange_id.to_owned(),
            barrier_id: parsed.barrier_id,
            writer_fence: parsed.writer_fence,
            idempotency_key: parsed.idempotency_key,
            final_pack,
            now_unix_ms: now_ms,
        };
        match self.repo.commit_exchange_barrier(&req).await {
            Ok(exchange) => HttpResponse::json(200, &exchange),
            Err(error) => error_response(error),
        }
    }

    async fn handle_list_exchange_ranges_async(
        &self,
        exchange_id: &str,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        if let Err(error) = validate_exchange_id(exchange_id) {
            return error_response(error);
        }
        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let now_unix_ms = parse_query_string(query, "now_unix_ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(unix_now_ms);
        let max_heartbeat_age_ms = parse_query_string(query, "max_heartbeat_age_ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| DefragConfig::default().max_heartbeat_age_ms);
        let req = ExchangeRangeQuery {
            tenant,
            exchange_id: exchange_id.to_owned(),
            partition_key: parse_query_string(query, "partition_key"),
            item_key: parse_query_string(query, "item_key"),
            exclude_node_id: parse_query_string(query, "exclude_node_id"),
            availability_zone: parse_query_string(query, "availability_zone"),
            now_unix_ms,
            max_heartbeat_age_ms,
        };
        match self.repo.list_exchange_ranges(&req).await {
            Ok(ranges) => HttpResponse::json(200, &ranges),
            Err(error) => error_response(error),
        }
    }

    async fn handle_create_private_network_async(
        &self,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        const fn default_auto_wake_true() -> bool {
            true
        }
        #[derive(Deserialize)]
        struct CreateNetworkHttpBody {
            #[serde(default)]
            tenant: Option<String>,
            network_id: String,
            #[serde(default)]
            environment: Option<String>,
            #[serde(default)]
            ipv6_prefix: Option<String>,
            #[serde(default)]
            ipv4_cidr: Option<String>,
            #[serde(default)]
            default_intra_policy: crate::PrivateNetworkPolicyMode,
            #[serde(default)]
            intra_rules: Vec<crate::PrivateNetworkL4Rule>,
            #[serde(default = "default_auto_wake_true")]
            auto_wake_paused: bool,
            #[serde(default)]
            idempotency_key: Option<String>,
            #[serde(default)]
            now_unix_ms: Option<u64>,
        }
        let parsed: CreateNetworkHttpBody = match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid create private network payload: {error}"),
                );
            }
        };
        let tenant = match resolve_request_tenant(principal, parsed.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let req = crate::CreatePrivateNetworkRequest {
            tenant,
            network_id: parsed.network_id,
            environment: parsed.environment,
            ipv6_prefix: parsed.ipv6_prefix,
            ipv4_cidr: parsed.ipv4_cidr,
            default_intra_policy: parsed.default_intra_policy,
            intra_rules: parsed.intra_rules,
            auto_wake_paused: parsed.auto_wake_paused,
            idempotency_key: parsed.idempotency_key,
            now_unix_ms: parsed.now_unix_ms.unwrap_or_else(unix_now_ms),
        };
        match self.repo.create_private_network(&req).await {
            Ok(network) => HttpResponse::json(200, &network),
            Err(error) => error_response(error),
        }
    }

    async fn handle_get_private_network_async(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> HttpResponse {
        if let Err(error) = crate::validate_private_network_id(network_id) {
            return error_response(error);
        }
        match self.repo.get_private_network(tenant, network_id).await {
            Ok(Some(network)) => HttpResponse::json(200, &network),
            Ok(None) => HttpResponse::error(404, "private network not found"),
            Err(error) => error_response(error),
        }
    }

    async fn handle_delete_private_network_async(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> HttpResponse {
        if let Err(error) = crate::validate_private_network_id(network_id) {
            return error_response(error);
        }
        match self.delete_private_network_typed(tenant, network_id).await {
            Ok(Some(deleted)) => HttpResponse::json(200, &deleted),
            Ok(None) => HttpResponse::error(404, "private network not found"),
            Err(error) => error_response(error),
        }
    }

    async fn handle_clone_private_network_async(
        &self,
        source_network_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct CloneNetworkHttpBody {
            #[serde(default)]
            tenant: Option<String>,
            target_network_id: String,
            #[serde(default)]
            environment: Option<String>,
            #[serde(default)]
            idempotency_key: Option<String>,
            #[serde(default)]
            now_unix_ms: Option<u64>,
        }
        if let Err(error) = crate::validate_private_network_id(source_network_id) {
            return error_response(error);
        }
        let parsed: CloneNetworkHttpBody = match serde_json::from_slice(body) {
            Ok(val) => val,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid clone private network payload: {error}"),
                );
            }
        };
        let tenant = match resolve_request_tenant(principal, parsed.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let req = crate::ClonePrivateNetworkRequest {
            tenant,
            source_network_id: source_network_id.to_owned(),
            target_network_id: parsed.target_network_id,
            environment: parsed.environment,
            idempotency_key: parsed.idempotency_key,
            now_unix_ms: parsed.now_unix_ms.unwrap_or_else(unix_now_ms),
        };
        match self.repo.clone_private_network(&req).await {
            Ok(cloned) => HttpResponse::json(200, &cloned),
            Err(error) => error_response(error),
        }
    }

    async fn handle_list_private_network_endpoints_async(
        &self,
        network_id: &str,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        if let Err(error) = crate::validate_private_network_id(network_id) {
            return error_response(error);
        }
        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        match self
            .list_private_network_endpoints_typed(&tenant, network_id)
            .await
        {
            Ok(endpoints) => HttpResponse::json(
                200,
                serde_json::json!({
                    "tenant": tenant,
                    "network_id": network_id,
                    "endpoints": endpoints,
                }),
            ),
            Err(error) => error_response(error),
        }
    }

    async fn handle_get_checkpoint_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
        checkpoint_id: &str,
        wait_ms: u64,
    ) -> HttpResponse {
        if let Err(error) = validate_checkpoint_id(checkpoint_id) {
            return error_response(error);
        }
        let initial = match self
            .repo
            .get_checkpoint(tenant, sandbox_id, checkpoint_id)
            .await
        {
            Ok(Some(cp)) => cp,
            Ok(None) => return HttpResponse::error(404, "checkpoint not found"),
            Err(error) => return error_response(error),
        };
        if wait_ms == 0 || initial.status != CheckpointStatus::Deleting {
            return HttpResponse::json(200, &initial);
        }
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(MAX_LONG_POLL_WAIT_MS));
        loop {
            // Re-acquire notifier on each iteration because `notify_checkpoint`
            // removes the entry on wakeup; reusing the old `Arc<Notify>` would
            // hang until `deadline` if a second notification arrives.
            let notify = self
                .runtime
                .checkpoint_notifier(tenant, sandbox_id, checkpoint_id);
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self
                .repo
                .get_checkpoint(tenant, sandbox_id, checkpoint_id)
                .await
            {
                Ok(None) => {
                    return HttpResponse::json(
                        200,
                        CheckpointDeleteResponse {
                            deleted: true,
                            status: "deleted",
                            checkpoint: initial,
                        },
                    );
                }
                Ok(Some(current)) if current.status != CheckpointStatus::Deleting => {
                    return HttpResponse::json(200, &current);
                }
                Ok(Some(current)) => {
                    if tokio::time::Instant::now() >= deadline {
                        return HttpResponse::json(200, &current);
                    }
                    tokio::select! {
                        () = notified => {}
                        () = tokio::time::sleep_until(deadline) => {
                            return match self.repo.get_checkpoint(tenant, sandbox_id, checkpoint_id).await {
                                Ok(None) => HttpResponse::json(
                                    200,
                                    CheckpointDeleteResponse {
                                        deleted: true,
                                        status: "deleted",
                                        checkpoint: initial,
                                    },
                                ),
                                Ok(Some(final_cp)) => HttpResponse::json(200, &final_cp),
                                Err(error) => error_response(error),
                            };
                        }
                    }
                }
                Err(error) => return error_response(error),
            }
        }
    }

    async fn handle_delete_checkpoint_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
        checkpoint_id: &str,
        wait_ms: u64,
    ) -> HttpResponse {
        if let Err(error) = validate_checkpoint_id(checkpoint_id) {
            return error_response(error);
        }
        let marking = match self
            .repo
            .request_delete_checkpoint(tenant, sandbox_id, checkpoint_id, unix_now_ms())
            .await
        {
            Ok(record) => record,
            Err(ControlError::MissingCheckpoint(_)) => {
                return HttpResponse::error(404, "checkpoint not found");
            }
            Err(error) => return error_response(error),
        };
        // Wake worker nodes so a node in the checkpoint's pool immediately runs
        // `LayerStore::remove_checkpoint` + GC reclaim.
        self.runtime.notify_all_nodes();
        if wait_ms > 0 {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(wait_ms.min(MAX_LONG_POLL_WAIT_MS));
            loop {
                let notify = self
                    .runtime
                    .checkpoint_notifier(tenant, sandbox_id, checkpoint_id);
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match self
                    .repo
                    .get_checkpoint(tenant, sandbox_id, checkpoint_id)
                    .await
                {
                    Ok(None) => {
                        return HttpResponse::json(
                            200,
                            CheckpointDeleteResponse {
                                deleted: true,
                                status: "deleted",
                                checkpoint: marking,
                            },
                        );
                    }
                    Ok(Some(current)) => {
                        if tokio::time::Instant::now() >= deadline {
                            return HttpResponse::json(
                                202,
                                CheckpointDeleteResponse {
                                    deleted: false,
                                    status: "deleting",
                                    checkpoint: current,
                                },
                            );
                        }
                        tokio::select! {
                            () = notified => {}
                            () = tokio::time::sleep_until(deadline) => {
                                return match self.repo.get_checkpoint(tenant, sandbox_id, checkpoint_id).await {
                                    Ok(None) => HttpResponse::json(
                                        200,
                                        CheckpointDeleteResponse {
                                            deleted: true,
                                            status: "deleted",
                                            checkpoint: marking,
                                        },
                                    ),
                                    Ok(Some(current)) => HttpResponse::json(
                                        202,
                                        CheckpointDeleteResponse {
                                            deleted: false,
                                            status: "deleting",
                                            checkpoint: current,
                                        },
                                    ),
                                    Err(error) => error_response(error),
                                };
                            }
                        }
                    }
                    Err(error) => return error_response(error),
                }
            }
        }
        HttpResponse::json(
            202,
            CheckpointDeleteResponse {
                deleted: false,
                status: "deleting",
                checkpoint: marking,
            },
        )
    }

    async fn handle_checkpoint_delete_event_async(
        &self,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let envelope = match serde_json::from_slice::<CheckpointDeleteEventEnvelope>(body) {
            Ok(env) => env,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid checkpoint delete event: {error}"),
                );
            }
        };
        if let Err((status, msg)) = self.config.node_auth_valid(
            envelope.registration_token.as_deref(),
            peer_tls,
            Some(envelope.event.node_id.as_str()),
        ) {
            return HttpResponse::error(status, msg);
        }
        match self
            .repo
            .apply_checkpoint_delete_event(&envelope.event)
            .await
        {
            Ok(updated) => {
                let notify_tenant = updated
                    .as_ref()
                    .map_or(envelope.event.tenant.as_str(), |cp| cp.tenant.as_str());
                self.runtime.notify_checkpoint(
                    notify_tenant,
                    &envelope.event.source_sandbox,
                    &envelope.event.checkpoint_id,
                );
                HttpResponse::json(
                    200,
                    serde_json::json!({
                        "accepted": true,
                        "deleted": envelope.event.deleted,
                        "checkpoint": updated,
                    }),
                )
            }
            Err(error) => error_response(error),
        }
    }

    async fn handle_checkpoint_durability_event_async(
        &self,
        body: &[u8],
        peer_tls: Option<&PeerTlsIdentity>,
    ) -> HttpResponse {
        let envelope = match serde_json::from_slice::<CheckpointDurabilityEventEnvelope>(body) {
            Ok(env) => env,
            Err(error) => {
                return HttpResponse::error(
                    400,
                    format!("invalid checkpoint durability event: {error}"),
                );
            }
        };
        if let Err((status, msg)) = self.config.node_auth_valid(
            envelope.registration_token.as_deref(),
            peer_tls,
            Some(envelope.event.node_id.as_str()),
        ) {
            return HttpResponse::error(status, msg);
        }
        match self
            .repo
            .apply_checkpoint_durability_event(&envelope.event)
            .await
        {
            Ok(updated) => {
                let notify_tenant = updated
                    .as_ref()
                    .map_or(envelope.event.tenant.as_str(), |cp| cp.tenant.as_str());
                self.runtime.notify_checkpoint(
                    notify_tenant,
                    &envelope.event.source_sandbox,
                    &envelope.event.checkpoint_id,
                );
                HttpResponse::json(
                    200,
                    serde_json::json!({
                        "accepted": true,
                        "checkpoint": updated,
                    }),
                )
            }
            Err(error) => error_response(error),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_upsert_service(&self, body: &[u8], principal: &AuthPrincipal) -> HttpResponse {
        #[derive(Deserialize)]
        struct InitialRevisionInput {
            revision_id: String,
            template_id: String,
            #[serde(default = "default_svc_port")]
            port: u16,
            #[serde(default = "default_svc_vcpu")]
            vcpu_count: u8,
            #[serde(default = "default_svc_mem")]
            memory_mib: u32,
            #[serde(default)]
            image_ref: Option<String>,
            #[serde(default)]
            policy: SandboxPolicy,
            #[serde(default)]
            scaling: crate::ServiceScalingPolicy,
            #[serde(default)]
            health_check: crate::ServiceHealthCheck,
            #[serde(default)]
            connection_parking: crate::ConnectionParkingConfig,
        }
        const fn default_svc_port() -> u16 {
            crate::DEFAULT_SERVICE_PORT
        }
        const fn default_svc_vcpu() -> u8 {
            1
        }
        const fn default_svc_mem() -> u32 {
            512
        }
        #[derive(Deserialize)]
        struct UpsertServiceBody {
            #[serde(default)]
            tenant: Option<String>,
            service_id: String,
            #[serde(default = "crate::default_pool_id")]
            pool: String,
            #[serde(default)]
            domains: Vec<String>,
            #[serde(default)]
            traffic: Vec<crate::TrafficTarget>,
            #[serde(default)]
            auth_mode: crate::ServiceAuthMode,
            #[serde(default)]
            default_isolation: crate::IsolationRequirement,
            #[serde(default)]
            private_network_id: Option<String>,
            #[serde(default)]
            default_anti_affinity: Option<crate::AntiAffinityPolicy>,
            #[serde(default)]
            revision: Option<InitialRevisionInput>,
        }

        let req = match serde_json::from_slice::<UpsertServiceBody>(body) {
            Ok(parsed) => parsed,
            Err(err) => return HttpResponse::error(400, format!("invalid service request: {err}")),
        };
        let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let now = unix_now_ms();
        let mut domains = req.domains;
        if domains.is_empty() {
            let base = self.config.preview_domain.trim().trim_start_matches('.');
            let suffix = if base.is_empty() { "mabox.local" } else { base };
            domains.push(format!("{}.{}.{}", req.service_id, tenant, suffix));
        }
        let mut initial_rev = req.revision.map(|r| crate::ServiceRevision {
            tenant: tenant.clone(),
            service_id: req.service_id.clone(),
            revision_id: r.revision_id,
            template_id: r.template_id.clone(),
            port: r.port,
            spec: crate::PersistedSpec {
                image_ref: r
                    .image_ref
                    .unwrap_or_else(|| format!("template://{}", r.template_id)),
                vcpu_count: r.vcpu_count,
                memory_mib: r.memory_mib,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 10_000,
            },
            policy: r.policy,
            scaling: r.scaling,
            health_check: r.health_check,
            connection_parking: r.connection_parking,
            status: crate::ServiceRevisionStatus::Active,
            created_unix_ms: now,
        });
        if let Some(rev) = initial_rev.as_mut()
            && let Err(err) = self.validate_and_apply_service_revision_defaults(rev, &req.pool)
        {
            return error_response(err);
        }
        if let Some(net_id) = req.private_network_id.as_deref() {
            if let Err(err) = crate::validate_private_network_id(net_id) {
                return error_response(err);
            }
            match self.repo.get_private_network(&tenant, net_id).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return error_response(ControlError::PrivateNetworkNotFound {
                        tenant,
                        network_id: net_id.to_owned(),
                    });
                }
                Err(err) => return error_response(err),
            }
        }
        let record = crate::ServiceRecord {
            tenant,
            service_id: req.service_id,
            pool: req.pool,
            domains,
            traffic: req.traffic,
            auth_mode: req.auth_mode,
            default_isolation: req.default_isolation,
            private_network_id: req.private_network_id,
            default_anti_affinity: req.default_anti_affinity,
            route_version: 1,
            created_unix_ms: now,
            updated_unix_ms: now,
        };
        match self
            .runtime
            .services
            .upsert_service(record, initial_rev, now)
        {
            Ok((service, revision)) => HttpResponse::json(
                200,
                serde_json::json!({ "service": service, "revision": revision }),
            ),
            Err(err) => error_response(err),
        }
    }

    fn handle_get_service(&self, tenant: &str, service_id: &str) -> HttpResponse {
        let Some(service) = self.runtime.services.get_service(tenant, service_id) else {
            return HttpResponse::error(404, "service not found");
        };
        let revisions = self.runtime.services.list_revisions(tenant, service_id);
        let replicas = self.runtime.services.list_replicas(tenant, service_id);
        HttpResponse::json(
            200,
            serde_json::json!({
                "service": service,
                "revisions": revisions,
                "replicas": replicas,
            }),
        )
    }

    fn handle_publish_service_revision(
        &self,
        service_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct PublishRevisionBody {
            #[serde(default)]
            tenant: Option<String>,
            revision_id: String,
            template_id: String,
            #[serde(default = "default_rev_port")]
            port: u16,
            #[serde(default = "default_rev_vcpu")]
            vcpu_count: u8,
            #[serde(default = "default_rev_mem")]
            memory_mib: u32,
            #[serde(default)]
            image_ref: Option<String>,
            #[serde(default)]
            policy: SandboxPolicy,
            #[serde(default)]
            scaling: crate::ServiceScalingPolicy,
            #[serde(default)]
            health_check: crate::ServiceHealthCheck,
            #[serde(default)]
            connection_parking: crate::ConnectionParkingConfig,
        }
        const fn default_rev_port() -> u16 {
            crate::DEFAULT_SERVICE_PORT
        }
        const fn default_rev_vcpu() -> u8 {
            1
        }
        const fn default_rev_mem() -> u32 {
            512
        }

        let req = match serde_json::from_slice::<PublishRevisionBody>(body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return HttpResponse::error(400, format!("invalid revision request: {err}"));
            }
        };
        let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let now = unix_now_ms();
        let service_pool = self
            .runtime
            .services
            .get_service(&tenant, service_id)
            .map_or_else(crate::default_pool_id, |svc| svc.pool);
        let mut rev = crate::ServiceRevision {
            tenant,
            service_id: service_id.to_owned(),
            revision_id: req.revision_id,
            template_id: req.template_id.clone(),
            port: req.port,
            spec: crate::PersistedSpec {
                image_ref: req
                    .image_ref
                    .unwrap_or_else(|| format!("template://{}", req.template_id)),
                vcpu_count: req.vcpu_count,
                memory_mib: req.memory_mib,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 10_000,
            },
            policy: req.policy,
            scaling: req.scaling,
            health_check: req.health_check,
            connection_parking: req.connection_parking,
            status: crate::ServiceRevisionStatus::Active,
            created_unix_ms: now,
        };
        if let Err(err) = self.validate_and_apply_service_revision_defaults(&mut rev, &service_pool)
        {
            return error_response(err);
        }
        match self.runtime.services.publish_revision(rev, now) {
            Ok(published) => HttpResponse::json(201, &published),
            Err(err) => error_response(err),
        }
    }

    fn handle_set_service_traffic(
        &self,
        service_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct SetTrafficBody {
            #[serde(default)]
            tenant: Option<String>,
            traffic: Vec<crate::TrafficTarget>,
        }
        let req = match serde_json::from_slice::<SetTrafficBody>(body) {
            Ok(parsed) => parsed,
            Err(err) => return HttpResponse::error(400, format!("invalid traffic request: {err}")),
        };
        let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        match self
            .runtime
            .services
            .set_traffic(&tenant, service_id, req.traffic, unix_now_ms())
        {
            Ok(updated) => HttpResponse::json(200, &updated),
            Err(err) => error_response(err),
        }
    }

    fn handle_list_service_replicas(
        &self,
        service_id: &str,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let tenant = match principal.resolve_tenant(parse_query_string(query, "tenant").as_deref())
        {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        if self
            .runtime
            .services
            .get_service(&tenant, service_id)
            .is_none()
        {
            return HttpResponse::error(404, "service not found");
        }
        let replicas = self.runtime.services.list_replicas(&tenant, service_id);
        HttpResponse::json(200, serde_json::json!({ "replicas": replicas }))
    }

    async fn handle_upsert_service_replica(
        &self,
        service_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct UpsertReplicaBody {
            #[serde(default)]
            tenant: Option<String>,
            revision_id: String,
            sandbox_id: String,
            #[serde(default)]
            node_id: Option<String>,
            #[serde(default)]
            isolation_class: crate::IsolationClass,
            #[serde(default)]
            health_state: crate::ReplicaHealthState,
        }
        let req = match serde_json::from_slice::<UpsertReplicaBody>(body) {
            Ok(parsed) => parsed,
            Err(err) => return HttpResponse::error(400, format!("invalid replica request: {err}")),
        };
        let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        // Verify sandbox ownership when the sandbox exists in ControlRepository so a
        // tenant can never register or hijack another tenant's sandbox as its replica.
        let key = match make_key(&tenant, &req.sandbox_id) {
            Ok(key) => key,
            Err(err) => return error_response(err),
        };
        match self.repo.get_public_sandbox(&key).await {
            Ok(_) => {}
            Err(ControlError::NotFound(_)) => {
                match self.repo.find_sandbox_by_id(&req.sandbox_id).await {
                    Ok(Some(existing)) if existing.tenant != tenant => {
                        return HttpResponse::error(
                            403,
                            format!("sandbox {} is owned by a different tenant", req.sandbox_id),
                        );
                    }
                    Ok(_) => {}
                    Err(err) => return error_response(ControlError::Store(err)),
                }
            }
            Err(err) => return error_response(err),
        }
        let now = unix_now_ms();
        let rep = crate::ServiceReplica {
            tenant,
            service_id: service_id.to_owned(),
            revision_id: req.revision_id,
            sandbox_id: req.sandbox_id,
            node_id: req.node_id,
            isolation_class: req.isolation_class,
            health_state: req.health_state,
            created_unix_ms: now,
            last_active_unix_ms: now,
        };
        match self.runtime.services.upsert_replica(rep, now) {
            Ok(saved) => HttpResponse::json(200, &saved),
            Err(err) => error_response(err),
        }
    }

    fn handle_get_service_route(
        &self,
        query: Option<&str>,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let Some(host) = parse_query_string(query, "host") else {
            return HttpResponse::error(400, "missing required query parameter 'host'");
        };
        let Some(snapshot) = self.runtime.services.resolve_service_route(&host) else {
            return HttpResponse::error(404, "service route not found");
        };
        if let Err(err) = principal.check_tenant_access(&snapshot.tenant) {
            return HttpResponse::error(err.status_code(), err.message());
        }
        HttpResponse::json(200, &snapshot)
    }

    async fn handle_ingress_wake_activity(
        &self,
        sandbox_id: &str,
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        match self.repo.find_sandbox_by_id(sandbox_id).await {
            Ok(Some(sb)) => {
                if let Err(err) = principal.check_tenant_access(&sb.tenant) {
                    return HttpResponse::error(err.status_code(), err.message());
                }
                let now = unix_now_ms();
                if let Some(node_id) = sb.assigned_node.as_deref() {
                    self.runtime.record_direct_activity(node_id, &sb.sandbox);
                }
                let _ = self.runtime.services.record_replica_activity(
                    &sb.tenant,
                    &sb.sandbox,
                    0,
                    1,
                    now,
                );
                HttpResponse::json(
                    200,
                    serde_json::json!({
                        "accepted": true,
                        "sandbox": sb.sandbox,
                        "observed": IngressRouteResponse::observed_label(sb.observed),
                    }),
                )
            }
            Ok(None) => HttpResponse::error(404, "sandbox not found"),
            Err(error) => error_response(ControlError::Store(error)),
        }
    }

    async fn handle_service_scale_demand(
        &self,
        service_id: &str,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        #[derive(Deserialize)]
        struct ScaleDemandBody {
            #[serde(default)]
            tenant: Option<String>,
            edge_id: String,
            revision_id: String,
            #[serde(default)]
            inflight: u32,
            #[serde(default)]
            queued: u32,
            #[serde(default)]
            observed_unix_ms: Option<u64>,
        }
        let req = match serde_json::from_slice::<ScaleDemandBody>(body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return HttpResponse::error(400, format!("invalid scale-demand request: {err}"));
            }
        };
        let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        // Always use the authoritative server clock for demand accounting and global
        // reconciliation so a malicious or skewed client cannot spoof future timestamps
        // to trigger cross-tenant scale-down/GC DoS.
        let now = unix_now_ms();
        let _ = req.observed_unix_ms;
        let demand = crate::EdgeScaleDemand {
            edge_id: req.edge_id,
            revision_id: req.revision_id,
            inflight: req.inflight,
            queued: req.queued,
            observed_unix_ms: now,
        };
        match self
            .runtime
            .services
            .report_scale_demand(&tenant, service_id, demand, now)
        {
            Ok(decision) => {
                if decision.scale_up_delta > 0 {
                    let _ = self.reconcile_services_tick(now).await;
                }
                HttpResponse::json(200, &decision)
            }
            Err(err) => error_response(err),
        }
    }

    async fn handle_agent_token_async(
        &self,
        body: &[u8],
        principal: &AuthPrincipal,
    ) -> HttpResponse {
        let req = match serde_json::from_slice::<AgentTokenRequest>(body) {
            Ok(req) => req,
            Err(error) => {
                return HttpResponse::error(400, format!("invalid agent-token request: {error}"));
            }
        };
        let requested_tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
            Ok(t) => t,
            Err(err) => return HttpResponse::error(err.status_code(), err.message()),
        };
        let Some(secret) = self.config.preview_signing_secret.as_deref() else {
            return HttpResponse::error(
                503,
                "MABOX_PREVIEW_SIGNING_SECRET must be configured to mint scoped agent tokens",
            );
        };
        let sandbox_record = match self.repo.find_sandbox_by_id(&req.sandbox).await {
            Ok(Some(sb)) if sb.tenant == requested_tenant => sb,
            Ok(_) => return HttpResponse::error(404, "sandbox not found"),
            Err(error) => return error_response(ControlError::Store(error)),
        };
        let tenant = sandbox_record.tenant.clone();
        let sandbox = sandbox_record.sandbox.clone();
        let pool = sandbox_record.pool_id().to_owned();
        let ttl_secs = req.ttl_secs.unwrap_or(3600).clamp(10, 86_400);
        let expires_at_unix_s = (unix_now_ms() / 1_000).saturating_add(ttl_secs);
        let token = match sign_wire_preview_token(
            secret,
            &WirePreviewClaims {
                tenant: &tenant,
                sandbox: &sandbox,
                port: 0,
                pool: &pool,
                scope: "agent",
                exp_unix_s: expires_at_unix_s,
            },
        ) {
            Ok(tok) => tok,
            Err(err) => {
                return HttpResponse::error(500, format!("failed to sign agent token: {err}"));
            }
        };
        let cutoff = unix_now_ms().saturating_sub(EDGE_HEARTBEAT_TTL_MS);
        let edges = match self.repo.list_healthy_edges(Some(&pool), cutoff).await {
            Ok(Some(edges)) => edges,
            Ok(None) | Err(_) => self.runtime.list_healthy_edges(Some(&pool), cutoff),
        };
        HttpResponse::json(
            200,
            AgentTokenResponse {
                token,
                sandbox,
                pool,
                scope: "agent",
                expires_at_unix_s,
                edges,
            },
        )
    }

    fn should_fast_wake_autoscaler(
        &self,
        method: &str,
        route_path: &str,
        status: u16,
        body: &[u8],
    ) -> bool {
        let Some(cfg) = &self.config.autoscaler else {
            return false;
        };
        if !cfg.enabled || cfg.driver.is_none() {
            return false;
        }
        if method == "POST" && route_path == "/v1/command" && status == 202 {
            return true;
        }
        if method == "POST"
            && route_path == "/v1/node/poll"
            && status == 200
            && serde_json::from_slice::<NodePollRequest>(body).is_ok_and(|req| req.preempting)
        {
            return true;
        }
        false
    }

    async fn execute_rebalance_backend(
        &self,
        config: &RebalanceConfig,
        dry_run: bool,
    ) -> Result<RebalanceExecutionReport, ControlError> {
        let report = self.repo.execute_rebalance_step(config, dry_run).await?;
        if !dry_run
            && (!report.paused_operations.is_empty()
                || !report.restored_operations.is_empty()
                || !report.parked_operations.is_empty())
            && let Ok(state) = self.repo.load_state().await
        {
            notify_rebalance_nodes(&self.runtime, &report, &state);
        }
        Ok(report)
    }

    async fn execute_defrag_backend(
        &self,
        config: &DefragConfig,
        dry_run: bool,
    ) -> Result<DefragExecutionReport, ControlError> {
        let report = self.repo.execute_defrag_step(config, dry_run).await?;
        if !dry_run
            && (!report.paused_operations.is_empty() || !report.restored_operations.is_empty())
            && let Ok(state) = self.repo.load_state().await
        {
            notify_defrag_nodes(&self.runtime, &report, &state);
        }
        Ok(report)
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_autoscaler_reconcile_async(
        &self,
        req: AutoscalerReconcileRequest,
    ) -> HttpResponse {
        let Some(cfg) = self.config.autoscaler.clone() else {
            return HttpResponse::error(
                503,
                "embedded autoscaler is disabled (set MABOX_AUTOSCALER_ENABLED=true)",
            );
        };
        if !cfg.enabled {
            return HttpResponse::error(
                503,
                "embedded autoscaler is disabled (set MABOX_AUTOSCALER_ENABLED=true)",
            );
        }

        let now_ms = req.now_unix_ms.unwrap_or_else(unix_now_ms);
        let lease_ttl_ms = req.lease_ttl_ms.unwrap_or(cfg.lease_ttl_ms);
        let holder = req.holder.unwrap_or_else(|| cfg.lease_holder.clone());
        let dry_run = req.dry_run.unwrap_or(cfg.default_dry_run);

        // Guard against same-process concurrent reconciles (e.g. bursts of 202
        // fast-wakes sharing the same process-wide `lease_holder`).
        let Ok(_in_process_guard) = self.runtime.autoscaler_inflight.try_lock() else {
            return HttpResponse::json(
                200,
                AutoscalerReconcileReport {
                    skipped_lease_held: true,
                    lease_holder: Some(holder),
                    dry_run,
                    ..AutoscalerReconcileReport::default()
                },
            );
        };

        let idle_since = match self
            .repo
            .try_acquire_autoscaler_lease(&holder, now_ms, lease_ttl_ms)
            .await
        {
            Ok(Some(idle)) => idle,
            Ok(None) => {
                let current_holder = self
                    .repo
                    .load_state()
                    .await
                    .ok()
                    .map(|s| s.autoscaler.lease_holder)
                    .filter(|h| !h.is_empty());
                return HttpResponse::json(
                    200,
                    AutoscalerReconcileReport {
                        skipped_lease_held: true,
                        lease_holder: current_holder,
                        dry_run,
                        ..AutoscalerReconcileReport::default()
                    },
                );
            }
            Err(error) => return error_response(error),
        };

        let control_state = match self.repo.load_state().await {
            Ok(state) => state,
            Err(error) => {
                let _ = self
                    .repo
                    .commit_autoscaler_state(&holder, &idle_since, true)
                    .await;
                return error_response(ControlError::Store(error));
            }
        };

        let instances: Vec<CloudWorkerInstance> = if let Some(driver) = cfg.driver.clone() {
            match tokio::task::spawn_blocking(move || driver.list_instances()).await {
                Ok(Ok(list)) => list,
                Ok(Err(error)) => {
                    let _ = self
                        .repo
                        .commit_autoscaler_state(&holder, &idle_since, true)
                        .await;
                    return HttpResponse::error(
                        502,
                        format!("autoscaler list_instances failed: {error}"),
                    );
                }
                Err(error) => {
                    let _ = self
                        .repo
                        .commit_autoscaler_state(&holder, &idle_since, true)
                        .await;
                    return HttpResponse::error(
                        500,
                        format!("autoscaler worker join failed: {error}"),
                    );
                }
            }
        } else {
            control_state
                .nodes
                .iter()
                .map(|node| CloudWorkerInstance {
                    name: node.id.clone(),
                    zone: "local".to_owned(),
                    machine_type: "local".to_owned(),
                    spot: false,
                    created_unix_ms: node.last_heartbeat_unix_ms,
                    trusted_tenant_scope: node.trusted_tenant_scope.clone(),
                })
                .collect()
        };

        let mut reconciler = AutoscalerState::from_idle_since(idle_since);
        let decision = reconciler.reconcile(&cfg.policy, &control_state, &instances, now_ms);
        let updated_idle = reconciler.into_idle_since();

        let mut report = AutoscalerReconcileReport {
            skipped_lease_held: false,
            lease_holder: Some(holder.clone()),
            dry_run,
            decision: decision.clone(),
            ..AutoscalerReconcileReport::default()
        };

        if decision.trigger_rebalance {
            let rebalance_cfg = RebalanceConfig {
                max_host_memory_used_pct: cfg.policy.max_host_memory_used_pct,
                max_host_cpu_used_pct: cfg.policy.max_host_cpu_used_pct,
                now_unix_ms: now_ms,
                evacuate_overcommitted: cfg.policy.should_evacuate_overcommitted(),
                migration_transport: self.config.migration_transport,
                ..RebalanceConfig::default()
            };
            if let Ok(rebal) = self
                .execute_rebalance_backend(&rebalance_cfg, dry_run)
                .await
            {
                report.rebalance_paused = rebal.paused_operations.len();
                report.rebalance_restored = rebal.restored_operations.len();
            }
        }

        if decision.trigger_defrag {
            let defrag_cfg = DefragConfig {
                now_unix_ms: now_ms,
                migration_transport: self.config.migration_transport,
                ..DefragConfig::default()
            };
            if let Ok(defrag) = self.execute_defrag_backend(&defrag_cfg, dry_run).await {
                report.defrag_paused = defrag.paused_operations.len();
                report.defrag_restored = defrag.restored_operations.len();
            }
        }

        if !dry_run && let Some(driver) = cfg.driver.clone() {
            if decision.scale_up_count > 0 {
                let batch: Vec<crate::autoscaler::ProvisionRequest> = (0..decision.scale_up_count)
                    .map(|idx| {
                        let role = decision
                            .scale_up_roles
                            .get(idx)
                            .copied()
                            .unwrap_or(ScaleUpRole::Burst);
                        let tenant_scope =
                            decision.scale_up_tenants.get(idx).and_then(Clone::clone);
                        let name = crate::autoscaler::format_provision_instance_name(
                            &cfg.instance_prefix,
                            role,
                            tenant_scope.as_deref(),
                            now_ms / 1_000,
                            idx,
                        );
                        let isolation_class = cfg
                            .policy
                            .resolved_provision_isolation_class(tenant_scope.is_some());
                        crate::autoscaler::ProvisionRequest {
                            name,
                            role,
                            trusted_tenant_scope: tenant_scope,
                            isolation_class,
                        }
                    })
                    .collect();
                let drv = Arc::clone(&driver);
                match tokio::task::spawn_blocking(move || {
                    drv.create_instances_for_requests_dyn(&batch)
                })
                .await
                {
                    Ok(Ok(created)) => report.created_instances.extend(created),
                    Ok(Err(error)) => {
                        let _ = self
                            .repo
                            .commit_autoscaler_state(&holder, &updated_idle, true)
                            .await;
                        return HttpResponse::error(
                            502,
                            format!("autoscaler create_instances_batch failed: {error}"),
                        );
                    }
                    Err(error) => {
                        let _ = self
                            .repo
                            .commit_autoscaler_state(&holder, &updated_idle, true)
                            .await;
                        return HttpResponse::error(
                            500,
                            format!("autoscaler worker join failed: {error}"),
                        );
                    }
                }
            }

            for node_name in &decision.scale_down_nodes {
                // Soft-cordon before VM deletion and re-check that no sandbox landed on
                // this node during the reconcile window (eliminating scheduling TOCTOU).
                // Capture prior node metrics so aborting or failing deletion restores the
                // node instead of leaving it poisoned with `preempting: true, capacity: 0`.
                let prior_node = control_state
                    .nodes
                    .iter()
                    .find(|n| n.id == *node_name)
                    .cloned();
                let mut soft_cordoned_node_id: Option<NodeId> = None;
                if let Ok(node_id) = NodeId::new(node_name.clone()) {
                    if let Some(prior) = prior_node.as_ref() {
                        let mut cordon_metrics = persisted_node_to_metrics(prior);
                        cordon_metrics.capacity_cpu = 0;
                        cordon_metrics.capacity_memory_mib = 0;
                        cordon_metrics.physical_cpu = 0;
                        cordon_metrics.physical_memory_mib = 0;
                        cordon_metrics.preempting = true;
                        let _ = self
                            .repo
                            .heartbeat_with_metrics(&node_id, cordon_metrics, now_ms)
                            .await;
                        soft_cordoned_node_id = Some(node_id.clone());
                    }
                    let has_protected_sandbox = match self.repo.load_state().await {
                        Ok(fresh_state) => fresh_state.sandboxes.iter().any(|sb| {
                            sb.assigned_node.as_deref() == Some(node_name.as_str())
                                && (matches!(
                                    sb.observed,
                                    SandboxStateWire::Creating
                                        | SandboxStateWire::Running
                                        | SandboxStateWire::Stopping
                                        | SandboxStateWire::Dormant
                                ) || (sb.observed == SandboxStateWire::Paused
                                    && sb.checkpoint.is_none()))
                        }),
                        // Fail closed when state cannot be re-verified before VM deletion.
                        Err(_) => true,
                    };
                    if has_protected_sandbox {
                        if let (Some(nid), Some(prior)) =
                            (soft_cordoned_node_id.as_ref(), prior_node.as_ref())
                        {
                            let _ = self
                                .repo
                                .heartbeat_with_metrics(
                                    nid,
                                    persisted_node_to_metrics(prior),
                                    now_ms,
                                )
                                .await;
                        }
                        continue;
                    }
                }
                let target = node_name.clone();
                let drv = Arc::clone(&driver);
                match tokio::task::spawn_blocking(move || drv.delete_instance(&target)).await {
                    Ok(Ok(())) => report.deleted_instances.push(node_name.clone()),
                    Ok(Err(error)) => {
                        if let (Some(nid), Some(prior)) =
                            (soft_cordoned_node_id.as_ref(), prior_node.as_ref())
                        {
                            let _ = self
                                .repo
                                .heartbeat_with_metrics(
                                    nid,
                                    persisted_node_to_metrics(prior),
                                    now_ms,
                                )
                                .await;
                        }
                        let _ = self
                            .repo
                            .commit_autoscaler_state(&holder, &updated_idle, true)
                            .await;
                        return HttpResponse::error(
                            502,
                            format!("autoscaler delete_instance failed: {error}"),
                        );
                    }
                    Err(error) => {
                        if let (Some(nid), Some(prior)) =
                            (soft_cordoned_node_id.as_ref(), prior_node.as_ref())
                        {
                            let _ = self
                                .repo
                                .heartbeat_with_metrics(
                                    nid,
                                    persisted_node_to_metrics(prior),
                                    now_ms,
                                )
                                .await;
                        }
                        let _ = self
                            .repo
                            .commit_autoscaler_state(&holder, &updated_idle, true)
                            .await;
                        return HttpResponse::error(
                            500,
                            format!("autoscaler worker join failed: {error}"),
                        );
                    }
                }
            }
        }

        let _ = self
            .repo
            .commit_autoscaler_state(&holder, &updated_idle, true)
            .await;
        HttpResponse::json(200, report)
    }

    #[allow(dead_code)]
    fn dispatch(&mut self, method: &str, path: &str, body: &[u8]) -> HttpResponse {
        self.dispatch_with_auth(method, path, None, body)
    }

    #[allow(dead_code)]
    fn dispatch_with_auth(
        &mut self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
    ) -> HttpResponse {
        let server = self.clone();
        let method = method.to_owned();
        let path = path.to_owned();
        let authorization = authorization.map(str::to_owned);
        let body = body.to_vec();
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => {
                rt.block_on(server.dispatch_async(&method, &path, authorization.as_deref(), &body))
            }
            Err(error) => HttpResponse::error(500, format!("failed to build runtime: {error}")),
        }
    }
}

fn split_path_and_query(path: &str) -> (&str, Option<&str>) {
    path.split_once('?')
        .map_or((path, None), |(route, query)| (route, Some(query)))
}

fn percent_decode_path_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_query_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'+' {
            out.push(b' ');
            idx += 1;
        } else if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_metering_query(query: Option<&str>) -> Result<(Option<String>, u64, u64), String> {
    let mut tenant: Option<String> = None;
    let mut from_unix_ms: u64 = 0;
    let mut to_unix_ms: Option<u64> = None;
    if let Some(raw_query) = query {
        for pair in raw_query.split('&').filter(|part| !part.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                "tenant" => {
                    let decoded = percent_decode_query_value(value);
                    let trimmed = decoded.trim();
                    if !trimmed.is_empty() {
                        tenant = Some(trimmed.to_owned());
                    }
                }
                "from_unix_ms" => {
                    from_unix_ms = value
                        .trim()
                        .parse::<u64>()
                        .map_err(|error| format!("invalid from_unix_ms query param: {error}"))?;
                }
                "to_unix_ms" => {
                    to_unix_ms = Some(
                        value
                            .trim()
                            .parse::<u64>()
                            .map_err(|error| format!("invalid to_unix_ms query param: {error}"))?,
                    );
                }
                _ => {}
            }
        }
    }
    Ok((tenant, from_unix_ms, to_unix_ms.unwrap_or_else(unix_now_ms)))
}

fn parse_defrag_request(
    body: &[u8],
    default_transport: crate::MigrationTransport,
) -> Result<(DefragConfig, bool), String> {
    let req = if body.iter().all(u8::is_ascii_whitespace) {
        DefragRequest::default()
    } else {
        serde_json::from_slice::<DefragRequest>(body)
            .map_err(|error| format!("invalid defrag request: {error}"))?
    };
    let defaults = DefragConfig::default();
    let cfg = DefragConfig {
        max_source_utilization_pct: req
            .max_source_utilization_pct
            .unwrap_or(defaults.max_source_utilization_pct),
        max_migrations: req.max_migrations.unwrap_or(defaults.max_migrations),
        max_heartbeat_age_ms: req
            .max_heartbeat_age_ms
            .unwrap_or(defaults.max_heartbeat_age_ms),
        now_unix_ms: req.now_unix_ms.unwrap_or_else(unix_now_ms),
        protect_busy_sandboxes: req
            .protect_busy_sandboxes
            .unwrap_or(defaults.protect_busy_sandboxes),
        migration_transport: req.migration_transport.unwrap_or(default_transport),
    };
    Ok((cfg, req.dry_run))
}

fn parse_rebalance_request(
    body: &[u8],
    default_transport: crate::MigrationTransport,
) -> Result<(RebalanceConfig, bool), String> {
    let req = if body.iter().all(u8::is_ascii_whitespace) {
        RebalanceRequest::default()
    } else {
        serde_json::from_slice::<RebalanceRequest>(body)
            .map_err(|error| format!("invalid rebalance request: {error}"))?
    };
    let defaults = RebalanceConfig::default();
    let cfg = RebalanceConfig {
        max_host_memory_used_pct: req
            .max_host_memory_used_pct
            .unwrap_or(defaults.max_host_memory_used_pct),
        max_host_cpu_used_pct: req
            .max_host_cpu_used_pct
            .unwrap_or(defaults.max_host_cpu_used_pct),
        max_migrations: req.max_migrations.unwrap_or(defaults.max_migrations),
        max_heartbeat_age_ms: req
            .max_heartbeat_age_ms
            .unwrap_or(defaults.max_heartbeat_age_ms),
        now_unix_ms: req.now_unix_ms.unwrap_or_else(unix_now_ms),
        protect_busy_sandboxes: req
            .protect_busy_sandboxes
            .unwrap_or(defaults.protect_busy_sandboxes),
        allow_busy_on_preempting: req
            .allow_busy_on_preempting
            .unwrap_or(defaults.allow_busy_on_preempting),
        evacuate_overcommitted: req
            .evacuate_overcommitted
            .unwrap_or(defaults.evacuate_overcommitted),
        park_idle_on_preempting: req
            .park_idle_on_preempting
            .unwrap_or(defaults.park_idle_on_preempting),
        migration_transport: req.migration_transport.unwrap_or(default_transport),
    };
    Ok((cfg, req.dry_run))
}

fn handle_schedule_on_state(
    state: &crate::ControlState,
    runtime: &ServerRuntime,
    config: &ServerConfig,
    body: &[u8],
) -> HttpResponse {
    let req = match serde_json::from_slice::<ScheduleRequest>(body) {
        Ok(req) => req,
        Err(error) => {
            return HttpResponse::error(400, format!("invalid schedule request: {error}"));
        }
    };
    let strategy = match req.strategy.as_deref() {
        Some(raw) => match SchedulerStrategy::parse(Some(raw)) {
            Ok(strategy) => strategy,
            Err(error) => return HttpResponse::error(400, error),
        },
        None => config.scheduler_strategy,
    };
    let now = req.now_unix_ms.unwrap_or_else(unix_now_ms);
    let max_age = req.max_heartbeat_age_ms.unwrap_or(60_000);
    let mut effective_state = state.clone();
    runtime
        .in_flight_affinity
        .merge_into_state(&mut effective_state, now);
    if let Err(err) = req.isolation.validate() {
        return HttpResponse::error(400, err);
    }
    if let Some(aa) = req.anti_affinity.as_ref()
        && let Err(err) = aa.validate()
    {
        return HttpResponse::error(400, err);
    }
    let mut isolation = req.isolation.clone();
    if req.gpu_count > 0
        && !isolation
            .required_capabilities
            .contains(&crate::RuntimeCapability::GpuNvidia)
    {
        isolation
            .required_capabilities
            .push(crate::RuntimeCapability::GpuNvidia);
    }
    if req.cpu_millicores.is_some_and(|m| m < 1_000)
        && !isolation
            .required_capabilities
            .contains(&crate::RuntimeCapability::SubCoreCpu)
    {
        isolation
            .required_capabilities
            .push(crate::RuntimeCapability::SubCoreCpu);
    }
    let mut preferred = req.preferred_artifacts;
    if let Some(raw) = req.affinity_key.as_deref()
        && let Some(key) = crate::format_task_affinity_key(raw)
        && !preferred.contains(&key)
    {
        preferred.insert(0, key);
    }
    if let Some(img) = req.image_ref.as_deref() {
        let derived = crate::format_cas_affinity_key(img)
            .or_else(|| crate::format_rootfs_path_affinity_key(img));
        if let Some(key) = derived
            && !preferred.contains(&key)
        {
            preferred.push(key);
        }
    }
    let sched_req = crate::SchedulingRequirements {
        tenant: req
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::DEFAULT_TENANT),
        cpu_millicores: req
            .cpu_millicores
            .unwrap_or_else(|| req.vcpu_count.saturating_mul(1_000)),
        memory_mib: req.memory_mib,
        gpu_count: req.gpu_count,
        gpu_model: req.gpu_model.as_deref(),
        min_cuda_driver: req.min_cuda_driver.as_deref(),
        isolation,
        required_compat_class: req.required_compat_class.as_deref(),
        gpu_checkpoint_compat: None,
        cloud_policy: config.cloud_isolation_policy.as_ref(),
        anti_affinity: req.anti_affinity.as_ref(),
        exclude_sandbox: None,
    };
    let node = effective_state.select_node_for_requirements(
        &sched_req,
        now,
        max_age,
        strategy,
        req.pool.as_deref(),
        &preferred,
    );
    HttpResponse::json(200, ScheduleResponse { strategy, node })
}

const MAX_BATCH_PREWARM_ITEMS: usize = 256;

#[allow(clippy::too_many_lines)]
async fn handle_nodes_batch_prewarm(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    config: &ServerConfig,
    principal: &AuthPrincipal,
    body: &[u8],
) -> HttpResponse {
    let req = match serde_json::from_slice::<crate::BatchPrewarmRequest>(body) {
        Ok(req) => req,
        Err(error) => {
            return HttpResponse::error(400, format!("invalid batch prewarm request: {error}"));
        }
    };
    if req.items.is_empty() {
        return HttpResponse::error(400, "items must be non-empty");
    }
    if req.items.len() > MAX_BATCH_PREWARM_ITEMS {
        return HttpResponse::error(
            400,
            format!("items exceeds maximum batch size of {MAX_BATCH_PREWARM_ITEMS}"),
        );
    }
    let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
        Ok(t) => t,
        Err(err) => return HttpResponse::error(err.status_code(), err.message()),
    };
    let pool =
        crate::normalize_pool_id(req.pool.as_deref().unwrap_or(crate::DEFAULT_POOL_ID)).to_owned();
    let state = match repo.load_state().await {
        Ok(s) => s,
        Err(error) => return error_response(ControlError::Store(error)),
    };
    let now_ms = unix_now_ms();
    let mut effective_state = state.clone();
    runtime
        .in_flight_affinity
        .merge_into_state(&mut effective_state, now_ms);
    let nodes = effective_state.node_capacities();
    let max_heartbeat_age_ms = if nodes
        .iter()
        .any(|n| n.last_heartbeat_unix_ms >= 1_000_000_000_000)
    {
        60_000
    } else {
        0
    };

    let mut reports = Vec::with_capacity(req.items.len());
    let mut total_dispatched = 0_usize;

    for item in &req.items {
        let mut rootfs_digest: Option<String> = None;
        let mut rootfs_path: Option<String> = None;
        let mut oci_image_ref: Option<String> = None;
        let mut golden_snapshot: Option<crate::GoldenSnapshotRef> = None;
        let mut resolved_template_id = String::new();
        let mut affinity_keys: Vec<String> = Vec::new();
        let peer_hints: Vec<String> = Vec::new();

        if let Some(raw_affinity) = item.affinity_key.as_deref() {
            let Some(formatted) = crate::format_task_affinity_key(raw_affinity) else {
                return HttpResponse::error(400, "invalid affinity_key in batch prewarm item");
            };
            affinity_keys.push(formatted);
        }

        if let Some(tmpl_id) = item
            .template_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match repo.get_template(&tenant, tmpl_id).await {
                Ok(Some(tmpl)) => {
                    resolved_template_id.clone_from(&tmpl.template_id);
                    rootfs_digest.clone_from(&tmpl.rootfs_digest);
                    golden_snapshot.clone_from(&tmpl.golden_snapshot);
                    for k in tmpl.affinity_keys(None) {
                        if !affinity_keys.contains(&k) {
                            affinity_keys.push(k);
                        }
                    }
                }
                Ok(None) => {
                    return HttpResponse::error(404, format!("template {tmpl_id:?} not found"));
                }
                Err(error) => return error_response(error),
            }
        }

        let mut cas_peer_artifact_key: Option<String> = None;
        if let Some(raw_image) = item
            .image_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(cas_key) = crate::format_cas_affinity_key(raw_image) {
                let hex = cas_key.trim_start_matches("cas:").to_owned();
                rootfs_digest = Some(hex);
                if !affinity_keys.contains(&cas_key) {
                    affinity_keys.push(cas_key.clone());
                }
                cas_peer_artifact_key = Some(cas_key);
            } else if raw_image.starts_with('/') {
                let path = Path::new(raw_image);
                let has_traversal = raw_image == "/"
                    || raw_image.bytes().any(|b| b.is_ascii_control())
                    || path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir));
                if has_traversal {
                    return HttpResponse::error(
                        400,
                        format!("invalid rootfs image_ref path {raw_image:?}"),
                    );
                }
                let allowed_exact = path == config.artifact_rootfs.as_path();
                let allowed_dir =
                    crate::is_path_in_allowed_rootfs_dirs(raw_image, &config.allowed_rootfs_dirs);
                if (config.cloud_only || !config.allowed_rootfs_dirs.is_empty())
                    && !allowed_exact
                    && !allowed_dir
                {
                    return HttpResponse::error(
                        400,
                        format!("image_ref {raw_image:?} is not within MABOX_ALLOWED_ROOTFS_DIRS"),
                    );
                }
                rootfs_path = Some(raw_image.to_owned());
                if let Some(path_key) = crate::format_rootfs_path_affinity_key(raw_image)
                    && !affinity_keys.contains(&path_key)
                {
                    affinity_keys.push(path_key);
                }
            } else if let Some(oci_key) = crate::format_oci_image_affinity_key(raw_image) {
                oci_image_ref = Some(raw_image.to_owned());
                if !affinity_keys.contains(&oci_key) {
                    affinity_keys.push(oci_key);
                }
            } else {
                return HttpResponse::error(
                    400,
                    format!(
                        "unsupported prewarm image_ref {raw_image:?}; expected cas://<sha256>, absolute POSIX path, or public remote OCI image ref"
                    ),
                );
            }
        }

        let Some(primary_key) = affinity_keys.first().cloned() else {
            return HttpResponse::error(
                400,
                "each batch prewarm item must specify template_id, image_ref, or affinity_key",
            );
        };

        let warm_all = item.all_nodes || req.all_nodes;
        let target_override = item.target_nodes.or(req.target_nodes);
        let plan = crate::plan_batch_prewarm_item(
            &primary_key,
            &pool,
            &nodes,
            now_ms,
            max_heartbeat_age_ms,
            target_override,
            warm_all,
        );
        let include_memory = item.include_memory.unwrap_or(true);
        let mut dispatched_nodes = Vec::new();
        for node_id in &plan.cold_target_nodes {
            let target_peer_hints = cas_peer_artifact_key.as_deref().map_or_else(
                || peer_hints.clone(),
                |cas_key| {
                    let target_az = nodes
                        .iter()
                        .find(|n| n.id == *node_id)
                        .and_then(|n| n.availability_zone.as_deref());
                    state.healthy_peer_addrs_for_artifact_in_az(
                        cas_key,
                        &pool,
                        target_az,
                        Some(node_id.as_str()),
                        now_ms,
                        max_heartbeat_age_ms,
                    )
                },
            );
            let dispatch = crate::NodeArtifactPrewarmDispatch {
                tenant: tenant.clone(),
                template_id: resolved_template_id.clone(),
                rootfs_digest: rootfs_digest.clone(),
                rootfs_path: rootfs_path.clone(),
                oci_image_ref: oci_image_ref.clone(),
                affinity_key: Some(primary_key.clone()),
                golden_snapshot: golden_snapshot.clone(),
                peer_hints: target_peer_hints,
                include_memory,
                reason: "batch_prewarm".to_owned(),
            };
            if runtime
                .artifact_prewarms
                .enqueue(node_id, dispatch, now_ms, true)
            {
                runtime
                    .in_flight_affinity
                    .record(node_id, &affinity_keys, now_ms);
                runtime.notify_node(node_id);
                total_dispatched += 1;
            }
            dispatched_nodes.push(node_id.clone());
        }
        let ready = plan.cold_target_nodes.is_empty();
        reports.push(crate::BatchPrewarmItemReport {
            template_id: item.template_id.clone(),
            image_ref: item.image_ref.clone(),
            primary_affinity_key: primary_key,
            target_nodes: plan.target_nodes,
            chbl_home_order: plan.chbl_home_order,
            already_warm_nodes: plan.already_warm_nodes,
            dispatched_nodes,
            ready,
        });
    }

    let total_pool_nodes = nodes
        .iter()
        .filter(|n| {
            n.schedulable
                && n.pool == pool
                && (max_heartbeat_age_ms == 0
                    || now_ms.saturating_sub(n.last_heartbeat_unix_ms) <= max_heartbeat_age_ms)
        })
        .count();
    HttpResponse::json(
        200,
        crate::BatchPrewarmResponse {
            tenant,
            pool,
            total_pool_nodes,
            items: reports,
            total_dispatched,
        },
    )
}

fn handle_metering_on_state(
    state: &crate::ControlState,
    query: Option<&str>,
    principal: &AuthPrincipal,
) -> HttpResponse {
    match parse_metering_query(query) {
        Ok((tenant, from_unix_ms, to_unix_ms)) => {
            let effective_tenant = match principal.resolve_list_tenant(tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            let report =
                state.compute_metering(effective_tenant.as_deref(), from_unix_ms, to_unix_ms);
            HttpResponse::json(200, report)
        }
        Err(error) => HttpResponse::error(400, error),
    }
}

fn resolve_request_tenant(
    principal: &AuthPrincipal,
    raw: Option<&str>,
) -> Result<String, AuthError> {
    if principal.bound_tenant().is_some() {
        let requested = raw.map(str::trim).filter(|s| !s.is_empty());
        principal.resolve_tenant(requested)
    } else {
        Ok(raw.unwrap_or(crate::DEFAULT_TENANT).to_owned())
    }
}

fn is_worker_route(method: &str, route_path: &str) -> bool {
    (method == "POST"
        && matches!(
            route_path,
            "/v1/node/poll"
                | "/v1/node/emergency-checkpoint"
                | "/v1/node/handoff-status"
                | "/v1/event"
                | "/v1/exec/event"
                | "/v1/exec/chunk"
                | "/v1/exec/signal/event"
                | "/v1/templates/event"
                | "/v1/checkpoints/event"
                | "/v1/checkpoints/durability"
                | "/v1/edge/heartbeat"
        ))
        || (method == "POST"
            && route_path.starts_with("/v1/edge/")
            && route_path.ends_with("/deregister"))
        || route_path.starts_with("/v1/node/data-rpc/")
        || (method == "DELETE" && route_path.starts_with("/v1/edge/"))
}

fn is_rate_limited_route(method: &str, route_path: &str) -> bool {
    if is_worker_route(method, route_path) {
        return false;
    }
    if route_path == "/v1/keys"
        || route_path.starts_with("/v1/keys/")
        || route_path.starts_with("/v1/autoscaler/")
        || route_path.starts_with("/v1/nodes/")
        || route_path == "/v1/edges"
        || route_path == "/v1/releases"
        || route_path.starts_with("/v1/releases/")
        || route_path == "/v1/rollouts"
        || route_path.starts_with("/v1/rollouts/")
        || route_path == "/v1/version"
        || route_path == "/v1/maintenance/prune"
    {
        return false;
    }
    true
}

fn extract_rate_limit_tenant(
    principal: &AuthPrincipal,
    query: Option<&str>,
    body: &[u8],
) -> String {
    if let Some(bound) = principal.bound_tenant() {
        return bound.to_owned();
    }
    if let Some(q_tenant) = parse_query_string(query, "tenant") {
        return q_tenant;
    }
    if !body.is_empty()
        && let Ok(val) = serde_json::from_slice::<Value>(body)
        && let Some(t) = val
            .get("tenant")
            .or_else(|| val.get("child_tenant"))
            .or_else(|| val.get("source_tenant"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return t.to_owned();
    }
    "default".to_owned()
}

async fn load_state_with_audit(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    tenant: Option<&str>,
) -> Result<crate::ControlState, crate::StoreError> {
    let mut state = repo.load_state().await?;
    if audit_store.is_external() && audit_store.is_enabled() {
        state.audit_events = audit_store.list_events(tenant).await?;
    }
    Ok(state)
}

fn persisted_node_to_metrics(node: &crate::PersistedNode) -> NodeHeartbeatMetrics {
    NodeHeartbeatMetrics {
        capacity_cpu: node.capacity_cpu,
        capacity_memory_mib: node.capacity_memory_mib,
        physical_cpu: node.physical_cpu,
        physical_memory_mib: node.physical_memory_mib,
        host_memory_used_pct: node.host_memory_used_pct,
        host_cpu_used_pct: node.host_cpu_used_pct,
        preempting: node.preempting,
        pool: node.pool.clone(),
        availability_zone: node.availability_zone.clone(),
        role: node.role,
        active_ingress_sandboxes: node.active_ingress_sandboxes.clone(),
        recent_activity_sandboxes: Vec::new(),
        cached_artifacts: node.cached_artifacts.clone(),
        peer_advertise_addr: node.peer_advertise_addr.clone(),
        mesh_advertise_addr: node.mesh_advertise_addr.clone(),
        release_id: node.release_id.clone(),
        agent_version: node.agent_version.clone(),
        supported_compat_classes: node.supported_compat_classes.clone(),
        reattach_capable: node.reattach_capable,
        isolation_classes: node.isolation_classes.clone(),
        capabilities: node.capabilities.clone(),
        capacity_cpu_millicores: node.capacity_cpu_millicores,
        capacity_gpus: node.capacity_gpus,
        gpu_model: node.gpu_model.clone(),
        gpu_vram_mib: node.gpu_vram_mib,
        cuda_driver_version: node.cuda_driver_version.clone(),
        gpu_arch: node.gpu_arch.clone(),
        cuda_checkpoint_available: node.cuda_checkpoint_available,
        trusted_tenant_scope: node.trusted_tenant_scope.clone(),
        host_zram: node.host_zram.clone(),
    }
}

async fn check_storage_quota(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    config: &ServerConfig,
    tenant: &str,
    requested_bytes: u64,
) -> Result<(), HttpResponse> {
    let Some(limit) = config.max_storage_bytes_per_tenant else {
        return Ok(());
    };
    let state = load_state_with_audit(repo, audit_store, Some(tenant))
        .await
        .map_err(|err| error_response(ControlError::Store(err)))?;
    let usage =
        compute_tenant_quota_usage(&state, tenant, unix_now_ms(), config.egress_quota_window_ms);
    let exceeded = if requested_bytes > 0 {
        usage.storage_bytes.saturating_add(requested_bytes) > limit
    } else {
        usage.storage_bytes >= limit
    };
    if exceeded {
        return Err(HttpResponse::error(
            429,
            format!(
                "tenant {tenant} storage quota exceeded: used {} bytes (requested {requested_bytes} bytes) against limit {limit} bytes",
                usage.storage_bytes
            ),
        ));
    }
    Ok(())
}

async fn check_egress_quota(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    config: &ServerConfig,
    tenant: &str,
) -> Result<(), HttpResponse> {
    let Some(limit) = config.max_egress_bytes_per_tenant else {
        return Ok(());
    };
    let state = load_state_with_audit(repo, audit_store, Some(tenant))
        .await
        .map_err(|err| error_response(ControlError::Store(err)))?;
    let usage =
        compute_tenant_quota_usage(&state, tenant, unix_now_ms(), config.egress_quota_window_ms);
    if usage.egress_bytes >= limit {
        return Err(HttpResponse::error(
            429,
            format!(
                "tenant {tenant} egress quota exceeded: used {} bytes in window {}ms reached limit {limit} bytes",
                usage.egress_bytes, config.egress_quota_window_ms
            ),
        ));
    }
    Ok(())
}

fn queued_assign_response(key: &SandboxKey, revision: u64) -> HttpResponse {
    HttpResponse::json(
        202,
        QueuedAssignResponse {
            queued: true,
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            revision,
            reason: "awaiting_node_capacity",
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_auto_node(
    state: &crate::ControlState,
    runtime: &ServerRuntime,
    key: &SandboxKey,
    idempotency_key: &str,
    strategy: SchedulerStrategy,
    queue_if_unavailable: bool,
    override_checkpoint_id: Option<&str>,
    profiles: &ProfileCatalog,
    cloud_policy: Option<&crate::CloudIsolationPolicy>,
) -> Result<Option<NodeId>, HttpResponse> {
    resolve_auto_node_with_options(
        state,
        runtime,
        key,
        idempotency_key,
        strategy,
        queue_if_unavailable,
        override_checkpoint_id,
        None,
        profiles,
        cloud_policy,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_auto_node_with_options(
    state: &crate::ControlState,
    runtime: &ServerRuntime,
    key: &SandboxKey,
    idempotency_key: &str,
    strategy: SchedulerStrategy,
    queue_if_unavailable: bool,
    override_checkpoint_id: Option<&str>,
    restore_options: Option<&crate::RestoreOptions>,
    profiles: &ProfileCatalog,
    cloud_policy: Option<&crate::CloudIsolationPolicy>,
) -> Result<Option<NodeId>, HttpResponse> {
    let mut effective_state = state.clone();
    let now_ms = unix_now_ms();
    runtime
        .in_flight_affinity
        .merge_into_state(&mut effective_state, now_ms);
    let Some(base_sandbox) = effective_state
        .sandboxes
        .iter()
        .find(|sb| sb.tenant == key.tenant && sb.sandbox == key.sandbox.as_str())
    else {
        return Err(error_response(ControlError::NotFound(key.clone())));
    };
    let mut effective_sandbox = base_sandbox.clone();
    let snapshot_kind = resolve_checkpoint_snapshot_kind(
        &effective_state,
        &effective_sandbox,
        override_checkpoint_id,
    )
    .unwrap_or(CheckpointKind::FullMemoryAndDisk);
    let default_opts = crate::RestoreOptions::default();
    let effective_opts = restore_options.unwrap_or(&default_opts);
    if let Err(err) = effective_opts.validate_and_apply_for_snapshot_kind(
        &mut effective_sandbox.spec,
        &mut effective_sandbox.policy,
        snapshot_kind,
    ) {
        return Err(error_response(err));
    }
    let sandbox = &effective_sandbox;
    let preferred_artifacts =
        crate::sandbox_preferred_artifacts(sandbox, override_checkpoint_id, Some(profiles));
    match effective_state.select_node_for_sandbox_with_policy(
        sandbox,
        override_checkpoint_id,
        now_ms,
        60_000,
        strategy,
        &preferred_artifacts,
        cloud_policy,
    ) {
        Ok(Some(node)) => {
            runtime
                .in_flight_affinity
                .record(&node.id, &preferred_artifacts, now_ms);
            return NodeId::new(node.id).map(Some).map_err(error_response);
        }
        Ok(None) => {}
        Err(reason) => return Err(HttpResponse::error(409, reason)),
    }
    if state
        .idempotency
        .iter()
        .any(|entry| entry.tenant == key.tenant && entry.key == idempotency_key)
        && let Some(existing_node) = sandbox.assigned_node.as_deref()
    {
        return NodeId::new(existing_node.to_owned())
            .map(Some)
            .map_err(error_response);
    }
    if queue_if_unavailable
        && sandbox.observed == SandboxStateWire::Creating
        && sandbox.assigned_node.is_none()
    {
        return Ok(None);
    }
    Err(HttpResponse::error(
        409,
        format!(
            "no schedulable node available for {} vCPU / {} MiB (strategy {strategy:?})",
            sandbox.spec.vcpu_count, sandbox.spec.memory_mib
        ),
    ))
}

fn build_telemetry_details_fields(
    event: &NodeEvent,
    proxy_egress_bytes: Option<u64>,
    paused_storage_bytes: Option<u64>,
) -> Option<Value> {
    if proxy_egress_bytes.is_none() && paused_storage_bytes.is_none() {
        return None;
    }
    let mut map = serde_json::Map::new();
    if let Some(egress) = proxy_egress_bytes {
        map.insert("proxy_egress_bytes".to_owned(), Value::from(egress));
    }
    if let Some(storage) = paused_storage_bytes {
        map.insert("paused_storage_bytes".to_owned(), Value::from(storage));
    }
    map.insert("generation".to_owned(), Value::from(event.generation));
    map.insert("fence_token".to_owned(), Value::from(event.fence_token));
    Some(Value::Object(map))
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn apply_node_event_inner(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    runtime: &ServerRuntime,
    tenant: &str,
    sandbox: &str,
    event: &NodeEvent,
    proxy_egress_bytes: Option<u64>,
    paused_storage_bytes: Option<u64>,
    checkpoint_remote_state: Option<CheckpointRemoteState>,
    restore_outcome: Option<crate::RestoreOutcome>,
) -> Result<crate::SandboxRecord, ControlError> {
    let key = make_key(tenant, sandbox)?;
    let record = repo.apply_node_event(&key, event).await?;
    if event.observed == SandboxStateWire::Stopped {
        runtime.clear_restore_outcome(tenant, sandbox);
    } else if event.observed == SandboxStateWire::Running
        && event.error.is_none()
        && let Some(outcome) = restore_outcome
    {
        runtime.record_restore_outcome(tenant, sandbox, outcome);
    }
    if (event.observed == SandboxStateWire::Paused || event.observed == SandboxStateWire::Running)
        && event.error.is_none()
        && let Some(cp) = &event.checkpoint
        && (paused_storage_bytes.is_some() || checkpoint_remote_state.is_some())
        && let Ok(Some(mut cp_rec)) = repo
            .get_checkpoint(tenant, &cp.source_sandbox, &cp.checkpoint_id)
            .await
    {
        if let Some(bytes) = paused_storage_bytes {
            cp_rec.storage_bytes = Some(bytes);
        }
        if let Some(remote_state) = checkpoint_remote_state
            && !(cp_rec.durable_unix_ms.is_some()
                && matches!(
                    remote_state,
                    CheckpointRemoteState::Uploading { .. }
                        | CheckpointRemoteState::LocalOnly { .. }
                ))
        {
            if remote_state.is_durable() {
                cp_rec.durable_unix_ms = Some(unix_now_ms());
                cp_rec.error = None;
            } else if let CheckpointRemoteState::Failed { reason } = &remote_state {
                cp_rec.error = Some(reason.clone());
            } else if let Some(owner) = remote_state.pinned_owner()
                && cp_rec.node_id.is_none()
            {
                cp_rec.node_id = Some(owner.to_owned());
            }
            cp_rec.remote_state = remote_state;
        }
        let _ = repo.upsert_checkpoint(&cp_rec).await;
    }
    if audit_store.is_enabled()
        && let Some(telemetry_details) =
            build_telemetry_details_fields(event, proxy_egress_bytes, paused_storage_bytes)
    {
        audit_store
            .record_audit(
                tenant,
                sandbox,
                METERING_TELEMETRY_ACTION,
                "node-agent",
                unix_now_ms(),
                Some(event.operation_id.as_str()),
                &telemetry_details,
            )
            .await?;
    }
    if record.observed == SandboxState::Running
        && let Some(node) = &record.assigned_node
    {
        runtime.route_cache.put(sandbox, &record, node.as_str());
        if event.error.is_none()
            && let Some(cp) = &record.checkpoint
            && let Ok(state) = repo.load_state().await
        {
            finalize_peer_migration_on_running(
                repo,
                audit_store,
                runtime,
                &state,
                tenant,
                sandbox,
                node.as_str(),
                cp,
                &event.operation_id,
            )
            .await;
        }
    } else {
        runtime.route_cache.invalidate(sandbox);
        if event.error.is_none()
            && record.observed == SandboxState::Paused
            && record.desired == crate::DesiredState::Paused
            && record.checkpoint.is_some()
            && let Ok(state) = repo.load_state().await
        {
            advance_peer_migration_on_paused(repo, runtime, &state, tenant, sandbox).await;
        }
        if event.error.is_some()
            && record.observed == SandboxState::Failed
            && let Some(cp) = &record.checkpoint
            && let Ok(state) = repo.load_state().await
        {
            recover_failed_peer_migration(
                repo,
                audit_store,
                runtime,
                &state,
                &record,
                cp,
                event.error.as_deref().unwrap_or("restore failed"),
            )
            .await;
        }
    }
    runtime.notify_operation(&event.operation_id);
    Ok(record)
}

#[allow(clippy::too_many_arguments)]
async fn record_migration_audit(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    tenant: &str,
    sandbox: &str,
    action: &str,
    actor: &str,
    at_unix_ms: u64,
    operation_id: Option<&str>,
    details: &serde_json::Value,
) {
    let _ = repo
        .record_audit(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
        .await;
    if audit_store.is_external() && audit_store.is_enabled() {
        let _ = audit_store
            .record_audit(
                tenant,
                sandbox,
                action,
                actor,
                at_unix_ms,
                operation_id,
                details,
            )
            .await;
    }
}

async fn advance_peer_migration_on_paused(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    state: &crate::ControlState,
    tenant: &str,
    sandbox: &str,
) {
    let Some(plan) = state.find_active_peer_migration_for_sandbox(tenant, sandbox) else {
        return;
    };
    let Ok(pending_list) = state.pending_defrag_restores_filtered(0, 0, None) else {
        return;
    };
    let Some(pending) = pending_list.into_iter().find(|p| {
        p.key.tenant == tenant
            && p.key.sandbox.as_str() == sandbox
            && p.target_node.as_str() == plan.target_node
    }) else {
        return;
    };
    if repo
        .restore_checkpoint(
            &pending.key,
            &pending.target_node,
            pending.expected_revision,
            &pending.idempotency_key,
            None,
        )
        .await
        .is_ok()
    {
        runtime.notify_node(pending.target_node.as_str());
    }
}

#[allow(clippy::too_many_arguments)]
async fn finalize_peer_migration_on_running(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    runtime: &ServerRuntime,
    state: &crate::ControlState,
    tenant: &str,
    sandbox: &str,
    target_node: &str,
    checkpoint: &crate::CheckpointRef,
    operation_id: &str,
) {
    let active_plan = state.find_active_peer_migration_for_sandbox(tenant, sandbox);
    let cp_record = repo
        .get_checkpoint(
            tenant,
            &checkpoint.source_sandbox,
            &checkpoint.checkpoint_id,
        )
        .await
        .ok()
        .flatten();
    let source_node = if let Some(plan) = &active_plan
        && plan.target_node == target_node
        && plan.source_node != target_node
    {
        Some(plan.source_node.clone())
    } else if let Some(cp_rec) = &cp_record
        && let CheckpointRemoteState::LocalOnly { owner_node_id } = &cp_rec.remote_state
        && owner_node_id != target_node
        && (checkpoint.checkpoint_id.starts_with("defrag-")
            || checkpoint.checkpoint_id.starts_with("rebalance-")
            || checkpoint.checkpoint_id.starts_with("peer-drain-"))
    {
        Some(owner_node_id.clone())
    } else {
        None
    };

    let Some(source_node) = source_node else {
        return;
    };

    let pool = cp_record
        .as_ref()
        .map_or_else(|| crate::DEFAULT_POOL_ID.to_owned(), |c| c.pool.clone());
    // Release the temporary local migration pin on the source node ONLY.
    runtime.local_checkpoint_cleanups.enqueue(
        &source_node,
        crate::NodeCheckpointDeleteDispatch {
            tenant: tenant.to_owned(),
            source_sandbox: checkpoint.source_sandbox.clone(),
            checkpoint_id: checkpoint.checkpoint_id.clone(),
            pool,
            target_node_id: Some(source_node.clone()),
            local_only: true,
        },
    );
    runtime.notify_node(&source_node);

    // Transfer LocalOnly ownership metadata to the destination node that now holds
    // the materialized state locally.
    if let Some(mut cp_rec) = cp_record
        && matches!(cp_rec.remote_state, CheckpointRemoteState::LocalOnly { .. })
    {
        cp_rec.node_id = Some(target_node.to_owned());
        cp_rec.remote_state = CheckpointRemoteState::LocalOnly {
            owner_node_id: target_node.to_owned(),
        };
        let _ = repo.upsert_checkpoint(&cp_rec).await;
    }

    record_migration_audit(
        repo,
        audit_store,
        tenant,
        sandbox,
        crate::MIGRATION_COMPLETED_ACTION,
        "control-plane",
        unix_now_ms(),
        Some(operation_id),
        &serde_json::json!({
            "source_node": source_node,
            "target_node": target_node,
            "checkpoint_id": checkpoint.checkpoint_id,
            "transport": "peer",
        }),
    )
    .await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn recover_failed_peer_migration(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    runtime: &ServerRuntime,
    state: &crate::ControlState,
    record: &crate::SandboxRecord,
    checkpoint: &crate::CheckpointRef,
    reason: &str,
) {
    let failed_node = record.assigned_node.as_ref().map_or_default(NodeId::as_str);
    let active_plan = state
        .find_active_peer_migration_for_sandbox(&record.key.tenant, record.key.sandbox.as_str());
    let cp_record = repo
        .get_checkpoint(
            &record.key.tenant,
            &checkpoint.source_sandbox,
            &checkpoint.checkpoint_id,
        )
        .await
        .ok()
        .flatten();
    let source_node = if let Some(plan) = &active_plan
        && plan.target_node == failed_node
        && plan.source_node != failed_node
    {
        Some(plan.source_node.clone())
    } else if let Some(cp_rec) = &cp_record
        && let CheckpointRemoteState::LocalOnly { owner_node_id } = &cp_rec.remote_state
        && owner_node_id != failed_node
    {
        Some(owner_node_id.clone())
    } else {
        None
    };

    let Some(source_node) = source_node else {
        return;
    };

    let now_ms = unix_now_ms();
    let apply_freshness = state
        .nodes
        .iter()
        .any(|n| n.last_heartbeat_unix_ms >= 1_000_000_000_000);
    let source_healthy = state.nodes.iter().any(|node| {
        node.id == source_node
            && !node.preempting
            && !matches!(
                node.lifecycle_state,
                crate::NodeLifecycleState::Drained | crate::NodeLifecycleState::Retired
            )
            && (!apply_freshness || now_ms.saturating_sub(node.last_heartbeat_unix_ms) <= 60_000)
    });

    let recovery_node = if source_healthy {
        Some(source_node.clone())
    } else if cp_record
        .as_ref()
        .is_some_and(|c| c.remote_state.is_durable())
        && let Some(sb) = state
            .sandboxes
            .iter()
            .find(|s| s.tenant == record.key.tenant && s.sandbox == record.key.sandbox.as_str())
    {
        state
            .select_peer_drain_target(
                sb,
                failed_node,
                if apply_freshness { now_ms } else { 0 },
                if apply_freshness { 60_000 } else { 0 },
            )
            .map(|n| n.id)
    } else {
        None
    };

    record_migration_audit(
        repo,
        audit_store,
        &record.key.tenant,
        record.key.sandbox.as_str(),
        crate::MIGRATION_ROLLED_BACK_ACTION,
        "control-plane",
        now_ms,
        None,
        &serde_json::json!({
            "source_node": source_node,
            "failed_target_node": failed_node,
            "recovery_node": recovery_node,
            "checkpoint_id": checkpoint.checkpoint_id,
            "reason": reason,
        }),
    )
    .await;

    if let Some(target_id) = recovery_node
        && let Ok(node_id) = NodeId::new(target_id.clone())
        && let Ok(idem) = IdempotencyKey::new(format!(
            "migration-rollback-{}-g{}-r{}",
            record.key.sandbox.as_str(),
            record.runtime_generation,
            record.revision
        ))
        && repo
            .restore_checkpoint(
                &record.key,
                &node_id,
                record.revision,
                &idem,
                Some(&checkpoint.checkpoint_id),
            )
            .await
            .is_ok()
    {
        runtime.notify_node(&target_id);
    }
}

async fn apply_emergency_checkpoint_with_peer_handoff(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    runtime: &ServerRuntime,
    report: &crate::EmergencyCheckpointReport,
) -> Result<crate::SandboxRecord, ControlError> {
    let mut record = repo.apply_emergency_checkpoint(report).await?;
    runtime.route_cache.invalidate(record.key.sandbox.as_str());

    if report.local_only_peer_handoff
        && let Ok(state) = repo.load_state().await
        && let Some(sb) = state
            .sandboxes
            .iter()
            .find(|s| s.tenant == record.key.tenant && s.sandbox == record.key.sandbox.as_str())
    {
        let now_ms = if report.at_unix_ms > 0 {
            report.at_unix_ms
        } else {
            unix_now_ms()
        };
        let max_age_ms = if state
            .nodes
            .iter()
            .any(|n| n.last_heartbeat_unix_ms >= 1_000_000_000_000)
        {
            60_000
        } else {
            0
        };
        if let Some(target) = state.select_peer_drain_target(
            sb,
            &report.node_id,
            if max_age_ms > 0 {
                unix_now_ms()
            } else {
                now_ms
            },
            max_age_ms,
        ) && let Ok(target_node_id) = NodeId::new(target.id.clone())
            && let Ok(idem) = IdempotencyKey::new(format!(
                "peer-drain-restore-{}-g{}-r{}",
                record.key.sandbox.as_str(),
                record.runtime_generation,
                record.revision
            ))
        {
            record_migration_audit(
                repo,
                audit_store,
                &record.key.tenant,
                record.key.sandbox.as_str(),
                crate::DEFRAG_MIGRATION_PLANNED_ACTION,
                "control-plane",
                now_ms,
                None,
                &serde_json::json!({
                    "source_node": report.node_id,
                    "target_node": target.id,
                    "source_generation": record.runtime_generation,
                    "fence_token": record.fence_token,
                    "checkpoint_id": report.checkpoint.checkpoint_id,
                    "reason": "peer_drain",
                    "transport": "peer",
                    "eager_handoff": true,
                }),
            )
            .await;
            if repo
                .restore_checkpoint(
                    &record.key,
                    &target_node_id,
                    record.revision,
                    &idem,
                    Some(&report.checkpoint.checkpoint_id),
                )
                .await
                .is_ok()
            {
                runtime.notify_node(target_node_id.as_str());
                if let Ok(updated) = repo.get_public_sandbox(&record.key).await {
                    record = updated;
                }
            }
        }
    }

    runtime.notify_all_operations();
    Ok(record)
}

async fn apply_exec_result_inner(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    tenant: &str,
    sandbox: &str,
    result: &NodeExecResult,
) -> Result<crate::ExecRecord, ControlError> {
    let key = make_key(tenant, sandbox)?;
    let record = repo.apply_node_exec_result(&key, result).await?;
    runtime.exec_streams.mark_finished(
        &result.operation_id,
        &result.stdout,
        &result.stderr,
        Some(result.exit_code),
        result.error.clone(),
    );
    runtime.notify_operation(&result.operation_id);
    Ok(record)
}

fn notify_defrag_nodes(
    runtime: &ServerRuntime,
    report: &DefragExecutionReport,
    state: &crate::ControlState,
) {
    for plan in &report.planned {
        runtime.notify_node(&plan.source_node);
        runtime.notify_node(&plan.target_node);
    }
    notify_restored_ops(runtime, &report.restored_operations, state);
}

fn notify_rebalance_nodes(
    runtime: &ServerRuntime,
    report: &RebalanceExecutionReport,
    state: &crate::ControlState,
) {
    for plan in &report.planned {
        runtime.notify_node(&plan.migration.source_node);
        if !plan.migration.target_node.is_empty() {
            runtime.notify_node(&plan.migration.target_node);
        }
    }
    notify_restored_ops(runtime, &report.restored_operations, state);
}

fn notify_restored_ops(
    runtime: &ServerRuntime,
    restored_operations: &[String],
    state: &crate::ControlState,
) {
    if !restored_operations.is_empty() {
        for op_id in restored_operations {
            if let Some(op) = state.operations.iter().find(|op| op.id == *op_id)
                && let Some(sb) = state
                    .sandboxes
                    .iter()
                    .find(|sb| sb.tenant == op.tenant && sb.sandbox == op.sandbox)
                && let Some(node) = sb.assigned_node.as_deref()
            {
                runtime.notify_node(node);
            }
        }
    }
}

fn parse_query_string(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        let trimmed = value.trim();
        (key == name && !trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn parse_query_strings(query: Option<&str>, name: &str) -> Vec<String> {
    let Some(query) = query else {
        return Vec::new();
    };
    query
        .split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let trimmed = value.trim();
            (key == name && !trimmed.is_empty()).then(|| trimmed.to_owned())
        })
        .collect()
}

fn parse_query_u64(query: Option<&str>, name: &str) -> Option<u64> {
    parse_query_string(query, name).and_then(|v| v.parse::<u64>().ok())
}

fn parse_query_u32(query: Option<&str>, name: &str) -> Option<u32> {
    parse_query_string(query, name).and_then(|v| v.parse::<u32>().ok())
}

fn parse_query_bool(query: Option<&str>, name: &str) -> Option<bool> {
    parse_query_string(query, name).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    })
}

#[derive(Default)]
enum NullablePatch<T> {
    #[default]
    Unchanged,
    Clear,
    Set(T),
}

fn deserialize_nullable_patch<'de, T, D>(deserializer: D) -> Result<NullablePatch<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    match Option::<T>::deserialize(deserializer)? {
        Some(value) => Ok(NullablePatch::Set(value)),
        None => Ok(NullablePatch::Clear),
    }
}

fn encode_exec_stream_event(event: ExecStreamEvent<'_>) -> Bytes {
    let mut out = Vec::with_capacity(128);
    if serde_json::to_writer(&mut out, &event).is_ok() {
        out.push(b'\n');
    }
    Bytes::from(out)
}

fn parse_wait_ms_opt(query: Option<&str>) -> Option<u64> {
    query?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "wait_ms")
            .then(|| value.trim().parse::<u64>().ok())
            .flatten()
    })
}

fn parse_wait_ms(query: Option<&str>) -> u64 {
    parse_wait_ms_opt(query)
        .unwrap_or(0)
        .min(MAX_LONG_POLL_WAIT_MS)
}

const fn is_terminal_phase(phase: OperationPhase) -> bool {
    matches!(phase, OperationPhase::Succeeded | OperationPhase::Failed)
}

fn build_direct_exec_stream_response(snapshot: &DirectExecSnapshot) -> HttpResponse {
    let mut out = Vec::with_capacity(256);
    let mut push_event = |event: ExecStreamEvent<'_>| {
        if serde_json::to_writer(&mut out, &event).is_ok() {
            out.push(b'\n');
        }
    };
    push_event(ExecStreamEvent::Accepted {
        operation_id: &snapshot.operation_id,
    });
    if let Some(exec_result) = snapshot.result.as_ref() {
        if !exec_result.stdout.is_empty() {
            push_event(ExecStreamEvent::Stdout {
                data: &exec_result.stdout,
            });
        }
        if !exec_result.stderr.is_empty() {
            push_event(ExecStreamEvent::Stderr {
                data: &exec_result.stderr,
            });
        }
        if let Some(error) = exec_result.error.as_deref() {
            push_event(ExecStreamEvent::Error { error });
        } else if let Some(exit_code) = exec_result.exit_code {
            push_event(ExecStreamEvent::Finished { exit_code });
        }
    } else if snapshot.phase == OperationPhase::Failed {
        push_event(ExecStreamEvent::Error {
            error: snapshot.error.as_deref().unwrap_or("exec failed"),
        });
    }
    HttpResponse::ndjson(200, out)
}

fn build_exec_stream_response(
    operation: &crate::PersistedOperation,
    result: Option<&crate::PersistedExecResult>,
) -> HttpResponse {
    let mut out = Vec::with_capacity(256);
    let mut push_event = |event: ExecStreamEvent<'_>| {
        if serde_json::to_writer(&mut out, &event).is_ok() {
            out.push(b'\n');
        }
    };
    push_event(ExecStreamEvent::Accepted {
        operation_id: &operation.id,
    });
    if let Some(exec_result) = result {
        if !exec_result.stdout.is_empty() {
            push_event(ExecStreamEvent::Stdout {
                data: &exec_result.stdout,
            });
        }
        if !exec_result.stderr.is_empty() {
            push_event(ExecStreamEvent::Stderr {
                data: &exec_result.stderr,
            });
        }
        if let Some(error) = exec_result.error.as_deref() {
            push_event(ExecStreamEvent::Error { error });
        } else if let Some(exit_code) = exec_result.exit_code {
            push_event(ExecStreamEvent::Finished { exit_code });
        }
    } else if operation.phase == OperationPhase::Failed {
        push_event(ExecStreamEvent::Error {
            error: operation.error.as_deref().unwrap_or("exec failed"),
        });
    }
    HttpResponse::ndjson(200, out)
}

fn notify_operations(runtime: &ServerRuntime, operations: &[crate::OperationRef]) {
    for op in operations {
        if let Some(node) = &op.sandbox.assigned_node {
            runtime.notify_node(node.as_str());
        }
    }
}

fn derive_lsm_dir(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".lsm");
    PathBuf::from(os)
}

fn derive_tenant_sqlite_path(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".tenants.db");
    PathBuf::from(os)
}

fn build_tenant_store_from_env(
    repo: &Arc<dyn ControlRepository>,
    state_path: &Path,
    require_database: bool,
) -> Result<Arc<dyn TenantStore>, String> {
    let mode_raw = env::var("MABOX_TENANT_STORE").ok();
    let mode = TenantStoreMode::parse(mode_raw.as_deref())?;
    let tenant_dsn = env::var("MABOX_TENANT_DATABASE_DSN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let tenant_sqlite = env::var_os("MABOX_TENANT_SQLITE_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let resolved = match mode {
        TenantStoreMode::Auto => {
            if tenant_dsn.is_some() {
                TenantStoreMode::Postgres
            } else if tenant_sqlite.is_some() {
                TenantStoreMode::Sqlite
            } else {
                TenantStoreMode::Embedded
            }
        }
        explicit => explicit,
    };

    match resolved {
        TenantStoreMode::Disabled => {
            if tenant_dsn.is_some() || tenant_sqlite.is_some() {
                return Err(
                    "MABOX_TENANT_STORE=disabled cannot be combined with MABOX_TENANT_DATABASE_DSN or MABOX_TENANT_SQLITE_PATH"
                        .to_owned(),
                );
            }
            Ok(Arc::new(DisabledTenantStore))
        }
        TenantStoreMode::Postgres => {
            let Some(dsn) = tenant_dsn else {
                return Err(
                    "MABOX_TENANT_STORE=postgres requires MABOX_TENANT_DATABASE_DSN".to_owned(),
                );
            };
            validate_database_dsn(&dsn, require_database)?;
            Ok(Arc::new(PostgresTenantStore::new(dsn)))
        }
        TenantStoreMode::Sqlite => {
            if require_database {
                return Err(
                    "MABOX_TENANT_STORE=sqlite cannot be used when MABOX_REQUIRE_DATABASE / MABOX_PROFILE=cloud requires PostgreSQL"
                        .to_owned(),
                );
            }
            let db_path = tenant_sqlite.unwrap_or_else(|| derive_tenant_sqlite_path(state_path));
            let store = SqliteTenantStore::open(&db_path).map_err(|error| {
                format!(
                    "failed to open isolated tenant SQLite store at {}: {error}",
                    db_path.display()
                )
            })?;
            Ok(Arc::new(store))
        }
        TenantStoreMode::Embedded | TenantStoreMode::Auto => {
            Ok(Arc::new(ControlRepoTenantAdapter::new(Arc::clone(repo))))
        }
    }
}

fn derive_audit_sqlite_path(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".audit.db");
    PathBuf::from(os)
}

fn build_audit_store_from_env(
    repo: &Arc<dyn ControlRepository>,
    state_path: &Path,
    require_database: bool,
) -> Result<Arc<dyn AuditStore>, String> {
    let mode_raw = env::var("MABOX_AUDIT_STORE").ok();
    let mode = AuditStoreMode::parse(mode_raw.as_deref())?;
    let audit_dsn = env::var("MABOX_AUDIT_DATABASE_DSN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let audit_sqlite = env::var_os("MABOX_AUDIT_SQLITE_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let resolved = match mode {
        AuditStoreMode::Auto => {
            if audit_dsn.is_some() {
                AuditStoreMode::Postgres
            } else if audit_sqlite.is_some() {
                AuditStoreMode::Sqlite
            } else {
                AuditStoreMode::Embedded
            }
        }
        explicit => explicit,
    };

    match resolved {
        AuditStoreMode::Disabled => {
            if audit_dsn.is_some() || audit_sqlite.is_some() {
                return Err(
                    "MABOX_AUDIT_STORE=disabled cannot be combined with MABOX_AUDIT_DATABASE_DSN or MABOX_AUDIT_SQLITE_PATH"
                        .to_owned(),
                );
            }
            Ok(Arc::new(DisabledAuditStore))
        }
        AuditStoreMode::Postgres => {
            let Some(dsn) = audit_dsn else {
                return Err(
                    "MABOX_AUDIT_STORE=postgres requires MABOX_AUDIT_DATABASE_DSN".to_owned(),
                );
            };
            validate_database_dsn(&dsn, require_database)?;
            Ok(Arc::new(PostgresAuditStore::new(dsn)))
        }
        AuditStoreMode::Sqlite => {
            if require_database {
                return Err(
                    "MABOX_AUDIT_STORE=sqlite cannot be used when MABOX_REQUIRE_DATABASE / MABOX_PROFILE=cloud requires PostgreSQL"
                        .to_owned(),
                );
            }
            let db_path = audit_sqlite.unwrap_or_else(|| derive_audit_sqlite_path(state_path));
            let store = SqliteAuditStore::open(&db_path).map_err(|error| {
                format!(
                    "failed to open isolated audit SQLite store at {}: {error}",
                    db_path.display()
                )
            })?;
            Ok(Arc::new(store))
        }
        AuditStoreMode::Embedded | AuditStoreMode::Auto => {
            Ok(Arc::new(ControlRepoAuditAdapter::new(Arc::clone(repo))))
        }
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn dispatch_repository_async(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    principal: &AuthPrincipal,
    peer_tls: Option<&PeerTlsIdentity>,
) -> HttpResponse {
    match (method, path) {
        ("GET", "/readyz") => {
            if runtime.is_draining() {
                HttpResponse::static_json(503, READYZ_DRAINING_JSON)
            } else {
                match repo.check_ready().await {
                    Ok(()) => HttpResponse::static_json(200, READYZ_OK_JSON),
                    Err(error) => HttpResponse::error(503, error.to_string()),
                }
            }
        }
        ("GET", "/v1/state") => match repo.load_state().await {
            Ok(mut state) => {
                for sb in &mut state.sandboxes {
                    sb.restore_outcome =
                        runtime.restore_outcome_for(&sb.tenant, sb.sandbox.as_str());
                }
                HttpResponse::json(200, &state)
            }
            Err(error) => error_response(ControlError::Store(error)),
        },
        ("GET", "/v1/nodes") => match repo.load_state().await {
            Ok(state) => HttpResponse::json(
                200,
                NodesView {
                    nodes: state.node_capacities(),
                },
            ),
            Err(error) => error_response(ControlError::Store(error)),
        },
        ("POST", "/v1/schedule") => match repo.load_state().await {
            Ok(state) => handle_schedule_on_state(&state, runtime, config, body),
            Err(error) => error_response(ControlError::Store(error)),
        },
        ("POST", "/v1/nodes/defrag") => {
            match parse_defrag_request(body, config.migration_transport) {
                Ok((defrag_cfg, dry_run)) => {
                    match repo.execute_defrag_step(&defrag_cfg, dry_run).await {
                        Ok(report) => {
                            if !dry_run
                                && (!report.paused_operations.is_empty()
                                    || !report.restored_operations.is_empty())
                                && let Ok(state) = repo.load_state().await
                            {
                                notify_defrag_nodes(runtime, &report, &state);
                            }
                            HttpResponse::json(200, report)
                        }
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(400, error),
            }
        }
        ("POST", "/v1/nodes/rebalance") => {
            match parse_rebalance_request(body, config.migration_transport) {
                Ok((rebalance_cfg, dry_run)) => {
                    match repo.execute_rebalance_step(&rebalance_cfg, dry_run).await {
                        Ok(report) => {
                            if !dry_run
                                && (!report.paused_operations.is_empty()
                                    || !report.restored_operations.is_empty()
                                    || !report.parked_operations.is_empty())
                                && let Ok(state) = repo.load_state().await
                            {
                                notify_rebalance_nodes(runtime, &report, &state);
                            }
                            HttpResponse::json(200, report)
                        }
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(400, error),
            }
        }
        ("POST", "/v1/nodes/prewarm") => {
            handle_nodes_batch_prewarm(repo, runtime, config, principal, body).await
        }
        ("POST", path) if path.starts_with("/v1/nodes/") && path.ends_with("/cordon") => {
            let node_str = path
                .trim_start_matches("/v1/nodes/")
                .trim_end_matches("/cordon");
            let req = if body.is_empty() {
                NodeCordonRequest::default()
            } else {
                match serde_json::from_slice::<NodeCordonRequest>(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid cordon request: {error}"),
                        );
                    }
                }
            };
            match NodeId::new(node_str.to_owned()) {
                Ok(node_id) => {
                    let now_ms = req.now_unix_ms.unwrap_or_else(unix_now_ms);
                    match repo
                        .set_node_lifecycle_state(
                            &node_id,
                            crate::NodeLifecycleState::Cordoned,
                            req.reason,
                            None,
                            now_ms,
                        )
                        .await
                    {
                        Ok(view) => HttpResponse::json(200, view),
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => error_response(error),
            }
        }
        ("POST", path) if path.starts_with("/v1/nodes/") && path.ends_with("/uncordon") => {
            let node_str = path
                .trim_start_matches("/v1/nodes/")
                .trim_end_matches("/uncordon");
            let req = if body.is_empty() {
                NodeCordonRequest::default()
            } else {
                match serde_json::from_slice::<NodeCordonRequest>(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid uncordon request: {error}"),
                        );
                    }
                }
            };
            match NodeId::new(node_str.to_owned()) {
                Ok(node_id) => {
                    let now_ms = req.now_unix_ms.unwrap_or_else(unix_now_ms);
                    match repo
                        .set_node_lifecycle_state(
                            &node_id,
                            crate::NodeLifecycleState::Active,
                            None,
                            None,
                            now_ms,
                        )
                        .await
                    {
                        Ok(view) => {
                            if let Ok(claimed) = repo
                                .claim_pending_assignments(
                                    config.scheduler_strategy,
                                    now_ms,
                                    60_000,
                                )
                                .await
                            {
                                for (claimed_node, _) in claimed {
                                    runtime.notify_node(claimed_node.as_str());
                                }
                            }
                            HttpResponse::json(200, view)
                        }
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => error_response(error),
            }
        }
        ("POST", path) if path.starts_with("/v1/nodes/") && path.ends_with("/drain") => {
            let node_str = path
                .trim_start_matches("/v1/nodes/")
                .trim_end_matches("/drain");
            let req = if body.is_empty() {
                NodeDrainRequest::default()
            } else {
                match serde_json::from_slice::<NodeDrainRequest>(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(400, format!("invalid drain request: {error}"));
                    }
                }
            };
            let node_id = match NodeId::new(node_str.to_owned()) {
                Ok(id) => id,
                Err(error) => return error_response(error),
            };
            let now_ms = req.now_unix_ms.unwrap_or_else(unix_now_ms);
            let deadline_unix_ms = req
                .deadline_unix_ms
                .or_else(|| req.deadline_ms.map(|ms| now_ms.saturating_add(ms)));
            let rebalance_cfg = RebalanceConfig {
                max_migrations: req.max_migrations.unwrap_or(16),
                now_unix_ms: now_ms,
                migration_transport: config.migration_transport,
                ..RebalanceConfig::default()
            };
            if req.dry_run {
                // Dry-run must NOT persist `Draining` onto the node; simulate the
                // transition and rebalance plan on an in-memory state snapshot.
                let mut sim_state = match repo.load_state().await {
                    Ok(state) => state,
                    Err(error) => return error_response(ControlError::Store(error)),
                };
                let active_on_node = sim_state
                    .node_capacities()
                    .into_iter()
                    .find(|n| n.id == node_id.as_str())
                    .map(|n| n.active_sandboxes);
                let Some(active_sandboxes) = active_on_node else {
                    return error_response(ControlError::NodeNotFound(node_id));
                };
                if let Some(node) = sim_state
                    .nodes
                    .iter_mut()
                    .find(|n| n.id == node_id.as_str())
                {
                    node.lifecycle_state = if active_sandboxes == 0 {
                        crate::NodeLifecycleState::Drained
                    } else {
                        crate::NodeLifecycleState::Draining
                    };
                    node.drain_reason = req.reason;
                    node.drain_deadline_unix_ms = deadline_unix_ms;
                }
                let caps = sim_state.node_capacities();
                let Some(node_view) = caps.iter().find(|n| n.id == node_id.as_str()).cloned()
                else {
                    return error_response(ControlError::NodeNotFound(node_id));
                };
                let planned = sim_state.plan_rebalance(&rebalance_cfg);
                let mut overcommitted_nodes: Vec<String> = caps
                    .iter()
                    .filter(|n| n.overcommitted)
                    .map(|n| n.id.clone())
                    .collect();
                overcommitted_nodes.sort();
                let mut preempting_nodes: Vec<String> = caps
                    .iter()
                    .filter(|n| n.preempting)
                    .map(|n| n.id.clone())
                    .collect();
                preempting_nodes.sort();
                let mut draining_nodes: Vec<String> = caps
                    .iter()
                    .filter(|n| n.lifecycle_state == crate::NodeLifecycleState::Draining)
                    .map(|n| n.id.clone())
                    .collect();
                draining_nodes.sort();
                let mut drained_nodes: Vec<String> = caps
                    .iter()
                    .filter(|n| n.lifecycle_state == crate::NodeLifecycleState::Drained)
                    .map(|n| n.id.clone())
                    .collect();
                drained_nodes.sort();
                let drain_report = crate::RebalanceExecutionReport {
                    planned,
                    paused_operations: Vec::new(),
                    parked_operations: Vec::new(),
                    restored_operations: Vec::new(),
                    overcommitted_nodes,
                    preempting_nodes,
                    draining_nodes,
                    drained_nodes,
                };
                return HttpResponse::json(
                    200,
                    serde_json::json!({
                        "node": node_view,
                        "drain_report": drain_report,
                    }),
                );
            }
            let node_view = match repo
                .set_node_lifecycle_state(
                    &node_id,
                    crate::NodeLifecycleState::Draining,
                    req.reason,
                    deadline_unix_ms,
                    now_ms,
                )
                .await
            {
                Ok(view) => view,
                Err(error) => return error_response(error),
            };
            let drain_report = match repo.execute_rebalance_step(&rebalance_cfg, false).await {
                Ok(report) => {
                    if (!report.paused_operations.is_empty()
                        || !report.restored_operations.is_empty()
                        || !report.parked_operations.is_empty())
                        && let Ok(state) = repo.load_state().await
                    {
                        notify_rebalance_nodes(runtime, &report, &state);
                    }
                    report
                }
                Err(error) => return error_response(error),
            };
            HttpResponse::json(
                200,
                serde_json::json!({
                    "node": node_view,
                    "drain_report": drain_report,
                }),
            )
        }
        ("POST", "/v1/releases") => match serde_json::from_slice::<crate::ReleaseManifest>(body) {
            Ok(mut manifest) => {
                if manifest.created_unix_ms == 0 {
                    manifest.created_unix_ms = unix_now_ms();
                }
                match repo.register_release(&manifest).await {
                    Ok(saved) => HttpResponse::json(200, saved),
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid release manifest: {error}")),
        },
        ("GET", "/v1/releases") => match repo.list_releases().await {
            Ok(releases) => HttpResponse::json(200, serde_json::json!({ "releases": releases })),
            Err(error) => error_response(error),
        },
        ("GET", path) if path.starts_with("/v1/releases/") => {
            let release_id = path.trim_start_matches("/v1/releases/");
            match repo.get_release(release_id).await {
                Ok(Some(manifest)) => HttpResponse::json(200, manifest),
                Ok(None) => HttpResponse::error(404, format!("release {release_id:?} not found")),
                Err(error) => error_response(error),
            }
        }
        ("POST", "/v1/rollouts") => {
            match serde_json::from_slice::<crate::StartRolloutRequest>(body) {
                Ok(req) => match crate::start_rollout(repo, req, unix_now_ms()).await {
                    Ok(record) => HttpResponse::json(200, record),
                    Err(error) => error_response(error),
                },
                Err(error) => {
                    HttpResponse::error(400, format!("invalid start rollout request: {error}"))
                }
            }
        }
        ("GET", "/v1/rollouts") => {
            let pool = parse_query_string(query, "pool");
            match repo.list_rollouts(pool.as_deref()).await {
                Ok(rollouts) => {
                    HttpResponse::json(200, serde_json::json!({ "rollouts": rollouts }))
                }
                Err(error) => error_response(error),
            }
        }
        ("POST", path) if path.starts_with("/v1/rollouts/") && path.ends_with("/promote") => {
            let rollout_id = path
                .trim_start_matches("/v1/rollouts/")
                .trim_end_matches("/promote");
            let req = if body.is_empty() {
                RolloutPromoteRequest::default()
            } else {
                match serde_json::from_slice::<RolloutPromoteRequest>(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid promote request: {error}"),
                        );
                    }
                }
            };
            let now_ms = req.now_unix_ms.unwrap_or_else(unix_now_ms);
            match crate::promote_rollout(repo, rollout_id, req.force, now_ms).await {
                Ok(outcome) => {
                    if !outcome.drained_nodes.is_empty()
                        && let Ok(rebal) = repo
                            .execute_rebalance_step(
                                &RebalanceConfig {
                                    now_unix_ms: now_ms,
                                    migration_transport: config.migration_transport,
                                    ..RebalanceConfig::default()
                                },
                                false,
                            )
                            .await
                        && (!rebal.paused_operations.is_empty()
                            || !rebal.restored_operations.is_empty())
                        && let Ok(state) = repo.load_state().await
                    {
                        notify_rebalance_nodes(runtime, &rebal, &state);
                    }
                    HttpResponse::json(200, outcome)
                }
                Err(error) => error_response(error),
            }
        }
        ("POST", path) if path.starts_with("/v1/rollouts/") && path.ends_with("/pause") => {
            let rollout_id = path
                .trim_start_matches("/v1/rollouts/")
                .trim_end_matches("/pause");
            match crate::pause_rollout(repo, rollout_id, unix_now_ms()).await {
                Ok(record) => HttpResponse::json(200, record),
                Err(error) => error_response(error),
            }
        }
        ("POST", path) if path.starts_with("/v1/rollouts/") && path.ends_with("/resume") => {
            let rollout_id = path
                .trim_start_matches("/v1/rollouts/")
                .trim_end_matches("/resume");
            match crate::resume_rollout(repo, rollout_id, unix_now_ms()).await {
                Ok(record) => HttpResponse::json(200, record),
                Err(error) => error_response(error),
            }
        }
        ("POST", path) if path.starts_with("/v1/rollouts/") && path.ends_with("/rollback") => {
            let rollout_id = path
                .trim_start_matches("/v1/rollouts/")
                .trim_end_matches("/rollback");
            let req = if body.is_empty() {
                RolloutRollbackRequest::default()
            } else {
                match serde_json::from_slice::<RolloutRollbackRequest>(body) {
                    Ok(req) => req,
                    Err(error) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid rollback request: {error}"),
                        );
                    }
                }
            };
            let now_ms = req.now_unix_ms.unwrap_or_else(unix_now_ms);
            match crate::rollback_rollout(repo, rollout_id, req.reason, now_ms).await {
                Ok(outcome) => {
                    if let Ok(claimed) = repo
                        .claim_pending_assignments(config.scheduler_strategy, now_ms, 60_000)
                        .await
                    {
                        for (claimed_node, _) in claimed {
                            runtime.notify_node(claimed_node.as_str());
                        }
                    }
                    HttpResponse::json(200, outcome)
                }
                Err(error) => error_response(error),
            }
        }
        ("GET", path) if path.starts_with("/v1/rollouts/") => {
            let rollout_id = path.trim_start_matches("/v1/rollouts/");
            match repo.get_rollout(rollout_id).await {
                Ok(Some(mut record)) => {
                    if let Ok(state) = repo.load_state().await {
                        let target_rel = repo
                            .get_release(&record.target_release_id)
                            .await
                            .ok()
                            .flatten();
                        record.last_slo_report = Some(crate::evaluate_rollout_slo(
                            &state,
                            &record,
                            target_rel.as_ref(),
                            unix_now_ms(),
                        ));
                    }
                    HttpResponse::json(200, record)
                }
                Ok(None) => HttpResponse::error(404, format!("rollout {rollout_id:?} not found")),
                Err(error) => error_response(error),
            }
        }
        ("POST", "/v1/node/emergency-checkpoint") => {
            match serde_json::from_slice::<EmergencyCheckpointHttpRequest>(body) {
                Ok(req) => {
                    if let Err((status, message)) = config.node_auth_valid(
                        req.registration_token.as_deref(),
                        peer_tls,
                        Some(req.report.node_id.as_str()),
                    ) {
                        return HttpResponse::error(status, message);
                    }
                    match apply_emergency_checkpoint_with_peer_handoff(
                        repo,
                        audit_store,
                        runtime,
                        &req.report,
                    )
                    .await
                    {
                        Ok(record) => HttpResponse::json(200, RecordView::from_record(&record)),
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(
                    400,
                    format!("invalid emergency checkpoint request: {error}"),
                ),
            }
        }
        ("POST", "/v1/node/handoff-status") => {
            match serde_json::from_slice::<NodeHandoffStatusHttpRequest>(body) {
                Ok(req) => {
                    if let Err((status, message)) =
                        config.node_auth_valid(req.registration_token.as_deref(), peer_tls, None)
                    {
                        return HttpResponse::error(status, message);
                    }
                    if let Err(err) = principal.check_tenant_access(&req.tenant) {
                        return HttpResponse::error(err.status_code(), err.message());
                    }
                    let sandbox_id = match SandboxId::new(req.sandbox) {
                        Ok(id) => id,
                        Err(error) => {
                            return HttpResponse::error(
                                400,
                                format!("invalid sandbox id: {error}"),
                            );
                        }
                    };
                    let key = match SandboxKey::new(req.tenant, sandbox_id) {
                        Ok(key) => key,
                        Err(error) => return error_response(error),
                    };
                    match repo.get_public_sandbox(&key).await {
                        Ok(record) => HttpResponse::json(200, RecordView::from_record(&record)),
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(
                    400,
                    format!("invalid node handoff status request: {error}"),
                ),
            }
        }
        ("POST", "/v1/nodes/claim-pending") => {
            match repo
                .claim_pending_assignments(config.scheduler_strategy, unix_now_ms(), 60_000)
                .await
            {
                Ok(claimed) => {
                    let mut commands = Vec::with_capacity(claimed.len());
                    for (node_id, cmd) in claimed {
                        runtime.notify_node(node_id.as_str());
                        commands.push(cmd);
                    }
                    HttpResponse::json(200, ClaimPendingResponse { assigned: commands })
                }
                Err(error) => error_response(error),
            }
        }
        ("GET", "/v1/metering/usage") => {
            let requested_tenant = parse_query_string(query, "tenant");
            let tenant_filter = match principal.resolve_list_tenant(requested_tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            match load_state_with_audit(repo, audit_store, tenant_filter.as_deref()).await {
                Ok(state) => handle_metering_on_state(&state, query, principal),
                Err(error) => error_response(ControlError::Store(error)),
            }
        }
        ("GET", "/v1/audit") => {
            if !audit_store.is_enabled() {
                return HttpResponse::error(
                    501,
                    "audit store is disabled (MABOX_AUDIT_STORE=disabled); configure MABOX_AUDIT_DATABASE_DSN or MABOX_AUDIT_SQLITE_PATH to enable isolated audit storage",
                );
            }
            let tenant_filter = match principal
                .resolve_list_tenant(parse_query_string(query, "tenant").as_deref())
            {
                Ok(t) => t,
                Err(err) => return HttpResponse::error(err.status_code(), err.message()),
            };
            match audit_store.list_events(tenant_filter.as_deref()).await {
                Ok(events) => HttpResponse::json(200, AuditEventsView { events: &events }),
                Err(error) => error_response(ControlError::Store(error)),
            }
        }
        ("POST", "/v1/audit") => {
            if !audit_store.is_enabled() {
                return HttpResponse::error(
                    501,
                    "audit store is disabled (MABOX_AUDIT_STORE=disabled); configure MABOX_AUDIT_DATABASE_DSN or MABOX_AUDIT_SQLITE_PATH to enable isolated audit storage",
                );
            }
            match serde_json::from_slice::<AuditEventRequest>(body) {
                Ok(req) => {
                    let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
                        Ok(t) => t,
                        Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                    };
                    match audit_store
                        .record_audit(
                            &tenant,
                            &req.sandbox,
                            &req.action,
                            &req.actor,
                            req.at_unix_ms,
                            req.operation_id.as_deref(),
                            &req.details,
                        )
                        .await
                    {
                        Ok(event) => HttpResponse::json(200, &event),
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(400, format!("invalid audit event: {error}")),
            }
        }
        ("POST", "/v1/autopause/due") => {
            match serde_json::from_slice::<AutopauseDueRequest>(body) {
                Ok(req) => match repo.autopause_due_records(req.now_unix_ms).await {
                    Ok(sandboxes) => HttpResponse::json(
                        200,
                        SandboxesView {
                            sandboxes: sandboxes.iter().map(RecordView::from_record).collect(),
                        },
                    ),
                    Err(error) => error_response(error),
                },
                Err(error) => {
                    HttpResponse::error(400, format!("invalid autopause request: {error}"))
                }
            }
        }
        ("POST", "/v1/autopause/reconcile") => {
            match serde_json::from_slice::<AutopauseDueRequest>(body) {
                Ok(req) => match repo.reconcile_autopause(req.now_unix_ms).await {
                    Ok(operations) => {
                        notify_operations(runtime, &operations);
                        HttpResponse::json(
                            200,
                            OperationsView {
                                operations: operations
                                    .iter()
                                    .map(OperationView::from_operation)
                                    .collect(),
                            },
                        )
                    }
                    Err(error) => error_response(error),
                },
                Err(error) => HttpResponse::error(
                    400,
                    format!("invalid autopause reconcile request: {error}"),
                ),
            }
        }
        ("POST", "/v1/leases/reconcile") => {
            match serde_json::from_slice::<AutopauseDueRequest>(body) {
                Ok(req) => match repo.reconcile_expired_leases(req.now_unix_ms).await {
                    Ok(operations) => {
                        notify_operations(runtime, &operations);
                        HttpResponse::json(
                            200,
                            OperationsView {
                                operations: operations
                                    .iter()
                                    .map(OperationView::from_operation)
                                    .collect(),
                            },
                        )
                    }
                    Err(error) => error_response(error),
                },
                Err(error) => {
                    HttpResponse::error(400, format!("invalid lease reconcile request: {error}"))
                }
            }
        }
        ("POST", "/v1/maintenance/prune") => match serde_json::from_slice::<PruneRequest>(body) {
            Ok(req) => {
                let max_rows = req.max_rows.unwrap_or(DEFAULT_PRUNE_BATCH_ROWS);
                match repo
                    .prune_history(req.audit_before_unix_ms, req.ops_before_unix_ms, max_rows)
                    .await
                {
                    Ok(mut stats) => {
                        if audit_store.is_external()
                            && audit_store.is_enabled()
                            && let Some(cutoff) = req.audit_before_unix_ms
                        {
                            match audit_store
                                .prune_before(cutoff, usize::try_from(max_rows).unwrap_or(1_000))
                                .await
                            {
                                Ok(ext_deleted) => {
                                    stats.audit_events_deleted =
                                        stats.audit_events_deleted.saturating_add(ext_deleted);
                                }
                                Err(error) => return error_response(ControlError::Store(error)),
                            }
                        }
                        HttpResponse::json(200, stats)
                    }
                    Err(error) => error_response(ControlError::Store(error)),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid prune request: {error}")),
        },
        ("POST", "/v1/command") => match serde_json::from_slice::<CommandRequest>(body) {
            Ok(command) => {
                let autopause_explicitly_disabled =
                    autopause_explicitly_disabled_in_create_body(body);
                match command_repository_async(
                    repo,
                    audit_store,
                    config,
                    runtime,
                    command,
                    principal,
                    autopause_explicitly_disabled,
                )
                .await
                {
                    Ok(response) => response,
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid command: {error}")),
        },
        ("POST", "/v1/exec") => match serde_json::from_slice::<ExecRequestBody>(body) {
            Ok(req) => {
                let command = exec_body_to_command(req);
                match command_repository_async(
                    repo,
                    audit_store,
                    config,
                    runtime,
                    command,
                    principal,
                    false,
                )
                .await
                {
                    Ok(response) => response,
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid exec request: {error}")),
        },
        ("POST", "/v1/event") => match serde_json::from_slice::<EventRequest>(body) {
            Ok(req) => {
                if let Err((status, msg)) =
                    config.node_auth_valid(req.registration_token.as_deref(), peer_tls, None)
                {
                    return HttpResponse::error(status, msg);
                }
                match apply_node_event_inner(
                    repo,
                    audit_store,
                    runtime,
                    &req.tenant,
                    &req.sandbox,
                    &req.event,
                    req.proxy_egress_bytes,
                    req.paused_storage_bytes,
                    req.checkpoint_remote_state,
                    req.restore_outcome,
                )
                .await
                {
                    Ok(record) => HttpResponse::json(
                        200,
                        RecordView::from_record_with_runtime(&record, runtime),
                    ),
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid event: {error}")),
        },
        ("POST", "/v1/exec/event") => match serde_json::from_slice::<ExecEventRequest>(body) {
            Ok(req) => {
                if let Err((status, msg)) =
                    config.node_auth_valid(req.registration_token.as_deref(), peer_tls, None)
                {
                    return HttpResponse::error(status, msg);
                }
                match apply_exec_result_inner(repo, runtime, &req.tenant, &req.sandbox, &req.result)
                    .await
                {
                    Ok(record) => HttpResponse::json(200, &record),
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid exec event: {error}")),
        },
        ("POST", "/v1/node/poll") => match serde_json::from_slice::<NodePollRequest>(body) {
            Ok(req) => {
                if let Err((status, msg)) = config.node_auth_valid(
                    req.registration_token.as_deref(),
                    peer_tls,
                    Some(req.node_id.as_str()),
                ) {
                    return HttpResponse::error(status, msg);
                }
                let pool = normalize_pool_id(&req.pool).to_owned();
                let node_id = req.node_id.clone();
                let poll_now_ms = req.now_unix_ms;
                match poll_repository_async(repo, config, runtime, req).await {
                    Ok(out) => {
                        let cutoff = poll_now_ms.saturating_sub(EDGE_HEARTBEAT_TTL_MS);
                        let edge_tunnel_addrs =
                            match repo.list_healthy_edges(Some(&pool), cutoff).await {
                                Ok(Some(edges)) => collect_unique_tunnel_addrs(&edges),
                                Ok(None) | Err(_) => {
                                    runtime.healthy_edge_tunnel_addrs(&pool, poll_now_ms)
                                }
                            };
                        let _ = &node_id;
                        HttpResponse::json(
                            200,
                            PollView {
                                commands: &out.commands,
                                execs: &out.execs,
                                edge_tunnel_addrs,
                                template_builds: out.template_builds,
                                checkpoint_deletes: out.checkpoint_deletes,
                                exec_signals: out.exec_signals,
                                data_rpcs: out.data_rpcs,
                                artifact_prewarms: out.artifact_prewarms,
                                private_networks: out.private_networks,
                                cache_nodes: out.cache_nodes,
                            },
                        )
                    }
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid node poll: {error}")),
        },
        ("GET", path) if path.strip_prefix("/v1/exec/").is_some() => {
            let op_id = path.strip_prefix("/v1/exec/").unwrap_or_default();
            if op_id.is_empty() {
                return HttpResponse::error(400, "exec operation id must not be empty");
            }
            match repo.get_operation(op_id).await {
                Ok(Some((op, res))) => {
                    if let Err(err) = principal.check_tenant_access(&op.tenant) {
                        return HttpResponse::error(err.status_code(), err.message());
                    }
                    exec_status_response_ctrl(Ok(Some((op, res))))
                }
                other => exec_status_response_ctrl(other),
            }
        }
        ("GET", path) if path.strip_prefix("/v1/ingress/route/").is_some() => {
            let sandbox_id = path.strip_prefix("/v1/ingress/route/").unwrap_or_default();
            if sandbox_id.is_empty() || sandbox_id.contains('/') {
                return HttpResponse::error(400, "sandbox id must not be empty");
            }
            match repo.find_sandbox_by_id(sandbox_id).await {
                Ok(Some(sb)) => {
                    if let Err(err) = principal.check_tenant_access(&sb.tenant) {
                        return HttpResponse::error(err.status_code(), err.message());
                    }
                    HttpResponse::json(200, IngressRouteResponse::from_persisted(&sb))
                }
                Ok(None) => HttpResponse::error(404, "sandbox not found"),
                Err(error) => error_response(ControlError::Store(error)),
            }
        }
        ("POST", "/v1/sandboxes/preview-url") => {
            match serde_json::from_slice::<PreviewUrlRequest>(body) {
                Ok(req) => {
                    let tenant = match resolve_request_tenant(principal, req.tenant.as_deref()) {
                        Ok(t) => t,
                        Err(err) => return HttpResponse::error(err.status_code(), err.message()),
                    };
                    match repo.find_sandbox_by_id(&req.sandbox).await {
                        Ok(Some(sb)) if sb.tenant == tenant => {
                            build_preview_url_response(config, &sb, &req)
                        }
                        Ok(_) => HttpResponse::error(404, "sandbox not found"),
                        Err(error) => error_response(ControlError::Store(error)),
                    }
                }
                Err(error) => {
                    HttpResponse::error(400, format!("invalid preview-url request: {error}"))
                }
            }
        }
        ("GET", path) if path.strip_prefix("/v1/operation/").is_some() => {
            let op_id = path.strip_prefix("/v1/operation/").unwrap_or_default();
            if op_id.is_empty() {
                return HttpResponse::error(400, "operation id must not be empty");
            }
            match repo.get_operation(op_id).await {
                Ok(Some((op, res))) => {
                    if let Err(err) = principal.check_tenant_access(&op.tenant) {
                        return HttpResponse::error(err.status_code(), err.message());
                    }
                    operation_status_response_ctrl(Ok(Some((op, res))))
                }
                other => operation_status_response_ctrl(other),
            }
        }
        _ => HttpResponse::error(404, "route not found"),
    }
}

async fn resolve_create_sandbox_id(
    repo: &dyn ControlRepository,
    config: &ServerConfig,
    principal: &AuthPrincipal,
    tenant: &str,
    requested: Option<String>,
    idempotency_key: &str,
) -> Result<String, ControlError> {
    if let Some(raw) = requested {
        if raw.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "sandbox id must not be empty".into(),
            ));
        }
        if config.require_generated_sandbox_id && principal.role != Role::Admin {
            return Err(ControlError::InvalidSpec(
                "custom sandbox IDs are disabled (MABOX_REQUIRE_GENERATED_SANDBOX_ID=true); omit `sandbox` to let the control plane generate an unpredictable ID"
                    .to_owned(),
            ));
        }
        return Ok(raw);
    }
    if let Some(existing) = repo
        .lookup_idempotency_sandbox(tenant, idempotency_key)
        .await
        .map_err(ControlError::Store)?
    {
        return Ok(existing);
    }
    generate_sandbox_id()
}

/// Returns `true` when a raw JSON `create` command body explicitly specified
/// `autopause.enabled = false` in either top-level `policy` or `spec.policy`.
fn autopause_explicitly_disabled_in_create_body(body: &[u8]) -> bool {
    let Ok(raw) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    if raw.get("op").and_then(Value::as_str) != Some("create") {
        return false;
    }
    let top_policy_explicit = raw
        .get("policy")
        .and_then(|p| p.get("autopause"))
        .and_then(|a| a.get("enabled"))
        .and_then(Value::as_bool);
    if let Some(enabled) = top_policy_explicit {
        return !enabled;
    }
    let has_top_policy = raw.get("policy").is_some_and(Value::is_object);
    if !has_top_policy
        && let Some(enabled) = raw
            .get("spec")
            .and_then(|s| s.get("policy"))
            .and_then(|p| p.get("autopause"))
            .and_then(|a| a.get("enabled"))
            .and_then(Value::as_bool)
    {
        return !enabled;
    }
    false
}

#[allow(clippy::too_many_lines)]
async fn command_repository_async(
    repo: &dyn ControlRepository,
    audit_store: &dyn AuditStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    command: CommandRequest,
    principal: &AuthPrincipal,
    autopause_explicitly_disabled: bool,
) -> Result<HttpResponse, ControlError> {
    match command {
        CommandRequest::Create {
            tenant,
            sandbox,
            mut spec,
            policy,
            profile,
            harness,
            template,
            pool,
            labels,
            idempotency_key,
            now_unix_ms,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            let sandbox = resolve_create_sandbox_id(
                repo,
                config,
                principal,
                &tenant,
                sandbox,
                &idempotency_key,
            )
            .await?;
            // Detect idempotency replays BEFORE quota checks and volume attachment so
            // retrying a Create never fails spuriously on quotas or detaches live volumes.
            let is_idempotency_replay = repo
                .lookup_idempotency_sandbox(&tenant, &idempotency_key)
                .await
                .map_err(ControlError::Store)?
                .is_some_and(|existing| existing == sandbox);
            if !is_idempotency_replay
                && let Err(resp) = check_egress_quota(repo, audit_store, config, &tenant).await
            {
                return Ok(resp);
            }
            let mut policy = if *policy == SandboxPolicy::default() {
                spec.policy.clone()
            } else {
                *policy
            };
            for (k, v) in labels {
                policy.labels.insert(k, v);
            }
            merge_create_profile(profile, &mut policy)?;
            merge_create_harness(harness.as_deref(), &mut policy)?;
            merge_create_pool(pool, &mut policy)?;
            let mut resolved_template: Option<crate::TemplateRecord> = None;
            if let Some(template_name) = template
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    policy
                        .template
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
            {
                let resolved = match repo.get_template(&tenant, template_name).await? {
                    Some(t) => Some(t),
                    None if tenant != "default" => {
                        repo.get_template("default", template_name).await?
                    }
                    None => None,
                };
                let tmpl = resolved.ok_or_else(|| {
                    ControlError::InvalidSpec(format!("unknown template: {template_name}"))
                })?;
                if tmpl.status != TemplateStatus::Ready {
                    return Err(ControlError::InvalidSpec(format!(
                        "template {template_name} is not ready (status={})",
                        tmpl.status.as_str()
                    )));
                }
                resolved_template = Some(tmpl.clone());
                // Bind runtime artifact metadata from the template while keeping
                // the caller's runtime network/secrets/mounts/autopause completely
                // decoupled from build-time network allowlists.
                policy.template = Some(tmpl.template_id.clone());
                policy.template_snapshot = tmpl
                    .golden_snapshot_for_launch(
                        spec.vcpu_count,
                        spec.memory_mib,
                        policy.required_compat_class.as_deref(),
                        policy.network.uses_tap_networking(),
                    )
                    .cloned();
                if policy.template_env.is_empty() {
                    policy.template_env = tmpl.effective_env();
                } else {
                    let mut merged = tmpl.effective_env();
                    merged.extend(policy.template_env.clone());
                    policy.template_env = merged;
                }
                if policy.template_workdir.is_none() {
                    policy.template_workdir = tmpl.effective_workdir();
                }
                if policy.template_init_path.is_none() {
                    policy.template_init_path.clone_from(&tmpl.init_path);
                }
                if policy.template_erofs_digest.is_none() {
                    policy.template_erofs_digest = tmpl.effective_erofs_digest().map(str::to_owned);
                }
                if policy.profile.is_none() {
                    policy.profile.clone_from(&tmpl.spec.profile);
                }
                if policy.harness.is_none() {
                    policy.harness.clone_from(&tmpl.spec.harness);
                }
                if is_default_pool_id(&policy.pool) && !is_default_pool_id(&tmpl.spec.pool) {
                    policy.pool.clone_from(&tmpl.spec.pool);
                }
                if spec.disk_size_mib.is_none()
                    && policy.disk_size_mib.is_none()
                    && let Some(tmpl_disk_mib) = tmpl.spec.disk_size_mib
                {
                    policy.disk_size_mib = Some(tmpl_disk_mib);
                }
                let default_rootfs = config.artifact_rootfs.to_string_lossy();
                let is_default_image = spec.image_ref.trim().is_empty()
                    || spec.image_ref == "/rootfs.ext4"
                    || spec.image_ref == default_rootfs.as_ref();
                if is_default_image {
                    if let Some(cas_ref) = tmpl.cas_rootfs_ref() {
                        spec.image_ref = cas_ref;
                    } else {
                        spec.image_ref.clone_from(&tmpl.spec.base_image);
                    }
                }
            }
            config.apply_defaults_and_validate_create(
                &mut spec,
                &mut policy,
                autopause_explicitly_disabled,
            )?;
            if !is_idempotency_replay && config.max_sandboxes_per_tenant.is_some() {
                let active = repo.active_sandbox_count(&tenant).await?;
                config.check_tenant_quota(&tenant, active)?;
            }
            if !is_idempotency_replay
                && config.max_tenant_disk_mib.is_some()
                && let Some(requested_disk_mib) = policy.disk_size_mib
            {
                let state = repo.load_state().await?;
                let allocated = tenant_allocated_disk_mib(&state, &tenant);
                config.check_tenant_disk_quota(
                    &tenant,
                    allocated,
                    u64::from(requested_disk_mib),
                )?;
            }
            let request = CreateRequest {
                key: make_key(&tenant, &sandbox)?,
                spec: spec.to_spec()?,
                idempotency_key: IdempotencyKey::new(idempotency_key)?,
                now_unix_ms,
            };
            let op = repo.create_with_policy(&request, &policy).await?;
            if let Some(tmpl) = resolved_template.as_ref() {
                let _ = runtime.template_heat.record_launch(
                    &tmpl.tenant,
                    &tmpl.template_id,
                    now_unix_ms,
                );
                maybe_auto_prewarm_template_async(
                    repo,
                    runtime,
                    tmpl,
                    now_unix_ms,
                    "auto_hot_heat",
                )
                .await;
            }
            Ok(HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Heartbeat {
            node_id,
            capacity_cpu,
            capacity_memory_mib,
            now_unix_ms,
            physical_cpu,
            physical_memory_mib,
            host_memory_used_pct,
            host_cpu_used_pct,
            preempting,
            pool,
            active_ingress_sandboxes,
            recent_activity_sandboxes,
            cached_artifacts,
            peer_advertise_addr,
        } => {
            let has_artifacts = !cached_artifacts.is_empty();
            repo.heartbeat_with_metrics(
                &NodeId::new(node_id)?,
                NodeHeartbeatMetrics {
                    capacity_cpu,
                    capacity_memory_mib,
                    physical_cpu,
                    physical_memory_mib,
                    host_memory_used_pct,
                    host_cpu_used_pct,
                    preempting,
                    pool,
                    active_ingress_sandboxes,
                    recent_activity_sandboxes,
                    cached_artifacts: crate::normalize_cached_artifacts(cached_artifacts),
                    peer_advertise_addr: crate::normalize_peer_advertise_addr(peer_advertise_addr),
                    ..NodeHeartbeatMetrics::default()
                },
                now_unix_ms,
            )
            .await?;
            if has_artifacts {
                runtime.prewarm_notify.notify_waiters();
            }
            Ok(HttpResponse::static_json(200, ACCEPTED_JSON))
        }
        CommandRequest::Assign {
            tenant,
            sandbox,
            node_id,
            expected_revision,
            idempotency_key,
            queue_if_unavailable,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            let key = make_key(&tenant, &sandbox)?;
            let node = if node_id == "auto" {
                let state = repo.load_state().await?;
                match resolve_auto_node(
                    &state,
                    runtime,
                    &key,
                    &idempotency_key,
                    config.scheduler_strategy,
                    queue_if_unavailable,
                    None,
                    &config.profiles,
                    config.cloud_isolation_policy.as_ref(),
                ) {
                    Ok(Some(node)) => node,
                    Ok(None) => {
                        let rev = repo
                            .queue_pending_assignment(&key, expected_revision)
                            .await?;
                        return Ok(queued_assign_response(&key, rev));
                    }
                    Err(response) => return Ok(response),
                }
            } else {
                let explicit_node = NodeId::new(node_id)?;
                let state = repo.load_state().await?;
                if let Some(sb) = state
                    .sandboxes
                    .iter()
                    .find(|s| s.tenant == key.tenant && s.sandbox == key.sandbox.as_str())
                    && let Some(target_cap) = state
                        .node_capacities()
                        .into_iter()
                        .find(|n| n.id == explicit_node.as_str())
                {
                    if target_cap.role.is_cache_only() {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {explicit_node} has role cache_only and cannot accept assignment"
                        )));
                    }
                    if matches!(
                        target_cap.lifecycle_state,
                        crate::NodeLifecycleState::Cordoned
                            | crate::NodeLifecycleState::Draining
                            | crate::NodeLifecycleState::Drained
                            | crate::NodeLifecycleState::Retired
                    ) || target_cap.preempting
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {} is {} and cannot accept assignment",
                            explicit_node,
                            if target_cap.preempting {
                                "preempting"
                            } else {
                                target_cap.lifecycle_state.as_str()
                            }
                        )));
                    }
                    if let Some((cp_ref, remote_state)) =
                        resolve_checkpoint_remote_state(&state, sb, None)
                    {
                        match remote_state {
                            CheckpointRemoteState::Failed { reason } => {
                                return Err(ControlError::InvalidNodeState(format!(
                                    "checkpoint {}/{} remote upload failed: {reason}",
                                    cp_ref.source_sandbox, cp_ref.checkpoint_id
                                )));
                            }
                            CheckpointRemoteState::Uploading { owner_node_id }
                                if owner_node_id != explicit_node.as_str() =>
                            {
                                return Err(ControlError::InvalidNodeState(format!(
                                    "checkpoint {}/{} is still uploading from owner node {owner_node_id}; awaiting_checkpoint_durability before assigning on {}",
                                    cp_ref.source_sandbox, cp_ref.checkpoint_id, explicit_node
                                )));
                            }
                            CheckpointRemoteState::LocalOnly { owner_node_id }
                                if owner_node_id != explicit_node.as_str() =>
                            {
                                let (now_ms, max_age_ms) = if state
                                    .nodes
                                    .iter()
                                    .any(|n| n.last_heartbeat_unix_ms >= 1_000_000_000_000)
                                {
                                    (unix_now_ms(), 60_000)
                                } else {
                                    (0, 0)
                                };
                                let cp_key = crate::format_checkpoint_affinity_key(
                                    &cp_ref.source_sandbox,
                                    &cp_ref.checkpoint_id,
                                );
                                let same_pool = target_cap.pool == sb.pool_id();
                                let peer_available = same_pool
                                    && (target_cap.cached_artifacts.iter().any(|k| k == &cp_key)
                                        || !state
                                            .healthy_peer_addrs_for_checkpoint(
                                                &cp_ref.source_sandbox,
                                                &cp_ref.checkpoint_id,
                                                sb.pool_id(),
                                                Some(explicit_node.as_str()),
                                                now_ms,
                                                max_age_ms,
                                            )
                                            .is_empty());
                                if !peer_available {
                                    return Err(ControlError::InvalidNodeState(format!(
                                        "checkpoint {}/{} is local_only on owner node {owner_node_id} and cannot be assigned on {}",
                                        cp_ref.source_sandbox, cp_ref.checkpoint_id, explicit_node
                                    )));
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(req_compat) = sb.policy.required_compat_class.as_deref()
                        && !target_cap.supports_compat(Some(req_compat))
                    {
                        return Err(ControlError::IncompatibleRuntimeClass {
                            node: explicit_node.as_str().to_owned(),
                            required_compat_class: req_compat.to_owned(),
                        });
                    }
                    if sb.policy.restore_mode != crate::RestoreMode::Disk
                        && let Some(gpu_cp) = crate::resolve_checkpoint_gpu_compat(&state, sb, None)
                        && let Err(mismatch) = mabox_core::fsm::node::evaluate_gpu_checkpoint_compat(
                            &gpu_cp,
                            &target_cap.gpu_compat_candidate(),
                        )
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {explicit_node} failed GPU checkpoint compatibility check: {mismatch}"
                        )));
                    }
                    let eff_isolation = sb.policy.effective_isolation_requirement();
                    if target_cap
                        .supports_isolation_and_capabilities(
                            &sb.tenant,
                            &eff_isolation,
                            config.cloud_isolation_policy.as_ref(),
                        )
                        .is_none()
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {} does not satisfy isolation/capability requirements (min_class={}, policy={})",
                            explicit_node, eff_isolation.min_class, eff_isolation.upgrade_policy
                        )));
                    }
                }
                explicit_node
            };
            let cmd = repo
                .assign_node(
                    &key,
                    &node,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                )
                .await?;
            runtime.notify_node(node.as_str());
            Ok(HttpResponse::json(200, &cmd))
        }
        CommandRequest::Pause {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
            checkpoint_id,
        }
        | CommandRequest::Snapshot {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
            checkpoint_id,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            if let Err(resp) = check_storage_quota(repo, audit_store, config, &tenant, 0).await {
                return Ok(resp);
            }
            let op = repo
                .request_node_command(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    OperationKind::Snapshot,
                    DesiredState::Paused,
                    &NodeCommandKind::Snapshot { checkpoint_id },
                )
                .await?;
            runtime.route_cache.invalidate(&sandbox);
            if let Some(node) = &op.sandbox.assigned_node {
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::LiveDiskSnapshot {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            metadata,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            validate_checkpoint_id(&checkpoint_id)?;
            validate_checkpoint_metadata(&metadata)?;
            if let Err(resp) = check_storage_quota(repo, audit_store, config, &tenant, 0).await {
                return Ok(resp);
            }
            let op = repo
                .request_node_command(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    OperationKind::LiveDiskSnapshot,
                    DesiredState::Running,
                    &NodeCommandKind::LiveDiskSnapshot {
                        checkpoint_id,
                        metadata,
                    },
                )
                .await?;
            // Zero-intrusion invariant: never invalidate route_cache or drop
            // active TCP/UDP connections during LiveDiskSnapshot.
            if let Some(node) = &op.sandbox.assigned_node {
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Restore {
            tenant,
            sandbox,
            node_id,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            restore_mode,
            vcpu_count,
            memory_mib,
            disk_size_mib,
            mut policy_override,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            if let Err(resp) = check_egress_quota(repo, audit_store, config, &tenant).await {
                return Ok(resp);
            }
            if let Some(ov) = policy_override.as_deref_mut() {
                config.resolve_policy_harness(ov)?;
            }
            let key = make_key(&tenant, &sandbox)?;
            let restore_options = crate::RestoreOptions {
                restore_mode,
                vcpu_count,
                memory_mib,
                disk_size_mib,
                policy_override,
            };
            let state = repo.load_state().await?;
            let mut effective_restore_policy: Option<SandboxPolicy> = None;
            if let Some(sb) = state
                .sandboxes
                .iter()
                .find(|s| s.tenant == key.tenant && s.sandbox == key.sandbox.as_str())
            {
                let snapshot_kind =
                    resolve_checkpoint_snapshot_kind(&state, sb, checkpoint_id.as_deref())
                        .unwrap_or(CheckpointKind::FullMemoryAndDisk);
                let mut probe_spec = sb.spec.clone();
                let mut probe_policy = sb.policy.clone();
                restore_options.validate_and_apply_for_snapshot_kind(
                    &mut probe_spec,
                    &mut probe_policy,
                    snapshot_kind,
                )?;
                let mut probe_node_spec = NodeSpec {
                    image_ref: probe_spec.image_ref.clone(),
                    vcpu_count: probe_spec.vcpu_count,
                    memory_mib: probe_spec.memory_mib,
                    disk_size_mib: probe_policy.disk_size_mib,
                    hard_ttl_ms: probe_spec.hard_ttl_ms,
                    lease_ttl_ms: probe_spec.lease_ttl_ms,
                    renewal_window_ms: probe_spec.renewal_window_ms,
                    policy: probe_policy.clone(),
                };
                config.apply_defaults_and_validate_create(
                    &mut probe_node_spec,
                    &mut probe_policy,
                    true,
                )?;
                let prev_disk = u64::from(sb.policy.disk_size_mib.unwrap_or(0));
                let next_disk = u64::from(probe_policy.disk_size_mib.unwrap_or(0));
                let disk_delta = next_disk.saturating_sub(prev_disk);
                if disk_delta > 0 {
                    if config.max_tenant_disk_mib.is_some() {
                        let allocated = tenant_allocated_disk_mib(&state, &tenant);
                        config.check_tenant_disk_quota(&tenant, allocated, disk_delta)?;
                    }
                    if config.max_storage_bytes_per_tenant.is_some()
                        && let Err(resp) = check_storage_quota(
                            repo,
                            audit_store,
                            config,
                            &tenant,
                            disk_delta.saturating_mul(1024 * 1024),
                        )
                        .await
                    {
                        return Ok(resp);
                    }
                }
                effective_restore_policy = Some(probe_policy);
            }
            let node = if node_id == "auto" {
                match resolve_auto_node_with_options(
                    &state,
                    runtime,
                    &key,
                    &idempotency_key,
                    config.scheduler_strategy,
                    false,
                    checkpoint_id.as_deref(),
                    (!restore_options.is_empty()).then_some(&restore_options),
                    &config.profiles,
                    config.cloud_isolation_policy.as_ref(),
                ) {
                    Ok(Some(node)) => node,
                    Ok(None) => return Ok(HttpResponse::error(409, "no schedulable node")),
                    Err(response) => return Ok(response),
                }
            } else {
                let explicit_node = NodeId::new(node_id)?;
                if let Some(sb) = state
                    .sandboxes
                    .iter()
                    .find(|s| s.tenant == key.tenant && s.sandbox == key.sandbox.as_str())
                    && let Some(target_cap) = state
                        .node_capacities()
                        .into_iter()
                        .find(|n| n.id == explicit_node.as_str())
                {
                    let effective_restore_mode = effective_restore_policy.as_ref().map_or_else(
                        || restore_options.effective_restore_mode(&sb.policy),
                        |p| p.restore_mode,
                    );
                    if target_cap.role.is_cache_only() {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {explicit_node} has role cache_only and cannot accept restore"
                        )));
                    }
                    if matches!(
                        target_cap.lifecycle_state,
                        crate::NodeLifecycleState::Cordoned
                            | crate::NodeLifecycleState::Draining
                            | crate::NodeLifecycleState::Drained
                            | crate::NodeLifecycleState::Retired
                    ) || target_cap.preempting
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {} is {} and cannot accept restore",
                            explicit_node,
                            if target_cap.preempting {
                                "preempting"
                            } else {
                                target_cap.lifecycle_state.as_str()
                            }
                        )));
                    }
                    if let Some((cp_ref, remote_state)) =
                        resolve_checkpoint_remote_state(&state, sb, checkpoint_id.as_deref())
                    {
                        match remote_state {
                            CheckpointRemoteState::Failed { reason } => {
                                return Err(ControlError::InvalidNodeState(format!(
                                    "checkpoint {}/{} remote upload failed: {reason}",
                                    cp_ref.source_sandbox, cp_ref.checkpoint_id
                                )));
                            }
                            CheckpointRemoteState::Uploading { owner_node_id }
                                if owner_node_id != explicit_node.as_str() =>
                            {
                                return Err(ControlError::InvalidNodeState(format!(
                                    "checkpoint {}/{} is still uploading from owner node {owner_node_id}; awaiting_checkpoint_durability before restoring on {}",
                                    cp_ref.source_sandbox, cp_ref.checkpoint_id, explicit_node
                                )));
                            }
                            CheckpointRemoteState::LocalOnly { owner_node_id }
                                if owner_node_id != explicit_node.as_str() =>
                            {
                                let (now_ms, max_age_ms) = if state
                                    .nodes
                                    .iter()
                                    .any(|n| n.last_heartbeat_unix_ms >= 1_000_000_000_000)
                                {
                                    (unix_now_ms(), 60_000)
                                } else {
                                    (0, 0)
                                };
                                let cp_key = crate::format_checkpoint_affinity_key(
                                    &cp_ref.source_sandbox,
                                    &cp_ref.checkpoint_id,
                                );
                                let same_pool = target_cap.pool == sb.pool_id();
                                let peer_available = same_pool
                                    && (target_cap.cached_artifacts.iter().any(|k| k == &cp_key)
                                        || !state
                                            .healthy_peer_addrs_for_checkpoint(
                                                &cp_ref.source_sandbox,
                                                &cp_ref.checkpoint_id,
                                                sb.pool_id(),
                                                Some(explicit_node.as_str()),
                                                now_ms,
                                                max_age_ms,
                                            )
                                            .is_empty());
                                if !peer_available {
                                    return Err(ControlError::InvalidNodeState(format!(
                                        "checkpoint {}/{} is local_only on owner node {owner_node_id} and cannot be restored on {}",
                                        cp_ref.source_sandbox, cp_ref.checkpoint_id, explicit_node
                                    )));
                                }
                            }
                            _ => {}
                        }
                    }
                    let check_policy = effective_restore_policy.as_ref().unwrap_or(&sb.policy);
                    if effective_restore_mode == crate::RestoreMode::Memory
                        && let Some(req_compat) = check_policy.required_compat_class.as_deref()
                        && !target_cap.supports_compat(Some(req_compat))
                    {
                        return Err(ControlError::IncompatibleRuntimeClass {
                            node: explicit_node.as_str().to_owned(),
                            required_compat_class: req_compat.to_owned(),
                        });
                    }
                    if effective_restore_mode != crate::RestoreMode::Disk
                        && let Some(gpu_cp) = crate::resolve_checkpoint_gpu_compat(
                            &state,
                            sb,
                            checkpoint_id.as_deref(),
                        )
                        && let Err(mismatch) = mabox_core::fsm::node::evaluate_gpu_checkpoint_compat(
                            &gpu_cp,
                            &target_cap.gpu_compat_candidate(),
                        )
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {explicit_node} failed GPU checkpoint compatibility check: {mismatch}"
                        )));
                    }
                    let eff_isolation = check_policy.effective_isolation_requirement();
                    if target_cap
                        .supports_isolation_and_capabilities(
                            &sb.tenant,
                            &eff_isolation,
                            config.cloud_isolation_policy.as_ref(),
                        )
                        .is_none()
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "node {} does not satisfy isolation/capability requirements (min_class={}, policy={})",
                            explicit_node, eff_isolation.min_class, eff_isolation.upgrade_policy
                        )));
                    }
                }
                explicit_node
            };
            let cmd = repo
                .restore_checkpoint_with_options(
                    &key,
                    &node,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    checkpoint_id.as_deref(),
                    &restore_options,
                )
                .await?;
            runtime.clear_restore_outcome(&tenant, &sandbox);
            runtime.route_cache.invalidate(&sandbox);
            runtime.notify_node(node.as_str());
            Ok(HttpResponse::json(200, &cmd))
        }
        CommandRequest::Resume {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            if let Err(resp) = check_egress_quota(repo, audit_store, config, &tenant).await {
                return Ok(resp);
            }
            let key = make_key(&tenant, &sandbox)?;
            // Fail closed on state load and reject in-place `resume` onto nodes that
            // are Cordoned, Draining, Drained, Retired, preempting, or offline so
            // callers (including EdgeProxy Auto-Resume) immediately fall back to
            // cross-node `restore` instead of reviving VMs on evacuating hosts.
            let state = repo.load_state().await?;
            if let Some(sb) = state
                .sandboxes
                .iter()
                .find(|sb| sb.tenant == key.tenant && sb.sandbox == key.sandbox.as_str())
                && matches!(
                    sb.observed,
                    SandboxStateWire::Paused | SandboxStateWire::Dormant
                )
                && let Some(assigned) = sb.assigned_node.as_deref()
            {
                let now_ms = unix_now_ms();
                if let Some(node) = state.nodes.iter().find(|n| n.id == assigned) {
                    if matches!(
                        node.lifecycle_state,
                        crate::NodeLifecycleState::Cordoned
                            | crate::NodeLifecycleState::Draining
                            | crate::NodeLifecycleState::Drained
                            | crate::NodeLifecycleState::Retired
                    ) || node.preempting
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "assigned node {assigned} is {}; use restore",
                            if node.preempting {
                                "preempting"
                            } else {
                                node.lifecycle_state.as_str()
                            }
                        )));
                    }
                    // Apply wall-clock staleness only to real Unix ms heartbeats (>= year 2001)
                    // so deterministic small-integer unit tests remain unaffected.
                    if sb.checkpoint.is_some()
                        && node.last_heartbeat_unix_ms >= 1_000_000_000_000
                        && now_ms.saturating_sub(node.last_heartbeat_unix_ms) > 60_000
                    {
                        return Err(ControlError::InvalidNodeState(format!(
                            "assigned node {assigned} is offline or preempting; use restore"
                        )));
                    }
                } else if sb.checkpoint.is_some() {
                    return Err(ControlError::InvalidNodeState(format!(
                        "assigned node {assigned} is offline or preempting; use restore"
                    )));
                }
            }
            let op = repo
                .request_node_command(
                    &key,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    OperationKind::Resume,
                    DesiredState::Running,
                    &NodeCommandKind::Resume,
                )
                .await?;
            if let Some(node) = &op.sandbox.assigned_node {
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Destroy {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            let op = repo
                .request_node_command(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    OperationKind::Destroy,
                    DesiredState::Stopped,
                    &NodeCommandKind::Destroy,
                )
                .await?;
            runtime.route_cache.invalidate(&sandbox);
            if let Some(node) = &op.sandbox.assigned_node {
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::RenewLease {
            tenant,
            sandbox,
            expected_revision,
            extension_ms,
            now_unix_ms,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            repo.renew_lease(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                extension_ms,
                now_unix_ms,
            )
            .await
            .map(|record| {
                if record.observed == SandboxState::Running
                    && let Some(node) = &record.assigned_node
                {
                    runtime.route_cache.put(&sandbox, &record, node.as_str());
                }
                HttpResponse::json(200, RecordView::from_record(&record))
            })
        }
        CommandRequest::Fork {
            source_tenant,
            source_sandbox,
            child_tenant,
            child_sandbox,
            idempotency_key,
            now_unix_ms,
            mut policy_override,
            checkpoint_id,
            restore_mode,
            vcpu_count,
            memory_mib,
            disk_size_mib,
        } => {
            if let Some(ov) = policy_override.as_deref_mut() {
                config.resolve_policy_harness(ov)?;
            }
            let source_tenant = match resolve_request_tenant(principal, source_tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            let child_tenant = match resolve_request_tenant(
                principal,
                child_tenant.as_deref().or(Some(source_tenant.as_str())),
            ) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            let child_sandbox = resolve_create_sandbox_id(
                repo,
                config,
                principal,
                &child_tenant,
                child_sandbox,
                &idempotency_key,
            )
            .await?;
            let is_idempotency_replay = repo
                .lookup_idempotency_sandbox(&child_tenant, &idempotency_key)
                .await
                .map_err(ControlError::Store)?
                .is_some_and(|existing| existing == child_sandbox);
            if !is_idempotency_replay {
                if let Err(resp) =
                    check_egress_quota(repo, audit_store, config, &child_tenant).await
                {
                    return Ok(resp);
                }
                if config.max_sandboxes_per_tenant.is_some() {
                    let active = repo.active_sandbox_count(&child_tenant).await?;
                    config.check_tenant_quota(&child_tenant, active)?;
                }
            }
            let restore_options = crate::RestoreOptions {
                restore_mode,
                vcpu_count,
                memory_mib,
                disk_size_mib,
                policy_override: None,
            };
            let state = repo.load_state().await?;
            if !is_idempotency_replay
                && let Some(source_sb) = state
                    .sandboxes
                    .iter()
                    .find(|s| s.tenant == source_tenant && s.sandbox == source_sandbox)
            {
                let mut eff_spec = source_sb.spec.clone();
                let mut eff_policy = if let Some(override_policy) = policy_override.as_deref() {
                    let mut p = override_policy.clone();
                    if p.pool.trim().is_empty() || is_default_pool_id(&p.pool) {
                        p.pool.clone_from(&source_sb.policy.pool);
                    }
                    if p.template.is_none() {
                        p.template.clone_from(&source_sb.policy.template);
                    }
                    p
                } else {
                    source_sb.policy.clone()
                };
                let snapshot_kind = if source_sb.observed == SandboxStateWire::Dormant
                    && checkpoint_id.is_none()
                {
                    CheckpointKind::DiskOnly
                } else {
                    resolve_checkpoint_snapshot_kind(&state, source_sb, checkpoint_id.as_deref())
                        .unwrap_or(CheckpointKind::FullMemoryAndDisk)
                };
                restore_options.validate_and_apply_for_snapshot_kind(
                    &mut eff_spec,
                    &mut eff_policy,
                    snapshot_kind,
                )?;
                let mut probe_node_spec = NodeSpec {
                    image_ref: eff_spec.image_ref.clone(),
                    vcpu_count: eff_spec.vcpu_count,
                    memory_mib: eff_spec.memory_mib,
                    disk_size_mib: eff_policy.disk_size_mib,
                    hard_ttl_ms: eff_spec.hard_ttl_ms,
                    lease_ttl_ms: eff_spec.lease_ttl_ms,
                    renewal_window_ms: eff_spec.renewal_window_ms,
                    policy: eff_policy.clone(),
                };
                config.apply_defaults_and_validate_create(
                    &mut probe_node_spec,
                    &mut eff_policy,
                    true,
                )?;
                if let Some(requested_disk_mib) = eff_policy.disk_size_mib {
                    if config.max_tenant_disk_mib.is_some() {
                        let allocated = tenant_allocated_disk_mib(&state, &child_tenant);
                        config.check_tenant_disk_quota(
                            &child_tenant,
                            allocated,
                            u64::from(requested_disk_mib),
                        )?;
                    }
                    if config.max_storage_bytes_per_tenant.is_some()
                        && let Err(resp) = check_storage_quota(
                            repo,
                            audit_store,
                            config,
                            &child_tenant,
                            u64::from(requested_disk_mib).saturating_mul(1024 * 1024),
                        )
                        .await
                    {
                        return Ok(resp);
                    }
                }
            }
            repo.fork_from_checkpoint_with_options(
                &make_key(&source_tenant, &source_sandbox)?,
                &make_key(&child_tenant, &child_sandbox)?,
                &IdempotencyKey::new(idempotency_key)?,
                now_unix_ms,
                policy_override.as_deref(),
                checkpoint_id.as_deref(),
                &restore_options,
            )
            .await
            .map(|op| HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Get { tenant, sandbox } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            repo.get_public_sandbox(&make_key(&tenant, &sandbox)?)
                .await
                .map(|record| {
                    HttpResponse::json(200, RecordView::from_record_with_runtime(&record, runtime))
                })
        }
        CommandRequest::Exec {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
            request_id,
            program,
            args,
            cwd,
            env,
            timeout_ms,
        } => {
            let tenant = match resolve_request_tenant(principal, tenant.as_deref()) {
                Ok(t) => t,
                Err(err) => return Ok(HttpResponse::error(err.status_code(), err.message())),
            };
            if let Err(resp) = check_egress_quota(repo, audit_store, config, &tenant).await {
                return Ok(resp);
            }
            let key = make_key(&tenant, &sandbox)?;
            let expected_revision = match expected_revision {
                Some(rev) => rev,
                None => repo.get_public_sandbox(&key).await?.revision,
            };
            let op = repo
                .exec(
                    &key,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    &ExecRequest {
                        request_id,
                        program,
                        args,
                        cwd,
                        env,
                        timeout_ms,
                    },
                )
                .await?;
            if let Some(node) = &op.sandbox.assigned_node {
                if op.sandbox.observed == SandboxState::Running {
                    runtime
                        .route_cache
                        .put(&sandbox, &op.sandbox, node.as_str());
                }
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(
                200,
                ExecOperationView::from_operation(&op),
            ))
        }
    }
}

/// Optimistically merges a newly built `Ready` template's Golden Snapshot and
/// CAS rootfs affinity keys onto its builder node so an immediate follow-up
/// `create` + `assign("auto")` hits the warm builder before its next poll.
async fn record_builder_template_affinity_async(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    template: &TemplateRecord,
) {
    if template.status != TemplateStatus::Ready {
        return;
    }
    let Some(builder_node_id) = template
        .assigned_builder_node
        .as_deref()
        .filter(|id| !id.is_empty())
    else {
        return;
    };
    let mut additions = Vec::new();
    if let Some(golden) = &template.golden_snapshot {
        additions.push(crate::format_checkpoint_affinity_key(
            &golden.source_sandbox,
            &golden.checkpoint_id,
        ));
    }
    if let Some(digest) = template.rootfs_digest.as_deref()
        && let Some(cas_key) = crate::format_cas_affinity_key(digest)
    {
        additions.push(cas_key);
    }
    if additions.is_empty() {
        return;
    }
    let Ok(node_id) = NodeId::new(builder_node_id.to_owned()) else {
        return;
    };
    let Ok(state) = repo.load_state().await else {
        return;
    };
    let Some(existing) = state.nodes.iter().find(|n| n.id == builder_node_id) else {
        return;
    };
    let mut merged = existing.cached_artifacts.clone();
    merged.extend(additions);
    let normalized = crate::normalize_cached_artifacts(merged);
    if normalized == existing.cached_artifacts {
        return;
    }
    let metrics = NodeHeartbeatMetrics {
        capacity_cpu: existing.capacity_cpu,
        capacity_memory_mib: existing.capacity_memory_mib,
        physical_cpu: existing.physical_cpu,
        physical_memory_mib: existing.physical_memory_mib,
        host_memory_used_pct: existing.host_memory_used_pct,
        host_cpu_used_pct: existing.host_cpu_used_pct,
        preempting: existing.preempting,
        pool: existing.pool.clone(),
        availability_zone: existing.availability_zone.clone(),
        role: existing.role,
        active_ingress_sandboxes: existing.active_ingress_sandboxes.clone(),
        recent_activity_sandboxes: Vec::new(),
        cached_artifacts: normalized,
        peer_advertise_addr: existing.peer_advertise_addr.clone(),
        mesh_advertise_addr: existing.mesh_advertise_addr.clone(),
        release_id: existing.release_id.clone(),
        agent_version: existing.agent_version.clone(),
        supported_compat_classes: existing.supported_compat_classes.clone(),
        reattach_capable: existing.reattach_capable,
        isolation_classes: existing.isolation_classes.clone(),
        capabilities: existing.capabilities.clone(),
        capacity_cpu_millicores: existing.capacity_cpu_millicores,
        capacity_gpus: existing.capacity_gpus,
        gpu_model: existing.gpu_model.clone(),
        gpu_vram_mib: existing.gpu_vram_mib,
        cuda_driver_version: existing.cuda_driver_version.clone(),
        gpu_arch: existing.gpu_arch.clone(),
        cuda_checkpoint_available: existing.cuda_checkpoint_available,
        trusted_tenant_scope: existing.trusted_tenant_scope.clone(),
        host_zram: existing.host_zram.clone(),
    };
    let ts = existing
        .last_heartbeat_unix_ms
        .max(template.updated_unix_ms);
    if repo
        .heartbeat_with_metrics(&node_id, metrics.clone(), ts)
        .await
        .is_ok()
    {
        runtime
            .heartbeat_cache
            .pin()
            .insert(builder_node_id.to_owned(), (ts, metrics));
        runtime.prewarm_notify.notify_waiters();
    }
}

/// Evaluates CHBL Home-ring coverage for `template` and automatically enqueues
/// low-priority background artifact pre-warm dispatches to cold Home nodes up
/// to `desired_auto_prewarm_replicas` (driven by `auto_prewarm`, explicit
/// `prewarm_replicas`, 15-minute launch heat, or Home #1 utilization >= 60%).
async fn maybe_auto_prewarm_template_async(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    template: &TemplateRecord,
    now_unix_ms: u64,
    reason: &str,
) {
    if template.status != TemplateStatus::Ready {
        return;
    }
    let Ok(state) = repo.load_state().await else {
        return;
    };
    let heat = runtime
        .template_heat
        .heat(&template.tenant, &template.template_id, now_unix_ms);
    let plan = crate::plan_template_prewarm(
        template,
        None,
        &state.node_capacities(),
        now_unix_ms,
        60_000,
        heat,
        None,
        false,
    );
    // Avoid broadcasting cold, single-replica templates away from a warm builder
    // when neither `auto_prewarm` nor launch heat requests additional replicas.
    if plan.desired_auto_replicas <= 1
        && !template.spec.auto_prewarm
        && !plan.all_warm_nodes.is_empty()
    {
        return;
    }
    let affinity_keys = template.affinity_keys(None);
    for node_id in &plan.cold_target_nodes {
        let dispatch = crate::NodeArtifactPrewarmDispatch {
            tenant: template.tenant.clone(),
            template_id: template.template_id.clone(),
            rootfs_digest: template.rootfs_digest.clone(),
            rootfs_path: None,
            oci_image_ref: None,
            affinity_key: plan.primary_affinity_key.clone(),
            golden_snapshot: template.golden_snapshot.clone(),
            peer_hints: Vec::new(),
            include_memory: true,
            reason: reason.to_owned(),
        };
        if runtime
            .artifact_prewarms
            .enqueue(node_id, dispatch, now_unix_ms, false)
        {
            runtime
                .in_flight_affinity
                .record(node_id, &affinity_keys, now_unix_ms);
            runtime.notify_node(node_id);
        }
    }
}

/// When a newly started or scaled-out worker joins `pool`, automatically
/// dispatches background pre-warm for any `Ready` templates in that pool where
/// this node falls inside `desired_auto_prewarm_replicas` on the CHBL Home ring
/// (capped at 4 templates per startup so scale-out never storms object storage).
async fn maybe_auto_prewarm_for_joining_node_async(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    node_id: &str,
    pool: &str,
    now_unix_ms: u64,
) {
    let Ok(templates) = repo.list_templates(None).await else {
        return;
    };
    let Ok(state) = repo.load_state().await else {
        return;
    };
    let nodes = state.node_capacities();
    let mut ranked: Vec<(usize, bool, TemplateRecord)> = templates
        .into_iter()
        .filter(|t| t.status == TemplateStatus::Ready && t.pool() == pool)
        .map(|t| {
            let heat = runtime
                .template_heat
                .heat(&t.tenant, &t.template_id, now_unix_ms);
            let explicit = t.spec.auto_prewarm || t.spec.prewarm_replicas.is_some();
            (heat, explicit, t)
        })
        .filter(|(heat, explicit, _)| *explicit || *heat >= 4)
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    let mut dispatched = 0_usize;
    for (heat, _, tmpl) in ranked {
        if dispatched >= crate::prewarm::MAX_AUTO_HEAT_REPLICAS {
            break;
        }
        let plan = crate::plan_template_prewarm(
            &tmpl,
            Some(pool),
            &nodes,
            now_unix_ms,
            60_000,
            heat,
            None,
            false,
        );
        if plan.cold_target_nodes.iter().any(|id| id == node_id) {
            let dispatch = crate::NodeArtifactPrewarmDispatch {
                tenant: tmpl.tenant.clone(),
                template_id: tmpl.template_id.clone(),
                rootfs_digest: tmpl.rootfs_digest.clone(),
                rootfs_path: None,
                oci_image_ref: None,
                affinity_key: plan.primary_affinity_key.clone(),
                golden_snapshot: tmpl.golden_snapshot.clone(),
                peer_hints: Vec::new(),
                include_memory: true,
                reason: "node_scale_out".to_owned(),
            };
            if runtime
                .artifact_prewarms
                .enqueue(node_id, dispatch, now_unix_ms, false)
            {
                runtime
                    .in_flight_affinity
                    .record(node_id, &tmpl.affinity_keys(None), now_unix_ms);
                dispatched += 1;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn attach_peer_hints_to_commands(
    repo: &dyn ControlRepository,
    config: &ServerConfig,
    target_node_id: &str,
    commands: &mut [crate::NodeDispatch],
    now_unix_ms: u64,
) {
    let needs_enrichment = commands.iter().any(|dispatch| {
        matches!(
            dispatch.request.command.kind,
            NodeCommandKind::Start
                | NodeCommandKind::Restore { .. }
                | NodeCommandKind::Snapshot { .. }
        )
    });
    if !needs_enrichment {
        return;
    }
    let Ok(state) = repo.load_state().await else {
        return;
    };
    let effective_now = if now_unix_ms > 0 {
        now_unix_ms
    } else {
        unix_now_ms()
    };
    let max_age_ms = if effective_now > 0 { 60_000 } else { 0 };
    for dispatch in commands.iter_mut() {
        state.enrich_dispatch_for_peer_migration(
            target_node_id,
            dispatch,
            Some(&config.profiles),
            effective_now,
            max_age_ms,
        );
    }
}

async fn resolve_cache_nodes_for_poll(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    pool: &str,
    requester_az: Option<&str>,
    exclude_node_id: &str,
    now_unix_ms: u64,
) -> Vec<crate::CacheNodeInfo> {
    let max_age_ms = if now_unix_ms > 0 { 60_000 } else { 0 };
    match repo
        .list_healthy_cache_nodes(pool, requester_az, None, now_unix_ms, max_age_ms)
        .await
    {
        Ok(all_same_az) => {
            runtime.cache_healthy_cache_nodes(pool, requester_az, &all_same_az);
            all_same_az
                .into_iter()
                .filter(|n| n.node_id != exclude_node_id)
                .collect()
        }
        Err(_) => runtime.cached_cache_nodes(pool, requester_az, exclude_node_id),
    }
}

#[allow(clippy::too_many_lines)]
async fn poll_repository_async(
    repo: &dyn ControlRepository,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    req: NodePollRequest,
) -> Result<TypedPollOutcome, ControlError> {
    let mut metrics = req.metrics();
    let is_cache_only = metrics.role.is_cache_only();
    let is_preempting = metrics.preempting;
    let should_claim = !is_cache_only
        && metrics.capacity_cpu > 0
        && metrics.capacity_memory_mib > 0
        && !is_preempting;
    let node = NodeId::new(req.node_id)?;
    let requester_az = metrics
        .availability_zone
        .clone()
        .or_else(|| runtime.cached_availability_zone(node.as_str()));
    runtime.record_local_node_poll(node.as_str(), req.supports_direct_exec);
    // Reconcile any prior node crash/restart BEFORE claiming newly queued sandboxes
    // so a freshly booted worker (`restarted: true`) never marks its just-claimed
    // `Creating` sandboxes `Failed` on startup.
    if req.restarted {
        runtime.route_cache.invalidate_node(node.as_str());
        let changed = if req.reattach_mode.as_deref() == Some("verified_shims") {
            let verified: Vec<crate::ReattachedSandbox> = req
                .reattached_sandboxes
                .iter()
                .filter_map(|entry| match entry {
                    ReattachedSandboxWire::Verified(v) => Some(v.clone()),
                    ReattachedSandboxWire::SandboxId(_) => None,
                })
                .collect();
            let report = repo
                .reconcile_node_reattach(&node, &verified, req.now_unix_ms)
                .await?;
            runtime.metrics.record_node_restart_reconcile(
                usize::try_from(report.preserved_count).unwrap_or(usize::MAX),
                report.failed_closed_count,
            );
            tracing::info!(
                node_id = %node.as_str(),
                mode = "verified_shims",
                preserved = report.preserved_count,
                failed = report.failed_closed_count,
                "reconciled worker restart"
            );
            report.failed_closed_count > 0
        } else {
            let mut preserved: HashSet<String> = req.preserved_sandboxes.iter().cloned().collect();
            for entry in &req.reattached_sandboxes {
                if let ReattachedSandboxWire::SandboxId(id) = entry {
                    preserved.insert(id.clone());
                }
            }
            let report = repo
                .reconcile_node_restart_preserving(&node, &preserved)
                .await?;
            runtime.metrics.record_node_restart_reconcile(
                report.preserved_sandboxes.len(),
                report.failed_sandboxes,
            );
            tracing::info!(
                node_id = %node.as_str(),
                mode = "runtime_reattach",
                preserved = report.preserved_sandboxes.len(),
                failed = report.failed_sandboxes,
                "reconciled worker restart"
            );
            report.failed_sandboxes > 0
        };
        if changed {
            runtime.notify_all_operations();
        }
    }
    let mut persisted_heartbeat = false;
    if runtime.should_persist_heartbeat(
        node.as_str(),
        &metrics,
        req.now_unix_ms,
        req.restarted,
        config.heartbeat_write_interval_ms,
    ) {
        persisted_heartbeat = true;
        let cached_metrics = metrics.clone();
        let direct_active = runtime.peek_direct_activity(node.as_str());
        if !direct_active.is_empty() {
            for sb in &direct_active {
                if !metrics.recent_activity_sandboxes.iter().any(|s| s == sb) {
                    metrics.recent_activity_sandboxes.push(sb.clone());
                }
            }
        }
        repo.heartbeat_with_metrics(&node, metrics, req.now_unix_ms)
            .await?;
        runtime.clear_direct_activity(node.as_str(), &direct_active);
        runtime.record_persisted_heartbeat(node.as_str(), &cached_metrics, req.now_unix_ms);
        if is_cache_only {
            runtime.invalidate_cache_nodes_cache();
        }
        if !cached_metrics.cached_artifacts.is_empty() {
            runtime.prewarm_notify.notify_waiters();
        }
        if should_claim {
            for (claimed_node, _) in repo
                .claim_pending_assignments(config.scheduler_strategy, req.now_unix_ms, 60_000)
                .await?
            {
                runtime.notify_node(claimed_node.as_str());
            }
        }
    }
    let pool = normalize_pool_id(&req.pool).to_owned();
    if req.restarted && should_claim {
        maybe_auto_prewarm_for_joining_node_async(
            repo,
            runtime,
            node.as_str(),
            &pool,
            req.now_unix_ms,
        )
        .await;
    }
    // Never hold a Spot-preempting or draining control server worker in long-poll sleep
    // so `should_fast_wake_autoscaler` and graceful drain fire immediately.
    let wait_ms = if is_preempting || runtime.is_draining() {
        0
    } else {
        req.wait_ms.unwrap_or(0).min(MAX_LONG_POLL_WAIT_MS)
    };
    if wait_ms == 0 {
        let _ = runtime.take_db_work_dirty(node.as_str());
        let (mut commands, execs) = repo.pending_dispatches(&node).await?;
        attach_peer_hints_to_commands(repo, config, node.as_str(), &mut commands, req.now_unix_ms)
            .await;
        let template_builds = if is_cache_only {
            Vec::new()
        } else {
            repo.claim_pending_template_builds(node.as_str(), &pool, 1, req.now_unix_ms)
                .await?
        };
        let mut checkpoint_deletes = repo.pending_checkpoint_deletes(&pool, 8).await?;
        checkpoint_deletes.extend(
            runtime
                .local_checkpoint_cleanups
                .drain_for_node(node.as_str()),
        );
        let cache_nodes = resolve_cache_nodes_for_poll(
            repo,
            runtime,
            &pool,
            requester_az.as_deref(),
            node.as_str(),
            req.now_unix_ms,
        )
        .await;
        runtime.record_db_poll_completed(node.as_str());
        let exec_signals = runtime.exec_signals.drain_for_node(node.as_str());
        let data_rpcs = runtime.data_rpcs.drain_for_node(node.as_str());
        let artifact_prewarms = runtime.artifact_prewarms.drain_for_node(node.as_str());
        let private_networks =
            collect_node_private_network_syncs_async(repo, runtime, node.as_str()).await;
        return Ok(TypedPollOutcome {
            commands,
            execs,
            template_builds,
            checkpoint_deletes,
            exec_signals,
            data_rpcs,
            artifact_prewarms,
            private_networks,
            cache_nodes,
        });
    }
    let notify = runtime.node_notifier(node.as_str());
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();

    // Zero-DB pre-sleep fast path: when no DB work has been queued for this node
    // and we recently polled the DB, skip the 4 DB queries on immediate re-entry
    // after a direct exec / fs burst, returning any queued in-memory RPCs right
    // away or parking directly in `select!`.
    let skip_pre_sleep_db = !req.restarted
        && !persisted_heartbeat
        && !runtime.has_db_work_dirty(node.as_str())
        && runtime.can_skip_pre_sleep_db_poll(node.as_str(), config.node_db_poll_interval_ms);
    if skip_pre_sleep_db {
        let exec_signals = runtime.exec_signals.drain_for_node(node.as_str());
        let data_rpcs = runtime.data_rpcs.drain_for_node(node.as_str());
        let artifact_prewarms = runtime.artifact_prewarms.drain_for_node(node.as_str());
        let checkpoint_deletes = runtime
            .local_checkpoint_cleanups
            .drain_for_node(node.as_str());
        if !exec_signals.is_empty()
            || !data_rpcs.is_empty()
            || !artifact_prewarms.is_empty()
            || !checkpoint_deletes.is_empty()
        {
            let cache_nodes =
                runtime.cached_cache_nodes(&pool, requester_az.as_deref(), node.as_str());
            runtime.metrics.inc_zero_db_poll_wakeup();
            return Ok(TypedPollOutcome {
                checkpoint_deletes,
                exec_signals,
                data_rpcs,
                artifact_prewarms,
                cache_nodes,
                ..TypedPollOutcome::default()
            });
        }
    }
    if !skip_pre_sleep_db || runtime.has_db_work_dirty(node.as_str()) {
        let _ = runtime.take_db_work_dirty(node.as_str());
        let (mut commands, execs) = repo.pending_dispatches(&node).await?;
        attach_peer_hints_to_commands(repo, config, node.as_str(), &mut commands, req.now_unix_ms)
            .await;
        let template_builds = if is_cache_only {
            Vec::new()
        } else {
            repo.claim_pending_template_builds(node.as_str(), &pool, 1, req.now_unix_ms)
                .await?
        };
        let mut checkpoint_deletes = repo.pending_checkpoint_deletes(&pool, 8).await?;
        checkpoint_deletes.extend(
            runtime
                .local_checkpoint_cleanups
                .drain_for_node(node.as_str()),
        );
        let cache_nodes = resolve_cache_nodes_for_poll(
            repo,
            runtime,
            &pool,
            requester_az.as_deref(),
            node.as_str(),
            req.now_unix_ms,
        )
        .await;
        runtime.record_db_poll_completed(node.as_str());
        let exec_signals = runtime.exec_signals.drain_for_node(node.as_str());
        let data_rpcs = runtime.data_rpcs.drain_for_node(node.as_str());
        let artifact_prewarms = runtime.artifact_prewarms.drain_for_node(node.as_str());
        if !commands.is_empty()
            || !execs.is_empty()
            || !template_builds.is_empty()
            || !checkpoint_deletes.is_empty()
            || !exec_signals.is_empty()
            || !data_rpcs.is_empty()
            || !artifact_prewarms.is_empty()
        {
            let private_networks =
                collect_node_private_network_syncs_async(repo, runtime, node.as_str()).await;
            return Ok(TypedPollOutcome {
                commands,
                execs,
                template_builds,
                checkpoint_deletes,
                exec_signals,
                data_rpcs,
                artifact_prewarms,
                private_networks,
                cache_nodes,
            });
        }
    }
    let woken_by_notify = tokio::select! {
        () = notified => true,
        () = tokio::time::sleep(Duration::from_millis(wait_ms)) => false,
    };
    if woken_by_notify && !runtime.has_db_work_dirty(node.as_str()) {
        let exec_signals = runtime.exec_signals.drain_for_node(node.as_str());
        let data_rpcs = runtime.data_rpcs.drain_for_node(node.as_str());
        let artifact_prewarms = runtime.artifact_prewarms.drain_for_node(node.as_str());
        let checkpoint_deletes = runtime
            .local_checkpoint_cleanups
            .drain_for_node(node.as_str());
        if !exec_signals.is_empty()
            || !data_rpcs.is_empty()
            || !artifact_prewarms.is_empty()
            || !checkpoint_deletes.is_empty()
        {
            let cache_nodes =
                runtime.cached_cache_nodes(&pool, requester_az.as_deref(), node.as_str());
            runtime.metrics.inc_zero_db_poll_wakeup();
            return Ok(TypedPollOutcome {
                checkpoint_deletes,
                exec_signals,
                data_rpcs,
                artifact_prewarms,
                cache_nodes,
                ..TypedPollOutcome::default()
            });
        }
    }
    let _ = runtime.take_db_work_dirty(node.as_str());
    let (mut commands, execs) = repo.pending_dispatches(&node).await?;
    let wake_now = if req.now_unix_ms >= 1_000_000_000_000 {
        unix_now_ms()
    } else {
        req.now_unix_ms
    };
    attach_peer_hints_to_commands(repo, config, node.as_str(), &mut commands, wake_now).await;
    let template_builds = if is_cache_only {
        Vec::new()
    } else {
        repo.claim_pending_template_builds(node.as_str(), &pool, 1, unix_now_ms())
            .await?
    };
    let mut checkpoint_deletes = repo.pending_checkpoint_deletes(&pool, 8).await?;
    checkpoint_deletes.extend(
        runtime
            .local_checkpoint_cleanups
            .drain_for_node(node.as_str()),
    );
    let cache_nodes = resolve_cache_nodes_for_poll(
        repo,
        runtime,
        &pool,
        requester_az.as_deref(),
        node.as_str(),
        wake_now,
    )
    .await;
    runtime.record_db_poll_completed(node.as_str());
    let exec_signals = runtime.exec_signals.drain_for_node(node.as_str());
    let data_rpcs = runtime.data_rpcs.drain_for_node(node.as_str());
    let artifact_prewarms = runtime.artifact_prewarms.drain_for_node(node.as_str());
    let private_networks =
        collect_node_private_network_syncs_async(repo, runtime, node.as_str()).await;
    Ok(TypedPollOutcome {
        commands,
        execs,
        template_builds,
        checkpoint_deletes,
        exec_signals,
        data_rpcs,
        artifact_prewarms,
        private_networks,
        cache_nodes,
    })
}

async fn collect_node_private_network_syncs_async(
    repo: &dyn ControlRepository,
    runtime: &ServerRuntime,
    node_id: &str,
) -> Vec<crate::NodePrivateNetworkSync> {
    let Ok(mut syncs) = repo.node_private_network_syncs(node_id).await else {
        return Vec::new();
    };
    if syncs.is_empty() {
        return syncs;
    }
    let svc_state = runtime.services.export_state();
    if svc_state.services.is_empty() {
        return syncs;
    }
    if let Ok(state) = repo.load_state().await {
        let mut services = state.services;
        services.extend(svc_state.services);
        let mut revisions = state.service_revisions;
        revisions.extend(svc_state.revisions);
        let mut replicas = state.service_replicas;
        replicas.extend(svc_state.replicas);
        syncs = crate::build_node_private_network_syncs(
            node_id,
            &state.private_networks,
            &state.sandboxes,
            &services,
            &revisions,
            &replicas,
            &state.nodes,
        );
    }
    syncs
}

fn exec_body_to_command(request: ExecRequestBody) -> CommandRequest {
    CommandRequest::Exec {
        tenant: request.tenant,
        sandbox: request.sandbox,
        expected_revision: request.expected_revision,
        idempotency_key: request.idempotency_key,
        request_id: request.request_id,
        program: request.program,
        args: request.args,
        cwd: request.cwd,
        env: request.env,
        timeout_ms: request.timeout_ms,
    }
}

fn exec_status_response_direct(snapshot: &DirectExecSnapshot) -> HttpResponse {
    HttpResponse::json(
        200,
        ExecStatusView {
            operation_id: &snapshot.operation_id,
            phase: snapshot.phase,
            error: snapshot.error.as_deref(),
            result: snapshot.result.as_ref(),
        },
    )
}

fn exec_status_response_ctrl(result: OperationLookupResult) -> HttpResponse {
    match result {
        Ok(Some((operation, exec_result))) if operation.kind == OperationKind::Exec => {
            HttpResponse::json(
                200,
                ExecStatusView {
                    operation_id: &operation.id,
                    phase: operation.phase,
                    error: operation.error.as_deref(),
                    result: exec_result.as_ref(),
                },
            )
        }
        Ok(Some(_) | None) => HttpResponse::error(404, "exec operation not found"),
        Err(error) => error_response(error),
    }
}

fn operation_status_response_ctrl(result: OperationLookupResult) -> HttpResponse {
    match result {
        Ok(Some((operation, exec_result))) => HttpResponse::json(
            200,
            OperationStatusView {
                operation: &operation,
                result: exec_result.as_ref(),
            },
        ),
        Ok(None) => HttpResponse::error(404, "operation not found"),
        Err(error) => error_response(error),
    }
}

fn validate_database_dsn(dsn: &str, require_database: bool) -> Result<(), String> {
    if !require_database {
        return Ok(());
    }
    let sslmode = dsn
        .split_once('?')
        .map(|(_, query)| query)
        .or(Some(dsn))
        .and_then(|query| {
            query.split(['&', ' ', '\n']).find_map(|part| {
                let (key, value) = part.split_once('=')?;
                key.eq_ignore_ascii_case("sslmode").then_some(value)
            })
        })
        .map(str::to_ascii_lowercase);
    let Some(sslmode) = sslmode else {
        return Err(
            "cloud PostgreSQL DSNs must set sslmode=require, verify-ca, verify-full, or explicit sslmode=disable for a trusted in-cluster endpoint"
                .to_owned(),
        );
    };
    if matches!(
        sslmode.as_str(),
        "disable" | "require" | "verify-ca" | "verify-full"
    ) {
        Ok(())
    } else {
        Err(format!(
            "unsupported PostgreSQL sslmode={sslmode}; use disable, require, verify-ca, or verify-full"
        ))
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: Bytes,
    retry_after_secs: Option<u64>,
    truncated_header: Option<bool>,
}

impl HttpResponse {
    const fn static_json(status: u16, body: &'static [u8]) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: Bytes::from_static(body),
            retry_after_secs: None,
            truncated_header: None,
        }
    }

    fn json<T: Serialize>(status: u16, value: T) -> Self {
        let body = serde_json::to_vec(&value).unwrap_or_else(|error| {
            let msg = error.to_string();
            serde_json::to_vec(&ErrorView { error: &msg })
                .unwrap_or_else(|_| br#"{"error":"serialization failed"}"#.to_vec())
        });
        Self {
            status,
            content_type: "application/json",
            body: Bytes::from(body),
            retry_after_secs: None,
            truncated_header: None,
        }
    }

    fn ndjson(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/x-ndjson",
            body: Bytes::from(body),
            retry_after_secs: None,
            truncated_header: None,
        }
    }

    fn text(status: u16, content_type: &'static str, body: String) -> Self {
        Self {
            status,
            content_type,
            body: Bytes::from(body.into_bytes()),
            retry_after_secs: None,
            truncated_header: None,
        }
    }

    fn binary(
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
        truncated: Option<bool>,
    ) -> Self {
        Self {
            status,
            content_type,
            body: Bytes::from(body),
            retry_after_secs: None,
            truncated_header: truncated,
        }
    }

    fn error(status: u16, message: impl AsRef<str>) -> Self {
        Self::json(
            status,
            ErrorView {
                error: message.as_ref(),
            },
        )
    }

    fn rate_limited(message: impl AsRef<str>, retry_after_ms: u64) -> Self {
        let mut resp = Self::error(429, message);
        resp.retry_after_secs = Some(retry_after_ms.div_ceil(1_000).max(1));
        resp
    }

    fn into_hyper(self, release_id: &str, draining: bool) -> Response<ControlResponseBody> {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut builder = Response::builder()
            .status(status)
            .header(CONTENT_TYPE, self.content_type)
            .header("x-mabox-release", release_id)
            .header(
                "x-mabox-protocol",
                format!("{CONTROL_PROTOCOL_MIN}-{CONTROL_PROTOCOL_MAX}"),
            );
        if let Some(secs) = self.retry_after_secs {
            builder = builder.header(RETRY_AFTER, secs.to_string());
        }
        if draining {
            builder = builder
                .header("x-mabox-draining", "1")
                .header(CONNECTION, "close");
        }
        if let Some(truncated) = self.truncated_header {
            builder = builder.header(
                "X-Mabox-Truncated",
                if truncated { "true" } else { "false" },
            );
        }
        builder
            .body(Full::new(self.body).boxed())
            .expect("valid HTTP response")
    }
}

fn error_response(error: impl std::fmt::Display) -> HttpResponse {
    let message = error.to_string();
    let status = if message.contains("already exists")
        || message.contains("revision conflict")
        || message.contains("optimistic revision conflict")
        || message.contains("stale")
        || message.contains("is pinned by")
        || message.contains("in-flight restore")
        || message.contains("is being deleted")
        || message.contains("is already attached")
        || message.contains("is attached read-write")
        || message.contains("does not support required runtime compatibility class")
    {
        409
    } else if (message.starts_with("node ")
        || message.starts_with("exchange ")
        || message.starts_with("private network "))
        && message.ends_with(" was not found")
    {
        404
    } else if message.contains("control store") {
        500
    } else {
        400
    };
    HttpResponse::error(status, message)
}

fn console_mime_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("json" | "map") => "application/json; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn build_console_hyper_response(
    status: StatusCode,
    content_type: &'static str,
    cache_control: &'static str,
    body: Bytes,
    release_id: &str,
    draining: bool,
) -> Response<ControlResponseBody> {
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header("cache-control", cache_control)
        .header("x-content-type-options", "nosniff")
        .header("x-mabox-release", release_id)
        .header(
            "x-mabox-protocol",
            format!("{CONTROL_PROTOCOL_MIN}-{CONTROL_PROTOCOL_MAX}"),
        );
    if draining {
        builder = builder
            .header("x-mabox-draining", "1")
            .header(CONNECTION, "close");
    }
    builder
        .body(Full::new(body).boxed())
        .expect("valid HTTP response")
}

fn serve_console_asset(
    root: &Path,
    route_path: &str,
    head_only: bool,
    release_id: &str,
    draining: bool,
) -> Response<ControlResponseBody> {
    if route_path.contains('\0')
        || route_path.contains('\\')
        || route_path.split('/').any(|seg| seg == "..")
    {
        return build_console_hyper_response(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            "no-cache",
            Bytes::from_static(b"invalid asset path"),
            release_id,
            draining,
        );
    }

    let Ok(canon_root) = fs::canonicalize(root) else {
        return build_console_hyper_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "no-cache",
            Bytes::from_static(b"console directory unavailable"),
            release_id,
            draining,
        );
    };

    let rel = route_path.trim_start_matches('/');
    let rel_target = if rel.is_empty() { "index.html" } else { rel };
    let candidate = canon_root.join(rel_target);

    let resolved = match fs::canonicalize(&candidate) {
        Ok(canon) if canon.starts_with(&canon_root) && canon.is_file() => Some(canon),
        _ => {
            let has_extension = Path::new(rel_target).extension().is_some();
            if has_extension {
                None
            } else {
                fs::canonicalize(canon_root.join("index.html"))
                    .ok()
                    .filter(|canon| canon.starts_with(&canon_root) && canon.is_file())
            }
        }
    };

    let Some(file_path) = resolved else {
        return build_console_hyper_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "no-cache",
            if head_only {
                Bytes::new()
            } else {
                Bytes::from_static(b"not found")
            },
            release_id,
            draining,
        );
    };

    let Ok(bytes) = fs::read(&file_path) else {
        return build_console_hyper_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            "no-cache",
            Bytes::from_static(b"failed to read console asset"),
            release_id,
            draining,
        );
    };

    let content_type = console_mime_type(&file_path);
    let cache_control =
        if rel_target.starts_with("assets/") && content_type != "text/html; charset=utf-8" {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
    let body = if head_only {
        Bytes::new()
    } else {
        Bytes::from(bytes)
    };
    build_console_hyper_response(
        StatusCode::OK,
        content_type,
        cache_control,
        body,
        release_id,
        draining,
    )
}

fn make_key(tenant: &str, sandbox: &str) -> Result<SandboxKey, ControlError> {
    SandboxKey::new(
        tenant.to_owned(),
        SandboxId::new(sandbox.to_owned())
            .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
    )
}

#[allow(clippy::too_many_lines)]
async fn handle_hyper_request_with_peer(
    server: Arc<ControlServer>,
    request: Request<Incoming>,
    peer_tls: Option<Arc<PeerTlsIdentity>>,
) -> Result<Response<ControlResponseBody>, Infallible> {
    let started = Instant::now();
    let method = request.method().as_str().to_owned();
    let path_and_query = request.uri().path_and_query().map_or_else(
        || request.uri().path().to_owned(),
        |pq| pq.as_str().to_owned(),
    );
    let trace_ctx = request
        .headers()
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_traceparent);
    let trace_id = trace_ctx
        .as_ref()
        .map_or_else(generate_trace_id, |ctx| ctx.trace_id.clone());
    let parent_span_id = trace_ctx
        .as_ref()
        .and_then(|ctx| ctx.parent_span_id.clone())
        .unwrap_or_default();
    let normalized_route = normalize_http_route(&path_and_query);
    let span = tracing::info_span!(
        "http.request",
        trace_id = %trace_id,
        parent_span_id = %parent_span_id,
        http.method = %method,
        http.route = %normalized_route
    );

    async move {
        let (route_path, query) = split_path_and_query(&path_and_query);
        let release_id = server.config.release_id.as_str();

        if method == "GET" && route_path == "/healthz" {
            server
                .runtime
                .metrics
                .record_http_request(&method, route_path, 200, started.elapsed());
            return Ok(HttpResponse::static_json(200, HEALTHZ_OK_JSON)
                .into_hyper(release_id, server.runtime.is_draining()));
        }

        if matches!(method.as_str(), "GET" | "HEAD")
            && route_path != "/readyz"
            && route_path != "/metrics"
            && route_path != "/v1"
            && !route_path.starts_with("/v1/")
            && let Some(console_root) = server.config.console_dir.as_deref()
        {
            return Ok(serve_console_asset(
                console_root,
                route_path,
                method == "HEAD",
                release_id,
                server.runtime.is_draining(),
            ));
        }

        let _in_flight = if route_path == "/readyz" || route_path == "/v1/version" {
            None
        } else {
            Some(InFlightGuard::enter(&server.runtime))
        };

        let authorization = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let node_token_header = request
            .headers()
            .get("x-mabox-node-token")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        // Live HTTP/1.1 chunked NDJSON streaming for `GET /v1/exec/{id}/stream`.
        if method == "GET"
            && let Some(rest) = route_path.strip_prefix("/v1/exec/")
            && let Some(op_id) = rest.strip_suffix("/stream")
            && !op_id.is_empty()
            && !op_id.contains('/')
        {
            let wait_ms = parse_wait_ms(query);
            let metrics = Arc::clone(&server.runtime.metrics);
            let resp = server
                .handle_live_exec_stream_hyper(
                    op_id,
                    wait_ms,
                    authorization.as_deref(),
                    peer_tls.as_deref(),
                )
                .await;
            metrics.record_http_request(
                &method,
                route_path,
                resp.status().as_u16(),
                started.elapsed(),
            );
            return Ok(resp);
        }

        // Live HTTP/1.1 chunked tar streaming for `GET /v1/sandboxes/{id}/archive`.
        if method == "GET"
            && let Some(rest) = route_path.strip_prefix("/v1/sandboxes/")
            && let Some(sandbox_id) = rest.strip_suffix("/archive")
            && !sandbox_id.is_empty()
            && !sandbox_id.contains('/')
        {
            let metrics = Arc::clone(&server.runtime.metrics);
            let resp = server
                .handle_live_archive_download_hyper(
                    sandbox_id,
                    query,
                    authorization.as_deref(),
                    peer_tls.as_deref(),
                )
                .await;
            metrics.record_http_request(
                &method,
                route_path,
                resp.status().as_u16(),
                started.elapsed(),
            );
            return Ok(resp);
        }

        let is_large_binary_route = route_path.starts_with("/v1/node/data-rpc/")
            || (method == "PUT"
                && route_path.starts_with("/v1/sandboxes/")
                && (route_path.ends_with("/archive") || route_path.ends_with("/fs")));
        let body_limit = if is_large_binary_route {
            MAX_ARCHIVE_BODY_BYTES
        } else {
            MAX_BODY_BYTES
        };
        let read_timeout = if is_large_binary_route {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(10)
        };

        let body = match tokio::time::timeout(
            read_timeout,
            Limited::new(request.into_body(), body_limit).collect(),
        )
        .await
        {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(error)) => {
                server.runtime.metrics.record_http_request(
                    &method,
                    route_path,
                    400,
                    started.elapsed(),
                );
                return Ok(
                    HttpResponse::error(400, format!("invalid HTTP request body: {error}"))
                        .into_hyper(release_id, server.runtime.is_draining()),
                );
            }
            Err(_) => {
                server.runtime.metrics.record_http_request(
                    &method,
                    route_path,
                    408,
                    started.elapsed(),
                );
                return Ok(HttpResponse::error(408, "request body read timed out")
                    .into_hyper(release_id, server.runtime.is_draining()));
            }
        };

        // Pass worker X-Mabox-Node-Token header directly for raw binary worker data-rpc routes.
        if let Some(rest) = route_path.strip_prefix("/v1/node/data-rpc/") {
            if let Err(err) = server
                .authenticate_request(
                    &method,
                    route_path,
                    authorization.as_deref(),
                    peer_tls.as_deref(),
                )
                .await
                .and_then(|p| authorize_route(&p, &method, route_path, None))
            {
                let status = err.status_code();
                server.runtime.metrics.record_http_request(
                    &method,
                    route_path,
                    status,
                    started.elapsed(),
                );
                return Ok(HttpResponse::error(status, err.message())
                    .into_hyper(release_id, server.runtime.is_draining()));
            }
            let resp = server
                .handle_worker_data_rpc_route_async(
                    &method,
                    rest,
                    query,
                    node_token_header.as_deref(),
                    peer_tls.as_deref(),
                    &body,
                )
                .await;
            server.runtime.metrics.record_http_request(
                &method,
                route_path,
                resp.status,
                started.elapsed(),
            );
            return Ok(resp.into_hyper(release_id, server.runtime.is_draining()));
        }

        let response = server
            .dispatch_async_with_peer(
                &method,
                &path_and_query,
                authorization.as_deref(),
                peer_tls.as_deref(),
                &body,
            )
            .await;
        tracing::debug!(
            status = response.status,
            latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "http request completed"
        );
        Ok(response.into_hyper(release_id, server.runtime.is_draining()))
    }
    .instrument(span)
    .await
}

impl ControlServer {
    /// Attaches an optional built console directory (containing `index.html` and
    /// static assets) served on non-`/v1/*` `GET`/`HEAD` routes with SPA fallback.
    #[must_use]
    pub fn with_console_dir(mut self, console_dir: Option<PathBuf>) -> Self {
        self.config.console_dir = console_dir;
        self
    }

    /// Returns the configured static console directory, if any.
    #[must_use]
    pub fn console_dir(&self) -> Option<&Path> {
        self.config.console_dir.as_deref()
    }

    /// Returns build, release, schema, protocol range, and draining metadata
    /// served by `GET /v1/version` (ADR-012).
    #[must_use]
    pub fn version_view(&self) -> ControlVersionView {
        ControlVersionView {
            release_id: self.config.release_id.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            schema_version: crate::migrations::CURRENT_SCHEMA_VERSION,
            min_schema_version: crate::migrations::MIN_SUPPORTED_SCHEMA_VERSION,
            max_schema_version: crate::migrations::MAX_SUPPORTED_SCHEMA_VERSION,
            control_protocol_min: CONTROL_PROTOCOL_MIN,
            control_protocol_max: CONTROL_PROTOCOL_MAX,
            guest_protocol_min: 1,
            guest_protocol_max: 2,
            draining: self.runtime.is_draining(),
            tenant_store: self.tenant_store.backend_name().to_owned(),
            tenant_store_enabled: self.tenant_store.is_enabled(),
            audit_store: self.audit_store.backend_name().to_owned(),
            audit_store_enabled: self.audit_store.is_enabled(),
            require_generated_sandbox_id: self.config.require_generated_sandbox_id,
        }
    }

    /// Transitions this control replica into `draining` state: `/readyz`
    /// returns `503 Service Unavailable`, all long-poll waiters are woken, and
    /// subsequent responses carry `X-Mabox-Draining: 1` + `Connection: close`.
    pub fn begin_drain(&self) {
        self.runtime.begin_drain();
    }

    /// Returns whether this control replica is draining.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.runtime.is_draining()
    }

    /// Releases the distributed autoscaler CAS lease immediately if held by
    /// this replica so a peer replica can take over without waiting for TTL expiry.
    pub async fn release_autoscaler_lease_if_held(&self) {
        if let Some(autoscaler) = self.config.autoscaler.as_ref() {
            let _guard = self.runtime.autoscaler_inflight.lock().await;
            let now_ms = unix_now_ms();
            if let Ok(state) = self.repo.load_state().await
                && state.autoscaler.lease_holder == autoscaler.lease_holder
                && state.autoscaler.lease_expires_at_unix_ms > now_ms
            {
                let _ = self
                    .repo
                    .commit_autoscaler_state(
                        &autoscaler.lease_holder,
                        &state.autoscaler.idle_since_ms,
                        true,
                    )
                    .await;
            }
        }
    }
    /// Overrides the expected node registration token checked by `/v1/node/*` routes.
    #[must_use]
    pub fn with_node_registration_token(mut self, token: Option<String>) -> Self {
        self.config.node_registration_token = token;
        self
    }

    /// Overrides the allowed POSIX rootfs directories checked on create and batch prewarm.
    #[must_use]
    pub fn with_allowed_rootfs_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.config.allowed_rootfs_dirs = dirs;
        self
    }
}

/// Serves the control HTTP/1.1 API on an already bound listener until the
/// listener stops accepting connections.
///
/// # Errors
///
/// Returns an I/O error when accepting a connection fails.
pub async fn serve_on_listener(
    server: Arc<ControlServer>,
    listener: TcpListener,
) -> io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_on_listener_with_shutdown(server, listener, rx).await
}

/// Serves the control HTTP/1.1 (or native `rustls` HTTPS / mTLS when
/// configured via `MABOX_TLS_*`) API on an already bound listener until
/// `shutdown` transitions to `true`, executing the ADR-012 two-phase graceful
/// drain (`/readyz=503`, autoscaler lease yield, long-poll wakeup, pre-stop LB
/// propagation delay, and bounded in-flight request drain).
///
/// # Errors
///
/// Returns an I/O error when TLS initialization or accepting a connection fails.
pub async fn serve_on_listener_with_shutdown(
    server: Arc<ControlServer>,
    listener: TcpListener,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let tls_options = server.config.tls.clone();
    serve_on_listener_with_tls(server, listener, tls_options, shutdown).await
}

/// Serves the control HTTP/1.1 API with explicit optional native `rustls`
/// TLS/mTLS server options until `shutdown` transitions to `true`.
///
/// # Errors
///
/// Returns an I/O error when TLS configuration is invalid or accepting a
/// connection fails.
#[allow(clippy::too_many_lines)]
pub async fn serve_on_listener_with_tls(
    server: Arc<ControlServer>,
    listener: TcpListener,
    tls_options: Option<TlsServerOptions>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let tls_acceptor = match tls_options {
        Some(opts) => {
            let cfg = build_rustls_server_config(&opts)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            Some(TlsAcceptor::from(cfg))
        }
        None => None,
    };

    let reaper_task = if server.config.reaper_interval_ms > 0 {
        let reaper_server = Arc::clone(&server);
        let interval_ms = server.config.reaper_interval_ms;
        let mut reaper_shutdown = shutdown.clone();
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        reaper_server.run_reaper_tick(unix_now_ms()).await;
                    }
                    changed = reaper_shutdown.changed() => {
                        if changed.is_err() || *reaper_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let mut pre_stop_deadline: Option<tokio::time::Instant> = None;

    loop {
        if pre_stop_deadline.is_none() && *shutdown.borrow() {
            server.begin_drain();
            if server.config.drain_pre_stop_ms == 0 {
                break;
            }
            pre_stop_deadline = Some(
                tokio::time::Instant::now()
                    + Duration::from_millis(server.config.drain_pre_stop_ms),
            );
        }

        let accepted = if let Some(deadline) = pre_stop_deadline {
            tokio::select! {
                result = listener.accept() => result?,
                () = tokio::time::sleep_until(deadline) => break,
            }
        } else {
            tokio::select! {
                result = listener.accept() => result?,
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        server.begin_drain();
                        if server.config.drain_pre_stop_ms == 0 {
                            break;
                        }
                        pre_stop_deadline = Some(
                            tokio::time::Instant::now()
                                + Duration::from_millis(server.config.drain_pre_stop_ms),
                        );
                    }
                    continue;
                }
            }
        };
        let (stream, _) = accepted;
        let _ = stream.set_nodelay(true);
        let conn_server = Arc::clone(&server);
        let mut conn_shutdown = shutdown.clone();
        if let Some(acceptor) = tls_acceptor.clone() {
            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(error) => {
                        tracing::warn!(error = %error, "TLS handshake failed");
                        return;
                    }
                };
                let peer_tls =
                    extract_peer_identity(tls_stream.get_ref().1.peer_certificates()).map(Arc::new);
                let io = TokioIo::new(tls_stream);
                let service = service_fn(move |req| {
                    let server = Arc::clone(&conn_server);
                    let peer = peer_tls.clone();
                    handle_hyper_request_with_peer(server, req, peer)
                });
                let conn = http1::Builder::new()
                    .keep_alive(true)
                    .max_buf_size(MAX_HEADER_BYTES)
                    .serve_connection(io, service);
                tokio::pin!(conn);
                let res = tokio::select! {
                    res = &mut conn => res,
                    _ = conn_shutdown.changed() => {
                        conn.as_mut().graceful_shutdown();
                        conn.await
                    }
                };
                if let Err(error) = res
                    && !error.is_incomplete_message()
                {
                    tracing::warn!(error = %error, "HTTPS connection error");
                }
            });
        } else {
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let server = Arc::clone(&conn_server);
                    handle_hyper_request_with_peer(server, req, None)
                });
                let conn = http1::Builder::new()
                    .keep_alive(true)
                    .max_buf_size(MAX_HEADER_BYTES)
                    .serve_connection(io, service);
                tokio::pin!(conn);
                let res = tokio::select! {
                    res = &mut conn => res,
                    _ = conn_shutdown.changed() => {
                        conn.as_mut().graceful_shutdown();
                        conn.await
                    }
                };
                if let Err(error) = res
                    && !error.is_incomplete_message()
                {
                    tracing::warn!(error = %error, "HTTP connection error");
                }
            });
        }
    }

    server.begin_drain();
    if let Some(task) = reaper_task {
        task.abort();
    }

    let drain_timeout = Duration::from_millis(server.config.drain_timeout_ms);
    if !drain_timeout.is_zero() && server.runtime.in_flight() > 0 {
        let deadline = tokio::time::Instant::now() + drain_timeout;
        while server.runtime.in_flight() > 0 {
            let notified = server.runtime.in_flight_zero.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if server.runtime.in_flight() == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }
    }
    server.release_autoscaler_lease_if_held().await;
    Ok(())
}

/// Binds `address` and serves the native HTTP (or TLS/mTLS) control-plane API
/// with `SIGTERM`/`SIGINT` two-phase graceful shutdown.
///
/// # Errors
///
/// Returns an I/O error if binding or serving fails.
pub async fn bind_and_serve(server: ControlServer, address: &str) -> Result<SocketAddr, io::Error> {
    let listener = TcpListener::bind(address).await?;
    let local_addr = listener.local_addr()?;
    let scheme = match &server.config.tls {
        Some(tls) if tls.client_ca_file.is_some() => "https (mTLS)",
        Some(_) => "https (TLS)",
        None => "http",
    };
    tracing::info!(
        address = %local_addr,
        scheme = scheme,
        release_id = %server.config.release_id,
        "mabox-control-server listening"
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_control_shutdown_signal().await;
        tracing::info!("mabox-control-server received shutdown signal; draining");
        let _ = shutdown_tx.send(true);
    });
    serve_on_listener_with_shutdown(Arc::new(server), listener, shutdown_rx).await?;
    Ok(local_addr)
}

async fn wait_for_control_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut sigint =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
        match (sigterm.as_mut(), sigint.as_mut()) {
            (Some(term), Some(int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            (Some(term), None) => {
                let _ = term.recv().await;
            }
            (None, Some(int)) => {
                let _ = int.recv().await;
            }
            (None, None) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Runs `mabox-control-server migrate --check | --apply` against the configured
/// PostgreSQL or SQLite metadata backend (ADR-012).
///
/// # Errors
///
/// Returns an error if database configuration, validation, or migration fails.
pub async fn run_migrate_from_env(apply: bool) -> Result<crate::MigrationStatusReport, String> {
    let release_id = env::var("MABOX_RELEASE_ID")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    let dsn = env::var("MABOX_DATABASE_DSN")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if let Some(dsn) = dsn {
        let store = NormalizedPostgresStore::new(dsn);
        let report = if apply {
            store.apply_migrations_async(&release_id).await
        } else {
            store.check_migrations_async().await
        }
        .map_err(|e| e.to_string())?;
        return Ok(report);
    }
    let sqlite_path = env::var_os("MABOX_SQLITE_PATH").map_or_else(
        || {
            let state = env::var_os("MABOX_CONTROL_STATE").map_or_else(
                || PathBuf::from("/var/lib/mabox/control-state.json"),
                PathBuf::from,
            );
            state.with_extension("sqlite")
        },
        PathBuf::from,
    );
    let conn = rusqlite::Connection::open(&sqlite_path)
        .map_err(|e| format!("open sqlite {}: {e}", sqlite_path.display()))?;
    let report = if apply {
        crate::migrations::apply_sqlite_migrations(
            &conn,
            crate::normalized_postgres::SCHEMA_SQL,
            crate::sqlite_store::SQLITE_SCHEMA_DDL,
            &release_id,
        )
    } else {
        crate::migrations::check_sqlite_migrations(
            &conn,
            crate::normalized_postgres::SCHEMA_SQL,
            crate::sqlite_store::SQLITE_SCHEMA_DDL,
        )
    }
    .map_err(|e| e.to_string())?;
    Ok(report)
}

/// Runs the standalone `mabox-control-server` binary configured via `MABOX_*`
/// environment variables, supporting `migrate --check | --apply` as a pre-deploy
/// subcommand.
///
/// # Errors
///
/// Returns an error if configuration, binding, migration, or serving fails.
pub async fn run_from_env() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("migrate") {
        let apply = args.iter().any(|a| a == "--apply");
        let check = args.iter().any(|a| a == "--check");
        if apply && check {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pass either --check or --apply to migrate, not both",
            )
            .into());
        }
        let report = run_migrate_from_env(apply || !check)
            .await
            .map_err(io::Error::other)?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if check && (!report.compatible || !report.pending_versions.is_empty()) {
            return Err(io::Error::other(format!(
                "pending or incompatible migrations: current={} pending={:?}",
                report.current_version, report.pending_versions
            ))
            .into());
        }
        return Ok(());
    }
    if matches!(
        args.first().map(String::as_str),
        Some("-h" | "--help" | "help")
    ) {
        println!(
            "mabox-control-server {}\n\nUsage:\n  mabox-control-server\n  mabox-control-server migrate --check|--apply",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    let address = env::var("MABOX_CONTROL_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
    let state_path = env::var_os("MABOX_CONTROL_STATE").map_or_else(
        || PathBuf::from("/var/lib/mabox/control-state.json"),
        PathBuf::from,
    );
    let server = ControlServer::from_environment(state_path)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    bind_and_serve(server, &address).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ControlServer, DatabaseSchema, NodeSpec, serve_on_listener};
    use crate::SandboxPolicy;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn cloud_configuration_requires_durable_database() {
        let error = ControlServer::from_configuration(
            PathBuf::from("/tmp/mabox-test-state.json"),
            None,
            true,
        )
        .expect_err("cloud mode must reject an implicit FileStore");
        assert!(error.contains("MABOX_DATABASE_DSN"));
    }

    #[test]
    fn configured_database_selects_postgres_store_without_connecting() {
        let server = ControlServer::from_configuration(
            PathBuf::from("/tmp/mabox-test-state.json"),
            Some("postgresql://mabox@127.0.0.1/mabox?sslmode=require".to_owned()),
            true,
        )
        .expect("configured database should select the durable store");
        assert_eq!(server.config.node_registration_token, None);
    }

    #[test]
    fn cloud_database_requires_explicit_sslmode() {
        let error = ControlServer::from_configuration(
            PathBuf::from("/tmp/mabox-test-state.json"),
            Some("postgresql://mabox@db.example/mabox".to_owned()),
            true,
        )
        .expect_err("cloud DSN must not silently downgrade to plaintext");
        assert!(error.contains("sslmode"));
    }

    #[test]
    fn required_node_registration_token_rejects_missing_token() {
        let mut server = ControlServer::new("/tmp/mabox-test-state.json");
        server.config.require_node_registration_token = true;
        assert!(!server.config.node_token_valid(None));
        assert!(!server.config.node_token_valid(Some("wrong-token")));
        server.config.node_registration_token = Some("correct-token-1234".to_owned());
        assert!(server.config.node_token_valid(Some("correct-token-1234")));
    }

    #[test]
    fn required_api_token_protects_non_health_routes() {
        let mut server = ControlServer::new("/tmp/mabox-test-state.json");
        server.config.require_api_token = true;
        server.config.api_token = Some("correct-api-token-1234".to_owned());
        assert_eq!(server.dispatch("GET", "/healthz", &[]).status, 200);
        assert_eq!(server.dispatch("GET", "/v1/state", &[]).status, 401);
        assert_eq!(
            server
                .dispatch_with_auth("GET", "/v1/state", Some("Bearer wrong-api-token"), &[],)
                .status,
            401
        );
        assert_eq!(
            server
                .dispatch_with_auth(
                    "GET",
                    "/v1/state",
                    Some("Bearer correct-api-token-1234"),
                    &[],
                )
                .status,
            200
        );
    }

    #[test]
    fn cloud_create_rejects_uncontrolled_host_rootfs() {
        let mut server = ControlServer::from_configuration_with_mode(
            PathBuf::from("/tmp/mabox-test-state.json"),
            None,
            false,
            true,
            Some(PathBuf::from("/rootfs.ext4")),
        )
        .expect("test cloud server");
        let command = serde_json::json!({
            "op":"create",
            "tenant":"t1",
            "sandbox":"s1",
            "spec": {
                "image_ref":"/etc/passwd",
                "vcpu_count":1,
                "memory_mib":256,
                "renewal_window_ms":1000
            },
            "idempotency_key":"create-1",
            "now_unix_ms":100
        });
        let response = server.dispatch(
            "POST",
            "/v1/command",
            &serde_json::to_vec(&command).expect("json"),
        );
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("controlled artifact rootfs"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn health_and_create_are_served_without_runtime_dependencies() {
        let path = std::env::temp_dir().join(format!(
            "mabox-control-server-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let mut server = ControlServer::new(&path);
        assert_eq!(server.dispatch("GET", "/healthz", &[]).status, 200);
        assert_eq!(server.dispatch("GET", "/readyz", &[]).status, 200);
        let command = serde_json::json!({
            "op":"create",
            "tenant":"t1",
            "sandbox":"s1",
            "spec": NodeSpec {
                image_ref:"/rootfs.ext4".into(),
                vcpu_count:1,
                memory_mib:256,
                disk_size_mib: None,
                hard_ttl_ms:None,
                lease_ttl_ms:None,
                renewal_window_ms:1_000,
                policy: SandboxPolicy::default(),
            },
            "idempotency_key":"create-1",
            "now_unix_ms":100,
        });
        let response = server.dispatch(
            "POST",
            "/v1/command",
            &serde_json::to_vec(&command).expect("json"),
        );
        assert_eq!(response.status, 200);
        let create_body: serde_json::Value =
            serde_json::from_slice(&response.body).expect("create json");
        let autopause = serde_json::json!({"now_unix_ms":100});
        let autopause_response = server.dispatch(
            "POST",
            "/v1/autopause/reconcile",
            &serde_json::to_vec(&autopause).expect("autopause json"),
        );
        assert_eq!(autopause_response.status, 200);
        let operation_id = create_body["operation_id"]
            .as_str()
            .expect("create operation id");
        assert_eq!(
            server
                .dispatch("GET", &format!("/v1/operation/{operation_id}"), &[])
                .status,
            200
        );
        assert_eq!(server.dispatch("GET", "/v1/state", &[]).status, 200);
        let poll = serde_json::json!({
            "node_id":"node-a",
            "capacity_cpu":4,
            "capacity_memory_mib":4096,
            "now_unix_ms":100,
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/node/poll",
                    &serde_json::to_vec(&poll).expect("json"),
                )
                .status,
            200
        );
        let renew = serde_json::json!({
            "op":"renew_lease",
            "tenant":"t1",
            "sandbox":"s1",
            "expected_revision":1,
            "extension_ms":500,
            "now_unix_ms":100,
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/command",
                    &serde_json::to_vec(&renew).expect("json"),
                )
                .status,
            200
        );
        let get = serde_json::json!({
            "op":"get",
            "tenant":"t1",
            "sandbox":"s1",
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/command",
                    &serde_json::to_vec(&get).expect("json"),
                )
                .status,
            200
        );
        let assign = serde_json::json!({
            "op":"assign",
            "tenant":"t1",
            "sandbox":"s1",
            "node_id":"node-a",
            "expected_revision":2,
            "idempotency_key":"assign-1",
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/command",
                    &serde_json::to_vec(&assign).expect("json"),
                )
                .status,
            200
        );
        let pending = server.dispatch(
            "POST",
            "/v1/node/poll",
            &serde_json::to_vec(&poll).expect("json"),
        );
        assert_eq!(pending.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&pending.body).expect("poll json");
        assert_eq!(body["commands"].as_array().expect("commands").len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn database_schema_parses_default_normalized_lsm_and_rejects_unknown() {
        assert_eq!(
            DatabaseSchema::parse(None).expect("default"),
            DatabaseSchema::Jsonb
        );
        assert_eq!(
            DatabaseSchema::parse(Some("  ")).expect("blank"),
            DatabaseSchema::Jsonb
        );
        assert_eq!(
            DatabaseSchema::parse(Some("jsonb")).expect("jsonb"),
            DatabaseSchema::Jsonb
        );
        assert_eq!(
            DatabaseSchema::parse(Some("NORMALIZED")).expect("normalized"),
            DatabaseSchema::Normalized
        );
        assert_eq!(
            DatabaseSchema::parse(Some("lsm")).expect("lsm"),
            DatabaseSchema::Lsm
        );
        assert_eq!(
            DatabaseSchema::parse(Some("RocksDB")).expect("rocksdb alias"),
            DatabaseSchema::Lsm
        );
        assert_eq!(
            DatabaseSchema::parse(Some("sqlite")).expect("sqlite"),
            DatabaseSchema::Sqlite
        );
        assert_eq!(
            DatabaseSchema::parse(Some("SQLite3")).expect("sqlite3 alias"),
            DatabaseSchema::Sqlite
        );
        let err = DatabaseSchema::parse(Some("mysql")).expect_err("invalid schema");
        assert!(err.contains("MABOX_DATABASE_SCHEMA"));
    }

    #[test]
    fn normalized_schema_selects_normalized_store_and_requires_dsn() {
        let server = ControlServer::from_configuration_with_schema(
            PathBuf::from("/tmp/mabox-test-state.json"),
            Some("postgres://mabox:secret@db.internal:5432/mabox?sslmode=verify-ca".into()),
            DatabaseSchema::Normalized,
            true,
            true,
            None,
        )
        .expect("normalized server");
        let debug = format!("{server:?}");
        assert!(debug.contains("NormalizedPostgresStore"));
        assert!(!debug.contains("secret"));

        let err = ControlServer::from_configuration_with_schema(
            PathBuf::from("/tmp/mabox-test-state.json"),
            None,
            DatabaseSchema::Normalized,
            false,
            false,
            None,
        )
        .expect_err("normalized without dsn must fail");
        assert!(err.contains("MABOX_DATABASE_DSN"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hyper_lsm_server_serves_concurrent_keep_alive_clients_lock_free() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "mabox-hyper-lsm-{}-{stamp}.json",
            std::process::id()
        ));
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let server = ControlServer::from_configuration_with_schema(
            state_path,
            None,
            DatabaseSchema::Lsm,
            false,
            false,
            None,
        )
        .expect("lsm control server");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(serve_on_listener(Arc::new(server), listener));

        // Launch 8 concurrent keep-alive clients performing 10 creates + 10 gets each = 160 requests.
        let mut handles = Vec::new();
        for worker in 0..8_usize {
            handles.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(addr).await.expect("connect");
                let _ = stream.set_nodelay(true);
                for idx in 0..10_usize {
                    let sb = format!("http-w{worker}-s{idx}");
                    let create_payload = serde_json::to_vec(&serde_json::json!({
                        "op":"create",
                        "tenant":"t-http",
                        "sandbox":sb,
                        "spec": {
                            "image_ref":"/rootfs.ext4",
                            "vcpu_count":1,
                            "memory_mib":256,
                            "renewal_window_ms":1000
                        },
                        "idempotency_key":format!("http-idem-{worker}-{idx}"),
                        "now_unix_ms":1000 + (worker * 100 + idx) as u64
                    }))
                    .expect("json");
                    let (status, _) =
                        send_keep_alive(&mut stream, "POST", "/v1/command", &create_payload).await;
                    assert_eq!(status, 200);

                    let get_payload = serde_json::to_vec(&serde_json::json!({
                        "op":"get",
                        "tenant":"t-http",
                        "sandbox":format!("http-w{worker}-s{idx}")
                    }))
                    .expect("json");
                    let (status, body) =
                        send_keep_alive(&mut stream, "POST", "/v1/command", &get_payload).await;
                    assert_eq!(status, 200);
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).expect("get json");
                    assert_eq!(parsed["revision"], 1);
                }
            }));
        }
        for handle in handles {
            handle.await.expect("client task");
        }

        let mut stream = TcpStream::connect(addr).await.expect("connect state");
        let (status, body) = send_keep_alive(&mut stream, "GET", "/v1/state", &[]).await;
        assert_eq!(status, 200);
        let state: serde_json::Value = serde_json::from_slice(&body).expect("state json");
        assert_eq!(state["sandboxes"].as_array().expect("sandboxes").len(), 80);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }

    async fn send_keep_alive(
        stream: &mut TcpStream,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let header = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        );
        stream
            .write_all(header.as_bytes())
            .await
            .expect("write hdr");
        if !body.is_empty() {
            stream.write_all(body).await.expect("write body");
        }
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.expect("read");
            assert!(n > 0, "unexpected EOF");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_str = std::str::from_utf8(&buf[..header_end]).expect("utf8 hdr");
        let status = header_str
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("status code");
        let content_len = header_str
            .lines()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| val.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "unexpected EOF in body");
            buf.extend_from_slice(&chunk[..n]);
        }
        (status, buf[header_end..header_end + content_len].to_vec())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn cost_guardrails_enforce_ceilings_defaults_and_tenant_quotas() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "mabox-quota-lsm-{}-{stamp}.json",
            std::process::id()
        ));
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let mut config = super::ServerConfig::from_mode(false, None);
        config.max_vcpu = Some(2);
        config.max_memory_mib = Some(512);
        config.max_hard_ttl_ms = Some(60_000);
        config.default_hard_ttl_ms = Some(30_000);
        config.default_autopause_idle_ttl_ms = Some(10_000);
        config.max_sandboxes_per_tenant = Some(1);
        let server = ControlServer::build_with_config(
            state_path,
            Some(lsm_dir.clone()),
            None,
            DatabaseSchema::Lsm,
            false,
            config,
        )
        .expect("lsm quota server");

        // Reject excessive vCPU.
        let too_big_cpu = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-quota",
            "sandbox": "sb-big-cpu",
            "spec": NodeSpec {
                image_ref: "/rootfs.ext4".into(),
                vcpu_count: 4,
                memory_mib: 256,
                disk_size_mib: None,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 1_000,
                policy: SandboxPolicy::default(),
            },
            "idempotency_key": "idem-big-cpu",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server
            .dispatch_async("POST", "/v1/command", None, &too_big_cpu)
            .await;
        assert_eq!(resp.status, 400);

        // First valid create omits autopause so default hard TTL and server default autopause apply.
        let create_1 = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-quota",
            "sandbox": "sb-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 512,
                "renewal_window_ms": 1_000,
            },
            "idempotency_key": "idem-1",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server
            .dispatch_async("POST", "/v1/command", None, &create_1)
            .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(body["sandbox"]["lease"]["hard_deadline_unix_ms"], 31_000);
        assert_eq!(body["sandbox"]["policy"]["autopause"]["enabled"], true);
        assert_eq!(
            body["sandbox"]["policy"]["autopause"]["idle_ttl_ms"],
            10_000
        );

        // Second sandbox for same tenant hits quota = 1.
        let create_2 = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-quota",
            "sandbox": "sb-2",
            "spec": NodeSpec {
                image_ref: "/rootfs.ext4".into(),
                vcpu_count: 1,
                memory_mib: 256,
                disk_size_mib: None,
                hard_ttl_ms: Some(15_000),
                lease_ttl_ms: None,
                renewal_window_ms: 1_000,
                policy: SandboxPolicy::default(),
            },
            "idempotency_key": "idem-2",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server
            .dispatch_async("POST", "/v1/command", None, &create_2)
            .await;
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8_lossy(&resp.body).contains("quota"));

        // Hard-TTL reaper stops sb-1 at t=31_000, freeing the tenant's quota slot!
        server.run_reaper_tick(31_000).await;
        let resp = server
            .dispatch_async("POST", "/v1/command", None, &create_2)
            .await;
        assert_eq!(resp.status, 200);

        drop(server);
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn long_poll_wakes_immediately_on_assign_and_throttles_heartbeats() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "mabox-longpoll-lsm-{}-{stamp}.json",
            std::process::id()
        ));
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let mut config = super::ServerConfig::from_mode(false, None);
        config.heartbeat_write_interval_ms = 60_000;
        let server = Arc::new(
            ControlServer::build_with_config(
                state_path,
                Some(lsm_dir.clone()),
                None,
                DatabaseSchema::Lsm,
                false,
                config,
            )
            .expect("lsm long-poll server"),
        );

        // Initial poll registers node-lp and persists heartbeat.
        let poll_initial = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-lp",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": 10_000,
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_initial)
                .await
                .status,
            200
        );

        // Second poll within throttle window (t=11_000) does NOT rewrite heartbeat timestamp.
        let poll_throttled = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-lp",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": 11_000,
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_throttled)
                .await
                .status,
            200
        );
        let state_resp = server.dispatch_async("GET", "/v1/state", None, &[]).await;
        let state_json: serde_json::Value =
            serde_json::from_slice(&state_resp.body).expect("state json");
        assert_eq!(state_json["nodes"][0]["last_heartbeat_unix_ms"], 10_000);

        // Create sandbox to assign.
        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-lp",
            "sandbox": "sb-lp",
            "spec": NodeSpec {
                image_ref: "/rootfs.ext4".into(),
                vcpu_count: 1,
                memory_mib: 256,
                disk_size_mib: None,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 1_000,
                policy: SandboxPolicy::default(),
            },
            "idempotency_key": "idem-lp-create",
            "now_unix_ms": 11_000,
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create)
                .await
                .status,
            200
        );

        // Start a 5-second long-poll, then assign after 30 ms and verify instant wakeup!
        let poll_server = Arc::clone(&server);
        let started = std::time::Instant::now();
        let poll_task = tokio::spawn(async move {
            let long_poll = serde_json::to_vec(&serde_json::json!({
                "node_id": "node-lp",
                "capacity_cpu": 4,
                "capacity_memory_mib": 4096,
                "now_unix_ms": 12_000,
                "wait_ms": 5_000,
            }))
            .expect("json");
            poll_server
                .dispatch_async("POST", "/v1/node/poll", None, &long_poll)
                .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-lp",
            "sandbox": "sb-lp",
            "node_id": "node-lp",
            "expected_revision": 1,
            "idempotency_key": "idem-lp-assign",
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign)
                .await
                .status,
            200
        );

        let poll_resp = poll_task.await.expect("poll task");
        let elapsed = started.elapsed();
        assert_eq!(poll_resp.status, 200);
        let poll_json: serde_json::Value =
            serde_json::from_slice(&poll_resp.body).expect("poll json");
        assert_eq!(poll_json["commands"].as_array().expect("cmds").len(), 1);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "long-poll should wake immediately on assign, took {elapsed:?}"
        );

        drop(server);
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn profiles_endpoint_and_profile_admission_guardrails_work() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "mabox-profiles-lsm-{}-{stamp}.json",
            std::process::id()
        ));
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let mut config = super::ServerConfig::from_mode(true, Some(PathBuf::from("/rootfs.ext4")));
        config.profiles = super::ProfileCatalog::from_json_overlay(
            r#"[{
                "name": "custom-py",
                "rootfs_ref": "/artifacts/py.ext4",
                "default_vcpu_count": 1,
                "default_memory_mib": 256,
                "max_vcpu_count": 2,
                "max_memory_mib": 512,
                "default_hard_ttl_ms": 120000,
                "track_dirty_pages": false,
                "evict_on_pause": true,
                "prefer_uffd": true
            }]"#,
        )
        .expect("overlay");

        let server = ControlServer::build_with_config(
            state_path,
            Some(lsm_dir.clone()),
            None,
            DatabaseSchema::Lsm,
            false,
            config,
        )
        .expect("profile server");

        // GET /v1/profiles returns built-ins plus custom overlay.
        let list_resp = server
            .dispatch_async("GET", "/v1/profiles", None, &[])
            .await;
        assert_eq!(list_resp.status, 200);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.body).expect("profiles json");
        let profiles = list_json["profiles"].as_array().expect("profiles array");
        assert!(profiles.len() >= 6);
        assert!(profiles.iter().any(|p| p["name"] == "micro-tool"));
        assert!(profiles.iter().any(|p| p["name"] == "custom-py"));

        // Unknown profile is rejected.
        let bad_profile = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-prof",
            "sandbox": "sb-bad",
            "profile": "nonexistent",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "idem-bad-prof",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &bad_profile)
                .await
                .status,
            400
        );

        // micro-tool enforces max_memory_mib=512 ceiling, applies 5-min default hard_ttl,
        // and defaults network egress to Deny.
        let over_mem = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-prof",
            "sandbox": "sb-over",
            "profile": "micro-tool",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 1024,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "idem-over-mem",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &over_mem)
                .await
                .status,
            400
        );

        let micro_ok = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-prof",
            "sandbox": "sb-micro",
            "profile": "micro-tool",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "idem-micro-ok",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        let resp = server
            .dispatch_async("POST", "/v1/command", None, &micro_ok)
            .await;
        assert_eq!(resp.status, 200);
        let created: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(created["sandbox"]["policy"]["profile"], "micro-tool");
        assert_eq!(
            created["sandbox"]["policy"]["network"]["default_egress"],
            "Deny"
        );
        assert_eq!(
            created["sandbox"]["lease"]["hard_deadline_unix_ms"],
            301_000
        );

        // Cloud mode accepts custom-py allowlisted rootfs `/artifacts/py.ext4`
        // (and fills it when image_ref is empty), while still blocking arbitrary paths.
        let custom_ok = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-prof",
            "sandbox": "sb-py",
            "profile": "custom-py",
            "spec": {
                "image_ref": "",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "idem-py-ok",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        let resp = server
            .dispatch_async("POST", "/v1/command", None, &custom_ok)
            .await;
        assert_eq!(resp.status, 200);
        let py_created: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(py_created["sandbox"]["image_ref"], "/artifacts/py.ext4");
        assert_eq!(
            py_created["sandbox"]["lease"]["hard_deadline_unix_ms"],
            121_000
        );

        drop(server);
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn exec_wait_ms_operation_wait_ms_and_ndjson_stream_wake_immediately() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "mabox-wait-stream-lsm-{}-{stamp}.json",
            std::process::id()
        ));
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let server = Arc::new(
            ControlServer::from_configuration_with_schema(
                state_path,
                None,
                DatabaseSchema::Lsm,
                false,
                false,
                None,
            )
            .expect("lsm wait/stream server"),
        );

        // Register node and create sandbox with a secret binding (empty placeholder auto-fills!).
        let poll = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-ws",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll)
                .await
                .status,
            200
        );

        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-ws",
            "sandbox": "sb-ws",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "policy": {
                "secrets": [{
                    "env_name": "OPENAI_API_KEY",
                    "allowed_hosts": ["api.openai.com"],
                    "secret_ref": "gcp://secret/openai"
                }]
            },
            "idempotency_key": "idem-ws-create",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        let create_resp = server
            .dispatch_async("POST", "/v1/command", None, &create)
            .await;
        assert_eq!(create_resp.status, 200);
        let create_json: serde_json::Value =
            serde_json::from_slice(&create_resp.body).expect("create json");
        let placeholder = create_json["sandbox"]["policy"]["secrets"][0]["placeholder"]
            .as_str()
            .expect("auto placeholder");
        assert!(placeholder.starts_with("mabox_secret_"));

        // Assign sandbox, then verify GET /v1/operation/{id}?wait_ms=5000 wakes immediately on /v1/event.
        let assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-ws",
            "sandbox": "sb-ws",
            "node_id": "node-ws",
            "expected_revision": 1,
            "idempotency_key": "idem-ws-assign"
        }))
        .expect("json");
        let assign_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign)
            .await;
        assert_eq!(assign_resp.status, 200);
        let assign_cmd: serde_json::Value =
            serde_json::from_slice(&assign_resp.body).expect("assign json");
        let start_op_id = assign_cmd["operation_id"]
            .as_str()
            .expect("start op id")
            .to_owned();
        let generation = assign_cmd["generation"].as_u64().expect("generation");
        let fence = assign_cmd["fence_token"].as_u64().expect("fence");

        let op_wait_server = Arc::clone(&server);
        let op_wait_path = format!("/v1/operation/{start_op_id}?wait_ms=5000");
        let op_started = std::time::Instant::now();
        let op_wait_task = tokio::spawn(async move {
            op_wait_server
                .dispatch_async("GET", &op_wait_path, None, &[])
                .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let running_event = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-ws",
            "sandbox": "sb-ws",
            "event": {
                "operation_id": start_op_id,
                "sandbox": "sb-ws",
                "generation": generation,
                "fence_token": fence,
                "observed": "Running",
                "checkpoint": null,
                "error": null
            }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &running_event)
                .await
                .status,
            200
        );

        let op_wait_resp = op_wait_task.await.expect("op wait task");
        assert_eq!(op_wait_resp.status, 200);
        assert!(
            op_started.elapsed() < std::time::Duration::from_secs(2),
            "operation wait_ms should wake immediately on /v1/event"
        );
        let op_wait_json: serde_json::Value =
            serde_json::from_slice(&op_wait_resp.body).expect("op wait json");
        assert_eq!(op_wait_json["operation"]["phase"], "Succeeded");

        // 1. Submit exec WITHOUT wait_ms (backwards-compatible shape: no phase/result keys),
        //    then test GET /v1/exec/{id}?wait_ms=5000 AND GET /v1/exec/{id}/stream?wait_ms=5000!
        let exec1_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-ws",
            "sandbox": "sb-ws",
            "expected_revision": 3,
            "idempotency_key": "idem-ws-exec-1",
            "request_id": 101,
            "program": "/bin/sh",
            "args": ["-c", "echo hi"],
            "cwd": "/workspace",
            "env": {"FOO": "BAR"},
            "timeout_ms": 5000
        }))
        .expect("json");
        let exec1_resp = server
            .dispatch_async("POST", "/v1/exec", None, &exec1_body)
            .await;
        assert_eq!(exec1_resp.status, 200);
        let exec1_json: serde_json::Value =
            serde_json::from_slice(&exec1_resp.body).expect("exec1 json");
        assert!(exec1_json.get("phase").is_none());
        assert!(exec1_json.get("result").is_none());
        assert_eq!(exec1_json["request"]["request"]["env"]["FOO"], "BAR");
        assert_eq!(exec1_json["request"]["request"]["timeout_ms"], 5000);
        let exec1_op_id = exec1_json["operation_id"]
            .as_str()
            .expect("exec1 op id")
            .to_owned();

        // Bind real Hyper listener to test wire Content-Type & query-string wait_ms on /stream.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(serve_on_listener(Arc::clone(&server), listener));

        let wait_exec_server = Arc::clone(&server);
        let wait_exec_path = format!("/v1/exec/{exec1_op_id}?wait_ms=5000");
        let exec_wait_started = std::time::Instant::now();
        let wait_exec_task = tokio::spawn(async move {
            wait_exec_server
                .dispatch_async("GET", &wait_exec_path, None, &[])
                .await
        });

        let stream_path = format!("/v1/exec/{exec1_op_id}/stream?wait_ms=5000");
        let stream_task = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let req = format!(
                "GET {stream_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.expect("write");
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.expect("read");
            raw
        });

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let exec1_result_event = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-ws",
            "sandbox": "sb-ws",
            "result": {
                "operation_id": exec1_op_id,
                "sandbox": "sb-ws",
                "generation": generation,
                "fence_token": fence,
                "request_id": 101,
                "stdout": b"hello\n".to_vec(),
                "stderr": b"warn\n".to_vec(),
                "exit_code": 0,
                "error": null
            }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/exec/event", None, &exec1_result_event)
                .await
                .status,
            200
        );

        let wait_exec_resp = wait_exec_task.await.expect("wait exec task");
        assert_eq!(wait_exec_resp.status, 200);
        assert!(
            exec_wait_started.elapsed() < std::time::Duration::from_secs(2),
            "GET /v1/exec/{{id}}?wait_ms must wake immediately on /v1/exec/event"
        );
        let wait_exec_json: serde_json::Value =
            serde_json::from_slice(&wait_exec_resp.body).expect("wait exec json");
        assert_eq!(wait_exec_json["phase"], "Succeeded");
        assert_eq!(wait_exec_json["result"]["exit_code"], 0);

        let raw_stream_http = stream_task.await.expect("stream task");
        let raw_text = String::from_utf8(raw_stream_http.clone()).expect("utf8 http");
        let (headers, _) = raw_text.split_once("\r\n\r\n").expect("http split");
        assert!(headers.starts_with("HTTP/1.1 200"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/x-ndjson"),
            "expected application/x-ndjson header, got: {headers}"
        );
        let (stream_status, decoded_body) =
            crate::http_client::parse_http_response(&raw_stream_http)
                .expect("parse chunked ndjson http response");
        assert_eq!(stream_status, 200);
        let ndjson_body = String::from_utf8(decoded_body).expect("utf8 ndjson body");
        let lines: Vec<serde_json::Value> = ndjson_body
            .lines()
            .map(|line| serde_json::from_str(line).expect("ndjson line"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["kind"], "accepted");
        assert_eq!(lines[0]["operation_id"], exec1_op_id);
        assert_eq!(lines[1]["kind"], "stdout");
        assert_eq!(lines[1]["data"], serde_json::json!(b"hello\n".to_vec()));
        assert_eq!(lines[2]["kind"], "stderr");
        assert_eq!(lines[2]["data"], serde_json::json!(b"warn\n".to_vec()));
        assert_eq!(lines[3]["kind"], "finished");
        assert_eq!(lines[3]["exit_code"], 0);

        // 2. POST /v1/exec with wait_ms=5000 wakes immediately when /v1/exec/event arrives
        //    and returns ExecOperationView with populated phase & result!
        let post_wait_server = Arc::clone(&server);
        let post_started = std::time::Instant::now();
        let post_wait_task = tokio::spawn(async move {
            let body = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-ws",
                "sandbox": "sb-ws",
                "expected_revision": 4,
                "idempotency_key": "idem-ws-exec-2",
                "request_id": 102,
                "program": "/bin/sh",
                "args": ["-c", "exit 7"],
                "cwd": null,
                "wait_ms": 5000
            }))
            .expect("json");
            post_wait_server
                .dispatch_async("POST", "/v1/exec", None, &body)
                .await
        });

        // Poll for the queued exec2 operation_id and report its completion.
        let exec2_op_id = loop {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            let poll_resp = server
                .dispatch_async("POST", "/v1/node/poll", None, &poll)
                .await;
            let poll_json: serde_json::Value =
                serde_json::from_slice(&poll_resp.body).expect("poll json");
            let execs = poll_json["execs"].as_array().expect("execs");
            if let Some(first) = execs.first() {
                break first["request"]["operation_id"]
                    .as_str()
                    .expect("exec2 op id")
                    .to_owned();
            }
        };
        let exec2_event = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-ws",
            "sandbox": "sb-ws",
            "result": {
                "operation_id": exec2_op_id,
                "sandbox": "sb-ws",
                "generation": generation,
                "fence_token": fence,
                "request_id": 102,
                "stdout": [],
                "stderr": b"boom".to_vec(),
                "exit_code": 7,
                "error": "command failed"
            }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/exec/event", None, &exec2_event)
                .await
                .status,
            200
        );

        let post_wait_resp = post_wait_task.await.expect("post wait task");
        assert_eq!(post_wait_resp.status, 200);
        assert!(
            post_started.elapsed() < std::time::Duration::from_secs(2),
            "POST /v1/exec with wait_ms must wake immediately"
        );
        let post_wait_json: serde_json::Value =
            serde_json::from_slice(&post_wait_resp.body).expect("post wait json");
        assert_eq!(post_wait_json["operation_id"], exec2_op_id);
        assert_eq!(post_wait_json["phase"], "Failed");
        assert_eq!(post_wait_json["error"], "command failed");
        assert_eq!(post_wait_json["result"]["error"], "command failed");

        // Error stream emits accepted + stderr + error lines.
        let err_stream = server
            .dispatch_async("GET", &format!("/v1/exec/{exec2_op_id}/stream"), None, &[])
            .await;
        assert_eq!(err_stream.status, 200);
        assert_eq!(err_stream.content_type, "application/x-ndjson");
        let err_lines: Vec<serde_json::Value> = std::str::from_utf8(&err_stream.body)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(err_lines.len(), 3);
        assert_eq!(err_lines[0]["kind"], "accepted");
        assert_eq!(err_lines[1]["kind"], "stderr");
        assert_eq!(err_lines[2]["kind"], "error");
        assert_eq!(err_lines[2]["error"], "command failed");

        server_task.abort();
        drop(server);
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn schedule_auto_assign_defrag_and_metering_work_across_lsm_and_legacy_backends() {
        let now_ms = super::unix_now_ms();
        for schema in [
            DatabaseSchema::Sqlite,
            DatabaseSchema::Lsm,
            DatabaseSchema::Jsonb,
        ] {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos();
            let base = std::env::temp_dir().join(format!("mabox-w6-{schema:?}-{unique}"));
            let mut config = super::ServerConfig::from_mode(false, None);
            config.scheduler_strategy = crate::SchedulerStrategy::MostLoaded;
            let server = ControlServer::build_with_config(
                base.with_extension("json"),
                Some(base.clone()),
                None,
                schema,
                false,
                config,
            )
            .expect("build server");

            // Register two fresh nodes: node-1 and node-2 (8 vCPU, 8192 MiB each).
            for node_id in ["node-1", "node-2"] {
                let hb = serde_json::to_vec(&serde_json::json!({
                    "op": "heartbeat",
                    "node_id": node_id,
                    "capacity_cpu": 8,
                    "capacity_memory_mib": 8192,
                    "now_unix_ms": now_ms
                }))
                .expect("json");
                assert_eq!(
                    server
                        .dispatch_async("POST", "/v1/command", None, &hb)
                        .await
                        .status,
                    200
                );
            }

            // Create and explicitly place sb-seed on node-2 (4 vCPU, 4096 MiB -> 50% util).
            let create_seed = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-pack",
                "sandbox": "sb-seed",
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 4,
                    "memory_mib": 4096,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": "create-seed",
                "now_unix_ms": now_ms
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create_seed)
                    .await
                    .status,
                200
            );
            let assign_seed = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-pack",
                "sandbox": "sb-seed",
                "node_id": "node-2",
                "expected_revision": 1,
                "idempotency_key": "assign-seed"
            }))
            .expect("json");
            let seed_cmd: serde_json::Value = serde_json::from_slice(
                &server
                    .dispatch_async("POST", "/v1/command", None, &assign_seed)
                    .await
                    .body,
            )
            .expect("seed cmd");

            // POST /v1/schedule with default MostLoaded must bin-pack onto active node-2!
            let sched_most = serde_json::to_vec(&serde_json::json!({
                "vcpu_count": 1,
                "memory_mib": 1024
            }))
            .expect("json");
            let sched_most_resp = server
                .dispatch_async("POST", "/v1/schedule", None, &sched_most)
                .await;
            assert_eq!(sched_most_resp.status, 200);
            let sched_most_json: serde_json::Value =
                serde_json::from_slice(&sched_most_resp.body).expect("json");
            assert_eq!(sched_most_json["strategy"], "most_loaded");
            assert_eq!(sched_most_json["node"]["id"], "node-2");

            // POST /v1/schedule overriding strategy="least_loaded" picks empty node-1!
            let sched_least = serde_json::to_vec(&serde_json::json!({
                "vcpu_count": 1,
                "memory_mib": 1024,
                "strategy": "least_loaded"
            }))
            .expect("json");
            let sched_least_json: serde_json::Value = serde_json::from_slice(
                &server
                    .dispatch_async("POST", "/v1/schedule", None, &sched_least)
                    .await
                    .body,
            )
            .expect("json");
            assert_eq!(sched_least_json["strategy"], "least_loaded");
            assert_eq!(sched_least_json["node"]["id"], "node-1");

            // op="assign" with node_id="auto" must pick node-2 under MostLoaded!
            let create_auto = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-pack",
                "sandbox": "sb-auto",
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 1,
                    "memory_mib": 1024,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": "create-auto",
                "now_unix_ms": now_ms
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create_auto)
                    .await
                    .status,
                200
            );
            let assign_auto = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-pack",
                "sandbox": "sb-auto",
                "node_id": "auto",
                "expected_revision": 1,
                "idempotency_key": "assign-auto"
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &assign_auto)
                    .await
                    .status,
                200
            );
            let get_auto: serde_json::Value = serde_json::from_slice(
                &server
                    .dispatch_async(
                        "POST",
                        "/v1/command",
                        None,
                        br#"{"op":"get","tenant":"t-pack","sandbox":"sb-auto"}"#,
                    )
                    .await
                    .body,
            )
            .expect("get auto");
            assert_eq!(get_auto["assigned_node"], "node-2");

            // Oversized sandbox with node_id="auto" returns HTTP 409!
            let create_huge = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-pack",
                "sandbox": "sb-huge",
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 32,
                    "memory_mib": 65_536,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": "create-huge",
                "now_unix_ms": now_ms
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create_huge)
                    .await
                    .status,
                200
            );
            let assign_huge = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-pack",
                "sandbox": "sb-huge",
                "node_id": "auto",
                "expected_revision": 1,
                "idempotency_key": "assign-huge"
            }))
            .expect("json");
            let huge_resp = server
                .dispatch_async("POST", "/v1/command", None, &assign_huge)
                .await;
            assert_eq!(huge_resp.status, 409);

            // Bring sb-seed Running via POST /v1/event WITH telemetry fields!
            let seed_run = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-pack",
                "sandbox": "sb-seed",
                "event": {
                    "operation_id": seed_cmd["operation_id"],
                    "sandbox": "sb-seed",
                    "generation": seed_cmd["generation"],
                    "fence_token": seed_cmd["fence_token"],
                    "observed": "Running",
                    "checkpoint": null,
                    "error": null
                },
                "proxy_egress_bytes": 4096,
                "paused_storage_bytes": 8_388_608
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/event", None, &seed_run)
                    .await
                    .status,
                200
            );

            // Place a sparse sandbox on node-1 and mark it Running so POST /v1/nodes/defrag plans it!
            let create_sparse = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-pack",
                "sandbox": "sb-sparse",
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 1,
                    "memory_mib": 1024,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": "create-sparse",
                "now_unix_ms": now_ms
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create_sparse)
                    .await
                    .status,
                200
            );
            let assign_sparse = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-pack",
                "sandbox": "sb-sparse",
                "node_id": "node-1",
                "expected_revision": 1,
                "idempotency_key": "assign-sparse"
            }))
            .expect("json");
            let sparse_cmd: serde_json::Value = serde_json::from_slice(
                &server
                    .dispatch_async("POST", "/v1/command", None, &assign_sparse)
                    .await
                    .body,
            )
            .expect("sparse cmd");
            let sparse_run = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-pack",
                "sandbox": "sb-sparse",
                "event": {
                    "operation_id": sparse_cmd["operation_id"],
                    "sandbox": "sb-sparse",
                    "generation": sparse_cmd["generation"],
                    "fence_token": sparse_cmd["fence_token"],
                    "observed": "Running",
                    "checkpoint": null,
                    "error": null
                }
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/event", None, &sparse_run)
                    .await
                    .status,
                200
            );

            // POST /v1/nodes/defrag dry_run plans moving sb-sparse from node-1 -> node-2!
            let defrag_dry = server
                .dispatch_async(
                    "POST",
                    "/v1/nodes/defrag",
                    None,
                    br#"{"dry_run":true,"max_source_utilization_pct":35}"#,
                )
                .await;
            assert_eq!(defrag_dry.status, 200);
            let defrag_dry_json: serde_json::Value =
                serde_json::from_slice(&defrag_dry.body).expect("defrag dry json");
            assert_eq!(defrag_dry_json["planned"].as_array().map(Vec::len), Some(1));
            assert_eq!(defrag_dry_json["planned"][0]["sandbox"], "sb-sparse");
            assert_eq!(defrag_dry_json["planned"][0]["source_node"], "node-1");
            assert_eq!(defrag_dry_json["planned"][0]["target_node"], "node-2");
            assert_eq!(
                defrag_dry_json["paused_operations"]
                    .as_array()
                    .map(Vec::len),
                Some(0)
            );

            // POST /v1/nodes/defrag live issues pause operation!
            let defrag_live = server
                .dispatch_async("POST", "/v1/nodes/defrag", None, b"")
                .await;
            assert_eq!(defrag_live.status, 200);
            let defrag_live_json: serde_json::Value =
                serde_json::from_slice(&defrag_live.body).expect("defrag live json");
            let pause_ops = defrag_live_json["paused_operations"]
                .as_array()
                .expect("paused_operations");
            assert_eq!(pause_ops.len(), 1);
            let pause_op_id = pause_ops[0].as_str().expect("pause op id");

            // Complete source-node pause with checkpoint, then trigger Phase-2 defrag restore!
            let sparse_paused = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-pack",
                "sandbox": "sb-sparse",
                "event": {
                    "operation_id": pause_op_id,
                    "sandbox": "sb-sparse",
                    "generation": sparse_cmd["generation"],
                    "fence_token": sparse_cmd["fence_token"],
                    "observed": "Paused",
                    "checkpoint": {
                        "source_sandbox": "sb-sparse",
                        "checkpoint_id": "defrag-g1-node-2"
                    },
                    "error": null
                }
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/event", None, &sparse_paused)
                    .await
                    .status,
                200
            );
            let defrag_phase2 = server
                .dispatch_async("POST", "/v1/nodes/defrag", None, b"{}")
                .await;
            assert_eq!(defrag_phase2.status, 200);
            let defrag_phase2_json: serde_json::Value =
                serde_json::from_slice(&defrag_phase2.body).expect("defrag phase2 json");
            assert_eq!(
                defrag_phase2_json["restored_operations"]
                    .as_array()
                    .map(Vec::len),
                Some(1)
            );
            assert_eq!(
                defrag_phase2_json["drained_nodes"],
                serde_json::json!(["node-1"])
            );

            // Also verify op="restore" with node_id="auto" places a paused checkpointed sandbox!
            let pause_seed = serde_json::to_vec(&serde_json::json!({
                "op": "pause",
                "tenant": "t-pack",
                "sandbox": "sb-seed",
                "expected_revision": 3,
                "idempotency_key": "pause-seed-for-auto-restore",
                "checkpoint_id": "cp-seed"
            }))
            .expect("json");
            let pause_seed_json: serde_json::Value = serde_json::from_slice(
                &server
                    .dispatch_async("POST", "/v1/command", None, &pause_seed)
                    .await
                    .body,
            )
            .expect("pause seed json");
            // Ensure at least a few milliseconds elapse between Running and Paused
            // so metering active_vcpu_seconds is deterministically > 0 even on fast hosts.
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let seed_paused_ev = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-pack",
                "sandbox": "sb-seed",
                "event": {
                    "operation_id": pause_seed_json["operation_id"],
                    "sandbox": "sb-seed",
                    "generation": seed_cmd["generation"],
                    "fence_token": seed_cmd["fence_token"],
                    "observed": "Paused",
                    "checkpoint": {
                        "source_sandbox": "sb-seed",
                        "checkpoint_id": "cp-seed"
                    },
                    "error": null
                }
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/event", None, &seed_paused_ev)
                    .await
                    .status,
                200
            );
            let restore_auto = serde_json::to_vec(&serde_json::json!({
                "op": "restore",
                "tenant": "t-pack",
                "sandbox": "sb-seed",
                "node_id": "auto",
                "expected_revision": 5,
                "idempotency_key": "restore-seed-auto"
            }))
            .expect("json");
            let restore_auto_resp = server
                .dispatch_async("POST", "/v1/command", None, &restore_auto)
                .await;
            assert_eq!(restore_auto_resp.status, 200);
            let restore_auto_cmd: serde_json::Value =
                serde_json::from_slice(&restore_auto_resp.body).expect("restore auto json");
            assert!(
                restore_auto_cmd["generation"].as_u64().unwrap_or(0)
                    > seed_cmd["generation"].as_u64().unwrap_or(0)
            );
            assert!(
                restore_auto_cmd["fence_token"].as_u64().unwrap_or(0)
                    > seed_cmd["fence_token"].as_u64().unwrap_or(0)
            );

            // GET /v1/metering/usage?tenant=t-pack returns telemetry egress + paused storage + active time!
            let query_to = super::unix_now_ms().saturating_add(5_000);
            let metering_resp = server
                .dispatch_async(
                    "GET",
                    &format!(
                        "/v1/metering/usage?tenant=t-pack&from_unix_ms=0&to_unix_ms={query_to}"
                    ),
                    None,
                    &[],
                )
                .await;
            assert_eq!(metering_resp.status, 200);
            let metering_json: serde_json::Value =
                serde_json::from_slice(&metering_resp.body).expect("metering json");
            assert_eq!(metering_json["tenants"].as_array().map(Vec::len), Some(1));
            assert_eq!(metering_json["tenants"][0]["tenant"], "t-pack");
            assert_eq!(metering_json["total_proxy_egress_bytes"], 4096);
            assert_eq!(metering_json["total_paused_storage_bytes"], 8_388_608);
            assert!(
                metering_json["total_active_vcpu_seconds"]
                    .as_f64()
                    .unwrap_or(0.0)
                    > 0.0
            );

            drop(server);
            let _ = std::fs::remove_dir_all(&base);
            let _ = std::fs::remove_file(base.with_extension("json"));
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wave7_queued_assign_auto_claim_rebalance_and_ha_autoscaler_work_across_backends() {
        for schema in [
            DatabaseSchema::Lsm,
            DatabaseSchema::Sqlite,
            DatabaseSchema::Jsonb,
        ] {
            let unique = format!(
                "mabox-w7-test-{}-{}-{schema:?}",
                std::process::id(),
                super::unix_now_ms()
            );
            let base = std::env::temp_dir().join(&unique);
            let mut config = super::ServerConfig::from_mode(false, None);
            config.scheduler_strategy = super::SchedulerStrategy::MostLoaded;
            config.autoscaler = Some(super::EmbeddedAutoscalerConfig {
                enabled: true,
                policy: super::AutoscalerPolicy {
                    min_nodes: 0,
                    max_nodes: 4,
                    node_vcpu: 4,
                    node_memory_mib: 8_192,
                    idle_cooldown_ms: 60_000,
                    ..super::AutoscalerPolicy::default()
                },
                instance_prefix: "mabox-w7".to_owned(),
                lease_holder: "rev-a".to_owned(),
                lease_ttl_ms: 30_000,
                default_dry_run: true,
                driver: None,
            });
            let store_path = if schema == DatabaseSchema::Sqlite {
                base.with_extension("db")
            } else {
                base.clone()
            };
            let server = ControlServer::build_with_config(
                base.with_extension("json"),
                Some(store_path.clone()),
                None,
                schema,
                false,
                config,
            )
            .expect("build server");

            // 1) 0-node create + assign(queue_if_unavailable=true) returns 202 Accepted!
            let create = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-w7",
                "sandbox": "sb-queued",
                "spec": { "image_ref": "/rootfs.ext4", "vcpu_count": 1, "memory_mib": 1024, "renewal_window_ms": 5000 },
                "idempotency_key": "cr-q",
                "now_unix_ms": 1000
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create)
                    .await
                    .status,
                200
            );
            let assign_queued = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-w7",
                "sandbox": "sb-queued",
                "node_id": "auto",
                "expected_revision": 1,
                "idempotency_key": "asgn-q",
                "queue_if_unavailable": true
            }))
            .expect("json");
            let q_resp = server
                .dispatch_async("POST", "/v1/command", None, &assign_queued)
                .await;
            assert_eq!(q_resp.status, 202);
            let q_json: serde_json::Value = serde_json::from_slice(&q_resp.body).expect("q json");
            assert_eq!(q_json["queued"], true);

            // 2) Embedded HA autoscaler sees pending queued sandbox and plans 0->1 scale-up!
            let rec_resp = server
                .dispatch_async(
                    "POST",
                    "/v1/autoscaler/reconcile",
                    None,
                    br#"{"dry_run":true,"now_unix_ms":2000,"holder":"rev-a"}"#,
                )
                .await;
            assert_eq!(rec_resp.status, 200);
            let rec_json: serde_json::Value =
                serde_json::from_slice(&rec_resp.body).expect("rec json");
            assert_eq!(rec_json["skipped_lease_held"], false);
            assert_eq!(rec_json["decision"]["scale_up_count"], 1);

            // 3) First worker polls with 4C/8G physical + 6C/12G mild overcommit sponge ->
            //    immediately auto-claims `sb-queued` in the very same `/v1/node/poll`!
            let now = super::unix_now_ms();
            let poll_seed = serde_json::to_vec(&serde_json::json!({
                "node_id": "seed-1",
                "capacity_cpu": 6,
                "capacity_memory_mib": 12288,
                "physical_cpu": 4,
                "physical_memory_mib": 8192,
                "host_memory_used_pct": 20,
                "preempting": false,
                "now_unix_ms": now,
                "restarted": false
            }))
            .expect("json");
            let poll_resp = server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_seed)
                .await;
            assert_eq!(poll_resp.status, 200);
            let poll_json: serde_json::Value =
                serde_json::from_slice(&poll_resp.body).expect("poll json");
            assert_eq!(poll_json["commands"].as_array().map(Vec::len), Some(1));
            assert_eq!(
                poll_json["commands"][0]["request"]["command"]["sandbox"],
                "sb-queued"
            );

            // 4) POST /v1/nodes/rebalance dry_run returns 200 OK cleanly!
            let rebal_resp = server
                .dispatch_async("POST", "/v1/nodes/rebalance", None, br#"{"dry_run":true}"#)
                .await;
            assert_eq!(rebal_resp.status, 200);

            drop(server);
            let _ = std::fs::remove_dir_all(&base);
            let _ = std::fs::remove_file(base.with_extension("json"));
            let _ = std::fs::remove_file(&store_path);
            let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wave8_pool_isolation_ingress_route_and_preview_url_work_across_lsm_sqlite_and_legacy()
    {
        for schema in [
            DatabaseSchema::Lsm,
            DatabaseSchema::Sqlite,
            DatabaseSchema::Jsonb,
        ] {
            let suffix = format!(
                "mabox-w8-srv-{schema:?}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("time")
                    .as_nanos()
            );
            let base = std::env::temp_dir().join(suffix);
            let mut config = super::ServerConfig::from_mode(false, None);
            config.preview_domain = "mabox.dev".to_owned();
            config.preview_signing_secret = Some("wave8-test-secret".to_owned());
            let store_path = if schema == DatabaseSchema::Sqlite {
                base.with_extension("db")
            } else {
                base.clone()
            };
            let server = ControlServer::build_with_config(
                base.with_extension("json"),
                Some(store_path.clone()),
                None,
                schema,
                false,
                config,
            )
            .expect("build server");

            let now = super::unix_now_ms();
            // Register EU node in hetzner-eu and US node in gcp-us.
            for (node_id, pool, active) in [
                ("eu-node-1", "hetzner-eu", serde_json::json!([])),
                ("us-node-1", "gcp-us", serde_json::json!(["sb-us"])),
            ] {
                let poll = serde_json::to_vec(&serde_json::json!({
                    "node_id": node_id,
                    "pool": pool,
                    "capacity_cpu": 4,
                    "capacity_memory_mib": 8192,
                    "physical_cpu": 4,
                    "physical_memory_mib": 8192,
                    "host_memory_used_pct": 15,
                    "preempting": false,
                    "active_ingress_sandboxes": active,
                    "now_unix_ms": now,
                    "restarted": false
                }))
                .expect("poll json");
                assert_eq!(
                    server
                        .dispatch_async("POST", "/v1/node/poll", None, &poll)
                        .await
                        .status,
                    200
                );
            }

            // Create sandbox pinned to gcp-us pool.
            let create = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-w8",
                "sandbox": "sb-us",
                "pool": "gcp-us",
                "spec": { "image_ref": "/rootfs.ext4", "vcpu_count": 1, "memory_mib": 512, "renewal_window_ms": 5000 },
                "idempotency_key": "cr-w8",
                "now_unix_ms": now
            }))
            .expect("create json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create)
                    .await
                    .status,
                200
            );

            // Explicit cross-pool assignment onto eu-node-1 must be rejected fail-closed!
            let bad_assign = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-w8",
                "sandbox": "sb-us",
                "node_id": "eu-node-1",
                "expected_revision": 1,
                "idempotency_key": "asgn-bad"
            }))
            .expect("bad assign json");
            let bad_resp = server
                .dispatch_async("POST", "/v1/command", None, &bad_assign)
                .await;
            assert_eq!(bad_resp.status, 400);
            let bad_body = String::from_utf8_lossy(&bad_resp.body);
            assert!(
                bad_body.contains("gcp-us") && bad_body.contains("hetzner-eu"),
                "expected cross-pool mismatch message, got: {bad_body}"
            );

            // Auto-assign selects us-node-1 inside gcp-us pool.
            let good_assign = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "t-w8",
                "sandbox": "sb-us",
                "node_id": "auto",
                "expected_revision": 1,
                "idempotency_key": "asgn-good"
            }))
            .expect("good assign json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &good_assign)
                    .await
                    .status,
                200
            );

            // GET /v1/ingress/route/sb-us returns exact routing metadata.
            let route_resp = server
                .dispatch_async("GET", "/v1/ingress/route/sb-us", None, b"")
                .await;
            assert_eq!(route_resp.status, 200);
            let route_json: serde_json::Value =
                serde_json::from_slice(&route_resp.body).expect("route json");
            assert_eq!(route_json["tenant"], "t-w8");
            assert_eq!(route_json["sandbox"], "sb-us");
            assert_eq!(route_json["pool"], "gcp-us");
            assert_eq!(route_json["assigned_node"], "us-node-1");

            // POST /v1/sandboxes/preview-url issues host-isolated signed preview URL.
            let preview_req = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-w8",
                "sandbox": "sb-us",
                "port": 6080,
                "path": "/vnc.html",
                "ttl_secs": 300
            }))
            .expect("preview req");
            let preview_resp = server
                .dispatch_async("POST", "/v1/sandboxes/preview-url", None, &preview_req)
                .await;
            assert_eq!(preview_resp.status, 200);
            let preview_json: serde_json::Value =
                serde_json::from_slice(&preview_resp.body).expect("preview json");
            assert_eq!(preview_json["host"], "6080-sb-us.gcp-us.mabox.dev");
            assert_eq!(preview_json["pool"], "gcp-us");
            let token = preview_json["token"].as_str().expect("signed token");
            assert!(token.starts_with("v1."));
            assert!(
                preview_json["url"]
                    .as_str()
                    .expect("url")
                    .starts_with("https://6080-sb-us.gcp-us.mabox.dev/vnc.html?mabox_token=v1.")
            );

            // Wave 9: dynamic Edge registration, pool-scoped discovery on /v1/node/poll,
            // scoped agent-token minting, and graceful edge deregister.
            let edge_us_hb = serde_json::to_vec(&serde_json::json!({
                "edge_id": "edge-us-1",
                "pool": "gcp-us",
                "tunnel_addr": "10.0.1.10:9443",
                "public_addr": "https://edge-us-1.mabox.dev",
                "connected_workers": 2,
                "now_unix_ms": 100_000
            }))
            .expect("edge us hb");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/edge/heartbeat", None, &edge_us_hb)
                    .await
                    .status,
                200
            );
            let edge_eu_hb = serde_json::to_vec(&serde_json::json!({
                "edge_id": "edge-eu-1",
                "pool": "hetzner-eu",
                "tunnel_addr": "10.9.1.10:9443",
                "public_addr": "https://edge-eu-1.mabox.dev",
                "connected_workers": 1,
                "now_unix_ms": 100_000
            }))
            .expect("edge eu hb");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/edge/heartbeat", None, &edge_eu_hb)
                    .await
                    .status,
                200
            );

            let edges_us_resp = server
                .dispatch_async("GET", "/v1/edges?pool=gcp-us&now_unix_ms=105000", None, b"")
                .await;
            assert_eq!(edges_us_resp.status, 200);
            let edges_us_json: serde_json::Value =
                serde_json::from_slice(&edges_us_resp.body).expect("edges json");
            assert_eq!(edges_us_json["edges"].as_array().expect("arr").len(), 1);
            assert_eq!(edges_us_json["edges"][0]["tunnel_addr"], "10.0.1.10:9443");

            let poll_us = serde_json::to_vec(&serde_json::json!({
                "node_id": "us-node-1",
                "pool": "gcp-us",
                "capacity_cpu": 8,
                "capacity_memory_mib": 8192,
                "now_unix_ms": 105_000,
                "restarted": false
            }))
            .expect("poll us");
            let poll_us_resp = server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_us)
                .await;
            assert_eq!(poll_us_resp.status, 200);
            let poll_us_json: serde_json::Value =
                serde_json::from_slice(&poll_us_resp.body).expect("poll json");
            assert_eq!(
                poll_us_json["edge_tunnel_addrs"],
                serde_json::json!(["10.0.1.10:9443"])
            );

            let agent_tok_req = serde_json::to_vec(&serde_json::json!({
                "tenant": "t-w8",
                "sandbox": "sb-us",
                "ttl_secs": 120
            }))
            .expect("agent tok req");
            let agent_tok_resp = server
                .dispatch_async("POST", "/v1/sandboxes/agent-token", None, &agent_tok_req)
                .await;
            assert_eq!(agent_tok_resp.status, 200);
            let agent_tok_json: serde_json::Value =
                serde_json::from_slice(&agent_tok_resp.body).expect("agent tok json");
            assert_eq!(agent_tok_json["scope"], "agent");
            assert_eq!(agent_tok_json["pool"], "gcp-us");
            assert!(
                agent_tok_json["token"]
                    .as_str()
                    .expect("agent token")
                    .starts_with("v1.")
            );

            let del_resp = server
                .dispatch_async("DELETE", "/v1/edge/edge-us-1", None, b"")
                .await;
            assert_eq!(del_resp.status, 200);
            let poll_after_del = server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_us)
                .await;
            let poll_after_json: serde_json::Value =
                serde_json::from_slice(&poll_after_del.body).expect("poll after del");
            assert_eq!(poll_after_json["edge_tunnel_addrs"], serde_json::json!([]));

            drop(server);
            let _ = std::fs::remove_dir_all(&base);
            let _ = std::fs::remove_file(base.with_extension("json"));
            let _ = std::fs::remove_file(&store_path);
            let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn restart_poll_reconciles_before_claiming_pending_and_persists_recent_activity() {
        let base = std::env::temp_dir().join(format!(
            "mabox-http-restart-activity-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let store_path = base.with_extension("db");
        let config = super::ServerConfig::from_mode(false, None);
        let server = ControlServer::build_with_config(
            base.with_extension("json"),
            Some(store_path.clone()),
            None,
            DatabaseSchema::Sqlite,
            false,
            config,
        )
        .expect("build server");

        let now = super::unix_now_ms();
        // Create and queue a pending sandbox before any worker is online.
        let create_body = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "t-rst",
                "sandbox": "sb-rst",
                "spec": { "image_ref": "/rootfs.ext4", "vcpu_count": 1, "memory_mib": 256, "renewal_window_ms": 5000 },
                "idempotency_key": "rst-c1",
                "now_unix_ms": now
            }))
            .expect("create body");
        let created = server
            .dispatch_async("POST", "/v1/command", None, &create_body)
            .await;
        assert_eq!(created.status, 200);
        let assign_queued = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-rst",
            "sandbox": "sb-rst",
            "node_id": "auto",
            "expected_revision": 1,
            "idempotency_key": "rst-q1",
            "queue_if_unavailable": true
        }))
        .expect("assign queued");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign_queued)
                .await
                .status,
            202
        );

        // Worker polls with `restarted: true`: must reconcile first, THEN claim `sb-rst`
        // so the freshly claimed sandbox stays Creating and is returned in `commands`.
        let poll_restart = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-rst-1",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": now + 1_000,
            "restarted": true
        }))
        .expect("poll restart");
        let poll_resp = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_restart)
            .await;
        assert_eq!(poll_resp.status, 200);
        let poll_json: serde_json::Value =
            serde_json::from_slice(&poll_resp.body).expect("poll json");
        let cmds = poll_json["commands"].as_array().expect("commands");
        assert_eq!(
            cmds.len(),
            1,
            "newly claimed pending sandbox must survive restarted=true poll"
        );
        assert_eq!(cmds[0]["request"]["command"]["sandbox"], "sb-rst");

        // Mark `sb-rst` Running.
        let event_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-rst",
            "sandbox": "sb-rst",
            "event": {
                "operation_id": cmds[0]["request"]["command"]["operation_id"],
                "sandbox": "sb-rst",
                "generation": cmds[0]["request"]["command"]["generation"],
                "fence_token": cmds[0]["request"]["command"]["fence_token"],
                "observed": "Running",
                "checkpoint": null,
                "error": null
            }
        }))
        .expect("event body");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &event_body)
                .await
                .status,
            200
        );

        // Two consecutive polls with identical metrics except `recent_activity_sandboxes`
        // within the heartbeat throttle window MUST both persist activity updates.
        for ts in [now + 3_000, now + 4_000] {
            let hb = serde_json::to_vec(&serde_json::json!({
                "node_id": "node-rst-1",
                "capacity_cpu": 4,
                "capacity_memory_mib": 4096,
                "now_unix_ms": ts,
                "restarted": false,
                "recent_activity_sandboxes": ["sb-rst"]
            }))
            .expect("hb");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/node/poll", None, &hb)
                    .await
                    .status,
                200
            );
        }
        let state_resp = server.dispatch_async("GET", "/v1/state", None, b"").await;
        assert_eq!(state_resp.status, 200);
        let state_json: serde_json::Value =
            serde_json::from_slice(&state_resp.body).expect("state json");
        let sb = state_json["sandboxes"]
            .as_array()
            .expect("sandboxes")
            .iter()
            .find(|s| s["sandbox"] == "sb-rst")
            .expect("sb-rst");
        assert_eq!(
            sb["last_activity_unix_ms"].as_u64(),
            Some(now + 4_000),
            "consecutive recent_activity_sandboxes polls must not be throttled away"
        );

        drop(server);
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_file(base.with_extension("json"));
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn template_http_lifecycle_cloud_only_isolation_and_fork_policy_override() {
        let base = std::env::temp_dir().join(format!(
            "mabox-template-http-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let store_path = base.with_extension("db");
        let mut config = super::ServerConfig::from_mode(true, Some(PathBuf::from("/rootfs.ext4")));
        config.require_api_token = false;
        config.require_node_registration_token = false;
        let server = ControlServer::build_with_config(
            base.with_extension("json"),
            Some(store_path.clone()),
            None,
            DatabaseSchema::Sqlite,
            false,
            config,
        )
        .expect("build cloud_only sqlite control server");

        // 1. Plaintext registry credentials must fail closed with 400.
        let bad_auth = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "bad-tmpl",
            "spec": {
                "base_image": "ghcr.io/acme/private:v1",
                "registry_auth_ref": "user:plaintext-password"
            }
        }))
        .expect("bad auth");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &bad_auth)
                .await
                .status,
            400
        );

        // 2. Queue a valid OCI template build with build-only egress hosts.
        let create_tmpl = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "py-ds",
            "alias": "python-ds",
            "spec": {
                "base_image": "python:3.12-slim",
                "build_network_allowed_hosts": ["pypi.org", "files.pythonhosted.org"],
                "registry_auth_ref": "env://GHCR_AUTH",
                "pool": "gcp-us",
                "steps": [
                    { "kind": "run", "cmd": "pip install numpy" },
                    { "kind": "workdir", "path": "/workspace" }
                ]
            }
        }))
        .expect("create tmpl");
        let post_resp = server
            .dispatch_async("POST", "/v1/templates", None, &create_tmpl)
            .await;
        assert_eq!(post_resp.status, 202);
        let post_json: serde_json::Value =
            serde_json::from_slice(&post_resp.body).expect("post json");
        assert_eq!(post_json["status"], "pending");

        // 3. Worker in gcp-us polls and atomically claims the template build.
        let poll_req = serde_json::to_vec(&serde_json::json!({
            "node_id": "builder-us-1",
            "pool": "gcp-us",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16384,
            "now_unix_ms": 50_000,
            "restarted": false
        }))
        .expect("poll req");
        let poll_resp = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_req)
            .await;
        assert_eq!(poll_resp.status, 200);
        let poll_json: serde_json::Value =
            serde_json::from_slice(&poll_resp.body).expect("poll json");
        let builds = poll_json["template_builds"]
            .as_array()
            .expect("template_builds");
        assert_eq!(builds.len(), 1);
        assert_eq!(builds[0]["template_id"], "py-ds");

        // Second poll sees no duplicate claim.
        let poll_resp_2 = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_req)
            .await;
        let poll_json_2: serde_json::Value =
            serde_json::from_slice(&poll_resp_2.body).expect("poll2");
        assert!(poll_json_2.get("template_builds").is_none());

        // 4. Worker posts Ready completion event with CAS rootfs digest & Golden Snapshot.
        let digest = "c".repeat(64);
        let event_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "py-ds",
            "version": 1,
            "node_id": "builder-us-1",
            "status": "ready",
            "resolved_oci_digest": "sha256:deadbeef",
            "rootfs_digest": digest,
            "golden_snapshot": {
                "source_sandbox": "tmpl-build-py-ds",
                "checkpoint_id": "tmpl-py-ds-v1"
            },
            "init_path": "/sbin/mabox-init",
            "oci_metadata": {
                "env": { "PYTHONUNBUFFERED": "1" },
                "working_dir": "/workspace"
            },
            "logs": ["ext4 packed", "snapshot ready"],
            "at_unix_ms": 55_000
        }))
        .expect("event req");
        let event_resp = server
            .dispatch_async("POST", "/v1/templates/event", None, &event_req)
            .await;
        assert_eq!(event_resp.status, 200);

        // 5. Creating a sandbox from the template alias succeeds in cloud_only mode,
        // resolves cas://<digest> + template_snapshot, and keeps runtime policy air-gapped.
        let create_sb = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-from-py-ds",
            "template": "python-ds",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 512,
                "renewal_window_ms": 30000
            },
            "policy": {
                "network": {
                    "default_ingress": "Deny",
                    "default_egress": "Deny",
                    "allowed_hosts": []
                }
            },
            "idempotency_key": "create-sb-tmpl-1",
            "now_unix_ms": 56_000
        }))
        .expect("create sb");
        let create_sb_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_sb)
            .await;
        assert_eq!(create_sb_resp.status, 200);
        let created_json: serde_json::Value =
            serde_json::from_slice(&create_sb_resp.body).expect("created");
        assert_eq!(
            created_json["sandbox"]["image_ref"],
            format!("cas://{digest}")
        );
        assert_eq!(created_json["sandbox"]["policy"]["template"], "py-ds");
        assert_eq!(
            created_json["sandbox"]["policy"]["template_init_path"],
            "/sbin/mabox-init"
        );
        assert_eq!(
            created_json["sandbox"]["policy"]["template_workdir"],
            "/workspace"
        );
        assert_eq!(
            created_json["sandbox"]["policy"]["template_env"]["PYTHONUNBUFFERED"],
            "1"
        );
        assert_eq!(
            created_json["sandbox"]["policy"]["template_snapshot"]["checkpoint_id"],
            "tmpl-py-ds-v1"
        );
        // Critical security invariant: build_network_allowed_hosts MUST NOT leak into runtime policy!
        assert_eq!(
            created_json["sandbox"]["policy"]["network"]["default_egress"],
            "Deny"
        );
        assert!(
            created_json["sandbox"]["policy"]["network"]
                .get("allowed_hosts")
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        );

        // 6. Assign, run, pause, and fork with a decoupled policy_override.
        let assign_req = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "acme",
            "sandbox": "sb-from-py-ds",
            "node_id": "builder-us-1",
            "expected_revision": 1,
            "idempotency_key": "assign-sb-tmpl-1"
        }))
        .expect("assign");
        let assign_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_req)
            .await;
        assert_eq!(assign_resp.status, 200);
        let assign_json: serde_json::Value =
            serde_json::from_slice(&assign_resp.body).expect("assign json");
        let assign_op = assign_json["operation_id"].as_str().expect("op id");
        let fence = assign_json["fence_token"]
            .as_u64()
            .or_else(|| assign_json["command"]["fence_token"].as_u64())
            .expect("fence");

        let run_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": "sb-from-py-ds",
            "event": {
                "operation_id": assign_op,
                "sandbox": "sb-from-py-ds",
                "observed": "Running",
                "generation": 1,
                "fence_token": fence
            }
        }))
        .expect("run ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &run_ev)
                .await
                .status,
            200
        );

        let pause_req = serde_json::to_vec(&serde_json::json!({
            "op": "pause",
            "tenant": "acme",
            "sandbox": "sb-from-py-ds",
            "expected_revision": 3,
            "idempotency_key": "pause-sb-tmpl-1",
            "checkpoint_id": "cp-parent-1"
        }))
        .expect("pause");
        let pause_resp = server
            .dispatch_async("POST", "/v1/command", None, &pause_req)
            .await;
        assert_eq!(pause_resp.status, 200);
        let pause_json: serde_json::Value =
            serde_json::from_slice(&pause_resp.body).expect("pause json");
        let pause_op = pause_json["operation_id"].as_str().expect("pause op");

        let paused_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": "sb-from-py-ds",
            "event": {
                "operation_id": pause_op,
                "sandbox": "sb-from-py-ds",
                "observed": "Paused",
                "generation": 1,
                "fence_token": fence,
                "checkpoint": {
                    "source_sandbox": "sb-from-py-ds",
                    "checkpoint_id": "cp-parent-1"
                }
            }
        }))
        .expect("paused ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &paused_ev)
                .await
                .status,
            200
        );

        let fork_req = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "acme",
            "source_sandbox": "sb-from-py-ds",
            "child_tenant": "acme",
            "child_sandbox": "sb-fork-custom-policy",
            "idempotency_key": "fork-override-1",
            "now_unix_ms": 60_000,
            "policy_override": {
                "network": {
                    "default_ingress": "Deny",
                    "default_egress": "Deny",
                    "allowed_hosts": ["api.openai.com"]
                }
            }
        }))
        .expect("fork req");
        let fork_resp = server
            .dispatch_async("POST", "/v1/command", None, &fork_req)
            .await;
        assert_eq!(fork_resp.status, 200);
        let fork_json: serde_json::Value =
            serde_json::from_slice(&fork_resp.body).expect("fork json");
        assert_eq!(
            fork_json["sandbox"]["policy"]["network"]["allowed_hosts"],
            serde_json::json!(["api.openai.com"])
        );

        // 7. Delete template cleanly.
        let del_resp = server
            .dispatch_async("DELETE", "/v1/templates/py-ds?tenant=acme", None, b"")
            .await;
        assert_eq!(del_resp.status, 200);
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/templates/py-ds?tenant=acme", None, b"")
                .await
                .status,
            404
        );

        drop(server);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_snapshot_management_list_historical_rollback_pin_conflict_and_gc_delete() {
        let base = std::env::temp_dir().join(format!(
            "mabox-snapshot-http-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let store_path = base.with_extension("db");
        let repo = Arc::new(crate::SqliteStore::open(&store_path).expect("open sqlite"));
        let server = Arc::new(ControlServer::from_repository(repo).expect("build server"));

        // 1. Register node-1.
        let poll_reg = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-1",
            "capacity_cpu": 8,
            "capacity_memory_mib": 8192,
            "now_unix_ms": 100_000
        }))
        .expect("poll");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_reg)
                .await
                .status,
            200
        );

        // 2. Create, assign, start, pause cp-1, resume, pause cp-2.
        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-snap",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 10_000
            },
            "idempotency_key": "snap-create-1",
            "now_unix_ms": 100_100
        }))
        .expect("create");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create_body)
                .await
                .status,
            200
        );
        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "acme",
            "sandbox": "sb-snap",
            "node_id": "node-1",
            "expected_revision": 1,
            "idempotency_key": "snap-assign-1"
        }))
        .expect("assign");
        let assign_json: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &assign_body)
                .await
                .body,
        )
        .expect("assign json");
        let assign_op = assign_json["operation_id"].as_str().expect("op");
        let fence = assign_json["fence_token"]
            .as_u64()
            .or_else(|| assign_json["command"]["fence_token"].as_u64())
            .expect("fence");

        let run_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": "sb-snap",
            "event": {
                "operation_id": assign_op,
                "sandbox": "sb-snap",
                "observed": "Running",
                "generation": 1,
                "fence_token": fence
            }
        }))
        .expect("run ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &run_ev)
                .await
                .status,
            200
        );

        // Pause cp-1 (with paused_storage_bytes = 8192).
        let p1_req = serde_json::to_vec(&serde_json::json!({
            "op": "pause",
            "tenant": "acme",
            "sandbox": "sb-snap",
            "expected_revision": 3,
            "idempotency_key": "snap-p1",
            "checkpoint_id": "cp-1"
        }))
        .expect("p1");
        let p1_json: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &p1_req)
                .await
                .body,
        )
        .expect("p1 json");
        let p1_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": "sb-snap",
            "paused_storage_bytes": 8192,
            "event": {
                "operation_id": p1_json["operation_id"].as_str().expect("p1 op"),
                "sandbox": "sb-snap",
                "observed": "Paused",
                "generation": 1,
                "fence_token": fence,
                "checkpoint": { "source_sandbox": "sb-snap", "checkpoint_id": "cp-1" }
            }
        }))
        .expect("p1 ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &p1_ev)
                .await
                .status,
            200
        );

        // Resume & pause cp-2 (with paused_storage_bytes = 16384).
        let res_req = serde_json::to_vec(&serde_json::json!({
            "op": "resume",
            "tenant": "acme",
            "sandbox": "sb-snap",
            "expected_revision": 5,
            "idempotency_key": "snap-res1"
        }))
        .expect("res");
        let res_json: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &res_req)
                .await
                .body,
        )
        .expect("res json");
        let res_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": "sb-snap",
            "event": {
                "operation_id": res_json["operation_id"].as_str().expect("res op"),
                "sandbox": "sb-snap",
                "observed": "Running",
                "generation": 1,
                "fence_token": fence,
                "checkpoint": { "source_sandbox": "sb-snap", "checkpoint_id": "cp-1" }
            }
        }))
        .expect("res ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &res_ev)
                .await
                .status,
            200
        );

        let p2_req = serde_json::to_vec(&serde_json::json!({
            "op": "pause",
            "tenant": "acme",
            "sandbox": "sb-snap",
            "expected_revision": 7,
            "idempotency_key": "snap-p2",
            "checkpoint_id": "cp-2"
        }))
        .expect("p2");
        let p2_json: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &p2_req)
                .await
                .body,
        )
        .expect("p2 json");
        let p2_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": "sb-snap",
            "paused_storage_bytes": 16384,
            "event": {
                "operation_id": p2_json["operation_id"].as_str().expect("p2 op"),
                "sandbox": "sb-snap",
                "observed": "Paused",
                "generation": 1,
                "fence_token": fence,
                "checkpoint": { "source_sandbox": "sb-snap", "checkpoint_id": "cp-2" }
            }
        }))
        .expect("p2 ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &p2_ev)
                .await
                .status,
            200
        );

        // 3. List checkpoints (sandbox-scoped & tenant-wide) and inspect cp-1.
        let list_resp = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes/sb-snap/checkpoints?tenant=acme",
                None,
                b"",
            )
            .await;
        assert_eq!(list_resp.status, 200);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.body).expect("list json");
        assert_eq!(list_json["checkpoints"].as_array().expect("arr").len(), 2);

        let get_cp1 = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes/sb-snap/checkpoints/cp-1?tenant=acme",
                None,
                b"",
            )
            .await;
        assert_eq!(get_cp1.status, 200);
        let cp1_json: serde_json::Value = serde_json::from_slice(&get_cp1.body).expect("cp1 json");
        assert_eq!(cp1_json["storage_bytes"], 8192);

        // 4. Pin conflict: cp-2 is pinned by active sandbox sb-snap -> 409 Conflict!
        let del_pinned = server
            .dispatch_async(
                "DELETE",
                "/v1/sandboxes/sb-snap/checkpoints/cp-2?tenant=acme",
                None,
                b"",
            )
            .await;
        assert_eq!(del_pinned.status, 409);

        // Register template pinning cp-1 as golden_snapshot -> DELETE cp-1 returns 409 too!
        let tmpl_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "pin-cp1",
            "build": false,
            "rootfs_digest": "c".repeat(64),
            "golden_snapshot": { "source_sandbox": "sb-snap", "checkpoint_id": "cp-1" },
            "spec": { "base_image": "alpine:3.20" }
        }))
        .expect("tmpl");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &tmpl_body)
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async(
                    "DELETE",
                    "/v1/sandboxes/sb-snap/checkpoints/cp-1?tenant=acme",
                    None,
                    b"",
                )
                .await
                .status,
            409
        );
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/templates/pin-cp1?tenant=acme", None, b"")
                .await
                .status,
            200
        );

        // 5. Historical fork targeting cp-1 + historical restore rolling sb-snap back to cp-1.
        let fork_cp1 = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "acme",
            "source_sandbox": "sb-snap",
            "child_tenant": "acme",
            "child_sandbox": "sb-fork-cp1",
            "checkpoint_id": "cp-1",
            "idempotency_key": "snap-fork-cp1",
            "now_unix_ms": 100_500
        }))
        .expect("fork cp1");
        let fork_resp = server
            .dispatch_async("POST", "/v1/command", None, &fork_cp1)
            .await;
        assert_eq!(fork_resp.status, 200);
        let fork_json: serde_json::Value =
            serde_json::from_slice(&fork_resp.body).expect("fork json");
        assert_eq!(fork_json["sandbox"]["checkpoint"]["checkpoint_id"], "cp-1");

        let restore_cp1 = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "acme",
            "sandbox": "sb-snap",
            "node_id": "node-1",
            "checkpoint_id": "cp-1",
            "expected_revision": 9,
            "idempotency_key": "snap-restore-cp1"
        }))
        .expect("restore cp1");
        let restore_resp = server
            .dispatch_async("POST", "/v1/command", None, &restore_cp1)
            .await;
        assert_eq!(restore_resp.status, 200);
        let restore_json: serde_json::Value =
            serde_json::from_slice(&restore_resp.body).expect("restore json");
        assert_eq!(
            restore_json["kind"]["Restore"]["checkpoint"]["checkpoint_id"],
            "cp-1"
        );

        // 6. Now cp-2 is unpinned -> DELETE returns 202, poll delivers checkpoint_deletes,
        // and POST /v1/checkpoints/event finalizes deletion and wakes ?wait_ms= waiters!
        let del_cp2 = server
            .dispatch_async(
                "DELETE",
                "/v1/sandboxes/sb-snap/checkpoints/cp-2?tenant=acme",
                None,
                b"",
            )
            .await;
        assert_eq!(del_cp2.status, 202);
        let del_cp2_json: serde_json::Value =
            serde_json::from_slice(&del_cp2.body).expect("del cp2 json");
        assert_eq!(del_cp2_json["deleted"], false);
        assert_eq!(del_cp2_json["status"], "deleting");

        // Poll delivers checkpoint_deletes.
        let poll_after = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_reg)
            .await;
        assert_eq!(poll_after.status, 200);
        let poll_json: serde_json::Value =
            serde_json::from_slice(&poll_after.body).expect("poll json");
        assert_eq!(poll_json["checkpoint_deletes"][0]["checkpoint_id"], "cp-2");

        // Test ?wait_ms= wakeup on GET while worker posts /v1/checkpoints/event.
        let server_bg = Arc::clone(&server);
        let waiter = tokio::spawn(async move {
            server_bg
                .dispatch_async(
                    "GET",
                    "/v1/sandboxes/sb-snap/checkpoints/cp-2?tenant=acme&wait_ms=3000",
                    None,
                    b"",
                )
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let del_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "source_sandbox": "sb-snap",
            "checkpoint_id": "cp-2",
            "node_id": "node-1",
            "deleted": true,
            "gc_deleted_blobs": 4,
            "at_unix_ms": 100_900
        }))
        .expect("del ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/checkpoints/event", None, &del_ev)
                .await
                .status,
            200
        );
        let wait_resp = waiter.await.expect("waiter join");
        assert_eq!(wait_resp.status, 200);
        let wait_json: serde_json::Value =
            serde_json::from_slice(&wait_resp.body).expect("wait json");
        assert_eq!(wait_json["deleted"], true);

        // Subsequent GET returns 404.
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/sandboxes/sb-snap/checkpoints/cp-2?tenant=acme",
                    None,
                    b"",
                )
                .await
                .status,
            404
        );

        drop(server);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn sandbox_disk_sizing_and_tenant_disk_quota() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let store_path = std::env::temp_dir().join(format!(
            "mabox-disk-quota-http-{}-{stamp}.db",
            std::process::id()
        ));
        let mut config = super::ServerConfig::from_mode(false, None);
        config.default_disk_size_mib = Some(512);
        config.max_disk_size_mib = Some(2048);
        config.max_tenant_disk_mib = Some(1536);
        let server = Arc::new(
            ControlServer::build_with_config(
                store_path.clone(),
                None,
                None,
                DatabaseSchema::Sqlite,
                false,
                config,
            )
            .expect("sqlite server"),
        );

        // 1. Sandbox exceeding max_disk_size_mib (2048 MiB) -> 400.
        let over_ceiling = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-huge",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "disk_size_mib": 4096,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "disk-sb-huge",
            "now_unix_ms": 200_050
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &over_ceiling)
                .await
                .status,
            400
        );

        // 2. Sandbox requesting 1024 MiB disk succeeds within 1536 MiB tenant quota.
        let create_sb1 = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-disk-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "disk_size_mib": 1024,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "disk-sb1-create",
            "now_unix_ms": 200_100
        }))
        .expect("json");
        let sb1_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_sb1)
            .await;
        assert_eq!(sb1_resp.status, 200);
        let sb1_json: serde_json::Value = serde_json::from_slice(&sb1_resp.body).expect("sb1");
        assert_eq!(sb1_json["sandbox"]["policy"]["disk_size_mib"], 1024);

        // 3. Second sandbox using default 512 MiB fits exactly (1024 + 512 == 1536),
        //    third sandbox exceeds 1536 MiB quota -> 400!
        let create_sb2 = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-disk-2",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "disk-sb2-create",
            "now_unix_ms": 200_120
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create_sb2)
                .await
                .status,
            200
        );

        let create_quota_fail = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-quota-fail",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "disk-quota-fail",
            "now_unix_ms": 200_150
        }))
        .expect("json");
        let quota_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_quota_fail)
            .await;
        assert_eq!(quota_resp.status, 400);
        assert!(String::from_utf8_lossy(&quota_resp.body).contains("disk quota exceeded"));

        drop(server);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test]
    async fn control_server_version_and_two_phase_drain_wakes_long_poll_and_flips_readyz() {
        let store_path = std::env::temp_dir().join(format!(
            "mabox-control-drain-phase1-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&store_path);
        let server = Arc::new(ControlServer::open_local_sqlite(&store_path).expect("open sqlite"));

        let v_resp = server.dispatch_async("GET", "/v1/version", None, b"").await;
        assert_eq!(v_resp.status, 200);
        let v_json: serde_json::Value = serde_json::from_slice(&v_resp.body).expect("version json");
        assert_eq!(
            v_json["schema_version"],
            serde_json::json!(crate::migrations::CURRENT_SCHEMA_VERSION)
        );
        assert_eq!(v_json["draining"], false);

        assert_eq!(
            server
                .dispatch_async("GET", "/readyz", None, b"")
                .await
                .status,
            200
        );

        // Start a 5-second worker long-poll; begin_drain must wake it almost immediately.
        let poll_server = Arc::clone(&server);
        let poll_started = std::time::Instant::now();
        let poll_task = tokio::spawn(async move {
            let body = serde_json::to_vec(&serde_json::json!({
                "node_id": "drain-node-1",
                "capacity_cpu": 4,
                "capacity_memory_mib": 4096,
                "now_unix_ms": 1_000,
                "restarted": false,
                "wait_ms": 5_000
            }))
            .expect("poll body");
            poll_server
                .dispatch_async("POST", "/v1/node/poll", None, &body)
                .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        server.begin_drain();

        let poll_resp = poll_task.await.expect("poll task");
        assert_eq!(poll_resp.status, 200);
        assert!(
            poll_started.elapsed() < std::time::Duration::from_secs(2),
            "long-poll should wake immediately upon begin_drain"
        );

        // /healthz stays 200 while /readyz flips to 503 Draining.
        assert_eq!(
            server
                .dispatch_async("GET", "/healthz", None, b"")
                .await
                .status,
            200
        );
        let ready_drain = server.dispatch_async("GET", "/readyz", None, b"").await;
        assert_eq!(ready_drain.status, 503);
        let ready_json: serde_json::Value =
            serde_json::from_slice(&ready_drain.body).expect("ready json");
        assert_eq!(ready_json["draining"], true);

        drop(server);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn multi_tenant_api_keys_jwt_rbac_and_strict_tenant_scoping() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let store_path =
            std::env::temp_dir().join(format!("mabox-auth-rbac-{}-{stamp}.db", std::process::id()));
        let mut server = ControlServer::open_local_sqlite(&store_path).expect("sqlite server");
        server.config.require_api_token = true;
        server.config.api_token = Some("root-admin-secret".to_owned());
        server.config.jwt = Some(crate::JwtConfig {
            secret: "jwt-hmac-secret-0123456789".to_owned(),
            issuer: Some("mabox-idp".to_owned()),
            audience: Some("mabox-api".to_owned()),
        });

        let admin_auth = Some("Bearer root-admin-secret");

        // 1. Unauthenticated access rejected on protected routes, /healthz stays open.
        assert_eq!(
            server
                .dispatch_async("GET", "/healthz", None, b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas", None, b"")
                .await
                .status,
            401
        );

        // 2. Admin mints tenant, builder, read_only keys for acme + tenant key for beta.
        let create_key = |id: &str, tenant: &str, role: &str| {
            serde_json::to_vec(&serde_json::json!({
                "key_id": id,
                "tenant": tenant,
                "role": role,
                "description": format!("{tenant}-{role}")
            }))
            .expect("json")
        };
        let acme_tenant_resp = server
            .dispatch_async(
                "POST",
                "/v1/keys",
                admin_auth,
                &create_key("acme-t", "acme", "tenant"),
            )
            .await;
        assert_eq!(acme_tenant_resp.status, 201);
        let acme_tenant_json: serde_json::Value =
            serde_json::from_slice(&acme_tenant_resp.body).expect("json");
        let acme_tenant_tok = format!(
            "Bearer {}",
            acme_tenant_json["plaintext_token"].as_str().expect("token")
        );
        assert!(acme_tenant_tok.starts_with("Bearer mbx_acme-t."));

        let acme_builder_resp = server
            .dispatch_async(
                "POST",
                "/v1/keys",
                admin_auth,
                &create_key("acme-b", "acme", "builder"),
            )
            .await;
        assert_eq!(acme_builder_resp.status, 201);
        let acme_builder_tok = format!(
            "Bearer {}",
            serde_json::from_slice::<serde_json::Value>(&acme_builder_resp.body)
                .expect("json")["plaintext_token"]
                .as_str()
                .expect("token")
        );

        let acme_ro_resp = server
            .dispatch_async(
                "POST",
                "/v1/keys",
                admin_auth,
                &create_key("acme-ro", "acme", "readonly"),
            )
            .await;
        assert_eq!(acme_ro_resp.status, 201);
        let acme_ro_tok = format!(
            "Bearer {}",
            serde_json::from_slice::<serde_json::Value>(&acme_ro_resp.body)
                .expect("json")["plaintext_token"]
                .as_str()
                .expect("token")
        );

        let beta_tenant_resp = server
            .dispatch_async(
                "POST",
                "/v1/keys",
                admin_auth,
                &create_key("beta-t", "beta", "tenant"),
            )
            .await;
        assert_eq!(beta_tenant_resp.status, 201);
        let beta_tenant_tok = format!(
            "Bearer {}",
            serde_json::from_slice::<serde_json::Value>(&beta_tenant_resp.body)
                .expect("json")["plaintext_token"]
                .as_str()
                .expect("token")
        );

        // Listing keys never exposes key_hash or plaintext_token.
        let list_keys = server
            .dispatch_async("GET", "/v1/keys", admin_auth, b"")
            .await;
        assert_eq!(list_keys.status, 200);
        let list_keys_text = String::from_utf8_lossy(&list_keys.body);
        assert!(!list_keys_text.contains("key_hash"));
        assert!(!list_keys_text.contains("plaintext_token"));

        // 3. Tenant role: can create sandbox in own tenant, auto-binds omitted tenant,
        //    and fails closed with 403 on cross-tenant or admin routes.
        let sb_omitted_tenant = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "sb-acme-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 1000
            },
            "idempotency_key": "acme-create-1",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        let sb_resp = server
            .dispatch_async(
                "POST",
                "/v1/command",
                Some(&acme_tenant_tok),
                &sb_omitted_tenant,
            )
            .await;
        assert_eq!(sb_resp.status, 200);
        let sb_json: serde_json::Value = serde_json::from_slice(&sb_resp.body).expect("json");
        assert_eq!(sb_json["sandbox"]["tenant"], "acme");

        // Cross-tenant sandbox creation -> 403 Forbidden.
        let sb_cross = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "beta",
            "sandbox": "sb-evil",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 1000
            },
            "idempotency_key": "evil-create-1",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", Some(&acme_tenant_tok), &sb_cross)
                .await
                .status,
            403
        );
        // Admin-only routes -> 403 Forbidden for tenant key.
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/state", Some(&acme_tenant_tok), b"")
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/keys", Some(&acme_tenant_tok), b"")
                .await
                .status,
            403
        );

        // Create a beta sandbox; acme must get 403 on its route and operation ID!
        let beta_create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "beta",
            "sandbox": "sb-beta-secret",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 1000
            },
            "idempotency_key": "beta-create-1",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        let beta_sb_resp = server
            .dispatch_async("POST", "/v1/command", Some(&beta_tenant_tok), &beta_create)
            .await;
        assert_eq!(beta_sb_resp.status, 200);
        let beta_op_id = serde_json::from_slice::<serde_json::Value>(&beta_sb_resp.body)
            .expect("json")["operation_id"]
            .as_str()
            .expect("op")
            .to_owned();
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/ingress/route/sb-beta-secret",
                    Some(&acme_tenant_tok),
                    b"",
                )
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    &format!("/v1/operation/{beta_op_id}"),
                    Some(&acme_tenant_tok),
                    b"",
                )
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    &format!("/v1/operation/{beta_op_id}"),
                    Some(&beta_tenant_tok),
                    b"",
                )
                .await
                .status,
            200
        );

        // 4. Builder role: templates allowed in acme, sandbox mutations rejected (403).
        let tmpl_req = serde_json::to_vec(&serde_json::json!({
            "template_id": "py-builder-1",
            "build": false,
            "rootfs_digest": "a".repeat(64),
            "spec": { "base_image": "alpine:3.20" }
        }))
        .expect("json");
        let tmpl_resp = server
            .dispatch_async("POST", "/v1/templates", Some(&acme_builder_tok), &tmpl_req)
            .await;
        assert_eq!(tmpl_resp.status, 200);
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/command",
                    Some(&acme_builder_tok),
                    &sb_omitted_tenant
                )
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas", Some(&acme_builder_tok), b"")
                .await
                .status,
            200
        );

        // 5. ReadOnly role: GET and op="get" succeed; mutations fail with 403.
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/checkpoints", Some(&acme_ro_tok), b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/checkpoints?tenant=beta",
                    Some(&acme_ro_tok),
                    b""
                )
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/command",
                    Some(&acme_ro_tok),
                    &sb_omitted_tenant
                )
                .await
                .status,
            403
        );

        // 6. HS256 JWT authentication honors claims, issuer, audience, and tenant binding.
        let now_s = super::unix_now_ms() / 1_000;
        let jwt_acme = crate::sign_jwt_hs256(
            "jwt-hmac-secret-0123456789",
            &crate::JwtClaims {
                sub: "user-alice".to_owned(),
                role: crate::Role::Tenant,
                tenant: Some("acme".to_owned()),
                exp: now_s + 600,
                nbf: None,
                iss: Some("mabox-idp".to_owned()),
                aud: Some("mabox-api".to_owned()),
            },
        )
        .expect("sign jwt");
        let jwt_auth = format!("Bearer {jwt_acme}");
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas?tenant=acme", Some(&jwt_auth), b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas?tenant=beta", Some(&jwt_auth), b"")
                .await
                .status,
            403
        );

        // 7. Revoking an API key immediately invalidates it (401).
        let revoke = server
            .dispatch_async("DELETE", "/v1/keys/acme-t", admin_auth, b"")
            .await;
        assert_eq!(revoke.status, 200);
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/checkpoints", Some(&acme_tenant_tok), b"")
                .await
                .status,
            401
        );

        drop(server);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn per_tenant_rate_limiting_and_multi_resource_quotas() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let store_path =
            std::env::temp_dir().join(format!("mabox-quotas-rl-{}-{stamp}.db", std::process::id()));
        let mut server = ControlServer::open_local_sqlite(&store_path).expect("sqlite server");
        server.config.max_concurrent_builds_per_tenant = Some(1);
        server.config.max_storage_bytes_per_tenant = Some(128 * 1024 * 1024);
        server.config.max_egress_bytes_per_tenant = Some(10_000);
        server.config.egress_quota_window_ms = 3_600_000;

        // 1. Concurrent template build quota: 1st build queued (202), 2nd rejected (429);
        //    another tenant (beta) still succeeds independently.
        let build_req = |tenant: &str, id: &str| {
            serde_json::to_vec(&serde_json::json!({
                "tenant": tenant,
                "template_id": id,
                "build": true,
                "spec": { "base_image": "alpine:3.20" }
            }))
            .expect("json")
        };
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &build_req("acme", "b1"))
                .await
                .status,
            202
        );
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &build_req("acme", "b2"))
                .await
                .status,
            429
        );
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &build_req("beta", "b1"))
                .await
                .status,
            202
        );

        // 2. GET /v1/quotas reports live usage + configured limits.
        let quotas_resp = server
            .dispatch_async("GET", "/v1/quotas?tenant=acme", None, b"")
            .await;
        assert_eq!(quotas_resp.status, 200);
        let quotas_json: serde_json::Value =
            serde_json::from_slice(&quotas_resp.body).expect("quotas json");
        assert_eq!(quotas_json["tenant"], "acme");
        assert_eq!(quotas_json["usage"]["concurrent_builds"], 1);
        assert_eq!(quotas_json["usage"]["storage_bytes"], 0);
        assert_eq!(quotas_json["limits"]["max_concurrent_builds"], 1);
        assert_eq!(
            quotas_json["limits"]["max_storage_bytes"],
            128 * 1024 * 1024
        );
        assert_eq!(quotas_json["limits"]["max_egress_bytes"], 10_000);

        // 4. Egress bytes quota: once telemetry records >= 10_000 bytes in the rolling window,
        //    sandbox creation for acme returns 429 while beta succeeds.
        let now_ms = super::unix_now_ms();
        server
            .repo
            .record_audit(
                "acme",
                "sb-old",
                crate::METERING_TELEMETRY_ACTION,
                "node-agent",
                now_ms.saturating_sub(1_000),
                None,
                &serde_json::json!({ "proxy_egress_bytes": 12_000 }),
            )
            .await
            .expect("record egress telemetry");
        let create_sb = |tenant: &str, sb: &str| {
            serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": tenant,
                "sandbox": sb,
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "renewal_window_ms": 1000
                },
                "idempotency_key": format!("k-{tenant}-{sb}"),
                "now_unix_ms": now_ms
            }))
            .expect("json")
        };
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/command",
                    None,
                    &create_sb("acme", "sb-egress-blocked")
                )
                .await
                .status,
            429
        );
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/command",
                    None,
                    &create_sb("beta", "sb-egress-ok")
                )
                .await
                .status,
            200
        );

        // 5. Lock-free per-tenant API token bucket rate limiting (burst=2, rps=1).
        server.config.tenant_rate_limit_rps = Some(1);
        server.config.tenant_rate_limit_burst = Some(2);
        server.runtime = Arc::new(super::ServerRuntime::from_config(&server.config));
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas?tenant=acme", None, b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas?tenant=acme", None, b"")
                .await
                .status,
            200
        );
        let limited = server
            .dispatch_async("GET", "/v1/quotas?tenant=acme", None, b"")
            .await;
        assert_eq!(limited.status, 429);
        assert!(limited.retry_after_secs.is_some());
        // Separate tenant bucket is unaffected!
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/quotas?tenant=beta", None, b"")
                .await
                .status,
            200
        );

        drop(server);
        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(format!("{}-wal", store_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", store_path.display()));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn native_rustls_https_and_mtls_server_with_cn_binding() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mabox-http-mtls-{}-{stamp}", std::process::id()));
        let pki = crate::tls::test_pki::generate(&dir, "worker-mtls-1");
        let store_path = dir.join("control.db");

        let mut server = ControlServer::open_local_sqlite(&store_path).expect("sqlite server");
        server.config.require_api_token = true;
        server.config.api_token = Some("admin-tok".to_owned());
        server.config.node_require_mtls = true;
        server.config.node_bind_cert_cn = true;
        let tls_opts = crate::TlsServerOptions {
            cert_file: pki.server_cert_path.clone(),
            key_file: pki.server_key_path.clone(),
            client_ca_file: Some(pki.ca_cert_path.clone()),
            allow_unauthenticated_clients: false,
        };
        let server = Arc::new(server);

        // Plaintext/non-mTLS dispatch to /v1/node/poll must fail with 401 when node_require_mtls=true.
        let poll_valid = serde_json::to_vec(&serde_json::json!({
            "node_id": "worker-mtls-1",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": 1_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/node/poll",
                    Some("Bearer admin-tok"),
                    &poll_valid
                )
                .await
                .status,
            401
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv_handle = tokio::spawn(super::serve_on_listener_with_tls(
            Arc::clone(&server),
            listener,
            Some(tls_opts),
            rx,
        ));
        let endpoint =
            crate::http_client::HttpEndpoint::parse(&format!("https://localhost:{}", addr.port()))
                .expect("parse https endpoint");
        let timeout = std::time::Duration::from_secs(5);

        // 1. CA-signed worker cert matching CN="worker-mtls-1" authenticates /v1/node/poll
        //    without needing a Bearer token!
        let valid_client_tls = crate::TlsClientOptions {
            ca_file: Some(pki.ca_cert_path.clone()),
            client_cert_file: Some(pki.client_cert_path.clone()),
            client_key_file: Some(pki.client_key_path.clone()),
        };
        let ep1 = endpoint.clone();
        let tls1 = valid_client_tls.clone();
        let body1 = poll_valid.clone();
        let (status1, _body1) = tokio::task::spawn_blocking(move || {
            crate::http_client::request_with_headers_and_tls(
                &ep1,
                None,
                &[],
                "POST",
                "/v1/node/poll",
                Some(&body1),
                timeout,
                &tls1,
            )
        })
        .await
        .expect("join")
        .expect("valid mTLS request");
        assert_eq!(status1, 200);

        // 2. Same CA-signed cert trying to spoof a different node_id is rejected with 403!
        let poll_spoof = serde_json::to_vec(&serde_json::json!({
            "node_id": "worker-spoofed",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": 1_001
        }))
        .expect("json");
        let ep2 = endpoint.clone();
        let tls2 = valid_client_tls;
        let (status2, _body2) = tokio::task::spawn_blocking(move || {
            crate::http_client::request_with_headers_and_tls(
                &ep2,
                None,
                &[],
                "POST",
                "/v1/node/poll",
                Some(&poll_spoof),
                timeout,
                &tls2,
            )
        })
        .await
        .expect("join")
        .expect("spoofed CN HTTP response");
        assert_eq!(status2, 403);

        // 3. Rogue CA client cert fails TLS handshake before any HTTP request is accepted.
        let rogue_client_tls = crate::TlsClientOptions {
            ca_file: Some(pki.ca_cert_path.clone()),
            client_cert_file: Some(pki.rogue_client_cert_path.clone()),
            client_key_file: Some(pki.rogue_client_key_path.clone()),
        };
        let ep3 = endpoint;
        let rogue_res = tokio::task::spawn_blocking(move || {
            crate::http_client::request_with_headers_and_tls(
                &ep3,
                None,
                &[],
                "POST",
                "/v1/node/poll",
                Some(&poll_valid),
                timeout,
                &rogue_client_tls,
            )
        })
        .await
        .expect("join");
        assert!(
            rogue_res.is_err(),
            "rogue client cert must fail mTLS handshake"
        );

        let _ = tx.send(true);
        let _ = srv_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn template_builder_affinity_and_auto_restore_route_to_warm_node() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!(
            "mabox-affinity-http-{}-{stamp}.json",
            std::process::id()
        ));
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let mut config = super::ServerConfig::from_mode(false, None);
        config.scheduler_strategy = crate::SchedulerStrategy::LeastLoaded;
        let server = ControlServer::build_with_config(
            state_path,
            Some(lsm_dir.clone()),
            None,
            DatabaseSchema::Lsm,
            false,
            config,
        )
        .expect("lsm control server");

        let now = super::unix_now_ms();
        // Register two nodes: node-cold has MORE headroom than node-builder, so
        // cold LeastLoaded would normally choose node-cold.
        let poll_builder = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-builder",
            "capacity_cpu": 4,
            "capacity_memory_mib": 8192,
            "physical_cpu": 4,
            "physical_memory_mib": 8192,
            "host_memory_used_pct": 25,
            "now_unix_ms": now
        }))
        .expect("json");
        let poll_cold = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-cold",
            "capacity_cpu": 16,
            "capacity_memory_mib": 32768,
            "physical_cpu": 16,
            "physical_memory_mib": 32768,
            "host_memory_used_pct": 5,
            "now_unix_ms": now
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_builder)
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_cold)
                .await
                .status,
            200
        );

        // Enqueue a template build, let node-builder claim & report Ready.
        let create_tmpl = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-aff",
            "template_id": "py-data",
            "build": true,
            "spec": { "base_image": "python:3.12-slim", "vcpu_count": 1, "memory_mib": 512 }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &create_tmpl)
                .await
                .status,
            202
        );
        let claim_resp = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_builder)
            .await;
        assert_eq!(claim_resp.status, 200);
        let claim_json: serde_json::Value =
            serde_json::from_slice(&claim_resp.body).expect("claim json");
        assert_eq!(
            claim_json["template_builds"].as_array().map(Vec::len),
            Some(1)
        );

        let digest_hex = "b".repeat(64);
        let tmpl_event = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-aff",
            "template_id": "py-data",
            "version": 1,
            "node_id": "node-builder",
            "status": "ready",
            "rootfs_digest": digest_hex,
            "golden_snapshot": {
                "source_sandbox": "tmpl-py-data-v1",
                "checkpoint_id": "golden-v1"
            },
            "at_unix_ms": now + 100
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates/event", None, &tmpl_event)
                .await
                .status,
            200
        );

        // Immediately create + assign("auto") from `py-data` BEFORE any new worker poll:
        // optimistic builder affinity MUST route to node-builder over emptier node-cold!
        let create_sb = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-aff",
            "sandbox": "sb-warm-1",
            "template": "py-data",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 512,
                "lease_ttl_ms": 60000,
                "renewal_window_ms": 30000
            },
            "idempotency_key": "create-warm-1",
            "now_unix_ms": now + 200
        }))
        .expect("json");
        let created_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_sb)
            .await;
        assert_eq!(created_resp.status, 200);
        let created_json: serde_json::Value =
            serde_json::from_slice(&created_resp.body).expect("created");
        let rev = created_json["sandbox"]["revision"].as_u64().expect("rev");

        let assign_sb = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-aff",
            "sandbox": "sb-warm-1",
            "node_id": "auto",
            "expected_revision": rev,
            "idempotency_key": "assign-warm-1"
        }))
        .expect("json");
        let assign_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_sb)
            .await;
        assert_eq!(assign_resp.status, 200);
        let get_sb = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "t-aff",
            "sandbox": "sb-warm-1"
        }))
        .expect("json");
        let get_resp = server
            .dispatch_async("POST", "/v1/command", None, &get_sb)
            .await;
        assert_eq!(get_resp.status, 200);
        let get_json: serde_json::Value = serde_json::from_slice(&get_resp.body).expect("get");
        assert_eq!(get_json["assigned_node"], "node-builder");

        // /v1/schedule with preferred_artifacts also routes to node-builder, while
        // a cold artifact routes to emptier node-cold.
        let sched_warm = serde_json::to_vec(&serde_json::json!({
            "vcpu_count": 1,
            "memory_mib": 512,
            "preferred_artifacts": ["cp:tmpl-py-data-v1/golden-v1"],
            "now_unix_ms": now + 250
        }))
        .expect("json");
        let sched_warm_resp = server
            .dispatch_async("POST", "/v1/schedule", None, &sched_warm)
            .await;
        assert_eq!(sched_warm_resp.status, 200);
        let sched_warm_json: serde_json::Value =
            serde_json::from_slice(&sched_warm_resp.body).expect("sched warm");
        assert_eq!(sched_warm_json["node"]["id"], "node-builder");

        let sched_cold = serde_json::to_vec(&serde_json::json!({
            "vcpu_count": 1,
            "memory_mib": 512,
            "preferred_artifacts": ["cp:other-template/v1"],
            "now_unix_ms": now + 250
        }))
        .expect("json");
        let sched_cold_resp = server
            .dispatch_async("POST", "/v1/schedule", None, &sched_cold)
            .await;
        assert_eq!(sched_cold_resp.status, 200);
        let sched_cold_json: serde_json::Value =
            serde_json::from_slice(&sched_cold_resp.body).expect("sched cold");
        assert_eq!(sched_cold_json["node"]["id"], "node-cold");

        drop(server);
        let _ = std::fs::remove_dir_all(&lsm_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    async fn live_chunked_exec_stream_signal_binary_fs_and_streaming_tar_archive() {
        use std::sync::Arc;
        use std::time::Duration;

        use bytes::Bytes;
        use serde_json::Value;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use super::{
            DataRpcResultPayload, ExecSignal, ExecSignalEvent, OutputStream, SandboxDataRpcKind,
            unix_now_ms,
        };

        async fn read_until(tcp: &mut tokio::net::TcpStream, buf: &mut Vec<u8>, needle: &str) {
            let mut tmp = [0_u8; 4096];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            while !String::from_utf8_lossy(buf).contains(needle) {
                let rem = deadline
                    .checked_duration_since(tokio::time::Instant::now())
                    .expect("stream wait deadline");
                let n = tokio::time::timeout(rem, tcp.read(&mut tmp))
                    .await
                    .expect("read timeout")
                    .expect("read ok");
                assert!(n > 0, "unexpected EOF before {needle:?}");
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "mabox-live-relay-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("control.sqlite");
        let server = Arc::new(
            ControlServer::open_local_sqlite(&state_path).expect("open sqlite control server"),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_handle = tokio::spawn(super::serve_on_listener_with_shutdown(
            Arc::clone(&server),
            listener,
            shutdown_rx,
        ));

        let now = unix_now_ms();
        // Register node & create running sandbox.
        let poll_reg = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "node-live".to_owned(),
                capacity_cpu: 4,
                capacity_memory_mib: 4096,
                now_unix_ms: now,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 4,
                physical_memory_mib: 4096,
                host_memory_used_pct: 10,
                host_cpu_used_pct: 0,
                preempting: false,
                pool: "default".to_owned(),
                active_ingress_sandboxes: Vec::new(),
                recent_activity_sandboxes: Vec::new(),
                cached_artifacts: Vec::new(),
                peer_advertise_addr: None,
                release_id: String::new(),
                agent_version: String::new(),
                supported_compat_classes: Vec::new(),
                reattach_capable: false,
                reattach_mode: None,
                reattached_sandboxes: Vec::new(),
                preserved_sandboxes: Vec::new(),
                supports_direct_exec: false,
                ..super::TypedNodePoll::default()
            })
            .await
            .expect("register node");
        assert_eq!(poll_reg.commands.len(), 0);

        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-live",
            "sandbox": "sb-live",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "create-live-1",
            "now_unix_ms": now + 10
        }))
        .expect("json");
        let created = server
            .dispatch_async("POST", "/v1/command", None, &create_body)
            .await;
        assert_eq!(created.status, 200);
        let created_json: Value = serde_json::from_slice(&created.body).expect("created json");
        let rev = created_json["sandbox"]["revision"].as_u64().expect("rev");

        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-live",
            "sandbox": "sb-live",
            "node_id": "node-live",
            "expected_revision": rev,
            "idempotency_key": "assign-live-1"
        }))
        .expect("json");
        let assigned = server
            .dispatch_async("POST", "/v1/command", None, &assign_body)
            .await;
        assert_eq!(assigned.status, 200);
        let assigned_json: Value = serde_json::from_slice(&assigned.body).expect("assign json");
        let start_op_id = assigned_json["operation_id"]
            .as_str()
            .expect("start op")
            .to_owned();
        let runtime_gen = assigned_json["generation"].as_u64().expect("gen");
        let fence = assigned_json["fence_token"].as_u64().expect("fence");
        let running_ev = crate::NodeEvent {
            operation_id: start_op_id,
            sandbox: "sb-live".to_owned(),
            observed: crate::SandboxStateWire::Running,
            generation: runtime_gen,
            fence_token: fence,
            checkpoint: None,
            error: None,
        };
        let sb_running = server
            .apply_node_event_typed("t-live", "sb-live", &running_ev, None, None)
            .await
            .expect("running event");

        // 1. Submit exec and open a live TCP HTTP/1.1 stream BEFORE chunks arrive!
        let exec_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-live",
            "sandbox": "sb-live",
            "expected_revision": sb_running.revision,
            "idempotency_key": "exec-live-1",
            "request_id": 101,
            "program": "stream-chunks",
            "args": ["10", "first", "second"]
        }))
        .expect("json");
        let exec_resp = server
            .dispatch_async("POST", "/v1/exec", None, &exec_body)
            .await;
        assert_eq!(exec_resp.status, 200);
        let exec_json: Value = serde_json::from_slice(&exec_resp.body).expect("exec json");
        let op_id = exec_json["operation_id"]
            .as_str()
            .expect("op_id")
            .to_owned();

        let mut tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect stream");
        let req = format!(
            "GET /v1/exec/{op_id}/stream?wait_ms=5000 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.expect("write req");

        let mut buf = Vec::new();
        // Read until HTTP headers + `accepted` line arrive immediately (while exec is STILL running!).

        read_until(&mut tcp, &mut buf, "\"kind\":\"accepted\"").await;
        let headers_so_far = String::from_utf8_lossy(&buf).to_ascii_lowercase();
        assert!(
            headers_so_far.contains("transfer-encoding: chunked"),
            "expected chunked streaming header, got {headers_so_far}"
        );

        // Push chunk 1 via HTTP POST /v1/exec/chunk and verify it arrives live BEFORE completion!
        let chunk1_body = serde_json::to_vec(&serde_json::json!({
            "operation_id": op_id,
            "stream": "stdout",
            "data": b"first\n".to_vec(),
        }))
        .expect("chunk1");
        let c1_resp = server
            .dispatch_async("POST", "/v1/exec/chunk", None, &chunk1_body)
            .await;
        assert_eq!(c1_resp.status, 200);
        // "first\n" in JSON byte array = [102,105,114,115,116,10]
        read_until(&mut tcp, &mut buf, "[102,105,114,115,116,10]").await;
        assert!(
            !String::from_utf8_lossy(&buf).contains("\"kind\":\"finished\""),
            "chunk 1 must stream live BEFORE finished!"
        );

        // Push chunk 2 and complete the exec via apply_exec_result_typed.
        server.push_exec_chunk_typed(&op_id, OutputStream::Stderr, b"warn\n".to_vec());
        server
            .apply_exec_result_typed(
                "t-live",
                "sb-live",
                &crate::NodeExecResult {
                    operation_id: op_id.clone(),
                    sandbox: "sb-live".to_owned(),
                    generation: runtime_gen,
                    fence_token: fence,
                    request_id: 101,
                    stdout: b"first\n".to_vec(),
                    stderr: b"warn\n".to_vec(),
                    exit_code: 0,
                    error: None,
                },
            )
            .await
            .expect("finish exec");
        read_until(&mut tcp, &mut buf, "\"kind\":\"finished\",\"exit_code\":0").await;

        let rev_after_exec1 = exec_json["sandbox"]["revision"]
            .as_u64()
            .unwrap_or(sb_running.revision);
        // 2. Test POST /v1/exec/{id}/signal delivery round-trip through worker poll.
        let exec2_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-live",
            "sandbox": "sb-live",
            "expected_revision": rev_after_exec1,
            "idempotency_key": "exec-live-2",
            "request_id": 102,
            "program": "sleep",
            "args": ["30"]
        }))
        .expect("json");
        let exec2_resp = server
            .dispatch_async("POST", "/v1/exec", None, &exec2_body)
            .await;
        let exec2_json: Value = serde_json::from_slice(&exec2_resp.body).expect("exec2 json");
        let op2_id = exec2_json["operation_id"].as_str().expect("op2").to_owned();

        let srv_sig_worker = Arc::clone(&server);
        let worker_task = tokio::spawn(async move {
            let sig = loop {
                let poll = srv_sig_worker
                    .poll_node_all_typed(super::TypedNodePoll {
                        node_id: "node-live".to_owned(),
                        capacity_cpu: 4,
                        capacity_memory_mib: 4096,
                        now_unix_ms: unix_now_ms(),
                        restarted: false,
                        wait_ms: Some(100),
                        physical_cpu: 4,
                        physical_memory_mib: 4096,
                        host_memory_used_pct: 10,
                        host_cpu_used_pct: 0,
                        preempting: false,
                        pool: "default".to_owned(),
                        active_ingress_sandboxes: Vec::new(),
                        recent_activity_sandboxes: Vec::new(),
                        cached_artifacts: Vec::new(),
                        peer_advertise_addr: None,
                        release_id: String::new(),
                        agent_version: String::new(),
                        supported_compat_classes: Vec::new(),
                        reattach_capable: false,
                        reattach_mode: None,
                        reattached_sandboxes: Vec::new(),
                        preserved_sandboxes: Vec::new(),
                        supports_direct_exec: false,
                        ..super::TypedNodePoll::default()
                    })
                    .await
                    .expect("worker poll");
                if let Some(first) = poll.exec_signals.into_iter().next() {
                    break first;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(sig.signal, ExecSignal::Interrupt);
            let _ = srv_sig_worker.apply_exec_signal_event_typed(ExecSignalEvent {
                signal_id: sig.signal_id,
                operation_id: sig.operation_id,
                delivered: true,
                pid: Some(4321),
                error: None,
            });
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        let sig_resp = server
            .dispatch_async(
                "POST",
                &format!("/v1/exec/{op2_id}/signal?wait_ms=3000"),
                None,
                br#"{"signal":"SIGINT"}"#,
            )
            .await;
        assert_eq!(sig_resp.status, 200);
        let sig_json: Value = serde_json::from_slice(&sig_resp.body).expect("sig json");
        assert_eq!(sig_json["delivered"], true);
        assert_eq!(sig_json["pid"], 4321);
        assert_eq!(sig_json["signal"], "SIGINT");
        worker_task.await.expect("worker task");

        // 3. Test direct control-plane binary FS (`PUT /fs`, `GET /fs`) + live chunked `GET /archive`!
        let srv_fs_worker = Arc::clone(&server);
        let fs_worker_task = tokio::spawn(async move {
            let mut handled = 0_usize;
            while handled < 3 {
                let poll = srv_fs_worker
                    .poll_node_all_typed(super::TypedNodePoll {
                        node_id: "node-live".to_owned(),
                        capacity_cpu: 4,
                        capacity_memory_mib: 4096,
                        now_unix_ms: unix_now_ms(),
                        restarted: false,
                        wait_ms: Some(3000),
                        physical_cpu: 4,
                        physical_memory_mib: 4096,
                        host_memory_used_pct: 10,
                        host_cpu_used_pct: 0,
                        preempting: false,
                        pool: "default".to_owned(),
                        active_ingress_sandboxes: Vec::new(),
                        recent_activity_sandboxes: Vec::new(),
                        cached_artifacts: Vec::new(),
                        peer_advertise_addr: None,
                        release_id: String::new(),
                        agent_version: String::new(),
                        supported_compat_classes: Vec::new(),
                        reattach_capable: false,
                        reattach_mode: None,
                        reattached_sandboxes: Vec::new(),
                        preserved_sandboxes: Vec::new(),
                        supports_direct_exec: false,
                        ..super::TypedNodePoll::default()
                    })
                    .await
                    .expect("fs poll");
                if poll.data_rpcs.is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                for rpc in poll.data_rpcs {
                    handled += 1;
                    match rpc.kind {
                        SandboxDataRpcKind::FsWrite { .. } => {
                            let body = srv_fs_worker
                                .take_data_rpc_upload_body_typed(&rpc.rpc_id)
                                .expect("upload body");
                            assert_eq!(body.as_ref(), &[0_u8, 1, 2, 255]);
                            let _ = srv_fs_worker.complete_data_rpc_typed(
                                &rpc.rpc_id,
                                DataRpcResultPayload::FsWritten { bytes: 4 },
                            );
                        }
                        SandboxDataRpcKind::FsRead { .. } => {
                            let _ = srv_fs_worker.complete_data_rpc_typed(
                                &rpc.rpc_id,
                                DataRpcResultPayload::FsRead {
                                    data: vec![0_u8, 1, 2, 255],
                                    truncated: false,
                                },
                            );
                        }
                        SandboxDataRpcKind::ArchiveDownload { .. } => {
                            assert!(
                                srv_fs_worker
                                    .push_data_rpc_chunk_typed(
                                        &rpc.rpc_id,
                                        Bytes::from_static(b"TAR-CHUNK-1-")
                                    )
                                    .await
                            );
                            assert!(
                                srv_fs_worker
                                    .push_data_rpc_chunk_typed(
                                        &rpc.rpc_id,
                                        Bytes::from_static(b"TAR-CHUNK-2")
                                    )
                                    .await
                            );
                            let _ = srv_fs_worker.complete_data_rpc_typed(
                                &rpc.rpc_id,
                                DataRpcResultPayload::ArchiveFinished {
                                    total_bytes: 23,
                                    entries: 1,
                                },
                            );
                        }
                        other => panic!("unexpected rpc {other:?}"),
                    }
                }
            }
        });

        let put_fs = server
            .dispatch_async(
                "PUT",
                "/v1/sandboxes/sb-live/fs?tenant=t-live&path=%2Fworkspace%2Fbin.dat&create_parents=true",
                None,
                &[0_u8, 1, 2, 255],
            )
            .await;
        assert_eq!(put_fs.status, 200);
        let put_json: Value = serde_json::from_slice(&put_fs.body).expect("put json");
        assert_eq!(put_json["bytes"], 4);

        let get_fs = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes/sb-live/fs?tenant=t-live&path=%2Fworkspace%2Fbin.dat",
                None,
                &[],
            )
            .await;
        assert_eq!(get_fs.status, 200);
        assert_eq!(get_fs.content_type, "application/octet-stream");
        assert_eq!(get_fs.body.as_ref(), &[0_u8, 1, 2, 255]);

        // Live chunked HTTP/1.1 GET /v1/sandboxes/sb-live/archive over TCP!
        let mut arch_tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect archive");
        let arch_req = "GET /v1/sandboxes/sb-live/archive?tenant=t-live&path=%2Fworkspace HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        arch_tcp
            .write_all(arch_req.as_bytes())
            .await
            .expect("write archive req");
        let mut raw_arch = Vec::new();
        arch_tcp
            .read_to_end(&mut raw_arch)
            .await
            .expect("read arch");
        let (arch_status, arch_body) =
            crate::http_client::parse_http_response(&raw_arch).expect("parse arch http");
        assert_eq!(arch_status, 200);
        assert_eq!(arch_body, b"TAR-CHUNK-1-TAR-CHUNK-2");

        fs_worker_task.await.expect("fs worker task");
        let _ = shutdown_tx.send(true);
        let _ = srv_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn paginated_sandboxes_operations_labels_and_selective_restart_reattach() {
        use std::sync::Arc;

        use serde_json::{Value, json};

        use super::{ServerConfig, ServerRuntime, unix_now_ms};
        use crate::SqliteStore;

        let dir = std::env::temp_dir().join(format!(
            "mabox-issue11-control-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("control.sqlite");
        let mut cfg = ServerConfig::from_mode(false, None);
        cfg.api_token = Some("admin-secret".to_owned());
        let repo: Arc<dyn crate::ControlRepository> =
            Arc::new(SqliteStore::open(&state_path).expect("open sqlite"));
        let tenant_store = Arc::new(crate::ControlRepoTenantAdapter::new(Arc::clone(&repo)));
        let audit_store = Arc::new(crate::ControlRepoAuditAdapter::new(Arc::clone(&repo)));
        let runtime = Arc::new(ServerRuntime::from_config(&cfg));
        let server = Arc::new(ControlServer {
            repo,
            tenant_store,
            audit_store,
            config: cfg,
            runtime,
        });
        let admin_auth = Some("Bearer admin-secret");

        // Create a tenant-scoped API key for `tenant-a` to verify strict RBAC isolation.
        let key_req = serde_json::to_vec(&json!({
            "key_id": "key-ta",
            "tenant": "tenant-a",
            "role": "tenant",
            "description": "tenant-a key"
        }))
        .expect("json");
        let key_resp = server
            .dispatch_async("POST", "/v1/keys", admin_auth, &key_req)
            .await;
        assert_eq!(key_resp.status, 201);
        let key_json: Value = serde_json::from_slice(&key_resp.body).expect("key json");
        let tenant_a_header = format!(
            "Bearer {}",
            key_json["plaintext_token"].as_str().expect("token")
        );

        let now = unix_now_ms();
        // Register worker node-1.
        let _ = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "node-1".to_owned(),
                capacity_cpu: 8,
                capacity_memory_mib: 8192,
                now_unix_ms: now,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 8,
                physical_memory_mib: 8192,
                host_memory_used_pct: 10,
                preempting: false,
                pool: "default".to_owned(),
                ..super::TypedNodePoll::default()
            })
            .await
            .expect("register node-1");

        // Create 4 sandboxes across two tenants with metadata labels.
        let specs = [
            ("tenant-a", "sb-a1", json!({"env": "prod", "team": "ml"})),
            ("tenant-a", "sb-a2", json!({"env": "prod", "team": "web"})),
            ("tenant-a", "sb-a3", json!({"env": "dev", "team": "ml"})),
            ("tenant-b", "sb-b1", json!({"env": "prod", "team": "ml"})),
        ];
        for (idx, (tenant, sb_id, labels)) in specs.iter().enumerate() {
            let body = serde_json::to_vec(&json!({
                "op": "create",
                "tenant": tenant,
                "sandbox": sb_id,
                "labels": labels,
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "lease_ttl_ms": 60_000,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": format!("idem-create-{idx}"),
                "now_unix_ms": now + (idx as u64) + 1
            }))
            .expect("json");
            let created = server
                .dispatch_async("POST", "/v1/command", admin_auth, &body)
                .await;
            assert_eq!(created.status, 200);
            let created_json: Value = serde_json::from_slice(&created.body).expect("created");
            let rev = created_json["sandbox"]["revision"].as_u64().expect("rev");

            // Assign sb-a1 and sb-a2 to node-1 and transition them to Running!
            if *sb_id == "sb-a1" || *sb_id == "sb-a2" {
                let assign = serde_json::to_vec(&json!({
                    "op": "assign",
                    "tenant": tenant,
                    "sandbox": sb_id,
                    "node_id": "node-1",
                    "expected_revision": rev,
                    "idempotency_key": format!("idem-assign-{idx}")
                }))
                .expect("json");
                let assign_resp = server
                    .dispatch_async("POST", "/v1/command", admin_auth, &assign)
                    .await;
                assert_eq!(assign_resp.status, 200);
                let assign_json: Value = serde_json::from_slice(&assign_resp.body).expect("assign");
                let op_id = assign_json["operation_id"]
                    .as_str()
                    .expect("op_id")
                    .to_owned();
                let runtime_gen = assign_json["generation"].as_u64().expect("gen");
                let fence = assign_json["fence_token"].as_u64().expect("fence");
                let ev = crate::NodeEvent {
                    operation_id: op_id,
                    sandbox: (*sb_id).to_owned(),
                    observed: crate::SandboxStateWire::Running,
                    generation: runtime_gen,
                    fence_token: fence,
                    checkpoint: None,
                    error: None,
                };
                server
                    .apply_node_event_typed(tenant, sb_id, &ev, None, None)
                    .await
                    .expect("apply running");
            }
        }

        // Invalid label key must be rejected with 400.
        let bad_label_body = serde_json::to_vec(&json!({
            "op": "create",
            "tenant": "tenant-a",
            "sandbox": "sb-bad-lbl",
            "labels": {"bad key with spaces": "v"},
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "lease_ttl_ms": 60_000,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "idem-bad-lbl",
            "now_unix_ms": now + 100
        }))
        .expect("json");
        let bad_resp = server
            .dispatch_async("POST", "/v1/command", admin_auth, &bad_label_body)
            .await;
        assert_eq!(bad_resp.status, 400);

        // Paginated GET /v1/sandboxes with limit=2 across ALL tenants (admin).
        let page1_resp = server
            .dispatch_async("GET", "/v1/sandboxes?limit=2", admin_auth, b"")
            .await;
        assert_eq!(page1_resp.status, 200);
        let page1: Value = serde_json::from_slice(&page1_resp.body).expect("p1");
        assert_eq!(page1["sandboxes"].as_array().expect("arr").len(), 2);
        assert_eq!(page1["sandboxes"][0]["sandbox"], "sb-a1");
        assert_eq!(page1["sandboxes"][1]["sandbox"], "sb-a2");
        let cursor1 = page1["next_cursor"].as_str().expect("next_cursor");

        let page2_resp = server
            .dispatch_async(
                "GET",
                &format!("/v1/sandboxes?limit=2&cursor={cursor1}"),
                admin_auth,
                b"",
            )
            .await;
        assert_eq!(page2_resp.status, 200);
        let page2: Value = serde_json::from_slice(&page2_resp.body).expect("p2");
        assert_eq!(page2["sandboxes"].as_array().expect("arr").len(), 2);
        assert_eq!(page2["sandboxes"][0]["sandbox"], "sb-a3");
        assert_eq!(page2["sandboxes"][1]["sandbox"], "sb-b1");
        assert!(page2.get("next_cursor").is_none() || page2["next_cursor"].is_null());

        // Tenant-a credential sees ONLY tenant-a sandboxes and gets 403 for tenant-b!
        let ta_resp = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes?label=env=prod",
                Some(&tenant_a_header),
                b"",
            )
            .await;
        assert_eq!(ta_resp.status, 200);
        let ta_json: Value = serde_json::from_slice(&ta_resp.body).expect("ta json");
        let ta_ids: Vec<&str> = ta_json["sandboxes"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(|s| s["sandbox"].as_str())
            .collect();
        assert_eq!(ta_ids, vec!["sb-a1", "sb-a2"]);

        let ta_ml_running = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes?status=running&label=env=prod&label=team=ml",
                Some(&tenant_a_header),
                b"",
            )
            .await;
        assert_eq!(ta_ml_running.status, 200);
        let ta_ml_json: Value = serde_json::from_slice(&ta_ml_running.body).expect("ml json");
        assert_eq!(ta_ml_json["sandboxes"].as_array().expect("arr").len(), 1);
        assert_eq!(ta_ml_json["sandboxes"][0]["sandbox"], "sb-a1");

        let cross_tenant = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes?tenant=tenant-b",
                Some(&tenant_a_header),
                b"",
            )
            .await;
        assert_eq!(cross_tenant.status, 403);

        // Paginated GET /v1/operations (newest-first) scoped to tenant-a!
        let ops_p1_resp = server
            .dispatch_async("GET", "/v1/operations?limit=2", Some(&tenant_a_header), b"")
            .await;
        assert_eq!(ops_p1_resp.status, 200);
        let ops_p1: Value = serde_json::from_slice(&ops_p1_resp.body).expect("ops p1");
        assert_eq!(ops_p1["operations"].as_array().expect("ops").len(), 2);
        assert!(
            ops_p1["operations"]
                .as_array()
                .expect("ops")
                .iter()
                .all(|o| o["tenant"] == "tenant-a")
        );
        let ops_cursor = ops_p1["next_cursor"].as_str().expect("ops cursor");
        let ops_p2_resp = server
            .dispatch_async(
                "GET",
                &format!("/v1/operations?limit=10&cursor={ops_cursor}"),
                Some(&tenant_a_header),
                b"",
            )
            .await;
        assert_eq!(ops_p2_resp.status, 200);
        let ops_p2: Value = serde_json::from_slice(&ops_p2_resp.body).expect("ops p2");
        assert_eq!(ops_p2["operations"].as_array().expect("ops2").len(), 3);

        // Selective restart reattach: node-1 restarts, reattaches ONLY `sb-a1`, NOT `sb-a2`!
        let _ = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "node-1".to_owned(),
                capacity_cpu: 8,
                capacity_memory_mib: 8192,
                now_unix_ms: now + 500,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 8,
                physical_memory_mib: 8192,
                host_memory_used_pct: 10,
                preempting: false,
                pool: "default".to_owned(),
                preserved_sandboxes: vec!["sb-a1".to_owned()],
                ..super::TypedNodePoll::default()
            })
            .await
            .expect("restart poll with reattach");

        // `sb-a1` MUST remain Running on `node-1`! `sb-a2` MUST fail closed (`Failed`, unassigned)!
        let after_resp = server
            .dispatch_async("GET", "/v1/sandboxes?tenant=tenant-a", admin_auth, b"")
            .await;
        let after_json: Value = serde_json::from_slice(&after_resp.body).expect("after");
        let sbs = after_json["sandboxes"].as_array().expect("arr");
        let a1 = sbs.iter().find(|s| s["sandbox"] == "sb-a1").expect("sb-a1");
        let a2 = sbs.iter().find(|s| s["sandbox"] == "sb-a2").expect("sb-a2");
        assert_eq!(a1["observed"], "Running");
        assert_eq!(a1["assigned_node"], "node-1");
        assert_eq!(a2["observed"], "Failed");
        assert!(a2["assigned_node"].is_null());

        // Verify `node.reattached` audit event was emitted for `sb-a1`!
        let audit_resp = server
            .dispatch_async("GET", "/v1/audit", admin_auth, b"")
            .await;
        let audit_json: Value = serde_json::from_slice(&audit_resp.body).expect("audit");
        assert!(
            audit_json["events"]
                .as_array()
                .expect("events")
                .iter()
                .any(|e| e["action"] == "node.reattached" && e["sandbox"] == "sb-a1"),
            "expected node.reattached audit event for sb-a1"
        );

        // Verify `GET /metrics` exposes Prometheus counters, histograms, live gauges,
        // and the reattach counters recorded above.
        let metrics_resp = server.dispatch_async("GET", "/metrics", None, b"").await;
        assert_eq!(metrics_resp.status, 200);
        assert_eq!(
            metrics_resp.content_type,
            crate::observability::PROMETHEUS_CONTENT_TYPE
        );
        let prom = String::from_utf8(metrics_resp.body.to_vec()).expect("utf8 prom");
        assert!(prom.contains("mabox_control_http_requests_total"));
        assert!(prom.contains("mabox_control_http_request_duration_seconds_bucket"));
        assert!(prom.contains("mabox_control_reattached_sandboxes_total 1"));
        assert!(prom.contains("mabox_control_node_restart_failed_sandboxes_total 1"));
        assert!(prom.contains("mabox_control_sandboxes{state=\"running\"} 1"));
        assert!(prom.contains("mabox_control_sandboxes{state=\"failed\"} 1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn serves_console_static_assets_and_spa_fallback_safely() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-console-static-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let assets_dir = dir.join("assets");
        std::fs::create_dir_all(&assets_dir).expect("create console assets dir");
        std::fs::write(
            dir.join("index.html"),
            b"<!doctype html><div id=root></div>",
        )
        .expect("write index.html");
        std::fs::write(assets_dir.join("app.js"), b"console.log('mabox');").expect("write app.js");

        let state_path = dir.join("state.json");
        let server = Arc::new(
            ControlServer::from_configuration(state_path, None, false)
                .expect("create server")
                .with_console_dir(Some(dir.clone())),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_handle = tokio::spawn(super::serve_on_listener_with_shutdown(
            Arc::clone(&server),
            listener,
            shutdown_rx,
        ));

        let fetch = |path: &str| {
            let path = path.to_owned();
            async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
                let req =
                    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
                stream.write_all(req.as_bytes()).await.expect("write");
                let mut raw = Vec::new();
                stream.read_to_end(&mut raw).await.expect("read");
                crate::http_client::parse_http_response(&raw).expect("parse http")
            }
        };

        let (status_root, body_root) = fetch("/").await;
        assert_eq!(status_root, 200);
        assert_eq!(body_root, b"<!doctype html><div id=root></div>");

        let (status_spa, body_spa) = fetch("/sandboxes/default/sb-1").await;
        assert_eq!(status_spa, 200);
        assert_eq!(body_spa, b"<!doctype html><div id=root></div>");

        let (status_js, body_js) = fetch("/assets/app.js").await;
        assert_eq!(status_js, 200);
        assert_eq!(body_js, b"console.log('mabox');");

        let (status_missing, _) = fetch("/assets/missing.js").await;
        assert_eq!(status_missing, 404);

        let (status_trav, _) = fetch("/../../etc/passwd").await;
        assert_eq!(status_trav, 400);

        let (status_api, _) = fetch("/v1/version").await;
        assert_eq!(status_api, 200);

        let _ = shutdown_tx.send(true);
        let _ = srv_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn optional_tenant_defaults_cleanly_for_single_and_multi_tenant() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-opt-tenant-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let mut server =
            ControlServer::open_local_sqlite(dir.join("single.db")).expect("sqlite server");
        server.config.preview_signing_secret = Some("test-signing-secret-1234567890".to_owned());
        server.config.preview_domain = "preview.local".to_owned();

        // Register a worker node.
        let hb = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-1",
            "capacity_cpu": 8,
            "capacity_memory_mib": 8192,
            "now_unix_ms": 1_000_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &hb)
                .await
                .status,
            200
        );

        // 1. Single-tenant: omit `tenant` on create, assign, get, renew_lease, exec, audit,
        //    preview-url, agent-token, and keys -> all default to "default".
        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "sb-single-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 60_000
            },
            "idempotency_key": "create-single-1",
            "now_unix_ms": 1_000_001
        }))
        .expect("json");
        let create_resp = server
            .dispatch_async("POST", "/v1/command", None, &create)
            .await;
        assert_eq!(create_resp.status, 200);
        let create_json: serde_json::Value =
            serde_json::from_slice(&create_resp.body).expect("json");
        assert_eq!(create_json["sandbox"]["tenant"], "default");
        let rev = create_json["sandbox"]["revision"].as_u64().expect("rev");

        let assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "sandbox": "sb-single-1",
            "node_id": "node-1",
            "expected_revision": rev,
            "idempotency_key": "assign-single-1"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign)
                .await
                .status,
            200
        );

        let get_body = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "sandbox": "sb-single-1"
        }))
        .expect("json");
        let get_resp = server
            .dispatch_async("POST", "/v1/command", None, &get_body)
            .await;
        assert_eq!(get_resp.status, 200);
        let get_json: serde_json::Value = serde_json::from_slice(&get_resp.body).expect("json");
        assert_eq!(get_json["tenant"], "default");

        let preview_body = serde_json::to_vec(&serde_json::json!({
            "sandbox": "sb-single-1",
            "port": 3000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/sandboxes/preview-url", None, &preview_body)
                .await
                .status,
            200
        );

        let agent_tok_body = serde_json::to_vec(&serde_json::json!({
            "sandbox": "sb-single-1"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/sandboxes/agent-token", None, &agent_tok_body)
                .await
                .status,
            200
        );

        let audit_body = serde_json::to_vec(&serde_json::json!({
            "sandbox": "sb-single-1",
            "action": "custom_check",
            "actor": "tester",
            "at_unix_ms": 1_000_002
        }))
        .expect("json");
        let audit_resp = server
            .dispatch_async("POST", "/v1/audit", None, &audit_body)
            .await;
        assert_eq!(audit_resp.status, 200);
        let audit_json: serde_json::Value = serde_json::from_slice(&audit_resp.body).expect("json");
        assert_eq!(audit_json["tenant"], "default");

        let key_ro_body = serde_json::to_vec(&serde_json::json!({
            "key_id": "k-default-ro",
            "role": "read_only"
        }))
        .expect("json");
        let key_ro_resp = server
            .dispatch_async("POST", "/v1/keys", None, &key_ro_body)
            .await;
        assert_eq!(key_ro_resp.status, 201);
        let key_ro_json: serde_json::Value =
            serde_json::from_slice(&key_ro_resp.body).expect("json");
        assert_eq!(key_ro_json["key"]["tenant"], "default");

        // 2. Explicit empty tenant string still fails closed with 400.
        let empty_create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "",
            "sandbox": "sb-empty-tenant",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 60_000
            },
            "idempotency_key": "create-empty-1",
            "now_unix_ms": 1_000_003
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &empty_create)
                .await
                .status,
            400
        );

        let empty_key = serde_json::to_vec(&serde_json::json!({
            "key_id": "k-empty",
            "tenant": "",
            "role": "tenant"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/keys", None, &empty_key)
                .await
                .status,
            400
        );

        // 3. Multi-tenant scoped principal: omitted `tenant` auto-binds to principal's tenant,
        //    and cross-tenant still fails closed with 403.
        let mut auth_server =
            ControlServer::open_local_sqlite(dir.join("auth.db")).expect("auth sqlite server");
        auth_server.config.require_api_token = true;
        auth_server.config.api_token = Some("admin-secret".to_owned());
        let admin_auth = Some("Bearer admin-secret");
        let acme_key_body = serde_json::to_vec(&serde_json::json!({
            "key_id": "k-acme-t",
            "tenant": "acme",
            "role": "tenant"
        }))
        .expect("json");
        let acme_key_resp = auth_server
            .dispatch_async("POST", "/v1/keys", admin_auth, &acme_key_body)
            .await;
        assert_eq!(acme_key_resp.status, 201);
        let acme_tok = format!(
            "Bearer {}",
            serde_json::from_slice::<serde_json::Value>(&acme_key_resp.body).expect("json")
                ["plaintext_token"]
                .as_str()
                .expect("token")
        );

        let acme_create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "sb-acme-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 60_000
            },
            "idempotency_key": "create-acme-1",
            "now_unix_ms": 1_000_004
        }))
        .expect("json");
        let acme_resp = auth_server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &acme_create)
            .await;
        assert_eq!(acme_resp.status, 200);
        let acme_json: serde_json::Value = serde_json::from_slice(&acme_resp.body).expect("json");
        assert_eq!(acme_json["sandbox"]["tenant"], "acme");

        let cross_get = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "beta",
            "sandbox": "sb-acme-1"
        }))
        .expect("json");
        assert_eq!(
            auth_server
                .dispatch_async("POST", "/v1/command", Some(&acme_tok), &cross_get)
                .await
                .status,
            403
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn separated_sqlite_tenant_store_isolates_api_keys_from_control_plane_db() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-tenant-store-iso-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let control_db = dir.join("control.db");
        let tenant_db = dir.join("tenants.db");
        let tenant_store =
            std::sync::Arc::new(crate::SqliteTenantStore::open(&tenant_db).expect("tenant sqlite"));

        let mut server = ControlServer::open_local_sqlite(&control_db)
            .expect("control sqlite")
            .with_tenant_store(tenant_store);
        server.config.require_api_token = true;
        server.config.api_token = Some("root-admin-secret".to_owned());
        let admin_auth = Some("Bearer root-admin-secret");

        // /v1/version advertises the isolated tenant store and /readyz checks both planes.
        let ver_resp = server
            .dispatch_async("GET", "/v1/version", admin_auth, b"")
            .await;
        assert_eq!(ver_resp.status, 200);
        let ver_json: serde_json::Value = serde_json::from_slice(&ver_resp.body).expect("version");
        assert_eq!(ver_json["tenant_store"], "tenant-sqlite");
        assert_eq!(ver_json["tenant_store_enabled"], true);
        assert_eq!(
            server
                .dispatch_async("GET", "/readyz", None, b"")
                .await
                .status,
            200
        );

        // Mint an API key for tenant "acme".
        let create_key_body = serde_json::to_vec(&serde_json::json!({
            "key_id": "k-acme-sep",
            "tenant": "acme",
            "role": "tenant",
            "description": "isolated key"
        }))
        .expect("json");
        let mint_resp = server
            .dispatch_async("POST", "/v1/keys", admin_auth, &create_key_body)
            .await;
        assert_eq!(mint_resp.status, 201);
        let mint_json: serde_json::Value = serde_json::from_slice(&mint_resp.body).expect("mint");
        let acme_tok = format!(
            "Bearer {}",
            mint_json["plaintext_token"].as_str().expect("token")
        );

        // Physical isolation check: the control-plane DB must hold ZERO API keys!
        let control_state = server.repo.load_state().await.expect("load control state");
        assert!(
            control_state.api_keys.is_empty(),
            "expected control-plane store to contain no tenant API keys, found {:?}",
            control_state.api_keys
        );
        assert!(tenant_db.exists());

        // Listing keys reads from the isolated tenant store.
        let list_resp = server
            .dispatch_async("GET", "/v1/keys?tenant=acme", admin_auth, b"")
            .await;
        assert_eq!(list_resp.status, 200);
        let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body).expect("list");
        assert_eq!(list_json["keys"].as_array().expect("keys").len(), 1);
        assert_eq!(list_json["keys"][0]["key_id"], "k-acme-sep");

        // Authenticate against control plane using the isolated tenant key.
        let create_sb = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "sb-iso-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "iso-create-1",
            "now_unix_ms": 1_000_000
        }))
        .expect("json");
        let sb_resp = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &create_sb)
            .await;
        assert_eq!(sb_resp.status, 200);
        let sb_json: serde_json::Value = serde_json::from_slice(&sb_resp.body).expect("sb");
        assert_eq!(sb_json["sandbox"]["tenant"], "acme");

        // Cross-tenant fails closed with 403.
        let cross_get = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "beta",
            "sandbox": "sb-iso-1"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", Some(&acme_tok), &cross_get)
                .await
                .status,
            403
        );

        // Revoking removes the key from the tenant store and rejects subsequent requests with 401.
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/keys/k-acme-sep", admin_auth, b"")
                .await
                .status,
            200
        );
        let get_own = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "sandbox": "sb-iso-1"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", Some(&acme_tok), &get_own)
                .await
                .status,
            401
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn disabled_tenant_store_returns_501_for_keys_while_control_plane_and_jwt_work() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-tenant-store-dis-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let mut server = ControlServer::open_local_sqlite(dir.join("control.db"))
            .expect("control sqlite")
            .with_tenant_store(std::sync::Arc::new(crate::DisabledTenantStore));
        server.config.require_api_token = true;
        server.config.api_token = Some("root-admin-secret".to_owned());
        server.config.jwt = Some(crate::JwtConfig {
            secret: "external-idp-jwt-secret-123456".to_owned(),
            issuer: Some("external-idp".to_owned()),
            audience: Some("mabox-control".to_owned()),
        });
        let admin_auth = Some("Bearer root-admin-secret");

        // /v1/version reports disabled tenant store and /readyz stays healthy.
        let ver_resp = server
            .dispatch_async("GET", "/v1/version", admin_auth, b"")
            .await;
        assert_eq!(ver_resp.status, 200);
        let ver_json: serde_json::Value = serde_json::from_slice(&ver_resp.body).expect("version");
        assert_eq!(ver_json["tenant_store"], "disabled");
        assert_eq!(ver_json["tenant_store_enabled"], false);
        assert_eq!(
            server
                .dispatch_async("GET", "/readyz", None, b"")
                .await
                .status,
            200
        );

        // Built-in /v1/keys management endpoints return 501 Not Implemented.
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/keys", admin_auth, b"")
                .await
                .status,
            501
        );
        let create_key_body = serde_json::to_vec(&serde_json::json!({
            "key_id": "k-nope",
            "role": "tenant"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/keys", admin_auth, &create_key_body)
                .await
                .status,
            501
        );
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/keys/k-nope", admin_auth, b"")
                .await
                .status,
            501
        );

        // External-IdP HS256 JWT auth works without any tenant database.
        let now_s = super::unix_now_ms() / 1_000;
        let jwt = crate::sign_jwt_hs256(
            "external-idp-jwt-secret-123456",
            &crate::JwtClaims {
                sub: "svc-runner".to_owned(),
                role: crate::Role::Tenant,
                tenant: Some("ext-team".to_owned()),
                exp: now_s + 600,
                nbf: None,
                iss: Some("external-idp".to_owned()),
                aud: Some("mabox-control".to_owned()),
            },
        )
        .expect("sign jwt");
        let jwt_auth = format!("Bearer {jwt}");

        let create_sb = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "sb-jwt-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "jwt-create-1",
            "now_unix_ms": 1_000_000
        }))
        .expect("json");
        let sb_resp = server
            .dispatch_async("POST", "/v1/command", Some(&jwt_auth), &create_sb)
            .await;
        assert_eq!(sb_resp.status, 200);
        let sb_json: serde_json::Value = serde_json::from_slice(&sb_resp.body).expect("sb");
        assert_eq!(sb_json["sandbox"]["tenant"], "ext-team");

        let cross_get = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "other-team",
            "sandbox": "sb-jwt-1"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", Some(&jwt_auth), &cross_get)
                .await
                .status,
            403
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn server_generated_sandbox_id_is_unpredictable_idempotent_and_enforced_when_configured()
    {
        let dir = std::env::temp_dir().join(format!(
            "mabox-auto-sbid-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let mut server =
            ControlServer::open_local_sqlite(dir.join("control.db")).expect("sqlite server");
        server.config.require_api_token = true;
        server.config.api_token = Some("root-admin".to_owned());
        server.config.require_generated_sandbox_id = true;
        let admin_auth = Some("Bearer root-admin");

        // /v1/version advertises require_generated_sandbox_id.
        let ver: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("GET", "/v1/version", admin_auth, b"")
                .await
                .body,
        )
        .expect("version");
        assert_eq!(ver["require_generated_sandbox_id"], true);

        // Register a worker node and mint a tenant-scoped key.
        let hb = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-auto",
            "capacity_cpu": 8,
            "capacity_memory_mib": 8192,
            "now_unix_ms": 1_000_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", admin_auth, &hb)
                .await
                .status,
            200
        );
        let key_body = serde_json::to_vec(&serde_json::json!({
            "key_id": "k-acme-auto",
            "tenant": "acme",
            "role": "tenant"
        }))
        .expect("json");
        let key_resp = server
            .dispatch_async("POST", "/v1/keys", admin_auth, &key_body)
            .await;
        assert_eq!(key_resp.status, 201);
        let acme_tok = format!(
            "Bearer {}",
            serde_json::from_slice::<serde_json::Value>(&key_resp.body).expect("json")
                ["plaintext_token"]
                .as_str()
                .expect("token")
        );

        // Non-admin caller supplying a custom sandbox ID is rejected when require_generated_sandbox_id=true.
        let custom_req = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "my-custom-name",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "custom-reject-1",
            "now_unix_ms": 1_000_001
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", Some(&acme_tok), &custom_req)
                .await
                .status,
            400
        );

        // Explicit empty string is also rejected fail-closed with 400.
        let empty_req = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "sandbox": "",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "empty-reject-1",
            "now_unix_ms": 1_000_002
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", admin_auth, &empty_req)
                .await
                .status,
            400
        );

        // Omitting `sandbox` generates a DNS-safe unpredictable `sb-<24 lowercase hex>` ID.
        let auto_create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "auto-create-idem-1",
            "now_unix_ms": 1_000_003
        }))
        .expect("json");
        let r1 = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &auto_create)
            .await;
        assert_eq!(r1.status, 200);
        let j1: serde_json::Value = serde_json::from_slice(&r1.body).expect("json");
        let generated_id = j1["sandbox"]["sandbox"].as_str().expect("generated id");
        assert!(generated_id.starts_with("sb-"));
        assert_eq!(generated_id.len(), 27);
        assert!(
            generated_id[3..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(j1["replayed"], false);
        assert_eq!(j1["sandbox"]["tenant"], "acme");

        // Exact retry with same idempotency_key and omitted `sandbox` replays the SAME generated ID!
        let r2 = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &auto_create)
            .await;
        assert_eq!(r2.status, 200);
        let j2: serde_json::Value = serde_json::from_slice(&r2.body).expect("json");
        assert_eq!(j2["replayed"], true);
        assert_eq!(j2["sandbox"]["sandbox"], generated_id);

        // Conflicting spec on the same idempotency_key still fails with IdempotencyConflict (400).
        let conflict_create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 512,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "auto-create-idem-1",
            "now_unix_ms": 1_000_004
        }))
        .expect("json");
        let conflict_resp = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &conflict_create)
            .await;
        assert_eq!(conflict_resp.status, 400);
        assert!(
            String::from_utf8_lossy(&conflict_resp.body).contains("idempotency key was reused"),
            "unexpected conflict body: {}",
            String::from_utf8_lossy(&conflict_resp.body)
        );

        // Assign -> Running -> Pause(cp-1) -> Fork with omitted `child_sandbox` also auto-generates & replays!
        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "sandbox": generated_id,
            "node_id": "node-auto",
            "expected_revision": j1["sandbox"]["revision"],
            "idempotency_key": "assign-auto-1"
        }))
        .expect("json");
        let assign_resp = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &assign_body)
            .await;
        assert_eq!(assign_resp.status, 200);
        let start_cmd: serde_json::Value = serde_json::from_slice(&assign_resp.body).expect("cmd");

        let run_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": generated_id,
            "event": {
                "operation_id": start_cmd["operation_id"],
                "sandbox": generated_id,
                "generation": start_cmd["generation"],
                "fence_token": start_cmd["fence_token"],
                "observed": "Running"
            }
        }))
        .expect("json");
        let run_resp = server
            .dispatch_async("POST", "/v1/event", admin_auth, &run_ev)
            .await;
        assert_eq!(run_resp.status, 200);
        let run_rec: serde_json::Value = serde_json::from_slice(&run_resp.body).expect("rec");

        let pause_body = serde_json::to_vec(&serde_json::json!({
            "op": "pause",
            "sandbox": generated_id,
            "expected_revision": run_rec["revision"],
            "idempotency_key": "pause-auto-1",
            "checkpoint_id": "cp-auto-1"
        }))
        .expect("json");
        let pause_resp = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &pause_body)
            .await;
        assert_eq!(pause_resp.status, 200);
        let pause_op: serde_json::Value = serde_json::from_slice(&pause_resp.body).expect("op");

        let paused_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": generated_id,
            "event": {
                "operation_id": pause_op["operation_id"],
                "sandbox": generated_id,
                "generation": pause_op["sandbox"]["runtime_generation"],
                "fence_token": pause_op["sandbox"]["fence_token"],
                "observed": "Paused",
                "checkpoint": { "source_sandbox": generated_id, "checkpoint_id": "cp-auto-1" }
            }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", admin_auth, &paused_ev)
                .await
                .status,
            200
        );

        let fork_body = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_sandbox": generated_id,
            "idempotency_key": "fork-auto-idem-1",
            "now_unix_ms": 1_000_010
        }))
        .expect("json");
        let f1 = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &fork_body)
            .await;
        assert_eq!(f1.status, 200);
        let fj1: serde_json::Value = serde_json::from_slice(&f1.body).expect("fork1");
        let child_id = fj1["sandbox"]["sandbox"].as_str().expect("child id");
        assert!(child_id.starts_with("sb-"));
        assert_eq!(child_id.len(), 27);
        assert_ne!(child_id, generated_id);
        assert_eq!(fj1["replayed"], false);

        let f2 = server
            .dispatch_async("POST", "/v1/command", Some(&acme_tok), &fork_body)
            .await;
        assert_eq!(f2.status, 200);
        let fj2: serde_json::Value = serde_json::from_slice(&f2.body).expect("fork2");
        assert_eq!(fj2["replayed"], true);
        assert_eq!(fj2["sandbox"]["sandbox"], child_id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn separated_sqlite_audit_store_isolates_audit_and_metering_from_control_plane_db() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-audit-store-iso-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let control_db = dir.join("control.db");
        let audit_db = dir.join("audit.db");
        let audit_store =
            std::sync::Arc::new(crate::SqliteAuditStore::open(&audit_db).expect("audit sqlite"));

        let server = ControlServer::open_local_sqlite(&control_db)
            .expect("control sqlite")
            .with_audit_store(audit_store);

        // /v1/version reports audit-sqlite and /readyz checks both planes.
        let ver: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("GET", "/v1/version", None, b"")
                .await
                .body,
        )
        .expect("version");
        assert_eq!(ver["audit_store"], "audit-sqlite");
        assert_eq!(ver["audit_store_enabled"], true);
        assert_eq!(
            server
                .dispatch_async("GET", "/readyz", None, b"")
                .await
                .status,
            200
        );

        // Run a full sandbox lifecycle + telemetry + custom POST /v1/audit.
        let hb = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-audit",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": 10_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &hb)
                .await
                .status,
            200
        );

        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 512,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "audit-iso-create",
            "now_unix_ms": 10_001
        }))
        .expect("json");
        let create_resp = server
            .dispatch_async("POST", "/v1/command", None, &create)
            .await;
        assert_eq!(create_resp.status, 200);
        let created: serde_json::Value = serde_json::from_slice(&create_resp.body).expect("json");
        let sb_id = created["sandbox"]["sandbox"].as_str().expect("sb_id");

        let assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "acme",
            "sandbox": sb_id,
            "node_id": "node-audit",
            "expected_revision": created["sandbox"]["revision"],
            "idempotency_key": "audit-iso-assign"
        }))
        .expect("json");
        let assign_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign)
            .await;
        assert_eq!(assign_resp.status, 200);
        let cmd: serde_json::Value = serde_json::from_slice(&assign_resp.body).expect("cmd");

        let run_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": sb_id,
            "proxy_egress_bytes": 8192,
            "paused_storage_bytes": 65536,
            "event": {
                "operation_id": cmd["operation_id"],
                "sandbox": sb_id,
                "generation": cmd["generation"],
                "fence_token": cmd["fence_token"],
                "observed": "Running"
            }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &run_ev)
                .await
                .status,
            200
        );

        let custom_audit = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "sandbox": sb_id,
            "action": "custom.audit.check",
            "actor": "tester",
            "at_unix_ms": 5_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/audit", None, &custom_audit)
                .await
                .status,
            200
        );

        // Physical isolation check: control-plane DB has ZERO audit events!
        let control_state = server.repo.load_state().await.expect("control state");
        assert_eq!(
            control_state.audit_events.len(),
            0,
            "expected control-plane store to contain zero audit events when isolated"
        );
        assert!(audit_db.exists());

        // GET /v1/audit returns lifecycle, metering transition, telemetry, and custom events from audit.db.
        let audit_resp = server
            .dispatch_async("GET", "/v1/audit?tenant=acme", None, b"")
            .await;
        assert_eq!(audit_resp.status, 200);
        let audit_json: serde_json::Value = serde_json::from_slice(&audit_resp.body).expect("json");
        let events = audit_json["events"].as_array().expect("events");
        assert!(
            events.len() >= 5,
            "expected lifecycle + transition + telemetry + custom events, got {}",
            events.len()
        );
        assert!(
            events
                .iter()
                .any(|e| e["action"] == crate::METERING_TELEMETRY_ACTION)
        );
        assert!(
            events
                .iter()
                .any(|e| e["action"] == crate::METERING_STATE_TRANSITION_ACTION)
        );
        assert!(events.iter().any(|e| e["action"] == "custom.audit.check"));

        // GET /v1/metering/usage hydrates seamlessly from isolated audit.db.
        let query_to = super::unix_now_ms().saturating_add(60_000);
        let meter_resp = server
            .dispatch_async(
                "GET",
                &format!("/v1/metering/usage?tenant=acme&from_unix_ms=0&to_unix_ms={query_to}"),
                None,
                b"",
            )
            .await;
        assert_eq!(meter_resp.status, 200);
        let meter_json: serde_json::Value = serde_json::from_slice(&meter_resp.body).expect("json");
        assert_eq!(meter_json["total_proxy_egress_bytes"], 8192);
        assert_eq!(meter_json["total_paused_storage_bytes"], 65536);

        // POST /v1/maintenance/prune prunes aged events from the external audit.db.
        let prune_body = serde_json::to_vec(&serde_json::json!({
            "audit_before_unix_ms": 9_000,
            "max_rows": 100
        }))
        .expect("json");
        let prune_resp = server
            .dispatch_async("POST", "/v1/maintenance/prune", None, &prune_body)
            .await;
        assert_eq!(prune_resp.status, 200);
        let prune_json: serde_json::Value = serde_json::from_slice(&prune_resp.body).expect("json");
        assert_eq!(prune_json["audit_events_deleted"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disabled_audit_store_keeps_control_plane_clean_and_returns_501_for_audit_routes() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-audit-store-dis-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let server = ControlServer::open_local_sqlite(dir.join("control.db"))
            .expect("control sqlite")
            .with_audit_store(std::sync::Arc::new(crate::DisabledAuditStore));

        let ver: serde_json::Value = serde_json::from_slice(
            &server
                .dispatch_async("GET", "/v1/version", None, b"")
                .await
                .body,
        )
        .expect("version");
        assert_eq!(ver["audit_store"], "disabled");
        assert_eq!(ver["audit_store_enabled"], false);
        assert_eq!(
            server
                .dispatch_async("GET", "/readyz", None, b"")
                .await
                .status,
            200
        );

        // Explicit /v1/audit endpoints return 501 Not Implemented.
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/audit", None, b"")
                .await
                .status,
            501
        );
        let post_audit = serde_json::to_vec(&serde_json::json!({
            "sandbox": "sb-1",
            "action": "test",
            "actor": "tester",
            "at_unix_ms": 1_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/audit", None, &post_audit)
                .await
                .status,
            501
        );

        // Control-plane sandbox lifecycle still works cleanly with ZERO audit rows stored.
        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "dis-audit-create-1",
            "now_unix_ms": 1_000
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create)
                .await
                .status,
            200
        );
        let state = server.repo.load_state().await.expect("state");
        assert_eq!(state.sandboxes.len(), 1);
        assert_eq!(state.audit_events.len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn zero_db_direct_exec_route_cache_and_zero_db_poll_wakeup() {
        use super::{
            DataRpcResultPayload, ExecSignalEvent, NodeEvent, OutputStream, SandboxDataRpcKind,
            SandboxStateWire, Value, unix_now_ms,
        };
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!(
            "mabox-direct-fastpath-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let server = Arc::new(
            ControlServer::open_local_sqlite(dir.join("control.db")).expect("control sqlite"),
        );
        let now = unix_now_ms();

        // 1. Register direct-exec-capable worker and start a sandbox.
        let reg = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "node-fast".to_owned(),
                capacity_cpu: 4,
                capacity_memory_mib: 4096,
                now_unix_ms: now,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 4,
                physical_memory_mib: 4096,
                pool: "default".to_owned(),
                supports_direct_exec: true,
                ..Default::default()
            })
            .await
            .expect("register worker");
        assert_eq!(reg.commands.len(), 0);

        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-fast",
            "sandbox": "sb-fast",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "fast-create-1",
            "now_unix_ms": now
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create_body)
                .await
                .status,
            200
        );
        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-fast",
            "sandbox": "sb-fast",
            "node_id": "node-fast",
            "expected_revision": 1,
            "idempotency_key": "fast-assign-1"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign_body)
                .await
                .status,
            200
        );
        let poll_start = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "node-fast".to_owned(),
                capacity_cpu: 4,
                capacity_memory_mib: 4096,
                now_unix_ms: now + 10,
                wait_ms: Some(0),
                pool: "default".to_owned(),
                supports_direct_exec: true,
                ..Default::default()
            })
            .await
            .expect("poll start");
        assert_eq!(poll_start.commands.len(), 1);
        let start_cmd = &poll_start.commands[0].request.command;
        server
            .apply_node_event_typed(
                "t-fast",
                "sb-fast",
                &NodeEvent {
                    operation_id: start_cmd.operation_id.clone(),
                    sandbox: "sb-fast".to_owned(),
                    generation: start_cmd.generation,
                    fence_token: start_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
                None,
                None,
            )
            .await
            .expect("running event");

        let ops_before = server
            .repo
            .load_state()
            .await
            .expect("state")
            .operations
            .len();

        // 2. Spawn long-polling worker answering direct exec RPCs + signals.
        let srv_worker = Arc::clone(&server);
        let worker_task = tokio::spawn(async move {
            let mut handled_execs = 0_usize;
            let mut handled_signals = 0_usize;
            while handled_execs < 3 || handled_signals < 1 {
                let out = srv_worker
                    .poll_node_all_typed(super::TypedNodePoll {
                        node_id: "node-fast".to_owned(),
                        capacity_cpu: 4,
                        capacity_memory_mib: 4096,
                        now_unix_ms: unix_now_ms(),
                        wait_ms: Some(3_000),
                        pool: "default".to_owned(),
                        supports_direct_exec: true,
                        ..Default::default()
                    })
                    .await
                    .expect("worker poll");
                for sig in out.exec_signals {
                    handled_signals += 1;
                    let _ = srv_worker.apply_exec_signal_event_typed(ExecSignalEvent {
                        signal_id: sig.signal_id,
                        operation_id: sig.operation_id,
                        delivered: true,
                        pid: Some(777),
                        error: None,
                    });
                }
                for rpc in out.data_rpcs {
                    handled_execs += 1;
                    if let SandboxDataRpcKind::Exec {
                        operation_id,
                        program,
                        args,
                        ..
                    } = rpc.kind
                    {
                        if program == "slow" {
                            let srv_bg = Arc::clone(&srv_worker);
                            let rpc_id = rpc.rpc_id;
                            tokio::spawn(async move {
                                srv_bg.push_exec_chunk_typed(
                                    &operation_id,
                                    OutputStream::Stdout,
                                    b"streaming-part\n".to_vec(),
                                );
                                tokio::time::sleep(Duration::from_millis(120)).await;
                                let _ = srv_bg.complete_data_rpc_typed(
                                    &rpc_id,
                                    DataRpcResultPayload::Exec {
                                        stdout: b"streaming-part\ndone\n".to_vec(),
                                        stderr: Vec::new(),
                                        exit_code: Some(0),
                                        error: None,
                                    },
                                );
                            });
                        } else {
                            let out_text = format!("ok:{program}:{}\n", args.join(","));
                            let _ = srv_worker.complete_data_rpc_typed(
                                &rpc.rpc_id,
                                DataRpcResultPayload::Exec {
                                    stdout: out_text.into_bytes(),
                                    stderr: Vec::new(),
                                    exit_code: Some(0),
                                    error: None,
                                },
                            );
                        }
                    }
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(25)).await;

        // 3. Two fast direct execs (one without expected_revision, one with exact revision=3)
        //    plus an idempotency replay of the first!
        let exec1 = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-fast",
            "sandbox": "sb-fast",
            "idempotency_key": "direct-idem-1",
            "request_id": 1,
            "program": "echo",
            "args": ["hello"],
            "wait_ms": 5_000
        }))
        .expect("json");
        let resp1 = server
            .dispatch_async("POST", "/v1/exec", None, &exec1)
            .await;
        assert_eq!(resp1.status, 200);
        let j1: Value = serde_json::from_slice(&resp1.body).expect("j1");
        assert_eq!(j1["phase"], "Succeeded");
        assert_eq!(j1["replayed"], false);
        assert!(
            j1["operation_id"]
                .as_str()
                .expect("id")
                .starts_with("dexec-")
        );
        assert_eq!(j1["sandbox"]["revision"], 3);
        let stdout1: Vec<u8> = j1["result"]["stdout"]
            .as_array()
            .expect("bytes")
            .iter()
            .map(|v| u8::try_from(v.as_u64().expect("u8")).expect("byte"))
            .collect();
        assert_eq!(stdout1, b"ok:echo:hello\n");

        // Idempotency replay returns the exact same operation_id with replayed=true without waking worker.
        let replay1 = server
            .dispatch_async("POST", "/v1/exec", None, &exec1)
            .await;
        assert_eq!(replay1.status, 200);
        let jr1: Value = serde_json::from_slice(&replay1.body).expect("jr1");
        assert_eq!(jr1["replayed"], true);
        assert_eq!(jr1["operation_id"], j1["operation_id"]);

        // Second direct exec with explicit matching expected_revision=3 (like Python & TS SDKs!).
        let exec2 = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-fast",
            "sandbox": "sb-fast",
            "expected_revision": 3,
            "idempotency_key": "direct-idem-2",
            "request_id": 2,
            "program": "uname",
            "args": ["-a"],
            "wait_ms": 5_000
        }))
        .expect("json");
        let resp2 = server
            .dispatch_async("POST", "/v1/exec", None, &exec2)
            .await;
        assert_eq!(resp2.status, 200);
        let j2: Value = serde_json::from_slice(&resp2.body).expect("j2");
        assert_eq!(j2["phase"], "Succeeded");
        assert_eq!(j2["sandbox"]["revision"], 3);

        // 4. Slow direct exec exceeds initial wait_ms=30 -> GET /v1/exec/{id}, /signal, /stream all work with 0 DB rows!
        let exec3 = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-fast",
            "sandbox": "sb-fast",
            "idempotency_key": "direct-idem-3",
            "request_id": 3,
            "program": "slow",
            "args": [],
            "wait_ms": 30
        }))
        .expect("json");
        let resp3 = server
            .dispatch_async("POST", "/v1/exec", None, &exec3)
            .await;
        assert_eq!(resp3.status, 200);
        let j3: Value = serde_json::from_slice(&resp3.body).expect("j3");
        let slow_op = j3["operation_id"].as_str().expect("slow op").to_owned();
        assert_eq!(j3["phase"], "Running");

        let sig_resp = server
            .dispatch_async(
                "POST",
                &format!("/v1/exec/{slow_op}/signal?wait_ms=3000"),
                None,
                br#"{"signal":"SIGTERM"}"#,
            )
            .await;
        assert_eq!(sig_resp.status, 200);
        let sig_json: Value = serde_json::from_slice(&sig_resp.body).expect("sig");
        assert_eq!(sig_json["delivered"], true);
        assert_eq!(sig_json["pid"], 777);

        let wait_resp = server
            .dispatch_async(
                "GET",
                &format!("/v1/exec/{slow_op}?wait_ms=3000"),
                None,
                b"",
            )
            .await;
        assert_eq!(wait_resp.status, 200);
        let wait_json: Value = serde_json::from_slice(&wait_resp.body).expect("wait");
        assert_eq!(wait_json["phase"], "Succeeded");
        assert_eq!(wait_json["result"]["exit_code"], 0);

        let stream_resp = server
            .dispatch_async("GET", &format!("/v1/exec/{slow_op}/stream"), None, b"")
            .await;
        assert_eq!(stream_resp.status, 200);
        let stream_text = String::from_utf8_lossy(&stream_resp.body);
        assert!(stream_text.contains("\"kind\":\"accepted\""));
        assert!(stream_text.contains("\"kind\":\"finished\""));

        worker_task.await.expect("worker finished");

        // 5. Verify ZERO new operations were written to the DB!
        let ops_after = server
            .repo
            .load_state()
            .await
            .expect("state")
            .operations
            .len();
        assert_eq!(
            ops_after, ops_before,
            "zero-DB direct execs must not persist operations to the database"
        );

        // 6. Verify Prometheus metrics recorded direct execs, route cache hits, and zero-DB poll wakeups!
        let metrics_resp = server.dispatch_async("GET", "/metrics", None, b"").await;
        assert_eq!(metrics_resp.status, 200);
        let metrics_text = String::from_utf8_lossy(&metrics_resp.body);
        assert!(
            metrics_text.contains("mabox_control_direct_execs_total 3"),
            "expected 3 direct execs in /metrics, got:\n{metrics_text}"
        );
        assert!(
            !metrics_text.contains("mabox_control_route_cache_hits_total 0\n"),
            "expected route cache hits > 0"
        );
        assert!(
            !metrics_text.contains("mabox_control_zero_db_poll_wakeups_total 0\n"),
            "expected zero-DB poll wakeups > 0"
        );

        // 7. Stale expected_revision must still fall back to DB and return 409 conflict!
        let stale_exec = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-fast",
            "sandbox": "sb-fast",
            "expected_revision": 999,
            "idempotency_key": "stale-rev-1",
            "request_id": 4,
            "program": "echo",
            "args": ["nope"],
            "wait_ms": 5_000
        }))
        .expect("json");
        let stale_resp = server
            .dispatch_async("POST", "/v1/exec", None, &stale_exec)
            .await;
        assert_eq!(stale_resp.status, 409);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn template_prewarm_api_chbl_heat_replication_and_in_flight_affinity() {
        use super::unix_now_ms;
        use crate::TemplatePrewarmResponse;
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!(
            "mabox-prewarm-e2e-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let server = Arc::new(
            ControlServer::open_local_sqlite(dir.join("control.db")).expect("control sqlite"),
        );
        let now = unix_now_ms();

        // Register 3 healthy nodes in the default pool.
        for node_id in ["node-a", "node-b", "node-c"] {
            let reg = server
                .poll_node_all_typed(super::TypedNodePoll {
                    node_id: node_id.to_owned(),
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    now_unix_ms: now,
                    restarted: true,
                    wait_ms: Some(0),
                    physical_cpu: 16,
                    physical_memory_mib: 32_768,
                    pool: "default".to_owned(),
                    ..Default::default()
                })
                .await
                .expect("register worker");
            assert_eq!(reg.artifact_prewarms.len(), 0);
        }

        // Create a pre-built Ready template with rootfs digest + golden snapshot + auto_prewarm=false.
        let rootfs_digest = "a".repeat(64);
        let create_tpl = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "py-ml",
            "build": false,
            "rootfs_digest": rootfs_digest,
            "golden_snapshot": {
                "source_sandbox": "tmpl-py-ml-v1",
                "checkpoint_id": "golden-v1"
            },
            "spec": {
                "base_image": "python:3.12-slim",
                "vcpu_count": 2,
                "memory_mib": 1024,
                "auto_prewarm": false
            }
        }))
        .expect("json");
        let tpl_resp = server
            .dispatch_async("POST", "/v1/templates", None, &create_tpl)
            .await;
        assert_eq!(
            tpl_resp.status,
            200,
            "create template: {:?}",
            String::from_utf8_lossy(&tpl_resp.body)
        );

        // 1. GET /v1/templates/py-ml/prewarm shows 0 warm nodes and deterministic CHBL Home ring.
        let status_before = server
            .dispatch_async("GET", "/v1/templates/py-ml/prewarm?tenant=acme", None, b"")
            .await;
        assert_eq!(status_before.status, 200);
        let before: TemplatePrewarmResponse =
            serde_json::from_slice(&status_before.body).expect("status before");
        assert_eq!(before.chbl_home_order.len(), 3);
        assert_eq!(before.warm_nodes.len(), 0);
        assert!(!before.ready);
        let home1 = before.chbl_home_order[0].clone();
        let home2 = before.chbl_home_order[1].clone();
        let home3 = before.chbl_home_order[2].clone();
        let golden_key = "cp:tmpl-py-ml-v1/golden-v1".to_owned();
        assert_eq!(
            before.primary_affinity_key.as_deref(),
            Some(golden_key.as_str())
        );

        // 2. Concurrent POST /v1/templates/py-ml/prewarm?wait_ms=5000 targets ONLY Home #1 (target_nodes=1),
        //    delivers `artifact_prewarms` via `/v1/node/poll`, and wakes immediately when Home #1 heartbeats it.
        let srv_bg = Arc::clone(&server);
        let home1_bg = home1.clone();
        let golden_key_bg = golden_key.clone();
        let rootfs_digest_bg = rootfs_digest.clone();
        let worker_task = tokio::spawn(async move {
            let poll = srv_bg
                .poll_node_all_typed(super::TypedNodePoll {
                    node_id: home1_bg.clone(),
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    now_unix_ms: unix_now_ms(),
                    wait_ms: Some(3_000),
                    pool: "default".to_owned(),
                    ..Default::default()
                })
                .await
                .expect("home1 poll");
            assert_eq!(
                poll.artifact_prewarms.len(),
                1,
                "Home #1 must receive prewarm dispatch"
            );
            assert_eq!(poll.artifact_prewarms[0].template_id, "py-ml");
            assert_eq!(
                poll.artifact_prewarms[0].rootfs_digest.as_deref(),
                Some(rootfs_digest_bg.as_str())
            );
            // Simulate worker completing prewarm and advertising cached_artifacts on next poll.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = srv_bg
                .poll_node_all_typed(super::TypedNodePoll {
                    node_id: home1_bg,
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    now_unix_ms: unix_now_ms(),
                    wait_ms: Some(0),
                    pool: "default".to_owned(),
                    cached_artifacts: vec![rootfs_digest_bg, golden_key_bg],
                    ..Default::default()
                })
                .await
                .expect("home1 heartbeat warm");
        });

        let prewarm_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "target_nodes": 1
        }))
        .expect("json");
        let prewarm_resp = server
            .dispatch_async(
                "POST",
                "/v1/templates/py-ml/prewarm?tenant=acme&wait_ms=5000",
                None,
                &prewarm_body,
            )
            .await;
        assert_eq!(
            prewarm_resp.status,
            200,
            "prewarm wait_ms should return 200 ready: {}",
            String::from_utf8_lossy(&prewarm_resp.body)
        );
        let prewarm_json: TemplatePrewarmResponse =
            serde_json::from_slice(&prewarm_resp.body).expect("prewarm resp");
        assert!(prewarm_json.ready);
        assert_eq!(prewarm_json.warm_nodes, vec![home1.clone()]);
        assert_eq!(prewarm_json.pending_nodes.len(), 0);
        worker_task.await.expect("worker task");

        // Verify Home #2 did NOT get a spurious prewarm dispatch when target_nodes=1.
        let home2_idle = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: home2.clone(),
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                now_unix_ms: unix_now_ms(),
                wait_ms: Some(0),
                pool: "default".to_owned(),
                ..Default::default()
            })
            .await
            .expect("home2 idle");
        assert_eq!(home2_idle.artifact_prewarms.len(), 0);

        // 3. Automatic Hot-Template Replication: 4 template launches bump 15-min heat to >= 4,
        //    automatically scaling desired replicas 1 -> 2 and dispatching prewarm to Home #2!
        for i in 0..4 {
            let create_sb = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "acme",
                "sandbox": format!("sb-hot-{i}"),
                "spec": {
                    "image_ref": format!("cas://{rootfs_digest}"),
                    "vcpu_count": 2,
                    "memory_mib": 1024,
                    "hard_ttl_ms": 600_000,
                    "lease_ttl_ms": 300_000,
                    "renewal_window_ms": 30_000
                },
                "policy": {
                    "template": "py-ml"
                },
                "idempotency_key": format!("hot-create-{i}"),
                "now_unix_ms": unix_now_ms()
            }))
            .expect("json");
            let r = server
                .dispatch_async("POST", "/v1/command", None, &create_sb)
                .await;
            assert_eq!(r.status, 200);
        }

        let home2_hot = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: home2.clone(),
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                now_unix_ms: unix_now_ms(),
                wait_ms: Some(0),
                pool: "default".to_owned(),
                ..Default::default()
            })
            .await
            .expect("home2 hot poll");
        assert_eq!(
            home2_hot.artifact_prewarms.len(),
            1,
            "4 launches must trigger automatic hot-template replication onto Home #2"
        );
        assert_eq!(home2_hot.artifact_prewarms[0].template_id, "py-ml");

        let status_hot = server
            .dispatch_async("GET", "/v1/templates/py-ml/prewarm?tenant=acme", None, b"")
            .await;
        assert_eq!(status_hot.status, 200);
        let hot_view: TemplatePrewarmResponse =
            serde_json::from_slice(&status_hot.body).expect("hot view");
        assert_eq!(hot_view.heat_launches_15m, 4);
        assert_eq!(hot_view.desired_auto_replicas, 2);

        // 4. Scale-out prewarm: create an `auto_prewarm=true` template with `prewarm_replicas=3`;
        //    when a brand-new node joins (`restarted=true`), it automatically receives prewarm if
        //    it lands in the template's CHBL Home set!
        let auto_tpl = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "node-js-auto",
            "build": false,
            "rootfs_digest": "b".repeat(64),
            "spec": {
                "base_image": "node:22-alpine",
                "vcpu_count": 1,
                "memory_mib": 512,
                "auto_prewarm": true,
                "prewarm_replicas": 4
            }
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &auto_tpl)
                .await
                .status,
            200
        );
        // Drain existing nodes' initial auto-prewarm dispatches.
        for n in [&home1, &home2, &home3] {
            let _ = server
                .poll_node_all_typed(super::TypedNodePoll {
                    node_id: n.clone(),
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    now_unix_ms: unix_now_ms(),
                    wait_ms: Some(0),
                    pool: "default".to_owned(),
                    ..Default::default()
                })
                .await
                .expect("drain");
        }
        // New node-d joins pool -> automatically gets prewarm for `node-js-auto`!
        let join_poll = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "node-d".to_owned(),
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                now_unix_ms: unix_now_ms(),
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 16,
                physical_memory_mib: 32_768,
                pool: "default".to_owned(),
                ..Default::default()
            })
            .await
            .expect("node-d join");
        assert!(
            join_poll
                .artifact_prewarms
                .iter()
                .any(|d| d.template_id == "node-js-auto"),
            "newly joined node-d must automatically receive prewarm for auto_prewarm template, got {:?}",
            join_poll.artifact_prewarms
        );

        // 5. Optimistic in-flight affinity: two back-to-back auto-scheduled creates for a brand-new
        //    cold artifact digest (not yet heartbeated by any node) both land on the SAME CHBL Home node!
        let cold_digest = "c".repeat(64);
        let mut chosen_nodes = Vec::new();
        for i in 0..2 {
            let create_cold = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "acme",
                "sandbox": format!("sb-cold-stampede-{i}"),
                "spec": {
                    "image_ref": format!("cas://{cold_digest}"),
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "hard_ttl_ms": 600_000,
                    "lease_ttl_ms": 300_000,
                    "renewal_window_ms": 30_000
                },
                "idempotency_key": format!("cold-create-{i}"),
                "now_unix_ms": unix_now_ms()
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &create_cold)
                    .await
                    .status,
                200
            );
            let assign_cold = serde_json::to_vec(&serde_json::json!({
                "op": "assign",
                "tenant": "acme",
                "sandbox": format!("sb-cold-stampede-{i}"),
                "node_id": "auto",
                "expected_revision": 1,
                "idempotency_key": format!("cold-assign-{i}")
            }))
            .expect("json");
            let assign_resp = server
                .dispatch_async("POST", "/v1/command", None, &assign_cold)
                .await;
            assert_eq!(assign_resp.status, 200);
            let sb_name = format!("sb-cold-stampede-{i}");
            let st = server.repo.load_state().await.expect("state");
            let assigned = st
                .sandboxes
                .iter()
                .find(|s| s.tenant == "acme" && s.sandbox == sb_name)
                .and_then(|s| s.assigned_node.clone())
                .expect("assigned_node");
            chosen_nodes.push(assigned);
        }
        assert_eq!(
            chosen_nodes[0], chosen_nodes[1],
            "concurrent cold launches must converge on the same CHBL Home node via optimistic in-flight affinity"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cloud_http_schedule_and_explicit_assign_enforce_isolation_policy_and_container_gate() {
        use super::unix_now_ms;
        use crate::{
            CloudIsolationPolicy, IsolationClass, RuntimeCapability, default_micro_vm_capabilities,
        };

        let dir = std::env::temp_dir().join(format!(
            "mabox-isolation-http-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let mut server =
            ControlServer::open_local_sqlite(dir.join("control.db")).expect("control sqlite");
        server.config.cloud_isolation_policy = Some(CloudIsolationPolicy {
            allowed_classes: vec![
                IsolationClass::Container,
                IsolationClass::UserKernel,
                IsolationClass::MicroVm,
            ],
            trusted_internal_cluster: false,
        });
        let now = unix_now_ms();

        // Register a container node locked to tenant "acme" and a MicroVM KVM node.
        server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "w-container".to_owned(),
                capacity_cpu: 8,
                capacity_memory_mib: 8_192,
                now_unix_ms: now,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 8,
                physical_memory_mib: 8_192,
                pool: "default".to_owned(),
                isolation_classes: vec![IsolationClass::Container],
                capabilities: vec![
                    RuntimeCapability::InvokeHttp,
                    RuntimeCapability::PosixExec,
                    RuntimeCapability::FilesystemRpc,
                    RuntimeCapability::SubCoreCpu,
                ],
                capacity_cpu_millicores: 8_000,
                trusted_tenant_scope: Some("acme".to_owned()),
                ..Default::default()
            })
            .await
            .expect("register container worker");
        server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "w-kvm".to_owned(),
                capacity_cpu: 8,
                capacity_memory_mib: 8_192,
                now_unix_ms: now,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 8,
                physical_memory_mib: 8_192,
                pool: "default".to_owned(),
                isolation_classes: vec![IsolationClass::MicroVm],
                capabilities: default_micro_vm_capabilities(),
                capacity_cpu_millicores: 8_000,
                ..Default::default()
            })
            .await
            .expect("register kvm worker");

        // 1) MicroVM sandbox explicitly assigned to w-container fails closed (400).
        let create_micro = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-micro-http",
            "spec": {
                "image_ref": "alpine:3.20",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "idempotency_key": "iso-micro-create",
            "now_unix_ms": now
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create_micro)
                .await
                .status,
            200
        );
        let assign_bad_node = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "acme",
            "sandbox": "sb-micro-http",
            "node_id": "w-container",
            "expected_revision": 1,
            "idempotency_key": "iso-micro-assign-bad"
        }))
        .expect("json");
        let bad_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_bad_node)
            .await;
        assert_eq!(
            bad_resp.status,
            400,
            "explicit assign of MicroVM sandbox onto Container node must fail closed: {}",
            String::from_utf8_lossy(&bad_resp.body)
        );

        // Auto assign lands on w-kvm.
        let assign_auto = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "acme",
            "sandbox": "sb-micro-http",
            "node_id": "auto",
            "expected_revision": 1,
            "idempotency_key": "iso-micro-assign-auto"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign_auto)
                .await
                .status,
            200
        );
        let state = server.repo.load_state().await.expect("state");
        assert_eq!(
            state
                .sandboxes
                .iter()
                .find(|s| s.sandbox == "sb-micro-http")
                .and_then(|s| s.assigned_node.as_deref()),
            Some("w-kvm")
        );

        // 2) Unauthorized tenant "mallory" requesting PinExact(Container) fails closed on BOTH
        //    auto-schedule AND explicit assign to w-container.
        let create_mallory = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "mallory",
            "sandbox": "sb-mallory-container",
            "spec": {
                "image_ref": "alpine:3.20",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5000
            },
            "policy": {
                "isolation": {
                    "min_class": "container",
                    "upgrade_policy": "pin_exact",
                    "required_capabilities": ["invoke_http"]
                }
            },
            "idempotency_key": "iso-mallory-create",
            "now_unix_ms": now
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &create_mallory)
                .await
                .status,
            200
        );
        let assign_mallory_explicit = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "mallory",
            "sandbox": "sb-mallory-container",
            "node_id": "w-container",
            "expected_revision": 1,
            "idempotency_key": "iso-mallory-explicit"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign_mallory_explicit)
                .await
                .status,
            400
        );

        let sched_mallory = serde_json::to_vec(&serde_json::json!({
            "tenant": "mallory",
            "vcpu_count": 1,
            "memory_mib": 256,
            "now_unix_ms": now,
            "isolation": {
                "min_class": "container",
                "upgrade_policy": "pin_exact",
                "required_capabilities": ["invoke_http"]
            }
        }))
        .expect("json");
        let sched_mallory_resp = server
            .dispatch_async("POST", "/v1/schedule", None, &sched_mallory)
            .await;
        assert_eq!(sched_mallory_resp.status, 200);
        let mallory_json: serde_json::Value =
            serde_json::from_slice(&sched_mallory_resp.body).expect("json");
        assert!(mallory_json["node"].is_null());

        // 3) Trusted tenant "acme" scheduling PinExact(Container) selects w-container.
        let sched_acme = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "vcpu_count": 1,
            "cpu_millicores": 250,
            "memory_mib": 256,
            "now_unix_ms": now,
            "isolation": {
                "min_class": "container",
                "upgrade_policy": "pin_exact",
                "required_capabilities": ["invoke_http"]
            }
        }))
        .expect("json");
        let sched_acme_resp = server
            .dispatch_async("POST", "/v1/schedule", None, &sched_acme)
            .await;
        assert_eq!(sched_acme_resp.status, 200);
        let acme_json: serde_json::Value =
            serde_json::from_slice(&sched_acme_resp.body).expect("json");
        assert_eq!(acme_json["node"]["id"], "w-container");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn serverless_services_http_lifecycle_domain_isolation_and_multi_edge_scale_demand() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-http-services-{}-{}",
            std::process::id(),
            super::unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let mut server = ControlServer::open_local_sqlite(dir.join("control.db")).expect("sqlite");
        server.config.preview_domain = "apps.mabox.dev".to_owned();

        // 1. POST /v1/services creates service + initial rev-1 + default domain.
        let create_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "service_id": "payments",
            "auth_mode": "public",
            "revision": {
                "revision_id": "rev-1",
                "template_id": "tpl-payments",
                "port": 8080,
                "scaling": {
                    "min_replicas": 0,
                    "max_replicas": 4,
                    "target_concurrency": 10,
                    "hard_concurrency": 20,
                    "scale_down_stabilization_window_ms": 60_000
                }
            }
        }))
        .expect("json");
        let created = server
            .dispatch_async("POST", "/v1/services", None, &create_body)
            .await;
        assert_eq!(created.status, 200);
        let created_json: serde_json::Value =
            serde_json::from_slice(&created.body).expect("parse created");
        assert_eq!(
            created_json["service"]["domains"][0],
            "payments.acme.apps.mabox.dev"
        );
        assert_eq!(created_json["service"]["traffic"][0]["weight"], 100);

        // 2. Cross-tenant hijack of payments.acme.apps.mabox.dev is rejected.
        let hijack_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "evil",
            "service_id": "payments",
            "domains": ["payments.acme.apps.mabox.dev"]
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/services", None, &hijack_body)
                .await
                .status,
            400
        );

        // 3. Publish immutable rev-2 and split traffic 75 / 25.
        let rev2_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "revision_id": "rev-2",
            "template_id": "tpl-payments-v2",
            "port": 8080
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/services/payments/revisions", None, &rev2_body)
                .await
                .status,
            201
        );

        let split_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "traffic": [
                { "revision_id": "rev-1", "weight": 75 },
                { "revision_id": "rev-2", "weight": 25 }
            ]
        }))
        .expect("json");
        let split_resp = server
            .dispatch_async("POST", "/v1/services/payments/traffic", None, &split_body)
            .await;
        assert_eq!(split_resp.status, 200);

        // 4. Register ready replica on rev-1 and query GET /v1/ingress/service-route.
        let rep_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "revision_id": "rev-1",
            "sandbox_id": "sb-pay-1",
            "node_id": "worker-gvisor-1",
            "isolation_class": "user_kernel",
            "health_state": "ready"
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/services/payments/replicas", None, &rep_body)
                .await
                .status,
            200
        );

        let route_resp = server
            .dispatch_async(
                "GET",
                "/v1/ingress/service-route?host=payments.acme.apps.mabox.dev",
                None,
                b"",
            )
            .await;
        assert_eq!(route_resp.status, 200);
        let route_json: serde_json::Value =
            serde_json::from_slice(&route_resp.body).expect("route json");
        assert_eq!(route_json["service_id"], "payments");
        assert_eq!(route_json["revisions"].as_array().expect("revs").len(), 2);
        assert_eq!(
            route_json["revisions"][0]["replicas"][0]["sandbox_id"],
            "sb-pay-1"
        );

        // 5. Multi-Edge scale-demand coalescing and stabilization window.
        let d1_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "edge_id": "edge-a",
            "revision_id": "rev-1",
            "inflight": 15,
            "queued": 5,
            "observed_unix_ms": 50_000
        }))
        .expect("json");
        let d1_resp = server
            .dispatch_async("POST", "/v1/services/payments/scale-demand", None, &d1_body)
            .await;
        assert_eq!(d1_resp.status, 200);
        let d1_json: serde_json::Value = serde_json::from_slice(&d1_resp.body).expect("d1");
        assert_eq!(d1_json["stabilized_desired_replicas"], 2);
        assert_eq!(d1_json["current_ready_replicas"], 1);
        assert_eq!(d1_json["scale_up_delta"], 1);

        // 6. DELETE /v1/services/payments cleans up service and route table.
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/services/payments?tenant=acme", None, b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/ingress/service-route?host=payments.acme.apps.mabox.dev",
                    None,
                    b"",
                )
                .await
                .status,
            404
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn service_reconciler_scales_up_promotes_ready_drains_and_destroys_real_sandboxes() {
        use super::make_key;
        use crate::{NodeEvent, NodeHeartbeatMetrics, NodeId, SandboxStateWire};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-svc-reconciler-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let server = ControlServer::open_local_sqlite(dir.join("control.db")).expect("sqlite");

        // 1. Register a live MicroVm worker node via heartbeat.
        let base_now = super::unix_now_ms();
        let node_id = NodeId::new("node-svc-1").expect("node");
        server
            .repo
            .heartbeat_with_metrics(
                &node_id,
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8192,
                    physical_cpu: 8,
                    physical_memory_mib: 8192,
                    isolation_classes: vec![mabox_core::IsolationClass::MicroVm],
                    capabilities: crate::default_micro_vm_capabilities(),
                    ..NodeHeartbeatMetrics::default()
                },
                base_now,
            )
            .await
            .expect("heartbeat");

        // 2. Deploy a scale-to-zero Serverless Service (min=0, max=3, target_concurrency=2).
        let deploy_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "service_id": "checkout",
            "domains": ["checkout.acme.apps.mabox.dev"],
            "revision": {
                "revision_id": "rev-1",
                "template_id": "node22-web",
                "port": 8080,
                "spec": { "image_ref": "/rootfs.ext4", "vcpu_count": 1, "memory_mib": 256 },
                "scaling": {
                    "min_replicas": 0,
                    "max_replicas": 3,
                    "target_concurrency": 2,
                    "hard_concurrency": 4,
                    "scale_down_stabilization_window_ms": 5_000
                }
            }
        }))
        .expect("deploy body");
        let deploy_resp = server
            .dispatch_async("POST", "/v1/services", None, &deploy_body)
            .await;
        assert_eq!(deploy_resp.status, 200);

        // 3. Edge reports scale-demand (queued=3 -> desired=2 replicas); handler
        // immediately runs ServiceReconciler to create & assign 2 real sandboxes!
        let demand_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "edge_id": "edge-1",
            "revision_id": "rev-1",
            "inflight": 0,
            "queued": 3,
            "observed_unix_ms": 11_000
        }))
        .expect("demand body");
        let demand_resp = server
            .dispatch_async(
                "POST",
                "/v1/services/checkout/scale-demand",
                None,
                &demand_body,
            )
            .await;
        assert_eq!(demand_resp.status, 200);

        let replicas_starting = server.runtime.services.list_replicas("acme", "checkout");
        assert_eq!(replicas_starting.len(), 2);
        for rep in &replicas_starting {
            assert_eq!(rep.health_state, crate::ReplicaHealthState::Starting);
            assert_eq!(rep.node_id.as_deref(), Some("node-svc-1"));
        }

        // 4. Simulate worker reporting Running events for both provisioned sandboxes.
        let dispatches = server
            .repo
            .pending_dispatches(&node_id)
            .await
            .expect("pending dispatches");
        assert_eq!(dispatches.0.len(), 2);
        for disp in dispatches.0 {
            let key = make_key(&disp.tenant, &disp.request.command.sandbox).expect("key");
            server
                .repo
                .apply_node_event(
                    &key,
                    &NodeEvent {
                        operation_id: disp.request.command.operation_id,
                        sandbox: disp.request.command.sandbox,
                        observed: SandboxStateWire::Running,
                        generation: disp.request.command.generation,
                        fence_token: disp.request.command.fence_token,
                        checkpoint: None,
                        error: None,
                    },
                )
                .await
                .expect("apply running");
        }

        let after_demand = super::unix_now_ms();
        let promote_report = server
            .reconcile_services_tick_with_grace(after_demand + 2_000, 1_000, 5_000)
            .await;
        assert_eq!(promote_report.replicas_promoted_ready, 2);
        let route = server
            .runtime
            .services
            .resolve_service_route("checkout.acme.apps.mabox.dev")
            .expect("route");
        let ready_count = route.revisions[0]
            .replicas
            .iter()
            .filter(|r| r.health_state == crate::ReplicaHealthState::Ready)
            .count();
        assert_eq!(ready_count, 2);

        // 5. Advance time past demand TTL (15s) and scale-down stabilization (5s) ->
        // reconciler drains both excess replicas, then after drain_grace_ms destroys them!
        let drain_report = server
            .reconcile_services_tick_with_grace(after_demand + 30_000, 1_000, 5_000)
            .await;
        assert_eq!(drain_report.replicas_drained, 2);
        assert_eq!(drain_report.replicas_destroyed, 0);

        let destroy_report = server
            .reconcile_services_tick_with_grace(after_demand + 32_000, 1_000, 5_000)
            .await;
        assert_eq!(destroy_report.replicas_destroyed, 2);
        assert_eq!(
            server
                .runtime
                .services
                .list_replicas("acme", "checkout")
                .len(),
            0
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn builtin_profiles_default_autopause_off_and_explicit_disable_overrides_defaults() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-autopause-defaults-{}-{stamp}",
            std::process::id()
        ));
        let state_path = dir.join("state.json");
        let lsm_dir = super::derive_lsm_dir(&state_path);

        // 1. Built-in profiles (coding-agent, browser-agent, data-sandbox) MUST default autopause OFF.
        let server_default = ControlServer::build_with_config(
            state_path.clone(),
            Some(lsm_dir.clone()),
            None,
            DatabaseSchema::Lsm,
            false,
            super::ServerConfig::from_mode(false, None),
        )
        .expect("default server");
        for profile in ["coding-agent", "browser-agent", "data-sandbox"] {
            let create_req = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "acme",
                "sandbox": format!("sb-{profile}"),
                "profile": profile,
                "spec": {
                    "image_ref": "/rootfs.ext4",
                    "vcpu_count": 2,
                    "memory_mib": 1024,
                    "renewal_window_ms": 5_000,
                },
                "idempotency_key": format!("idem-{profile}"),
                "now_unix_ms": 1_000,
            }))
            .expect("json");
            let resp = server_default
                .dispatch_async("POST", "/v1/command", None, &create_req)
                .await;
            assert_eq!(resp.status, 200, "create {profile} failed");
            let body: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
            assert_eq!(
                body["sandbox"]["policy"]["autopause"]["enabled"], false,
                "built-in profile {profile} must default autopause.enabled to false"
            );
        }

        // 2. When custom profile OR server default configures `default_autopause_idle_ttl_ms`,
        //    omitting `autopause` inherits the default, while explicit `autopause: { enabled: false }`
        //    MUST preserve `enabled: false` in both top-level `policy` and `spec.policy`.
        let dir2 = std::env::temp_dir().join(format!(
            "mabox-autopause-explicit-off-{}-{stamp}",
            std::process::id()
        ));
        let state_path2 = dir2.join("state.json");
        let lsm_dir2 = super::derive_lsm_dir(&state_path2);
        let mut config = super::ServerConfig::from_mode(false, None);
        config.default_autopause_idle_ttl_ms = Some(15_000);
        config.profiles = super::ProfileCatalog::from_json_overlay(
            r#"[{
                "name": "custom-idle",
                "description": "Custom profile with default autopause",
                "default_vcpu_count": 1,
                "default_memory_mib": 256,
                "default_autopause_idle_ttl_ms": 45000
            }]"#,
        )
        .expect("custom overlay");
        let server_with_defaults = ControlServer::build_with_config(
            state_path2,
            Some(lsm_dir2),
            None,
            DatabaseSchema::Lsm,
            false,
            config,
        )
        .expect("server with defaults");

        // 2a. Omitting autopause with custom profile inherits profile default (45s).
        let req_inherit = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-inherit",
            "profile": "custom-idle",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5_000,
            },
            "idempotency_key": "idem-inherit",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server_with_defaults
            .dispatch_async("POST", "/v1/command", None, &req_inherit)
            .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(body["sandbox"]["policy"]["autopause"]["enabled"], true);
        assert_eq!(
            body["sandbox"]["policy"]["autopause"]["idle_ttl_ms"],
            45_000
        );

        // 2b. Explicit top-level `policy.autopause: { enabled: false }` overrides BOTH profile & server defaults.
        let req_explicit_top = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-explicit-top-off",
            "profile": "custom-idle",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5_000,
            },
            "policy": {
                "autopause": { "enabled": false }
            },
            "idempotency_key": "idem-explicit-top-off",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server_with_defaults
            .dispatch_async("POST", "/v1/command", None, &req_explicit_top)
            .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(
            body["sandbox"]["policy"]["autopause"]["enabled"], false,
            "explicit policy.autopause.enabled=false must override profile and server defaults"
        );

        // 2c. Explicit `spec.policy.autopause: { enabled: false }` overrides server default too.
        let req_explicit_spec = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-explicit-spec-off",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5_000,
                "policy": {
                    "autopause": { "enabled": false }
                }
            },
            "idempotency_key": "idem-explicit-spec-off",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server_with_defaults
            .dispatch_async("POST", "/v1/command", None, &req_explicit_spec)
            .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(
            body["sandbox"]["policy"]["autopause"]["enabled"], false,
            "explicit spec.policy.autopause.enabled=false must override server defaults"
        );

        // 2d. Explicit `autopause: { enabled: true, idle_ttl_ms: 120000 }` is respected.
        let req_explicit_on = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-explicit-on",
            "profile": "coding-agent",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 1024,
                "renewal_window_ms": 5_000,
            },
            "policy": {
                "autopause": { "enabled": true, "idle_ttl_ms": 120_000 }
            },
            "idempotency_key": "idem-explicit-on",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp = server_with_defaults
            .dispatch_async("POST", "/v1/command", None, &req_explicit_on)
            .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).expect("json");
        assert_eq!(body["sandbox"]["policy"]["autopause"]["enabled"], true);
        assert_eq!(
            body["sandbox"]["policy"]["autopause"]["idle_ttl_ms"],
            120_000
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn cloud_only_create_honors_allowed_rootfs_dirs_and_rejects_escapes() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mabox-http-allowed-rootfs-{}-{stamp}",
            std::process::id()
        ));
        let allowed_dir = root.join("shared-images");
        let outside_dir = root.join("outside");
        std::fs::create_dir_all(&allowed_dir).expect("mkdir allowed");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
        let ok_img = allowed_dir.join("task-001.ext4");
        let bad_img = outside_dir.join("secret.ext4");
        std::fs::write(&ok_img, b"img").expect("write ok");
        std::fs::write(&bad_img, b"bad").expect("write bad");

        let state_path = root.join("state.json");
        let lsm_dir = super::derive_lsm_dir(&state_path);
        let mut config = super::ServerConfig::from_mode(true, Some(PathBuf::from("/rootfs.ext4")));
        config.allowed_rootfs_dirs =
            crate::parse_allowed_rootfs_dirs(Some(allowed_dir.to_str().expect("utf8")))
                .expect("parse allowed dirs");
        let server = ControlServer::build_with_config(
            state_path,
            Some(lsm_dir),
            None,
            DatabaseSchema::Lsm,
            false,
            config,
        )
        .expect("cloud-only server");

        // 1. Valid path inside MABOX_ALLOWED_ROOTFS_DIRS succeeds in cloud_only mode.
        let req_ok = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "rl",
            "sandbox": "sb-allowed-dir",
            "spec": {
                "image_ref": ok_img.to_string_lossy(),
                "vcpu_count": 1,
                "memory_mib": 256,
                "renewal_window_ms": 5_000,
            },
            "idempotency_key": "idem-allowed-dir",
            "now_unix_ms": 1_000,
        }))
        .expect("json");
        let resp_ok = server
            .dispatch_async("POST", "/v1/command", None, &req_ok)
            .await;
        assert_eq!(resp_ok.status, 200);

        // 2. Outside path and traversal attempts are rejected with 400.
        for (idx, rejected_path) in [
            bad_img.to_string_lossy().into_owned(),
            format!("{}/../outside/secret.ext4", allowed_dir.display()),
            "/etc/passwd".to_owned(),
        ]
        .into_iter()
        .enumerate()
        {
            let req_bad = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "rl",
                "sandbox": format!("sb-bad-{idx}"),
                "spec": {
                    "image_ref": rejected_path,
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "renewal_window_ms": 5_000,
                },
                "idempotency_key": format!("idem-bad-{idx}"),
                "now_unix_ms": 1_000,
            }))
            .expect("json");
            let resp_bad = server
                .dispatch_async("POST", "/v1/command", None, &req_bad)
                .await;
            assert_eq!(resp_bad.status, 400);
        }

        #[cfg(unix)]
        {
            let escape_link = allowed_dir.join("escape.ext4");
            std::os::unix::fs::symlink(&bad_img, &escape_link).expect("symlink");
            let req_sym = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "rl",
                "sandbox": "sb-sym-escape",
                "spec": {
                    "image_ref": escape_link.to_string_lossy(),
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "renewal_window_ms": 5_000,
                },
                "idempotency_key": "idem-sym-escape",
                "now_unix_ms": 1_000,
            }))
            .expect("json");
            let resp_sym = server
                .dispatch_async("POST", "/v1/command", None, &req_sym)
                .await;
            assert_eq!(resp_sym.status, 400);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cloud_only_create_and_prewarm_admit_remote_oci_for_non_microvm_and_block_ssrf() {
        use crate::{CloudIsolationPolicy, ControlRepository, ControlStoreRepository};
        use mabox_core::IsolationClass;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let mut server = ControlServer::from_repository(repo).expect("cloud server");
        server.config = super::ServerConfig::from_mode(true, Some(PathBuf::from("/rootfs.ext4")));
        server.config.cloud_isolation_policy = Some(CloudIsolationPolicy {
            allowed_classes: vec![
                IsolationClass::Isolate,
                IsolationClass::Container,
                IsolationClass::UserKernel,
                IsolationClass::MicroVm,
            ],
            trusted_internal_cluster: false,
        });

        // Register a per-tenant crun node so Container scheduling & prewarm succeed.
        let now = super::unix_now_ms();
        server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "crun-acme-1".to_owned(),
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                now_unix_ms: now,
                restarted: true,
                wait_ms: Some(0),
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                pool: "default".to_owned(),
                isolation_classes: vec![IsolationClass::Container],
                capabilities: vec![
                    mabox_core::RuntimeCapability::InvokeHttp,
                    mabox_core::RuntimeCapability::PosixExec,
                    mabox_core::RuntimeCapability::FilesystemRpc,
                    mabox_core::RuntimeCapability::SubCoreCpu,
                ],
                capacity_cpu_millicores: 8_000,
                trusted_tenant_scope: Some("acme".to_owned()),
                ..Default::default()
            })
            .await
            .expect("register container node");

        // 1. Direct remote OCI ref admitted for Container (L1 crun) in cloud_only mode.
        let req_crun = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-oci-crun",
            "spec": {
                "image_ref": "python:3.12-slim",
                "vcpu_count": 1,
                "memory_mib": 512,
                "renewal_window_ms": 5_000,
                "policy": {
                    "isolation": { "min_class": "container", "max_class": "container" }
                }
            },
            "idempotency_key": "idem-oci-crun",
            "now_unix_ms": now,
        }))
        .expect("json");
        let resp_crun = server
            .dispatch_async("POST", "/v1/command", None, &req_crun)
            .await;
        assert_eq!(
            resp_crun.status,
            200,
            "expected remote OCI Container create to succeed: {}",
            String::from_utf8_lossy(&resp_crun.body)
        );

        // 2. Same remote OCI ref MUST remain rejected for default MicroVm (Firecracker).
        let req_microvm = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-oci-microvm",
            "spec": {
                "image_ref": "python:3.12-slim",
                "vcpu_count": 1,
                "memory_mib": 512,
                "renewal_window_ms": 5_000,
            },
            "idempotency_key": "idem-oci-microvm",
            "now_unix_ms": now,
        }))
        .expect("json");
        let resp_microvm = server
            .dispatch_async("POST", "/v1/command", None, &req_microvm)
            .await;
        assert_eq!(resp_microvm.status, 400);

        // 3. SSRF / local layout / plaintext HTTP / bare CAS refs rejected even for Container.
        for (idx, bad_ref) in [
            "oci-layout:///tmp/evil",
            "http://registry.example.com/app:1",
            "169.254.169.254/computeMetadata/v1:latest",
            "metadata.google.internal/v1/token:latest",
            "localhost:5000/app:1",
            "127.0.0.1:5000/app:1",
            "cas://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "/etc/passwd",
        ]
        .iter()
        .enumerate()
        {
            let req_bad = serde_json::to_vec(&serde_json::json!({
                "op": "create",
                "tenant": "acme",
                "sandbox": format!("sb-oci-bad-{idx}"),
                "spec": {
                    "image_ref": bad_ref,
                    "vcpu_count": 1,
                    "memory_mib": 512,
                    "renewal_window_ms": 5_000,
                    "policy": {
                        "isolation": { "min_class": "container", "max_class": "container" }
                    }
                },
                "idempotency_key": format!("idem-oci-bad-{idx}"),
                "now_unix_ms": now,
            }))
            .expect("json");
            let resp_bad = server
                .dispatch_async("POST", "/v1/command", None, &req_bad)
                .await;
            assert_eq!(
                resp_bad.status, 400,
                "expected bad OCI ref {bad_ref:?} to be rejected"
            );
        }

        // 4. Batch prewarm accepts public remote OCI ref and delivers oci_image_ref to worker poll.
        let prewarm_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "pool": "default",
            "items": [
                { "image_ref": "nvcr.io/nvidia/pytorch:24.08-py3" }
            ],
            "now_unix_ms": now + 500,
        }))
        .expect("prewarm json");
        let prewarm_resp = server
            .dispatch_async("POST", "/v1/nodes/prewarm", None, &prewarm_body)
            .await;
        assert_eq!(
            prewarm_resp.status,
            200,
            "expected remote OCI batch prewarm to succeed: {}",
            String::from_utf8_lossy(&prewarm_resp.body)
        );
        let prewarm_json: serde_json::Value =
            serde_json::from_slice(&prewarm_resp.body).expect("prewarm body json");
        assert_eq!(prewarm_json["total_dispatched"], 1);
        assert_eq!(
            prewarm_json["items"][0]["primary_affinity_key"],
            "oci:nvcr.io/nvidia/pytorch:24.08-py3"
        );
        let polled = server
            .poll_node_all_typed(super::TypedNodePoll {
                node_id: "crun-acme-1".to_owned(),
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                now_unix_ms: now + 600,
                wait_ms: Some(0),
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                pool: "default".to_owned(),
                isolation_classes: vec![IsolationClass::Container],
                capacity_cpu_millicores: 8_000,
                trusted_tenant_scope: Some("acme".to_owned()),
                ..Default::default()
            })
            .await
            .expect("poll prewarm dispatch");
        assert_eq!(polled.artifact_prewarms.len(), 1);
        assert_eq!(
            polled.artifact_prewarms[0].oci_image_ref.as_deref(),
            Some("nvcr.io/nvidia/pytorch:24.08-py3")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rl_profile_ephemeral_local_only_hard_affinity_and_fork_end_to_end() {
        use crate::{ControlRepository, ControlStoreRepository};
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let mut server = ControlServer::from_repository(repo).expect("server");
        // Verify server-default autopause does NOT silently turn on for ephemeral/rl sandboxes.
        server.config.default_autopause_idle_ttl_ms = Some(60_000);

        // 1. GET /v1/profiles exposes the built-in `rl` profile.
        let profiles_resp = server
            .dispatch_async("GET", "/v1/profiles", None, &[])
            .await;
        assert_eq!(profiles_resp.status, 200);
        let profiles_json: Value =
            serde_json::from_slice(&profiles_resp.body).expect("profiles json");
        let rl_profile = profiles_json["profiles"]
            .as_array()
            .expect("profiles array")
            .iter()
            .find(|p| p["name"] == "rl")
            .expect("built-in rl profile must be listed on GET /v1/profiles");
        assert_eq!(rl_profile["default_ephemeral"], true);
        assert!(rl_profile.get("default_autopause_idle_ttl_ms").is_none());

        let now = crate::unix_now_ms();
        // 2. Register two nodes: `node-a` (owner, small) and `node-b` (cold, huge free capacity).
        for (node_id, cpu, mem) in [("node-a", 8, 8192), ("node-b", 64, 65_536)] {
            let hb = serde_json::to_vec(&serde_json::json!({
                "op": "heartbeat",
                "node_id": node_id,
                "capacity_cpu": cpu,
                "capacity_memory_mib": mem,
                "now_unix_ms": now,
            }))
            .expect("hb json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/command", None, &hb)
                    .await
                    .status,
                200
            );
        }

        // 3. Create sandbox with `profile: "rl"`; verify ephemeral/local_only/destroy_on_shutdown/autopause off.
        let create_req = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "rl",
            "sandbox": "rl-parent",
            "profile": "rl",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 1024,
                "renewal_window_ms": 5_000,
            },
            "idempotency_key": "rl-create-1",
            "now_unix_ms": now,
        }))
        .expect("create json");
        let create_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_req)
            .await;
        assert_eq!(create_resp.status, 200);
        let create_json: Value = serde_json::from_slice(&create_resp.body).expect("create body");
        assert_eq!(create_json["sandbox"]["policy"]["ephemeral"], true);
        assert_eq!(
            create_json["sandbox"]["policy"]["checkpoint_durability"],
            "local_only"
        );
        assert_eq!(
            create_json["sandbox"]["policy"]["disruption"],
            "destroy_on_shutdown"
        );
        assert_eq!(
            create_json["sandbox"]["policy"]["autopause"]["enabled"],
            false
        );

        // 4. Assign to `node-a`, transition to Running, snapshot, and report LocalOnly durability.
        let assign_req = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "rl",
            "sandbox": "rl-parent",
            "node_id": "node-a",
            "expected_revision": create_json["sandbox"]["revision"],
            "idempotency_key": "rl-assign-1",
        }))
        .expect("assign json");
        let assign_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_req)
            .await;
        assert_eq!(assign_resp.status, 200);
        let assign_cmd: Value = serde_json::from_slice(&assign_resp.body).expect("assign cmd");
        let run_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "rl",
            "sandbox": "rl-parent",
            "event": {
                "operation_id": assign_cmd["operation_id"],
                "sandbox": "rl-parent",
                "generation": assign_cmd["generation"],
                "fence_token": assign_cmd["fence_token"],
                "observed": "Running",
                "checkpoint": null,
                "error": null,
            }
        }))
        .expect("run ev");
        let run_resp = server
            .dispatch_async("POST", "/v1/event", None, &run_ev)
            .await;
        assert_eq!(run_resp.status, 200);
        let run_rec: Value = serde_json::from_slice(&run_resp.body).expect("run rec");

        let snap_req = serde_json::to_vec(&serde_json::json!({
            "op": "snapshot",
            "tenant": "rl",
            "sandbox": "rl-parent",
            "checkpoint_id": "cp-rl-1",
            "expected_revision": run_rec["revision"],
            "idempotency_key": "rl-snap-1",
        }))
        .expect("snap req");
        let snap_resp = server
            .dispatch_async("POST", "/v1/command", None, &snap_req)
            .await;
        assert_eq!(snap_resp.status, 200);
        let snap_cmd: Value = serde_json::from_slice(&snap_resp.body).expect("snap cmd");

        let paused_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "rl",
            "sandbox": "rl-parent",
            "event": {
                "operation_id": snap_cmd["operation_id"],
                "sandbox": "rl-parent",
                "generation": snap_cmd["command"]["generation"],
                "fence_token": snap_cmd["command"]["fence_token"],
                "observed": "Paused",
                "checkpoint": { "source_sandbox": "rl-parent", "checkpoint_id": "cp-rl-1" },
                "error": null,
            },
            "checkpoint_remote_state": {
                "state": "local_only",
                "owner_node_id": "node-a",
            },
        }))
        .expect("paused ev");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &paused_ev)
                .await
                .status,
            200
        );

        // 5. Fork child and auto-assign: MUST land on `node-a` (hard affinity), NOT larger `node-b`.
        let fork1 = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "rl",
            "source_sandbox": "rl-parent",
            "child_sandbox": "rl-child-auto",
            "checkpoint_id": "cp-rl-1",
            "idempotency_key": "rl-fork-1",
            "now_unix_ms": 1_500,
        }))
        .expect("fork1");
        let fork1_resp = server
            .dispatch_async("POST", "/v1/command", None, &fork1)
            .await;
        assert_eq!(fork1_resp.status, 200);
        let fork1_json: Value = serde_json::from_slice(&fork1_resp.body).expect("fork1 json");

        let auto_assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "rl",
            "sandbox": "rl-child-auto",
            "node_id": "auto",
            "expected_revision": fork1_json["sandbox"]["revision"],
            "idempotency_key": "rl-child-auto-assign",
        }))
        .expect("auto assign");
        let auto_resp = server
            .dispatch_async("POST", "/v1/command", None, &auto_assign)
            .await;
        assert_eq!(auto_resp.status, 200);
        let get_child = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "rl",
            "sandbox": "rl-child-auto",
        }))
        .expect("get child");
        let child_rec: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &get_child)
                .await
                .body,
        )
        .expect("child rec");
        assert_eq!(child_rec["assigned_node"], "node-a");

        // 6. Explicit assign of a second fork onto cold `node-b` MUST be rejected.
        let fork2 = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "rl",
            "source_sandbox": "rl-parent",
            "child_sandbox": "rl-child-cold",
            "checkpoint_id": "cp-rl-1",
            "idempotency_key": "rl-fork-2",
            "now_unix_ms": 1_600,
        }))
        .expect("fork2");
        let fork2_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &fork2)
                .await
                .body,
        )
        .expect("fork2 json");
        let bad_assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "rl",
            "sandbox": "rl-child-cold",
            "node_id": "node-b",
            "expected_revision": fork2_json["sandbox"]["revision"],
            "idempotency_key": "rl-child-cold-assign",
        }))
        .expect("bad assign");
        let bad_resp = server
            .dispatch_async("POST", "/v1/command", None, &bad_assign)
            .await;
        assert_eq!(bad_resp.status, 400);
        assert!(
            String::from_utf8_lossy(&bad_resp.body).contains("local_only"),
            "got: {}",
            String::from_utf8_lossy(&bad_resp.body)
        );

        // 7. When `node-a` becomes unavailable (0 capacity), auto-assign fails fast with 409 (never spills to `node-b`).
        let hb_full = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-a",
            "capacity_cpu": 0,
            "capacity_memory_mib": 0,
            "now_unix_ms": now + 10,
        }))
        .expect("hb full");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &hb_full)
                .await
                .status,
            200
        );
        let spill_assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "rl",
            "sandbox": "rl-child-cold",
            "node_id": "auto",
            "expected_revision": fork2_json["sandbox"]["revision"],
            "idempotency_key": "rl-child-spill-assign",
        }))
        .expect("spill assign");
        let spill_resp = server
            .dispatch_async("POST", "/v1/command", None, &spill_assign)
            .await;
        assert_eq!(spill_resp.status, 409);
        assert!(
            String::from_utf8_lossy(&spill_resp.body).contains("local_only"),
            "got: {}",
            String::from_utf8_lossy(&spill_resp.body)
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn peer_advertise_addr_peer_hints_and_local_only_cross_node_peer_scheduling() {
        use crate::{ControlRepository, ControlStoreRepository};
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let server = ControlServer::from_repository(repo).expect("server");
        let now = crate::unix_now_ms();
        let cas_digest = "a".repeat(64);
        let cas_key = format!("cas:{cas_digest}");

        // 1. Register 3 nodes: node-a & node-b in default pool, node-c in pool-b.
        for (node_id, pool, peer_addr, cached) in [
            (
                "node-a",
                "default",
                "http://10.1.0.10:9201/",
                vec![cas_key.clone(), "cp:sb-peer-origin/cp-peer-1".to_owned()],
            ),
            ("node-b", "default", "http://10.1.0.11:9201", Vec::new()),
            (
                "node-c",
                "pool-b",
                "http://10.2.0.12:9201",
                vec![cas_key.clone()],
            ),
        ] {
            let poll_body = serde_json::to_vec(&serde_json::json!({
                "node_id": node_id,
                "pool": pool,
                "capacity_cpu": 8,
                "capacity_memory_mib": 16384,
                "now_unix_ms": now,
                "cached_artifacts": cached,
                "peer_advertise_addr": peer_addr,
            }))
            .expect("poll json");
            let resp = server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_body)
                .await;
            assert_eq!(resp.status, 200);
        }

        // Verify normalized `peer_advertise_addr` persisted on nodes.
        let state = server.repo.load_state().await.expect("load state");
        let cap_a = state
            .node_capacities()
            .into_iter()
            .find(|n| n.id == "node-a")
            .expect("node-a");
        assert_eq!(
            cap_a.peer_advertise_addr.as_deref(),
            Some("http://10.1.0.10:9201")
        );

        // 2. Launch sandbox on node-b using cas://<digest> -> /v1/node/poll attaches peer_hints = [node-a], NOT pool-b node-c.
        let create_cas = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-peer",
            "sandbox": "sb-cas-consumer",
            "spec": {
                "image_ref": format!("cas://{cas_digest}"),
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "idempotency_key": "peer-cas-create",
            "now_unix_ms": now + 1
        }))
        .expect("create cas");
        let create_cas_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_cas)
            .await;
        assert_eq!(create_cas_resp.status, 200);
        let create_cas_json: Value =
            serde_json::from_slice(&create_cas_resp.body).expect("cas json");
        let assign_cas = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-peer",
            "sandbox": "sb-cas-consumer",
            "node_id": "node-b",
            "expected_revision": create_cas_json["sandbox"]["revision"],
            "idempotency_key": "peer-cas-assign",
        }))
        .expect("assign cas");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign_cas)
                .await
                .status,
            200
        );

        let poll_b = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-b",
            "pool": "default",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16384,
            "now_unix_ms": now + 2,
            "peer_advertise_addr": "http://10.1.0.11:9201",
        }))
        .expect("poll b");
        let poll_b_resp = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_b)
            .await;
        assert_eq!(poll_b_resp.status, 200);
        let poll_b_json: Value = serde_json::from_slice(&poll_b_resp.body).expect("poll b json");
        let start_cmd = poll_b_json["commands"]
            .as_array()
            .expect("commands")
            .iter()
            .find(|c| c["request"]["command"]["sandbox"] == "sb-cas-consumer")
            .expect("start cmd");
        assert_eq!(
            start_cmd["request"]["peer_hints"],
            serde_json::json!(["http://10.1.0.10:9201"])
        );

        // 3. Create origin sandbox with `rl` (LocalOnly) profile on node-a, run & snapshot `cp-peer-1`.
        let create_origin = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-peer",
            "sandbox": "sb-peer-origin",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "policy": { "profile": "rl" },
            "idempotency_key": "peer-origin-create",
            "now_unix_ms": now + 3
        }))
        .expect("create origin");
        let origin_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &create_origin)
                .await
                .body,
        )
        .expect("origin json");
        let assign_origin = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-peer",
            "sandbox": "sb-peer-origin",
            "node_id": "node-a",
            "expected_revision": origin_json["sandbox"]["revision"],
            "idempotency_key": "peer-origin-assign",
        }))
        .expect("assign origin");
        let assign_origin_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &assign_origin)
                .await
                .body,
        )
        .expect("assign origin json");
        let ev_run = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-peer",
            "sandbox": "sb-peer-origin",
            "event": {
                "operation_id": assign_origin_json["operation_id"],
                "sandbox": "sb-peer-origin",
                "generation": assign_origin_json["generation"],
                "fence_token": assign_origin_json["fence_token"],
                "observed": "Running",
                "checkpoint": null,
                "error": null
            }
        }))
        .expect("run ev");
        let run_resp = server
            .dispatch_async("POST", "/v1/event", None, &ev_run)
            .await;
        assert_eq!(run_resp.status, 200);
        let run_json: Value = serde_json::from_slice(&run_resp.body).expect("run json");
        let snap_req = serde_json::to_vec(&serde_json::json!({
            "op": "snapshot",
            "tenant": "t-peer",
            "sandbox": "sb-peer-origin",
            "checkpoint_id": "cp-peer-1",
            "expected_revision": run_json["revision"],
            "idempotency_key": "peer-origin-snap",
        }))
        .expect("snap req");
        let snap_resp = server
            .dispatch_async("POST", "/v1/command", None, &snap_req)
            .await;
        assert_eq!(snap_resp.status, 200);
        let snap_json: Value = serde_json::from_slice(&snap_resp.body).expect("snap json");
        let ev_snap = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-peer",
            "sandbox": "sb-peer-origin",
            "event": {
                "operation_id": snap_json["operation_id"],
                "sandbox": "sb-peer-origin",
                "generation": snap_json["command"]["generation"],
                "fence_token": snap_json["command"]["fence_token"],
                "observed": "Paused",
                "checkpoint": {
                    "source_sandbox": "sb-peer-origin",
                    "checkpoint_id": "cp-peer-1"
                },
                "error": null
            },
            "checkpoint_remote_state": {
                "state": "local_only",
                "owner_node_id": "node-a"
            }
        }))
        .expect("ev snap");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/event", None, &ev_snap)
                .await
                .status,
            200
        );

        // 4. Mark node-a soft-cordoned (capacity 0) while STILL healthy & advertising peer_advertise_addr.
        let hb_a_full = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-a",
            "pool": "default",
            "capacity_cpu": 0,
            "capacity_memory_mib": 0,
            "now_unix_ms": now + 10,
            "cached_artifacts": [cas_key, "cp:sb-peer-origin/cp-peer-1"],
            "peer_advertise_addr": "http://10.1.0.10:9201",
        }))
        .expect("hb a full");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &hb_a_full)
                .await
                .status,
            200
        );

        // 5. Fork LocalOnly checkpoint with node_id="auto": scheduler places onto same-pool node-b
        // and node-b's poll attaches peer_hints = ["http://10.1.0.10:9201"]!
        let fork_req = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "t-peer",
            "source_sandbox": "sb-peer-origin",
            "child_sandbox": "sb-peer-fork-1",
            "checkpoint_id": "cp-peer-1",
            "idempotency_key": "peer-fork-1",
            "now_unix_ms": now + 11
        }))
        .expect("fork req");
        let fork_resp = server
            .dispatch_async("POST", "/v1/command", None, &fork_req)
            .await;
        assert_eq!(fork_resp.status, 200);
        let fork_json: Value = serde_json::from_slice(&fork_resp.body).expect("fork json");
        let assign_fork = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-peer",
            "sandbox": "sb-peer-fork-1",
            "node_id": "auto",
            "expected_revision": fork_json["sandbox"]["revision"],
            "idempotency_key": "peer-fork-1-assign",
        }))
        .expect("assign fork");
        let assign_fork_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_fork)
            .await;
        assert_eq!(
            assign_fork_resp.status,
            200,
            "LocalOnly fork must schedule onto same-pool peer node-b when owner advertises peer_advertise_addr; got: {}",
            String::from_utf8_lossy(&assign_fork_resp.body)
        );
        let fork_poll_resp = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_b)
            .await;
        let fork_poll_json: Value = serde_json::from_slice(&fork_poll_resp.body).expect("poll b2");
        let restore_cmd = fork_poll_json["commands"]
            .as_array()
            .expect("commands")
            .iter()
            .find(|c| c["request"]["command"]["sandbox"] == "sb-peer-fork-1")
            .expect("restore cmd on node-b");
        assert_eq!(
            restore_cmd["request"]["peer_hints"],
            serde_json::json!(["http://10.1.0.10:9201"])
        );

        // 6. Explicit cross-pool assign onto node-c (`pool-b`) MUST still be rejected with 400!
        let fork_cross = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "t-peer",
            "source_sandbox": "sb-peer-origin",
            "child_sandbox": "sb-peer-fork-cross",
            "checkpoint_id": "cp-peer-1",
            "idempotency_key": "peer-fork-cross",
            "now_unix_ms": now + 12
        }))
        .expect("fork cross");
        let fork_cross_resp = server
            .dispatch_async("POST", "/v1/command", None, &fork_cross)
            .await;
        assert_eq!(fork_cross_resp.status, 200);
        let fork_cross_json: Value =
            serde_json::from_slice(&fork_cross_resp.body).expect("fork cross json");
        let assign_cross = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-peer",
            "sandbox": "sb-peer-fork-cross",
            "node_id": "node-c",
            "expected_revision": fork_cross_json["sandbox"]["revision"],
            "idempotency_key": "peer-fork-cross-assign",
        }))
        .expect("assign cross");
        let cross_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_cross)
            .await;
        assert_eq!(cross_resp.status, 400);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn sandbox_vfs_mount_lifecycle_routes_work_for_dormant_and_reject_forbidden_paths() {
        use std::time::Duration;

        use crate::{
            ControlRepository, ControlStoreRepository, DataRpcResultPayload, SandboxDataRpcKind,
        };
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let server = Arc::new(ControlServer::from_repository(repo).expect("server"));
        let now = crate::unix_now_ms();

        // Register a worker node and move sandbox into Dormant state.
        let poll_reg = serde_json::to_vec(&serde_json::json!({
            "node_id": "node-vfs",
            "pool": "default",
            "capacity_cpu": 4,
            "capacity_memory_mib": 4096,
            "now_unix_ms": now
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_reg)
                .await
                .status,
            200
        );
        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-vfs",
            "sandbox": "sb-vfs-1",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "policy": { "lazy_compute": true },
            "idempotency_key": "create-vfs-1",
            "now_unix_ms": now + 1
        }))
        .unwrap();
        let created = server
            .dispatch_async("POST", "/v1/command", None, &create)
            .await;
        assert_eq!(created.status, 200);
        let rev = serde_json::from_slice::<Value>(&created.body).unwrap()["sandbox"]["revision"]
            .as_u64()
            .unwrap();
        let assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-vfs",
            "sandbox": "sb-vfs-1",
            "node_id": "node-vfs",
            "expected_revision": rev,
            "idempotency_key": "assign-vfs-1"
        }))
        .unwrap();
        let assigned = server
            .dispatch_async("POST", "/v1/command", None, &assign)
            .await;
        assert_eq!(assigned.status, 200);
        let aj: Value = serde_json::from_slice(&assigned.body).unwrap();
        let dormant_ev = crate::NodeEvent {
            operation_id: aj["operation_id"].as_str().unwrap().to_owned(),
            sandbox: "sb-vfs-1".to_owned(),
            observed: crate::SandboxStateWire::Dormant,
            generation: aj["generation"].as_u64().unwrap(),
            fence_token: aj["fence_token"].as_u64().unwrap(),
            checkpoint: None,
            error: None,
        };
        server
            .apply_node_event_typed("t-vfs", "sb-vfs-1", &dormant_ev, None, None)
            .await
            .unwrap();

        // 1) Forbidden system path `/tmp` MUST be rejected synchronously with 400.
        let bad_mount = serde_json::to_vec(&serde_json::json!({
            "name": "bad",
            "mount_path": "/tmp",
            "kind": "object_store",
            "object_store": {
                "endpoint": "https://oss.example.com",
                "bucket": "b1"
            }
        }))
        .unwrap();
        let bad_resp = server
            .dispatch_async(
                "POST",
                "/v1/sandboxes/sb-vfs-1/mounts?tenant=t-vfs",
                None,
                &bad_mount,
            )
            .await;
        assert_eq!(bad_resp.status, 400);

        // 2) Spawn mock worker responder answering MountAttach -> MountDiff -> MountFlush -> MountDetach.
        let responder = Arc::clone(&server);
        let worker_task = tokio::spawn(async move {
            for _ in 0..80 {
                for rpc in responder.runtime.data_rpcs.drain_for_node("node-vfs") {
                    let payload = match rpc.kind {
                        SandboxDataRpcKind::MountAttach { mount, .. } => {
                            DataRpcResultPayload::MountAttach {
                                mount_name: mount.name,
                                mount_path: mount.mount_path,
                            }
                        }
                        SandboxDataRpcKind::MountDiff { mount_name } => {
                            DataRpcResultPayload::MountDiff(crate::VfsDiffReport {
                                mount_name,
                                creates: 1,
                                staged_bytes: 12,
                                ..crate::VfsDiffReport::default()
                            })
                        }
                        SandboxDataRpcKind::MountFlush {
                            mount_name,
                            fence_token,
                        } => DataRpcResultPayload::MountFlush(crate::VfsFlushReport {
                            mount_name,
                            fence_token,
                            uploaded_files: 1,
                            uploaded_bytes: 12,
                            ..crate::VfsFlushReport::default()
                        }),
                        SandboxDataRpcKind::MountDetach { mount_name, .. } => {
                            DataRpcResultPayload::MountDetach { mount_name }
                        }
                        _ => DataRpcResultPayload::Error {
                            status: 400,
                            message: "unexpected".into(),
                        },
                    };
                    let _ = responder.runtime.data_rpcs.complete(&rpc.rpc_id, payload);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let good_mount = serde_json::to_vec(&serde_json::json!({
            "name": "mem",
            "mount_path": "/mnt/memory",
            "kind": "object_store",
            "object_store": {
                "endpoint": "https://oss.example.com",
                "bucket": "b1",
                "sync_mode": "barrier_sync",
                "permissions": { "allow_create": true }
            }
        }))
        .unwrap();
        let attach_resp = server
            .dispatch_async(
                "POST",
                "/v1/sandboxes/sb-vfs-1/mounts?tenant=t-vfs",
                None,
                &good_mount,
            )
            .await;
        assert_eq!(attach_resp.status, 200);

        let diff_resp = server
            .dispatch_async(
                "GET",
                "/v1/sandboxes/sb-vfs-1/mounts/mem/diff?tenant=t-vfs",
                None,
                b"",
            )
            .await;
        assert_eq!(diff_resp.status, 200);
        let diff_json: Value = serde_json::from_slice(&diff_resp.body).unwrap();
        assert_eq!(diff_json["creates"], 1);

        let flush_resp = server
            .dispatch_async(
                "POST",
                "/v1/sandboxes/sb-vfs-1/mounts/mem/flush?tenant=t-vfs",
                None,
                b"{}",
            )
            .await;
        assert_eq!(flush_resp.status, 200);
        let flush_json: Value = serde_json::from_slice(&flush_resp.body).unwrap();
        assert_eq!(flush_json["uploaded_files"], 1);
        assert_eq!(flush_json["fence_token"], dormant_ev.fence_token);

        let detach_resp = server
            .dispatch_async(
                "DELETE",
                "/v1/sandboxes/sb-vfs-1/mounts/mem?tenant=t-vfs",
                None,
                b"",
            )
            .await;
        assert_eq!(detach_resp.status, 200);

        worker_task.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn restore_mode_auto_cross_tier_scheduling_resize_and_outcome_visibility() {
        use crate::{ControlRepository, ControlStoreRepository};
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let server = ControlServer::from_repository(repo).expect("server");
        let now = crate::unix_now_ms();

        // 1. Register an L0 bare-metal node and an L1 nested KVM node in the same default pool.
        for (node_id, compat) in [("node-l0", "x86_64:l0:t2"), ("node-l1", "x86_64:l1:t2")] {
            let poll_body = serde_json::to_vec(&serde_json::json!({
                "node_id": node_id,
                "pool": "default",
                "capacity_cpu": 8,
                "capacity_memory_mib": 16384,
                "now_unix_ms": now,
                "supported_compat_classes": [compat],
            }))
            .expect("poll json");
            let resp = server
                .dispatch_async("POST", "/v1/node/poll", None, &poll_body)
                .await;
            assert_eq!(resp.status, 200);
        }

        // 2. Create an L0-pinned sandbox, assign to node-l0, run, and snapshot `cp-l0-1`.
        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 512,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "policy": {
                "required_compat_class": "x86_64:l0:t2"
            },
            "idempotency_key": "rm-create",
            "now_unix_ms": now + 1
        }))
        .expect("create");
        let created: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &create_body)
                .await
                .body,
        )
        .expect("created");
        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "node_id": "node-l0",
            "expected_revision": created["sandbox"]["revision"],
            "idempotency_key": "rm-assign",
        }))
        .expect("assign");
        let assigned: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &assign_body)
                .await
                .body,
        )
        .expect("assigned");
        let ev_run = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "event": {
                "operation_id": assigned["operation_id"],
                "sandbox": "sb-origin",
                "generation": assigned["generation"],
                "fence_token": assigned["fence_token"],
                "observed": "Running",
                "checkpoint": null,
                "error": null
            }
        }))
        .expect("ev run");
        let run_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_run)
                .await
                .body,
        )
        .expect("run json");
        let snap_body = serde_json::to_vec(&serde_json::json!({
            "op": "snapshot",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "checkpoint_id": "cp-l0-1",
            "expected_revision": run_json["revision"],
            "idempotency_key": "rm-snap-1",
        }))
        .expect("snap");
        let snap_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &snap_body)
                .await
                .body,
        )
        .expect("snap json");
        let ev_snap = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "event": {
                "operation_id": snap_json["operation_id"],
                "sandbox": "sb-origin",
                "generation": snap_json["command"]["generation"],
                "fence_token": snap_json["command"]["fence_token"],
                "observed": "Paused",
                "checkpoint": {
                    "source_sandbox": "sb-origin",
                    "checkpoint_id": "cp-l0-1"
                },
                "error": null
            }
        }))
        .expect("ev snap");
        let paused_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_snap)
                .await
                .body,
        )
        .expect("paused json");
        let paused_rev = paused_json["revision"].as_u64().expect("rev");

        // 3. Default `memory` mode fails closed on cross-tier node-l1 AND on VM resize.
        let bad_compat = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "node_id": "node-l1",
            "expected_revision": paused_rev,
            "idempotency_key": "rm-bad-compat",
        }))
        .expect("bad compat");
        let bad_compat_resp = server
            .dispatch_async("POST", "/v1/command", None, &bad_compat)
            .await;
        assert!(
            (400..500).contains(&bad_compat_resp.status),
            "memory restore onto mismatched compat node must fail closed; got {}: {}",
            bad_compat_resp.status,
            String::from_utf8_lossy(&bad_compat_resp.body)
        );

        let bad_resize_restore = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "node_id": "node-l0",
            "vcpu_count": 4,
            "expected_revision": paused_rev,
            "idempotency_key": "rm-bad-resize",
        }))
        .expect("bad resize");
        let bad_resize_resp = server
            .dispatch_async("POST", "/v1/command", None, &bad_resize_restore)
            .await;
        assert_eq!(bad_resize_resp.status, 400);

        let bad_resize_fork = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "t-restore",
            "source_sandbox": "sb-origin",
            "child_sandbox": "sb-bad-resize-fork",
            "checkpoint_id": "cp-l0-1",
            "vcpu_count": 4,
            "idempotency_key": "rm-bad-resize-fork",
            "now_unix_ms": now + 2
        }))
        .expect("bad resize fork");
        let bad_fork_resp = server
            .dispatch_async("POST", "/v1/command", None, &bad_resize_fork)
            .await;
        assert_eq!(bad_fork_resp.status, 400);

        // 4. `auto` mode Pass 1 picks compatible `node-l0` while L0 has capacity.
        let auto_pass1 = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "node_id": "auto",
            "restore_mode": "auto",
            "expected_revision": paused_rev,
            "idempotency_key": "rm-auto-p1",
        }))
        .expect("auto p1");
        let auto_p1_resp = server
            .dispatch_async("POST", "/v1/command", None, &auto_pass1)
            .await;
        assert_eq!(
            auto_p1_resp.status,
            200,
            "auto Pass 1 failed: {}",
            String::from_utf8_lossy(&auto_p1_resp.body)
        );
        let auto_p1_json: Value = serde_json::from_slice(&auto_p1_resp.body).expect("p1 json");
        let p1_get_req = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
        }))
        .expect("p1 get");
        let p1_get_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &p1_get_req)
                .await
                .body,
        )
        .expect("p1 get json");
        assert_eq!(p1_get_json["assigned_node"], "node-l0");

        let ev_p1_run = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "event": {
                "operation_id": auto_p1_json["operation_id"],
                "sandbox": "sb-origin",
                "generation": auto_p1_json["generation"],
                "fence_token": auto_p1_json["fence_token"],
                "observed": "Running",
                "checkpoint": {
                    "source_sandbox": "sb-origin",
                    "checkpoint_id": "cp-l0-1"
                },
                "error": null
            },
            "restore_outcome": { "mode": "memory" }
        }))
        .expect("ev p1 run");
        let ev_p1_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_p1_run)
                .await
                .body,
        )
        .expect("ev p1 json");
        assert_eq!(ev_p1_json["restore_outcome"]["mode"], "memory");

        // 5. Pause again (`cp-l0-2`), exhaust `node-l0`, then `auto` Pass 2 falls back to `node-l1`!
        let snap2 = serde_json::to_vec(&serde_json::json!({
            "op": "snapshot",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "checkpoint_id": "cp-l0-2",
            "expected_revision": ev_p1_json["revision"],
            "idempotency_key": "rm-snap-2",
        }))
        .expect("snap2");
        let second_snap_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &snap2)
                .await
                .body,
        )
        .expect("second snap json");
        let ev_snap2 = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "event": {
                "operation_id": second_snap_json["operation_id"],
                "sandbox": "sb-origin",
                "generation": second_snap_json["command"]["generation"],
                "fence_token": second_snap_json["command"]["fence_token"],
                "observed": "Paused",
                "checkpoint": {
                    "source_sandbox": "sb-origin",
                    "checkpoint_id": "cp-l0-2"
                },
                "error": null
            }
        }))
        .expect("ev snap2");
        let second_paused_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_snap2)
                .await
                .body,
        )
        .expect("second paused");

        // Drain capacity on node-l0 so Pass 1 cannot place on L0.
        let hb_l0_full = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-l0",
            "pool": "default",
            "capacity_cpu": 0,
            "capacity_memory_mib": 0,
            "now_unix_ms": now + 10,
            "supported_compat_classes": ["x86_64:l0:t2"],
        }))
        .expect("hb l0 full");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &hb_l0_full)
                .await
                .status,
            200
        );

        let auto_pass2 = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "node_id": "auto",
            "restore_mode": "auto",
            "expected_revision": second_paused_json["revision"],
            "idempotency_key": "rm-auto-p2",
        }))
        .expect("auto p2");
        let auto_p2_resp = server
            .dispatch_async("POST", "/v1/command", None, &auto_pass2)
            .await;
        assert_eq!(
            auto_p2_resp.status,
            200,
            "auto Pass 2 cross-tier fallback failed: {}",
            String::from_utf8_lossy(&auto_p2_resp.body)
        );
        let auto_p2_json: Value = serde_json::from_slice(&auto_p2_resp.body).expect("p2 json");
        let p2_get_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &p1_get_req)
                .await
                .body,
        )
        .expect("p2 get json");
        assert_eq!(p2_get_json["assigned_node"], "node-l1");

        // Worker reports disk fallback outcome; verify it surfaces across event, get, sandboxes, and state.
        let ev_p2_run = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-restore",
            "sandbox": "sb-origin",
            "event": {
                "operation_id": auto_p2_json["operation_id"],
                "sandbox": "sb-origin",
                "generation": auto_p2_json["generation"],
                "fence_token": auto_p2_json["fence_token"],
                "observed": "Running",
                "checkpoint": {
                    "source_sandbox": "sb-origin",
                    "checkpoint_id": "cp-l0-2"
                },
                "error": null
            },
            "restore_outcome": {
                "mode": "disk",
                "fallback_reason": "virtualization_tier_mismatch"
            }
        }))
        .expect("ev p2 run");
        let ev_p2_resp = server
            .dispatch_async("POST", "/v1/event", None, &ev_p2_run)
            .await;
        assert_eq!(ev_p2_resp.status, 200);
        let ev_p2_json: Value = serde_json::from_slice(&ev_p2_resp.body).expect("ev p2 json");
        assert_eq!(ev_p2_json["restore_outcome"]["mode"], "disk");
        assert_eq!(
            ev_p2_json["restore_outcome"]["fallback_reason"],
            "virtualization_tier_mismatch"
        );

        let get_req = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "t-restore",
            "sandbox": "sb-origin",
        }))
        .expect("get");
        let get_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &get_req)
                .await
                .body,
        )
        .expect("get json");
        assert_eq!(get_json["restore_outcome"]["mode"], "disk");
        assert_eq!(
            get_json["restore_outcome"]["fallback_reason"],
            "virtualization_tier_mismatch"
        );

        let list_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("GET", "/v1/sandboxes?tenant=t-restore", None, &[])
                .await
                .body,
        )
        .expect("list json");
        assert_eq!(
            list_json["sandboxes"][0]["restore_outcome"]["fallback_reason"],
            "virtualization_tier_mismatch"
        );

        let state_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("GET", "/v1/state", None, &[])
                .await
                .body,
        )
        .expect("state json");
        let origin_in_state = state_json["sandboxes"]
            .as_array()
            .expect("sandboxes")
            .iter()
            .find(|s| s["sandbox"] == "sb-origin")
            .expect("sb-origin in state");
        assert_eq!(origin_in_state["restore_outcome"]["mode"], "disk");

        // 6. `disk` mode fork with resized VM shape (6 vCPU / 4096 MiB / 2048 MiB disk) clears
        //    `required_compat_class` and schedules cleanly onto `node-l1`.
        let fork_disk = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "t-restore",
            "source_sandbox": "sb-origin",
            "child_sandbox": "sb-resized-disk",
            "checkpoint_id": "cp-l0-1",
            "restore_mode": "disk",
            "vcpu_count": 6,
            "memory_mib": 4096,
            "disk_size_mib": 2048,
            "idempotency_key": "rm-fork-disk-resize",
            "now_unix_ms": now + 20
        }))
        .expect("fork disk");
        let fork_disk_resp = server
            .dispatch_async("POST", "/v1/command", None, &fork_disk)
            .await;
        assert_eq!(
            fork_disk_resp.status,
            200,
            "disk fork with resize failed: {}",
            String::from_utf8_lossy(&fork_disk_resp.body)
        );
        let fork_disk_json: Value =
            serde_json::from_slice(&fork_disk_resp.body).expect("fork json");
        assert_eq!(fork_disk_json["sandbox"]["policy"]["disk_size_mib"], 2048);
        assert_eq!(fork_disk_json["sandbox"]["policy"]["restore_mode"], "disk");
        assert!(fork_disk_json["sandbox"]["policy"]["required_compat_class"].is_null());

        let state_after_fork: Value = serde_json::from_slice(
            &server
                .dispatch_async("GET", "/v1/state", None, &[])
                .await
                .body,
        )
        .expect("state after fork");
        let resized_in_state = state_after_fork["sandboxes"]
            .as_array()
            .expect("sandboxes")
            .iter()
            .find(|s| s["sandbox"] == "sb-resized-disk")
            .expect("sb-resized-disk in state");
        assert_eq!(resized_in_state["spec"]["vcpu_count"], 6);
        assert_eq!(resized_in_state["spec"]["memory_mib"], 4096);

        let assign_resized = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-restore",
            "sandbox": "sb-resized-disk",
            "node_id": "auto",
            "expected_revision": fork_disk_json["sandbox"]["revision"],
            "idempotency_key": "rm-assign-resized",
        }))
        .expect("assign resized");
        let assign_resized_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_resized)
            .await;
        assert_eq!(assign_resized_resp.status, 200);
        let resized_get_req = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "t-restore",
            "sandbox": "sb-resized-disk",
        }))
        .expect("resized get");
        let resized_get_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &resized_get_req)
                .await
                .body,
        )
        .expect("resized get json");
        assert_eq!(resized_get_json["assigned_node"], "node-l1");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn serverless_services_enforce_ownership_ceilings_server_clock_delete_destroy_and_paused_demotion()
     {
        use super::make_key;
        use crate::{
            ControlRepository, ControlStoreRepository, NodeEvent, NodeHeartbeatMetrics, NodeId,
            SandboxStateWire,
        };

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let mut server = ControlServer::from_repository(repo).expect("server");
        server.config.max_vcpu = Some(2);
        server.config.max_memory_mib = Some(1024);

        let now = super::unix_now_ms();
        let node_id = NodeId::new("node-svc-guard").expect("node");
        server
            .repo
            .heartbeat_with_metrics(
                &node_id,
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8192,
                    physical_cpu: 8,
                    physical_memory_mib: 8192,
                    isolation_classes: vec![mabox_core::IsolationClass::MicroVm],
                    capabilities: crate::default_micro_vm_capabilities(),
                    ..NodeHeartbeatMetrics::default()
                },
                now,
            )
            .await
            .expect("hb");

        // 1. Resource ceiling enforced on service creation.
        let over_vcpu = serde_json::to_vec(&serde_json::json!({
            "tenant": "tenant-a",
            "service_id": "svc-big",
            "revision": {
                "revision_id": "rev-1",
                "template_id": "tpl-1",
                "vcpu_count": 4,
                "memory_mib": 512
            }
        }))
        .expect("json");
        let over_resp = server
            .dispatch_async("POST", "/v1/services", None, &over_vcpu)
            .await;
        assert_eq!(over_resp.status, 400);

        // 2. Valid services for tenant-a and tenant-b.
        for (tenant, svc_id) in [("tenant-a", "svc-a"), ("tenant-b", "svc-b")] {
            let body = serde_json::to_vec(&serde_json::json!({
                "tenant": tenant,
                "service_id": svc_id,
                "revision": {
                    "revision_id": "rev-1",
                    "template_id": "tpl-1",
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "scaling": {
                        "min_replicas": 0,
                        "max_replicas": 2,
                        "target_concurrency": 1,
                        "hard_concurrency": 2,
                        "scale_down_stabilization_window_ms": 5_000
                    }
                }
            }))
            .expect("json");
            assert_eq!(
                server
                    .dispatch_async("POST", "/v1/services", None, &body)
                    .await
                    .status,
                200
            );
        }

        // 3. Future client `observed_unix_ms` on scale-demand is ignored in favor of server clock.
        let demand_a = serde_json::to_vec(&serde_json::json!({
            "tenant": "tenant-a",
            "edge_id": "edge-spoof",
            "revision_id": "rev-1",
            "inflight": 0,
            "queued": 1,
            "observed_unix_ms": now + 999_999_999
        }))
        .expect("json");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/services/svc-a/scale-demand", None, &demand_a)
                .await
                .status,
            200
        );
        let reps_a = server.runtime.services.list_replicas("tenant-a", "svc-a");
        assert_eq!(reps_a.len(), 1);
        assert!(
            reps_a[0].created_unix_ms < now + 60_000,
            "reconciler must use server clock, not client spoofed future timestamp"
        );
        let sb_a = reps_a[0].sandbox_id.clone();

        // 4. Cross-tenant replica hijack attempt against tenant-a's real sandbox returns 403!
        let hijack_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "tenant-b",
            "revision_id": "rev-1",
            "sandbox_id": sb_a,
            "health_state": "ready"
        }))
        .expect("json");
        let hijack_resp = server
            .dispatch_async("POST", "/v1/services/svc-b/replicas", None, &hijack_body)
            .await;
        assert_eq!(hijack_resp.status, 403);

        // 5. Promote tenant-a's replica to Running -> Ready, then pause it -> Pass 1 demotes to Unhealthy!
        let dispatches = server
            .repo
            .pending_dispatches(&node_id)
            .await
            .expect("dispatches");
        let start_cmd = dispatches
            .0
            .into_iter()
            .find(|d| d.request.command.sandbox == sb_a)
            .expect("start cmd");
        let key_a = make_key("tenant-a", &sb_a).expect("key");
        let running_sb = server
            .repo
            .apply_node_event(
                &key_a,
                &NodeEvent {
                    operation_id: start_cmd.request.command.operation_id,
                    sandbox: sb_a.clone(),
                    observed: SandboxStateWire::Running,
                    generation: start_cmd.request.command.generation,
                    fence_token: start_cmd.request.command.fence_token,
                    checkpoint: None,
                    error: None,
                },
            )
            .await
            .expect("running");
        let t_check = super::unix_now_ms() + 1_000;
        let tick_report1 = server
            .reconcile_services_tick_with_grace(t_check, 1_000, 5_000)
            .await;
        assert_eq!(tick_report1.replicas_promoted_ready, 1);

        // Pause the sandbox and run Pass 1 again: Ready replica must transition to Unhealthy.
        let pause_op = server
            .repo
            .request_node_command(
                &key_a,
                running_sb.revision,
                &crate::IdempotencyKey::new("pause-svc-a").expect("idem"),
                crate::OperationKind::Snapshot,
                crate::DesiredState::Paused,
                &crate::NodeCommandKind::Snapshot {
                    checkpoint_id: "cp-1".to_owned(),
                },
            )
            .await
            .expect("pause op");
        server
            .repo
            .apply_node_event(
                &key_a,
                &NodeEvent {
                    operation_id: pause_op.operation_id,
                    sandbox: sb_a.clone(),
                    observed: SandboxStateWire::Paused,
                    generation: pause_op.sandbox.runtime_generation,
                    fence_token: pause_op.sandbox.fence_token,
                    checkpoint: Some(crate::CheckpointRef {
                        source_sandbox: sb_a.clone(),
                        checkpoint_id: "cp-1".to_owned(),
                    }),
                    error: None,
                },
            )
            .await
            .expect("paused");
        let tick_report2 = server
            .reconcile_services_tick_with_grace(t_check + 500, 1_000, 5_000)
            .await;
        assert_eq!(tick_report2.replicas_marked_unhealthy, 1);

        // 6. DELETE /v1/services/svc-a dispatches Destroy (DesiredState::Stopped) for underlying sandboxes!
        let del_resp = server
            .dispatch_async("DELETE", "/v1/services/svc-a?tenant=tenant-a", None, &[])
            .await;
        assert_eq!(del_resp.status, 200);
        let sb_after_delete = server
            .repo
            .get_public_sandbox(&key_a)
            .await
            .expect("sandbox after delete");
        assert_eq!(sb_after_delete.desired, crate::DesiredState::Stopped);
    }

    #[tokio::test]
    async fn drain_dry_run_does_not_mutate_node_and_lease_release_preserves_idle_since() {
        use crate::{ControlRepository, ControlStoreRepository, NodeHeartbeatMetrics, NodeId};

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let mut server = ControlServer::from_repository(repo).expect("server");
        let now = super::unix_now_ms();
        let node_id = NodeId::new("node-dry-drain").expect("node");
        server
            .repo
            .heartbeat_with_metrics(
                &node_id,
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8192,
                    ..NodeHeartbeatMetrics::default()
                },
                now,
            )
            .await
            .expect("hb");

        // 1. POST /v1/nodes/{node}/drain with dry_run=true must NOT persist Draining/Drained.
        let dry_body = serde_json::to_vec(&serde_json::json!({
            "dry_run": true,
            "reason": "simulation",
            "now_unix_ms": now
        }))
        .expect("json");
        let dry_resp = server
            .dispatch_async("POST", "/v1/nodes/node-dry-drain/drain", None, &dry_body)
            .await;
        assert_eq!(dry_resp.status, 200);
        let state = server.repo.load_state().await.expect("state");
        assert_eq!(
            state
                .nodes
                .iter()
                .find(|n| n.id == "node-dry-drain")
                .expect("node")
                .lifecycle_state,
            crate::NodeLifecycleState::Active
        );

        // 2. release_autoscaler_lease_if_held preserves persisted idle_since_ms and ignores expired leases.
        server.config.autoscaler = Some(super::EmbeddedAutoscalerConfig {
            enabled: true,
            lease_holder: "replica-a".to_owned(),
            lease_ttl_ms: 30_000,
            policy: crate::autoscaler::AutoscalerPolicy::default(),
            instance_prefix: "mabox-w".to_owned(),
            default_dry_run: false,
            driver: None,
        });
        let mut idle_map = std::collections::BTreeMap::new();
        idle_map.insert("node-dry-drain".to_owned(), 123_456);
        let acquired = server
            .repo
            .try_acquire_autoscaler_lease("replica-a", now, 60_000)
            .await
            .expect("acquire");
        assert!(acquired.is_some());
        server
            .repo
            .commit_autoscaler_state("replica-a", &idle_map, false)
            .await
            .expect("commit idle");
        server.release_autoscaler_lease_if_held().await;
        let state_after = server.repo.load_state().await.expect("state after");
        assert_eq!(state_after.autoscaler.lease_holder, "");
        assert_eq!(
            state_after.autoscaler.idle_since_ms.get("node-dry-drain"),
            Some(&123_456)
        );
        // Expired lease is NOT overwritten or cleared on shutdown.
        let acquired_expired = server
            .repo
            .try_acquire_autoscaler_lease("replica-a", 1_000, 1_000)
            .await
            .expect("acquire expired");
        assert!(acquired_expired.is_some());
        server.release_autoscaler_lease_if_held().await;
        let state_expired = server.repo.load_state().await.expect("state expired");
        assert_eq!(state_expired.autoscaler.lease_holder, "replica-a");
        assert_eq!(
            state_expired.autoscaler.idle_since_ms.get("node-dry-drain"),
            Some(&123_456)
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn explicit_node_guards_restore_fork_ceilings_and_create_idempotency_volume_safety() {
        use crate::{
            ControlRepository, ControlStoreRepository, NodeHeartbeatMetrics, NodeId,
            NodeLifecycleState,
        };
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let mut server = ControlServer::from_repository(repo).expect("server");
        server.config.max_vcpu = Some(2);
        server.config.max_memory_mib = Some(1024);
        server.config.max_disk_size_mib = Some(1024);

        let now = super::unix_now_ms();
        let node_ok = NodeId::new("node-ok").expect("ok");
        let node_cordoned = NodeId::new("node-cordoned").expect("cordoned");
        for nid in [&node_ok, &node_cordoned] {
            server
                .repo
                .heartbeat_with_metrics(
                    nid,
                    NodeHeartbeatMetrics {
                        capacity_cpu: 8,
                        capacity_memory_mib: 16_384,
                        ..NodeHeartbeatMetrics::default()
                    },
                    now,
                )
                .await
                .expect("hb");
        }
        server
            .repo
            .set_node_lifecycle_state(
                &node_cordoned,
                NodeLifecycleState::Cordoned,
                Some("maintenance".to_owned()),
                None,
                now,
            )
            .await
            .expect("cordon");

        // 1. Create sandbox + idempotent Create replay returns the same sandbox record.
        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "policy": {
                "disk_size_mib": 256
            },
            "idempotency_key": "guard-create-1",
            "now_unix_ms": now
        }))
        .expect("create json");
        let create_resp1 = server
            .dispatch_async("POST", "/v1/command", None, &create_body)
            .await;
        assert_eq!(create_resp1.status, 200);
        // Replay exact same Create command: must succeed idempotently.
        let create_resp2 = server
            .dispatch_async("POST", "/v1/command", None, &create_body)
            .await;
        assert_eq!(create_resp2.status, 200);
        let create_json: Value = serde_json::from_slice(&create_resp1.body).expect("create json");

        // 2. Explicit Assign to Cordoned node MUST be rejected.
        let assign_bad = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "node_id": "node-cordoned",
            "expected_revision": create_json["sandbox"]["revision"],
            "idempotency_key": "guard-assign-bad"
        }))
        .expect("assign bad");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &assign_bad)
                .await
                .status,
            400
        );

        // Assign to healthy node-ok, transition to Running -> Snapshot (Paused).
        let assign_ok = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "node_id": "node-ok",
            "expected_revision": create_json["sandbox"]["revision"],
            "idempotency_key": "guard-assign-ok"
        }))
        .expect("assign ok");
        let assign_ok_resp = server
            .dispatch_async("POST", "/v1/command", None, &assign_ok)
            .await;
        assert_eq!(assign_ok_resp.status, 200);
        let assign_ok_json: Value = serde_json::from_slice(&assign_ok_resp.body).expect("json");
        let ev_run = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "event": {
                "operation_id": assign_ok_json["operation_id"],
                "sandbox": "sb-guard",
                "generation": assign_ok_json["generation"],
                "fence_token": assign_ok_json["fence_token"],
                "observed": "Running",
                "checkpoint": null,
                "error": null
            }
        }))
        .expect("ev run");
        let run_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_run)
                .await
                .body,
        )
        .expect("run json");
        let snap_req = serde_json::to_vec(&serde_json::json!({
            "op": "snapshot",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "expected_revision": run_json["revision"],
            "idempotency_key": "guard-snap",
            "checkpoint_id": "cp-guard"
        }))
        .expect("snap");
        let snap_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &snap_req)
                .await
                .body,
        )
        .expect("snap json");
        let ev_paused = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "event": {
                "operation_id": snap_json["operation_id"],
                "sandbox": "sb-guard",
                "generation": snap_json["sandbox"]["runtime_generation"],
                "fence_token": snap_json["sandbox"]["fence_token"],
                "observed": "Paused",
                "checkpoint": {
                    "source_sandbox": "sb-guard",
                    "checkpoint_id": "cp-guard"
                },
                "error": null
            }
        }))
        .expect("ev paused");
        let paused_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_paused)
                .await
                .body,
        )
        .expect("paused json");

        // 3. Restore exceeding max_vcpu ceiling OR targeting Cordoned node MUST be rejected.
        let restore_over_vcpu = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "node_id": "node-ok",
            "expected_revision": paused_json["revision"],
            "idempotency_key": "guard-restore-over",
            "restore_mode": "disk",
            "vcpu_count": 4
        }))
        .expect("restore over");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &restore_over_vcpu)
                .await
                .status,
            400
        );
        let restore_cordoned = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "node_id": "node-cordoned",
            "expected_revision": paused_json["revision"],
            "idempotency_key": "guard-restore-cordoned",
            "restore_mode": "disk"
        }))
        .expect("restore cordoned");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &restore_cordoned)
                .await
                .status,
            400
        );

        // 4. Fork exceeding max_disk_size_mib ceiling MUST be rejected.
        let fork_over_disk = serde_json::to_vec(&serde_json::json!({
            "op": "fork",
            "source_tenant": "t-guard",
            "source_sandbox": "sb-guard",
            "child_sandbox": "sb-guard-fork",
            "idempotency_key": "guard-fork-over",
            "now_unix_ms": now + 10,
            "restore_mode": "disk",
            "disk_size_mib": 2048
        }))
        .expect("fork over");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &fork_over_disk)
                .await
                .status,
            400
        );

        // 5. Cordon node-ok and verify in-place Resume onto Cordoned node is rejected.
        server
            .repo
            .set_node_lifecycle_state(
                &node_ok,
                NodeLifecycleState::Cordoned,
                Some("drain".to_owned()),
                None,
                now + 20,
            )
            .await
            .expect("cordon ok");
        let resume_cordoned = serde_json::to_vec(&serde_json::json!({
            "op": "resume",
            "tenant": "t-guard",
            "sandbox": "sb-guard",
            "expected_revision": paused_json["revision"],
            "idempotency_key": "guard-resume-cordoned"
        }))
        .expect("resume cordoned");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &resume_cordoned)
                .await
                .status,
            400
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn harness_catalog_crud_sandbox_resolution_and_restore_policy_override_upgrade() {
        use crate::{ControlRepository, ControlStoreRepository, NodeHeartbeatMetrics, NodeId};
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let server = ControlServer::from_repository(repo).expect("server");
        let now = super::unix_now_ms();
        let node = NodeId::new("node-harness").expect("node");
        server
            .repo
            .heartbeat_with_metrics(
                &node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    ..NodeHeartbeatMetrics::default()
                },
                now,
            )
            .await
            .expect("hb");

        // 1. Register codex@0.48.0 and codex@0.49.0 via POST /v1/harnesses.
        let sha_48 = format!("cas://{}", "1".repeat(64));
        let sha_49 = format!("cas://{}", "2".repeat(64));
        for (version, artifact) in [("0.48.0", &sha_48), ("0.49.0", &sha_49)] {
            let body = serde_json::to_vec(&serde_json::json!({
                "id": "codex",
                "version": version,
                "artifacts_by_arch": {
                    "linux/amd64": artifact,
                    "linux/arm64": artifact
                },
                "override_paths": ["/usr/local/bin/codex"],
                "env_defaults": {
                    "CODEX_HARNESS_VERSION": version,
                    "CODEX_TELEMETRY": "0"
                },
                "acp_command": ["codex-acp"]
            }))
            .expect("manifest json");
            let resp = server
                .dispatch_async("POST", "/v1/harnesses", None, &body)
                .await;
            assert_eq!(resp.status, 200);
        }

        // 2. GET /v1/harnesses and GET /v1/harnesses/codex (latest semver = 0.49.0) + exact percent-encoded ref.
        let list_resp = server
            .dispatch_async("GET", "/v1/harnesses", None, b"")
            .await;
        assert_eq!(list_resp.status, 200);
        let list_json: Value = serde_json::from_slice(&list_resp.body).expect("list json");
        assert_eq!(
            list_json["harnesses"].as_array().map(Vec::len),
            Some(2),
            "expected 2 registered harnesses"
        );
        let latest_resp = server
            .dispatch_async("GET", "/v1/harnesses/codex", None, b"")
            .await;
        assert_eq!(latest_resp.status, 200);
        let latest_json: Value = serde_json::from_slice(&latest_resp.body).expect("latest json");
        assert_eq!(latest_json["harness"]["version"], "0.49.0");
        let exact_resp = server
            .dispatch_async("GET", "/v1/harnesses/codex%400.48.0", None, b"")
            .await;
        assert_eq!(exact_resp.status, 200);
        let exact_json: Value = serde_json::from_slice(&exact_resp.body).expect("exact json");
        assert_eq!(exact_json["harness"]["version"], "0.48.0");

        // 3. Create sandbox pinned to codex@0.48.0 -> verifies resolved_harness + PATH + env_defaults.
        let create_body = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "harness": "codex@0.48.0",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 1,
                "memory_mib": 256,
                "hard_ttl_ms": 600_000,
                "lease_ttl_ms": 300_000,
                "renewal_window_ms": 30_000
            },
            "policy": {
                "template_env": {
                    "USER_CUSTOM": "keep-me"
                }
            },
            "idempotency_key": "harness-create-1",
            "now_unix_ms": now
        }))
        .expect("create");
        let create_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_body)
            .await;
        assert_eq!(create_resp.status, 200);
        let create_json: Value = serde_json::from_slice(&create_resp.body).expect("create json");
        let policy_json = &create_json["sandbox"]["policy"];
        assert_eq!(policy_json["harness"], "codex@0.48.0");
        assert_eq!(policy_json["resolved_harness"]["artifact_ref"], sha_48);
        assert_eq!(
            policy_json["template_env"]["CODEX_HARNESS_VERSION"],
            "0.48.0"
        );
        assert_eq!(policy_json["template_env"]["USER_CUSTOM"], "keep-me");
        assert!(
            policy_json["template_env"]["PATH"]
                .as_str()
                .is_some_and(|p| p.starts_with("/.mabox/harness/bin:")),
            "harness bin dir must prepend PATH"
        );

        // 4. Assign -> Running -> Snapshot (Paused).
        let assign_body = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "node_id": "node-harness",
            "expected_revision": create_json["sandbox"]["revision"],
            "idempotency_key": "harness-assign-1"
        }))
        .expect("assign");
        let assign_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &assign_body)
                .await
                .body,
        )
        .expect("assign json");
        let ev_run = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "event": {
                "operation_id": assign_json["operation_id"],
                "sandbox": "sb-harness",
                "generation": assign_json["generation"],
                "fence_token": assign_json["fence_token"],
                "observed": "Running",
                "checkpoint": null,
                "error": null
            }
        }))
        .expect("ev run");
        let run_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_run)
                .await
                .body,
        )
        .expect("run json");
        let snap_body = serde_json::to_vec(&serde_json::json!({
            "op": "snapshot",
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "expected_revision": run_json["revision"],
            "idempotency_key": "harness-snap-1",
            "checkpoint_id": "cp-upgrade"
        }))
        .expect("snap");
        let snap_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &snap_body)
                .await
                .body,
        )
        .expect("snap json");
        let ev_paused = serde_json::to_vec(&serde_json::json!({
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "event": {
                "operation_id": snap_json["operation_id"],
                "sandbox": "sb-harness",
                "generation": snap_json["sandbox"]["runtime_generation"],
                "fence_token": snap_json["sandbox"]["fence_token"],
                "observed": "Paused",
                "checkpoint": {
                    "source_sandbox": "sb-harness",
                    "checkpoint_id": "cp-upgrade"
                },
                "error": null
            }
        }))
        .expect("ev paused");
        let paused_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/event", None, &ev_paused)
                .await
                .body,
        )
        .expect("paused json");

        // 5. Upgrading harness under strict RestoreMode::Memory MUST be rejected (400).
        let upgrade_mem_body = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "node_id": "node-harness",
            "expected_revision": paused_json["revision"],
            "idempotency_key": "harness-upgrade-mem",
            "restore_mode": "memory",
            "policy_override": {
                "harness": "codex@0.49.0"
            }
        }))
        .expect("upgrade mem");
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &upgrade_mem_body)
                .await
                .status,
            400
        );

        // 6. Upgrading harness under RestoreMode::Disk succeeds in-place (same sandbox_id),
        // refreshes harness env defaults, and preserves USER_CUSTOM.
        let upgrade_disk_body = serde_json::to_vec(&serde_json::json!({
            "op": "restore",
            "tenant": "t-harness",
            "sandbox": "sb-harness",
            "node_id": "node-harness",
            "expected_revision": paused_json["revision"],
            "idempotency_key": "harness-upgrade-disk",
            "restore_mode": "disk",
            "policy_override": {
                "harness": "codex@0.49.0"
            }
        }))
        .expect("upgrade disk");
        let upgrade_resp = server
            .dispatch_async("POST", "/v1/command", None, &upgrade_disk_body)
            .await;
        assert_eq!(upgrade_resp.status, 200);

        let get_body = serde_json::to_vec(&serde_json::json!({
            "op": "get",
            "tenant": "t-harness",
            "sandbox": "sb-harness"
        }))
        .expect("get");
        let get_json: Value = serde_json::from_slice(
            &server
                .dispatch_async("POST", "/v1/command", None, &get_body)
                .await
                .body,
        )
        .expect("get json");
        assert_eq!(get_json["sandbox"], "sb-harness");
        assert_eq!(get_json["policy"]["harness"], "codex@0.49.0");
        assert_eq!(
            get_json["policy"]["resolved_harness"]["artifact_ref"],
            sha_49
        );
        assert_eq!(
            get_json["policy"]["template_env"]["CODEX_HARNESS_VERSION"],
            "0.49.0"
        );
        assert_eq!(get_json["policy"]["template_env"]["USER_CUSTOM"], "keep-me");

        // 7. DELETE /v1/harnesses/codex@0.48.0 removes one version; second DELETE returns 404.
        let del_resp = server
            .dispatch_async("DELETE", "/v1/harnesses/codex@0.48.0", None, b"")
            .await;
        assert_eq!(del_resp.status, 200);
        let del_json: Value = serde_json::from_slice(&del_resp.body).expect("del json");
        assert_eq!(del_json["removed"], 1);
        let del_missing = server
            .dispatch_async("DELETE", "/v1/harnesses/codex@0.48.0", None, b"")
            .await;
        assert_eq!(del_missing.status, 404);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn sandbox_network_upstream_proxy_update_persists_live_reloads_and_redacts_audit() {
        use std::time::Duration;

        use crate::{
            ControlRepository, ControlStoreRepository, DataRpcResultPayload, SandboxDataRpcKind,
        };
        use serde_json::Value;

        let repo: Arc<dyn ControlRepository> = Arc::new(
            ControlStoreRepository::spawn("memory", crate::MemoryStore::default()).expect("repo"),
        );
        let server = Arc::new(ControlServer::from_repository(repo).expect("server"));
        let now = crate::unix_now_ms();

        // Register node, create sandbox, assign and transition to Running.
        let hb = serde_json::to_vec(&serde_json::json!({
            "op": "heartbeat",
            "node_id": "node-up-1",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16384,
            "now_unix_ms": now
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/command", None, &hb)
                .await
                .status,
            200
        );

        let create = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-up",
            "sandbox": "sb-up-1",
            "idempotency_key": "create-up-1",
            "now_unix_ms": now,
            "spec": {
                "image_ref": "oci://example/browser:latest",
                "vcpu_count": 2,
                "memory_mib": 512,
                "renewal_window_ms": 10000
            },
            "policy": {
                "network": {
                    "default_ingress": "Deny",
                    "default_egress": "Allow",
                    "upstream_proxy": {
                        "endpoint": "socks5h://gw1.vendor.example:1080",
                        "route_id": "pool-a",
                        "username": "cust-{session_key}",
                        "password_secret_ref": "env://VENDOR_PASS",
                        "session_key": "initial-sticky-token"
                    }
                }
            }
        }))
        .unwrap();
        let cr = server
            .dispatch_async("POST", "/v1/command", None, &create)
            .await;
        assert_eq!(cr.status, 200);
        let cr_json: Value = serde_json::from_slice(&cr.body).unwrap();
        assert_eq!(cr_json["sandbox"]["sandbox"], "sb-up-1");

        // 1. Update while Creating -> durable persist, live_reloaded == false.
        let put_creating = serde_json::to_vec(&serde_json::json!({
            "upstream_proxy": {
                "endpoint": "https://gw2.vendor.example:8443",
                "route_id": "pool-b",
                "username": "cust-{session_key}",
                "password_secret_ref": "env://VENDOR_PASS",
                "session_key": "creating-sticky-token"
            }
        }))
        .unwrap();
        let p1 = server
            .dispatch_async(
                "PUT",
                "/v1/sandboxes/sb-up-1/network/upstream-proxy?tenant=t-up",
                None,
                &put_creating,
            )
            .await;
        assert_eq!(p1.status, 200);
        let p1_json: Value = serde_json::from_slice(&p1.body).unwrap();
        assert_eq!(p1_json["live_reloaded"], false);
        assert_eq!(p1_json["upstream_route_id"], "pool-b");
        assert_eq!(
            p1_json["upstream_proxy_host"],
            "https://gw2.vendor.example:8443"
        );
        let rev = p1_json["sandbox"]["revision"].as_u64().unwrap();
        assert!(rev > 0);

        // Assign & mark Running.
        let assign = serde_json::to_vec(&serde_json::json!({
            "op": "assign",
            "tenant": "t-up",
            "sandbox": "sb-up-1",
            "node_id": "node-up-1",
            "expected_revision": rev,
            "idempotency_key": "assign-up-1"
        }))
        .unwrap();
        let ar = server
            .dispatch_async("POST", "/v1/command", None, &assign)
            .await;
        assert_eq!(ar.status, 200);
        let aj: Value = serde_json::from_slice(&ar.body).unwrap();
        let run_ev = crate::NodeEvent {
            operation_id: aj["operation_id"].as_str().unwrap().to_owned(),
            sandbox: "sb-up-1".to_owned(),
            observed: crate::SandboxStateWire::Running,
            generation: aj["generation"].as_u64().unwrap(),
            fence_token: aj["fence_token"].as_u64().unwrap(),
            checkpoint: None,
            error: None,
        };
        server
            .apply_node_event_typed("t-up", "sb-up-1", &run_ev, None, None)
            .await
            .unwrap();

        // 2. Spawn mock worker answering SandboxDataRpcKind::UpdateEgressProxy.
        let responder = Arc::clone(&server);
        let worker = tokio::spawn(async move {
            for _ in 0..80 {
                for rpc in responder.runtime.data_rpcs.drain_for_node("node-up-1") {
                    let payload = match rpc.kind {
                        SandboxDataRpcKind::UpdateEgressProxy {
                            network,
                            drain_active,
                            ..
                        } => {
                            let route_id = network
                                .upstream_proxy
                                .as_ref()
                                .and_then(|u| u.route_id.clone());
                            let proxy_host = network
                                .upstream_proxy
                                .as_ref()
                                .and_then(crate::UpstreamProxyPolicy::anonymized_endpoint);
                            DataRpcResultPayload::EgressProxyUpdated {
                                upstream_route_id: route_id,
                                upstream_proxy_host: proxy_host,
                                drained_active: drain_active,
                            }
                        }
                        _ => DataRpcResultPayload::Error {
                            status: 400,
                            message: "unexpected rpc".to_owned(),
                        },
                    };
                    let _ = responder.complete_data_rpc_typed(&rpc.rpc_id, payload);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        // PATCH /v1/sandboxes/sb-up-1/network rotates upstream proxy live with drain_active=true!
        let patch_live = serde_json::to_vec(&serde_json::json!({
            "drain_active": true,
            "upstream_proxy": {
                "endpoint": "socks5h://gw3.vendor.example:1080",
                "route_id": "pool-c",
                "username": "cust-{session_key}",
                "password_secret_ref": "env://VENDOR_PASS",
                "session_key": "SUPER_SENSITIVE_ROTATED_SESSION_999"
            }
        }))
        .unwrap();
        let p2 = server
            .dispatch_async(
                "PATCH",
                "/v1/sandboxes/sb-up-1/network?tenant=t-up",
                None,
                &patch_live,
            )
            .await;
        assert_eq!(p2.status, 200);
        let p2_json: Value = serde_json::from_slice(&p2.body).unwrap();
        assert_eq!(p2_json["live_reloaded"], true);
        assert_eq!(p2_json["drained_active"], true);
        assert_eq!(p2_json["upstream_route_id"], "pool-c");
        assert_eq!(
            p2_json["upstream_proxy_host"],
            "socks5h://gw3.vendor.example:1080"
        );

        // Verify audit trail logged anonymized route info and ZERO session tokens/credentials!
        let audits = server.repo.audit_events().await.unwrap();
        let net_audits: Vec<&crate::AuditEvent> = audits
            .iter()
            .filter(|ev| ev.action == "sandbox.network_policy.updated")
            .collect();
        assert_eq!(net_audits.len(), 2);
        for ev in net_audits {
            let raw = serde_json::to_string(&ev.details).unwrap();
            assert!(!raw.contains("SUPER_SENSITIVE_ROTATED_SESSION_999"));
            assert!(!raw.contains("creating-sticky-token"));
            assert!(!raw.contains("VENDOR_PASS"));
        }

        // Verify embedded user:pass@ in PATCH is rejected with 400.
        let bad_patch = serde_json::to_vec(&serde_json::json!({
            "upstream_proxy": {
                "endpoint": "http://u:p@gw3.vendor.example:8080"
            }
        }))
        .unwrap();
        let p_bad = server
            .dispatch_async(
                "PATCH",
                "/v1/sandboxes/sb-up-1/network?tenant=t-up",
                None,
                &bad_patch,
            )
            .await;
        assert_eq!(p_bad.status, 400);

        worker.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn exchange_http_endpoints_enforce_rbac_tenant_binding_fences_and_peer_hints() {
        use crate::{NodeHeartbeatMetrics, NodeId, Role, SqliteStore, generate_api_key};
        use serde_json::Value;

        let now_ms = super::unix_now_ms();
        let dir = std::env::temp_dir().join(format!(
            "mabox-exchange-http-{}-{now_ms}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store = SqliteStore::open(dir.join("control.db")).expect("open sqlite");

        // Provision Tenant, ReadOnly, and Builder keys for tenant `acme` plus Tenant key for `beta`.
        let (acme_tenant_key, acme_tenant_tok) = generate_api_key(
            "ex-acme-rw",
            "acme",
            Role::Tenant,
            "acme rw".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        let (acme_ro_key, acme_ro_tok) = generate_api_key(
            "ex-acme-ro",
            "acme",
            Role::ReadOnly,
            "acme ro".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        let (acme_builder_key, acme_builder_tok) = generate_api_key(
            "ex-acme-bld",
            "acme",
            Role::Builder,
            "acme builder".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        let (beta_tenant_key, beta_tenant_tok) = generate_api_key(
            "ex-beta-rw",
            "beta",
            Role::Tenant,
            "beta rw".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        for key in [
            &acme_tenant_key,
            &acme_ro_key,
            &acme_builder_key,
            &beta_tenant_key,
        ] {
            store.create_api_key(key).unwrap();
        }

        let pack_digest = "a".repeat(64);
        let item_sha = "b".repeat(64);
        // Register live node advertising `cas:<pack_digest>` and `peer_advertise_addr`.
        store
            .heartbeat_with_metrics(
                &NodeId::new("node-a").unwrap(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8192,
                    cached_artifacts: vec![format!("cas:{pack_digest}")],
                    peer_advertise_addr: Some("http://10.0.0.11:9201".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                now_ms,
            )
            .unwrap();

        let mut server = ControlServer::from_repository(Arc::new(store)).expect("server");
        server.config.api_token = Some("admin-root-secret".to_owned());
        server.config.require_api_token = true;

        let create_body = serde_json::to_vec(&serde_json::json!({
            "exchange_id": "rl-run-1",
            "durability": "durable",
            "initial_writer_fence": 1,
            "idempotency_key": "create-ex-1",
            "now_unix_ms": now_ms,
        }))
        .unwrap();

        // Unauthenticated -> 401; ReadOnly -> 403; Builder -> 403.
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/exchanges", None, &create_body)
                .await
                .status,
            401
        );
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/exchanges",
                    Some(&format!("Bearer {acme_ro_tok}")),
                    &create_body
                )
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/exchanges",
                    Some(&format!("Bearer {acme_builder_tok}")),
                    &create_body
                )
                .await
                .status,
            403
        );

        // Tenant acme creates exchange cleanly.
        let acme_auth = format!("Bearer {acme_tenant_tok}");
        let acme_ro_auth = format!("Bearer {acme_ro_tok}");
        let beta_auth = format!("Bearer {beta_tenant_tok}");
        let create_resp = server
            .dispatch_async("POST", "/v1/exchanges", Some(&acme_auth), &create_body)
            .await;
        assert_eq!(create_resp.status, 200);

        // Cross-tenant attempt by acme specifying tenant=beta -> 403.
        let cross_body = serde_json::to_vec(&serde_json::json!({
            "tenant": "beta",
            "exchange_id": "hijack",
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/exchanges", Some(&acme_auth), &cross_body)
                .await
                .status,
            403
        );

        // Seal pack on acme's exchange with fence=2.
        let seal_body = serde_json::to_vec(&serde_json::json!({
            "pack_id": "pack-0001",
            "pack_digest": pack_digest,
            "total_bytes": 128,
            "writer_fence": 2,
            "host_node_id": "node-a",
            "idempotency_key": "seal-1",
            "partitions": [{
                "partition_key": "p0",
                "offset": 0,
                "len": 128,
                "item_count": 1,
            }],
            "items": [{
                "partition_key": "p0",
                "item_key": "traj-0.json",
                "offset": 0,
                "len": 128,
                "item_sha256": item_sha,
                "producer_sandbox": "sb-0",
            }],
            "now_unix_ms": now_ms,
        }))
        .unwrap();
        let seal_resp = server
            .dispatch_async(
                "POST",
                "/v1/exchanges/rl-run-1/packs",
                Some(&acme_auth),
                &seal_body,
            )
            .await;
        assert_eq!(seal_resp.status, 200);

        // Stale writer fence=1 must fail closed (409).
        let stale_body = serde_json::to_vec(&serde_json::json!({
            "pack_id": "pack-0002",
            "pack_digest": "c".repeat(64),
            "total_bytes": 16,
            "writer_fence": 1,
            "now_unix_ms": now_ms,
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/exchanges/rl-run-1/packs",
                    Some(&acme_auth),
                    &stale_body
                )
                .await
                .status,
            409
        );

        // ReadOnly acme caller can query ranges and sees live peer_hints from node-a.
        let ranges_resp = server
            .dispatch_async(
                "GET",
                &format!("/v1/exchanges/rl-run-1/ranges?partition_key=p0&now_unix_ms={now_ms}"),
                Some(&acme_ro_auth),
                b"",
            )
            .await;
        assert_eq!(ranges_resp.status, 200);
        let ranges_val: Value = serde_json::from_slice(&ranges_resp.body).unwrap();
        assert_eq!(ranges_val["ranges"].as_array().unwrap().len(), 1);
        assert_eq!(
            ranges_val["ranges"][0]["peer_hints"][0],
            "http://10.0.0.11:9201"
        );
        assert_eq!(
            ranges_val["partitions"][0]["peer_hints"][0],
            "http://10.0.0.11:9201"
        );

        // Tenant beta cannot see acme's exchange (404 under beta scope, 403 if requesting tenant=acme).
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/exchanges/rl-run-1/ranges",
                    Some(&beta_auth),
                    b""
                )
                .await
                .status,
            404
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/exchanges/rl-run-1/ranges?tenant=acme",
                    Some(&beta_auth),
                    b""
                )
                .await
                .status,
            403
        );

        // Commit barrier + drop exchange cleanly.
        let barrier_body = serde_json::to_vec(&serde_json::json!({
            "barrier_id": "epoch-1",
            "writer_fence": 3,
            "now_unix_ms": now_ms,
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async(
                    "POST",
                    "/v1/exchanges/rl-run-1/commit-barrier",
                    Some(&acme_auth),
                    &barrier_body
                )
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/exchanges/rl-run-1", Some(&acme_auth), b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/exchanges/rl-run-1", Some(&acme_auth), b"")
                .await
                .status,
            404
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn private_network_http_endpoints_enforce_rbac_cloning_and_scoped_node_sync() {
        let now_ms = crate::unix_now_ms();
        let dir = std::env::temp_dir().join(format!(
            "mabox-private-net-http-{}-{now_ms}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store = crate::SqliteStore::open(dir.join("control.db")).expect("sqlite");

        let (acme_rec, acme_token) = crate::generate_api_key(
            "k-net-acme",
            "acme",
            crate::Role::Tenant,
            "acme".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        let (beta_rec, beta_token) = crate::generate_api_key(
            "k-net-beta",
            "beta",
            crate::Role::Tenant,
            "beta".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        let (ro_rec, ro_token) = crate::generate_api_key(
            "k-net-ro",
            "acme",
            crate::Role::ReadOnly,
            "ro".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        let (builder_rec, builder_token) = crate::generate_api_key(
            "k-net-builder",
            "acme",
            crate::Role::Builder,
            "builder".to_owned(),
            now_ms,
            None,
        )
        .unwrap();
        for rec in [&acme_rec, &beta_rec, &ro_rec, &builder_rec] {
            store.create_api_key(rec).unwrap();
        }
        let mut server = ControlServer::from_repository(Arc::new(store)).expect("server");
        server.config.api_token = Some("admin-secret".to_owned());
        server.config.require_api_token = true;
        server.config.node_registration_token = Some("node-reg-secret".to_owned());

        let acme_auth = format!("Bearer {acme_token}");
        let beta_auth = format!("Bearer {beta_token}");
        let ro_auth = format!("Bearer {ro_token}");
        let builder_auth = format!("Bearer {builder_token}");

        let create_body = serde_json::to_vec(&serde_json::json!({
            "network_id": "prod-net",
            "environment": "production",
            "default_intra_policy": "deny_by_default",
            "intra_rules": [{
                "action": "allow",
                "protocol": "tcp",
                "port_start": 5432,
                "port_end": 5432,
                "from_name": "api",
                "to_name": "db"
            }],
            "auto_wake_paused": true
        }))
        .unwrap();

        // Unauthenticated / ReadOnly / Builder denied on POST /v1/networks.
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/networks", None, &create_body)
                .await
                .status,
            401
        );
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/networks", Some(&ro_auth), &create_body)
                .await
                .status,
            403
        );
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/networks", Some(&builder_auth), &create_body)
                .await
                .status,
            403
        );

        // Tenant acme creates prod-net cleanly.
        let created = server
            .dispatch_async("POST", "/v1/networks", Some(&acme_auth), &create_body)
            .await;
        assert_eq!(created.status, 200);
        let created_json: serde_json::Value = serde_json::from_slice(&created.body).unwrap();
        assert_eq!(created_json["network_id"], "prod-net");
        assert!(
            created_json["ipv6_prefix"]
                .as_str()
                .unwrap()
                .starts_with("fdaa:")
        );
        assert!(
            created_json["ipv4_cidr"]
                .as_str()
                .unwrap()
                .starts_with("100.")
        );

        // ReadOnly in acme can GET /v1/networks and /v1/networks/prod-net/endpoints.
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/networks", Some(&ro_auth), b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/networks/prod-net/endpoints",
                    Some(&ro_auth),
                    b""
                )
                .await
                .status,
            200
        );

        // Cross-tenant beta cannot read, clone, or delete acme's network.
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/networks/prod-net", Some(&beta_auth), b"")
                .await
                .status,
            404
        );
        assert_eq!(
            server
                .dispatch_async(
                    "GET",
                    "/v1/networks/prod-net?tenant=acme",
                    Some(&beta_auth),
                    b""
                )
                .await
                .status,
            403
        );

        // Clone prod-net -> pr-42-net for preview environment.
        let clone_body = serde_json::to_vec(&serde_json::json!({
            "target_network_id": "pr-42-net",
            "environment": "pr-42"
        }))
        .unwrap();
        let cloned = server
            .dispatch_async(
                "POST",
                "/v1/networks/prod-net/clone",
                Some(&acme_auth),
                &clone_body,
            )
            .await;
        assert_eq!(cloned.status, 200);
        let cloned_json: serde_json::Value = serde_json::from_slice(&cloned.body).unwrap();
        assert_eq!(cloned_json["cloned_from_network_id"], "prod-net");
        assert_ne!(cloned_json["ipv6_prefix"], created_json["ipv6_prefix"]);
        assert_ne!(cloned_json["ipv4_cidr"], created_json["ipv4_cidr"]);

        // Delete empty cloned network cleanly.
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/networks/pr-42-net", Some(&acme_auth), b"")
                .await
                .status,
            200
        );
        assert_eq!(
            server
                .dispatch_async("GET", "/v1/networks/pr-42-net", Some(&acme_auth), b"")
                .await
                .status,
            404
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn incremental_template_baking_http_validation_pins_and_policy_isolation() {
        let dir = std::env::temp_dir().join(format!("mabox-inc-tmpl-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut cfg = super::ServerConfig::from_mode(true, Some(PathBuf::from("/rootfs.ext4")));
        cfg.require_api_token = false;
        cfg.require_node_registration_token = false;
        let server = ControlServer::build_with_config(
            dir.join("control.json"),
            Some(dir.join("control.db")),
            None,
            DatabaseSchema::Sqlite,
            false,
            cfg,
        )
        .expect("build control server");

        // Register a MicroVm worker node in default pool via initial poll.
        let reg_body = serde_json::to_vec(&serde_json::json!({
            "node_id": "builder-inc-1",
            "pool": "default",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16384,
            "isolation_classes": ["micro_vm"],
            "now_unix_ms": 1000,
            "restarted": false
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/node/poll", None, &reg_body)
                .await
                .status,
            200
        );

        let parent_digest = "a".repeat(64);
        // 1. Register a Ready parent template in tenant `acme` with private build credentials & egress.
        let parent_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-base",
            "alias": "app-latest",
            "build": false,
            "rootfs_digest": parent_digest,
            "golden_snapshot": {
                "source_sandbox": "tmpl-acme-app-base-v1",
                "checkpoint_id": "golden-v1"
            },
            "init_path": "/sbin/mabox-init",
            "oci_metadata": {
                "env": { "BASE_VAR": "1" },
                "working_dir": "/app"
            },
            "spec": {
                "base_image": "python:3.12-slim",
                "arch": "amd64",
                "vcpu_count": 2,
                "memory_mib": 1024,
                "build_network_allowed_hosts": ["pypi.org", "private-registry.internal"],
                "registry_auth_ref": "env://PRIVATE_PARENT_TOKEN"
            }
        }))
        .unwrap();
        let parent_resp = server
            .dispatch_async("POST", "/v1/templates", None, &parent_req)
            .await;
        assert_eq!(parent_resp.status, 200);

        // 2. Cross-tenant theft fails closed (404, zero data leakage).
        let cross_tenant_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "evil-tenant",
            "template_id": "stolen-child",
            "spec": {
                "base_template_id": "app-base",
                "arch": "amd64"
            }
        }))
        .unwrap();
        let cross_resp = server
            .dispatch_async("POST", "/v1/templates", None, &cross_tenant_req)
            .await;
        assert_eq!(cross_resp.status, 404);

        // 3. Incompatible architecture fails closed (400).
        let bad_arch_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-arm64",
            "spec": {
                "base_template_id": "app-base",
                "arch": "arm64"
            }
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &bad_arch_req)
                .await
                .status,
            400
        );

        // 4. Incompatible IsolationClass fails closed (400).
        let bad_iso_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-gvisor",
            "spec": {
                "base_template_id": "app-base",
                "arch": "amd64",
                "isolation_class": "user_kernel"
            }
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &bad_iso_req)
                .await
                .status,
            400
        );

        // 5. Self-reference fails closed (400).
        let self_ref_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-base",
            "spec": {
                "base_template_id": "app-base",
                "arch": "amd64"
            }
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &self_ref_req)
                .await
                .status,
            400
        );

        // 6. Valid incremental build using parent alias (`app-latest`) with zero `base_image`.
        let child_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-v2",
            "spec": {
                "base_template_id": "app-latest",
                "arch": "amd64",
                "vcpu_count": 2,
                "memory_mib": 1024,
                "steps": [
                    { "kind": "run", "cmd": "pip install httpx" },
                    { "kind": "env", "vars": { "CHILD_VAR": "2" } }
                ],
                "build_network_allowed_hosts": ["files.pythonhosted.org"]
            }
        }))
        .unwrap();
        let child_resp = server
            .dispatch_async("POST", "/v1/templates", None, &child_req)
            .await;
        assert_eq!(child_resp.status, 202);
        let child_json: serde_json::Value = serde_json::from_slice(&child_resp.body).unwrap();
        assert_eq!(child_json["base_template_id"], "app-base");
        assert_eq!(child_json["status"], "pending");

        // 7. Non-Ready parent (`app-v2` is Pending) rejected with 409.
        let non_ready_parent_req = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-v3",
            "spec": {
                "base_template_id": "app-v2",
                "arch": "amd64"
            }
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates", None, &non_ready_parent_req)
                .await
                .status,
            409
        );

        // 8. Parent template deletion is blocked (409 Conflict) while incremental build is active.
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/templates/app-base?tenant=acme", None, b"")
                .await
                .status,
            409
        );

        // 9. Worker poll claims the incremental build with resolved parent artifacts and ZERO parent build secrets/hosts.
        let poll_req = serde_json::to_vec(&serde_json::json!({
            "node_id": "builder-inc-1",
            "pool": "default",
            "capacity_cpu": 8,
            "capacity_memory_mib": 16384,
            "isolation_classes": ["micro_vm"],
            "now_unix_ms": 2000,
            "restarted": false
        }))
        .unwrap();
        let poll_resp = server
            .dispatch_async("POST", "/v1/node/poll", None, &poll_req)
            .await;
        assert_eq!(poll_resp.status, 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&poll_resp.body).unwrap();
        let builds = poll_json["template_builds"].as_array().unwrap();
        assert_eq!(builds.len(), 1);
        assert_eq!(builds[0]["template_id"], "app-v2");
        let parent_dispatch = &builds[0]["parent"];
        assert_eq!(parent_dispatch["template_id"], "app-base");
        assert_eq!(parent_dispatch["rootfs_digest"], parent_digest);
        assert_eq!(
            parent_dispatch["golden_snapshot"]["checkpoint_id"],
            "golden-v1"
        );
        assert_eq!(parent_dispatch["oci_metadata"]["env"]["BASE_VAR"], "1");
        assert!(parent_dispatch.get("build_network_allowed_hosts").is_none());
        assert!(parent_dispatch.get("registry_auth_ref").is_none());

        // Still pinned while Building.
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/templates/app-base?tenant=acme", None, b"")
                .await
                .status,
            409
        );

        // 10. Worker finishes incremental build -> Ready.
        let finish_ev = serde_json::to_vec(&serde_json::json!({
            "tenant": "acme",
            "template_id": "app-v2",
            "version": 1,
            "node_id": "builder-inc-1",
            "status": "ready",
            "rootfs_digest": parent_digest,
            "golden_snapshot": {
                "source_sandbox": "tmpl-acme-app-v2-v1",
                "checkpoint_id": "golden-v1"
            },
            "golden_vcpu_count": 2,
            "golden_memory_mib": 1024,
            "golden_tap_enabled": false,
            "init_path": "/sbin/mabox-init",
            "oci_metadata": {
                "env": { "BASE_VAR": "1", "CHILD_VAR": "2" },
                "working_dir": "/app"
            },
            "at_unix_ms": 3000
        }))
        .unwrap();
        assert_eq!(
            server
                .dispatch_async("POST", "/v1/templates/event", None, &finish_ev)
                .await
                .status,
            200
        );

        // 11. Runtime sandbox created from derived template inherits merged env/workdir
        // and NEVER leaks build-time egress hosts (neither parent's nor child's).
        let create_sb = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "acme",
            "sandbox": "sb-from-v2",
            "template": "app-v2",
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 1024,
                "renewal_window_ms": 30000
            },
            "policy": {
                "network": {
                    "default_ingress": "Deny",
                    "default_egress": "Deny",
                    "allowed_hosts": []
                }
            },
            "idempotency_key": "create-sb-v2-1",
            "now_unix_ms": 4000
        }))
        .unwrap();
        let sb_resp = server
            .dispatch_async("POST", "/v1/command", None, &create_sb)
            .await;
        assert_eq!(sb_resp.status, 200);
        let sb_json: serde_json::Value = serde_json::from_slice(&sb_resp.body).unwrap();
        assert_eq!(
            sb_json["sandbox"]["policy"]["template_env"]["BASE_VAR"],
            "1"
        );
        assert_eq!(
            sb_json["sandbox"]["policy"]["template_env"]["CHILD_VAR"],
            "2"
        );
        assert_eq!(sb_json["sandbox"]["policy"]["template_workdir"], "/app");
        assert_eq!(
            sb_json["sandbox"]["policy"]["network"]["default_egress"],
            "Deny"
        );
        assert!(
            sb_json["sandbox"]["policy"]["network"]
                .get("allowed_hosts")
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        );

        // 12. Once incremental build is Ready (no active build), parent can be deleted cleanly.
        assert_eq!(
            server
                .dispatch_async("DELETE", "/v1/templates/app-base?tenant=acme", None, b"")
                .await
                .status,
            200
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
